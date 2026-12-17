# Embedded Windows PowerShell 5.1 provider. $wdRequest is supplied by WinDiag.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'Continue'

function Send-Record($tag, $data) {
    [Console]::WriteLine($tag + ' ' + (ConvertTo-Json -InputObject $data -Depth 10 -Compress))
}
function Text-Value($value) { ([string]$value).Trim() }
function Id-Hash($value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($value.ToUpperInvariant())
        return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}
function Disk-Key($disk) {
    $id = Text-Value $disk.UniqueId
    $serial = Text-Value $disk.SerialNumber
    if ($id -and $serial -and $disk.Size -gt 0) {
        Id-Hash ("{0}{4}{1}{4}{2}{4}{3}" -f $id, $serial, (Text-Value $disk.FriendlyName), $disk.Size, [char]0)
    }
}
function Storage-Bus($value) {
    $bus = [string]$value
    switch ($bus) {
        '1' { 'SCSI' }
        '3' { 'ATA' }
        '7' { 'USB' }
        '8' { 'RAID' }
        '10' { 'SAS' }
        '11' { 'SATA' }
        '17' { 'NVMe' }
        default { if ($bus) { $bus } else { 'Unknown' } }
    }
}
function Media-Name($value) {
    switch ([string]$value) {
        '3' { 'HDD' }
        '4' { 'SSD' }
        'HDD' { 'HDD' }
        'SSD' { 'SSD' }
        default { 'Unknown' }
    }
}
function Disk-Medium($disk, $physical) {
    if ((Storage-Bus $disk.BusType) -eq 'NVMe') { return 'SSD' }
    $serial = Text-Value $disk.SerialNumber
    $id = Text-Value $disk.UniqueId
    $matches = @($physical | Where-Object {
        ($id -and (Text-Value $_.UniqueId) -eq $id) -or
        ($serial -and (Text-Value $_.SerialNumber) -eq $serial)
    })
    if ($matches.Count -eq 1 -and (Storage-Bus $matches[0].BusType) -eq (Storage-Bus $disk.BusType)) {
        return (Media-Name $matches[0].MediaType)
    }
    'Unknown'
}
function Direct-Disk($disk) {
    [string]$disk.BusType -in @('SATA','ATA','SAS','NVMe') -and
        $disk.IsOffline -eq $false -and $disk.IsReadOnly -eq $false -and
        $disk.IsClustered -eq $false -and [string]$disk.OperationalStatus -eq 'Online'
}
function Volume-Path($path) {
    if ([string]$path -match '^\\\\\?\\Volume\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}\\$') { [string]$path }
}
function Volume-Ready($v, $p) {
    [string]$v.DriveType -eq 'Fixed' -and [string]$v.HealthStatus -eq 'Healthy' -and
        [string]$v.OperationalStatus -eq 'OK' -and $p.IsOffline -eq $false -and
        $p.IsReadOnly -eq $false -and [string]$v.DriveLetter -match '^[A-Z]$' -and
        [string]$v.DriveLetter -eq [string]$p.DriveLetter -and
        [IO.Directory]::Exists(([string]$v.DriveLetter + ':\'))
}
function Format-Time($dt) {
    if ($dt -and ([datetime]$dt).Year -ge 2000) { ([datetime]$dt).ToString('o') }
}
function Read-TrimPolicy {
    $r = @{}
    try {
        $exe = Join-Path ([Environment]::SystemDirectory) 'fsutil.exe'
        $answer = @(& $exe behavior query DisableDeleteNotify 2>$null)
        if ($LASTEXITCODE -eq 0) {
            foreach ($line in $answer) {
                if ($line -match '(?i)\b(NTFS|ReFS)\b.*?\bDisableDeleteNotify\s*=\s*([01])(?:\s|$)') {
                    $r[$Matches[1].ToUpperInvariant()] = ($Matches[2] -eq '0')
                }
            }
        }
    } catch {}
    $r
}
function Load-VolumeProbe {
    if (-not ('Expc.VolumeProbe' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace Expc {
    public static class VolumeProbe {
        [StructLayout(LayoutKind.Sequential)]
        private struct Extent {
            public uint Disk;
            public long Offset;
            public long Length;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct FirstExtent {
            public uint Count;
            public Extent Extent;
        }
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr sa, uint open, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError=true)]
        private static extern bool DeviceIoControl(SafeFileHandle handle, uint code, byte[] input, uint inSize, byte[] output, uint outSize, out uint read, IntPtr overlapped);
        public static int CheckExtent(string volume, uint disk, long offset) {
            using (var h = CreateFile(volume, 0, 7, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
                if (h.IsInvalid) return -Marshal.GetLastWin32Error();
                var response = new byte[64];
                uint bytes;
                if (!DeviceIoControl(h, 0x00560000, null, 0, response, (uint)response.Length, out bytes, IntPtr.Zero))
                    return -Marshal.GetLastWin32Error();
                if (bytes < Marshal.SizeOf(typeof(FirstExtent))) return -13;
                if (BitConverter.ToUInt32(response, 0) != 1) return 0;
                var start = Marshal.OffsetOf(typeof(FirstExtent), "Extent").ToInt32();
                var diskOffset = Marshal.OffsetOf(typeof(Extent), "Offset").ToInt32();
                return BitConverter.ToUInt32(response, start) == disk &&
                    BitConverter.ToInt64(response, start + diskOffset) == offset ? 1 : 0;
            }
        }
        public static int ReadTrim(string volume) {
            using (var h = CreateFile(volume, 0, 7, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
                if (h.IsInvalid) return -Marshal.GetLastWin32Error();
                var query = new byte[12]; // StorageDeviceTrimProperty / PropertyStandardQuery
                query[0] = 8;
                var response = new byte[32];
                uint read;
                if (!DeviceIoControl(h, 0x002d1400, query, (uint)query.Length, response, (uint)response.Length, out read, IntPtr.Zero))
                    return -Marshal.GetLastWin32Error();
                if (read < 9 || BitConverter.ToUInt32(response, 0) < 9 ||
                    BitConverter.ToUInt32(response, 4) < 9 || BitConverter.ToUInt32(response, 4) > read ||
                    response[8] > 1) return -13;
                return response[8];
            }
        }
    }
}
'@
    }
}
function Read-VolumeTrim([string]$path) {
    if (-not (Volume-Path $path)) { return @{ reason='VOLUME_PATH_UNVERIFIED' } }
    try {
        Load-VolumeProbe
        $trim = [Expc.VolumeProbe]::ReadTrim($path.TrimEnd('\'))
        if ($trim -eq 0 -or $trim -eq 1) { return @{ supported=($trim -eq 1) } }
        @{ reason=('WIN32:' + (-$trim)) }
    } catch { @{ reason='TRIM_QUERY_UNAVAILABLE' } }
}
function Confirm-Extent([string]$path, $disk, $offset) {
    if (-not (Volume-Path $path)) { return 'VOLUME_GUID_UNVERIFIED' }
    try {
        Load-VolumeProbe
        $result = [Expc.VolumeProbe]::CheckExtent($path.TrimEnd('\'), [uint32]$disk, [int64]$offset)
        if ($result -eq 1) { return 'PARTITION_GUID' }
        if ($result -eq 0 -or $result -eq -234) { return 'EXTENTS_MULTIPLE_OR_CHANGED' }
        return ('EXTENT_QUERY_WIN32:' + (-$result))
    } catch { return 'EXTENTS_UNAVAILABLE' }
}
function Read-Settings {
    $s = @{}
    try {
        $job = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag'
        $s.schedule_enabled = [bool]$job.Settings.Enabled
        $s.schedule_state = [string]$job.State
        $s.schedule_triggers = [int]@($job.Triggers).Count
        $taskInfo = $job | Get-ScheduledTaskInfo
        $s.schedule_next = Format-Time $taskInfo.NextRunTime
        $s.schedule_last = Format-Time $taskInfo.LastRunTime
        $s.schedule_code = [long]$taskInfo.LastTaskResult
    } catch {}
    foreach ($sv in 'WSearch','SysMain') {
        try {
            $service = Get-CimInstance Win32_Service -Filter "Name='$sv'" -OperationTimeoutSec 5
            $s[$sv] = @{ state=[string]$service.State; start=[string]$service.StartMode }
        } catch {}
    }
    try {
        $p = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power'
        $s.hibernate = ((Get-ItemPropertyValue -LiteralPath $p -Name HibernateEnabled) -ne 0)
    } catch {}
    try {
        $s.pagefile_auto = [bool](Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 5).AutomaticManagedPagefile
        $s.pagefiles = @(
            Get-CimInstance Win32_PageFileUsage -OperationTimeoutSec 5 |
                ForEach-Object { [string]$_.Name + ' (' + $_.AllocatedBaseSize + ' MiB)' }
        )
    } catch {}
    try {
        $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore'
        if ((Get-ItemPropertyValue -LiteralPath $policy -Name DisableSR) -eq 1) { $s.protection_disabled_by_policy = $true }
    } catch {}
    try {
        $s.restore_points = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -OperationTimeoutSec 6).Count
    } catch {}
    $s
}
function Read-StorageSource([string]$name, [scriptblock]$command) {
    try {
        @{ rows=@(& $command | Where-Object { $null -ne $_ }); issue=$null }
    } catch {
        $cause = if ($_.Exception -is [UnauthorizedAccessException] -or $_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -like 'MI RESULT 2,*') { 'ACCESS_DENIED' } else { 'UNAVAILABLE' }
        @{ rows=@(); issue=("SOURCE:{0}:{1}" -f $name,$cause) }
    }
}
function Read-Inventory([bool]$readSettings) {
    # Keep the provider failures independent for display; maintenance still
    # requires a fresh Get-Disk/Get-Volume/partition GUID and extent check.
    $notes = @()
    $diskResult = Read-StorageSource 'GET_DISK' { Get-Disk -ErrorAction Stop }
    $volumeResult = Read-StorageSource 'GET_VOLUME' { Get-Volume -ErrorAction Stop }
    $partResult = Read-StorageSource 'GET_PARTITION' { Get-Partition -ErrorAction Stop }
    $mediaResult = Read-StorageSource 'GET_PHYSICAL_DISK' { Get-PhysicalDisk -ErrorAction Stop }
    foreach ($result in $diskResult, $volumeResult, $partResult, $mediaResult) {
        if ($result.issue) { $notes += $result.issue }
    }
    $disks = $diskResult.rows
    $volumes = $volumeResult.rows
    $partitions = $partResult.rows
    $physical = $mediaResult.rows
    if ($readSettings -and $mediaResult.issue) {
        $altMedia = Read-StorageSource 'MSFT_PHYSICAL_DISK' {
            Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk -OperationTimeoutSec 5 -ErrorAction Stop
        }
        $physical = $altMedia.rows
        if ($altMedia.issue) { $notes += $altMedia.issue } elseif ($physical.Count) { $notes += 'FALLBACK:MSFT_PHYSICAL_DISK' }
    }
    $boot = $null
    try { $boot = ((Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 5).LastBootUpTime).ToUniversalTime().ToString('o') } catch {}
    $trimPolicy = Read-TrimPolicy
    $diskRecords = @()
    $volumeRecords = @()
    $native = @{}
    foreach ($disk in ($disks | Sort-Object Number)) {
        if ($null -eq $disk.Number) { $notes += 'GET_DISK:INDEX_UNAVAILABLE'; continue }
        $key = Disk-Key $disk
        $medium = Disk-Medium $disk $physical
        $diskRecords += @{
            key=$key; index=[uint32]$disk.Number; model=(Text-Value $disk.FriendlyName)
            bus=(Storage-Bus $disk.BusType); media=$medium; firmware=(Text-Value $disk.FirmwareVersion); direct=(Direct-Disk $disk)
            size=[uint64]$disk.Size; health_state=[string]$disk.HealthStatus
            serial=(Text-Value $disk.SerialNumber)
        }
    }
    if ($readSettings -and -not $diskRecords.Count) {
        $altDisk = Read-StorageSource 'WIN32_DISK_DRIVE' {
            Get-CimInstance -ClassName Win32_DiskDrive -OperationTimeoutSec 5 -ErrorAction Stop
        }
        if ($altDisk.issue) { $notes += $altDisk.issue }
        foreach ($disk in ($altDisk.rows | Sort-Object Index)) {
            if ($null -eq $disk.Index) { continue }
            $serial = Text-Value $disk.SerialNumber
            $matches = @($physical | Where-Object {
                $serial -and (Text-Value $_.SerialNumber) -eq $serial -and
                    (!$disk.Size -or !$_.Size -or [uint64]$disk.Size -eq [uint64]$_.Size)
            })
            $matched = if ($matches.Count -eq 1) { $matches[0] }
            $bus = if ($matched) { Storage-Bus $matched.BusType } else { Storage-Bus $disk.InterfaceType }
            $media = if ($bus -eq 'NVMe') { 'SSD' } elseif ($matched) { Media-Name $matched.MediaType } else { 'Unknown' }
            $diskRecords += @{
                key=$null; index=[uint32]$disk.Index; model=(Text-Value $disk.Model)
                bus=$bus; media=$media; firmware=(Text-Value $disk.FirmwareRevision); direct=$false; size=[uint64]$disk.Size
                health_state='Unknown'; serial=$serial
            }
        }
        if ($diskRecords.Count) { $notes += 'FALLBACK:WIN32_DISK_DRIVE' }
    }
    foreach ($v in ($volumes | Where-Object { [string]$_.DriveType -eq 'Fixed' -or $_.DriveLetter })) {
        $path = Volume-Path $v.Path
        $r = @{
            key=$null; disk_key=$null; disk_index=$null; offset=$null; letter=(Text-Value $v.DriveLetter)
            fs=(Text-Value $v.FileSystem); size=$v.Size; free=$v.SizeRemaining; ready=$false
            mapping='VOLUME_GUID_UNVERIFIED'; trim=@{ reason='TRIM_NOT_PROBED' }
        }
        if ($path) {
            $r.key = Id-Hash $path
            $links = @($partitions | Where-Object { $_.AccessPaths -contains $path })
            if ($links.Count -eq 1 -and @($volumes | Where-Object Path -eq $path).Count -eq 1) {
                $p = $links[0]
                $owners = @($diskRecords | Where-Object index -eq $p.DiskNumber)
                if ($owners.Count -eq 1) {
                    $d = $owners[0]
                    $r.disk_index = $d.index
                    $r.offset = [uint64]$p.Offset
                    if ($p.PartitionNumber -gt 0) { $r.partition_number = [uint32]$p.PartitionNumber }
                    $r.purpose = switch (([string]$p.GptType).Trim('{}').ToLowerInvariant()) {
                        'c12a7328-f81f-11d2-ba4b-00a0c93ec93b' {'EFI'}
                        'de94bba4-06d1-4d40-a16a-bfd50179d6ac' {'RECOVERY'}
                        'e3c9e316-0b5c-4db8-817d-f92df00215ae' {'MSR'}
                        default { if ($p.IsSystem) {'SYSTEM'} else {''} }
                    }
                    $r.mapping = Confirm-Extent $path $d.index $p.Offset
                    if ($r.mapping -eq 'PARTITION_GUID' -and $d.key -and
                        @($diskRecords | Where-Object key -eq $d.key).Count -eq 1) {
                        $r.disk_key = $d.key
                        $native[$r.key] = $v
                    }
                    $r.ready = ($r.mapping -eq 'PARTITION_GUID') -and (Volume-Ready $v $p)
                    # Device property on this volume. Global policy is independent.
                    if ($d.direct -and $d.media -eq 'SSD' -and $r.ready) {
                        $r.trim = Read-VolumeTrim $path
                    }
                } else { $r.mapping = 'DISK_UNVERIFIED' }
            } else { $r.mapping = 'PARTITION_UNVERIFIED' }
        }
        $volumeRecords += $r
    }
    $settings = @{}
    if ($readSettings) { $settings = Read-Settings }
    $snapshot = @{
        at=(Get-Date).ToString('o'); disks=@($diskRecords); volumes=@($volumeRecords)
        trim_policy=$trimPolicy; settings=$settings; warnings=@($notes); boot=$boot
    }
    @{ snapshot=$snapshot; native=$native; disks=$disks }
}
function Finish-Job($status, $code, $reason) {
    Send-Record 'WD_OPT_RESULT' @{ status=$status; code=$code; detail=$reason }
}
function Provider-Error($err) {
    $code = [long]$err.Exception.HResult
    if ($err.Exception -is [Microsoft.Management.Infrastructure.CimException]) {
        $code = [long]$err.Exception.NativeErrorCode
    }
    @{ code=$code; detail=([string]$err.Exception.Message) }
}
function Send-JobProgress($job) {
    foreach ($child in @($job.ChildJobs) + @($job)) {
        foreach ($r in @($child.Progress | Select-Object -Last 1)) {
            if ($null -ne $r -and $r.PercentComplete -in (0..100)) {
                Send-Record 'WD_OPT_PROGRESS' @{ percent=[uint32]$r.PercentComplete }
                return
            }
        }
    }
}
function Test-Administrator {
    $token = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    $token.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Optimize-RequestedVolume($req) {
    if ($req.action -cnotin @('ReTrim','Analyze','Defrag') -or
        $req.disk_key -cnotmatch '^[0-9a-f]{64}$' -or $req.volume_key -cnotmatch '^[0-9a-f]{64}$') {
        Finish-Job 'Blocked' 87 'INVALID_PLAN'
        return
    }
    if (-not (Test-Administrator)) {
        Finish-Job 'Blocked' 5 'ADMIN_REQUIRED'
        return
    }
    $mutex = [Threading.Mutex]::new($false, ('Global\EXPC.WinDiag.StorageOptimization.' + $req.disk_key))
    $owned = $false
    $dispatched = $false
    $marker = Join-Path $req.state_dir ($req.disk_key + '.pending')
    try {
        try { $owned = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
        if (-not $owned) { Finish-Job 'Blocked' $null 'DISK_BUSY'; return }
        $fresh = Read-Inventory $false
        $s = $fresh.snapshot
        $disk = @($s.disks | Where-Object key -ceq $req.disk_key)
        $v = @($s.volumes | Where-Object { $_.key -ceq $req.volume_key -and $_.disk_key -ceq $req.disk_key })
        if ($disk.Count -ne 1 -or $v.Count -ne 1 -or $v[0].offset -ne $req.offset -or
            $v[0].letter -cne $req.letter -or $v[0].fs -ine $req.fs -or
            $disk[0].media -cne $req.media -or $disk[0].bus -cne $req.bus) {
            Finish-Job 'Blocked' $null 'TARGET_CHANGED'
            return
        }
        $candidate = $v[0]
        if (-not $disk[0].direct -or -not $candidate.ready -or -not $s.boot -or
            $disk[0].health_state -ne 'Healthy' -or
            ($req.action -eq 'ReTrim' -and ($req.media -ne 'SSD' -or $candidate.trim.supported -ne $true -or $s.trim_policy[$candidate.fs.ToUpperInvariant()] -ne $true)) -or
            ($req.action -in @('Analyze','Defrag') -and ($req.media -ne 'HDD' -or $candidate.fs -ine 'NTFS'))) {
            Finish-Job 'Blocked' $null 'SUPPORT_OR_ACCESS_CHANGED'
            return
        }
        $nativeVolume = $fresh.native[$req.volume_key]
        $nativeDisk = @($fresh.disks | Where-Object Number -eq $disk[0].index)[0]
        if (@(Get-StorageJob -Disk $nativeDisk).Count -ne 0 -or @(Get-StorageJob -Volume $nativeVolume).Count -ne 0) {
            Finish-Job 'Blocked' $null 'DISK_BUSY'
            return
        }
        if ([IO.File]::Exists($marker)) {
            $markerBoot = [IO.File]::ReadAllText($marker)
            if ($markerBoot -eq $s.boot -or $markerBoot -notmatch '^\d{4}-\d{2}-\d{2}T[\d:.]+Z$') {
                Finish-Job 'Blocked' $null 'PREVIOUS_STOP_UNVERIFIED'
                return
            }
            [IO.File]::Delete($marker)
        }
        if ([IO.File]::Exists($req.cancel_path)) { Finish-Job 'Cancelled' $null 'CANCELLED_BEFORE_START'; return }
        $markerTemp = $marker + '.write.' + [Guid]::NewGuid().ToString('N')
        $file = [IO.File]::Open($markerTemp, [IO.FileMode]::CreateNew)
        try {
            $bytes = [Text.Encoding]::ASCII.GetBytes($s.boot)
            $file.Write($bytes, 0, $bytes.Length)
            $file.Flush($true)
        } finally { $file.Dispose() }
        [IO.File]::Move($markerTemp, $marker)
        if ([IO.File]::Exists($req.cancel_path)) {
            [IO.File]::Delete($marker)
            Finish-Job 'Cancelled' $null 'CANCELLED_BEFORE_START'
            return
        }
        Send-Record 'WD_OPT_BEFORE' @{ at=$s.at; volume=$candidate; policy=$s.trim_policy[$candidate.fs.ToUpperInvariant()] }
        $params = @{ InputObject=$nativeVolume; AsJob=$true; Confirm=$false; Verbose=$true }
        $params[$req.action] = $true
        $dispatched = $true
        Send-Record 'WD_OPT_STARTED' @{ at=(Get-Date).ToString('o') }
        $job = Optimize-Volume @params
        if ($job -isnot [Management.Automation.Job]) { throw 'Windows did not return an optimization job.' }
        $abort = $false
        while ($job.State -in @('NotStarted','Running','Stopping')) {
            Send-JobProgress $job
            if (-not $abort -and [IO.File]::Exists($req.cancel_path)) {
                $abort = $true
                Stop-Job -Job $job -ErrorAction SilentlyContinue
            }
            Start-Sleep -Milliseconds 400
        }
        Send-JobProgress $job
        $details = @(
            foreach ($child in @($job.ChildJobs) + @($job)) {
                foreach ($message in @($child.Verbose) + @($child.Warning)) {
                    if ($null -ne $message) { [string]$message.Message }
                }
            }
        )
        foreach ($message in ($details | Select-Object -Unique -First 80)) {
            Send-Record 'WD_OPT_DETAIL' $message
        }
        $jobErrors = @()
        $null = Receive-Job -Job $job -ErrorAction SilentlyContinue -ErrorVariable jobErrors -Verbose:$false -WarningAction SilentlyContinue
        if ($job.State -eq 'Completed' -and $jobErrors.Count -eq 0) {
            [IO.File]::Delete($marker)
            Finish-Job 'Completed' 0 'WINDOWS_JOB_COMPLETED'
        } elseif ($abort -or $job.State -eq 'Stopped') {
            # Stop-Job acknowledges the local job, not necessarily the storage service.
            Finish-Job 'StopUnverified' $null 'WINDOWS_JOB_STOP_UNVERIFIED'
        } elseif ($job.State -eq 'Failed' -or $jobErrors.Count -gt 0) {
            $err = $jobErrors | Select-Object -First 1
            if ($err) {
                $failure = Provider-Error $err
                Finish-Job 'Failed' $failure.code $failure.detail
            } else { Finish-Job 'Failed' $null ('WINDOWS_JOB_' + $job.State) }
            # Keep the marker on ambiguous provider failure.
        } else { Finish-Job 'StopUnverified' $null ('WINDOWS_JOB_' + $job.State) }
    } catch {
        $failure = Provider-Error $_
        if ($dispatched) { Finish-Job 'StopUnverified' $failure.code $failure.detail }
        else { Finish-Job 'Blocked' $failure.code $failure.detail }
    } finally {
        if ($owned) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
function Read-WriteActivity($req) {
    if ($req.disk_key -cnotmatch '^[0-9a-f]{64}$' -or [int]$req.seconds -notin @(60,300,900,1800)) {
        Send-Record 'WD_LIVE_END' 'INVALID_MONITOR_REQUEST'
        return
    }
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $max=[long]$req.seconds * 1000
    do {
        $disk=Get-Disk -Number ([uint32]$req.disk_index) -ErrorAction Stop
        if ((Disk-Key $disk) -cne $req.disk_key) {
            Send-Record 'WD_LIVE_END' 'TARGET_CHANGED'
            return
        }
        $counter=$null
        $volumeCounter=$null
        $processes=@()
        try {
            $name='^'+([string]$disk.Number)+'(?:\s|$)'
            $rows=@(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -Property Name,DiskWriteBytesPersec -OperationTimeoutSec 5 |
                Where-Object Name -match $name)
            if ($rows.Count -eq 1 -and $null -ne $rows[0].DiskWriteBytesPersec) {
                $counter=[uint64]$rows[0].DiskWriteBytesPersec
            }
        } catch {}
        if ([string]$req.letter -cmatch '^[A-Z]$' -and $req.volume_key -cmatch '^[a-f0-9]{64}$' -and $null -ne $req.offset) {
            try {
                $p=Get-Partition -DriveLetter $req.letter
                $guid=@($p.AccessPaths|Where-Object {Volume-Path $_})
                if ($p.DiskNumber -eq $disk.Number -and $p.Offset -eq $req.offset -and
                    $guid.Count -eq 1 -and (Id-Hash $guid[0]) -ceq $req.volume_key) {
                    $literal=$req.letter+':'
                    $rows=@(Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk -Property Name,DiskWriteBytesPersec -Filter "Name='$literal'" -OperationTimeoutSec 5)
                    if ($rows.Count -eq 1 -and $null -ne $rows[0].DiskWriteBytesPersec) {
                        $volumeCounter=[uint64]$rows[0].DiskWriteBytesPersec
                    }
                }
            } catch {}
        }
        try {
            $processes=@(Get-CimInstance Win32_PerfRawData_PerfProc_Process -Property Name,IDProcess,ElapsedTime,IOWriteBytesPersec -OperationTimeoutSec 5 |
                Where-Object { $_.IDProcess -gt 0 -and $_.ElapsedTime -gt 0 -and $null -ne $_.IOWriteBytesPersec } |
                Select-Object -First 4096 | ForEach-Object {
                    @{pid=[uint32]$_.IDProcess;created=[uint64]$_.ElapsedTime;name=[string]$_.Name;bytes=[uint64]$_.IOWriteBytesPersec}
                })
        } catch {}
        Send-Record 'WD_LIVE_FRAME' @{ millis=$clock.ElapsedMilliseconds;disk=$counter;volume=$volumeCounter;processes=$processes }
        if($clock.ElapsedMilliseconds -lt $max){ Start-Sleep -Milliseconds ([int][Math]::Min(2200,$max-$clock.ElapsedMilliseconds)) }
    } while($clock.ElapsedMilliseconds -lt $max)
    Send-Record 'WD_LIVE_END' 'COMPLETED'
}
try {
    if ($wdRequest.mode -ceq 'observe') { Read-WriteActivity $wdRequest }
    elseif ($wdRequest.mode -ceq 'execute') {
        Optimize-RequestedVolume $wdRequest
    } elseif ($wdRequest.mode -ceq 'inventory') {
        Send-Record 'WD_OPT_INVENTORY' (Read-Inventory $true).snapshot
    } else { throw 'Unsupported local storage request.' }
} catch {
    $failure = Provider-Error $_
    Send-Record 'WD_OPT_ERROR' $failure
    exit 1
}
