# Source discovery and stabilizing checks for the typed Repair Center worker.
# This module declares functions only; dispatch and authorization live in RepairCenter.ps1.
function Test-RepairStopRequested {
    $Evidence -and (Test-Path -LiteralPath (Join-Path $Evidence 'cancel-requested.txt') -PathType Leaf)
}

function Get-RepairLocalPath([string]$Path) {
    if ($Path -notmatch '^[a-zA-Z]:[\\/][^:"<>|?*\x00-\x1f]*$') {
        throw 'Expected a full path on a local drive. / Укажи полный путь на локальном диске.'
    }
    [IO.Path]::GetFullPath($Path)
}

function Test-RepairSourceAttributes($Item) {
    # Offline, reparse, recall-on-open and recall-on-data-access objects are not local media.
    return (([int]$Item.Attributes -band 0x00441400) -eq 0)
}

function Quote-RepairNativeToken([string]$Token) {
    # .NET Framework ProcessStartInfo uses an argument string. Quote the entire
    # native token and double a trailing backslash before the closing quote.
    if ($Token -match '["\x00-\x1f]') { throw 'Invalid native argument. / Недопустимый аргумент.' }
    return ('"' + ($Token -replace '(\\+)$', '$1$1') + '"')
}

function Initialize-RepairIsoLease {
    if ('WinDiagRepairIsoLease' -as [type]) { return }
    Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public sealed class WinDiagRepairIsoLease : IDisposable {
    [StructLayout(LayoutKind.Sequential)]
    private struct StorageType { public uint DeviceId; public Guid VendorId; }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttachParameters { public uint Version; public uint Reserved; }

    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint OpenVirtualDisk(ref StorageType type, string path,
        uint access, uint flags, IntPtr parameters, out IntPtr handle);
    [DllImport("virtdisk.dll", ExactSpelling = true)]
    private static extern uint AttachVirtualDisk(SafeFileHandle handle, IntPtr security,
        uint flags, uint providerFlags, ref AttachParameters parameters, IntPtr overlapped);
    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetVirtualDiskPhysicalPath(SafeFileHandle handle,
        ref uint bufferSizeBytes, StringBuilder path);

    private readonly SafeFileHandle handle;
    private WinDiagRepairIsoLease(SafeFileHandle handle) { this.handle = handle; }

    public static WinDiagRepairIsoLease OpenReadOnly(string path) {
        var storageType = new StorageType {
            DeviceId = 1,
            VendorId = new Guid("ec984aec-a0f9-47e9-901f-71415a66345b")
        };
        IntPtr rawHandle;
        const uint AttachReadOnlyAndGetInfo = 0x00010000u | 0x00080000u;
        uint error = OpenVirtualDisk(ref storageType, path, AttachReadOnlyAndGetInfo, 0, IntPtr.Zero, out rawHandle);
        if (error != 0) throw new Win32Exception((int)error);
        var safeHandle = new SafeFileHandle(rawHandle, true);
        try {
            var parameters = new AttachParameters { Version = 1 };
            // READ_ONLY. Deliberately omit PERMANENT_LIFETIME.
            error = AttachVirtualDisk(safeHandle, IntPtr.Zero, 1, 0, ref parameters, IntPtr.Zero);
            if (error != 0) throw new Win32Exception((int)error);
            return new WinDiagRepairIsoLease(safeHandle);
        } catch {
            safeHandle.Dispose();
            throw;
        }
    }

    public string DevicePath {
        get {
            var path = new StringBuilder(1024);
            uint bytes = (uint)path.Capacity * 2;
            uint error = GetVirtualDiskPhysicalPath(handle, ref bytes, path);
            if (error != 0) throw new Win32Exception((int)error);
            return path.ToString();
        }
    }
    public void Dispose() { handle.Dispose(); }
}
"@ -ErrorAction Stop
}

function Open-RepairIso([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or $item.Extension -ine '.iso' -or !(Test-RepairSourceAttributes $item)) {
        throw 'Unavailable or unsupported ISO. / ISO недоступен или не поддерживается.'
    }
    $attached = Get-DiskImage -ImagePath $item.FullName -ErrorAction Stop
    $ownership = 'PREEXISTING'
    $lease = $null
    try {
        if ($attached.Attached) {
            $device = $attached.DevicePath
        } else {
            Initialize-RepairIsoLease
            try {
                $lease = [WinDiagRepairIsoLease]::OpenReadOnly($item.FullName)
                $device = $lease.DevicePath
                $ownership = 'HANDLE_OWNED'
            } catch {
                if ($lease) { throw }
                # Another program may have attached it after our first query.
                $attached = Get-DiskImage -ImagePath $item.FullName -ErrorAction Stop
                if (!$attached.Attached) { throw }
                $device = $attached.DevicePath
            }
        }
        if (!$device) { throw 'ISO device identity unavailable. / Устройство ISO не определено.' }
        for ($attempt = 0; $attempt -lt 15; $attempt++) {
            $volumes = @(Get-DiskImage -DevicePath $device -ErrorAction Stop |
                Get-Volume -ErrorAction SilentlyContinue |
                Where-Object { [string]$_.DriveLetter -match '^[a-zA-Z]$' })
            if ($volumes.Count -eq 1) {
                return @{Root=('{0}:\' -f $volumes[0].DriveLetter); Lease=$lease; Ownership=$ownership; Device=$device}
            }
            if ($volumes.Count -gt 1) { break }
            Start-Sleep -Milliseconds 200
        }
        throw 'ISO volume is not uniquely accessible. / Том ISO не определён однозначно.'
    } catch {
        if ($lease) { $lease.Dispose() }
        throw
    }
}

function Add-RepairSourceCandidate($Candidates, [string]$Root, [string]$Path, [string]$Kind) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (!$item -or !(Test-RepairSourceAttributes $item)) { return }
    if ($item.PSIsContainer -ne ($Kind -eq 'WINDOWS_DIRECTORY')) { return }
    $relative = if ($Root) {
        $prefix = $Root.TrimEnd('\') + '\'
        if (!$item.FullName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return }
        $item.FullName.Substring($prefix.Length)
    } else { $item.Name }
    if (!$Candidates.Contains($relative)) {
        $Candidates.Add($relative, [pscustomobject]@{Path=$relative; FullPath=$item.FullName; Kind=$Kind; Bytes=$item.Length})
    }
}

function Find-RepairSourceCandidates([string]$Root, [bool]$Iso) {
    $candidates = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in @('sources\install.wim','sources\install.esd','sources\install.swm','install.wim','install.esd','install.swm')) {
        $kind = [IO.Path]::GetExtension($name).TrimStart('.').ToUpperInvariant()
        $parent = Get-Item -LiteralPath (Split-Path -Parent (Join-Path $Root $name)) -Force -ErrorAction SilentlyContinue
        if ($parent -and (Test-RepairSourceAttributes $parent)) {
            Add-RepairSourceCandidate $candidates $Root (Join-Path $Root $name) $kind
        }
    }
    if ($Iso) { return @{Items=@($candidates.Values); SearchCoverage='STANDARD_PATHS'; Skipped=0} }
    foreach ($name in @('Windows','Windows\WinSxS','WinSxS')) {
        $part = Join-Path $Root $name
        $parent = Get-Item -LiteralPath (Split-Path -Parent $part) -Force -ErrorAction SilentlyContinue
        if ($parent -and (Test-RepairSourceAttributes $parent)) {
            Add-RepairSourceCandidate $candidates $Root $part 'WINDOWS_DIRECTORY'
        }
    }
    if ((Split-Path -Leaf $Root.TrimEnd('\')) -in @('Windows','WinSxS')) {
        Add-RepairSourceCandidate $candidates '' $Root 'WINDOWS_DIRECTORY'
    }
    # A bounded search within the explicit folder only. Never traverse linked or recalled directories.
    $queue = [Collections.Generic.Stack[string]]::new()
    $queue.Push($Root)
    $visited = 0
    $skipped = 0
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($queue.Count -and $visited -lt 20000 -and $timer.Elapsed.TotalSeconds -lt 15 -and $candidates.Count -lt 32) {
        $dir = $queue.Pop()
        try {
            foreach ($entry in Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) {
                $visited++
                if (!(Test-RepairSourceAttributes $entry)) { $skipped++; continue }
                if ($entry.PSIsContainer) {
                    if ($queue.Count -lt 20000) { $queue.Push($entry.FullName) } else { $skipped++ }
                } elseif ($entry.Name -in @('install.wim','install.esd','install.swm')) {
                    Add-RepairSourceCandidate $candidates $Root $entry.FullName $entry.Extension.TrimStart('.').ToUpperInvariant()
                }
                if ($visited -ge 20000 -or $candidates.Count -ge 32 -or $timer.Elapsed.TotalSeconds -ge 15) { $skipped++; break }
            }
        } catch { $skipped++ }
    }
    @{Items=@($candidates.Values); SearchCoverage=if($queue.Count -or $skipped){'PARTIAL'}else{'COMPLETE'}; Skipped=($skipped+$queue.Count)}
}

function Get-RepairOperatingSystem {
    $os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15 -ErrorAction Stop
    $current = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    $version = [version]$os.Version
    $revision = $null
    if ($null -ne $current.UBR) { $revision = [int]$current.UBR }
    $nativeArchitecture = if($env:PROCESSOR_ARCHITEW6432){$env:PROCESSOR_ARCHITEW6432}else{$env:PROCESSOR_ARCHITECTURE}
    $architecture = switch ([string]$nativeArchitecture) {
        'AMD64' { 'x64' }
        'ARM64' { 'arm64' }
        'x86' { 'x86' }
        default { '' }
    }
    [pscustomobject]@{
        Version=([string]$version); Build=$version.Build; Revision=$revision; Edition=[string]$current.EditionID
        Architecture=$architecture; Languages=@($os.MUILanguages | Where-Object { $_ }); Drive=[string]$os.SystemDrive
    }
}

function Compare-RepairImage($System, $Image, $Candidate) {
    $arch = switch -Regex ([string]$Image.Architecture) {
        '^(9|x64|amd64)$' { 'x64'; break }
        '^(12|arm64)$' { 'arm64'; break }
        '^(0|x86)$' { 'x86'; break }
        default { '' }
    }
    $version = $null
    $target = $null
    try { $version = [version]$Image.Version; $target = [version]$System.Version } catch {}
    $lang = @($Image.Languages | ForEach-Object { [string]$_ } | Where-Object { $_ })
    $langTargets = @($System.Languages | Where-Object { $_ })
    $edition = [string]$Image.EditionId
    $versionStatus = if(!$target -or !$version -or $target.Build -lt 0 -or $version.Build -lt 0){'UNKNOWN'}elseif(
        ($version.Major -ne $target.Major) -or ($version.Minor -ne $target.Minor) -or ($version.Build -ne $target.Build)
    ){'MISMATCH'}else{'MATCH'}
    $revisionStatus = if(!$version -or $version.Revision -lt 0 -or $null -eq $System.Revision){'UNKNOWN'}elseif(
        $version.Revision -lt $System.Revision
    ){'OLDER'}else{'MATCH'}
    $editionStatus = if(!$edition -or !$System.Edition){'UNKNOWN'}elseif($edition -ieq $System.Edition){'MATCH'}else{'MISMATCH'}
    $archStatus = if(!$arch -or !$System.Architecture){'UNKNOWN'}elseif($arch -eq $System.Architecture){'MATCH'}else{'MISMATCH'}
    $langStatus = if(!$lang.Count -or !$langTargets.Count){'UNKNOWN'}elseif(@($langTargets | Where-Object { $_ -notin $lang }).Count){'MISMATCH'}else{'MATCH'}
    $status = if ('MISMATCH' -in @($versionStatus,$editionStatus,$archStatus,$langStatus)) {'INCOMPATIBLE'} elseif (
        'UNKNOWN' -in @($versionStatus,$editionStatus,$archStatus,$langStatus)
    ) {'UNKNOWN'} elseif ($revisionStatus -ne 'MATCH') {'POSSIBLY_COMPATIBLE'} else {'COMPATIBLE'}
    $revision = if($version -and $version.Revision -ge 0){$version.Revision}else{$null}
    [pscustomobject]@{
        Index=$Image.ImageIndex; Candidate=$Candidate.Path; Kind=$Candidate.Kind
        Edition=$edition; Name=[string]$Image.ImageName; Version=[string]$Image.Version; Build=if($version){$version.Build}else{$null}
        Revision=$revision; Architecture=$arch; Languages=$lang; Status=$status
        ImageSize=$Image.ImageSize
        Comparison=@(
            @{Parameter='Version';Current=$System.Version;Source=[string]$Image.Version;Status=$versionStatus}
            @{Parameter='Build';Current=$System.Build;Source=if($version){$version.Build}else{$null};Status=$versionStatus}
            @{Parameter='Revision';Current=$System.Revision;Source=$revision;Status=$revisionStatus}
            @{Parameter='Edition';Current=$System.Edition;Source=$edition;Status=$editionStatus}
            @{Parameter='Architecture';Current=$System.Architecture;Source=$arch;Status=$archStatus}
            @{Parameter='Languages';Current=($langTargets -join ', ');Source=($lang -join ', ');Status=$langStatus}
            @{Parameter='Index';Current=$null;Source=$Image.ImageIndex;Status='OBSERVED'}
            @{Parameter='Source';Current=$null;Source=$Candidate.Kind;Status='OBSERVED'}
            @{Parameter='ComponentAvailability';Current=$null;Source=$null;Status='NOT_TESTED'}
        )
    }
}

function Assert-RepairPlainPath([string]$Path) {
    $at = Get-RepairLocalPath $Path
    while ($at) {
        $item = Get-Item -LiteralPath $at -Force -ErrorAction Stop
        if (!(Test-RepairSourceAttributes $item)) { throw 'SOURCE_NOT_LOCAL' }
        $at = [IO.Path]::GetDirectoryName($at)
    }
}

function Read-RepairSplitHeader([IO.Stream]$File) {
    if ($File.Length -lt 208) { throw 'SWM_HEADER_INVALID' }
    $bytes = New-Object byte[] 48
    if ($File.Read($bytes, 0, $bytes.Length) -ne $bytes.Length -or
        [Text.Encoding]::ASCII.GetString($bytes,0,8) -cne ("MSWIM"+[char]0+[char]0+[char]0) -or
        [BitConverter]::ToUInt32($bytes,8) -lt 148) { throw 'SWM_HEADER_INVALID' }
    $id = [Guid]::new([byte[]]$bytes[24..39])
    $part = [BitConverter]::ToUInt16($bytes,40)
    $count = [BitConverter]::ToUInt16($bytes,42)
    if ($id -eq [Guid]::Empty -or !$part -or $count -lt 2 -or $count -gt 64 -or $part -gt $count) { throw 'SWM_HEADER_INVALID' }
    @{Id=$id; Part=$part; Count=$count}
}

function Open-RepairSplitSet([string]$Path) {
    Assert-RepairPlainPath $Path
    $parent = [IO.Path]::GetDirectoryName($Path)
    $stem = [IO.Path]::GetFileNameWithoutExtension($Path)
    if (!$stem -or $stem -match '[0-9]$') { throw 'SWM_FIRST_PART_REQUIRED' }
    $handles = [Collections.Generic.List[IO.FileStream]]::new()
    try {
        $first = [IO.File]::Open($Path,'Open','Read','Read')
        $handles.Add($first)
        $header = Read-RepairSplitHeader $first
        if ($header.Part -ne 1) { throw 'SWM_FIRST_PART_REQUIRED' }
        $matches = @(Get-ChildItem -LiteralPath $parent -Filter ($stem+'*.swm') -Force -ErrorAction Stop | Select-Object -First 65)
        if ($matches.Count -ne $header.Count) { throw 'SWM_PARTS_INCOMPLETE' }
        $bytes = $first.Length
        for ($i=2; $i -le $header.Count; $i++) {
            $name = $stem+[string]$i+'.swm'
            $item = @($matches | Where-Object Name -IEQ $name)
            if ($item.Count -ne 1 -or $item[0].PSIsContainer -or !(Test-RepairSourceAttributes $item[0])) { throw 'SWM_PARTS_INCOMPLETE' }
            $handle=[IO.File]::Open($item[0].FullName,'Open','Read','Read')
            $handles.Add($handle)
            $next=Read-RepairSplitHeader $handle
            if ($next.Part -ne $i -or $next.Count -ne $header.Count -or $next.Id -ne $header.Id) { throw 'SWM_PARTS_MISMATCH' }
            $bytes += $handle.Length
        }
        @{Handles=$handles; Pattern=(Join-Path $parent ($stem+'*.swm')); Count=$header.Count; Bytes=$bytes; Id=$header.Id}
    } catch {
        foreach ($handle in $handles) { $handle.Dispose() }
        throw
    }
}

function Confirm-RepairSplitExport {
    $help = Native 'dism.exe' @('/English','/Export-Image','/?') $null 'SOURCE_PREPARE'
    $help.ExitCode -eq 0 -and ([string]$help.Output -match '(?i)/SWMFile\s*:')
}

function Invoke-RepairSource($Request, [scriptblock]$Use) {
    if (!$Request -or $Request.Kind -notin @('ISO','WIM_ESD','FOLDER','WINDOWS_UPDATE')) {
        throw 'Unknown repair source. / Неизвестный вид источника.'
    }
    $lease = $null
    $discovery = $null
    $ownership = 'NONE'
    try {
        $system = Get-RepairOperatingSystem
        if ($Request.Kind -eq 'WINDOWS_UPDATE') {
            $info = @{Kind=$Request.Kind; System=$system; Candidates=@(); Images=@(); Selected=$null; Reason='WINDOWS_UPDATE'; SearchCoverage='NOT_NEEDED'}
            return (& $Use $info $null)
        }
        $path = Get-RepairLocalPath ([string]$Request.Path)
        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if (!(Test-RepairSourceAttributes $item)) { throw 'Source is a link or offline file. / Источник является ссылкой или недоступен локально.' }
        switch ($Request.Kind) {
            'ISO' {
                $media = Open-RepairIso $path
                $lease = $media.Lease
                $ownership = $media.Ownership
                $discovery = Find-RepairSourceCandidates $media.Root $true
            }
            'FOLDER' {
                if (!$item.PSIsContainer) { throw 'Expected a folder. / Выбери папку.' }
                $discovery = Find-RepairSourceCandidates $path $false
            }
            'WIM_ESD' {
                $kind = $item.Extension.TrimStart('.').ToUpperInvariant()
                if ($item.PSIsContainer -or $kind -notin @('WIM','ESD','SWM')) {
                    throw 'Expected WIM or ESD. / Выбери файл WIM или ESD.'
                }
                $discovery = @{Items=@([pscustomobject]@{Path=$item.Name; FullPath=$item.FullName; Kind=$kind; Bytes=$item.Length}); SearchCoverage='EXPLICIT_FILE'; Skipped=0}
            }
        }
        $candidates = @($discovery.Items)
        $images = [Collections.Generic.List[object]]::new()
        $candidateView = [Collections.Generic.List[object]]::new()
        foreach ($candidate in $candidates) {
            $entry = [pscustomobject]@{Path=$candidate.Path; Kind=$candidate.Kind; Bytes=$candidate.Bytes; Status='OBSERVED'; Reason=''}
            $candidateView.Add($entry)
            if ($candidate.Kind -eq 'WINDOWS_DIRECTORY') { $entry.Status='UNKNOWN'; $entry.Reason='FOLDER_METADATA_UNVERIFIED'; continue }
            if ($Request.Candidate -and $candidate.Path -ine [string]$Request.Candidate) { continue }
            try {
                if ($candidate.Kind -eq 'SWM') {
                    $parts = Open-RepairSplitSet $candidate.FullPath
                    try {
                        if (!(Confirm-RepairSplitExport)) {
                            $entry.Status='UNSUPPORTED'
                            $entry.Reason='SWM_EXPORT_UNAVAILABLE'
                            continue
                        }
                        $entry.Status='PREPARATION_REQUIRED'
                        $entry.Reason='SWM_CONVERT_TO_WIM'
                    } finally { foreach ($handle in $parts.Handles) { $handle.Dispose() } }
                }
                $indexes = @(Get-WindowsImage -ImagePath $candidate.FullPath -ErrorAction Stop)
                if (!$indexes.Count) { throw 'No image indexes' }
                foreach ($index in $indexes) {
                    if ($images.Count -ge 128) { $entry.Status='PARTIAL'; $entry.Reason='INDEX_LIMIT'; break }
                    if (!$index.ImageIndex -or ($Request.Index -and [double]$Request.Index -ne [double]$index.ImageIndex)) { continue }
                    $detail = Get-WindowsImage -ImagePath $candidate.FullPath -Index $index.ImageIndex -ErrorAction Stop
                    $images.Add((Compare-RepairImage $system $detail $candidate))
                }
            } catch {
                $entry.Status='UNKNOWN'; $entry.Reason=$_.Exception.Message
            }
        }
        $matching = @($images.ToArray() | Where-Object { $_.Status -eq 'COMPATIBLE' })
        $uncertain = @($candidateView.ToArray() | Where-Object { $_.Kind -in @('WIM','ESD','SWM') -and $_.Status -in @('PARTIAL','UNKNOWN') }).Count
        $unsearched = ($discovery.SearchCoverage -eq 'PARTIAL' -and !$Request.Candidate)
        $selected = $null
        $selectedCandidate = $null
        $reason = 'NO_COMPATIBLE_INDEX'
        if ($matching.Count -gt 1) { $reason='CHOOSE_IMAGE_INDEX' }
        elseif ($uncertain -or $unsearched) { $reason='SOURCE_COVERAGE_PARTIAL' }
        elseif ($matching.Count -eq 1) {
            $selected = $matching[0]
            $selectedCandidate = $candidates | Where-Object { $_.Path -ieq $selected.Candidate } | Select-Object -First 1
            $reason = 'METADATA_MATCH'
        }
        if (!$candidates.Count) { $reason='SOURCE_NOT_FOUND' }
        elseif (!$images.Count -and $candidateView.Count -eq 1 -and $candidateView[0].Reason) { $reason=$candidateView[0].Reason }
        $info = @{
            Kind=$Request.Kind; Path=$path; System=$system; Candidates=@($candidateView.ToArray())
            Images=@($images.ToArray()); Selected=$selected; Reason=$reason; SearchCoverage=$discovery.SearchCoverage
            Skipped=$discovery.Skipped; Mount=$ownership
        }
        return (& $Use $info $selectedCandidate)
    } finally {
        if ($lease) { $lease.Dispose() }
    }
}

function Test-RepairHealthy($Result, [string]$Tool) {
    if (!$Result -or $Result.ExitCode -ne 0 -or $Result.RebootRequired) { return $false }
    $output = [string]$Result.Output
    if ($Tool -eq 'DISM') {
        return ($output -match '(?i)no component store corruption detected|повреждени[йея] хранилища компонентов не обнаружено' -and
            $output -notmatch '(?i)component store (?:cannot be repaired|is repairable)|хранилище компонентов (?:не )?подлежит восстановлению')
    }
    return ($output -match '(?i)did not find any integrity violations|не обнаружила нарушений целостности|нарушений целостности не обнаружила' -and
        $output -notmatch '(?i)found (?:corrupt files|integrity violations)|could not perform|there is a system repair pending|обнаружила поврежд[её]нные файлы|не может выполнить')
}

function Test-RepairComponentAnalysis($Result) {
    if (!$Result -or $Result.ExitCode -ne 0 -or $Result.RebootRequired) { return $false }
    return ([string]$Result.Output -match '(?i)actual size of component store|фактический размер хранилища компонентов')
}

function Close-RepairSourceScratch([string]$Scratch, [bool]$RequireHash) {
    if (!$Scratch -or [IO.Path]::GetFileName($Scratch) -notmatch '^swm-[0-9a-f]{32}$') { return }
    Assert-RepairPlainPath $Scratch
    $ownerPath=Join-Path $Scratch 'owner.json'
    $owner=Get-Item -LiteralPath $ownerPath -Force -ErrorAction Stop
    if ($owner.Length -gt 4096 -or !(Test-RepairSourceAttributes $owner)) { return }
    $receipt=[IO.File]::ReadAllText($ownerPath) | ConvertFrom-Json -ErrorAction Stop
    if ($receipt.Owner -cne 'WinDiag.SWM.v1' -or [string]$receipt.Directory -cne [IO.Path]::GetFileName($Scratch)) { return }
    $file=Join-Path $Scratch 'prepared.wim'
    if (Test-Path -LiteralPath $file -ErrorAction Stop) {
        $info=Get-Item -LiteralPath $file -Force -ErrorAction Stop
        if ($info.PSIsContainer -or !(Test-RepairSourceAttributes $info)) { return }
        if ($RequireHash -and ($receipt.Sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or
            (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash -ine $receipt.Sha256)) { return }
        [IO.File]::Delete($file)
    }
    [IO.File]::Delete($ownerPath)
    if (!@(Get-ChildItem -LiteralPath $Scratch -Force -ErrorAction Stop).Count) {
        [IO.Directory]::Delete($Scratch,$false)
    }
}

function Remove-VerifiedOldRepairScratch {
    if (!$HistoryRoot -or !(Test-Path -LiteralPath $HistoryRoot -PathType Container)) { return }
    Assert-RepairPlainPath $HistoryRoot
    $boot=Get-RepairBootUtc
    if (!$boot) { return }
    foreach ($record in Get-ChildItem -LiteralPath $HistoryRoot -Directory -ErrorAction Stop | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 48) {
        if (!(Test-RepairSourceAttributes $record)) { continue }
        foreach ($scratch in Get-ChildItem -LiteralPath $record.FullName -Directory -Filter 'swm-*' -ErrorAction Stop | Select-Object -First 4) {
            if (!(Test-RepairSourceAttributes $scratch) -or $scratch.CreationTimeUtc -ge $boot) { continue }
            try { Close-RepairSourceScratch $scratch.FullName $true } catch {}
        }
    }
}

function Prepare-RepairSplitSource($Candidate,$Selected,$System) {
    $parts=Open-RepairSplitSet $Candidate.FullPath
    $scratch=$null
    $owned=$false
    try {
        if (Test-RepairStopRequested) { throw 'SOURCE_PREPARATION_CANCELLED' }
        Assert-RepairPlainPath $Evidence
        $root=[IO.Path]::GetPathRoot($Evidence)
        $space=[IO.DriveInfo]::new($root)
        if (!$space.IsReady -or $space.DriveFormat -notin @('NTFS','ReFS') -or
            $space.AvailableFreeSpace -lt (($parts.Bytes * 2) + 2GB)) { throw 'SWM_INSUFFICIENT_SCRATCH_SPACE' }
        $name='swm-'+[guid]::NewGuid().ToString('N')
        $scratch=Join-Path $Evidence $name
        if (Test-Path -LiteralPath $scratch) { throw 'SWM_SCRATCH_COLLISION' }
        [void][IO.Directory]::CreateDirectory($scratch)
        Assert-RepairPlainPath $scratch
        $owner=@{Owner='WinDiag.SWM.v1';Directory=$name;Sha256=''}
        $lease=Join-Path $scratch 'owner.json'
        [IO.File]::WriteAllText($lease,($owner | ConvertTo-Json -Compress))
        $owned=$true
        $wim=Join-Path $scratch 'prepared.wim'
        $args=@('/English','/Export-Image',
            (Quote-RepairNativeToken ('/SourceImageFile:'+$Candidate.FullPath)),
            (Quote-RepairNativeToken ('/SWMFile:'+$parts.Pattern)),('/SourceIndex:'+$Selected.Index),
            (Quote-RepairNativeToken ('/DestinationImageFile:'+$wim)), '/CheckIntegrity')
        Write-RepairProgress 'SOURCE_PREPARE'
        $native=Native 'dism.exe' $args $null 'SOURCE_PREPARE'
        if (Test-RepairStopRequested) { throw 'SOURCE_PREPARATION_CANCELLED' }
        if ($native.ExitCode -ne 0 -or !(Test-Path -LiteralPath $wim -PathType Leaf)) { throw ('SWM_EXPORT_FAILED: '+$native.ExitCode) }
        Assert-RepairPlainPath $wim
        $indexed=@(Get-WindowsImage -ImagePath $wim -ErrorAction Stop)
        if ($indexed.Count -ne 1 -or $indexed[0].ImageIndex -ne 1) { throw 'SWM_OUTPUT_INDEX_INVALID' }
        $image=Get-WindowsImage -ImagePath $wim -Index 1 -ErrorAction Stop
        $match=Compare-RepairImage $System $image ([pscustomobject]@{Kind='WIM';Path='prepared.wim'})
        if ($match.Status -ne 'COMPATIBLE' -or $match.Edition -cne $Selected.Edition -or $match.Version -cne $Selected.Version) {
            throw 'SWM_OUTPUT_UNVERIFIED'
        }
        $owner.Sha256=(Get-FileHash -LiteralPath $wim -Algorithm SHA256 -ErrorAction Stop).Hash
        [IO.File]::WriteAllText($lease,($owner | ConvertTo-Json -Compress))
        return @{Path=$wim;Index=1;Scratch=$scratch;Parts=$parts.Count;Verified=$match;Extraction=$native;SHA256=$owner.Sha256}
    } catch {
        if ($owned) { try { Close-RepairSourceScratch $scratch $false } catch {} }
        throw
    } finally {
        foreach ($handle in $parts.Handles) { $handle.Dispose() }
    }
}

function Invoke-DismRestore($Expected) {
    $preflight = Get-RepairPreflight -Check 'DISM'
    if (!$preflight.Allowed) { return @{Status='BLOCKED'; Preflight=$preflight; Detail=$preflight.Reason} }
    return (Invoke-RepairSource $Expected.Source {
        param($Info, $Candidate)
        if ($Info.Kind -ne 'WINDOWS_UPDATE' -and !$Info.Selected) {
            return @{Status='BLOCKED'; Source=$Info; Detail=$Info.Reason}
        }
        if (Test-RepairStopRequested) {
            return @{Status='CANCELLED'; CancelPhase='BEFORE_RESTORE'; Source=$Info; Preflight=$preflight}
        }
        $arguments = @('/Online','/Cleanup-Image','/RestoreHealth')
        $sourceHandle = $null
        $prepared = $null
        try {
            if ($Candidate) {
                $sourceKind=$Candidate.Kind.ToLowerInvariant()
                $sourcePath=$Candidate.FullPath
                $sourceIndex=$Info.Selected.Index
                if ($sourceKind -eq 'swm') {
                    try {
                        Remove-VerifiedOldRepairScratch
                        $prepared=Prepare-RepairSplitSource $Candidate $Info.Selected $Info.System
                    } catch {
                        $status=if (Test-RepairStopRequested) {'CANCELLED'} else {'BLOCKED'}
                        return @{Status=$status;Source=$Info;Preflight=$preflight;Detail=$_.Exception.Message;NativeRestoreStarted=$false}
                    }
                    $sourceKind='wim';$sourcePath=$prepared.Path;$sourceIndex=$prepared.Index
                }
                Assert-RepairPlainPath $sourcePath
                $sourceHandle=[IO.File]::Open($sourcePath,'Open','Read','Read')
                $token='/Source:{0}:{1}:{2}' -f $sourceKind,$sourcePath,$sourceIndex
                $arguments += Quote-RepairNativeToken $token
                if ($Expected.AllowWindowsUpdate -ne $true) { $arguments += '/LimitAccess' }
            }
            Write-RepairProgress 'TOOL'
            $execution = Native 'dism.exe' $arguments
            $status = if($execution.RebootRequired){'REBOOT_REQUIRED'}elseif($execution.ExitCode -ne 0){'FAILED'}else{'COMPLETED_UNVERIFIED'}
            $errorCode = [regex]::Match([string]$execution.Output,'(?i)0x(?:800f081f|800f0906|800f0915|800f0831|80073712)').Value.ToLowerInvariant()
            $scan = $null
            $sfc = $null
            if ($execution.ExitCode -eq 0 -and !$execution.RebootRequired) {
                if (Test-RepairStopRequested) {
                    return @{Status='CANCELLED'; CancelPhase='RESTORE_FINISHED'; Execution=$execution; Source=$Info; Preflight=$preflight}
                }
                if ($Expected.VerifyScanHealth -eq $true) {
                    Write-RepairProgress 'VERIFY'
                    $scan = Native 'dism.exe' @('/Online','/Cleanup-Image','/ScanHealth') $null 'VERIFY'
                }
                if ($Expected.VerifySfc -eq $true) {
                    if (Test-RepairStopRequested) {
                        return @{Status='CANCELLED'; CancelPhase='BEFORE_VERIFY_SFC'; Execution=$execution; Source=$Info; Preflight=$preflight; Verification=$scan}
                    }
                    Write-RepairProgress 'VERIFY_SFC'
                    $sfc = Native 'sfc.exe' @('/verifyonly') $null 'VERIFY_SFC'
                }
                if (($scan -and $scan.RebootRequired) -or ($sfc -and $sfc.RebootRequired) -or
                    ([string]$sfc.Output -match '(?i)system repair pending|восстановление системы.*требуется перезагрузка')) {
                    $status='REBOOT_REQUIRED'
                } elseif (($scan -and !(Test-RepairHealthy $scan 'DISM')) -or ($sfc -and !(Test-RepairHealthy $sfc 'SFC'))) {
                    $status='VERIFICATION_FAILED'
                } elseif ($scan -and (Test-RepairHealthy $scan 'DISM')) {
                    $status='REPAIR_VERIFIED'
                }
            }
            @{Status=$status; Execution=$execution; Source=$Info; Preflight=$preflight; Verification=$scan; VerificationSfc=$sfc;
                Preparation=$prepared; ErrorCode=$errorCode; Command=('dism.exe ' + ($arguments -join ' '))}
        } finally {
            if ($sourceHandle) { $sourceHandle.Dispose() }
            if ($prepared) { try { Close-RepairSourceScratch $prepared.Scratch $false } catch {} }
        }
    })
}


function Get-RepairCbsBoundary {
    $path = Join-Path ([Environment]::GetFolderPath('Windows')) 'Logs\CBS\CBS.log'
    Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
}

function Save-RepairCbsRange($Start) {
    if (!$Start) { return 'UNAVAILABLE' }
    try {
        $end = Get-Item -LiteralPath $Start.FullName -Force -ErrorAction Stop
        if ($end.CreationTimeUtc -ne $Start.CreationTimeUtc -or $end.Length -lt $Start.Length) {
            return 'ROTATED'
        }
        $remaining = $end.Length - $Start.Length
        $inputFile = [IO.File]::Open($Start.FullName,'Open','Read','ReadWrite')
        try {
            $inputFile.Position = $Start.Length
            $outputFile = [IO.File]::Create((Join-Path $Evidence 'operation-CBS.log'))
            try {
                $buffer = [byte[]]::new(32768)
                while ($remaining -gt 0) {
                    $count = $inputFile.Read($buffer, 0, [int][Math]::Min($buffer.Length, $remaining))
                    if (!$count) { return 'INCOMPLETE' }
                    $outputFile.Write($buffer, 0, $count)
                    $remaining -= $count
                }
            } finally { $outputFile.Dispose() }
        } finally { $inputFile.Dispose() }
        return 'CAPTURED_CURRENT_RANGE'
    } catch { return 'UNAVAILABLE' }
}

function Invoke-RepairSfc([string]$Target, [bool]$Repair) {
    if ($Repair) {
        $preflight = Get-RepairPreflight -Check 'SFC'
        if (!$preflight.Allowed) { return @{Status='BLOCKED'; Preflight=$preflight; Detail=$preflight.Reason} }
    }
    if ($Target) {
        $path = Get-RepairLocalPath $Target
        $file = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($file.PSIsContainer -or !(Test-RepairSourceAttributes $file)) {
            throw 'Expected a local system file. / Нужен локальный системный файл.'
        }
        $verifyFlag = Quote-RepairNativeToken ('/verifyfile=' + $file.FullName)
        $flag = if ($Repair) { Quote-RepairNativeToken ('/scanfile=' + $file.FullName) } else { $verifyFlag }
    } else {
        $verifyFlag = '/verifyonly'
        $flag = if ($Repair) { '/scannow' } else { $verifyFlag }
    }
    if ($Repair -and (Test-RepairStopRequested)) {
        return @{Status='CANCELLED'; CancelPhase='BEFORE_SFC'}
    }
    $start = Get-RepairCbsBoundary
    try {
        Write-RepairProgress 'TOOL'
        $execution = Native 'sfc.exe' @($flag)
        $result = @{Status='SYSTEM_CHECK'; Execution=$execution; Command=('sfc.exe ' + $flag)}
        if ($Repair) { $result.Preflight=$preflight }
        $pending = '(?i)system repair pending|восстановление системы.*требуется перезагрузка'
        if ($execution.RebootRequired -or ([string]$execution.Output -match $pending)) {
            $result.Status='REBOOT_REQUIRED'
        } elseif ($Repair) {
            $result.Status='FAILED'
            if ($execution.ExitCode -eq 0 -and (Test-RepairStopRequested)) {
                $result.Status='CANCELLED'; $result.CancelPhase='SFC_FINISHED'
            } elseif ($execution.ExitCode -eq 0) {
                Write-RepairProgress 'VERIFY'
                $verify = Native 'sfc.exe' @($verifyFlag) $null 'VERIFY'
                $result.Verification=$verify
                if ($verify.RebootRequired -or ([string]$verify.Output -match $pending)) {
                    $result.Status='REBOOT_REQUIRED'
                } elseif (!(Test-RepairHealthy $verify 'SFC')) {
                    $result.Status='VERIFICATION_FAILED'
                } elseif ([string]$execution.Output -match '(?i)found corrupt files and successfully repaired them|обнаружила поврежд[её]нные файлы и успешно их восстановила') {
                    $result.Status='REPAIR_VERIFIED'
                } elseif (Test-RepairHealthy $execution 'SFC') {
                    $result.Status='SYSTEM_CLEAN'
                } else { $result.Status='COMPLETED_UNVERIFIED' }
            }
        }
    } finally {
        $coverage = Save-RepairCbsRange $start
    }
    $result.CbsCoverage=$coverage
    $result
}

function Get-InstallTransactionState {
    $rights = [Security.AccessControl.MutexRights]::Synchronize -bor [Security.AccessControl.MutexRights]::Modify
    foreach ($name in @('Global\_MSIExecute','_MSIExecute')) {
        $handle = $null
        try {
            $handle = [Threading.Mutex]::OpenExisting($name, $rights)
            if (!$handle.WaitOne(0)) { return 'ACTIVE' }
            $handle.ReleaseMutex()
        } catch [Threading.WaitHandleCannotBeOpenedException] {
            continue
        } catch [Threading.AbandonedMutexException] {
            $handle.ReleaseMutex()
            return 'UNCONFIRMED'
        } catch {
            return 'UNCONFIRMED'
        } finally {
            if ($handle) { $handle.Dispose() }
        }
    }
    'IDLE'
}

function Save-StabilizationGate([string]$Reason, [string]$ErrorText) {
    $ready = [ordered]@{Ready=$false; Reason=$Reason; Error=$ErrorText; NativeStarted=$false}
    $record = @{
        Type='PREFLIGHT'; CreatedAt=(Get-Date).ToString('o'); Status='STABILIZATION_BLOCKED'
        Readiness=$ready; Checks=@{}; SnapshotPath=(Join-Path $Evidence 'stabilization-preflight.json')
    }
    $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $record.SnapshotPath -Encoding UTF8 -ErrorAction Stop
    $record
}

function Get-StabilizationReadiness {
    $readiness = [ordered]@{Ready=$false; Admin=(Test-RepairAdministrator); RebootPending=$null; PendingPackages=$null; Reason='UNKNOWN'}
    if (!$readiness.Admin) { $readiness.Reason='ADMIN_REQUIRED'; return $readiness }
    try {
        $readiness.InstallerTransaction = Get-InstallTransactionState
        $readiness.ServicingProcesses = @(Get-Process -Name @('msiexec','TiWorker','dism','sfc','MoUsoCoreWorker') -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty Name -Unique)
        if ($readiness.InstallerTransaction -eq 'ACTIVE') { $readiness.Reason='MSI_TRANSACTION_ACTIVE'; return $readiness }
        if ($readiness.InstallerTransaction -ne 'IDLE') { $readiness.Reason='MSI_TRANSACTION_UNCONFIRMED'; return $readiness }
        $system = Get-RepairOperatingSystem
        $readiness.System = $system
        if ($system.Drive -notmatch '^[A-Z]:$') { throw 'System volume unavailable' }
        $drive = [IO.DriveInfo]::new($system.Drive)
        if (!$drive.IsReady) { throw 'System volume is not ready' }
        $readiness.FreeBytes = [string]$drive.AvailableFreeSpace
        if ($drive.AvailableFreeSpace -le 0) { throw 'No free space on the system volume' }
        $windows = [Environment]::GetFolderPath('Windows')
        $cbs = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' -ErrorAction Stop
        $wu = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -ErrorAction Stop
        $pendingXml = Test-Path -LiteralPath (Join-Path $windows 'WinSxS\pending.xml') -ErrorAction Stop
        $sessionPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
        $session = Get-ItemProperty -LiteralPath $sessionPath -ErrorAction Stop
        $readiness.PendingRenameItems = @($session.PendingFileRenameOperations | Where-Object { $_ }).Count
        $readiness.CbsRebootPending = $cbs
        $readiness.WindowsUpdateRebootPending = $wu
        $readiness.PendingXml = $pendingXml
        $readiness.RebootPending = ($cbs -or $wu -or $pendingXml)
        if ($readiness.RebootPending) { $readiness.Reason='PENDING_REBOOT'; return $readiness }
        $packages = @(Get-WindowsPackage -Online -ErrorAction Stop)
        if (!$packages.Count) { throw 'Windows package state unavailable' }
        $readiness.PendingPackages = @($packages | Where-Object { [string]$_.PackageState -match 'Pending' }).Count
        if ($readiness.PendingPackages) { $readiness.Reason='PENDING_SERVICING'; return $readiness }
        $readiness.Ready = $true
        $readiness.Reason = 'READY'
    } catch { $readiness.Reason='READINESS_UNCONFIRMED'; $readiness.Error=$_.Exception.Message }
    $readiness
}

function Invoke-StabilizationCheck {
    Write-RepairProgress 'READINESS'
    $ready = Get-StabilizationReadiness
    $result = @{Status='STABILIZATION_BLOCKED'; Readiness=$ready; Checks=@{}; NativeStarted=[bool]$ready.Ready}
    if ($ready.Ready) {
        if(Test-RepairStopRequested){throw 'CANCELLED'}
        Write-RepairProgress 'SCAN_HEALTH'
        $scan = Native 'dism.exe' @('/Online','/Cleanup-Image','/ScanHealth') $null 'SCAN_HEALTH'
        if(Test-RepairStopRequested){throw 'CANCELLED'}
        Write-RepairProgress 'VERIFY_SFC'
        $sfc = Native 'sfc.exe' @('/verifyonly') $null 'VERIFY_SFC'
        if(Test-RepairStopRequested){throw 'CANCELLED'}
        Write-RepairProgress 'ANALYZE_STORE'
        $store = Native 'dism.exe' @('/Online','/Cleanup-Image','/AnalyzeComponentStore') $null 'ANALYZE_STORE'
        $result.Checks = @{Dism=$scan; Sfc=$sfc; ComponentStore=$store}
        if ((Test-RepairHealthy $scan 'DISM') -and (Test-RepairHealthy $sfc 'SFC') -and
            (Test-RepairComponentAnalysis $store)) {
            $result.Status = 'STABILIZATION_READY'
        } else { $result.Readiness.Reason='INTEGRITY_NOT_CONFIRMED' }
    }
    $snapshot = @{
        CreatedAt=(Get-Date).ToString('o'); Readiness=$result.Readiness; Checks=$result.Checks
        Status=$result.Status; Type='DIAGNOSTIC_SNAPSHOT'; Updates=$null; Drivers=$null
    }
    if ($ready.Ready) {
    try { $snapshot.Updates=@(Get-CimInstance Win32_QuickFixEngineering -OperationTimeoutSec 15 -ErrorAction Stop |
        Select-Object HotFixID,InstalledOn,Description) } catch { $snapshot.UpdatesError=$_.Exception.Message }
    try { $snapshot.Drivers=@(Get-CimInstance Win32_PnPSignedDriver -OperationTimeoutSec 15 -ErrorAction Stop |
        Select-Object DeviceName,DriverVersion,DriverProviderName) } catch { $snapshot.DriversError=$_.Exception.Message }
    }
    $result.SnapshotPath=Join-Path $Evidence 'stabilization-snapshot.json'
    $snapshot | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $result.SnapshotPath -Encoding UTF8 -ErrorAction Stop
    $result
}

