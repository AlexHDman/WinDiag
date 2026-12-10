# Dot-sourced by DriverAudit.ps1. All calls here are local inventory or log reads.
function Emit-AuditJson([string]$tag, [hashtable]$row) {
    [Console]::Out.WriteLine($tag + [char]9 + (ConvertTo-Json -InputObject $row -Compress -Depth 8))
}

function Test-A5LocalPath([string]$path) {
    if (-not $path -or $path -notmatch '^[A-Za-z]:\\') { return 'UNKNOWN' }
    try {
        if ([IO.DriveInfo]::new($path.Substring(0,3)).DriveType -ne [IO.DriveType]::Fixed) { return 'UNKNOWN' }
        # Walk the path in order and stop at reparse points. A path in a
        # registration may point to a share through a local junction.
        $current = $path.Substring(0,3)
        $parts = @($path.Substring(3) -split '\\')
        for ($i=0; $i -lt $parts.Count; $i++) {
            $part = $parts[$i]
            if (-not $part -or $part -in @('.','..') -or $part.Contains(':')) { return 'INVALID' }
            $current = [IO.Path]::Combine($current,$part)
            $attrs = [IO.File]::GetAttributes($current)
            if ($attrs -band [IO.FileAttributes]::ReparsePoint) { return 'UNKNOWN' }
        }
        if ($attrs -band [IO.FileAttributes]::Directory) { return 'INVALID' }
        return 'PRESENT'
    } catch {
        $er = $_.Exception
        while ($er.InnerException) { $er = $er.InnerException }
        if ($er -is [IO.FileNotFoundException] -or $er -is [IO.DirectoryNotFoundException]) { return 'MISSING' }
        if ($er -is [UnauthorizedAccessException] -or $er -is [Security.SecurityException]) { return 'DENIED' }
        if ($er -is [ArgumentException] -or $er -is [NotSupportedException]) { return 'INVALID' }
        return 'UNKNOWN'
    }
}

function Resolve-A5NtPath([string]$path) {
    if ($null -eq $script:A5NtVolumes) {
        $script:A5NtVolumes = @{}
        try {
            Initialize-A5CfgMgr
            foreach ($disk in [IO.DriveInfo]::GetDrives()) {
                if ($disk.DriveType -ne [IO.DriveType]::Fixed) { continue }
                $diskId = $disk.Name.Substring(0,2)
                $device = [WsdPnp]::DosDevice($diskId)
                if ($device -match '^\\Device\\HarddiskVolume[0-9]+$') {
                    $script:A5NtVolumes[$device] = $diskId
                }
            }
        } catch {}
    }
    if ($path -match '^(\\Device\\HarddiskVolume[0-9]+)(\\.+)$' -and $script:A5NtVolumes.ContainsKey($Matches[1])) {
        return $script:A5NtVolumes[$Matches[1]] + $Matches[2]
    }
    return ''
}

function Resolve-A5Image([string]$raw, [bool]$allowSystemLeaf=$false, [bool]$wow32=$false) {
    if (-not $raw.Trim()) { return @{path=''; state='UNKNOWN'} }
    $text = ([Environment]::ExpandEnvironmentVariables($raw.Trim())).Trim()
    $quoted = $text.StartsWith('"')
    if ($quoted) {
        $stop = $text.IndexOf('"',1)
        if ($stop -le 1) { return @{path=''; state='INVALID'} }
        $path = $text.Substring(1,$stop-1)
    } elseif ($text -match '(?i)\.(?:exe|sys|dll|ocx|drv|com|scr)$' -and
        $text -notmatch '[\r\n"]') {
        $path = $text
    } else {
        $extensions = [regex]::Matches($text,'(?i)\.(?:exe|sys|dll|ocx|drv|com|scr)(?=$|[\s,])')
        if ($extensions.Count -ne 1) { return @{path=''; state='UNKNOWN'} }
        $part = $extensions[0]
        $path = $text.Substring(0,$part.Index+$part.Length)
    }
    if ($path.StartsWith('\??\') -or $path.StartsWith('\\?\')) { $path = $path.Substring(4) }
    if ($path -match '(?i)^\\SystemRoot\\(.+)$') {
        $path = Join-Path $env:SystemRoot $Matches[1]
    } elseif ($path -match '(?i)^System32\\') {
        $path = Join-Path $env:SystemRoot $path
    } elseif ($allowSystemLeaf -and $path -match '^[A-Za-z0-9_.-]+\.(dll|sys|exe)$') {
        $path = Join-Path (Join-Path $env:SystemRoot 'System32') $path
    }
    if ($path -match '^\\Device\\HarddiskVolume[0-9]+\\') { $path = Resolve-A5NtPath $path }
    if ($wow32 -and $path.StartsWith((Join-Path $env:SystemRoot 'System32\'),[StringComparison]::OrdinalIgnoreCase)) {
        $path = (Join-Path $env:SystemRoot 'SysWOW64\') + $path.Substring((Join-Path $env:SystemRoot 'System32\').Length)
    }
    if ($path -match '%[^%]+%' -or $path -notmatch '^[A-Za-z]:\\') {
        return @{path=''; state='UNKNOWN'}
    }

    $state = Test-A5LocalPath $path
    if (-not $quoted -and -not $allowSystemLeaf -and $path -match '(?i)\.exe$' -and $path.Contains(' ')) {
        # Unquoted service commands may resolve an executable before the
        # first extension. Treat that ambiguity as unresolved when one of
        # those prefixes exists or cannot be inspected.
        foreach ($space in [regex]::Matches($path,'\s+')) {
            $candidate = $path.Substring(0,$space.Index)
            if ($candidate -notmatch '\.[A-Za-z0-9]{1,4}$') { $candidate += '.exe' }
            if ((Test-A5LocalPath $candidate) -ne 'MISSING') {
                return @{path=$path; state='UNKNOWN'}
            }
        }
    }
    return @{path=$path; state=$state}
}

function Get-A5DeviceProperties($entity, $signed, [string]$id, $pnp) {
    $ids = @($entity.HardwareID | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $compatible = @($entity.CompatibleID | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $present = $null
    if ($null -ne $entity.Present) { $present = [bool]$entity.Present }
    if ($pnp.Source -eq 'CfgMgr32.NOT_PRESENT' -or $pnp.Code -eq '45') { $present = $false }
    $bus = if ($id.Contains('\')) { ($id -split '\\',2)[0].ToUpperInvariant() } else { '' }
    $kind = switch -Regex ($id) {
        '^(VMBUS\\|ROOT\\VMS_|ROOT\\VIRTUAL|SWD\\)' { 'VIRTUAL_OR_SOFTWARE_ENUMERATED'; break }
        default {
            if ($bus -in @('PCI','USB','ACPI','HID','BTHENUM','BTHLEDEVICE','SCSI','NVME','IDE','SD')) { 'HARDWARE_BUS_ENUMERATED' } else { 'UNKNOWN' }
        }
    }
    $sources = @()
    if ($entity) { $sources += 'Win32_PnPEntity' }
    if ($signed) { $sources += 'Win32_PnPSignedDriver' }
    if ($pnp.Source -and $pnp.Source -ne 'UNAVAILABLE') { $sources += [string]$pnp.Source }
    $classGuid = if ($entity.ClassGuid) { $entity.ClassGuid } else { $signed.ClassGuid }
    return ConvertTo-Json -Compress -Depth 4 -InputObject @{
        class_guid=[string]$classGuid; hardware_ids=$ids; compatible_ids=$compatible;
        present=$present; pnp_status=[string]$entity.Status; enumerator=$bus; device_kind=$kind;
        signer=[string]$signed.Signer; sources=$sources
    }
}

function Get-A5RegistryService([string]$name) {
    if ($name -notmatch '^[^\\/\p{C}]+$') { return $null }
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\' + $name)
        if (-not $key) { return $false }
        $key.Dispose()
        return $true
    } catch { return $null }
}

function Add-A5Service($svc, [string]$kind, [string]$source) {
    $record = Resolve-A5Image ([string]$svc.PathName)
    $dll = @{path=''; state='UNKNOWN'}
    if ([IO.Path]::GetFileName($record.path) -ieq 'svchost.exe') {
        $key = $null
        try {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\' + $svc.Name + '\Parameters')
            if ($key) {
                $value = $key.GetValue('ServiceDll',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($value -is [string] -and $value) { $dll = Resolve-A5Image $value $true }
            }
        } catch [UnauthorizedAccessException] { $dll.state='DENIED' }
        catch [Security.SecurityException] { $dll.state='DENIED' }
        catch {}
        finally { if ($key) { $key.Dispose() } }
    }
    $vendor=''; $version=''
    $inspected = if ($dll.state -eq 'PRESENT') { $dll.path } else { $record.path }
    if ($dll.state -eq 'PRESENT' -or $record.state -eq 'PRESENT') {
        try {
            $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($inspected)
            $vendor = [string]$info.CompanyName
            $version = [string]$info.FileVersion
        } catch {}
    }
    Emit-AuditJson 'SERVICE2' @{
        name=[string]$svc.Name; display_name=[string]$svc.DisplayName; kind=$kind;
        state=[string]$svc.State; start_mode=[string]$svc.StartMode; source=$source;
        path=$record.path; path_state=$record.state; service_dll=$dll.path; dll_state=$dll.state;
        publisher=$vendor; version=$version
        win32_exit_code=if ($null -ne $svc.ExitCode) { [uint32]$svc.ExitCode } else { $null }
        service_exit_code=if ($null -ne $svc.ServiceSpecificExitCode) { [uint32]$svc.ServiceSpecificExitCode } else { $null }
    }
}

function Emit-A5Coverage([string]$source,[string]$status,[string]$detail='') {
    Emit @('COVER',$source,$status)
    if ($detail) { Emit @('ERR',$source,$detail) }
}

function Read-A5SystemIdentity {
    try {
        $pc = Get-CimInstance -ClassName Win32_ComputerSystem -Property Manufacturer,Model,PCSystemType -ErrorAction Stop
        $board = Get-CimInstance -ClassName Win32_BaseBoard -Property Manufacturer,Product -ErrorAction Stop | Select-Object -First 1
        $portable = if ($pc.PCSystemType -eq 2) { $true } elseif ($pc.PCSystemType -eq 1) { $false } else { $null }
        Emit-AuditJson 'SYSTEM2' @{
            manufacturer=[string]$pc.Manufacturer; system_model=[string]$pc.Model;
            board_vendor=[string]$board.Manufacturer; board_model=[string]$board.Product; portable=$portable
        }
    } catch { Emit-A5Coverage 'System identity' 'UNAVAILABLE' $_.Exception.Message }
}

function Read-A5Protection {
    try {
        Get-CimInstance -ClassName AntiVirusProduct -Namespace 'root\SecurityCenter2' -ErrorAction Stop | ForEach-Object {
            $image = Resolve-A5Image ([string]$_.pathToSignedProductExe)
            Emit-AuditJson 'AV2' @{
                name=[string]$_.displayName; source='SecurityCenter2'; state='REGISTERED';
                registration_state=if ($null -ne $_.productState) { [uint32]$_.productState } else { $null };
                component_path=$image.path; component_state=$image.state
            }
        }
        Emit-A5Coverage 'SecurityCenter2' 'COMPLETE'
    } catch { Emit-A5Coverage 'SecurityCenter2' 'UNAVAILABLE' $_.Exception.Message }
    if ($env:WSD_A5_DEFENDER_SNAPSHOT) {
        try {
            $snapshot = ConvertFrom-Json -InputObject $env:WSD_A5_DEFENDER_SNAPSHOT -ErrorAction Stop
            if ($snapshot.mode -and $snapshot.realtime -is [bool]) {
                Emit-AuditJson 'AV2' @{
                    name='Microsoft Defender'; source='Get-MpComputerStatus / current EXPC session';
                    mode=[string]$snapshot.mode; realtime=[bool]$snapshot.realtime; state=[string]$snapshot.state
                }
                Emit-A5Coverage 'Microsoft Defender' 'REUSED_SESSION'
                return
            }
        } catch {}
    }
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if (-not $mp) { throw 'No Defender state returned' }
        $rt = if ($null -ne $mp.RealTimeProtectionEnabled) { [bool]$mp.RealTimeProtectionEnabled } else { $null }
        Emit-AuditJson 'AV2' @{
            name='Microsoft Defender'; source='Get-MpComputerStatus'; mode=[string]$mp.AMRunningMode;
            realtime=$rt; state=if ($mp.AMServiceEnabled -eq $true) { 'SERVICE_ENABLED' } else { 'UNKNOWN' }
        }
        Emit-A5Coverage 'Microsoft Defender' 'COMPLETE'
    } catch { Emit-A5Coverage 'Microsoft Defender' 'UNAVAILABLE' $_.Exception.Message }
}

function Read-A5Csp {
    $complete = $true
    foreach ($branch in @('SOFTWARE\Microsoft\Cryptography\Defaults\Provider','SOFTWARE\WOW6432Node\Microsoft\Cryptography\Defaults\Provider')) {
        $root = $null
        try {
            $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($branch)
            if (-not $root) { continue }
            foreach ($name in $root.GetSubKeyNames()) {
                $key = $root.OpenSubKey($name)
                if (-not $key) { continue }
                try {
                    $value = [string]$key.GetValue('Image Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($branch.StartsWith('SOFTWARE\WOW6432Node') -and $value -match '^[A-Za-z0-9_.-]+\.dll$') {
                        $value=Join-Path (Join-Path $env:SystemRoot 'SysWOW64') $value
                    }
                    $image = Resolve-A5Image $value $true ($branch.Contains('WOW6432Node'))
                    $vendor=''; $version=''
                    if ($image.state -eq 'PRESENT') {
                        try {
                            $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($image.path)
                            $vendor = [string]$info.CompanyName
                            $version = [string]$info.FileVersion
                        } catch {}
                    }
                    Emit-AuditJson 'CRYPTO2' @{
                        name=$name; kind=if ($branch.Contains('WOW6432Node')) {'CSP x86'} else {'CSP x64'};
                        path=$image.path; path_state=$image.state; source=$branch;
                        version=$version; publisher=$vendor
                    }
                } finally { $key.Dispose() }
            }
        } catch {
            $complete = $false
            Emit @('ERR','Registered CSP', $_.Exception.Message)
        } finally { if ($root) { $root.Dispose() } }
    }
    Emit-A5Coverage 'Registered CSP' $(if ($complete) {'COMPLETE'} else {'PARTIAL'})
}

function Add-A5Filter([string]$kind,[string]$target,[string]$service,[string]$source) {
    if ($service) {
        Emit-AuditJson 'REF2' @{
            kind=$kind; target=$target; service=$service; source=$source;
            service_registered=(Get-A5RegistryService $service)
        }
    }
}

function Read-A5Filters([hashtable]$entities) {
    $seen = @{}
    $denied = 0
    foreach ($node in $entities.Values) {
        foreach ($part in @(
            @{Id=[string]$node.PNPDeviceID; Source='Device filters'; Branch='SYSTEM\CurrentControlSet\Enum\'},
            @{Id=[string]$node.ClassGuid; Source='Class filters'; Branch='SYSTEM\CurrentControlSet\Control\Class\'}
        )) {
            $path = $part.Branch + $part.Id
            if (-not $part.Id -or $seen.ContainsKey($path)) { continue }
            $seen[$path] = $true
            $key = $null
            try {
                $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path)
                if (-not $key) { continue }
                foreach ($name in @('UpperFilters','LowerFilters')) {
                    foreach ($f in @($key.GetValue($name))) {
                        Add-A5Filter $name $part.Id $f $part.Source
                    }
                }
            } catch { $denied++ }
            finally { if ($key) { $key.Dispose() } }
        }
    }
    if ($denied) { Emit-A5Coverage 'PnP filters' 'PARTIAL' "Unreadable registry entries: $denied" }
    else { Emit-A5Coverage 'PnP filters' 'COMPLETE' }
    try {
        $rows = & (Join-Path $env:SystemRoot 'System32\fltmc.exe') filters 2>$null
        if ($LASTEXITCODE -ne 0) { throw "fltmc exit $LASTEXITCODE" }
        $count = 0
        foreach ($line in $rows) {
            if ($line -match '^\s*(\S+)\s+\d+\s+[\d.]+(?:\s+\d+)?\s*$') {
                Add-A5Filter 'MINIFILTER' 'Filter Manager' $Matches[1] 'fltmc filters'
                $count++
            }
        }
        if ($count -eq 0 -and $rows.Count -gt 3) { throw 'Unrecognized filter output' }
        Emit-A5Coverage 'Minifilters' 'COMPLETE'
    } catch { Emit-A5Coverage 'Minifilters' 'UNAVAILABLE' $_.Exception.Message }
}

function Read-A5Bindings {
    $mapping = @{}
    $conflicted = @{}
    $partial = $false
    foreach ($suffix in @('972','973','974','975')) {
        $root = $null
        try {
            $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Class\{4d36e' + $suffix + '-e325-11ce-bfc1-08002be10318}')
            if (-not $root) { continue }
            foreach ($name in $root.GetSubKeyNames() | Where-Object { $_ -match '^\d+$' }) {
                $key = $root.OpenSubKey($name)
                if (-not $key) { continue }
                $ndi = $null
                try {
                    $id = [string]$key.GetValue('ComponentId','')
                    if (-not $id) { continue }
                    $ndi = $key.OpenSubKey('Ndi')
                    $service = if ($ndi) { [string]$ndi.GetValue('Service','') } else { '' }
                    if (-not $service) { $service = [string]$key.GetValue('Service','') }
                    if ($mapping.ContainsKey($id) -and $mapping[$id].Service -ne $service) { $conflicted[$id]=$true }
                    $mapping[$id] = @{Service=$service; Inf=[string]$key.GetValue('InfPath','')}
                } finally { if ($ndi) { $ndi.Dispose() }; $key.Dispose() }
            }
        } catch {
            $partial = $true
            Emit @('ERR','NDIS registry', $_.Exception.Message)
        } finally { if ($root) { $root.Dispose() } }
    }
    try {
        Get-NetAdapterBinding -Name '*' -IncludeHidden -AllBindings -ErrorAction Stop | ForEach-Object {
            $bind = $_
            $id = [string]$bind.ComponentID
            $match = $mapping[$id]
            $service = if ($match -and -not $conflicted.ContainsKey($id)) { $match.Service } else { '' }
            Emit-AuditJson 'REF2' @{
                kind='NDIS'; target=[string]$bind.InterfaceDescription; component_id=$id;
                enabled=if ($null -ne $bind.Enabled) { [bool]$bind.Enabled } else { $null };
                service=$service; source='Get-NetAdapterBinding / class registry'; inf=[string]$match.Inf;
                service_registered=(Get-A5RegistryService $service)
            }
        }
        Emit-A5Coverage 'NDIS bindings' $(if ($partial -or $conflicted.Count) {'PARTIAL'} else {'COMPLETE'})
    } catch { Emit-A5Coverage 'NDIS bindings' 'UNAVAILABLE' $_.Exception.Message }
}

function Protect-A5EventValue([string]$text, [string[]]$sensitive=@()) {
    foreach ($value in $sensitive) {
        if ($value) { $text = $text.Replace($value,'[masked]') }
    }
    return ($text -replace '(?i)((?:password|passwd|pwd|(?:access|refresh)[_-]?token|api[_-]?key|authorization|client[_-]?secret)\s*[=:]\s*)[^\r\n,;]+','$1[masked]')
}

function Emit-A5Event($ev,[string]$tag) {
    $props = [Collections.Generic.List[string]]::new()
    foreach ($p in $ev.Properties) {
        $v = $p.Value
        if ($v -is [int] -or $v -is [uint32] -or $v -is [long]) { $v = '0x' + ('{0:x8}' -f $v) }
        if ($v -is [byte[]]) { $v = [BitConverter]::ToString($v).Replace('-','') }
        $props.Add((Protect-A5EventValue ([string]$v)))
    }
    $data = [Collections.Generic.List[object]]::new()
    $activity = ''
    $sensitive = [Collections.Generic.List[string]]::new()
    try {
        [xml]$xml = $ev.ToXml()
        $activity = [string]$xml.Event.System.Correlation.ActivityID
        $n = 0
        foreach ($d in $xml.Event.EventData.Data) {
            $n++
            $name = if ($d -is [Xml.XmlElement] -and $d.HasAttribute('Name')) { $d.GetAttribute('Name') } else { "param$n" }
            $value = if ($d -is [Xml.XmlElement]) { $d.InnerText } else { [string]$d }
            if ($name -match '(?i)password|secret|token|api.?key|authorization|private.?key|cookie|user.?name|usersid|email|serialnumber') {
                if ($value) { $sensitive.Add($value) }
                $value = '[masked]'
            }
            $data.Add(@($name,(Protect-A5EventValue $value)))
        }
        if ($xml.Event.EventData.Binary -and $tag -like 'SCM*') {
            $data.Add(@('Binary',[string]$xml.Event.EventData.Binary))
        }
    } catch { $script:EventXmlFailures++ }
    $values = @($sensitive.ToArray())
    if ($values.Count) {
        for ($n=0; $n -lt $props.Count; $n++) { $props[$n] = Protect-A5EventValue $props[$n] $values }
        for ($n=0; $n -lt $data.Count; $n++) {
            $data[$n][1] = Protect-A5EventValue $data[$n][1] $values
        }
    }
    $message = Protect-A5EventValue ([string]$ev.Message) $values
    Emit-AuditJson 'EVT2' @{
        tag=$tag; id=[uint32]$ev.Id; time=(IsoTime $ev.TimeCreated); provider=[string]$ev.ProviderName;
        log=[string]$ev.LogName; record_id=$ev.RecordId; level=[byte]$ev.Level;
        props=@($props.ToArray()); data=@($data.ToArray()); message=$message; correlation=$activity
    }
    if ($tag -eq 'SCM7026') {
        foreach ($p in $props) {
            foreach ($name in ($p -split '[\s,]+')) {
                if ($name) { $script:Names7026[$name]=$true }
            }
        }
    }
}
