# CHKDSK command policy and evidence shared by EXPC and the selected-volume check.
function Get-WinDiagChkdskSignals([string]$Text) {
    $patterns=[ordered]@{
        Clean='Windows has (?:scanned|checked) the file system and found no problems|Windows (?:проверила|выполнила проверку) (?:файловую систему|файловой системы) и не обнаружила (?:проблем|неполадок|ошибок)|(?:Проверка файловой системы завершена|Файловая система проверена)[.,]?\s+(?:Проблем|Ошибок) не обнаружено'
        Repaired='Windows (?:has )?(?:made corrections to the file system|found problems and fixed them)|(?:problems|corruptions|errors) (?:were )?fixed online|Windows (?:внесла исправления в файловую систему|обнаружила (?:проблемы|неполадки) и исправила их)|(?:нарушения|повреждения|ошибки) (?:были )?исправлены в оперативном режиме'
        Offline='corruptions? (?:were )?(?:queued|scheduled) for offline repair|(?:must|need to) be (?:fixed|repaired) offline|(?:run|use) chkdsk (?:[a-z]:\s+)?/spotfix(?:\s|$)|corruption found[^\r\n]{0,100}offline repair|(?:поставлен[аоы]?|добавлен[аоы]?) в очередь[^\r\n]{0,100}(?:автономного исправления|исправления в автономном режиме)|(?:требуется|необходимо)[^\r\n]{0,65}(?:автономное исправление|исправление в автономном режиме)|(?:запустите|выполните) chkdsk (?:[a-z]:\s+)?/spotfix(?:\s|$)'
        Bitmap='incorrect (?:master file table \(mft\) bitmap attribute|volume bitmap)|(?:the )?(?:master file table|mft|volume) bitmap is incorrect|(?:неверн\S+|неправильн\S+)\s+(?:атрибут bitmap (?:основной|главной) таблицы файлов|битовая карта тома)|атрибут bitmap[^\r\n]{0,85}(?:неверен|неправилен)|битовая карта тома (?:неверна|неправильна)'
        Usn='usn journal (?:is corrupt|is invalid)|corruption (?:was )?found in (?:the )?usn journal|журнал usn (?:поврежд[её]н|недействителен)|обнаружен\S* повреждени\S* журнала usn'
        Problems='Windows (?:has )?found (?:problems|errors|corruption) (?:on|with|in) the file system|Windows (?:обнаружила|нашла) (?:проблемы|неполадки|ошибки|повреждения) (?:в|на) файловой системе|CHKDSK found (?:problems|errors)[^\r\n]*|^\s*(?:errors|corruption) found[.]?\s*$|^\s*(?:найдены|обнаружены) ошибки[.]?\s*$|(?:run|запустите|выполните)[^\r\n]{0,70}chkdsk[^\r\n]{0,45}/f(?:[\s.]|$)'
        Failed='access denied|insufficient privileges|(?:cannot|could not|unable to) (?:lock|open|access) (?:the )?(?:current drive|volume|disk)|(?:cannot|could not|unable to|failed to) (?:create|take) (?:a |the )?(?:volume )?shadow copy|volume (?:is in use|is locked)|(?:restart|reboot)[^\r\n]{0,90}pending|(?:scan|check) (?:was )?(?:cancelled|canceled|interrupted)|an unspecified error occurred|отказано в доступе|недостаточно прав|(?:не уда[её]тся|не удалось|невозможно) (?:заблокировать|открыть|получить доступ|создать теневую копию)|том (?:заблокирован|занят)|(?:требуется|ожидается) перезагрузка|проверка (?:была )?(?:отменена|прервана)|произошла неопределенн[а-я]+ ошибка'
    }
    $signals=[ordered]@{}
    foreach ($key in $patterns.Keys) {
        $signals[$key]=@([regex]::Matches($Text,$patterns[$key],'IgnoreCase,Multiline') |
            Where-Object {
                if ($key -eq 'Clean') { return $true }
                $lineStart=$Text.LastIndexOfAny([char[]](10,13),$_.Index)
                $prefix=$Text.Substring($lineStart+1,[Math]::Max(0,$_.Index-$lineStart-1))
                return $prefix -notmatch '(?i)(?:\bno\s+|\bnot\s+(?:necessary|required)\s+to\s+|не\s+(?:требуется|нужно|следует|было обнаружено)\s+)(?:the\s+)?$'
            } | ForEach-Object { $_.Value.Trim() } | Select-Object -Unique)
    }
    $signals
}

function Convert-WinDiagChkdskBytes([byte[]]$Bytes) {
    if (!$Bytes -or !$Bytes.Length) { return [pscustomobject]@{Text='';Encoding='EMPTY';Valid=$true} }
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $utf16=[Text.UnicodeEncoding]::new($false,$true,$true)
    $encoding=$null
    $skip=0
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 255 -and $Bytes[1] -eq 254) { $encoding=$utf16;$skip=2 }
    elseif ($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191) { $encoding=$utf8;$skip=3 }
    elseif ($Bytes -contains 0 -or ($Bytes.Length -ge 8 -and $Bytes[1] -le 9 -and $Bytes[3] -le 9 -and $Bytes[5] -le 9)) { $encoding=$utf16 }
    if ($encoding) {
        try {
            $text=$encoding.GetString($Bytes,$skip,$Bytes.Length-$skip)
            return [pscustomobject]@{Text=$text;Encoding=$encoding.WebName;Valid=($text -notmatch '[\x00\uFFFD]')}
        } catch {
            $text=[Text.Encoding]::GetEncoding($encoding.CodePage).GetString($Bytes,$skip,$Bytes.Length-$skip)
            return [pscustomobject]@{Text=$text;Encoding=$encoding.WebName;Valid=$false}
        }
    }
    try {
        $text=$utf8.GetString($Bytes)
        return [pscustomobject]@{Text=$text;Encoding='utf-8';Valid=($text -notmatch '[\x00\uFFFD]')}
    } catch {}
    # Try Russian Windows encodings even when the support host is in English.
    $info=[Globalization.CultureInfo]::CurrentCulture.TextInfo
    $candidates=@(866,1251,$info.OEMCodePage,$info.ANSICodePage | Select-Object -Unique)
    $best=$null
    foreach ($page in $candidates) {
        try { $text=[Text.Encoding]::GetEncoding($page,[Text.EncoderFallback]::ExceptionFallback,[Text.DecoderFallback]::ExceptionFallback).GetString($Bytes) } catch { continue }
        $signals=Get-WinDiagChkdskSignals $text
        $recognized=0
        foreach ($items in $signals.Values) { $recognized+=@($items | Where-Object { $_ -match '[А-Яа-яЁё]' }).Count }
        $words=[regex]::Matches($text,'(?i)файлов|провер|поврежд|сектор|кб\b|запис|этап|систем|свободно|тома|недостаточно').Count
        $score=100*$recognized+5*$words-[regex]::Matches($text,'[\u2500-\u259f\x00-\x08\x0b\x0c\x0e-\x1f\uFFFD]').Count
        if (!$best -or $score -gt $best.Score) {
            $best=[pscustomobject]@{Text=$text;Encoding=('cp'+$page);Valid=($score -gt 0);Score=$score}
        }
    }
    if ($best) { return $best }
    [pscustomobject]@{Text=[Text.Encoding]::UTF8.GetString($Bytes);Encoding='UNKNOWN';Valid=$false}
}

function Get-WinDiagChkdskCounters([string]$Text) {
    $catalog=[ordered]@{
        FileRecords='(?:(?<value>[\d,.\x20\u00a0\u202f]+)\s+file records processed|(?:обработано\s+файловых\s+записей|обработано\s+записей\s+файлов)\s*:\s*(?<value>[\d,.\x20\u00a0\u202f]+))'
        BadFileRecords='(?:(?<value>[\d,.\x20\u00a0\u202f]+)\s+bad file records processed|обработано\s+поврежд[её]нных\s+(?:файловых\s+записей|записей\s+файлов)\s*:\s*(?<value>[\d,.\x20\u00a0\u202f]+))'
        BadSectorKiB='(?<value>[\d,.\x20\u00a0\u202f]+)\s+(?:KB in bad sectors|КБ в поврежд[её]нных секторах)'
        FreeKiB='(?<value>[\d,.\x20\u00a0\u202f]+)\s+(?:KB available on disk|КБ (?:свободно на диске|доступно на диске))'
    }
    $counters=[ordered]@{}
    foreach ($key in $catalog.Keys) {
        $m=[regex]::Match($Text,$catalog[$key],'IgnoreCase')
        $n=0L
        $counters[$key]=if($m.Success -and [long]::TryParse(($m.Groups['value'].Value -replace '[^\d]',''),[ref]$n)){$n}else{$null}
    }
    $counters
}

function Get-WinDiagChkdskFinding {
    param([string]$Mode,[string]$Stdout,[string]$Stderr,$ExitCode,[bool]$Completed,[bool]$Decoded,[string]$CaptureError='')
    $native=Get-WinDiagChkdskSignals $Stdout
    $all=Get-WinDiagChkdskSignals ($Stdout+[Environment]::NewLine+$Stderr)
    $counts=Get-WinDiagChkdskCounters $Stdout
    $positive=$native.Clean.Count -gt 0
    $genericProblem=$all.Problems.Count -gt 0
    $anomaly=$all.Bitmap.Count -gt 0 -or $all.Usn.Count -gt 0 -or $counts.BadFileRecords -gt 0
    $fixed=$all.Repaired.Count -gt 0
    $offline=$all.Offline.Count -gt 0
    $status='INCONCLUSIVE';$reason='Windows did not return a conclusive final verdict.'
    if ($CaptureError -or $all.Failed.Count) {
        $status='SCAN_FAILED'
        $reason=if($CaptureError){$CaptureError}else{$all.Failed[0]}
    } elseif (!$Completed -or !$Decoded -or $null -eq $ExitCode) {
        $reason='Process completion, exit code or reliable output decoding is missing.'
    } elseif (($positive -and ($genericProblem -or $anomaly -or $fixed -or $offline -or $ExitCode -ne 0)) -or
              ($ExitCode -eq 0 -and ($offline -or $genericProblem -or $anomaly -or $fixed))) {
        $reason='Windows reported inconsistent result text, counters or exit code.'
    } elseif ($offline) {
        $status='OFFLINE_REPAIR_REQUIRED';$reason=$all.Offline[0]
    } elseif ($fixed -and $Mode -eq 'NTFS_ONLINE' -and $ExitCode -in @(0,1,2)) {
        $status='REPAIRED_ONLINE';$reason=$all.Repaired[0]
    } elseif ($positive) {
        $status='CLEAN';$reason=$native.Clean[0]
    } elseif ($Mode -eq 'LEGACY_READ_ONLY' -and $all.Bitmap.Count -gt 0) {
        $reason='BITMAP warning from an unlocked legacy check is unconfirmed.'
    } elseif ($genericProblem -or ($anomaly -and $Mode -eq 'NTFS_ONLINE' -and $ExitCode -eq 3)) {
        $status='REPAIR_REQUIRED'
        $reason=@(@($all.Problems)+@($all.Bitmap)+@($all.Usn)+@('Windows reported damaged file records.'))[0]
    }
    $execution=if($CaptureError){'FAILED'}elseif(!$Completed){'INCOMPLETE'}elseif($all.Failed.Count){'FAILED'}else{'COMPLETED'}
    [ordered]@{Status=$status;Execution=$execution;Reason=$reason;Signals=$all;Counters=$counts}
}

function Get-WinDiagChkdskPlan([string]$Drive,$Volume,[bool]$Admin) {
    $mode='NONE';$arguments=@();$status='SKIPPED';$reason=''
    if ($Drive -notmatch '^[A-Z]:$' -or !$Volume) { $status='SCAN_FAILED';$reason='VOLUME_NOT_IDENTIFIED' }
    elseif ($Volume.DriveType -notin @(2,3)) { $status='UNSUPPORTED';$reason='NON_LOCAL_VOLUME' }
    elseif ($Volume.LockStatus -eq 'Locked') { $status='SCAN_FAILED';$reason='BITLOCKER_LOCKED' }
    elseif (!$Volume.Accessible) { $status='SCAN_FAILED';$reason='VOLUME_INACCESSIBLE' }
    elseif (!$Admin) { $status='SCAN_FAILED';$reason='ADMIN_REQUIRED' }
    elseif ($Volume.RequiresRestart -eq $true) { $status='SKIPPED';$reason='WINDOWS_REBOOT_PENDING' }
    elseif ($Volume.FileSystem -eq 'NTFS') { $mode='NTFS_ONLINE';$arguments=@($Drive,'/scan') }
    elseif ($Volume.FileSystem -in @('FAT','FAT32','exFAT')) { $mode='LEGACY_READ_ONLY';$arguments=@($Drive) }
    else { $status='UNSUPPORTED';$reason='FILESYSTEM_NOT_SUPPORTED' }
    if ($arguments.Count) { $status='READY' }
    [pscustomobject]@{Mode=$mode;Arguments=@($arguments);Status=$status;Reason=$reason}
}

function Get-WinDiagVolumeEvidence([string]$Drive) {
    if ($Drive -notmatch '^[A-Z]:$') { return $null }
    try { $logical=Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='"+$Drive+"'") -OperationTimeoutSec 8 -ErrorAction Stop } catch { return $null }
    if (!$logical) { return $null }
    $volume=$null;$disk=$null;$mediaType=$null;$lock='UNKNOWN';$protection='UNKNOWN';$accessible=$false
    try { $volume=Get-Volume -DriveLetter $Drive[0] -ErrorAction Stop } catch {}
    try {
        $disk=Get-Partition -DriveLetter $Drive[0] -ErrorAction Stop | Get-Disk -ErrorAction Stop
        if ($disk -and $disk.UniqueId) {
            $physical=@(Get-PhysicalDisk -UniqueId $disk.UniqueId -ErrorAction Stop)
            if ($physical.Count -eq 1) { $mediaType=[string]$physical[0].MediaType }
        }
    } catch {}
    try {
        $bitlocker=Get-BitLockerVolume -MountPoint $Drive -ErrorAction Stop
        if ($bitlocker) { $lock=[string]$bitlocker.LockStatus;$protection=[string]$bitlocker.ProtectionStatus }
    } catch {}
    if ($logical.DriveType -in @(2,3)) {
        try { $accessible=Test-Path -LiteralPath ($Drive+'\') -PathType Container -ErrorAction Stop } catch {}
    }
    $volumeId=[string]$volume.UniqueId
    if (!$volumeId -and $logical.DriveType -in @(2,3)) {
        try { $volumeId=[string](Get-CimInstance Win32_Volume -Filter ("DriveLetter='"+$Drive+"'") -OperationTimeoutSec 6 -ErrorAction Stop).DeviceID } catch {}
    }
    $reboot=$null
    try {
        $reboot=(Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' -ErrorAction Stop) -or
            (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -ErrorAction Stop)
    } catch {}
    [pscustomobject][ordered]@{
        Computer=$env:COMPUTERNAME;Drive=$Drive;VolumeId=$volumeId;VolumeSerialNumber=[string]$logical.VolumeSerialNumber
        FileSystem=[string]$logical.FileSystem;DriveType=[int]$logical.DriveType;Accessible=$accessible
        LockStatus=$lock;BitLockerProtection=$protection;RequiresRestart=$reboot;HealthStatus=[string]$volume.HealthStatus
        OperationalStatus=@($volume.OperationalStatus | Where-Object { $null -ne $_ });FreeBytes=$logical.FreeSpace
        DiskNumber=if($disk){$disk.Number};DiskId=[string]$disk.UniqueId;BusType=[string]$disk.BusType
        DiskModel=[string]$disk.FriendlyName;MediaType=$mediaType
    }
}

function Get-WinDiagVolumeCorroboration($Volume,[datetime]$Started,[datetime]$Ended) {
    $dirty='UNKNOWN';$dirtyOutput='';$dirtyExit=$null;$hits=@();$limited=$false;$errors=@()
    if (!$Volume) { return [ordered]@{DirtyBit=$dirty;Events=@();EventCoverage='VOLUME_NOT_IDENTIFIED'} }
    if ($Volume.FileSystem -eq 'NTFS' -and $Volume.Accessible -and $Volume.LockStatus -ne 'Locked') {
        try {
            $dirtyOutput=(& (Join-Path ([Environment]::GetFolderPath('System')) 'fsutil.exe') dirty query $Volume.Drive 2>&1 | Out-String).Trim()
            $dirtyExit=$LASTEXITCODE
            if (!$dirtyExit -and $dirtyOutput -match '(?i)is not dirty|не является грязным|не помечен|не поврежд[её]н') { $dirty='NOT_SET' }
            elseif (!$dirtyExit -and $dirtyOutput -match '(?i)is dirty|является грязным|помечен как|поврежд[её]н') { $dirty='SET' }
        } catch { $dirtyOutput=$_.Exception.Message }
    }
    $guid=[regex]::Match([string]$Volume.VolumeId,'(?i)\{[a-f0-9-]{36}\}').Value
    $diskPattern=if($null -ne $Volume.DiskNumber){'(?i)\\Device\\Harddisk'+$Volume.DiskNumber+'(?:\\|[^0-9]|$)'}
    $queries=@(
        @{LogName='System';ProviderName=@('Ntfs','Microsoft-Windows-Ntfs','disk','storahci','stornvme','storport','Microsoft-Windows-StorPort')},
        @{LogName='Application';ProviderName=@('Chkdsk','Microsoft-Windows-Chkdsk','Wininit','Microsoft-Windows-Wininit')}
    )
    foreach ($query in $queries) {
        foreach ($provider in $query.ProviderName) {
            try {
                $events=@(Get-WinEvent -FilterHashtable @{LogName=$query.LogName;ProviderName=$provider;StartTime=$Started.AddMinutes(-10);EndTime=$Ended} -MaxEvents 64 -ErrorAction Stop)
                if ($events.Count -eq 64) { $limited=$true }
                foreach ($event in $events) {
                    $xml=$event.ToXml();$message=[string]$event.Message
                    $text=$xml+" "+$message
                    $match=if($guid -and $text.IndexOf($guid,[StringComparison]::OrdinalIgnoreCase) -ge 0){'VOLUME_GUID'}
                        elseif($diskPattern -and $text -match $diskPattern){'DISK_NUMBER'}
                    if (!$match) { continue }
                    $domain=switch -Regex ($provider) {
                        'Ntfs|Chkdsk|Wininit' {'FILESYSTEM';break}
                        '^disk$' {'STORAGE_DEVICE';break}
                        default {'CONTROLLER_OR_INTERFACE'}
                    }
                    $hits+=[pscustomobject]@{Provider=$event.ProviderName;Id=$event.Id;RecordId=$event.RecordId;Time=$event.TimeCreated.ToString('o');Level=$event.LevelDisplayName;Match=$match;Domain=$domain;Message=$message}
                }
            } catch {
                if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound|NoMatchingProvidersFound') {
                    $errors+=$provider+': '+$_.Exception.Message
                }
            }
        }
    }
    [ordered]@{DirtyBit=$dirty;DirtyExitCode=$dirtyExit;DirtyOutput=$dirtyOutput;Events=@($hits | Sort-Object Provider,RecordId -Unique)
        EventCoverage=if($errors.Count -or $limited){'PARTIAL'}elseif(!$guid -and !$diskPattern){'NO_IDENTITY'}else{'IDENTITY_FILTERED'}
        EventErrors=@($errors);EventLimitReached=$limited;HardwareEvidence='Compare the existing SMART/NVMe report for DiskNumber and DiskId. This is not a filesystem verdict.'}
}

function Find-WinDiagLegacyBitmap($Current,[object[]]$History) {
    if (!$Current.Volume -or !$Current.Volume.VolumeId -or !$Current.Volume.Computer -or
        $Current.Mode -ne 'NTFS_ONLINE' -or $Current.Status -ne 'CLEAN' -or $Current.Execution -ne 'COMPLETED') { return @() }
    @($History | Where-Object {
        $_.Volume -and $_.Volume.Computer -ieq $Current.Volume.Computer -and $_.Volume.VolumeId -ieq $Current.Volume.VolumeId -and
        (!$_.Volume.VolumeSerialNumber -or !$Current.Volume.VolumeSerialNumber -or $_.Volume.VolumeSerialNumber -ieq $Current.Volume.VolumeSerialNumber) -and
        (!$_.Volume.DiskId -or !$Current.Volume.DiskId -or $_.Volume.DiskId -ieq $Current.Volume.DiskId) -and
        $_.Mode -eq 'LEGACY_READ_ONLY' -and $_.Signals.Bitmap.Count -gt 0 -and $_.Execution -eq 'COMPLETED' -and
        $_.EndedAt -and [DateTimeOffset]::Parse($_.EndedAt) -le [DateTimeOffset]::Parse($Current.StartedAt)
    })
}

function Update-WinDiagNtfsHistory($Result) {
    if (!$Result.Volume -or !$Result.Volume.VolumeId -or !$Result.Volume.Computer -or $Result.Execution -ne 'COMPLETED') { return }
    $root=$env:WSD_NTFS_HISTORY_ROOT
    if (!$root -and $env:WSD_APP_EXE) { $root=Join-Path (Split-Path $env:WSD_APP_EXE -Parent) 'Reports\.ntfs-history' }
    if (!$root) { return }
    $hasher=[Security.Cryptography.SHA256]::Create()
    try {
        $key=($Result.Volume.Computer+'|'+$Result.Volume.VolumeId).ToUpperInvariant()
        $key=([BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($key)))).Replace('-','')
    } finally { $hasher.Dispose() }
    $dir=Join-Path $root $key
    try {
        [void][IO.Directory]::CreateDirectory($dir)
        $history=@(Get-ChildItem -LiteralPath $dir -File -Filter '*.json' -ErrorAction Stop |
            Where-Object { $_.Length -le 262144 -and !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
            Sort-Object Name -Descending | Select-Object -First 64 | ForEach-Object {
                try { Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch {}
            })
        $legacy=@(Find-WinDiagLegacyBitmap $Result $history)
        if ($legacy.Count) {
            $Result['HistoricalBitmap']=@($legacy)
            $Result['HistoryNote']='Предыдущее предупреждение BITMAP не подтверждено контрольной онлайн-проверкой'
        }
        $historyEntry=[ordered]@{
            Volume=$Result.Volume;Mode=$Result.Mode;Status=$Result.Status;Execution=$Result.Execution
            StartedAt=$Result.StartedAt;EndedAt=$Result.EndedAt;CaptureId=$Result.CaptureId
            Signals=@{Bitmap=@($Result.Signals.Bitmap)}
        }
        $path=Join-Path $dir (([DateTimeOffset]::UtcNow.ToString('yyyyMMddHHmmssfffffff'))+'-'+[guid]::NewGuid().ToString('N'))
        [IO.File]::WriteAllText($path+'.tmp',($historyEntry | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
        [IO.File]::Move($path+'.tmp',$path+'.json')
    } catch { $Result['HistoryError']=$_.Exception.Message }
}

function New-WinDiagChkdskResult($Plan,$Volume,[bool]$Admin,[datetime]$Start,[datetime]$End,$Run,[string]$CaptureError='') {
    if ($Plan.Status -eq 'READY') {
        $finding=Get-WinDiagChkdskFinding -Mode $Plan.Mode -Stdout $Run.Stdout -Stderr $Run.Stderr -ExitCode $Run.ExitCode -Completed ([bool]$Run.Completed) -Decoded ([bool]$Run.Decoded) -CaptureError $CaptureError
    } else {
        $finding=[ordered]@{Status=$Plan.Status;Execution='NOT_STARTED';Reason=$Plan.Reason;Signals=[ordered]@{};Counters=(Get-WinDiagChkdskCounters '')}
    }
    $finding['SchemaVersion']=1
    $finding['Command']=if($Plan.Arguments.Count){Join-Path ([Environment]::GetFolderPath('System')) 'chkdsk.exe'}
    $finding['Arguments']=@($Plan.Arguments)
    $finding['Mode']=$Plan.Mode;$finding['Volume']=$Volume;$finding['Administrator']=$Admin
    $finding['StartedAt']=$Start.ToString('o');$finding['EndedAt']=$End.ToString('o')
    $finding['DurationSeconds']=($End-$Start).TotalSeconds
    $finding['NativeDurationSeconds']=$Run.DurationSeconds
    $finding['MediaEvidence']=if($null -eq $finding.Counters.BadSectorKiB){'NOT_REPORTED'}
        elseif($finding.Counters.BadSectorKiB -gt 0){'BAD_SECTORS_REPORTED'}
        else{'ZERO_BAD_SECTOR_KIB_REPORTED'}
    $finding['ExitCode']=$Run.ExitCode;$finding['CaptureId']=$Run.CaptureId
    $finding['StdoutEncoding']=$Run.StdoutEncoding;$finding['StderrEncoding']=$Run.StderrEncoding
    $finding['Decoded']=$Run.Decoded
    $finding['Output']=@($Run.Stdout,$Run.Stderr | Where-Object { $_ }) -join [Environment]::NewLine
    $finding['Recommendation']=switch($finding.Status) {
        'REPAIR_REQUIRED' {'Review the verified volume and back up important data before choosing repair.'}
        'OFFLINE_REPAIR_REQUIRED' {'Windows requested offline repair. Review the volume and back up important data before confirming repair.'}
        'INCONCLUSIVE' {'Review the original evidence and repeat the supported diagnostic check if necessary.'}
        'SCAN_FAILED' {'Resolve the reported execution or access issue before repeating the scan.'}
        default {''}
    }
    $finding
}

function Get-WinDiagChkdskDetail($Finding) {
    $text=switch($Finding.Status) {
        'CLEAN' {'Windows проверила файловую систему и не обнаружила проблем.'}
        'REPAIRED_ONLINE' {'Windows исправила нарушения файловой системы в оперативном режиме.'}
        'REPAIR_REQUIRED' {'Windows обнаружила неисправленные нарушения файловой системы.'}
        'OFFLINE_REPAIR_REQUIRED' {'Windows сообщает о необходимости автономного исправления.'}
        'INCONCLUSIVE' {'Результат CHKDSK противоречив или не содержит достаточных доказательств.'}
        'SCAN_FAILED' {'Проверку CHKDSK выполнить не удалось.'}
        'UNSUPPORTED' {'Для этой файловой системы или типа тома проверка недоступна.'}
        default {'Проверка CHKDSK пропущена.'}
    }
    $reason=switch($Finding.Reason) {
        'VOLUME_NOT_IDENTIFIED' {'Не удалось определить том.'}
        'NON_LOCAL_VOLUME' {'Поддерживаются локальные тома.'}
        'BITLOCKER_LOCKED' {'Том заблокирован BitLocker.'}
        'VOLUME_INACCESSIBLE' {'Том недоступен.'}
        'ADMIN_REQUIRED' {'Нужны права администратора.'}
        'WINDOWS_REBOOT_PENDING' {'Windows ожидает перезагрузку.'}
        'FILESYSTEM_NOT_SUPPORTED' {'Файловая система не поддерживается CHKDSK.'}
        default {''}
    }
    $media=if($Finding.Counters.BadSectorKiB -gt 0){
        'CHKDSK сообщил о повреждённых секторах ({0} КиБ). Сверь состояние накопителя по SMART/NVMe.' -f $Finding.Counters.BadSectorKiB
    }
    @($text,$reason,$media,$Finding.HistoryNote | Where-Object { $_ }) -join ' '
}
