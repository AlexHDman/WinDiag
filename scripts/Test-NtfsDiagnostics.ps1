param([string]$FieldArchive)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'embedded\WinStateDiag\NtfsDiagnostics.ps1')
$count=0
function Assert-Equal($actual,$expected,[string]$name) {
    if ($actual -cne $expected) { throw "$name expected [$expected], got [$actual]" }
    $script:count++
    Write-Output "PASS $name"
}
function Assert-Status([string]$name,[string]$text,$exit,[string]$status,[bool]$completed=$true,[bool]$decode=$true,[string]$stderr='',[string]$mode='NTFS_ONLINE') {
    $result=Get-WinDiagChkdskFinding -Mode $mode -Stdout $text -Stderr $stderr -ExitCode $exit -Completed $completed -Decoded $decode
    Assert-Equal $result.Status $status $name
}
$en='Windows has scanned the file system and found no problems.'
$ru='Windows проверила файловую систему и не обнаружила проблем.'
$bitmap='Неверный атрибут BITMAP основной таблицы файлов. Неверная битовая карта тома.'
$after=[Environment]::NewLine
Assert-Status '01 RU clean' $ru 0 CLEAN
Assert-Status '02 EN clean' $en 0 CLEAN
Assert-Status '02 negative offline and repair wording' ($en+$after+'No corruptions were queued for offline repair.'+$after+'No errors were fixed online.') 0 CLEAN
Assert-Status '07 repaired verdict contradicts exit 0' 'Windows found problems and fixed them.' 0 INCONCLUSIVE
Assert-Status '03 legacy BITMAP' $bitmap 3 INCONCLUSIVE $true $true '' LEGACY_READ_ONLY
Assert-Status '04 online BITMAP' $bitmap 3 REPAIR_REQUIRED
Assert-Status '05 online repair' 'Windows found problems and fixed them.' 1 REPAIRED_ONLINE
Assert-Status '06 offline report' 'Corruptions were queued for offline repair.' 3 OFFLINE_REPAIR_REQUIRED
Assert-Status '07 zero exit with errors' 'Windows found problems on the file system.' 0 INCONCLUSIVE
Assert-Status '08 zero exit with no verdict' 'Stage 3' 0 INCONCLUSIVE
$cleanAndZero=@('Обработано файловых записей: 12 345','Обработано поврежденных файловых записей: 0',$ru,'0 КБ в поврежденных секторах','1 234 КБ доступно на диске') -join $after
$result=Get-WinDiagChkdskFinding -Mode NTFS_ONLINE -Stdout $cleanAndZero -ExitCode 0 -Completed $true -Decoded $true
Assert-Equal $result.Status CLEAN '09 zero counters do not trigger a warning'
Assert-Equal $result.Counters.BadFileRecords 0 '09 parsed zero bad file records'
Assert-Equal $result.Counters.FileRecords 12345 '09 parsed total file records'
Assert-Equal $result.Counters.FreeKiB 1234 '09 parsed free KiB'
$result=Get-WinDiagChkdskFinding -Mode NTFS_ONLINE -Stdout ($en+$after+'4 KB in bad sectors.') -ExitCode 0 -Completed $true -Decoded $true
Assert-Equal $result.Counters.BadSectorKiB 4 '10 bad sectors remain separate numeric evidence'
Assert-Equal $result.Status CLEAN '10 independent filesystem verdict when media evidence exists'
$volume=[pscustomobject]@{Drive='E:';DriveType=3;Accessible=$true;RequiresRestart=$false;FileSystem='NTFS';LockStatus='Unlocked';Computer='QA-PC';VolumeId='SYNTHETIC-VOLUME-ONE';VolumeSerialNumber='1234'}
Assert-Equal (Get-WinDiagChkdskPlan E: $volume $false).Reason ADMIN_REQUIRED '11 admin required'
$volume.LockStatus='Locked'
Assert-Equal (Get-WinDiagChkdskPlan E: $volume $true).Reason BITLOCKER_LOCKED '12 BitLocker'
$volume.LockStatus='Unlocked'
foreach($fs in @('FAT32','exFAT')) {
    $volume.FileSystem=$fs
    $argsPlan=Get-WinDiagChkdskPlan E: $volume $true
    Assert-Equal ($argsPlan.Arguments -join ' ') 'E:' "13 $fs plain diagnostics"
}
Assert-Status '14 VSS failure' '' 3 SCAN_FAILED $true $true 'Failed to create a shadow copy.'
Assert-Status '15 interrupted' $en 0 INCONCLUSIVE $false
$volume.FileSystem='NTFS'
$plan=Get-WinDiagChkdskPlan E: $volume $true
Assert-Equal ($plan.Arguments -join ' ') 'E: /scan' '16 selected non-system volume'
Assert-Status '17 incomplete stdout' 'Windows has scanned the file system and' 0 INCONCLUSIVE
Assert-Status '17 clean on stderr only' '' 0 INCONCLUSIVE $true $true $en
Assert-Equal ($plan.Arguments -match '^/(?:f|r|x|b|spotfix|offlinescanandfix|forceofflinefix|perf)$').Count 0 '19 no repair/schedule option'
$start=[DateTime]::Parse('2026-12-04T11:00:00Z')
$current=[ordered]@{Mode='NTFS_ONLINE';Execution='COMPLETED';Status='CLEAN';Volume=$volume;StartedAt=$start.ToString('o')}
$older=[ordered]@{Mode='LEGACY_READ_ONLY';Execution='COMPLETED';Volume=$volume;EndedAt=$start.AddMinutes(-1).ToString('o');Signals=@{Bitmap=@($bitmap)}}
$other=[ordered]@{};foreach($key in $older.Keys){$other[$key]=$older[$key]}
$other['Volume']=[pscustomobject]@{Drive='E:';Computer='QA-PC';VolumeId='SYNTHETIC-VOLUME-TWO';VolumeSerialNumber='8765'}
Assert-Equal @(Find-WinDiagLegacyBitmap $current @($older)).Count 1 '20 related chronological legacy observation'
Assert-Equal @(Find-WinDiagLegacyBitmap $current @($other)).Count 0 '21 same drive letter is a different disk'
$other['Volume']=[pscustomobject]@{Drive='E:';Computer='QA-OTHER';VolumeId=$volume.VolumeId;VolumeSerialNumber=$volume.VolumeSerialNumber}
Assert-Equal @(Find-WinDiagLegacyBitmap $current @($other)).Count 0 '21 same volume ID on a different computer'
$older.EndedAt=$start.AddMinutes(1).ToString('o')
Assert-Equal @(Find-WinDiagLegacyBitmap $current @($older)).Count 0 '21 newer observation does not match'
foreach($encoding in @([Text.Encoding]::Unicode,[Text.Encoding]::UTF8,[Text.Encoding]::GetEncoding(866),[Text.Encoding]::GetEncoding(1251))) {
    $bytes=$encoding.GetPreamble()+$encoding.GetBytes($cleanAndZero)
    $decoded=Convert-WinDiagChkdskBytes $bytes
    Assert-Equal $decoded.Valid $true "22 $($encoding.WebName) valid"
    Assert-Equal $decoded.Text $cleanAndZero "22 $($encoding.WebName) text"
    Assert-Status "22 $($encoding.WebName) finding" $decoded.Text 0 CLEAN $true $decoded.Valid
}
$decoded=Convert-WinDiagChkdskBytes ([byte[]](255,254,65))
Assert-Equal $decoded.Valid $false '23 truncated UTF-16 rejected'
Assert-Status '23 decoder failure cannot produce CLEAN' $en 0 INCONCLUSIVE $true $false
foreach($fs in @('ReFS','UNKNOWN')) {
    $volume.FileSystem=$fs
    Assert-Equal (Get-WinDiagChkdskPlan E: $volume $true).Status UNSUPPORTED "24 $fs unsupported"
}
$volume.FileSystem='NTFS';$volume.RequiresRestart=$true
Assert-Equal (Get-WinDiagChkdskPlan E: $volume $true).Reason WINDOWS_REBOOT_PENDING '24 pending reboot does not schedule'
$volume.RequiresRestart=$false
$current.Status='REPAIR_REQUIRED'
Assert-Equal @(Find-WinDiagLegacyBitmap $current @($older)).Count 0 '25 online problems never suppressed by history'
Assert-Status '25 repeated MFT error remains actionable' 'The volume Bitmap is incorrect.' 3 REPAIR_REQUIRED

# Interpret the exact EXPC step body. Commands are bound to mocks and Windows tools are never invoked.
$script:Capture=$null;$script:SeenStatus=$null;$script:IsAdmin=$true;$script:NtfsEvidence=$null
function Get-WinDiagVolumeEvidence($drive) { return $volume }
function Invoke-NativeWithProgress {
    param($FilePath,$Arguments,$Label,$OverallStart,$OverallEnd,[switch]$Chkdsk)
    $script:Capture=@($FilePath,$Arguments,[bool]$Chkdsk)
    [pscustomobject]@{Stdout=$en;Stderr='';ExitCode=0;DurationSeconds=1;Completed=$true;Decoded=$true;CaptureId='mock'}
}
function Get-WinDiagVolumeCorroboration($volume,$start,$finish) { return @{DirtyBit='UNKNOWN';Events=@()} }
function Update-WinDiagNtfsHistory($result) {}
function Write-Log($line) {}
function Add-Attention($line) {}
function Write-DiagResult($Status,$Message) {}
function Set-CheckStatus($Key,$Status,$Detail) { $script:SeenStatus=[string]$Status }
$tokens=$null;$errors=$null
$file=Join-Path $root 'embedded\EXPC-Diagnostic\EXPC-Diagnostic.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
if($errors){throw ($errors | Out-String)}
$node=$ast.Find({param($n) $n -is [Management.Automation.Language.CommandAst] -and
    $n.GetCommandName() -eq 'Invoke-Step' -and $n.Extent.Text -match "-DeepKey 'CHKDSK'"},$true)
$action=$node.CommandElements | Where-Object {$_ -is [Management.Automation.Language.ScriptBlockExpressionAst]} | Select-Object -Last 1
$startPercent=85;$completePercent=92
$prior=$env:SystemDrive
try {
    $env:SystemDrive='E:'
    & ([ScriptBlock]::Create($action.ScriptBlock.Extent.Text.Substring(1,$action.ScriptBlock.Extent.Text.Length-2)))
} finally { $env:SystemDrive=$prior }
Assert-Equal ([IO.Path]::GetFileName($script:Capture[0])) 'chkdsk.exe' 'EXPC native executable'
Assert-Equal $script:Capture[1] 'E: /scan' 'EXPC uses exact selected arguments'
Assert-Equal $script:Capture[2] $true 'EXPC enables strict stream capture'
Assert-Equal $script:SeenStatus OK 'EXPC integration uses the classified result'
Assert-Equal $script:NtfsEvidence.CaptureId 'mock' 'EXPC result and evidence share CaptureId'
Assert-Equal $script:NtfsEvidence.Output $en 'EXPC JSON retains complete decoded output'

if ($FieldArchive) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=[IO.Compression.ZipFile]::OpenRead($FieldArchive)
    try {
        $found=0
        foreach($entry in $archive.Entries | Where-Object { $_.Name -like '*_Native_*.json' }) {
            $reader=[IO.StreamReader]::new($entry.Open())
            try { $info=$reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            if ($info.Label -notlike 'CHKDSK*') { continue }
            $decoded=@()
            foreach($stream in @('stdout','stderr')) {
                $raw=$archive.GetEntry($entry.FullName.Substring(0,$entry.FullName.Length-5)+'_'+$stream+'.bin')
                if(!$raw){throw "Raw $stream is missing"}
                $inputStream=$raw.Open()
                $memory=[IO.MemoryStream]::new()
                try { $inputStream.CopyTo($memory); $decoded+=Convert-WinDiagChkdskBytes $memory.ToArray() }
                finally { $inputStream.Dispose();$memory.Dispose() }
            }
            $mode=if($info.Arguments -match '(/scan)\b'){'NTFS_ONLINE'}else{'LEGACY_READ_ONLY'}
            $finding=Get-WinDiagChkdskFinding -Mode $mode -Stdout $decoded[0].Text -Stderr $decoded[1].Text -ExitCode $info.ExitCode -Completed $info.ExitCodeKnown -Decoded ($decoded[0].Valid -and $decoded[1].Valid)
            Write-Output ("FIELD mode={0} exit={1} encoding={2} status={3} bitmap={4} bad_sector_kib={5} volume_id=NOT_RECORDED" -f $mode,$info.ExitCode,$decoded[0].Encoding,$finding.Status,$finding.Signals.Bitmap.Count,$finding.Counters.BadSectorKiB)
            $found++
        }
        if (!$found) { throw 'No archived CHKDSK captures' }
    } finally { $archive.Dispose() }
}
Write-Output "PASS $count checks"
