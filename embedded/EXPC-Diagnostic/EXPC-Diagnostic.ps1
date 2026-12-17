#requires -Version 5.0
<#
EXPC Diagnostic v1.5
Read-only diagnostic collector for Windows 10/11.

Release v1.5 — consolidated stable baseline:
- Reports use the project-wide EXPC_DD.MM.YY_HH-mm-ss TXT/JSON naming convention.
- Pending Reboot is split into CBS, Windows Update and PendingFileRenameOperations; PFRO source->target pairs are shown.
- Print Spooler V4Dirs + active RDP redirected printers are recognized as PRINT/RDP CONTEXT instead of an automatic reboot fault.
- Legacy ACPI PS/2 Code 24 placeholders (PNP0303 / PNP0F03) are INFO and no longer raise PnP ATTENTION by themselves.
- Smart Card / CCID log storms are grouped as a peripheral context (count/first/last/example) instead of flooding the System fault list.
- VSS rows map volume GUIDs to drive letters when possible and include shadow-copy count / oldest / newest timestamps.
- Application crash grouping now includes faulting application/module/exception signature instead of grouping only by provider/event ID.
- Microsoft Remote Display Adapter is excluded from the primary GPU and driver inventory tables.
- DISM log evidence is scoped to lines appended during the current ScanHealth run; old historical lines no longer pollute the report.
- CHKDSK key output filters progress lines from the TXT report while the live console progress remains unchanged.
- Deep-check console results print [ OK ] / [ ATTENTION ] / [ ERROR ] with semantic status colors.
- BIOS/driver age flags are REVIEW/INFO, not an automatic system ATTENTION; latest still requires external OEM/WU verification.
- Adds BIOS service-safety context: firmware mode, Secure Boot, TPM and BitLocker state (no recovery keys/secrets are collected).
- Keeps the v1.4.7.1 native-process progress completion hotfix.
- Deep checks remain OFF by default. No repair commands were added.

The script does NOT run repair commands such as:
SFC /scannow
DISM /RestoreHealth
CHKDSK /f
Windows Update reset
TRIM / cleanup / registry changes
#>

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
} catch {}

$ScriptVersion = if($env:WSD_APP_VERSION){$env:WSD_APP_VERSION}else{'1.3'}
$ComputerName  = $env:COMPUTERNAME
$CompanyName   = ''
$StationName   = $ComputerName
$ScriptLaunchTime = Get-Date
$script:ServicingChecks = New-Object System.Collections.ArrayList
Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'Compatibility.psm1') -Force
Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'ReportStorage.psm1') -Force
$ntfsHelper=Join-Path (Split-Path $PSScriptRoot -Parent) 'NtfsDiagnostics.ps1'
if (!(Test-Path -LiteralPath $ntfsHelper)) { $ntfsHelper=Join-Path (Split-Path $PSScriptRoot -Parent) 'WinStateDiag\NtfsDiagnostics.ps1' }
. $ntfsHelper
$script:NtfsEvidence=$null
$RuntimeInfo = Get-CompatRuntimeInfo
$ReportDirectory = Get-WinDiagReportDirectory

# Resolve the CURRENT user's real Desktop directory.
# Universal for different Windows user names and redirected/OneDrive Desktop locations.
$Desktop = [Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory)
if ([string]::IsNullOrWhiteSpace($Desktop)) {
    $Desktop = Join-Path $env:USERPROFILE 'Desktop'
}

# LogPath and StartTime are assigned only after the operator identifies the client/station.
$LogPath   = $null
$StartTime = $null

# Source file must be saved as UTF-8 with BOM for Windows PowerShell 5.1.
# Report is also always written as UTF-8 with BOM.
$script:Utf8Bom = New-Object System.Text.UTF8Encoding($true)
$script:Attention = New-Object System.Collections.Generic.List[string]
$script:Checks = [ordered]@{}
$script:IsAdmin = $false
$script:Mode = 1
$script:DeepChecks = @{
    SFC    = $false
    DISM   = $false
    CHKDSK = $false
}
$script:LastProgressLength = 0
$script:ProgressLineActive = $false

function Test-IsAdmin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Write-Log {
    param([AllowEmptyString()][string]$Text = '')
    [System.IO.File]::AppendAllText(
        $LogPath,
        $Text + [Environment]::NewLine,
        $script:Utf8Bom
    )
}

function Write-Section {
    param([string]$Title)
    Write-Log ''
    Write-Log ('=' * 96)
    Write-Log $Title
    Write-Log ('=' * 96)
}

function Write-ObjectLog {
    param(
        [Parameter(Mandatory=$false)]$InputObject,
        [ValidateSet('List','Table')][string]$Format = 'List'
    )

    if ($null -eq $InputObject) {
        Write-Log '(нет данных)'
        return
    }

    try {
        if ($Format -eq 'Table') {
            $text = ($InputObject | Format-Table -AutoSize | Out-String -Width 500).TrimEnd()
        } else {
            $text = ($InputObject | Format-List | Out-String -Width 500).TrimEnd()
        }

        if ([string]::IsNullOrWhiteSpace($text)) {
            $text = '(нет данных)'
        }
        Write-Log $text
    } catch {
        Write-Log ("Ошибка форматирования: {0}" -f $_.Exception.Message)
    }
}

function Add-Attention {
    param([string]$Text)
    if (-not [string]::IsNullOrWhiteSpace($Text)) {
        [void]$script:Attention.Add($Text)
    }
}

function Set-CheckStatus {
    param(
        [Parameter(Mandatory=$true)][string]$Key,
        [Parameter(Mandatory=$true)]
        [ValidateSet('OK','ATTENTION','ERROR','INFO','REVIEW','HISTORICAL','SKIPPED','NOT TESTED','UNKNOWN','REBOOT_PENDING','SERVICE_ERROR')]
        [string]$Status,
        [string]$Detail = ''
    )

    $script:Checks[$Key] = [PSCustomObject]@{
        Check  = $Key
        Status = $Status
        Detail = $Detail
    }
}

# Microsoft Defender summary (read-only classification of Get-MpComputerStatus
# values). $true/'True' = enabled, $false/'False' = disabled; anything else
# (missing property, $null, unexpected text) = not determined.
function ConvertTo-DefenderFlag {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return [bool]$Value }
    $text = ([string]$Value).Trim()
    if ($text -eq 'True' -or $text -eq '1') { return $true }
    if ($text -eq 'False' -or $text -eq '0') { return $false }
    return $null
}

function Get-DefenderStateSummary {
    param(
        $AntivirusEnabled,
        $AMServiceEnabled,
        $RealTimeProtectionEnabled
    )

    $names = @('Antivirus', 'AMService', 'RealTimeProtection')
    $values = @(
        (ConvertTo-DefenderFlag $AntivirusEnabled),
        (ConvertTo-DefenderFlag $AMServiceEnabled),
        (ConvertTo-DefenderFlag $RealTimeProtectionEnabled)
    )

    $enabled = @()
    $disabled = @()
    $unknown = @()
    for ($i = 0; $i -lt $names.Count; $i++) {
        if ($null -eq $values[$i]) {
            $unknown += $names[$i]
        } elseif ($values[$i]) {
            $enabled += $names[$i]
        } else {
            $disabled += $names[$i]
        }
    }

    $parts = @()
    if ($disabled.Count -gt 0) { $parts += ('отключено — {0}' -f ($disabled -join ', ')) }
    if ($enabled.Count -gt 0) { $parts += ('включено — {0}' -f ($enabled -join ', ')) }
    if ($unknown.Count -gt 0) { $parts += ('не определено — {0}' -f ($unknown -join ', ')) }

    if ($disabled.Count -gt 0) {
        $status = 'ATTENTION'
    } elseif ($unknown.Count -gt 0) {
        $status = 'UNKNOWN'
    } else {
        $status = 'OK'
    }

    [PSCustomObject]@{
        Status   = $status
        Detail   = ('Microsoft Defender: {0}.' -f ($parts -join '; '))
        Enabled  = $enabled
        Disabled = $disabled
        Unknown  = $unknown
    }
}

# Read-only correlation. ActionSuccess describes an action, not absence of an active threat.
function Get-DefenderThreatAssessment {
    param([object[]]$Threats,[object[]]$Detections,[string[]]$Errors=@())
    $rows=@(); $active=0; $conflicts=0; $unknown=0; $history=0; $blocked=0; $unresolved=0
    $ids=@(@($Threats|ForEach-Object {$_.ThreatID})+@($Detections|ForEach-Object {$_.ThreatID})|Where-Object {$null -ne $_}|Sort-Object -Unique)
    foreach($id in $ids){
        $t=@($Threats|Where-Object {$_.ThreatID -eq $id})
        $ds=@($Detections|Where-Object {$_.ThreatID -eq $id})
        $isActive=@($t|Where-Object {$_.IsActive -eq $true}).Count -gt 0
        $knownInactive=$t.Count -gt 0 -and @($t|Where-Object {$_.IsActive -isnot [bool] -or $_.IsActive}).Count -eq 0
        $complete=$ds.Count -gt 0; $historicalOnly=$ds.Count -gt 0; $successfulAction=$false; $pending=$false
        foreach($d in $ds){
            if($d.ActionSuccess -eq $true){$successfulAction=$true}
            $start=$null; $change=$null; $remedy=$null
            try {if($d.InitialDetectionTime){$start=[datetime]$d.InitialDetectionTime};if($d.LastThreatStatusChangeTime){$change=[datetime]$d.LastThreatStatusChangeTime};if($d.RemediationTime){$remedy=[datetime]$d.RemediationTime}} catch {$complete=$false}
            $times=$null -ne $start -and $null -ne $change -and $null -ne $remedy -and $change -ge $start -and $remedy -ge $start -and $remedy -le $change -and $change -le (Get-Date)
            $finished=$d.ThreatStatusID -in @(2,3,4) -and $d.ActionSuccess -eq $true -and $null -ne $d.ThreatStatusErrorCode -and $d.ThreatStatusErrorCode -eq 0 -and $null -ne $d.AdditionalActionsBitMask -and $d.AdditionalActionsBitMask -eq 0 -and $d.CurrentThreatExecutionStatusID -in @(1,4) -and $times
            $contained=$d.ThreatStatusID -eq 6 -and $d.ActionSuccess -eq $true -and $null -ne $d.ThreatStatusErrorCode -and $d.ThreatStatusErrorCode -eq 0 -and $null -ne $d.AdditionalActionsBitMask -and $d.AdditionalActionsBitMask -eq 0 -and $d.CurrentThreatExecutionStatusID -in @(0,1,4) -and $null -ne $start -and $null -ne $change -and $change -ge $start -and $change -le (Get-Date)
            if(!$finished){$complete=$false}
            if(!$finished -and !$contained){$historicalOnly=$false}
            if($d.ThreatStatusID -eq 1 -or ($d.ThreatStatusID -in @(101,102,103,104,105,107) -and !($knownInactive -and $d.ActionSuccess -eq $true)) -or $d.AdditionalActionsBitMask -gt 0 -or $d.CurrentThreatExecutionStatusID -eq 3){$pending=$true}
        }
        $kind=if($isActive){$active++;if($successfulAction){$conflicts++;'ACTIVE_WITH_SUCCESSFUL_ACTION'}else{'ACTIVE'}}elseif($pending){$unresolved++;'UNRESOLVED'}elseif($knownInactive -and $complete){$history++;'HISTORICAL_REMEDIATED'}elseif($knownInactive -and $historicalOnly){$blocked++;'HISTORICAL_BLOCKED'}else{$unknown++;'UNKNOWN'}
        $state=if($isActive){'ACTIVE'}elseif($kind -eq 'HISTORICAL_REMEDIATED'){'REMEDIATED'}elseif($kind -eq 'HISTORICAL_BLOCKED'){'HISTORICAL'}else{'UNKNOWN'}
        $rows += [pscustomobject]@{ThreatID=$id;State=$state;Classification=$kind;IsActive=$isActive;InactiveConfirmed=$knownInactive;DetectionCount=$ds.Count}
    }
    if(@($Threats|Where-Object {$null -eq $_.ThreatID}).Count -or @($Detections|Where-Object {$null -eq $_.ThreatID}).Count){$unknown++}
    $limited=$Errors.Count -gt 0 -or $unknown -gt 0 -or $conflicts -gt 0
    $status=if($active -gt 0 -or $unresolved -gt 0){'ATTENTION'}elseif($limited){'UNKNOWN'}elseif($history -gt 0 -or $blocked -gt 0){'HISTORICAL'}else{'OK'}
    $detail="Угрозы Defender: активных=$active; незавершённых=$unresolved; подтверждённо устранённых=$history; исторических блокировок=$blocked; неопределённых=$unknown."
    if($conflicts){$detail+=' Есть успешное действие при IsActive=True; устранение не подтверждено.'}
    if($Errors.Count){$detail+=' Часть данных недоступна; подробности в диагностическом журнале.'}
    [pscustomobject]@{Status=$status;Detail=$detail;Coverage=$(if($limited){'LIMITED'}else{'COMPLETE'});Rows=$rows}
}

function Get-ObservedFileEvidence {
    param([string]$Path)
    $r=[ordered]@{Path=$Path;CollectedAt=(Get-Date).ToString('o');Exists=$null;SHA256=$null;FileVersion=$null;Publisher=$null;SignatureStatus='UNKNOWN';Signer=$null;Error=$null;HashScope='File bytes at collection time, NOT the detection-time bytes'}
    if($Path -notmatch '^[A-Za-z]:\\'){ $r.Error='Unsupported/nonlocal resource; not opened';return [pscustomobject]$r }
    try {
        $r.Exists=Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction Stop
        if(!$r.Exists){return [pscustomobject]$r}
        $item=Get-Item -LiteralPath $Path -ErrorAction Stop
        $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        $sha=[Security.Cryptography.SHA256]::Create()
        try {$r.SHA256=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','')}finally{$stream.Dispose();$sha.Dispose()}
        $r.FileVersion=$item.VersionInfo.FileVersion;$r.Publisher=$item.VersionInfo.CompanyName
        try {$sig=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop;$r.SignatureStatus=[string]$sig.Status;if($sig.SignerCertificate){$r.Signer=$sig.SignerCertificate.Subject}}catch{$r.SignatureStatus='UNAVAILABLE'}
    } catch {$r.Error=$_.Exception.Message}
    [pscustomobject]$r
}
function Get-DefenderFileEvidence {
    param([object[]]$Threats,[object[]]$Detections,[string]$CurrentPath=$env:WSD_APP_EXE)
    $current=if($CurrentPath){Get-ObservedFileEvidence $CurrentPath}else{$null}
    $rows=@();$seen=@{}
    foreach($record in @($Threats)+@($Detections)){
        foreach($resource in @($record.Resources)){
            $path=([string]$resource) -replace '^(?i)file:_',''
            $key=([string]$record.ThreatID)+'|'+$path
            if($seen.ContainsKey($key)){continue};$seen[$key]=$true
            $file=Get-ObservedFileEvidence $path
            $samePath=$CurrentPath -and $path -ieq $CurrentPath
            $sameHash=$null -ne $file.SHA256 -and $null -ne $current -and $null -ne $current.SHA256 -and $file.SHA256 -eq $current.SHA256
            $threat=@($Threats|Where-Object {$_.ThreatID -eq $record.ThreatID}|Select-Object -First 1)
            $detection=@($Detections|Where-Object {$_.ThreatID -eq $record.ThreatID})
            $rows+=[pscustomobject]@{ThreatID=$record.ThreatID;ThreatName=$(if($threat.Count){$threat[0].ThreatName}else{$null});Resource=[string]$resource;ObservedFile=$file;MatchesCurrentPath=[bool]$samePath;MatchesCurrentBytes=[bool]$sameHash;CurrentFileVersion=$(if($current){$current.FileVersion}else{$null});DetectionVersion='UNKNOWN unless detection-time hash/version independently available';Review=$(if($samePath -or $sameHash){'EXPC detection: submit evidence to Microsoft; false positive UNCONFIRMED, no safety override'}else{'Preserve Defender assessment'});Actions=$detection}
        }
    }
    [pscustomobject]@{CurrentExecutable=$current;Resources=$rows;SubmissionUrl='https://www.microsoft.com/en-us/wdsi/filesubmission';AutomaticSubmission=$false;QuarantineChanged=$false}
}
function Get-ServicingHistoryEvidence {
    $errors=@();$updates=@();$events=@();$since=(Get-Date).AddDays(-30)
    try{$updates=@(Get-HotFix -ErrorAction Stop|Select-Object HotFixID,Description,InstalledOn)}catch{$errors+=$_.Exception.Message}
    try{$events=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-WindowsUpdateClient';StartTime=$since} -MaxEvents 512 -ErrorAction Stop|Select-Object Id,TimeCreated,Message)}catch{if($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound'){$errors+=$_.Exception.Message}}
    [pscustomobject]@{RequestedFrom=$since.ToString('o');RequestedTo=(Get-Date).ToString('o');Returned=$events.Count;Limit=512;PossiblyTruncated=($events.Count -eq 512);OldestReturned=($events|Sort-Object TimeCreated|Select-Object -First 1 -ExpandProperty TimeCreated);Updates=$updates;Events=$events;Errors=$errors;Causality='UNKNOWN; temporal correlation does not prove an update caused corruption'}
}

function Get-DefenderThreatEvidence {
    $threats=@(); $detections=@(); $errors=@()
    try {$threats=@(Get-MpThreat -ErrorAction Stop | Select-Object ThreatID,ThreatName,SeverityID,CategoryID,IsActive,DidThreatExecute,Resources)}
    catch {$errors+=('Get-MpThreat: '+$_.Exception.Message)}
    try {$detections=@(Get-MpThreatDetection -ErrorAction Stop | Select-Object DetectionID,ThreatID,InitialDetectionTime,LastThreatStatusChangeTime,RemediationTime,ThreatStatusID,ThreatStatusErrorCode,CurrentThreatExecutionStatusID,CleaningActionID,ActionSuccess,AdditionalActionsBitMask,Resources)}
    catch {$errors+=('Get-MpThreatDetection: '+$_.Exception.Message)}
    $assessment=Get-DefenderThreatAssessment -Threats $threats -Detections $detections -Errors $errors
    [pscustomobject]@{CollectedAt=(Get-Date).ToString('o');Threats=$threats;Detections=$detections;Errors=$errors;Assessment=$assessment;FileEvidence=(Get-DefenderFileEvidence $threats $detections)}
}

function Write-DiagResult {
    param(
        [ValidateSet('OK','ATTENTION','ERROR','INFO','REVIEW','HISTORICAL','UNKNOWN','SKIPPED')]
        [string]$Status,
        [string]$Message
    )

    $color = switch ($Status) {
        'OK'        { 'Green' }
        'ATTENTION' { 'DarkYellow' }
        'ERROR'     { 'Red' }
        'INFO'      { 'Cyan' }
        'HISTORICAL' { 'DarkYellow' }
        'REVIEW'    { 'Yellow' }
        default     { 'Gray' }
    }

    Write-Host ("[ {0} ] " -f $Status) -ForegroundColor $color -NoNewline
    Write-Host $Message
}

function Short-Message {
    param([string]$Text, [int]$Max = 1800)

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return ''
    }

    $t = (($Text -replace '\r?\n', ' ') -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) {
        return $t.Substring(0, $Max) + ' ...'
    }
    return $t
}

function ConvertTo-SafeFileToken {
    param(
        [AllowEmptyString()][string]$Text,
        [string]$Fallback = ''
    )

    $value = [string]$Text
    if ([string]::IsNullOrWhiteSpace($value)) {
        $value = [string]$Fallback
    }

    $value = $value.Trim()
    $value = $value -replace '[\\/:*?"<>|]', '_'
    $value = $value -replace '\s+', '_'
    $value = $value -replace '_{2,}', '_'
    $value = $value -replace '^_+|_+$', ''
    $value = $value.Trim().TrimEnd('.')

    if ($value -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$') {
        $value = '_' + $value
    }

    return $value
}

function New-ExpcDiagnosticReportBaseName {
    param(
        [AllowEmptyString()][string]$Client,
        [Parameter(Mandatory=$true)][string]$Computer,
        [Parameter(Mandatory=$true)][datetime]$RunStartedAt
    )

    return New-WinDiagReportBaseName -Prefix EXPC -RunStartedAt $RunStartedAt
}

function Read-YesNoDefaultNo {
    param([string]$Prompt)

    $a = Read-Host ("{0} [y/N]" -f $Prompt)
    return ($a.Trim().ToLowerInvariant() -in @('y','yes','д','да'))
}

function Get-FileLengthSafe {
    param([string]$Path)
    try {
        if (Test-Path -LiteralPath $Path) {
            return (Get-Item -LiteralPath $Path -ErrorAction Stop).Length
        }
    } catch {}
    return 0L
}

function Read-BytesShared {
    param(
        [string]$Path,
        [long]$Offset = 0
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return [byte[]]@()
    }

    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream(
            $Path,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )

        if ($Offset -lt 0 -or $Offset -gt $fs.Length) {
            $Offset = 0
        }

        [void]$fs.Seek($Offset, [System.IO.SeekOrigin]::Begin)
        $remaining = [int][Math]::Min(($fs.Length - $Offset), [int]::MaxValue)
        if ($remaining -le 0) {
            return [byte[]]@()
        }

        $buffer = New-Object byte[] $remaining
        $read = $fs.Read($buffer, 0, $remaining)

        if ($read -eq $buffer.Length) {
            return $buffer
        }

        if ($read -le 0) {
            return [byte[]]@()
        }

        $trimmed = New-Object byte[] $read
        [Array]::Copy($buffer, $trimmed, $read)
        return $trimmed
    } catch {
        return [byte[]]@()
    } finally {
        if ($null -ne $fs) {
            $fs.Dispose()
        }
    }
}

function Get-LocalizedTextDecodeScore {
    param([string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return -100000
    }

    $score = 0
    $score += ([regex]::Matches($Text, '[А-Яа-яЁё]').Count * 3)
    $score += ([regex]::Matches($Text, '[A-Za-z0-9]').Count)
    $score -= ([regex]::Matches($Text, '[\u2500-\u257F]').Count * 8)
    $score -= ([regex]::Matches($Text, [char]0xFFFD).Count * 20)

    $patterns = @(
        'Windows', 'провер', 'ошиб', 'файл', 'систем', 'диск', 'сектор',
        'заверш', 'ресурс', 'защит', 'компонент', 'повреж', 'наруш'
    )

    foreach ($p in $patterns) {
        if ($Text -match $p) {
            $score += 25
        }
    }

    return $score
}

function Convert-BytesToTextAuto {
    param([byte[]]$Bytes)

    if ($null -eq $Bytes -or $Bytes.Length -eq 0) {
        return ''
    }

    if ($Bytes.Length -ge 3 -and
        $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        return (New-Object System.Text.UTF8Encoding($false)).GetString($Bytes, 3, $Bytes.Length - 3)
    }

    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        return [System.Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2)
    }

    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) {
        return [System.Text.Encoding]::BigEndianUnicode.GetString($Bytes, 2, $Bytes.Length - 2)
    }

    # Redirected SFC often produces UTF-16 without a BOM.
    $sample = [Math]::Min($Bytes.Length, 4096)
    $evenNulls = 0
    $oddNulls = 0
    $oddLow = 0; $evenLow = 0
    $pairs = [Math]::Floor($sample / 2)

    if ($pairs -gt 0) {
        for ($i = 0; $i -lt ($pairs * 2); $i += 2) {
            if ($Bytes[$i] -eq 0) { $evenNulls++ }
            if ($Bytes[$i + 1] -eq 0) { $oddNulls++ }
            if ($Bytes[$i] -le 9) { $evenLow++ }
            if ($Bytes[$i + 1] -le 9) { $oddLow++ }
        }

        if ((($oddNulls / $pairs) -gt 0.20 -and ($evenNulls / $pairs) -lt 0.10) -or
            ($pairs -ge 4 -and ($oddLow / $pairs) -gt 0.8 -and ($evenLow / $pairs) -lt 0.2)) {
            return [System.Text.Encoding]::Unicode.GetString($Bytes)
        }
        if (($evenNulls / $pairs) -gt 0.20 -and ($oddNulls / $pairs) -lt 0.10) {
            return [System.Text.Encoding]::BigEndianUnicode.GetString($Bytes)
        }
    }

    try {
        $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
        return $strictUtf8.GetString($Bytes)
    } catch {}

    # Russian Windows tools are inconsistent under redirection. On tested PCs
    # CHKDSK produced ANSI/1251 while other console output may use OEM/866.
    # Decode both and select the version that looks like readable localized text.
    $ansiText = ''
    $oemText = ''

    try {
        $ansiCp = [System.Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage
        $ansiText = [System.Text.Encoding]::GetEncoding($ansiCp).GetString($Bytes)
    } catch {}

    try {
        $oemCp = [System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage
        $oemText = [System.Text.Encoding]::GetEncoding($oemCp).GetString($Bytes)
    } catch {}

    if (-not [string]::IsNullOrWhiteSpace($ansiText) -and
        -not [string]::IsNullOrWhiteSpace($oemText)) {
        $ansiScore = Get-LocalizedTextDecodeScore -Text $ansiText
        $oemScore = Get-LocalizedTextDecodeScore -Text $oemText
        if ($ansiScore -ge $oemScore) { return $ansiText }
        return $oemText
    }

    if (-not [string]::IsNullOrWhiteSpace($ansiText)) { return $ansiText }
    if (-not [string]::IsNullOrWhiteSpace($oemText)) { return $oemText }

    try { return [System.Text.Encoding]::Default.GetString($Bytes) } catch { return '' }
}

function Read-TextFileAuto {
    param(
        [string]$Path,
        [long]$Offset = 0
    )

    $bytes = Read-BytesShared -Path $Path -Offset $Offset
    return Convert-BytesToTextAuto -Bytes $bytes
}

function Get-LatestPercentFromText {
    param([string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return $null
    }

    $matches = [regex]::Matches($Text, '(?<!\d)(\d{1,3}(?:[\.,]\d+)?)\s*%')
    if ($matches.Count -eq 0) {
        return $null
    }

    for ($i = $matches.Count - 1; $i -ge 0; $i--) {
        $raw = $matches[$i].Groups[1].Value -replace ',', '.'
        $value = 0.0
        if ([double]::TryParse(
            $raw,
            [System.Globalization.NumberStyles]::Float,
            [System.Globalization.CultureInfo]::InvariantCulture,
            [ref]$value
        )) {
            if ($value -ge 0 -and $value -le 100) {
                return $value
            }
        }
    }

    return $null
}

function Format-ProgressTrack {
    param(
        [double]$Percent,
        [int]$Width = 40
    )

    if ($Percent -lt 0) { $Percent = 0 }
    if ($Percent -gt 100) { $Percent = 100 }

    $fill = [int][Math]::Round(($Percent / 100.0) * $Width)
    $chars = New-Object char[] $Width

    for ($i = 0; $i -lt $Width; $i++) {
        $chars[$i] = if ($i -lt $fill) { '=' } else { ' ' }
    }

    return ('[' + (-join $chars) + ']')
}

function Format-LiveProgressLine {
    param(
        [string]$Label,
        $Percent,
        [TimeSpan]$Elapsed
    )

    $trackPercent = 0.0
    $percentText = '  --.-%'
    if ($null -ne $Percent) {
        $trackPercent = [Math]::Max(0.0, [Math]::Min(100.0, [double]$Percent))
        $percentText = ("{0,6:0.0}%" -f $trackPercent)
    }

    $track = Format-ProgressTrack -Percent $trackPercent
    $elapsedMinutes = [int][Math]::Floor($Elapsed.TotalMinutes)
    $elapsedText = "{0:00}:{1:00}" -f $elapsedMinutes, $Elapsed.Seconds
    return ("{0}  {1}  {2}  {3}" -f $track, $percentText, $elapsedText, $Label)
}

function Get-InteractiveProgressConsoleWidth {
    try {
        if ($Host.Name -ne 'ConsoleHost') { return 0 }
        if ([Console]::IsOutputRedirected) { return 0 }
        $width = [int][Console]::BufferWidth
        if ($width -lt 20) { return 0 }
        return $width
    } catch {
        return 0
    }
}

function Show-LiveProgress {
    param(
        [string]$Label,
        $Percent,
        [TimeSpan]$Elapsed,
        [switch]$Complete
    )

    $line = Format-LiveProgressLine -Label $Label -Percent $Percent -Elapsed $Elapsed
    $consoleWidth = Get-InteractiveProgressConsoleWidth

    # A carriage return can only repaint the current physical console row. If the
    # line would wrap, or output is redirected/non-interactive, suppress periodic
    # frames and emit one compact completion line instead.
    if ($consoleWidth -le 0 -or $line.Length -ge $consoleWidth) {
        if ($script:ProgressLineActive) {
            try { [Console]::WriteLine() } catch {}
        }
        $script:ProgressLineActive = $false
        $script:LastProgressLength = 0

        if ($Complete) {
            $elapsedMinutes = [int][Math]::Floor($Elapsed.TotalMinutes)
            $elapsedText = "{0:00}:{1:00}" -f $elapsedMinutes, $Elapsed.Seconds
            Write-Host ("Completed  {0}  {1}" -f $elapsedText, $Label) -ForegroundColor Cyan
        }
        return
    }

    # Erase any characters left by a longer previous line.
    $pad = ''
    if ($script:LastProgressLength -gt $line.Length) {
        $pad = ' ' * ($script:LastProgressLength - $line.Length)
    }
    $script:LastProgressLength = $line.Length

    try {
        [Console]::Write(("`r{0}{1}" -f $line, $pad))
        $script:ProgressLineActive = $true

        if ($Complete) {
            [Console]::WriteLine()
            $script:LastProgressLength = 0
            $script:ProgressLineActive = $false
        }
    } catch {
        $script:LastProgressLength = 0
        $script:ProgressLineActive = $false
        if ($Complete) {
            $elapsedMinutes = [int][Math]::Floor($Elapsed.TotalMinutes)
            $elapsedText = "{0:00}:{1:00}" -f $elapsedMinutes, $Elapsed.Seconds
            Write-Host ("Completed  {0}  {1}" -f $elapsedText, $Label) -ForegroundColor Cyan
        }
    }
}

function Invoke-NativeWithProgress {
    param(
        [Parameter(Mandatory=$true)][string]$FilePath,
        [Parameter(Mandatory=$true)][string]$Arguments,
        [Parameter(Mandatory=$true)][string]$Label,
        [int]$OverallStart = -1,
        [int]$OverallEnd   = -1,
        [switch]$Chkdsk
    )

    $tempRoot = Join-Path $env:TEMP 'EXPC-Diagnostic'
    if (-not (Test-Path -LiteralPath $tempRoot)) {
        New-Item -Path $tempRoot -ItemType Directory -Force | Out-Null
    }

    $id = [Guid]::NewGuid().ToString('N')
    $stdoutPath = Join-Path $tempRoot ($id + '.out')
    $stderrPath = Join-Path $tempRoot ($id + '.err')
    $durableCapture=$Chkdsk -and $ReportDirectory -and (Test-Path -LiteralPath $ReportDirectory)
    if ($durableCapture) {
        $captureBase=Join-Path $ReportDirectory ($ReportBaseName+'_Native_'+$id)
        $stdoutPath=$captureBase+'_stdout.bin'
        $stderrPath=$captureBase+'_stderr.bin'
        [ordered]@{Command=$FilePath;Arguments=$Arguments;Label=$Label;CaptureId=$id;StartedAt=(Get-Date).ToString('o');Execution='CAPTURING';ExitCodeKnown=$false} |
            ConvertTo-Json -Depth 4 | Set-Content -LiteralPath ($captureBase+'.json') -Encoding UTF8 -ErrorAction Stop
    }
    $inputPath = Join-Path $tempRoot ($id + '.stdin')

    $proc = $null
    $processId = $null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $lastPercent = $null
    $chkdskStage=''
    $exitCode=$null; $exitCodeKnown=$false
    # Keep the final command transcript intact. Send only new text to the A9 viewer.
    $streamState=@{stdout='';stderr='';phase=$null;pct=$null}
    $emitFrame={
        param([string]$outText,[string]$errText,[bool]$isEnd)
        if(!$isEnd -and $outText -ceq $streamState.stdout -and $errText -ceq $streamState.stderr){return}
        $restart=(!$outText.StartsWith($streamState.stdout,[StringComparison]::Ordinal) -or !$errText.StartsWith($streamState.stderr,[StringComparison]::Ordinal))
        $outDelta=if($restart){$outText}else{$outText.Substring($streamState.stdout.Length)}
        $errDelta=if($restart){$errText}else{$errText.Substring($streamState.stderr.Length)}
        $streamState.stdout=$outText
        $streamState.stderr=$errText
        $phaseText=$outText
        if($Chkdsk){
            $hits=[regex]::Matches($outText,'(?im)(?:^|[\r\n])\s*(?:Stage|Этап|Стадия)\s+(\d+)\s*[:.]')
            if($hits.Count){
                $hit=$hits[$hits.Count-1]; $phaseText=$outText.Substring($hit.Index)
                $streamState.phase=[int]$hit.Groups[1].Value
            }
            # Keep stage-local progress separate from a reported Total percentage.
            $phaseText=$phaseText -replace '(?i)(?:Total|Всего|Общий прогресс)\s*[:=]?\s*\d+(?:[.,]\d+)?\s*%',''
        }
        $v=Get-LatestPercentFromText -Text $phaseText
        if($errDelta -and !$outDelta){$ev=Get-LatestPercentFromText -Text $errText;if($null -ne $ev){$v=$ev}}
        $streamState.pct=$v
        $n=[Math]::Max($outDelta.Length,$errDelta.Length)
        for($j=0;$j -lt [Math]::Max(1,$n);$j+=8192){
            $obj=[ordered]@{label=$Label;phase=$streamState.phase;pct=$v;reset=($restart -and $j -eq 0);end=$isEnd;code=$exitCode
                out=if($j -lt $outDelta.Length){$outDelta.Substring($j,[Math]::Min(8192,$outDelta.Length-$j))}else{''}
                err=if($j -lt $errDelta.Length){$errDelta.Substring($j,[Math]::Min(8192,$errDelta.Length-$j))}else{''}
            }
            [Console]::Out.WriteLine('WSD_A9|'+($obj|ConvertTo-Json -Compress))
        }
        [Console]::Out.Flush()
    }


    try {
        Write-Host ''

        $processOptions=@{}
        if ($Chkdsk) {
            [IO.File]::WriteAllBytes($inputPath,[byte[]]@())
            $processOptions['RedirectStandardInput']=$inputPath
        }
        $proc = Start-Process @processOptions `
            -FilePath $FilePath `
            -ArgumentList $Arguments `
            -RedirectStandardOutput $stdoutPath `
            -RedirectStandardError $stderrPath `
            -WindowStyle Hidden -ErrorAction Stop `
            -PassThru

        $processId = [int]$proc.Id

        # Follow the actual OS PID. On Windows PowerShell 5.1 the Process object
        # returned by Start-Process can remain stale after some native tools exit.
        while ($true) {
            Start-Sleep -Milliseconds 350

            $textNow = Read-TextFileAuto -Path $stdoutPath
            $errNow=Read-TextFileAuto -Path $stderrPath
            & $emitFrame $textNow $errNow $false
            $lastPercent=$streamState.pct
            if($null -ne $streamState.phase){$chkdskStage=' ['+$streamState.phase+']'}

            Show-LiveProgress -Label $Label -Percent $lastPercent -Elapsed $sw.Elapsed

            # Emit interpolated WSD_PROGRESS for Rust GUI when overall range is known
            if ($OverallStart -ge 0 -and $OverallEnd -ge 0 -and $null -ne $lastPercent) {
                $span = $OverallEnd - $OverallStart
                $interpolated = [math]::Floor($OverallStart + ($span * $lastPercent / 100.0))
                if ($interpolated -lt $OverallStart) { $interpolated = $OverallStart }
                if ($interpolated -ge $OverallEnd)   { $interpolated = $OverallEnd - 1 }
                [Console]::Out.WriteLine(('WSD_PROGRESS|{0}|{1}{3} — {2:n0}%' -f $interpolated, $Label, $lastPercent,$chkdskStage))
                [Console]::Out.Flush()
            }

            $alive = $false
            try {
                $alive = ($null -ne (Get-Process -Id $processId -ErrorAction SilentlyContinue))
            } catch {
                $alive = $false
            }

            if (-not $alive) { break }
        }

        # Never block indefinitely after the native process disappeared.
        $waitCompleted = $false
        try { $waitCompleted = $proc.WaitForExit(5000) } catch {}
        try { $proc.Refresh() } catch {}

        $exitCode = $null
        $exitCodeKnown = $false
        try {
            if ($proc.HasExited) {
                $exitCode = [int]$proc.ExitCode
                $exitCodeKnown = $true
            }
        } catch {}

        # Give redirected output a short settling window.
        $lastSize = -1L
        for ($i = 0; $i -lt 10; $i++) {
            $currentSize = 0L
            try {
                if (Test-Path -LiteralPath $stdoutPath) {
                    $currentSize += (Get-Item -LiteralPath $stdoutPath -ErrorAction SilentlyContinue).Length
                }
                if (Test-Path -LiteralPath $stderrPath) {
                    $currentSize += (Get-Item -LiteralPath $stderrPath -ErrorAction SilentlyContinue).Length
                }
            } catch {}

            if ($currentSize -eq $lastSize) { break }
            $lastSize = $currentSize
            Start-Sleep -Milliseconds 150
        }

        $sw.Stop()

        $outDecoded=$null;$errDecoded=$null
        if ($Chkdsk) {
            if (!(Test-Path -LiteralPath $stdoutPath) -or !(Test-Path -LiteralPath $stderrPath)) {
                throw 'Перенаправленный вывод CHKDSK недоступен.'
            }
            $outDecoded=Convert-WinDiagChkdskBytes ([IO.File]::ReadAllBytes($stdoutPath))
            $errDecoded=Convert-WinDiagChkdskBytes ([IO.File]::ReadAllBytes($stderrPath))
            $finalOut=$outDecoded.Text;$finalErr=$errDecoded.Text
        } else {
            $finalOut=Read-TextFileAuto -Path $stdoutPath
            $finalErr=Read-TextFileAuto -Path $stderrPath
        }
        & $emitFrame $finalOut $finalErr $true
        $combined = $finalOut

        if (-not [string]::IsNullOrWhiteSpace($finalErr)) {
            if (-not [string]::IsNullOrWhiteSpace($combined)) {
                $combined += [Environment]::NewLine
            }
            $combined += $finalErr
        }

        # The native process has already disappeared from the OS process table,
        # so execution is complete. Some native tools leave a
        # stale percentage in redirected output (for example 13%) even though the
        # command finished normally. Do not let that stale parser value freeze the UI.
        #
        # 100% here means "process execution completed" only. Diagnostic health is
        # still determined independently by semantic output + ExitCode below.
        $finalPercent = 100.0

        Show-LiveProgress -Label $Label -Percent $finalPercent -Elapsed $sw.Elapsed -Complete

        return [PSCustomObject]@{
            ProcessId     = $processId
            ExitCode      = $exitCode
            ExitCodeKnown = $exitCodeKnown
            WaitCompleted = $waitCompleted
            Text          = $combined
            Duration      = $sw.Elapsed
            DurationSeconds = $sw.Elapsed.TotalSeconds
            CaptureId     = $id
            Completed     = $waitCompleted -or $exitCodeKnown
            Stdout        = $finalOut
            Stderr        = $finalErr
            Decoded       = $outDecoded.Valid -and $errDecoded.Valid
            StdoutEncoding = $outDecoded.Encoding
            StderrEncoding = $errDecoded.Encoding
        }
    } catch {
        if ($sw.IsRunning) { $sw.Stop() }
        Show-LiveProgress -Label $Label -Percent $lastPercent -Elapsed $sw.Elapsed -Complete
        throw
    } finally {
        $rawCaptureFailed=$false
        if($ReportDirectory -and $Label -match '^(SFC|DISM|CHKDSK)') {
            $nativeId=$id
            foreach($pair in @(@('stdout',$stdoutPath),@('stderr',$stderrPath))) {
                if ($durableCapture) { continue }
                try { if(Test-Path -LiteralPath $pair[1]) { Copy-Item -LiteralPath $pair[1] -Destination (Join-Path $ReportDirectory ($ReportBaseName+'_Native_'+$nativeId+'_'+$pair[0]+'.bin')) -ErrorAction Stop } }
                catch { $rawCaptureFailed=$true; Write-Log ('[ERROR] Не сохранён исходный вывод команды; временный файл сохранён: '+$pair[1]+'; '+$_.Exception.Message) }
            }
            try {
            [ordered]@{Command=$FilePath;Arguments=$Arguments;Label=$Label;CaptureId=$nativeId;Execution=$(if($exitCodeKnown){'COMPLETED'}else{'INCOMPLETE'});EndedAt=(Get-Date).ToString('o');ExitCode=$exitCode;ExitCodeKnown=$exitCodeKnown} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $ReportDirectory ($ReportBaseName+'_Native_'+$nativeId+'.json')) -Encoding UTF8 -ErrorAction Stop
            } catch { Write-Log ('[ERROR] Не сохранены метаданные команды: '+$_.Exception.Message) }
        }
        $tempFiles=if($durableCapture){@($inputPath)}else{@($stdoutPath,$stderrPath,$inputPath)}
        foreach ($f in $tempFiles) {
            try {
                if (!$rawCaptureFailed -and (Test-Path -LiteralPath $f)) {
                    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
                }
            } catch {}
        }
    }
}

function Get-MeaningfulNativeLines {
    param(
        [string]$Text,
        [int]$MaxLines = 20
    )

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return @()
    }

    $lines = @($Text -split '\r?\n' | ForEach-Object { $_.TrimEnd() } | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and
        $_ -notmatch '^\s*\[[=\s]*\d{1,3}(?:[\.,]\d+)?%[=\s]*\]\s*$' -and
        $_ -notmatch '^\s*Progress:\s' -and
        $_ -notmatch '^\s*Ход выполнения:' -and
        $_ -notmatch '^\s*Progress completed:'
    })

    if ($lines.Count -le $MaxLines) {
        return $lines
    }

    return @($lines | Select-Object -Last $MaxLines)
}

function Get-PendingRebootState {
    $cbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    $wu  = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'

    $pfroRaw = @()
    try {
        $p = Get-ItemProperty `
            'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' `
            -Name PendingFileRenameOperations `
            -ErrorAction Stop
        $pfroRaw = @($p.PendingFileRenameOperations)
    } catch {}

    $pairs = @()
    if ($pfroRaw.Count -gt 0) {
        for ($i = 0; $i -lt $pfroRaw.Count; $i += 2) {
            $src = [string]$pfroRaw[$i]
            $dst = if (($i + 1) -lt $pfroRaw.Count) { [string]$pfroRaw[$i + 1] } else { '' }
            $pairs += [PSCustomObject]@{
                Source = $src
                Target = $dst
            }
        }
    }

    $v4Pairs = @(
        $pairs | Where-Object {
            ([string]$_.Source -match '(?i)\\Windows\\System32\\spool\\V4Dirs\\') -or
            ([string]$_.Target -match '(?i)\\Windows\\System32\\spool\\V4Dirs\\')
        }
    )

    $v4Guids = @(
        foreach ($pair in $v4Pairs) {
            foreach ($path in @([string]$pair.Source, [string]$pair.Target)) {
                $m = [regex]::Match($path, '(?i)\\V4Dirs\\\{?([0-9A-Fa-f-]{36})\}?\\')
                if ($m.Success) { $m.Groups[1].Value.ToUpperInvariant() }
            }
        }
    ) | Sort-Object -Unique

    $rdpPrinters = @()
    try {
        $rdpPrinters = @(
            Get-CompatInstance Win32_Printer -ErrorAction Stop |
            Where-Object {
                ([string]$_.PortName -match '^(?i)TS\d+') -or
                ([string]$_.Name -match '(?i)перенаправлено|redirected')
            } |
            Select-Object Name, PortName, DriverName
        )
    } catch {}

    $reasons = @()
    if ($cbs) { $reasons += 'CBS RebootPending' }
    if ($wu)  { $reasons += 'Windows Update RebootRequired' }
    if ($pairs.Count -gt 0) { $reasons += 'PendingFileRenameOperations' }

    $onlyPrintRdp = (
        -not $cbs -and -not $wu -and
        $pairs.Count -gt 0 -and
        $v4Pairs.Count -eq $pairs.Count -and
        $rdpPrinters.Count -gt 0
    )

    $classification = if ($onlyPrintRdp) {
        'PRINT/RDP CONTEXT'
    } elseif ($pairs.Count -gt 0 -and $v4Pairs.Count -eq $pairs.Count) {
        'PRINT SPOOLER / V4 DRIVER CONTEXT'
    } elseif ($cbs -or $wu) {
        'SERVICING REBOOT'
    } elseif ($pairs.Count -gt 0) {
        'FILE RENAME PENDING'
    } else {
        'NONE'
    }

    return [PSCustomObject]@{
        Pending                    = ($reasons.Count -gt 0)
        Reasons                    = ($reasons -join '; ')
        CBSRebootPending           = [bool]$cbs
        WindowsUpdateRebootRequired= [bool]$wu
        PendingFileRenameCount     = $pairs.Count
        PendingFileRenamePairs     = $pairs
        PrintV4PairCount           = $v4Pairs.Count
        PrintV4Guids               = $v4Guids
        RdpPrinterCount            = $rdpPrinters.Count
        RdpPrinters                = $rdpPrinters
        OnlyPrintRdpContext        = [bool]$onlyPrintRdp
        Classification             = $classification
    }
}

function Test-SmartCardPeripheralEvent {
    param($Event)
    if ($null -eq $Event) { return $false }
    $provider = [string]$Event.ProviderName
    $id = [int]$Event.Id
    if ($provider -match '(?i)WudfUsbccidDriver|Smartcard-Server|SmartCard') { return $true }
    if ($provider -match '(?i)Microsoft-Windows-Smartcard-Server' -and $id -in @(205,610)) { return $true }
    return $false
}

function Get-SystemEventMessageSignature {
    param($Event)
    $message = Short-Message ([string]$Event.Message) 1000
    if ([string]::IsNullOrWhiteSpace($message)) { return '' }
    $message = $message -replace '\b0x[0-9A-Fa-f]+\b', '0x#'
    $message = $message -replace '\b\d{4,}\b', '#'
    return $message
}

function Test-ServiceSignificantSystemEvent {
    param($Event)

    if ($null -eq $Event) {
        return $false
    }

    $provider = [string]$Event.ProviderName
    $id = [int]$Event.Id

    # Smart Card / CCID storms are peripheral context, not generic hardware/system faults.
    if (Test-SmartCardPeripheralEvent -Event $Event) { return $false }

    # Volsnap 36 is interpreted only by the dedicated VSS Shadow Storage check.
    if ($provider -match '^volsnap$' -and $id -eq 36) {
        return $false
    }

    # v1.0 event identity: an Event ID alone never identifies an event.
    # Hyper-V-Hypervisor 41 (hypervisor launch failed) is NOT Kernel-Power 41.
    if (Test-HypervisorLaunchEvent -Event $Event) { return $false }

    if ($provider -match 'WHEA|Disk|Ntfs|storahci|stornvme|storsvc|volmgr|volsnap|partmgr|spaceport|BugCheck') {
        return $true
    }
    if ($provider -eq 'Microsoft-Windows-Kernel-Power' -and $id -eq 41) { return $true }
    if ($provider -eq 'EventLog' -and $id -eq 6008) { return $true }

    # Classic storage Event IDs count only from storage-family providers.
    if ($id -in @(7,11,15,51,55,57,98,129,140,153,154,157,161) -and
        $provider -match '(?i)^(disk|ntfs|atapi|iaStor\w*|stor\w*|nvme\w*|volmgr|partmgr|spaceport|cdrom|sbp2port|amdsata|amdxata|mpio|msdsm)$') {
        return $true
    }

    if ($id -eq 1001 -and $provider -match 'BugCheck|WER|ErrorReporting') {
        return $true
    }

    return $false
}

# v1.0: Microsoft-Windows-Hyper-V-Hypervisor Event 41 = hypervisor launch
# failed (VMX / virtualization unavailable or disabled). Never Kernel-Power.
function Get-DismRepairIntelligence {
    # v1.0 items 36/37: DISM Repair Intelligence. Separates the CURRENT
    # ScanHealth verdict from HISTORICAL dism.log / CBS.log evidence
    # (lines written before this run). Read-only: nothing is repaired.
    #   CLEAN                - current OK, no historical corruption;
    #   HISTORICAL_REPAIRED  - current OK, corruption was found and repaired
    #                          earlier (context, INFO);
    #   HISTORICAL_ONLY      - current OK, old corruption lines without a
    #                          recorded repair (context, INFO);
    #   CURRENT_CORRUPTION   - current run reports corruption (ATTENTION /
    #                          ERROR when not repairable);
    # Recurrence requires component/version/file correlation, handled by WinSxS analysis.
    #   UNKNOWN              - current result not recognised.
    param([string]$CurrentText = '', [string[]]$HistoryLines = @(), [datetime]$RunStartedAt = (Get-Date))
    $corruptRx = '(?i)component store is repairable|component store cannot be repaired|corruption detected|CSI Corrupt|STATUS_SXS_COMPONENT_STORE_CORRUPT|0x80073712'
    $repairRx = '(?i)restore operation completed successfully|операция восстановления успешно завершена'
    # IdleScavenge / repair complete is scheduler housekeeping, not a repair result.
    $dateOf = { param($l) if ([string]$l -match '^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})') { $dt=[datetime]::MinValue;if([datetime]::TryParse($Matches[1],[ref]$dt)){$dt.ToString('s')} } }
    $HistoryLines=@($HistoryLines|Where-Object { $stamp=& $dateOf $_; $stamp -and [datetime]$stamp -lt $RunStartedAt })
    $histCorrupt = @($HistoryLines | Where-Object {
        # Numeric counters are not affirmative sentences: zero is not corruption.
        if ($_ -match '(?i)(?:Count of times corruption detected|Total Detected Corruption|CSI (?:Payload|Manifest|Metadata) Corruption|CBS Manifest Corruption|CSI FileFlags Corrupt):\s*(\d+)') {
            [long]$Matches[1] -gt 0
        } else { $_ -match $corruptRx -and $_ -notmatch '(?i)No component store corruption|no corruption detected' }
    })
    $histRepair = @($HistoryLines | Where-Object { $_ -match $repairRx -and $_ -notmatch '(?i)IdleScavenge|and/or' } | Sort-Object)
    $histCorrupt = @($histCorrupt | Sort-Object)
    $current = if ($CurrentText -match 'component store cannot be repaired|хранилище компонентов не подлежит восстановлению') { 'NOT_REPAIRABLE' }
        elseif ($CurrentText -match 'component store is repairable|хранилище компонентов подлежит восстановлению') { 'REPAIRABLE' }
        elseif ($CurrentText -match 'No component store corruption detected|повреждени(?:й|е) хранилища компонентов не обнаружено') { 'CLEAN' }
        else { 'UNKNOWN' }
    $lastCorrupt = if ($histCorrupt.Count) { & $dateOf $histCorrupt[-1] } else { $null }
    $lastRepair = if ($histRepair.Count) { & $dateOf $histRepair[-1] } else { $null }
    $evidence = @(@($histCorrupt | Select-Object -Last 3) + @($histRepair | Select-Object -Last 3))
    $when = { param($d) if ($d) { $d } else { 'дата не указана' } }
    switch ($current) {
        'CLEAN' {
            if ($histRepair.Count -and $histCorrupt.Count -and $lastRepair -and $lastCorrupt -and $lastRepair -ge $lastCorrupt) {
                $verdict = 'HISTORICAL_REPAIRED'; $status = 'INFO'
                $detail = 'Сейчас повреждений хранилища компонентов нет. В журналах есть прошлое повреждение ({0}), восстановленное {1} — историческая запись, не текущая проблема.' -f (& $when $lastCorrupt), (& $when $lastRepair)
            } elseif ($histCorrupt.Count) {
                $verdict = 'HISTORICAL_ONLY'; $status = 'INFO'
                $detail = 'Сейчас повреждений хранилища компонентов нет. В старых строках журналов есть записи о повреждении ({0}) — исторический контекст.' -f (& $when $lastCorrupt)
            } else {
                $verdict = 'CLEAN'; $status = 'OK'
                $detail = 'Повреждение хранилища компонентов не обнаружено.'
            }
        }
        { $_ -in 'REPAIRABLE','NOT_REPAIRABLE' } {
            $status = if ($current -eq 'NOT_REPAIRABLE') { 'ERROR' } else { 'ATTENTION' }
            $what = if ($current -eq 'NOT_REPAIRABLE') { 'повреждено и не может быть восстановлено обычным способом' } else { 'повреждено, но подлежит восстановлению' }
            if ($histRepair.Count -and $histCorrupt.Count -and $lastRepair -and $lastCorrupt -and $lastRepair -ge $lastCorrupt) {
                $verdict = 'CURRENT_CORRUPTION'
                $detail = 'Сейчас хранилище компонентов {0}. В истории есть успешное восстановление ({1}); повторное повреждение тех же файлов не доказано. Причина повреждения не установлена.' -f $what, (& $when $lastRepair)
            } else {
                $verdict = 'CURRENT_CORRUPTION'
                $detail = 'DISM сообщает: хранилище компонентов {0}. Восстановление выполняется только вручную (DISM /RestoreHealth); автоматически ничего не менялось.' -f $what
            }
        }
        default {
            $verdict = 'UNKNOWN'; $status = 'UNKNOWN'
            $detail = 'Итоговая строка DISM не распознана; требуется инженерная проверка вывода.'
        }
    }
    [PSCustomObject]@{ Verdict = $verdict; Status = $status; Current = $current; Detail = $detail; LastCorruption = $lastCorrupt; LastRepair = $lastRepair; Evidence = $evidence }
}

function Get-SfcSemanticResult {
    param([string]$Text, [bool]$CbsViolation, [bool]$ExitCodeKnown, $ExitCode)
    # Only explicit final Windows output; CBS evidence cannot silently override a clean result.
    $console = (($Text -replace "`0", '') -split '\r?\n' | Where-Object { $_ -notmatch '^\s*\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}' }) -join ' '
    $n = (($console -replace 'ё', 'е') -replace '\s+', ' ').Trim()
    if ($n -match 'there is a system repair pending which requires reboot to complete|восстановление системы, для завершения которого требуется перезагрузка|требуется перезагрузка для завершения восстановления') { return 'REBOOT_PENDING' }
    if ($n -match 'could not start the repair service|не удалось запустить службу восстановления|не удается запустить службу восстановления') { return 'SERVICE_ERROR' }
    if (($ExitCodeKnown -and $ExitCode -ne 0) -or $n -match 'could not perform the requested operation|не может выполнить запрошенную операцию|you must be an administrator|необходимо быть администратором') { return 'ERROR' }
    $clean = $n -match 'did not find any integrity violations|не обнаружила нарушений целостности|нарушений целостности не обнаружила'
    $bad = $n -match 'found integrity violations|found corrupt files|обнаружила нарушения целостности|обнаружила поврежденные файлы'
    if ($clean -and ($bad -or $CbsViolation)) { return 'UNKNOWN' }
    if ($bad -or $CbsViolation) { return 'INTEGRITY_VIOLATIONS' }
    if ($clean) { return 'CLEAN' }
    return 'UNKNOWN'
}
function Get-SfcClassification {
    param([string]$Semantic,[bool]$Completed=$true)
    if(!$Completed){return 'INCOMPLETE'}
    switch($Semantic){'CLEAN'{'PASS'} 'INTEGRITY_VIOLATIONS'{'ATTENTION'} 'ERROR'{'EXECUTION_FAILED'} 'SERVICE_ERROR'{'EXECUTION_FAILED'} 'REBOOT_PENDING'{'INCOMPLETE'} default{'UNKNOWN'}}
}

function Get-SfcCbsViolations {
    param([string]$Text,[datetime]$StartedAt,[datetime]$EndedAt)
    # Timestamp-scoped records survive rotation; old/undated records cannot override SFC.
    $inWindow=$false
    foreach($line in ($Text -split '\r?\n')) {
        if($line -match '^\s*(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})') {
            $time=[datetime]::MinValue
            $inWindow=[datetime]::TryParse($Matches[1],[ref]$time) -and $time -ge $StartedAt.AddSeconds(-1) -and $time -le $EndedAt.AddSeconds(1)
        }
        if($inWindow -and $line -match 'Cannot repair|Repair failed|\[SR\].*(?:не удается восстановить|не удалось восстановить)|Hashes for file member.*do not match|CSI.*(?:Payload Corrupt|Manifest Corrupt|hash mismatch)|STATUS_SXS_COMPONENT_STORE_CORRUPT' -and $line -notmatch '(?i)no.*corrupt|corruption.*(?:0|none)') { $line }
    }
}

function Export-ServicingEvidence {
    # Explicit full mode: operator sets WSD_FULL_SERVICING_LOGS=1. Default compact.
    # No source is altered. All key records survive the soft budget, including continuation lines.
    param([object[]]$Checks, [string]$Directory, [string]$WindowsRoot = $env:windir,
          [datetime]$CollectedAt = (Get-Date), [switch]$FullLogs,
          [long]$BudgetBytes = 20MB)
    $triggers = @($Checks | Where-Object { $_.result -notin @('SKIPPED','NOT TESTED') -and
        ($_.result -notin @('CLEAN','OK') -or ($_.exit_code_known -and $_.exit_code -ne 0)) })
    if (!$triggers.Count) { return }
    $full = $FullLogs -or $env:WSD_FULL_SERVICING_LOGS -eq '1'
    $id=[guid]::NewGuid().ToString('N'); $prefix='WindowsServicingLogs__'+$id+'__'
    $records=New-Object Collections.ArrayList
    $errors=New-Object Collections.ArrayList
    $sources=New-Object Collections.ArrayList
    $start=$CollectedAt; $end=$CollectedAt
    foreach($c in $Checks) {
        $t=[datetime]::MinValue
        if([datetime]::TryParse([string]$c.started_at,[ref]$t) -and $t -lt $start){$start=$t}
        if([datetime]::TryParse([string]$c.ended_at,[ref]$t) -and $t -gt $end){$end=$t}
    }
    $start=$start.AddMinutes(-2); $end=$end.AddMinutes(2)
    foreach($area in @('CBS','DISM')) {
        try {
            foreach($f in @(Get-ChildItem -LiteralPath (Join-Path $WindowsRoot ('Logs\'+$area)) -File -ErrorAction Stop)) {
                if($f.Name -match '(?i)\.log(?:\.bak)?$|\.cab$|^dism.*\.bak$') {
                    [void]$sources.Add([PSCustomObject]@{path=$f.FullName;area=$area;name=$f.Name;parent=$null})
                }
            }
        } catch {[void]$errors.Add($_.Exception.Message)}
    }
    foreach($main in @('Logs\CBS\CBS.log','Logs\DISM\dism.log')){if(!(Test-Path -LiteralPath (Join-Path $WindowsRoot $main))){[void]$errors.Add(('Active log unavailable or rotated: '+$main))}}
    $keyRx='(?i)\[SR\].*(?:cannot repair|corrupt|repairing)|Hashes for file member|CSI.*(?:corrupt|mismatch|payload)|cannot repair|repair failed|corruption detected|component store is repairable|component store cannot be repaired|Total (?:Detected|Repaired) Corruption|STATUS_SXS_COMPONENT_STORE_CORRUPT|0x800[0-9a-f]{5}|RestoreHealth|restore operation completed|Summary:|Operation: (?:Detect only|Detect and Repair)|Operation result:|поврежд|нарушени.*целостност'
    $encoding=New-Object Text.UTF8Encoding($false)
    $state=@{bytes=[long]0;last=0;after=0;keys=0;records=0;ranges=(New-Object Collections.ArrayList)}
    $indexPath=Join-Path $Directory ($prefix+'HistoryIndex.jsonl')
    $index=New-Object IO.StreamWriter($indexPath,$false,$encoding)
    try {
      for($si=0;$si -lt $sources.Count;$si++) {
        $source=$sources[$si];$path=$source.path
        $rec=[ordered]@{source=$path;parent_cab=$source.parent;source_bytes=0;source_sha256=$null;last_write_time_utc=$null;status='ERROR';error=$null;copied_bytes=0;key_records=0;selected_ranges=@();archive_path=$null;sha256=$null;source_changed=$false}
        $reader=$null;$writer=$null;$stream=$null;$hash=$null;$target=$null
        try {
            $info=Get-Item -LiteralPath $path -ErrorAction Stop
            $rec.source_bytes=$info.Length;$rec.last_write_time_utc=$info.LastWriteTimeUtc.ToString('o')
            $stream=[IO.File]::Open($path,'Open','Read',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            $hash=[Security.Cryptography.SHA256]::Create();$rec.source_sha256=[BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','');$stream.Position=0
            if($info.Extension -eq '.cab' -and !$source.parent -and !$full) {
                # CAB content must be inspected when the first corruption time is unknown.
                # Retain extraction in private temp; never add full extracted logs to the ZIP.
                $work=Join-Path ([IO.Path]::GetTempPath()) ('WinStateDiag-Servicing-'+$id+'-'+$si)
                [void][IO.Directory]::CreateDirectory($work)
                $expand=Join-Path $env:SystemRoot 'System32\expand.exe'
                & $expand '-F:*.log' $path $work 2>&1 | Out-Null
                if($LASTEXITCODE -ne 0){throw "CAB expansion exit $LASTEXITCODE"}
                $extracted=@(Get-ChildItem -LiteralPath $work -File)
                if(!$extracted.Count){throw 'CAB contains no extracted log payload; coverage incomplete'}
                foreach($f in $extracted){
                    [void]$sources.Add([PSCustomObject]@{path=$f.FullName;area=$source.area;name=($info.BaseName+'__'+$f.BaseName+'.log');parent=$path})
                }
                $rec.status='CAB_INDEXED';continue
            }
            $target=Join-Path $Directory ($prefix+$source.area+'__'+$source.name)
            $rec.archive_path="WindowsServicingLogs/$id/$($source.area)/$($source.name)"
            if($full) {
                $writer=[IO.File]::Open($target,'CreateNew','Write','None');$stream.CopyTo($writer);$writer.Flush();$rec.copied_bytes=$writer.Length;$rec.status='FULL';continue
            }
            $reader=New-Object IO.StreamReader($stream,$encoding,$true,65536)
            $writer=New-Object IO.StreamWriter($target,$false,$encoding)
            $state.last=0;$state.after=0;$state.keys=0;$state.records=0;$state.ranges=New-Object Collections.ArrayList
            $before=$state.bytes;$queue=New-Object Collections.Queue
            $emit={param($block,[string]$why)
                if($block.last -le $state.last){return}
                $writer.WriteLine(('--- source lines {0}-{1}; {2} ---' -f $block.first,$block.last,$why))
                $writer.Write($block.text)
                $state.bytes += $encoding.GetByteCount($block.text)+80
                $state.last=$block.last
                # Coalesce adjacent selected ranges; keep bounded metadata for long sessions.
                $ranges=$state.ranges
                if($ranges.Count -gt 0 -and $ranges[$ranges.Count-1].last_line+1 -ge $block.first){$ranges[$ranges.Count-1].last_line=$block.last}
                else{[void]$ranges.Add([PSCustomObject]@{first_line=$block.first;last_line=$block.last})}
            }
            $process={param($block)
                $state.records++
                $key=$block.text -match $keyRx
                $current=$block.time -and $block.time -ge $start -and $block.time -le $end
                if($key){
                    $state.keys++
                    $index.WriteLine(([ordered]@{source=$path;first_line=$block.first;last_line=$block.last;time=$block.time;signature=([regex]::Match($block.text,$keyRx).Value)}|ConvertTo-Json -Compress))
                }
                if($key -or $current){
                    foreach($prior in $queue.ToArray()){if($state.bytes -lt $BudgetBytes){& $emit $prior 'context'}}
                    & $emit $block $(if($current){'current session'}else{'key evidence'})
                    $state.after=5
                } elseif($state.after -gt 0){
                    if($state.bytes -lt $BudgetBytes){& $emit $block 'context'}
                    $state.after--
                }
                $queue.Enqueue($block);if($queue.Count -gt 5){[void]$queue.Dequeue()}
            }
            $lineNo=0;$block=$null
            while(!$reader.EndOfStream){
                $line=$reader.ReadLine();$lineNo++
                $stamp=$null
                if($line -match '^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})'){
                    $dt=[datetime]::MinValue;if([datetime]::TryParse($Matches[1],[ref]$dt)){$stamp=$dt}
                }
                if($stamp -and $block){& $process $block;$block=$null}
                if(!$block){$block=@{first=$lineNo;last=$lineNo;time=$stamp;text=''}}
                $block.last=$lineNo;$block.text+=$line+"`n"
                # Undated huge logs: preserve complete lines while bounding one record.
                if(!$block.time -and $block.text.Length -gt 65536){& $process $block;$block=$null}
            }
            if($block){& $process $block}
            $writer.Flush();$rec.copied_bytes=([IO.FileInfo]$target).Length
            $rec.selected_ranges=@($state.ranges);$rec.key_records=$state.keys;$rec.status='SELECTED'
        } catch {$rec.error=$_.Exception.Message;[void]$errors.Add($rec.error)}
        finally {
            if($writer){$writer.Dispose()};if($reader){$reader.Dispose()};if($stream){$stream.Dispose()};if($hash){$hash.Dispose()}
            if($target -and (Test-Path -LiteralPath $target)){
                $hs=$null;$hh=$null
                try{$hs=[IO.File]::OpenRead($target);$hh=[Security.Cryptography.SHA256]::Create();$rec.sha256=[BitConverter]::ToString($hh.ComputeHash($hs)).Replace('-','')}
                catch{$rec.error=$_.Exception.Message;[void]$errors.Add($rec.error)}
                finally{if($hs){$hs.Dispose()};if($hh){$hh.Dispose()}}
            }
            if($rec.last_write_time_utc){
                try{$after=Get-Item -LiteralPath $path -ErrorAction Stop
                    if($after.Length -ne $rec.source_bytes -or $after.LastWriteTimeUtc.ToString('o') -ne $rec.last_write_time_utc){$rec.source_changed=$true;[void]$errors.Add(('Source changed during collection: '+$path))}
                }catch{$rec.source_changed=$true;[void]$errors.Add(('Source rotated during collection: '+$path))}
            }
            [void]$records.Add([PSCustomObject]$rec)
        }
      }
    } finally {$index.Dispose()}
    $metadata=[ordered]@{schema_version=2;collection_id=$id;computer_name=$env:COMPUTERNAME;timezone=[TimeZoneInfo]::Local.Id;utc_offset=[TimeZoneInfo]::Local.GetUtcOffset($CollectedAt).ToString();collected_at=$CollectedAt.ToString('o');mode=$(if($full){'FULL_EXPLICIT'}else{'COMPACT'});status=$(if($errors.Count){'PARTIAL'}else{'COMPLETE'});checks=@($Checks);inclusion_reason=@($triggers|ForEach-Object{"$($_.check):$($_.result)"});session_start=$start.ToString('o');session_end=$end.ToString('o');soft_budget_bytes=$BudgetBytes;selected_text_bytes=$state.bytes;budget_exceeded=($state.bytes -gt $BudgetBytes);snapshot_atomic=$false;copy_policy='Current session and every matching complete multiline record retained; context +/-5 records within soft budget; all source hashes/ranges and historical signature index; CAB expanded read-only into private temp. No source modified.';errors=@($errors);files=@($records)}
    $metadata|ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $Directory ($prefix+'Result.json')) -Encoding UTF8
    Write-Log ("WindowsServicingLogs: {0}; {1}; {2}" -f $id,$metadata.status,$metadata.mode)
}

function Get-BuildUpdateConsistency {
    param([object[]]$Hotfixes = @(), [string]$Build = '', [int]$Ubr = -1)
    if (-not $Build) {
        try {
            $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
            $Build = [string]$cv.CurrentBuild
            $Ubr = [int]$cv.UBR
        } catch { }
    }
    $full = if ($Build -and $Ubr -ge 0) { '{0}.{1}' -f $Build, $Ubr } elseif ($Build) { $Build } else { 'неизвестна' }
    $latest = @($Hotfixes | Where-Object { $_.HotFixID } | Select-Object -First 1)
    if ($latest.Count -eq 0) {
        $detail = 'Сборка {0}; список Get-HotFix пуст или недоступен — номер сборки является источником истины.' -f $full
        return [PSCustomObject]@{ Build = $full; LatestKb = $null; LatestDate = $null; Detail = $detail }
    }
    $kb = [string]$latest[0].HotFixID
    $date = $null
    if ($latest[0].InstalledOn -is [datetime]) { $date = $latest[0].InstalledOn }
    else { $tmp = [datetime]::MinValue; if ([datetime]::TryParse([string]$latest[0].InstalledOn, [ref]$tmp)) { $date = $tmp } }
    $dateText = if ($date) { $date.ToString('yyyy-MM-dd') } else { 'дата не указана' }
    $detail = 'Сборка {0}; последнее обновление в списке Get-HotFix: {1} ({2}). Get-HotFix показывает не все накопительные обновления — расхождение списка и номера сборки не является ошибкой.' -f $full, $kb, $dateText
    return [PSCustomObject]@{ Build = $full; LatestKb = $kb; LatestDate = $dateText; Detail = $detail }
}

function Test-HypervisorLaunchEvent {
    param($Event)
    if ($null -eq $Event) { return $false }
    return ([string]$Event.ProviderName -match '(?i)^Microsoft-Windows-Hyper-V-Hypervisor$')
}

# v1.0 SCM service identity: 7009 / 7011 carry the timeout in param1 and the
# service in param2; the other SCM failure events name the service in param1.
function Get-ScmServiceName {
    param($Event)
    $data = @()
    try {
        $xml=[xml]$Event.ToXml();$data=@($xml.Event.EventData.Data)
        $named=@($data|Where-Object Name -eq 'ServiceName')
        if($named.Count){return [string]$named[0].'#text'}
        $hex=[string]$xml.Event.EventData.Binary
        if([int]$Event.Id -in @(7031,7034) -and $hex -match '^(?:[0-9A-Fa-f]{4})+$'){
            $bytes=New-Object byte[] ($hex.Length/2)
            for($i=0;$i -lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($hex.Substring(2*$i,2),16)}
            $short=[Text.Encoding]::Unicode.GetString($bytes).Trim([char]0)
            if($short -match '^[A-Za-z][A-Za-z0-9_.-]{0,127}$'){return $short}
        }
    } catch {}
    $values = @(foreach ($d in $data) { if ($d -is [string]) { $d } else { [string]$d.'#text' } })
    $id = [int]$Event.Id
    $name = ''
    if ($id -in @(7009,7011)) { if ($values.Count -ge 2) { $name = $values[1] } }
    elseif ($values.Count -ge 1) { $name = $values[0] }
    if ([string]::IsNullOrWhiteSpace($name)) {
        $m = [regex]::Match([string]$Event.Message, '(?i)(?:service|службы|служба)\s+"?([^".]+?)"?\s+(?:service|failed|terminated|не|завершилась)')
        if ($m.Success) { $name = $m.Groups[1].Value.Trim() }
    }
    return $name
}

# v1.0 actionable software / service groups of the System log: Level 1/2
# events that are not hardware-critical, grouped by identity (SCM service,
# otherwise Provider + Event ID). A group is actionable when it recurs.
function Get-SoftwareServiceGroups {
    param($Events)
    $rows = @(
        foreach ($e in @($Events)) {
            $provider = [string]$e.ProviderName
            $identity = if ($provider -eq 'Service Control Manager') { Get-ScmServiceName -Event $e } else { '' }
            [PSCustomObject]@{
                Key = ('{0}|{1}|{2}' -f $provider, [int]$e.Id, $identity)
                Provider = $provider; Id = [int]$e.Id; Identity = $identity; Time = $e.TimeCreated
                Message = $e.Message
            }
        }
    )
    @(
        foreach ($g in @($rows | Group-Object Key | Sort-Object Count -Descending)) {
            $sorted = @($g.Group | Sort-Object Time)
            [PSCustomObject]@{
                Count = $g.Count; Provider = $sorted[0].Provider; EventID = $sorted[0].Id
                Identity = $sorted[0].Identity
                First = $sorted[0].Time; Last = $sorted[-1].Time
                Example = Short-Message $sorted[-1].Message 600
            }
        }
    )
}

function Format-SoftwareGroupLabel {
    param($Group)
    if (-not [string]::IsNullOrWhiteSpace([string]$Group.Identity)) {
        return ('{0} ({1} {2}) ×{3}' -f $Group.Identity, $Group.Provider, $Group.EventID, $Group.Count)
    }
    return ('{0} {1} ×{2}' -f $Group.Provider, $Group.EventID, $Group.Count)
}

function Test-ApplicationContextOnly([string]$Name) {
    return ($Name -match '(?i)(^|[\\/])(LEDKeeper2|gui_audit)\.exe$')
}
function Get-ApplicationEventCategory {
    param($Event)

    if ($null -eq $Event) {
        return ''
    }

    $provider = [string]$Event.ProviderName
    $id = [int]$Event.Id

    # Real application failure categories. Provider + Event ID are both checked
    # so unrelated Event ID 1000/1001 records (for example Perflib) are not
    # incorrectly called application crashes.
    if (
        ($provider -match '^Application Error$' -and $id -eq 1000) -or
        ($provider -match '^Application Hang$' -and $id -eq 1002) -or
        ($provider -match '^Windows Error Reporting$' -and $id -eq 1001) -or
        ($provider -match '^\.NET Runtime$' -and $id -eq 1026)
    ) {
        return 'CrashHang'
    }

    # SideBySide is a software-component/dependency problem, not automatically
    # an application crash.
    if ($provider -match '^SideBySide$' -and $id -in @(33,59)) {
        return 'SoftwareComponent'
    }

    return ''
}

function Test-SignificantApplicationEvent {
    param($Event)
    return (-not [string]::IsNullOrWhiteSpace((Get-ApplicationEventCategory -Event $Event)))
}

function Get-ApplicationIssueSignature {
    param($Event)

    if ($null -eq $Event) { return '' }

    $provider = [string]$Event.ProviderName
    $id = [int]$Event.Id
    $category = Get-ApplicationEventCategory -Event $Event
    $message = Short-Message ([string]$Event.Message) 3500

    if ($category -eq 'SoftwareComponent') {
        $assembly = ''
        $m = [regex]::Match($message, '(?i)(?:Dependent Assembly|зависимая сборка)\s+"([^"]+)"')
        if ($m.Success) { $assembly = $m.Groups[1].Value.Trim() }
        if (-not [string]::IsNullOrWhiteSpace($assembly)) {
            return ("{0}|{1}|{2}|{3}" -f $category, $provider, $id, $assembly)
        }
    }

    # v1.0 evidence fix: the process identity comes from the structured
    # EventData first (language-independent), the localized message only as
    # a fallback. An event whose process cannot be identified is its own
    # group — unknown events are never merged into one "-" group.
    $identity = Get-ApplicationProcessIdentity -Event $Event -Message $message
    $appName = $identity.App
    $moduleName = $identity.Module
    $exception = $identity.Exception

    if ([string]::IsNullOrWhiteSpace($appName)) {
        $key = ''
        try { if ($null -ne $Event.RecordId) { $key = [string]$Event.RecordId } } catch {}
        if ([string]::IsNullOrWhiteSpace($key)) { $key = [guid]::NewGuid().ToString('N') }
        $appName = 'UNRESOLVED#' + $key
    }
    if ([string]::IsNullOrWhiteSpace($moduleName)) { $moduleName = '-' }
    if ([string]::IsNullOrWhiteSpace($exception)) { $exception = '-' }

    return ("{0}|{1}|{2}|{3}|{4}|{5}" -f $category, $provider, $id, $appName, $moduleName, $exception)
}

function Get-EventDataStrings {
    param($Event)
    $data = @()
    try {
        $xml=[xml]$Event.ToXml();$data=@($xml.Event.EventData.Data)
        $named=@($data|Where-Object Name -eq 'ServiceName')
        if($named.Count){return [string]$named[0].'#text'}
        $hex=[string]$xml.Event.EventData.Binary
        if([int]$Event.Id -in @(7031,7034) -and $hex -match '^(?:[0-9A-Fa-f]{4})+$'){
            $bytes=New-Object byte[] ($hex.Length/2)
            for($i=0;$i -lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($hex.Substring(2*$i,2),16)}
            $short=[Text.Encoding]::Unicode.GetString($bytes).Trim([char]0)
            if($short -match '^[A-Za-z][A-Za-z0-9_.-]{0,127}$'){return $short}
        }
    } catch {}
    return @(foreach ($d in $data) { if ($null -eq $d) { '' } elseif ($d -is [string]) { $d } else { [string]$d.'#text' } })
}

function Format-ExceptionCode {
    param([string]$Code)
    $c = ([string]$Code).Trim()
    if ($c -match '^(?i)(?:0x)?([0-9a-f]{8})$') { return ('0x' + $Matches[1].ToLowerInvariant()) }
    return $c
}

# Process identity of an Application Error / Hang / WER / .NET event:
# App, Module, Exception and the Source the identity was taken from
# (EventData / WER / Message). Empty App = not identified.
function Get-ApplicationProcessIdentity {
    param($Event, [string]$Message = '')
    $provider = [string]$Event.ProviderName
    $id = [int]$Event.Id
    $v = @(Get-EventDataStrings -Event $Event)
    $at = { param([int]$i) if ($v.Count -gt $i) { ([string]$v[$i]).Trim() } else { '' } }
    $app = ''; $module = ''; $exception = ''; $source = ''

    if ($provider -eq 'Application Error' -and $id -eq 1000) {
        # AppName, AppVer, AppStamp, ModName, ModVer, ModStamp, ExceptionCode, ...
        $app = & $at 0; $module = & $at 3; $exception = Format-ExceptionCode (& $at 6)
        if ($app) { $source = 'EventData' }
    } elseif ($provider -eq 'Application Hang' -and $id -eq 1002) {
        # AppName, AppVer, ProcessId, StartTime, TerminationTime, ExePath, ...
        $app = & $at 0
        if ($app) { $source = 'EventData'; $exception = 'hang' }
    } elseif ($provider -eq 'Windows Error Reporting' -and $id -eq 1001) {
        # Bucket, EventType, EventName, Response, CabId, P1 .. P10.
        $eventName = & $at 2
        # Schema-specific parameter maps (P1 = index 5 … P10 = index 14):
        #   APPCRASH / MoAppCrash / APPCRASHEX: P1 app, P4 module, P7 exception
        #   BEX / BEX64 / MoBEX:               P1 app, P4 module, P8 exception (P7 = offset)
        #   CLR20r3:                           P1 app, P4 assembly, P9 exception type
        #   AppHang* / MoAppHang*:             P1 app (a hang, no exception)
        if ($eventName -match '^(?i)(APPCRASH|APPCRASHEX|MoAppCrash)$') {
            $app = & $at 5; $module = & $at 8; $exception = Format-ExceptionCode (& $at 11)
        } elseif ($eventName -match '^(?i)(BEX|BEX64|MoBEX)$') {
            $app = & $at 5; $module = & $at 8; $exception = Format-ExceptionCode (& $at 12)
        } elseif ($eventName -match '^(?i)CLR20r3$') {
            $app = & $at 5; $module = & $at 8; $exception = & $at 13
        } elseif ($eventName -match '^(?i)(AppHang\w*|MoAppHang\w*)$') {
            $app = & $at 5; $exception = 'hang'
        } elseif ($eventName -match '^(?i)(LiveKernelEvent|BlueScreen|WindowsUpdateFailure\d*|WindowsWcpOtherFailure\d*|StoreAgent\w+|PnPDriverImportError|PnPDeviceProblemCode|AppxDeploymentFailureBlue)$') {
            # Known WER kinds that are not about a user process: grouped by
            # their kind.
            $app = 'WER:' + $eventName
        } else {
            # An unknown schema: only a P1 that is clearly an executable
            # names the process; otherwise the event keeps its own identity
            # (UNRESOLVED#RecordId below) — never merged by event name.
            $p1 = & $at 5
            if ($p1 -match '(?i)\.exe$') { $app = $p1 }
        }
        if ($app) { $source = 'WER' }
    } elseif ($provider -eq '.NET Runtime' -and $id -eq 1026) {
        $text = (($v -join "`n") + "`n" + $Message)
        $m = [regex]::Match($text, '(?im)^\s*(?:Application|Приложение):\s*(\S+)')
        if ($m.Success) { $app = $m.Groups[1].Value.Trim(); $source = 'EventData' }
        $m = [regex]::Match($text, '(?i)(?:Exception Info|Сведения об исключении):\s*([^\s]+)')
        if ($m.Success) { $exception = $m.Groups[1].Value.Trim() }
    }

    if (-not $app) {
        $m = [regex]::Match($Message, '(?i)(?:Faulting application name|Имя сбойного приложения):\s*([^,]+)')
        if ($m.Success) { $app = $m.Groups[1].Value.Trim(); $source = 'Message' }
        if (-not $app) {
            $m = [regex]::Match($Message, '(?i)(?:The program|Программа)\s+(\S+\.exe)')
            if ($m.Success) { $app = $m.Groups[1].Value.Trim(); $source = 'Message' }
        }
        if (-not $app) {
            $m = [regex]::Match($Message, '(?im)^\s*P1:\s*(\S+\.exe)\s*$')
            if ($m.Success) { $app = $m.Groups[1].Value.Trim(); $source = 'Message' }
        }
    }
    if (-not $module) {
        $m = [regex]::Match($Message, '(?i)(?:Faulting module name|Имя сбойного модуля):\s*([^,]+)')
        if ($m.Success) { $module = $m.Groups[1].Value.Trim() }
    }
    if (-not $exception) {
        $m = [regex]::Match($Message, '(?i)(?:Exception code|Код исключения):\s*(0x[0-9a-f]+)')
        if ($m.Success) { $exception = $m.Groups[1].Value.ToLowerInvariant() }
    }
    return [PSCustomObject]@{ App = $app; Module = $module; Exception = $exception; Source = $source }
}

function Convert-PcieCorrectableStatusToText {
    param($StatusValue)

    if ($null -eq $StatusValue) { return '' }

    try {
        $value = [uint32]$StatusValue
    } catch {
        return ''
    }

    if ($value -eq 0) { return 'None' }

    $names = New-Object System.Collections.Generic.List[string]
    $knownMask = [uint32]0

    $map = @(
        @{ Mask = [uint32]0x00000001; Name = 'Receiver Error' },
        @{ Mask = [uint32]0x00000040; Name = 'Bad TLP' },
        @{ Mask = [uint32]0x00000080; Name = 'Bad DLLP' },
        @{ Mask = [uint32]0x00000100; Name = 'Replay Num Rollover' },
        @{ Mask = [uint32]0x00001000; Name = 'Replay Timer Timeout' },
        @{ Mask = [uint32]0x00002000; Name = 'Advisory Non-Fatal Error' },
        @{ Mask = [uint32]0x00004000; Name = 'Corrected Internal Error' },
        @{ Mask = [uint32]0x00008000; Name = 'Header Log Overflow' }
    )

    foreach ($item in $map) {
        $knownMask = $knownMask -bor $item.Mask
        if (($value -band $item.Mask) -ne 0) {
            [void]$names.Add($item.Name)
        }
    }

    $unknownBits = $value -band (-bnot $knownMask)
    if ($unknownBits -ne 0) {
        [void]$names.Add(('Unknown bits 0x{0:X}' -f $unknownBits))
    }

    return ($names -join ' + ')
}

function Get-WheaCperInfo {
    param([Parameter(Mandatory=$true)]$Record)

    $message = Short-Message $Record.Message 1800
    $eventId = [int]$Record.Id

    if ($eventId -eq 17) {
        $bdf = ''
        $pciHardwareId = ''
        $vendorId = ''
        $deviceId = ''
        $sourceType = ''
        $component = ''
        $correctableStatus = $null
        $uncorrectableStatus = $null
        $correctableStatusHex = ''
        $uncorrectableStatusHex = ''
        $aerCorrectable = ''

        if ($message -match 'Advanced Error Reporting|AER') { $sourceType = 'PCIe AER' }
        if ($message -match 'PCI Express Root Port') { $component = 'PCI Express Root Port' }

        # Event ID 17 exposes structured PCIe/AER fields in EventData. Prefer them over localized message parsing.
        try {
            [xml]$eventXml17 = $Record.ToXml()
            $data = @{}
            foreach ($node in @($eventXml17.Event.EventData.Data)) {
                $name = [string]$node.Name
                if (-not [string]::IsNullOrWhiteSpace($name)) {
                    $data[$name] = [string]$node.'#text'
                }
            }

            if ($data.ContainsKey('Bus') -and $data.ContainsKey('Device') -and $data.ContainsKey('Function')) {
                $bus = [Convert]::ToUInt32(($data['Bus'] -replace '^0x',''), 16)
                $dev = [Convert]::ToUInt32(($data['Device'] -replace '^0x',''), 16)
                $fun = [Convert]::ToUInt32(($data['Function'] -replace '^0x',''), 16)
                $bdf = ('{0:X}:{1:X}:{2:X}' -f $bus, $dev, $fun)
            }

            if ($data.ContainsKey('VendorID')) {
                $vendorId = ('{0:X4}' -f [Convert]::ToUInt32(($data['VendorID'] -replace '^0x',''), 16))
            }
            if ($data.ContainsKey('DeviceID')) {
                $deviceId = ('{0:X4}' -f [Convert]::ToUInt32(($data['DeviceID'] -replace '^0x',''), 16))
            }
            if ($data.ContainsKey('PrimaryDeviceName')) {
                $pciHardwareId = [string]$data['PrimaryDeviceName']
            }
            if ($data.ContainsKey('CorrectableErrorStatus')) {
                $correctableStatus = [Convert]::ToUInt32(($data['CorrectableErrorStatus'] -replace '^0x',''), 16)
                $correctableStatusHex = ('0x{0:X}' -f $correctableStatus)
                $aerCorrectable = Convert-PcieCorrectableStatusToText -StatusValue $correctableStatus
            }
            if ($data.ContainsKey('UncorrectableErrorStatus')) {
                $uncorrectableStatus = [Convert]::ToUInt32(($data['UncorrectableErrorStatus'] -replace '^0x',''), 16)
                $uncorrectableStatusHex = ('0x{0:X}' -f $uncorrectableStatus)
            }
        } catch {}

        # Fallback for systems/locales where EventData is incomplete.
        if ([string]::IsNullOrWhiteSpace($bdf)) {
            $bdfMatch = [regex]::Match($message, '0x([0-9A-Fa-f]+):0x([0-9A-Fa-f]+):0x([0-9A-Fa-f]+)')
            if ($bdfMatch.Success) {
                $bdf = "{0}:{1}:{2}" -f `
                    $bdfMatch.Groups[1].Value.ToUpperInvariant(), `
                    $bdfMatch.Groups[2].Value.ToUpperInvariant(), `
                    $bdfMatch.Groups[3].Value.ToUpperInvariant()
            }
        }

        if ([string]::IsNullOrWhiteSpace($vendorId) -or [string]::IsNullOrWhiteSpace($deviceId)) {
            $pciMatch = [regex]::Match($message, 'PCI\\VEN_([0-9A-Fa-f]{4})&DEV_([0-9A-Fa-f]{4})[^ \r\n]*')
            if ($pciMatch.Success) {
                $vendorId = $pciMatch.Groups[1].Value.ToUpperInvariant()
                $deviceId = $pciMatch.Groups[2].Value.ToUpperInvariant()
                if ([string]::IsNullOrWhiteSpace($pciHardwareId)) { $pciHardwareId = $pciMatch.Value }
            }
        }

        return [PSCustomObject]@{
            TimeCreated             = $Record.TimeCreated
            EventId                 = $eventId
            Level                   = $Record.LevelDisplayName
            Signature               = 'WHEA17'
            SeverityCode            = 2
            Severity                = 'Corrected'
            SectionCount            = $null
            RecordLength            = $null
            SourceType              = $sourceType
            Component               = $component
            BDF                     = $bdf
            VendorId                = $vendorId
            DeviceId                = $deviceId
            PCIHardwareId           = $pciHardwareId
            CorrectableErrorStatus  = $correctableStatusHex
            UncorrectableErrorStatus= $uncorrectableStatusHex
            AERCorrectable          = $aerCorrectable
            Message                 = $message
        }
    }

    $rawHex = ''
    try {
        [xml]$eventXml = $Record.ToXml()
        $rawNode = $eventXml.SelectSingleNode("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data' and @Name='RawData']")
        if ($null -ne $rawNode) { $rawHex = ([string]$rawNode.InnerText).Trim() }
    } catch {}

    $signature = ''
    $sectionCount = $null
    $severityCode = $null
    $recordLength = $null

    if (-not [string]::IsNullOrWhiteSpace($rawHex) -and $rawHex.Length -ge 48 -and
        ($rawHex.Length % 2) -eq 0 -and $rawHex -match '^[0-9A-Fa-f]+$') {
        try {
            $bytes = New-Object byte[] ($rawHex.Length / 2)
            for ($i = 0; $i -lt $bytes.Length; $i++) {
                $bytes[$i] = [Convert]::ToByte($rawHex.Substring($i * 2, 2), 16)
            }
            if ($bytes.Length -ge 24) {
                $signature = [System.Text.Encoding]::ASCII.GetString($bytes, 0, 4)
                if ($signature -eq 'CPER') {
                    $sectionCount = [BitConverter]::ToUInt16($bytes, 10)
                    $severityCode = [BitConverter]::ToUInt32($bytes, 12)
                    $recordLength = [BitConverter]::ToUInt32($bytes, 20)
                }
            }
        } catch {}
    }

    $severityName = switch ($severityCode) {
        0 { 'Recoverable' }
        1 { 'Fatal' }
        2 { 'Corrected' }
        3 { 'Informational' }
        default { 'Unknown' }
    }

    [PSCustomObject]@{
        TimeCreated              = $Record.TimeCreated
        EventId                  = $eventId
        Level                    = $Record.LevelDisplayName
        Signature                = $signature
        SeverityCode             = $severityCode
        Severity                 = $severityName
        SectionCount             = $sectionCount
        RecordLength             = $recordLength
        SourceType               = ''
        Component                = ''
        BDF                      = ''
        VendorId                 = ''
        DeviceId                 = ''
        PCIHardwareId            = ''
        CorrectableErrorStatus   = ''
        UncorrectableErrorStatus = ''
        AERCorrectable           = ''
        Message                  = $message
    }
}
function Normalize-VolumeDeviceId {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $t = $Text.Trim().Trim('"')
    $m = [regex]::Match($t, '(?i)(\\\\\?\\Volume\{[0-9A-Fa-f-]+\}\\?)')
    if ($m.Success) { $t = $m.Groups[1].Value }
    if (-not $t.EndsWith('\')) { $t += '\' }
    return $t.ToUpperInvariant()
}

function Get-VssVolumeMap {
    $map = @{}
    try {
        foreach ($v in @(Get-CompatInstance Win32_Volume -ErrorAction Stop)) {
            $key = Normalize-VolumeDeviceId -Text ([string]$v.DeviceID)
            if (-not [string]::IsNullOrWhiteSpace($key)) {
                $label = if (-not [string]::IsNullOrWhiteSpace([string]$v.DriveLetter)) {
                    [string]$v.DriveLetter
                } else {
                    [string]$v.DeviceID
                }
                $map[$key] = $label
            }
        }
    } catch {}
    return $map
}

function Get-VssVolumeText {
    param($Value, [hashtable]$VolumeMap)

    if ($null -eq $Value) { return '' }

    $raw = ''
    try {
        if ($null -ne $Value.PSObject.Properties['DriveLetter']) {
            $dl = [string]$Value.DriveLetter
            if (-not [string]::IsNullOrWhiteSpace($dl)) { return $dl }
        }
    } catch {}

    try {
        if ($null -ne $Value.PSObject.Properties['DeviceID']) {
            $raw = [string]$Value.DeviceID
        }
    } catch {}

    if ([string]::IsNullOrWhiteSpace($raw)) {
        try { $raw = [string]$Value } catch { $raw = '' }
    }

    $key = Normalize-VolumeDeviceId -Text $raw
    if ($null -ne $VolumeMap -and $VolumeMap.ContainsKey($key)) {
        return $VolumeMap[$key]
    }
    return $raw
}

# v0.4.4: VSS classification. High Shadow Storage utilization alone is
# INFO; ATTENTION needs a real operational failure (Volsnap 25/33/35/36,
# VSS 8193/12289) — recent failures on their own, or any failure together
# with a near-limit storage area.
function Get-VssClassification {
    param([int]$NearLimitCount, [int]$RecentFailureCount, [int]$OlderFailureCount)
    if ($RecentFailureCount -gt 0) { return 'ATTENTION' }
    if ($NearLimitCount -gt 0 -or $OlderFailureCount -gt 0) { return 'INFO' }
    return 'OK'
}

function Get-VssEventClassification {
    param([string]$Provider,[int]$Id,[string]$Message)
    if ($Message -match '(?i)0x8007045b|system shutdown is in progress|ид[её]т завершение работы системы') { return 'SERVICE_CONTEXT' }
    if ($Provider -eq 'volsnap') {
        if ($Id -eq 29) { return 'DETECTION_CONTEXT' }
        if ($Id -eq 33) { return 'ROTATION' }
        if ($Id -eq 95 -and $Message -match '(?i)oldest shadow copy.*deleted.*marked for delete|самая старая теневая копия.*удален') { return 'DELETE_DEPENDENCY_CONTEXT' }
        if ($Id -eq 36 -and $Message -match '(?i)user.imposed limit|пользоват.*огранич|огранич.*пользоват') { return 'QUOTA_INTERRUPTION' }
        if ($Message -match '(?i)aborted|could not grow|прерван|не удалось.*(?:созда|увелич)|удалены.*недостат') { return 'SHADOW_LOSS' }
        return 'UNKNOWN'
    }
    if ($Id -eq 8231 -and $Message -match '(?i)snapshot creation initiated|создани[ея].*(?:тенев|снимк).*(?:начат|иници)|(?:начат|иници).*создани.*(?:тенев|снимк)') { return 'SNAPSHOT_INITIATED' }
    if ($Id -in 8224,8225) { return 'SERVICE_CONTEXT' }
    if ($Id -in 8193,8194,12289,12293,12298,13) { return 'OPERATION_FAILURE' }
    return 'UNKNOWN'
}

function Get-VssEventEvidence {
    $events=@(); $errors=@()
    foreach ($q in @(@{LogName='System';ProviderName='volsnap'},@{LogName='Application';ProviderName='VSS'})) {
        $q.StartTime=(Get-Date).AddDays(-30)
        try { $events += @(Get-WinEvent -FilterHashtable $q -MaxEvents 1500 -ErrorAction Stop) }
        catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { $errors += ($q.ProviderName + ': ' + $_.Exception.Message) } }
    }
    [pscustomobject]@{Events=$events;Errors=$errors}
}

function Get-PnpIssueClass($Code,[string]$InstanceId) {
    if($null -eq $Code){return 'UNKNOWN'}
    if([int]$Code -eq 0){return 'OK'}
    if([int]$Code -eq 22){return 'DISABLED'}
    if([int]$Code -eq 45){return 'NOT_PRESENT'}
    if([int]$Code -eq 24 -and $InstanceId -match '^ACPI\\(PNP0303|PNP0F03)\\'){return 'LEGACY_CONTEXT'}
    return 'PROBLEM'
}

function ConvertFrom-VssWriterBytes([byte[]]$Bytes) {
    # Native tools can emit OEM, ANSI, UTF-8 or UTF-16 regardless of the PS host encoding.
    if(!$Bytes.Length){return [pscustomobject]@{Text='';Encoding='empty'}}
    $candidates=@()
    foreach($cp in @(65001,1200,1201,[Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage,[Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage,866,1251)|Select-Object -Unique){
        try{
            $enc=[Text.Encoding]::GetEncoding($cp,[Text.EncoderFallback]::ExceptionFallback,[Text.DecoderFallback]::ExceptionFallback)
            $text=$enc.GetString($Bytes).TrimStart([char]0xfeff)
            $score=[regex]::Matches($text,'(?im)^\s*(?:Writer name|Имя компонента записи|Имя модуля записи|Имя писателя|State|Состояние|Last error|Последняя ошибка)\s*:').Count*10
            # Error output has no writer labels; recognize the native RU/EN error vocabulary too.
            $score += [regex]::Matches($text,'(?i)ошибка|разрешение|администратора|теневого|копирования|программа|error|permission|administrator').Count*3
            $score -= [regex]::Matches($text,'\x00|\ufffd|[\x01-\x08\x0b\x0c\x0e-\x1f]').Count
            $candidates += [pscustomobject]@{Text=$text;Encoding=$enc.WebName;Score=$score}
        }catch{}
    }
    if(!$candidates.Count){return [pscustomobject]@{Text='';Encoding='unrecognized'}}
    return $candidates|Sort-Object Score -Descending|Select-Object -First 1
}
function ConvertFrom-VssWriters([string]$Text,[int]$ExitCode) {
    $headers=@([regex]::Matches($Text,'(?im)^\s*(?:Writer name|Имя компонента записи|Имя модуля записи|Имя писателя)\s*:\s*(.+)$'))
    $writers=@();$complete=$ExitCode -eq 0 -and $headers.Count -gt 0
    for($i=0;$i -lt $headers.Count;$i++){
        $start=$headers[$i].Index;$end=if($i+1 -lt $headers.Count){$headers[$i+1].Index}else{$Text.Length}
        $block=$Text.Substring($start,$end-$start)
        $states=@([regex]::Matches($block,'(?im)^\s*(?:State|Состояние)\s*:\s*\[(\d+)\]'))
        $errors=@([regex]::Matches($block,'(?im)^\s*(?:Last error|Последняя ошибка)\s*:\s*(.+)$'))
        $code=if($states.Count -eq 1){[int]$states[0].Groups[1].Value}else{$null}
        $noError=$errors.Count -eq 1 -and $errors[0].Groups[1].Value.Trim() -match '^(?:No error|Ошибок нет|Нет ошибок|Без ошибок|Нет ошибки)\.?$'
        $guid='(\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\})'
        $ids=@([regex]::Matches($block,('(?im)^\s*(?:Writer Id|Id (?:компонента|модуля) записи|Идентификатор (?:компонента|модуля) записи)\s*:\s*'+$guid)))
        $instances=@([regex]::Matches($block,('(?im)^\s*(?:Writer Instance Id|Id экземпляра (?:компонента|модуля) записи|Идентификатор экземпляра (?:компонента|модуля) записи)\s*:\s*'+$guid)))
        $state=if($null -ne $code -and $code -ge 6 -and $code -le 15){'FAILED'}elseif($code -eq 1 -and $noError){'STABLE'}elseif($code -ge 2 -and $code -le 5 -and $noError){'WAITING'}else{'UNKNOWN'}
        $recordComplete=$states.Count -eq 1 -and $errors.Count -eq 1 -and $ids.Count -eq 1 -and $instances.Count -eq 1 -and $state -ne 'UNKNOWN'
        if(!$recordComplete){$complete=$false}
        $writers += [pscustomobject]@{Name=$headers[$i].Groups[1].Value.Trim().Trim([char]39,[char]34);WriterId=if($ids.Count -eq 1){$ids[0].Groups[1].Value}else{$null};InstanceId=if($instances.Count -eq 1){$instances[0].Groups[1].Value}else{$null};State=$state;StateCode=$code;LastError=if($errors.Count -eq 1){$errors[0].Groups[1].Value.Trim()}else{$null};Complete=$recordComplete;Raw=$block}
    }
    # Orphan/malformed state records may indicate a truncated or unrecognized writer header.
    if([regex]::Matches($Text,'(?im)^\s*(?:State|Состояние)\s*:').Count -ne $headers.Count){$complete=$false}
    $stable=@($writers|Where-Object State -eq 'STABLE').Count
    $waiting=@($writers|Where-Object State -eq 'WAITING').Count
    $failed=@($writers|Where-Object State -eq 'FAILED').Count
    $unknown=@($writers|Where-Object State -eq 'UNKNOWN').Count
    $status=if($failed){'ATTENTION'}elseif(!$complete){'UNKNOWN'}elseif($waiting){'WAITING'}else{'OK'}
    [pscustomobject]@{Status=$status;Count=if($headers.Count){$headers.Count}else{$null};Stable=$stable;Waiting=$waiting;Failed=$failed;Unknown=$unknown;Coverage=if($complete){'COMPLETE'}else{'LIMITED'};ExitCode=$ExitCode;Writers=$writers;Raw=$Text}
}
function Get-VssServiceClassification($Service) {
    if($null -eq $Service){return 'UNKNOWN'}
    if($Service.StartMode -eq 'Disabled'){return 'DISABLED'}
    if($Service.State -eq 'Running'){return 'AVAILABLE'}
    if($Service.State -eq 'Stopped' -and $Service.StartMode -in @('Manual','Demand')){return 'ON_DEMAND'}
    return 'UNKNOWN'
}
function Get-VssPlatformFacts {
    $errors=@();$services=@();$providers=@()
    try {
        $rows=@(Get-CompatInstance -Class Win32_Service -Filter "Name='VSS' OR Name='swprv' OR Name='RpcSs'" -ErrorAction Stop)
        foreach($name in @('VSS','swprv','RpcSs')) {
            $row=$rows|Where-Object Name -eq $name|Select-Object -First 1
            $services += [pscustomobject]@{Name=$name;State=$row.State;StartMode=$row.StartMode;Classification=(Get-VssServiceClassification $row)}
        }
    }catch{$errors+=('Службы VSS: '+$_.Exception.Message)}
    try { $providers=@(Get-CompatInstance -Class Win32_ShadowProvider -ErrorAction Stop|Select-Object Name,ID,Type,Version) }
    catch{$errors+=('Поставщики VSS: '+$_.Exception.Message)}
    $status=if(@($services|Where-Object Classification -eq 'DISABLED').Count){'ATTENTION'}elseif($errors.Count -or $services.Count -ne 3 -or @($services|Where-Object Classification -eq 'UNKNOWN').Count -or !$providers.Count){'UNKNOWN'}else{'OK'}
    [pscustomobject]@{Status=$status;Services=$services;Providers=$providers;Errors=$errors;SnapshotCreation='NOT TESTED'}
}

function Get-VssWriters {
    $proc=$null;$outStream=$null;$errStream=$null
    try {
        $info=New-Object Diagnostics.ProcessStartInfo
        $info.FileName=Join-Path $env:SystemRoot 'System32\vssadmin.exe';$info.Arguments='list writers';$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        $proc=New-Object Diagnostics.Process;$proc.StartInfo=$info
        $outStream=New-Object IO.MemoryStream;$errStream=New-Object IO.MemoryStream
        [void]$proc.Start();$stdout=$proc.StandardOutput.BaseStream.CopyToAsync($outStream);$stderr=$proc.StandardError.BaseStream.CopyToAsync($errStream)
        if(!$proc.WaitForExit(20000)){$proc.Kill();$proc.WaitForExit();throw 'Превышено время получения VSS writers (20 с)'}
        [void]$stdout.GetAwaiter().GetResult();[void]$stderr.GetAwaiter().GetResult()
        $outBytes=$outStream.ToArray();$errBytes=$errStream.ToArray()
        $decoded=ConvertFrom-VssWriterBytes $outBytes;$errDecoded=ConvertFrom-VssWriterBytes $errBytes
        $result=ConvertFrom-VssWriters ($decoded.Text+"`n"+$errDecoded.Text) $proc.ExitCode
        $result|Add-Member NoteProperty Encoding $decoded.Encoding
        $result|Add-Member NoteProperty StdoutBase64 ([Convert]::ToBase64String($outBytes))
        $result|Add-Member NoteProperty StderrBase64 ([Convert]::ToBase64String($errBytes))
        return $result
    }catch{return [pscustomobject]@{Status='UNKNOWN';Count=$null;Stable=0;Waiting=0;Failed=0;Unknown=0;Coverage='LIMITED';Writers=@();ExitCode=$null;Raw=$_.Exception.Message}}
    finally{if($proc){$proc.Dispose()};if($outStream){$outStream.Dispose()};if($errStream){$errStream.Dispose()}}
}

function Get-VssShadowStorageInfo {
    $rows = @()
    $volumeMap = Get-VssVolumeMap
    $shadows = @();$shadowError=''
    try { $shadows = @(Get-CompatInstance Win32_ShadowCopy -ErrorAction Stop) } catch {$shadowError=$_.Exception.Message}

    try {
        $stores = @(Get-CompatInstance -Namespace 'root\cimv2' -ClassName 'Win32_ShadowStorage' -ErrorAction Stop)
    } catch {
        return [PSCustomObject]@{ Success=$false; Error=$_.Exception.Message; Rows=@(); NearLimitCount=0 }
    }

    foreach ($s in $stores) {
        $used = 0.0; $allocated = 0.0; $max = 0.0
        try { if ($null -ne $s.UsedSpace) { $used = [double]([uint64]$s.UsedSpace) } } catch {}
        try { if ($null -ne $s.AllocatedSpace) { $allocated = [double]([uint64]$s.AllocatedSpace) } } catch {}
        try { if ($null -ne $s.MaxSpace) { $max = [double]([uint64]$s.MaxSpace) } } catch {}

        $isUnlimited = ($max -ge 9.0e18)
        $limitPct = $null
        if (-not $isUnlimited -and $max -gt 0) { $limitPct = [Math]::Round(($used / $max) * 100.0, 1) }
        $nearLimit = ($null -ne $limitPct -and [double]$limitPct -ge 85.0)

        $volumeRaw = ''
        try {
            if ($null -ne $s.Volume.PSObject.Properties['DeviceID']) { $volumeRaw = [string]$s.Volume.DeviceID }
            else { $volumeRaw = [string]$s.Volume }
        } catch { $volumeRaw = [string]$s.Volume }
        $volumeKey = Normalize-VolumeDeviceId -Text $volumeRaw

        $volumeShadows = @(
            $shadows | Where-Object {
                (Normalize-VolumeDeviceId -Text ([string]$_.VolumeName)) -eq $volumeKey
            }
        )
        $dates = @($volumeShadows | ForEach-Object { $_.InstallDate } | Where-Object { $null -ne $_ } | Sort-Object)

        $rows += [PSCustomObject]@{
            Volume        = Get-VssVolumeText -Value $s.Volume -VolumeMap $volumeMap
            StorageVolume = Get-VssVolumeText -Value $s.DiffVolume -VolumeMap $volumeMap
            UsedGB        = [Math]::Round($used / 1GB, 2)
            AllocatedGB   = [Math]::Round($allocated / 1GB, 2)
            MaximumGB     = $(if ($isUnlimited) { 'UNLIMITED' } else { [Math]::Round($max / 1GB, 2) })
            LimitUsagePct = $(if ($null -eq $limitPct) { '-' } else { $limitPct })
            NearLimit     = [bool]$nearLimit
            Shadows       = $(if($shadowError){$null}else{$volumeShadows.Count})
            ShadowQueryError = $shadowError
            Oldest        = $(if ($dates.Count -gt 0) { $dates[0] } else { '' })
            Newest        = $(if ($dates.Count -gt 0) { $dates[-1] } else { '' })
        }
    }

    $nearCount = @($rows | Where-Object { $_.NearLimit -eq $true }).Count
    return [PSCustomObject]@{ Success=(!$shadowError); Error=$shadowError; Rows=$rows; NearLimitCount=$nearCount }
}

function Get-BiosSafetyContext {
    # Единый механизм (v0.3.6, Compatibility.psm1: Get-CompatFirmwareState),
    # тот же, что использует Hardware Report — устраняет расхождение, когда
    # один модуль по WinPE-only registry значению ошибочно давал UNKNOWN,
    # а другой достоверно определял UEFI через нативный Win32 API.
    $firmwareState = Get-CompatFirmwareState
    $firmwareMode = switch ($firmwareState.Firmware) { 'UEFI' { 'UEFI' } 'Legacy' { 'Legacy BIOS' } default { 'UNKNOWN' } }
    $secureBoot = switch ($firmwareState.SecureBoot) { 'Enabled' { 'True' } 'Disabled' { 'False' } default { 'Unsupported/UNKNOWN' } }

    $tpmPresent = 'UNKNOWN'; $tpmReady = 'UNKNOWN'; $tpmEnabled = 'UNKNOWN'
    if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) {
        try {
            $tpm = Get-Tpm -ErrorAction Stop
            $tpmPresent = [string]$tpm.TpmPresent
            $tpmReady   = [string]$tpm.TpmReady
            $tpmEnabled = [string]$tpm.TpmEnabled
        } catch {}
    }

    $bitLocker = 'UNKNOWN'
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        try {
            $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop | Select-Object -First 1
            if ($null -ne $bl) {
                $bitLocker = "VolumeStatus={0}; Protection={1}; Encryption={2}%" -f $bl.VolumeStatus, $bl.ProtectionStatus, $bl.EncryptionPercentage
            }
        } catch { $bitLocker = 'Unavailable' }
    }

    return [PSCustomObject]@{
        FirmwareMode = $firmwareMode
        SecureBoot   = $secureBoot
        TpmPresent   = $tpmPresent
        TpmReady     = $tpmReady
        TpmEnabled   = $tpmEnabled
        BitLockerC   = $bitLocker
    }
}

function Get-StepDecision {
    param(
        [string]$Title,
        [switch]$Long,
        [string]$DeepKey = ''
    )

    # Mode 1: base diagnostics only; deep checks OFF.
    if ($script:Mode -eq 1) {
        if ($Long) { return 'Skip' }
        return 'Run'
    }

    # Mode 2: base diagnostics + deep checks chosen once at startup.
    if ($script:Mode -eq 2) {
        if ($Long) {
            if (-not [string]::IsNullOrWhiteSpace($DeepKey) -and $script:DeepChecks[$DeepKey]) {
                return 'Run'
            }
            return 'Skip'
        }
        return 'Run'
    }

    # Mode 3: full automatic.
    if ($script:Mode -eq 3) {
        return 'Run'
    }

    # Mode 4: step-by-step.
    while ($true) {
        Write-Host ''
        Write-Host ("Шаг: {0}" -f $Title) -ForegroundColor Cyan
        if ($Long) {
            Write-Host 'Это глубокая проверка и может занять несколько минут.' -ForegroundColor DarkYellow
        }

        $a = Read-Host '[Enter/1] Выполнить   [2] Пропустить   [3] Завершить диагностику'
        switch ($a.Trim().ToLowerInvariant()) {
            ''  { return 'Run' }
            '1' { return 'Run' }
            '2' { return 'Skip' }
            '3' { return 'Exit' }
            default {
                Write-Host 'Введите 1, 2 или 3.' -ForegroundColor Yellow
            }
        }
    }
}

function Test-CheckExecutionError($Check) {
    if($Check.Status -notin @('ERROR','FAILED','SERVICE_ERROR')){return $false}
    if($Check.Check -eq 'WHEA' -or ($Check.Check -eq 'DISM' -and $Check.Detail -match 'повреждено|NOT_REPAIRABLE')){return $false}
    return $true
}
function Get-ExecutionStatus([object[]]$Steps,[object[]]$Checks) {
    if(@($Steps|Where-Object execution_status -eq 'CANCELLED').Count){return 'CANCELLED'}
    $failed=@($Steps|Where-Object execution_status -eq 'ERROR').Count
    $completed=@($Steps|Where-Object execution_status -eq 'COMPLETED').Count
    if($failed -and !$completed){return 'ERROR'}
    if($failed -or @($Checks|Where-Object {Test-CheckExecutionError $_}).Count){return 'COMPLETED_WITH_ERRORS'}
    if(!$completed){return 'NOT_STARTED'}
    return 'COMPLETED'
}
function Get-CoverageStatus([object[]]$Steps,[object[]]$Checks) {
    if(!$Checks.Count){return 'NO_DATA'}
    if(@($Steps|Where-Object execution_status -ne 'COMPLETED').Count -or @($Checks|Where-Object {$_.Status -in @('UNKNOWN','INCOMPLETE','SKIPPED','NOT TESTED','REVIEW','REBOOT_PENDING') -or (Test-CheckExecutionError $_)}).Count){return 'LIMITED'}
    return 'COMPLETE'
}
function Get-FindingsStatus([object[]]$Checks) {
    if(@($Checks|Where-Object {$_.Status -in @('ATTENTION','WARNING','CRITICAL','REPAIRABLE','INTEGRITY_VIOLATIONS','REBOOT_PENDING') -or ($_.Status -eq 'ERROR' -and !(Test-CheckExecutionError $_))}).Count){return 'ATTENTION'}
    if(!$Checks.Count -or @($Checks|Where-Object {$_.Status -in @('UNKNOWN','INCOMPLETE','SKIPPED','NOT TESTED','REVIEW','REBOOT_PENDING') -or (Test-CheckExecutionError $_)}).Count){return 'UNKNOWN'}
    return 'NO_FINDINGS'
}

$script:StepRuns = New-Object Collections.ArrayList

function Invoke-Step {
    param(
        [int]$Number,
        [string]$Title,
        [scriptblock]$Action,
        [switch]$Long,
        [string]$DeepKey = ''
    )

    $run=[PSCustomObject]@{number=$Number;title=$Title;execution_status='RUNNING';started_at=(Get-Date).ToString('o');ended_at=$null;error=$null}
    [void]$script:StepRuns.Add($run)
    $decision = Get-StepDecision -Title $Title -Long:$Long -DeepKey $DeepKey
    $totalSteps = 14
    $startPercent = [math]::Floor((($Number - 1) * 100) / $totalSteps)
    $completePercent = [math]::Floor(($Number * 100) / $totalSteps)

    if ($decision -eq 'Exit') {
        $run.execution_status='CANCELLED';$run.ended_at=(Get-Date).ToString('o')
        Write-Section ("ДИАГНОСТИКА ОСТАНОВЛЕНА ПОЛЬЗОВАТЕЛЕМ НА ШАГЕ {0}" -f $Number)
        return $false
    }

    if ($decision -eq 'Skip') {
        $run.execution_status='NOT_SELECTED';$run.ended_at=(Get-Date).ToString('o')
        Write-Section ("[{0:00}] {1}" -f $Number, $Title)
        Write-Log 'ПРОПУЩЕНО: глубокая проверка не выбрана / выбран основной режим.'
        Write-Host ("Пропущено: {0}" -f $Title) -ForegroundColor DarkGray

        if (-not [string]::IsNullOrWhiteSpace($DeepKey)) {
            Set-CheckStatus -Key $DeepKey -Status 'SKIPPED' -Detail 'Не выбрано при запуске.'
        }
        [Console]::Out.WriteLine(('WSD_PROGRESS|{0}|{1} — пропущено' -f $completePercent,$Title))
        [Console]::Out.Flush()
        return $true
    }

    [Console]::Out.WriteLine(('WSD_PROGRESS|{0}|{1}' -f $startPercent,$Title))
    [Console]::Out.Flush()
    Write-Host ''
    Write-Host ("Выполняется: {0}" -f $Title) -ForegroundColor Green
    Write-Section ("[{0:00}] {1}" -f $Number, $Title)

    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        & $Action
        $run.execution_status='COMPLETED'
        $sw.Stop()
        Write-Log ("Время шага: {0:n1} сек." -f $sw.Elapsed.TotalSeconds)
        Write-Host ("Готово ({0:n1} сек.)" -f $sw.Elapsed.TotalSeconds) -ForegroundColor Green
    } catch {
        $sw.Stop()
        $msg = $_.Exception.Message
        $run.execution_status='ERROR';$run.error=$msg
        $exceptionType = $_.Exception.GetType().FullName
        $scriptLine = $_.InvocationInfo.ScriptLineNumber
        $position = $_.InvocationInfo.PositionMessage

        Write-Log ("ОШИБКА ШАГА: {0}" -f $msg)
        Write-Log ("Exception type : {0}" -f $exceptionType)
        Write-Log ("Script line    : {0}" -f $scriptLine)
        if (-not [string]::IsNullOrWhiteSpace($position)) {
            Write-Log ("Position       : {0}" -f (Short-Message $position 1200))
        }

        Add-Attention ("Шаг {0} '{1}' завершился ошибкой: {2} (line {3})" -f $Number, $Title, $msg, $scriptLine)
        Write-Host ("Ошибка: {0} (строка {1})" -f $msg, $scriptLine) -ForegroundColor Red

        if (-not [string]::IsNullOrWhiteSpace($DeepKey)) {
            Set-CheckStatus -Key $DeepKey -Status 'ERROR' -Detail ("{0} (line {1})" -f $msg, $scriptLine)
        } else {
            Set-CheckStatus -Key ("Step {0:00}" -f $Number) -Status 'ERROR' -Detail ("{0}: {1} (line {2})" -f $Title, $msg, $scriptLine)
        }
    }

    $run.ended_at=(Get-Date).ToString('o')
    $endLabel = if ($run.execution_status -eq 'ERROR') { 'ошибка' } else { 'завершено' }
    [Console]::Out.WriteLine(('WSD_PROGRESS|{0}|{1} — {2}' -f $completePercent,$Title,$endLabel))
    [Console]::Out.Flush()

    return $true
}

Clear-Host
Write-Host '============================================================' -ForegroundColor Blue
Write-Host (" EXPC Diagnostic v{0}" -f $ScriptVersion) -ForegroundColor Cyan
Write-Host ' Диагностика Windows — состояние системы' -ForegroundColor White
Write-Host (" Runtime: {0} | Compatibility: {1}" -f $RuntimeInfo.DisplayName,$RuntimeInfo.Compatibility) -ForegroundColor Gray
Write-Host '============================================================' -ForegroundColor Blue
Write-Host ''
Write-Host 'Основная диагностика выполняется автоматически.' -ForegroundColor Gray
Write-Host 'SFC / DISM / CHKDSK — глубокие проверки, по умолчанию ВЫКЛЮЧЕНЫ.' -ForegroundColor Gray
Write-Host 'Ремонтные команды этот скрипт не запускает.' -ForegroundColor Gray
Write-Host ''

$script:IsAdmin = Test-IsAdmin

if (-not $script:IsAdmin) {
    Write-Host 'Для полной диагностики нужны права администратора.' -ForegroundColor Yellow
    Write-Host '[1] Перезапустить этот скрипт от имени администратора'
    Write-Host '[2] Продолжить без повышения прав'
    Write-Host '[3] Выход'

    $elev = Read-Host 'Выбор'
    if ($elev -eq '1') {
        try {
            $arg = "-NoLogo -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
            Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $arg
            exit
        } catch {
            Write-Host ("Не удалось повысить права: {0}" -f $_.Exception.Message) -ForegroundColor Red
        }
    } elseif ($elev -eq '3') {
        exit
    }
}

Write-Host ''
Write-Host 'Идентификация отчёта:' -ForegroundColor Cyan
$CompanyName = (Read-Host 'Название фирмы / клиента (можно оставить пустым)').Trim()

$stationInput = Read-Host ("Название компьютера / станции [{0}]" -f $ComputerName)
if ([string]::IsNullOrWhiteSpace($stationInput)) {
    $StationName = $ComputerName
} else {
    $StationName = $stationInput.Trim()
}

try {
    if (-not (Test-Path -LiteralPath $ReportDirectory)) {
        [void](New-Item -ItemType Directory -Path $ReportDirectory -Force -ErrorAction Stop)
    }
} catch {
    Write-Host ("Не удалось создать {0}: {1}" -f $ReportDirectory, $_.Exception.Message) -ForegroundColor Yellow
    Write-Host 'Будет использован Рабочий стол как аварийный путь.' -ForegroundColor Yellow
    $ReportDirectory = $Desktop
}

Write-Host ("Фирма / клиент : {0}" -f $(if ([string]::IsNullOrWhiteSpace($CompanyName)) { '(не указана)' } else { $CompanyName })) -ForegroundColor Gray
Write-Host ("Станция         : {0}" -f $StationName) -ForegroundColor Gray
Write-Host ("Windows PC      : {0}" -f $ComputerName) -ForegroundColor Gray

Write-Host ''
Write-Host 'Режим:' -ForegroundColor Cyan
Write-Host '[1] Основной — автоматическая диагностика, SFC / DISM / CHKDSK выключены (рекомендуется)'
Write-Host '[2] Основной + выбрать глубокие проверки один раз'
Write-Host '[3] Полный — автоматически выполнить всё, включая SFC / DISM / CHKDSK'
Write-Host '[4] Пошаговый — спрашивать перед каждым этапом'
Write-Host '[5] Выход'

while ($true) {
    $m = Read-Host 'Выбор [1]'
    if ([string]::IsNullOrWhiteSpace($m)) {
        $m = '1'
    }

    if ($m -in @('1','2','3','4','5')) {
        break
    }
}

if ($m -eq '5') {
    exit
}

$script:Mode = [int]$m

if ($script:Mode -eq 2) {
    Write-Host ''
    Write-Host 'Выберите глубокие проверки. По умолчанию ответ Нет.' -ForegroundColor Cyan
    $script:DeepChecks.SFC    = Read-YesNoDefaultNo 'SFC /verifyonly'
    $script:DeepChecks.DISM   = Read-YesNoDefaultNo 'DISM /ScanHealth'
    $script:DeepChecks.CHKDSK = Read-YesNoDefaultNo ("CHKDSK {0}: для NTFS /scan (возможны штатные онлайн-исправления)" -f $env:SystemDrive)
} elseif ($script:Mode -eq 3) {
    $script:DeepChecks.SFC    = $true
    $script:DeepChecks.DISM   = $true
    $script:DeepChecks.CHKDSK = $true
}

# Diagnostics timing begins after operator identification and mode selection.
$StartTime = Get-Date
$allocation = Get-UniqueWinDiagReportBaseName -Prefix EXPC -RunStartedAt $ScriptLaunchTime -Directory $ReportDirectory -Extensions @('.txt','.json')
$ReportBaseName = $allocation.BaseName
$LogPath = Join-Path $ReportDirectory ($ReportBaseName + '.txt')
$JsonPath = Join-Path $ReportDirectory ($ReportBaseName + '.json')
Write-Host ("Файл отчёта     : {0}" -f $LogPath) -ForegroundColor Green

# Create a fresh report and write BOM immediately.
$logStream = [IO.File]::Open($LogPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try {
    $preamble = $script:Utf8Bom.GetPreamble()
    $logStream.Write($preamble,0,$preamble.Length)
} finally { $logStream.Dispose() }

Write-Log 'Tool: EXPC Diagnostic'
Write-Log 'EXPC DIAGNOSTIC REPORT'
Write-Log ("Version          : {0}" -f $ScriptVersion)
Write-Log ("Company / Client : {0}" -f $(if ([string]::IsNullOrWhiteSpace($CompanyName)) { '(not specified)' } else { $CompanyName }))
Write-Log ("Station          : {0}" -f $StationName)
Write-Log ("Windows Computer : {0}" -f $ComputerName)
Write-Log ("Started          : {0:yyyy-MM-dd HH:mm:ss}" -f $StartTime)
Write-Log ("Administrator    : {0}" -f $script:IsAdmin)
Write-Log ("PowerShell       : {0}" -f $PSVersionTable.PSVersion)
Write-Log ("Mode             : {0}" -f $script:Mode)
Write-Log ("System drive     : {0}" -f $env:SystemDrive)
Write-Log 'NOTE: CPU/GPU temperatures are not collected because standard Windows PowerShell has no reliable universal sensor interface.'

# Small non-system volumes cannot satisfy the system drive's 20 GiB floor.
function Test-ExpcLowVolumeSpace {
    param([string]$Drive, [string]$SystemDrive, [uint64]$SizeBytes, [uint64]$FreeBytes)
    if ($SizeBytes -eq 0 -or $FreeBytes -gt $SizeBytes) { return $false }
    if ($SystemDrive -and $Drive -ne $SystemDrive -and $SizeBytes -le 20GB) {
        return (([decimal]$FreeBytes * 10) -lt $SizeBytes)
    }
    $freeGiB = [math]::Round($FreeBytes / 1GB, 1)
    $freePercent = [math]::Round(100 * $FreeBytes / $SizeBytes, 1)
    return (($freeGiB -lt 20) -or (($freePercent -lt 10) -and ($freeGiB -lt 100)))
}

:Diagnostics while ($true) {

$continue = Invoke-Step -Number 1 -Title 'Сведения о системе, железе, Windows и аптайме' -Action {
    $os   = Get-CompatInstance Win32_OperatingSystem
    $cs   = Get-CompatInstance Win32_ComputerSystem
    $cpu  = Get-CompatInstance Win32_Processor
    $bios = Get-CompatInstance Win32_BIOS
    $bb   = Get-CompatInstance Win32_BaseBoard
    $gpu  = @(Get-CompatInstance Win32_VideoController | Where-Object { $_.Name -notmatch '^Microsoft Remote Display Adapter$' })

    Write-ObjectLog ([PSCustomObject]@{
        ComputerName = $env:COMPUTERNAME
        Manufacturer = $cs.Manufacturer
        Model        = $cs.Model
        Windows      = $os.Caption
        Version      = $os.Version
        Build        = $os.BuildNumber
        Architecture = $os.OSArchitecture
        LastBoot     = $os.LastBootUpTime
        UptimeDays   = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 2)
        RAM_GB       = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        BIOS         = (($bios.Manufacturer + ' ' + $bios.SMBIOSBIOSVersion).Trim())
        BIOS_Date    = $bios.ReleaseDate
        Motherboard  = (($bb.Manufacturer + ' ' + $bb.Product).Trim())
        BoardVersion = $bb.Version
        BoardSerial  = $bb.SerialNumber
    })

    Write-Log ''
    Write-Log 'CPU:'
    Write-ObjectLog (
        $cpu | Select-Object Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed
    ) -Format Table

    Write-Log ''
    Write-Log 'GPU:'
    Write-ObjectLog (
        $gpu | Select-Object Name, DriverVersion, DriverDate, AdapterRAM
    ) -Format Table

    $pending = Get-PendingRebootState
    Write-Log ''
    Write-Log ("Pending reboot: {0}" -f $pending.Pending)
    Write-Log ("CBS RebootPending          : {0}" -f $pending.CBSRebootPending)
    Write-Log ("WU RebootRequired          : {0}" -f $pending.WindowsUpdateRebootRequired)
    Write-Log ("PendingFileRename pairs    : {0}" -f $pending.PendingFileRenameCount)
    Write-Log ("Classification             : {0}" -f $pending.Classification)

    if ($pending.PendingFileRenameCount -gt 0) {
        Write-Log 'PendingFileRenameOperations (source -> target):'
        Write-ObjectLog ($pending.PendingFileRenamePairs | Select-Object -First 30 Source, Target) -Format Table
    }
    if ($pending.PrintV4PairCount -gt 0) {
        Write-Log ("Print Spooler / V4Dirs pairs: {0}" -f $pending.PrintV4PairCount)
        if (@($pending.PrintV4Guids).Count -gt 0) { Write-Log ("V4 driver GUIDs: {0}" -f ($pending.PrintV4Guids -join ', ')) }
    }
    if ($pending.RdpPrinterCount -gt 0) {
        Write-Log ("Active RDP redirected printers: {0}" -f $pending.RdpPrinterCount)
        Write-ObjectLog $pending.RdpPrinters -Format Table
    }

    if ($pending.OnlyPrintRdpContext) {
        $detail = "PFRO относится к Print Spooler/V4Dirs при активной RDP-печати; обычная системная перезагрузка не подтверждена как необходимая."
        Set-CheckStatus -Key 'System / Pending reboot' -Status 'INFO' -Detail $detail
    } elseif ($pending.CBSRebootPending -or $pending.WindowsUpdateRebootRequired) {
        Write-Log ("Reasons: {0}" -f $pending.Reasons)
        Add-Attention ("Есть признаки ожидающей перезагрузки обслуживания Windows: {0}" -f $pending.Reasons)
        Set-CheckStatus -Key 'System / Pending reboot' -Status 'ATTENTION' -Detail $pending.Reasons
    } elseif ($pending.PendingFileRenameCount -gt 0) {
        # v1.0: PendingFileRenameOperations alone (CBS = False, WU = False) is
        # software-update cleanup, not a servicing reboot.
        $names = @($pending.PendingFileRenamePairs | Select-Object -First 3 | ForEach-Object { ([string]$_.Source).Split('\')[-1] })
        $detail = "Ожидается очистка/переименование файлов после обновления ПО ({0}: {1}); CBS и Windows Update перезагрузку не требуют. Перезагрузка рекомендуется." -f $pending.PendingFileRenameCount, ($names -join ', ')
        Write-Log ("Reasons: {0}" -f $pending.Reasons)
        Set-CheckStatus -Key 'System / Pending reboot' -Status 'INFO' -Detail $detail
    } else {
        Set-CheckStatus -Key 'System / Pending reboot' -Status 'OK' -Detail 'Ожидающая перезагрузка не обнаружена.'
    }

    Write-Log ''
    Write-Log 'Последние установленные обновления:'
    $hotfixes = @()
    try {
        $hotfixes = @(
            Get-HotFix |
            ForEach-Object {
                # Get-HotFix may expose InstalledOn as a throwing script property.
                $installedOn = $null
                try { $installedOn = $_.InstalledOn } catch {}
                [PSCustomObject]@{
                    HotFixID = $_.HotFixID
                    Description = $_.Description
                    InstalledOn = $installedOn
                }
            } |
            Sort-Object -Property {
                $date = [datetime]::MinValue
                if ($_.InstalledOn -is [datetime]) {
                    $_.InstalledOn.Ticks
                } elseif ([datetime]::TryParse([string]$_.InstalledOn, [ref]$date)) {
                    $date.Ticks
                } else {
                    -1L
                }
            } -Descending |
            Select-Object -First 12 HotFixID, Description, InstalledOn
        )
        Write-ObjectLog $hotfixes -Format Table
    } catch {
        Write-Log ("Get-HotFix недоступен: {0}" -f $_.Exception.Message)
    }
    # v1.0 item 35: build vs KB list consistency is CONTEXT (INFO). Get-HotFix
    # (Win32_QuickFixEngineering) does not list every cumulative / servicing
    # stack update, so a list that looks older than the build is not an error.
    $buildInfo = Get-BuildUpdateConsistency -Hotfixes $hotfixes
    Write-Log ("Сборка/обновления: {0}" -f $buildInfo.Detail)
    Set-CheckStatus -Key 'System / Build and updates' -Status 'INFO' -Detail $buildInfo.Detail
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step -Number 2 -Title 'Накопители, свободное место и показатели надёжности' -Action {
    $storageAttention = New-Object System.Collections.Generic.List[string]

    Write-Log 'Логические диски:'
    $logical = Get-CompatInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
        $sizeGB = if ($_.Size) { [math]::Round($_.Size / 1GB, 1) } else { 0 }
        $freeGB = if ($_.FreeSpace) { [math]::Round($_.FreeSpace / 1GB, 1) } else { 0 }
        $freePct = if ($_.Size) { [math]::Round(100 * $_.FreeSpace / $_.Size, 1) } else { 0 }

        $lowSpace = $null -ne $_.FreeSpace -and (Test-ExpcLowVolumeSpace -Drive $_.DeviceID -SystemDrive $env:SystemDrive -SizeBytes $_.Size -FreeBytes $_.FreeSpace)
        if ($_.Size -and $lowSpace) {
            $msg = "Мало свободного места на {0}: {1} GB ({2}%)" -f $_.DeviceID, $freeGB, $freePct
            [void]$storageAttention.Add($msg)
            Add-Attention $msg
        }

        [PSCustomObject]@{
            Drive       = $_.DeviceID
            Volume      = $_.VolumeName
            FileSystem  = $_.FileSystem
            SizeGB      = $sizeGB
            FreeGB      = $freeGB
            FreePercent = $freePct
        }
    }

    Write-ObjectLog $logical -Format Table
    Write-Log ''
    Write-Log 'Физические диски:'

    if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
        $pdisks = @(Get-PhysicalDisk)

        Write-ObjectLog (
            $pdisks |
            Select-Object FriendlyName, MediaType, BusType, HealthStatus, OperationalStatus,
                @{N='SizeGB';E={[math]::Round($_.Size / 1GB, 0)}}
        ) -Format Table

        foreach ($d in $pdisks) {
            $operational = @($d.OperationalStatus | ForEach-Object { [string]$_ })
            $healthyOperational = ($operational -contains 'OK') -or ($operational -contains 'Online')

            if (($d.HealthStatus -and $d.HealthStatus -ne 'Healthy') -or -not $healthyOperational) {
                $msg = "Накопитель '{0}' сообщает Health={1}, Operational={2}" -f `
                    $d.FriendlyName, $d.HealthStatus, ($operational -join ',')

                [void]$storageAttention.Add($msg)
                Add-Attention $msg
            }
        }

        if (Get-Command Get-StorageReliabilityCounter -ErrorAction SilentlyContinue) {
            Write-Log ''
            Write-Log 'Storage Reliability Counters (пустые поля допустимы, если контроллер их не отдаёт):'

            foreach ($d in $pdisks) {
                try {
                    Write-Log ("--- {0} ---" -f $d.FriendlyName)
                    $r = $d | Get-StorageReliabilityCounter -ErrorAction Stop
                    Write-ObjectLog (
                        $r | Select-Object Temperature, TemperatureMax, Wear, PowerOnHours,
                            ReadErrorsTotal, ReadErrorsCorrected, WriteErrorsTotal, WriteErrorsCorrected
                    ) -Format List
                    if ($null -ne $r.PowerOnHours -and [double]$r.PowerOnHours -ge 50000) {
                        Write-Log ("Lifecycle INFO: высокая наработка {0:n0} ч.; сама по себе не является признаком отказа без SMART/IO ошибок." -f [double]$r.PowerOnHours)
                    }
                } catch {
                    Write-Log ("Счётчики недоступны: {0}" -f $_.Exception.Message)
                }
            }
        }
    } else {
        Write-Log 'Storage module / Get-PhysicalDisk недоступен.'
    }

    if ($storageAttention.Count -gt 0) {
        Set-CheckStatus -Key 'Storage' -Status 'ATTENTION' -Detail ($storageAttention -join ' | ')
    } else {
        Set-CheckStatus -Key 'Storage' -Status 'OK' -Detail 'Критических автоматических маркеров накопителей не обнаружено.'
    }
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step -Number 3 -Title 'Проблемные устройства Plug and Play — только присутствующие сейчас' -Action {
    $bad = @();$pnpReadComplete=$false;$pnpCollectionErrors=@()

    if (Get-Command Get-PnpDevice -ErrorAction SilentlyContinue) {
        try {
            $present = @(Get-PnpDevice -PresentOnly -ErrorAction Stop)
            $cimPresent = @(Get-CompatInstance Win32_PnPEntity -ErrorAction Stop | Where-Object { $_.Present -eq $true })
            $pnpReadComplete=$present.Count -gt 0
            $cimById = @{}
            foreach ($c in $cimPresent) {
                if (-not [string]::IsNullOrWhiteSpace($c.PNPDeviceID)) { $cimById[$c.PNPDeviceID] = $c }
            }
            foreach ($d in $present) {
                $c = $null
                if ($cimById.ContainsKey($d.InstanceId)) { $c = $cimById[$d.InstanceId] }
                $problemCode = if ($null -ne $c -and $null -ne $c.ConfigManagerErrorCode) { [int]$c.ConfigManagerErrorCode } else { $null }
                if ($null -eq $problemCode -or ($problemCode -ne 0 -and $problemCode -ne 45)) {
                    $bad += [PSCustomObject]@{
                        Name=$d.FriendlyName; PNPClass=$d.Class; Status=$d.Status
                        ConfigManagerErrorCode=$problemCode; InstanceId=$d.InstanceId
                    }
                }
            }
        } catch { Write-Log ("Get-PnpDevice -PresentOnly недоступен: {0}" -f $_.Exception.Message) }
    }

    if (!$pnpReadComplete) {
        try {
            $fallback=@(Get-CompatInstance Win32_PnPEntity -ErrorAction Stop | Where-Object {$_.Present -eq $true})
            $pnpReadComplete=$fallback.Count -gt 0
            $bad=@($fallback | Where-Object {$null -eq $_.ConfigManagerErrorCode -or ($_.ConfigManagerErrorCode -ne 0 -and $_.ConfigManagerErrorCode -ne 45)} | Select-Object Name,PNPClass,Status,ConfigManagerErrorCode,@{N='InstanceId';E={$_.PNPDeviceID}})
        } catch {$pnpCollectionErrors += $_.Exception.Message}
    }
    $unknownPnp=@($bad|Where-Object {$null -eq $_.ConfigManagerErrorCode})
    if(!$pnpReadComplete -or $unknownPnp.Count){Set-CheckStatus -Key 'PnP coverage' -Status 'UNKNOWN' -Detail ('Охват PnP неполный; неизвестных кодов: '+$unknownPnp.Count);Write-ObjectLog $unknownPnp -Format Table}
    if($pnpCollectionErrors.Count){Set-CheckStatus -Key 'PnP collection' -Status 'ERROR' -Detail ($pnpCollectionErrors -join '; ')}

    $legacyPs2 = @($bad | Where-Object {
        [int]$_.ConfigManagerErrorCode -eq 24 -and [string]$_.InstanceId -match '^ACPI\\(PNP0303|PNP0F03)\\'
    })
    $disabled = @($bad | Where-Object {(Get-PnpIssueClass $_.ConfigManagerErrorCode $_.InstanceId) -eq 'DISABLED'})
    $realBad = @($bad | Where-Object {(Get-PnpIssueClass $_.ConfigManagerErrorCode $_.InstanceId) -eq 'PROBLEM'})

    if ($realBad.Count -gt 0) {
        Write-Log 'Реальные присутствующие PnP-ошибки:'
        Write-ObjectLog $realBad -Format Table
        $msg = "Обнаружены присутствующие PnP-устройства с кодом ошибки: {0}" -f $realBad.Count
        Add-Attention $msg
        Set-CheckStatus -Key 'PnP devices' -Status 'ATTENTION' -Detail $msg
    } else {
        Write-Log 'Реальных присутствующих PnP-ошибок не обнаружено.'
        $detail = 'Активных PnP-ошибок не обнаружено.'
        if ($legacyPs2.Count -gt 0) { $detail += " Legacy PS/2 Code 24 placeholders ignored: $($legacyPs2.Count)." }
        if(!$pnpReadComplete -or $unknownPnp.Count){$detail='Данные PnP неполны; исправность не подтверждена. Неизвестных кодов: '+$unknownPnp.Count}
        if($disabled.Count){$detail += (' Отключены (Code 22), не неисправность: '+$disabled.Count);Write-ObjectLog $disabled -Format Table}
        Set-CheckStatus -Key 'PnP devices' -Status $(if(!$pnpReadComplete -or $unknownPnp.Count){'UNKNOWN'}elseif($disabled.Count){'INFO'}else{'OK'}) -Detail $detail
    }

    if ($legacyPs2.Count -gt 0) {
        Write-Log ''
        Write-Log 'Legacy PS/2 placeholders (INFO, не неисправность без дополнительных симптомов):'
        Write-ObjectLog $legacyPs2 -Format Table
    }
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step -Number 4 -Title 'Критические и ошибочные события System за 14 дней' -Action {
    $start = (Get-Date).AddDays(-14)
    try { $events = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Level=1,2; StartTime=$start } -ErrorAction Stop) }
    catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { Set-CheckStatus -Key 'System event log' -Status 'UNKNOWN' -Detail $_.Exception.Message; return }; $events=@() }
    $smartCard = @($events | Where-Object { Test-SmartCardPeripheralEvent $_ })
    $significant = @($events | Where-Object { (Test-ServiceSignificantSystemEvent $_) -and -not (Test-SmartCardPeripheralEvent $_) })
    $hypervisor = @($events | Where-Object { Test-HypervisorLaunchEvent $_ })
    $software = @($events | Where-Object { -not (Test-ServiceSignificantSystemEvent $_) -and -not (Test-SmartCardPeripheralEvent $_) -and -not (Test-HypervisorLaunchEvent $_) })
    $softwareGroups = @(Get-SoftwareServiceGroups -Events $software)
    $recurring = @($softwareGroups | Where-Object { $_.Count -ge 3 })

    Write-Log ("Всего Critical/Error: {0}" -f $events.Count)
    Write-Log ("Сервисно-значимых системных по фильтру EXPC: {0}" -f $significant.Count)
    Write-Log ("Smart Card / CCID peripheral events: {0}" -f $smartCard.Count)

    if ($events.Count -gt 0) {
        Write-Log ''
        Write-Log 'Наиболее частые Provider + Event ID (контекст, не все требуют ремонта):'
        Write-ObjectLog ($events | Group-Object ProviderName, Id | Sort-Object Count -Descending | Select-Object -First 15 Count, Name) -Format Table
    }

    if ($smartCard.Count -gt 0) {
        Write-Log ''
        Write-Log 'Smart Card / CCID — сгруппированный периферийный контекст:'
        $groups = @(
            $smartCard | Group-Object { "{0}|{1}|{2}" -f $_.ProviderName, $_.Id, (Get-SystemEventMessageSignature $_) } |
            Sort-Object Count -Descending
        )
        $rows = @(
            foreach ($g in $groups | Select-Object -First 12) {
                $sorted = @($g.Group | Sort-Object TimeCreated)
                [PSCustomObject]@{
                    Count    = $g.Count
                    Provider = $sorted[0].ProviderName
                    EventID  = $sorted[0].Id
                    First    = $sorted[0].TimeCreated
                    Last     = $sorted[-1].TimeCreated
                    Example  = Short-Message $sorted[-1].Message 700
                }
            }
        )
        Write-ObjectLog $rows -Format Table
        Set-CheckStatus -Key 'Smart Card / CCID' -Status 'INFO' -Detail ("Периферийные CCID/SmartCard события сгруппированы: {0}; системная неисправность автоматически не подтверждается." -f $smartCard.Count)
    }

    if ($significant.Count -gt 0) {
        Write-Log ''
        Write-Log 'Сервисно-значимые системные события (сгруппировано):'
        $sigGroups = @($significant | Group-Object ProviderName, Id | Sort-Object Count -Descending)
        $sigRows = @(
            foreach ($g in $sigGroups | Select-Object -First 15) {
                $sorted = @($g.Group | Sort-Object TimeCreated)
                [PSCustomObject]@{
                    Count=$g.Count; Provider=$sorted[0].ProviderName; EventID=$sorted[0].Id
                    First=$sorted[0].TimeCreated; Last=$sorted[-1].TimeCreated
                    Example=Short-Message $sorted[-1].Message 900
                }
            }
        )
        Write-ObjectLog $sigRows -Format Table
        $msg = "Сервисно-значимые System-события за 14 дней: {0}" -f $significant.Count
        $recentSignificant=@($significant|Where-Object {$_.TimeCreated -ge (Get-Date).AddDays(-7)})
        $systemStatus=if($recentSignificant.Count){'ATTENTION'}else{'HISTORICAL'}
        $msg += ('; recent=' + $recentSignificant.Count + '; classification=' + $systemStatus)
        if($recentSignificant.Count){Add-Attention $msg}
        Set-CheckStatus -Key 'System event log' -Status $systemStatus -Detail $msg
    } elseif ($recurring.Count -gt 0) {
        Write-Log 'Аппаратно-критических System-событий по фильтру не обнаружено.'
        $top = (@($recurring | Select-Object -First 3) | ForEach-Object { Format-SoftwareGroupLabel $_ }) -join '; '
        $detail = "Повторяющиеся ошибки ПО/служб: {0} групп ({1}); аппаратно-критических событий не обнаружено." -f $recurring.Count, $top
        Set-CheckStatus -Key 'System event log' -Status 'INFO' -Detail $detail
    } else {
        Write-Log 'Сервисно-значимых аппаратных/дисковых/аварийных System-событий по фильтру не обнаружено.'
        Set-CheckStatus -Key 'System event log' -Status 'OK' -Detail 'Значимых аппаратных/дисковых/аварийных событий по фильтру не обнаружено.'
    }

    if ($softwareGroups.Count -gt 0) {
        Write-Log ''
        Write-Log ('Ошибки ПО/служб (сгруппировано по службе / Provider + Event ID): групп {0}, повторяющихся (>=3): {1}' -f $softwareGroups.Count, $recurring.Count)
        Write-ObjectLog ($softwareGroups | Select-Object -First 15 Count, Provider, EventID, Identity, First, Last, Example) -Format Table
    }
    if ($hypervisor.Count -gt 0) {
        Write-Log ''
        Write-Log ('Microsoft-Windows-Hyper-V-Hypervisor Event 41 (запуск гипервизора не выполнен; виртуализация недоступна или отключена) — НЕ Kernel-Power: {0}' -f $hypervisor.Count)
        Set-CheckStatus -Key 'Hypervisor' -Status 'INFO' -Detail ('Hyper-V-Hypervisor 41: запуск гипервизора не выполнен ({0}×); это не неожиданное выключение.' -f $hypervisor.Count)
    }
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step -Number 5 -Title 'VSS Shadow Storage и события Volsnap' -Action {
    $vss=Get-VssShadowStorageInfo
    $evidence=Get-VssEventEvidence
    $writers=Get-VssWriters
    $platform=Get-VssPlatformFacts
    $eventRows=@()
    $serviceDetail=(@($platform.Services|ForEach-Object {
        $label=switch($_.Classification){AVAILABLE{'работает'} ON_DEMAND{'запуск по запросу'} DISABLED{'отключена'} default{'нет данных'}}
        "$($_.Name): $label"
    }) -join '; ')
    if([string]::IsNullOrWhiteSpace($serviceDetail)){$serviceDetail='нет данных'}
    Set-CheckStatus -Key 'VSS services/providers' -Status $platform.Status -Detail ("Службы: $serviceDetail. Зарегистрировано поставщиков: $(@($platform.Providers).Count).")
    Write-Log ('Службы VSS: '+$serviceDetail)
    foreach($provider in @($platform.Providers)){Write-Log ("Поставщик VSS: {0}; версия {1}" -f $provider.Name,$provider.Version)}
    foreach($err in @($platform.Errors)){Write-Log ('Ошибка сбора VSS: '+$err)}
    Set-CheckStatus -Key 'VSS snapshot creation' -Status 'NOT TESTED' -Detail 'Создание теневой копии не выполнялось: проверка изменяет систему. Наличие providers и стабильных writers не подтверждает успешность резервного копирования.'
    foreach($row in @($vss.Rows)){
        $parts=@()
        foreach($field in @(@('Volume','Том'),@('StorageVolume','Хранилище'),@('UsedGB','Занято, ГБ'),@('AllocatedGB','Выделено, ГБ'),@('MaximumGB','Лимит, ГБ'),@('Shadows','Копий'))){
            $value=$row.($field[0]);if($null -ne $value -and [string]$value -ne ''){$parts+=('{0}: {1}' -f $field[1],$value)}
        }
        if($parts.Count){Write-Log ('Хранилище VSS — '+($parts -join '; '))}
        if($row.ShadowQueryError){Write-Log ('Сведения о копиях недоступны: '+$row.ShadowQueryError)}
    }
    Write-Log ('Модули записи VSS: состояние='+$writers.Status+'; обнаружено='+$writers.Count+'; Stable='+$writers.Stable+'; Waiting='+$writers.Waiting+'; Failed='+$writers.Failed+'; Unknown='+$writers.Unknown)
    if($ReportDirectory){try{[IO.File]::WriteAllText((Join-Path $ReportDirectory ($ReportBaseName+'_VSS_writers_raw.txt')),[string]$writers.Raw,[Text.Encoding]::UTF8)}catch{Write-Log ('Ошибка сохранения исходного VSS output: '+$_.Exception.Message)}}
    $recent=0; $older=0; $unknown=0; $rotation=0
    foreach ($ev in $evidence.Events) {
        $kind=Get-VssEventClassification $ev.ProviderName $ev.Id ([string]$ev.Message)
        $eventRows += [pscustomobject]@{TimeCreated=$ev.TimeCreated;Provider=$ev.ProviderName;Id=$ev.Id;Classification=$kind;Message=[string]$ev.Message}
        Write-Log ("VSS EVIDENCE {0} {1} #{2} [{3}] {4}" -f $ev.TimeCreated.ToString('s'),$ev.ProviderName,$ev.Id,$kind,$ev.Message)
        if ($kind -in 'QUOTA_INTERRUPTION','SHADOW_LOSS','OPERATION_FAILURE') {
            if ($ev.TimeCreated -ge (Get-Date).AddDays(-7)) { $recent++ } else { $older++ }
        } elseif ($kind -eq 'UNKNOWN') { $unknown++ } else { $rotation++ }
    }
    $missing=($platform.Status -eq 'UNKNOWN' -or $writers.Status -eq 'UNKNOWN' -or ($writers.PSObject.Properties['Coverage'] -and $writers.Coverage -ne 'COMPLETE') -or -not $vss.Success -or @($vss.Rows).Count -eq 0 -or $evidence.Errors.Count -gt 0 -or $unknown -gt 0)
    if($missing){Set-CheckStatus -Key 'VSS coverage' -Status 'UNKNOWN' -Detail 'Данные VSS неполны; подтверждённые сбои сохранены отдельно.'}
    $status=if($recent -gt 0 -or $writers.Status -eq 'ATTENTION' -or $platform.Status -eq 'ATTENTION'){'ATTENTION'}elseif($missing){'UNKNOWN'}elseif($writers.Status -eq 'WAITING' -or $older -gt 0 -or $rotation -gt 0 -or $vss.NearLimitCount -gt 0){'INFO'}else{'OK'}
    $detail="События VSS: недавних=$recent; исторических=$older; контекстных=$rotation; неклассифицированных=$unknown. Недавнее событие не доказывает текущий отказ."
    $detail += (" Модули записи: всего {0}, стабильных {1}, ожидающих {2}, с ошибкой {3}, неизвестных {4}. Областей хранения: {5}." -f $writers.Count,$writers.Stable,$writers.Waiting,$writers.Failed,$writers.Unknown,@($vss.Rows).Count)
    if($writers.Waiting -gt 0){$detail+=' Ожидание само по себе не является неисправностью.'}
    if($missing){$detail+=' Покрытие ограничено.'}
    if($vss.NearLimitCount -gt 0){$detail+=' Область хранения близка к лимиту.'}
    # A query failure is separate from the health of the writers/storage.
    $collectionErrors=@($evidence.Errors)+@($platform.Errors)
    if(!$vss.Success){$collectionErrors += ('Хранилище VSS: '+$vss.Error)}
    if($writers.PSObject.Properties['ExitCode'] -and ($null -eq $writers.ExitCode -or $writers.ExitCode -ne 0)){
        $collectionErrors += ('Чтение модулей записи VSS: охват '+$writers.Coverage+'; исходный вывод в VSS_writers_raw.txt / JSON')
    }
    $script:VssEvidence=[PSCustomObject]@{Storage=$vss;Writers=$writers;Platform=$platform;Events=$eventRows;CollectionErrors=$collectionErrors}
    if($collectionErrors.Count){
        Write-ObjectLog $collectionErrors -Format List
        Set-CheckStatus -Key 'VSS collection' -Status 'ERROR' -Detail ("Не удалось выполнить запросы VSS: {0}. Подробности в диагностическом журнале." -f $collectionErrors.Count)
    }
    Set-CheckStatus -Key 'VSS Shadow Storage' -Status $status -Detail $detail
    Write-Log $detail
    # Full storage records remain in VssEvidence JSON; do not duplicate a technical table in TXT.
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step -Number 6 -Title 'WHEA / CPER за 30 дней — классификация Severity' -Action {
    $start = (Get-Date).AddDays(-30)
    try {
    $whea = @(
        Get-WinEvent -FilterHashtable @{
            LogName      = 'System'
            ProviderName = 'Microsoft-Windows-WHEA-Logger'
            StartTime    = $start
        } -ErrorAction Stop
    )

    } catch {
        if ([string]$_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            Set-CheckStatus -Key 'WHEA' -Status 'UNKNOWN' -Detail ('System event log unavailable: ' + $_.Exception.Message)
            Write-Log ('System event log unavailable: ' + $_.Exception.Message)
            return
        }
        $whea = @()
    }

    Write-Log ("WHEA events total: {0}" -f $whea.Count)

    $wheaBootTime = $null
    try {
        $wheaBootTime = (Get-CompatInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    } catch {}

    if ($null -ne $wheaBootTime) {
        $wheaSinceBootRaw = @($whea | Where-Object { $_.TimeCreated -ge $wheaBootTime })
        Write-Log ("WHEA events since last boot ({0}): {1}" -f ([datetime]$wheaBootTime).ToString('yyyy-MM-dd HH:mm:ss'), $wheaSinceBootRaw.Count)
    }

    if ($whea.Count -eq 0) {
        Write-Log 'WHEA-события за 30 дней не обнаружены.'
        Set-CheckStatus -Key 'WHEA' -Status 'OK' -Detail '0 событий за 30 дней.'
    } else {
        $parsed = @(
            foreach ($event in $whea) {
                Get-WheaCperInfo -Record $event
            }
        )

        $infoCount        = @($parsed | Where-Object { $_.Severity -eq 'Informational' }).Count
        $correctedCount   = @($parsed | Where-Object { $_.Severity -eq 'Corrected' }).Count
        $recoverableCount = @($parsed | Where-Object { $_.Severity -eq 'Recoverable' }).Count
        $fatalCount       = @($parsed | Where-Object { $_.Severity -eq 'Fatal' }).Count
        $unknownCount     = @($parsed | Where-Object { $_.Severity -eq 'Unknown' }).Count
        $faultCount       = $correctedCount + $recoverableCount + $fatalCount

        Write-Log ("Informational records : {0}" -f $infoCount)
        Write-Log ("Corrected records     : {0}" -f $correctedCount)
        Write-Log ("Recoverable records   : {0}" -f $recoverableCount)
        Write-Log ("Fatal records         : {0}" -f $fatalCount)
        Write-Log ("Unknown/unparsed      : {0}" -f $unknownCount)
        Write-Log ("Hardware fault records: {0}" -f $faultCount)

        $correctedSinceBoot = @()
        $faultSinceBoot = @()
        if ($null -ne $wheaBootTime) {
            $correctedSinceBoot = @($parsed | Where-Object { $_.TimeCreated -ge $wheaBootTime -and $_.Severity -eq 'Corrected' })
            $faultSinceBoot = @($parsed | Where-Object { $_.TimeCreated -ge $wheaBootTime -and $_.Severity -in @('Corrected','Recoverable','Fatal') })
            Write-Log ("Corrected records since boot : {0}" -f $correctedSinceBoot.Count)
            Write-Log ("Hardware faults since boot   : {0}" -f $faultSinceBoot.Count)
        }

        $pcieCorrected = @(
            $parsed | Where-Object { $_.EventId -eq 17 -and $_.Severity -eq 'Corrected' }
        )
        Write-Log ("Corrected PCIe/AER records: {0}" -f $pcieCorrected.Count)
        if ($null -ne $wheaBootTime) {
            $pcieSinceBootCount = @($pcieCorrected | Where-Object { $_.TimeCreated -ge $wheaBootTime }).Count
            Write-Log ("Corrected PCIe/AER since boot: {0}" -f $pcieSinceBootCount)
        }

        if ($pcieCorrected.Count -gt 0) {
            $pcieGroups = @(
                $pcieCorrected | Group-Object BDF, VendorId, DeviceId | Sort-Object Count -Descending
            )
            Write-Log ("Affected PCIe groups      : {0}" -f $pcieGroups.Count)
            Write-Log ''
            Write-Log 'Сгруппированные corrected PCIe/AER ошибки:'

            $presentPnp = @()
            try { $presentPnp = @(Get-PnpDevice -PresentOnly -ErrorAction Stop) } catch {}

            function Resolve-PcieRootPortChildLocal {
                param(
                    [string]$VendorId,
                    [string]$DeviceId
                )

                if ($presentPnp.Count -eq 0 -or [string]::IsNullOrWhiteSpace($VendorId) -or [string]::IsNullOrWhiteSpace($DeviceId)) {
                    return ''
                }

                $rootPattern = ('^PCI\\VEN_{0}&DEV_{1}&' -f [regex]::Escape($VendorId), [regex]::Escape($DeviceId))
                $roots = @($presentPnp | Where-Object { $_.InstanceId -match $rootPattern })
                if ($roots.Count -eq 0) { return '' }

                $children = New-Object System.Collections.Generic.List[string]
                foreach ($dev in $presentPnp) {
                    $parent = $null
                    try {
                        $parent = Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop
                    } catch {
                        continue
                    }

                    foreach ($root in $roots) {
                        if ([string]$parent.Data -eq [string]$root.InstanceId) {
                            $name = [string]$dev.FriendlyName
                            if ([string]::IsNullOrWhiteSpace($name)) { $name = [string]$dev.InstanceId }
                            if (-not [string]::IsNullOrWhiteSpace($name) -and -not $children.Contains($name)) {
                                [void]$children.Add($name)
                            }
                        }
                    }
                }

                return ($children -join '; ')
            }

            $groupRows = @(
                foreach ($g in $pcieGroups) {
                    $sample = $g.Group | Select-Object -First 1
                    $statusMasks = @($g.Group | ForEach-Object { $_.CorrectableErrorStatus } | Where-Object { $_ } | Select-Object -Unique)
                    $errorTypes = @($g.Group | ForEach-Object { $_.AERCorrectable } | Where-Object { $_ } | Select-Object -Unique)
                    $child = Resolve-PcieRootPortChildLocal -VendorId $sample.VendorId -DeviceId $sample.DeviceId

                    $sinceBootGroup = ''
                    if ($null -ne $wheaBootTime) {
                        $sinceBootGroup = @($g.Group | Where-Object { $_.TimeCreated -ge $wheaBootTime }).Count
                    }

                    [PSCustomObject]@{
                        Count       = $g.Count
                        SinceBoot   = $sinceBootGroup
                        BDF         = $sample.BDF
                        VendorId    = $sample.VendorId
                        DeviceId    = $sample.DeviceId
                        ChildDevice = $child
                        StatusMask  = ($statusMasks -join ', ')
                        AERType     = ($errorTypes -join ' | ')
                    }
                }
            )
            Write-ObjectLog $groupRows -Format Table
        }

        Write-Log ''
        Write-Log 'Распознанные WHEA записи:'

        Write-ObjectLog (
            $parsed |
            Select-Object -First 30 TimeCreated, EventId, Level, Signature,
                SeverityCode, Severity, SourceType, BDF, VendorId, DeviceId, CorrectableErrorStatus, AERCorrectable, Message
        ) -Format Table

        if ($fatalCount -gt 0) {
            $msg = "WHEA: обнаружены Fatal CPER записи: {0}." -f $fatalCount
            Add-Attention $msg
            Set-CheckStatus -Key 'WHEA' -Status 'ERROR' -Detail $msg
        } elseif ($recoverableCount -gt 0) {
            $msg = "WHEA: обнаружены Recoverable CPER записи: {0}." -f $recoverableCount
            Add-Attention $msg
            Set-CheckStatus -Key 'WHEA' -Status 'ATTENTION' -Detail $msg
        } elseif ($correctedCount -gt 0) {
            $recentCorrected=@($parsed|Where-Object {$_.Severity -eq 'Corrected' -and $_.TimeCreated -ge (Get-Date).AddDays(-7)}).Count
            $correctedStatus=if($recentCorrected -gt 0){'ATTENTION'}else{'HISTORICAL'}
            $msg = "WHEA: исправленных записей {0}; за 7 дней {1}. Исправленное событие само по себе не доказывает неисправность оборудования." -f $correctedCount,$recentCorrected
            if($recentCorrected -gt 0){Add-Attention $msg} # Recent corrected events retain the existing warning.
            Set-CheckStatus -Key 'WHEA' -Status $correctedStatus -Detail $msg
        } elseif ($unknownCount -gt 0) {
            $msg = "WHEA: {0} записей не удалось классифицировать по CPER Severity; нужен инженерный разбор." -f $unknownCount
            Add-Attention $msg
            Set-CheckStatus -Key 'WHEA' -Status 'UNKNOWN' -Detail $msg
        } else {
            $detail = "Только Informational CPER: {0}; hardware fault records: 0." -f $infoCount
            Write-Log ("Result: OK — {0}" -f $detail)
            Set-CheckStatus -Key 'WHEA' -Status 'OK' -Detail $detail
        }
    }
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step -Number 7 -Title 'Неожиданные выключения, Kernel-Power и BSOD за 30 дней' -Action {
    $start = (Get-Date).AddDays(-30)

    try {
    $ev = @(
        Get-WinEvent -FilterHashtable @{
            LogName   = 'System'
            Id        = 41,6008,1001
            StartTime = $start
        } -ErrorAction Stop
    )

    } catch {
        if ([string]$_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            Set-CheckStatus -Key 'Stability / BSOD' -Status 'UNKNOWN' -Detail ('System event log unavailable: ' + $_.Exception.Message)
            Write-Log ('System event log unavailable: ' + $_.Exception.Message)
            return
        }
        $ev = @()
    }

    # v1.0 event identity: Kernel-Power 41 = provider AND id. Hyper-V-
    # Hypervisor 41 (launch failed) is a separate, non-crash event.
    $kp41 = @($ev | Where-Object { $_.Id -eq 41 -and [string]$_.ProviderName -eq 'Microsoft-Windows-Kernel-Power' })
    $hv41 = @($ev | Where-Object { $_.Id -eq 41 -and (Test-HypervisorLaunchEvent $_) })
    $ev6008 = @($ev | Where-Object { $_.Id -eq 6008 -and [string]$_.ProviderName -eq 'EventLog' })
    if ($hv41.Count -gt 0) {
        Write-Log ('Hyper-V-Hypervisor Event 41 (не Kernel-Power, не выключение): {0}' -f $hv41.Count)
    }
    $bugchecks = @(
        $ev | Where-Object {
            $_.Id -eq 1001 -and
            [string]$_.ProviderName -in @('BugCheck','Microsoft-Windows-WER-SystemErrorReporting')
        }
    )

    # One unexpected shutdown normally creates both Kernel-Power 41 and EventLog
    # 6008. Count the pair as one incident. A standalone 6008 is counted only if
    # no Kernel-Power 41 exists within +/- 15 minutes.
    $incidentTimes = @()

    foreach ($e in $kp41) {
        $incidentTimes += $e.TimeCreated
    }

    foreach ($e in $ev6008) {
        $paired = $false

        foreach ($k in $kp41) {
            $deltaMinutes = [Math]::Abs(($e.TimeCreated - $k.TimeCreated).TotalMinutes)
            if ($deltaMinutes -le 15.0) {
                $paired = $true
                break
            }
        }

        if (-not $paired) {
            $incidentTimes += $e.TimeCreated
        }
    }

    # v1.0.1: one incident per boot — events within 15 minutes of the
    # previous counted one are the same shutdown (same rule as the crash
    # inventory / Incidents.json / crash Details).
    $clustered = @()
    foreach ($t in @($incidentTimes | Sort-Object)) {
        if ($clustered.Count -eq 0 -or ($t - $clustered[-1]).TotalMinutes -gt 15.0) { $clustered += $t }
    }
    $incidentTimes = $clustered
    $incidentCount = $incidentTimes.Count
    $lastIncident = $null

    if ($incidentCount -gt 0) {
        $lastIncident = $incidentTimes | Sort-Object -Descending | Select-Object -First 1
    }

    # v1.0.1 BugCheck = WER 1001, plus Kernel-Power 41 with a non-zero
    # BugcheckCode that has no WER 1001 within 15 minutes (deduplicated).
    $kpCoded = @($kp41 | Where-Object { [int64]('0' + [string](@($_.Properties)[0].Value)) -ne 0 })
    foreach ($k in $kpCoded) {
        $dup = $false
        foreach ($b in $bugchecks) { if ([Math]::Abs(($b.TimeCreated - $k.TimeCreated).TotalMinutes) -le 15.0) { $dup = $true; break } }
        if (-not $dup) { $bugchecks += $k }
    }
    # All dump files present (not windowed): minidumps + MEMORY.DMP.
    $allDumps = @(Get-ChildItem (Join-Path $env:SystemRoot 'Minidump\*.dmp') -ErrorAction SilentlyContinue)
    $memoryDmp = Join-Path $env:SystemRoot 'MEMORY.DMP'
    if (Test-Path -LiteralPath $memoryDmp) { $allDumps += Get-Item -LiteralPath $memoryDmp -ErrorAction SilentlyContinue }
    $dumpCount = $allDumps.Count
    $dumps = @(
        $allDumps |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 10 Name, Length, LastWriteTime
    )
    Write-Log 'Правило подсчёта: 30 дней; одно выключение = одна загрузка (Kernel-Power 41 и EventLog 6008 в пределах 15 минут); BugCheck = WER 1001 или Kernel-Power 41 с кодом, без повторов в пределах 15 минут; дампы = все файлы (не по окну).'

    Write-Log ("Kernel-Power 41 events        : {0}" -f $kp41.Count)
    Write-Log ("EventLog 6008 events          : {0}" -f $ev6008.Count)
    Write-Log ("Unexpected shutdown incidents : {0}" -f $incidentCount)
    Write-Log ("Confirmed BugCheck events     : {0}" -f $bugchecks.Count)
    Write-Log ("Dump files (minidump + MEMORY.DMP): {0}" -f $dumpCount)

    if ($null -ne $lastIncident) {
        Write-Log ("Last unexpected shutdown      : {0:yyyy-MM-dd HH:mm:ss}" -f $lastIncident)
    }

    $relevant = @($kp41 + $ev6008 + $bugchecks | Sort-Object TimeCreated -Descending)
    if ($relevant.Count -gt 0) {
        Write-Log ''
        Write-Log 'События для контекста:'
        Write-ObjectLog (
            $relevant |
            Select-Object -First 30 TimeCreated, Id, ProviderName,
                @{N='Message';E={Short-Message $_.Message 2500}}
        ) -Format List
    }

    Write-Log ''
    Write-Log 'Minidump-файлы:'
    if ($dumps.Count -gt 0) {
        Write-ObjectLog $dumps -Format Table
    } else {
        Write-Log 'Minidump-файлы не найдены.'
    }

    $recentCut=(Get-Date).AddDays(-7)
    $recentEvidence=@($relevant | Where-Object {$_.TimeCreated -ge $recentCut -and $_.TimeCreated -le (Get-Date)})
    $ageStatus=if($recentEvidence.Count -gt 0){'ATTENTION'}else{'HISTORICAL'}
    if ($bugchecks.Count -gt 0 -or $dumpCount -gt 0) {
        $msg = "За 30 дней: неожиданных выключений={2}, BugCheck={0}; файлов дампов={1}." -f $bugchecks.Count, $dumpCount, $incidentCount
        $msg += (' Recent event records=' + $recentEvidence.Count + '; classification=' + $ageStatus + '; причина отключения не установлена.')
        if($ageStatus -eq 'ATTENTION'){Add-Attention $msg}else{Write-Log $msg}
        Set-CheckStatus -Key 'Stability / BSOD' -Status $ageStatus -Detail $msg
    } elseif ($incidentCount -gt 0) {
        $lastText = if ($null -ne $lastIncident) { "{0:yyyy-MM-dd}" -f $lastIncident } else { 'unknown' }
        $msg = "Неожиданных выключений за 30 дней: {0}; BSOD не подтверждён; последнее: {1}." -f $incidentCount, $lastText
        $msg += (' Recent event records=' + $recentEvidence.Count + '; classification=' + $ageStatus + '; причина отключения не установлена.')
        if($ageStatus -eq 'ATTENTION'){Add-Attention $msg}else{Write-Log $msg}
        Set-CheckStatus -Key 'Stability / BSOD' -Status $ageStatus -Detail $msg
    } else {
        Write-Log 'За 30 дней неожиданных выключений / подтверждённых BugCheck не обнаружено.'
        Set-CheckStatus -Key 'Stability / BSOD' -Status 'OK' -Detail ('Unexpected shutdown incidents=0; BugCheck=0; dump files={0}.' -f $dumpCount)
    }
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step -Number 8 -Title 'Ошибки приложений за 14 дней' -Action {
    $start = (Get-Date).AddDays(-14)

    try {$app = @(Get-WinEvent -FilterHashtable @{LogName='Application';Level=1,2;StartTime=$start} -ErrorAction Stop)}
    catch {if([string]$_.FullyQualifiedErrorId -match 'NoMatchingEventsFound'){$app=@()}else{Set-CheckStatus -Key 'Applications' -Status 'UNKNOWN' -Detail $_.Exception.Message;return}}

    $shutdownHistory = @{}
    if ($env:WSD_APPLICATION_SHUTDOWN_HISTORY) {
        try {
            foreach ($entry in @(Get-Content -LiteralPath $env:WSD_APPLICATION_SHUTDOWN_HISTORY -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)) {
                if ($entry.computer -and $entry.log -and $entry.record_id -and $entry.utc) {
                    # PowerShell 7 converts ISO strings into DateTime. Keep the same UTC precision as EventLog.
                    $recordUtc = if ($entry.utc -is [datetime]) { $entry.utc.ToUniversalTime().ToString('o') } else { [string]$entry.utc }
                    $shutdownHistory["$($entry.computer)|$($entry.log)|$($entry.record_id)|$recordUtc"] = $true
                }
            }
        } catch {
            $shutdownHistory.Clear()
            Write-Log 'Applications: planned shutdown classification unavailable.'
        }
    }
    $classified = @(
        foreach ($event in $app) {
            $category = Get-ApplicationEventCategory -Event $event
            if (-not [string]::IsNullOrWhiteSpace($category)) {
                [PSCustomObject]@{
                    Category     = $category
                    Computer     = [string]$event.MachineName
                    Channel      = [string]$event.LogName
                    RecordId     = $event.RecordId
                    Utc          = $(if ($event.TimeCreated) { $event.TimeCreated.ToUniversalTime().ToString('o') })
                    ShutdownHistory = ($category -eq 'CrashHang' -and $event.TimeCreated -and $shutdownHistory.ContainsKey("$($event.MachineName)|$($event.LogName)|$($event.RecordId)|$($event.TimeCreated.ToUniversalTime().ToString('o'))"))
                    Signature    = Get-ApplicationIssueSignature -Event $event
                    TimeCreated  = $event.TimeCreated
                    Id           = $event.Id
                    ProviderName = $event.ProviderName
                    Message      = [string]$event.Message
                    RawXml       = $(try {$event.ToXml()} catch {''})
                }
            }
        }
    )

    $rawCrashEvents = @($classified | Where-Object Category -eq 'CrashHang')
    $crashEvents = @($rawCrashEvents | Where-Object { -not $_.ShutdownHistory })
    $shutdownCount = $rawCrashEvents.Count - $crashEvents.Count
    Write-Log ("Applications: raw={0}; planned shutdown history={1}; eligible={2}." -f $rawCrashEvents.Count, $shutdownCount, $crashEvents.Count)
    $componentEvents = @($classified | Where-Object { $_.Category -eq 'SoftwareComponent' })

    $crashGroups = @(
        $crashEvents |
        Group-Object Signature |
        Sort-Object Count -Descending
    )

    $componentGroups = @(
        $componentEvents |
        Group-Object Signature |
        Sort-Object Count -Descending
    )

    $script:ApplicationEvents=@($classified)
    $script:ApplicationGroups=@(foreach($g in $crashGroups){
        $parts=([string]$g.Name).Split('|');$ordered=@($g.Group|Sort-Object TimeCreated)
        $context=Test-ApplicationContextOnly $parts[3]
        $old=$ordered[-1].TimeCreated -lt (Get-Date).AddDays(-7)
        [PSCustomObject]@{Application=$parts[3];Module=$parts[4];Exception=$parts[5];Count=$g.Count;First=$ordered[0].TimeCreated;Last=$ordered[-1].TimeCreated;Severity=$(if($context){'CONTEXT'}elseif($old){'HISTORICAL'}else{'APPLICATION_FAILURE'});Kind=$(if($parts[2] -eq '1002'){'APPLICATION_HANG'}else{'APPLICATION_CRASH'});Context='Application event; not proof of OS failure';Signature=$g.Name}
    })
    Write-ObjectLog $script:ApplicationGroups -Format List
    $activeSignatures=@($script:ApplicationGroups|Where-Object Severity -eq 'APPLICATION_FAILURE'|ForEach-Object Signature)
    $activeCrashGroups=@($crashGroups|Where-Object {$_.Name -in $activeSignatures})
    Write-Log ("Application Critical/Error total       : {0}" -f $app.Count)
    Write-Log ("Crash/Hang/.NET/WER incidents           : {0}" -f $crashEvents.Count)
    Write-Log ("Unique crash/hang issue groups          : {0}" -f $crashGroups.Count)
    Write-Log ("SideBySide software-component events    : {0}" -f $componentEvents.Count)
    Write-Log ("Unique software-component issue groups  : {0}" -f $componentGroups.Count)

    if ($app.Count -gt 0) {
        Write-Log ''
        Write-Log 'Наиболее частые Provider + Event ID (контекст):'
        Write-ObjectLog (
            $app |
            Group-Object ProviderName, Id |
            Sort-Object Count -Descending |
            Select-Object -First 12 Count, Name
        ) -Format Table
    }

    if ($crashEvents.Count -gt 0) {
        Write-Log ''
        Write-Log 'Реальные crash/hang/.NET/WER события:'
        Write-ObjectLog (
            $crashEvents |
            Sort-Object TimeCreated -Descending |
            Select-Object -First 20 TimeCreated, Id, ProviderName, Message
        ) -Format List
    }

    if ($componentEvents.Count -gt 0) {
        Write-Log ''
        Write-Log 'SideBySide / software-component события:'
        Write-ObjectLog (
            $componentEvents |
            Sort-Object TimeCreated -Descending |
            Select-Object -First 15 TimeCreated, Id, ProviderName, Message
        ) -Format List

        Write-Log ''
        Write-Log 'Сгруппированные software-component проблемы:'
        Write-ObjectLog (
            $componentGroups |
            Select-Object -First 10 Count, Name
        ) -Format Table
    }

    if ($activeCrashGroups.Count -gt 0) {
        # v1.0: name the process, exception and count instead of a bare total.
        $named = @(
            foreach ($g in @($activeCrashGroups | Select-Object -First 3)) {
                $parts = ([string]$g.Name).Split('|')
                $appName = if ($parts.Count -ge 4) { $parts[3] } else { '-' }
                # v1.0 evidence fix: an unidentified process is shown as such
                # (its own group), never as a shared "-" group.
                if ($appName -like 'UNRESOLVED#*') { $appName = ('неопознанный процесс ({0} {1})' -f $parts[1], $parts[2]) }
                $exc = if ($parts.Count -ge 6) { $parts[5] } else { '-' }
                $label = '{0} — {1}×' -f $appName, $g.Count
                if ($exc -and $exc -ne '-') { $label += (' · Exception {0}' -f $exc) }
                $label
            }
        )
        $msg = "Crash/Hang/.NET/WER за 14 дней: {0}; уникальных групп: {1}: {2}." -f $crashEvents.Count, $crashGroups.Count, ($named -join '; ')
        Add-Attention $msg
        $msg += ' Это события приложений, а не доказательство неисправности ОС или оборудования.'
        Set-CheckStatus -Key 'Applications' -Status 'ATTENTION' -Detail $msg
    } elseif ($shutdownCount -gt 0 -and $componentEvents.Count -eq 0 -and $crashEvents.Count -eq 0) {
        Set-CheckStatus -Key 'Applications' -Status 'INFO' -Detail ("ИСТОРИЯ · завершение работы Windows: {0}; первичные события сохранены." -f $shutdownCount)
    } elseif ($crashEvents.Count -gt 0 -and $componentEvents.Count -eq 0) {
        Set-CheckStatus -Key 'Applications' -Status 'INFO' -Detail ('Исторические события / известный шум / тестовые инструменты: '+$crashEvents.Count+'; исходные события сохранены, самостоятельный отказ Windows не доказан.')
    } elseif ($componentEvents.Count -gt 0) {
        $msg = "Реальных crash/hang не найдено; SideBySide software-component events: {0}; уникальных проблем: {1}." -f $componentEvents.Count, $componentGroups.Count
        Add-Attention $msg
        Set-CheckStatus -Key 'Applications' -Status 'ATTENTION' -Detail $msg
    } else {
        Write-Log 'Реальных crash/hang/.NET/WER и SideBySide проблем по фильтру не обнаружено.'
        Set-CheckStatus -Key 'Applications' -Status 'OK' -Detail 'Crash/hang и software-component issues по фильтру не обнаружены.'
    }
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step -Number 9 -Title 'Результаты Windows Memory Diagnostic' -Action {
    $mem = @(
        Get-WinEvent -FilterHashtable @{
            LogName      = 'System'
            ProviderName = 'Microsoft-Windows-MemoryDiagnostics-Results'
        } -MaxEvents 8 -ErrorAction SilentlyContinue
    )

    if ($mem.Count -gt 0) {
        Write-ObjectLog (
            $mem |
            Select-Object TimeCreated, Id, LevelDisplayName,
                @{N='Message';E={Short-Message $_.Message 3000}}
        ) -Format List

        $badText = ($mem | ForEach-Object { $_.Message }) -join ' '
        if ($badText -match '(hardware problems|errors were detected|обнаружены ошибки|неполадк)') {
            $msg = 'В журнале Windows Memory Diagnostic есть признаки обнаруженных проблем памяти.'
            Add-Attention $msg
            Set-CheckStatus -Key 'Memory Diagnostic' -Status 'ATTENTION' -Detail $msg
        } else {
            Set-CheckStatus -Key 'Memory Diagnostic' -Status 'OK' -Detail 'Последний найденный Memory Diagnostic не содержит автоматического маркера ошибки.'
        }
    } else {
        Write-Log 'Результаты Windows Memory Diagnostic не найдены (тест мог не запускаться).'
        Set-CheckStatus -Key 'Memory Diagnostic' -Status 'NOT TESTED' -Detail 'В журнале нет результатов теста.'
    }
}
if (-not $continue) { break Diagnostics }

$script:A5DefenderStatus = $null
$continue = Invoke-Step -Number 10 -Title 'Антивирус и состояние Microsoft Defender' -Action {
    Write-Log 'Зарегистрированные антивирусные продукты:'
    try {
        $av = Get-CompatInstance `
            -Namespace 'root\SecurityCenter2' `
            -ClassName AntiVirusProduct `
            -ErrorAction Stop |
            Select-Object displayName, productState

        Write-ObjectLog $av -Format Table
    } catch {
        Write-Log ("SecurityCenter2 недоступен: {0}" -f $_.Exception.Message)
    }

    Write-Log ''
    Write-Log 'Microsoft Defender:'

    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            $script:A5DefenderStatus = @{
                mode = [string]$mp.AMRunningMode
                realtime = (ConvertTo-DefenderFlag $mp.RealTimeProtectionEnabled)
                state = if ((ConvertTo-DefenderFlag $mp.AMServiceEnabled) -eq $true) { 'SERVICE_ENABLED' } else { 'UNKNOWN' }
            }

            Write-ObjectLog (
                $mp | Select-Object AntivirusEnabled, AMServiceEnabled, RealTimeProtectionEnabled,
                    BehaviorMonitorEnabled, IoavProtectionEnabled, AntivirusSignatureLastUpdated,
                    QuickScanAge, FullScanAge
            ) -Format List

            # Each component is reported exactly as Defender states it (a
            # disabled RealTimeProtection must not read as "everything off").
            $defender = Get-DefenderStateSummary `
                -AntivirusEnabled $mp.AntivirusEnabled `
                -AMServiceEnabled $mp.AMServiceEnabled `
                -RealTimeProtectionEnabled $mp.RealTimeProtectionEnabled
            if ($mp.AMRunningMode -in @('Passive','Passive Mode','SxS Passive Mode')) {
                $defender.Status = 'INFO'
                $defender.Detail = 'Microsoft Defender: пассивный режим (' + [string]$mp.AMRunningMode + ').'
            }
            Write-Log $defender.Detail
            if ($defender.Status -eq 'ATTENTION') {
                Add-Attention $defender.Detail
            }
            Set-CheckStatus -Key 'Defender' -Status $defender.Status -Detail $defender.Detail
        } catch {
            Write-Log ("Get-MpComputerStatus: {0}" -f $_.Exception.Message)
            Set-CheckStatus -Key 'Defender' -Status 'UNKNOWN' -Detail 'Не удалось получить Get-MpComputerStatus.'
        }

        Write-Log ''
        $script:DefenderEvidence=Get-DefenderThreatEvidence
        $threatResult=$script:DefenderEvidence.Assessment
        Write-Log 'Первичные сведения Defender и история действий:'
        Write-ObjectLog $script:DefenderEvidence.Threats -Format List
        Write-ObjectLog $script:DefenderEvidence.Detections -Format List
        Write-ObjectLog $script:DefenderEvidence.Errors -Format List
        Set-CheckStatus -Key 'Defender threats' -Status $threatResult.Status -Detail $threatResult.Detail
        Write-Log $threatResult.Detail
        if($threatResult.Status -eq 'ATTENTION'){Add-Attention $threatResult.Detail}
        if($threatResult.Coverage -eq 'LIMITED'){
            Set-CheckStatus -Key 'Defender coverage' -Status 'UNKNOWN' -Detail 'Не все сведения об угрозах получены или согласованы; устранение не подтверждено.'
        }
        if($script:DefenderEvidence.Errors.Count){
            Set-CheckStatus -Key 'Defender collection' -Status 'ERROR' -Detail 'Ошибка чтения сведений об угрозах Defender; подробности сохранены в диагностическом журнале.'
        }

    } else {
        Write-Log 'Команды Microsoft Defender отсутствуют (возможен сторонний антивирус / другая редакция Windows).'
        Set-CheckStatus -Key 'Defender' -Status 'NOT TESTED' -Detail 'Команды Defender отсутствуют.'
    }
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step `
    -Number 11 `
    -Title 'SFC — проверка целостности системных файлов (/verifyonly)' `
    -Long `
    -DeepKey 'SFC' `
    -Action {

    if (-not $script:IsAdmin) {
        Write-Log 'ПРОПУСК: для SFC /verifyonly нужны права администратора.'
        Add-Attention 'SFC /verifyonly не выполнен из-за отсутствия административных прав.'
        Set-CheckStatus -Key 'SFC' -Status 'SKIPPED' -Detail 'Нет административных прав.'
        return
    }

    $cbs = Join-Path $env:windir 'Logs\CBS\CBS.log'
    $cbsOffset = Get-FileLengthSafe -Path $cbs

    Write-Log 'Команда: sfc.exe /verifyonly'
    Write-Log 'Прогресс показывался оператору и намеренно не записан в TXT.'

    $check = [PSCustomObject]@{ check='SFC'; command='sfc.exe /verifyonly'; started_at=(Get-Date).ToString('o'); ended_at=$null; exit_code=$null; exit_code_known=$false; result='UNKNOWN' }
    [void]$script:ServicingChecks.Add($check)
    try {
    $r = Invoke-NativeWithProgress `
        -FilePath (Join-Path $env:SystemRoot 'System32\sfc.exe') `
        -Arguments '/verifyonly' `
        -Label 'SFC /verifyonly' `
        -OverallStart $startPercent `
        -OverallEnd $completePercent
    } finally { $check.ended_at=(Get-Date).ToString('o') }
    $check.exit_code_known=[bool]$r.ExitCodeKnown
    if ($r.ExitCodeKnown) { $check.exit_code=$r.ExitCode }

    if ($r.ExitCodeKnown) {
        Write-Log ("ExitCode: {0}" -f $r.ExitCode)
    } else {
        Write-Log 'ExitCode: UNKNOWN (process already ended; semantic result will be used)'
    }
    Write-Log ("Duration: {0:n1} sec" -f $r.Duration.TotalSeconds)

    $text = [string]$r.Text
    $newCbs = Read-TextFileAuto -Path $cbs -Offset $cbsOffset

    $badSfcText = (
        $text -match 'Windows Resource Protection found integrity violations|(?:Защита ресурсов|Программа защиты ресурсов) Windows обнаружила нарушения целостности'
    )

    $badCbs = @(Get-SfcCbsViolations -Text $newCbs -StartedAt ([datetime]$check.started_at) -EndedAt ([datetime]$check.ended_at))

    $healthySfcText = (
        $text -match 'Windows Resource Protection did not find any integrity violations|Защита ресурсов Windows не обнаружила нарушений целостности'
    )
    $check.result = Get-SfcSemanticResult -Text $text -CbsViolation ($badCbs.Count -gt 0) -ExitCodeKnown ([bool]$r.ExitCodeKnown) -ExitCode $r.ExitCode
    $check | Add-Member -NotePropertyName output_text -NotePropertyValue $text
    $check | Add-Member -NotePropertyName classification -NotePropertyValue (Get-SfcClassification $check.result)
    $check | Add-Member -NotePropertyName current_cbs_evidence -NotePropertyValue @($badCbs)
    $check.command = 'sfc.exe /verifyonly'
    $check | Add-Member -NotePropertyName run_id -NotePropertyValue $ReportBaseName
    $check | Add-Member -NotePropertyName source -NotePropertyValue 'native console + timestamp-scoped CBS'
    $badSfcText = $check.result -eq 'INTEGRITY_VIOLATIONS'
    $healthySfcText = $check.result -eq 'CLEAN'

    if ($badSfcText) {
        $detail = 'SFC /verifyonly обнаружил признаки нарушения целостности.'
        Write-Log ("Result: ATTENTION — {0}" -f $detail)
        Add-Attention $detail
        Set-CheckStatus -Key 'SFC' -Status 'ATTENTION' -Detail $detail
        Write-DiagResult -Status 'ATTENTION' -Message $detail

        if ($badCbs.Count -gt 0) {
            Write-Log ''
            Write-Log 'Значимые новые строки CBS/CSI (включая сообщения без [SR]):'
            Write-Log (($badCbs | Select-Object -Last 40) -join [Environment]::NewLine)
        }
    } elseif ($check.result -eq 'REBOOT_PENDING') {
        Set-CheckStatus -Key 'SFC' -Status 'REBOOT_PENDING' -Detail 'SFC не завершил проверку: требуется перезагрузка для ожидающей операции.'
        Write-Log 'Result: REBOOT_PENDING — проверка целостности не завершена.'
    } elseif ($check.result -eq 'SERVICE_ERROR') {
        Set-CheckStatus -Key 'SFC' -Status 'SERVICE_ERROR' -Detail 'Служба восстановления не запущена; целостность не проверена.'
        Write-Log 'Result: SERVICE_ERROR — целостность не проверена.'
    } elseif ($healthySfcText) {
        $detail = 'Признаков нарушений целостности по текущему запуску не обнаружено.'
        Write-Log ("Result: OK — {0}" -f $detail)
        Set-CheckStatus -Key 'SFC' -Status 'OK' -Detail $detail
        Write-DiagResult -Status 'OK' -Message $detail
    } elseif ($check.result -eq 'ERROR') {
        $detail = "SFC не выполнил проверку; ExitCode {0}. См. исходный вывод команды." -f $r.ExitCode
        Write-Log ("Result: ERROR/UNKNOWN — {0}" -f $detail)
        Add-Attention $detail
        Set-CheckStatus -Key 'SFC' -Status 'ERROR' -Detail $detail
        Write-DiagResult -Status 'ERROR' -Message $detail
    } else {
        $detail = 'Не удалось однозначно распознать итог SFC; требуется инженерная проверка CBS.log.'
        Write-Log ("Result: UNKNOWN — {0}" -f $detail)
        Set-CheckStatus -Key 'SFC' -Status 'UNKNOWN' -Detail $detail
        Write-DiagResult -Status 'UNKNOWN' -Message $detail
    }
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step `
    -Number 12 `
    -Title 'DISM — диагностика хранилища компонентов (/ScanHealth)' `
    -Long `
    -DeepKey 'DISM' `
    -Action {

    if (-not $script:IsAdmin) {
        Write-Log 'ПРОПУСК: для DISM /ScanHealth нужны права администратора.'
        Add-Attention 'DISM /ScanHealth не выполнен из-за отсутствия административных прав.'
        Set-CheckStatus -Key 'DISM' -Status 'SKIPPED' -Detail 'Нет административных прав.'
        return
    }

    $dismLog = Join-Path $env:windir 'Logs\DISM\dism.log'
    $dismOffset = Get-FileLengthSafe -Path $dismLog
    # v1.0: historical evidence = the last 8 MB of dism.log / CBS.log written
    # BEFORE this run (read-only; the current run is scoped separately).
    $historyLines = @()
    foreach ($hl in @($dismLog, (Join-Path $env:windir 'Logs\CBS\CBS.log'))) {
        if (Test-Path -LiteralPath $hl) {
            $len = Get-FileLengthSafe -Path $hl
            $historyLines += @((Read-TextFileAuto -Path $hl -Offset ([math]::Max(0, $len - 8MB))) -split '\r?\n')
        }
    }

    Write-Log 'Команда: DISM.exe /Online /Cleanup-Image /ScanHealth /NoRestart /English'
    Write-Log 'Прогресс показывался оператору и намеренно не записан в TXT.'

    $check = [PSCustomObject]@{ check='DISM'; command='DISM.exe /Online /Cleanup-Image /ScanHealth /NoRestart /English'; started_at=(Get-Date).ToString('o'); ended_at=$null; exit_code=$null; exit_code_known=$false; result='UNKNOWN' }
    [void]$script:ServicingChecks.Add($check)
    try {
    $r = Invoke-NativeWithProgress `
        -FilePath (Join-Path $env:SystemRoot 'System32\DISM.exe') `
        -Arguments '/Online /Cleanup-Image /ScanHealth /NoRestart /English' `
        -Label 'DISM /ScanHealth' `
        -OverallStart $startPercent `
        -OverallEnd $completePercent
    } finally { $check.ended_at=(Get-Date).ToString('o') }
    $check.exit_code_known=[bool]$r.ExitCodeKnown
    if ($r.ExitCodeKnown) { $check.exit_code=$r.ExitCode }

    if ($r.ExitCodeKnown) {
        Write-Log ("ExitCode: {0}" -f $r.ExitCode)
    } else {
        Write-Log 'ExitCode: UNKNOWN (process already ended; semantic result will be used)'
    }
    Write-Log ("Duration: {0:n1} sec" -f $r.Duration.TotalSeconds)

    $text = [string]$r.Text
    $meaningful = @(
        $text -split '\r?\n' |
        Where-Object {
            $_ -match 'No component store corruption detected|component store is repairable|component store cannot be repaired|Error:|operation completed successfully'
        } |
        Select-Object -Last 20
    )

    if ($meaningful.Count -gt 0) {
        Write-Log ''
        Write-Log 'Ключевые строки DISM:'
        Write-Log ($meaningful -join [Environment]::NewLine)
    }

    $intel = Get-DismRepairIntelligence -CurrentText $text -HistoryLines $historyLines
    if ($intel.Verdict -eq 'UNKNOWN' -and $r.ExitCodeKnown -and $r.ExitCode -ne 0) {
        $intel.Status = 'ERROR'
        $intel.Detail = "DISM /ScanHealth завершился с ExitCode {0}; итоговая строка не распознана." -f $r.ExitCode
    }
    Write-Log ("DISM Repair Intelligence: {0} (current: {1}; last historical corruption: {2}; last repair: {3})" -f $intel.Verdict, $intel.Current, $intel.LastCorruption, $intel.LastRepair)
    if (@($intel.Evidence).Count -gt 0) {
        Write-Log 'Исторические строки CBS/DISM (до текущего запуска):'
        Write-Log (@($intel.Evidence) -join [Environment]::NewLine)
    }
    Write-Log ("Result: {0} — {1}" -f $intel.Status, $intel.Detail)
    if ($intel.Status -in 'ATTENTION','ERROR','UNKNOWN') { Add-Attention $intel.Detail }
    if ($r.ExitCodeKnown -and $r.ExitCode -ne 0 -and $intel.Current -eq 'CLEAN') { $intel.Status='ERROR'; $intel.Detail=('DISM execution exit '+$r.ExitCode+'; clean output is not a completed check') }
    Set-CheckStatus -Key 'DISM' -Status $intel.Status -Detail $intel.Detail
    $check.result = if ($r.ExitCodeKnown -and $r.ExitCode -ne 0) { 'ERROR' } else { $intel.Current }
    $check | Add-Member -NotePropertyName output_text -NotePropertyValue $text
    $diagStatus = switch ($intel.Status) { 'OK' { 'OK' } 'INFO' { 'INFO' } 'ERROR' { 'ERROR' } default { 'ATTENTION' } }
    Write-DiagResult -Status $diagStatus -Message $intel.Detail

    if (Test-Path -LiteralPath $dismLog) {
        $newDismLog = Read-TextFileAuto -Path $dismLog -Offset $dismOffset
        $err = @(
            $newDismLog -split '\r?\n' |
            Where-Object {
                $_ -match 'Error|Failed|Corrupt|0x800f0915|repair content|Falling back to WU|Unable to repair' -and
                $_ -notmatch 'Failed to archive the log file'
            } |
            Select-Object -Last 30
        )
        if ($err.Count -gt 0) {
            Write-Log ''
            Write-Log 'DISM.log — строки, добавленные текущим ScanHealth (scoped evidence):'
            Write-Log ($err -join [Environment]::NewLine)
        }
    }
}
if (-not $continue) { break Diagnostics }

$continue = Invoke-Step `
    -Number 13 `
    -Title 'CHKDSK — онлайн-проверка NTFS' `
    -Long `
    -DeepKey 'CHKDSK' `
    -Action {

    $started=Get-Date
    $drive=[string]$env:SystemDrive
    $volume=Get-WinDiagVolumeEvidence $drive
    $plan=Get-WinDiagChkdskPlan $drive $volume $script:IsAdmin
    $run=$null;$failure=''
    if ($plan.Status -eq 'READY') {
        $label=if($plan.Mode -eq 'NTFS_ONLINE'){"CHKDSK /scan $drive"}else{"CHKDSK $drive"}
        # Report the real mode even before the native tool emits a percentage.
        [Console]::Out.WriteLine(('WSD_PROGRESS|{0}|{1}' -f $startPercent,$label))
        [Console]::Out.Flush()
        Write-Log ('Команда: chkdsk.exe '+($plan.Arguments -join ' '))
        if ($plan.Mode -eq 'NTFS_ONLINE') { Write-Log 'Онлайн-проверка NTFS может выполнить штатные онлайн-исправления.' }
        try {
            $run=Invoke-NativeWithProgress `
                -FilePath (Join-Path ([Environment]::GetFolderPath('System')) 'chkdsk.exe') `
                -Arguments ($plan.Arguments -join ' ') -Label $label `
                -OverallStart $startPercent -OverallEnd $completePercent -Chkdsk
        } catch { $failure=$_.Exception.Message }
    }
    $ended=Get-Date
    $finding=New-WinDiagChkdskResult $plan $volume $script:IsAdmin $started $ended $run $failure
    $finding['Corroboration']=if($run){Get-WinDiagVolumeCorroboration $volume $started $ended}else{@{DirtyBit='UNKNOWN';Events=@();EventCoverage='NOT_RUN'}}
    Update-WinDiagNtfsHistory $finding
    $script:NtfsEvidence=$finding
    if ($finding.Output) {
        Write-Log 'Вывод Windows CHKDSK:'
        $nativeLines=$finding.Output -split '[\r\n]+'
        Write-Log (($nativeLines | Where-Object { $_ -notmatch '^\s*(?:Progress|Ход выполнения|Выполнено)\s*:\s*[\d.,% ;:/]+$' }) -join [Environment]::NewLine)
    }
    $meta=[ordered]@{}
    foreach($key in $finding.Keys) { if($key -ne 'Output'){$meta[$key]=$finding[$key]} }
    Write-Log ($meta | ConvertTo-Json -Depth 12)
    $nativeStatus=switch($finding.Status) {
        'CLEAN' {'OK'}
        'SCAN_FAILED' {'ERROR'}
        {$_ -in @('SKIPPED','UNSUPPORTED')} {'SKIPPED';break}
        'INCONCLUSIVE' {'UNKNOWN'}
        default {'ATTENTION'}
    }
    $detail='{0} [FindingClass={1}; Execution={2}; Mode={3}; Volume={4}]' -f (Get-WinDiagChkdskDetail $finding),$finding.Status,$finding.Execution,$finding.Mode,$drive
    if ($nativeStatus -ne 'OK' -and $nativeStatus -ne 'SKIPPED') { Add-Attention $detail }
    if ($finding.Counters.BadSectorKiB -gt 0) {
        Add-Attention ('CHKDSK: повреждённые сектора, {0} КиБ по выводу Windows. Сверь SMART/NVMe.' -f $finding.Counters.BadSectorKiB)
    }
    Write-Log ("Result: {0} — {1}" -f $nativeStatus,$detail)
    Set-CheckStatus -Key 'CHKDSK' -Status $nativeStatus -Detail $detail
    Write-DiagResult -Status $nativeStatus -Message $detail
}

if (-not $continue) { break Diagnostics }

$continue = Invoke-Step -Number 14 -Title 'BIOS, основные драйверы и firmware — контроль версий' -Action {
    Write-Log 'Назначение: дать компактный инвентарный срез ключевых версий и отметить компоненты, которые стоит проверить на обновление.'
    Write-Log 'ВАЖНО: локальный скрипт не может достоверно доказать, что версия является последней у OEM без внешнего источника.'
    Write-Log 'Статусы CHECK / REVIEW означают необходимость проверки, а не автоматическое требование обновления.'
    Write-Log ''
    Write-Log 'Контекст безопасности перед BIOS/UEFI обслуживанием (без ключей восстановления):'
    Write-ObjectLog (Get-BiosSafetyContext) -Format List
    Write-Log ''

    $now = Get-Date
    $inventory = New-Object System.Collections.Generic.List[object]

    function Get-AgeMonthsLocal {
        param($DateValue)
        if ($null -eq $DateValue) { return $null }
        try {
            $d = [datetime]$DateValue
            if ($d.Year -lt 2009) { return $null }
            # May be negative for a future (anomalous) date; callers never
            # display a negative age (DATE ANOMALY instead).
            return [int][math]::Floor(($now - $d).TotalDays / 30.4375)
        } catch {
            return $null
        }
    }

    function Get-DriverReviewLocal {
        param(
            [string]$Provider,
            $DriverDate
        )

        $age = Get-AgeMonthsLocal $DriverDate

        if ($Provider -match 'Microsoft') {
            return 'WINDOWS/WU'
        }

        if ($null -eq $age) {
            return 'CHECK'
        }

        # v0.4.4: a future date is a metadata anomaly (INFO), and age alone is
        # informational evidence only — never REVIEW/WARNING.
        if ($age -lt 0) {
            return 'DATE ANOMALY'
        }

        if ($age -ge 24) {
            return 'AGE INFO'
        }

        return 'NO AGE FLAG'
    }

    function Add-DriverRowsLocal {
        param(
            [string]$Component,
            [object[]]$Drivers
        )

        foreach ($d in @($Drivers)) {
            if ($null -eq $d) { continue }

            $age = Get-AgeMonthsLocal $d.DriverDate
            $dateText = ''
            $driverDateObj = $null
            try {
                if ($null -ne $d.DriverDate) {
                    $driverDateObj = [datetime]$d.DriverDate
                    if ($driverDateObj.Year -lt 2009) {
                        $dateText = 'SYSTEM/INF'
                    } else {
                        $dateText = $driverDateObj.ToString('yyyy-MM-dd')
                    }
                }
            } catch {}

            $review = Get-DriverReviewLocal -Provider ([string]$d.DriverProviderName) -DriverDate $d.DriverDate
            if ($null -ne $driverDateObj -and $driverDateObj.Year -lt 2009 -and ([string]$d.DriverProviderName) -notmatch 'Microsoft') {
                $review = 'OEM/WU'
            }

            [void]$inventory.Add([PSCustomObject]@{
                Component = $Component
                Device    = [string]$d.DeviceName
                Version   = [string]$d.DriverVersion
                Date_FW   = $dateText
                Provider  = [string]$d.DriverProviderName
                AgeMonths = $(if ($null -eq $age -or $age -lt 0) { '' } else { $age })
                Update    = $review
            })
        }
    }

    # Present devices only, to avoid stale driver packages from removed hardware.
    $presentIds = @{}
    try {
        Get-PnpDevice -PresentOnly -ErrorAction Stop | ForEach-Object {
            if (-not [string]::IsNullOrWhiteSpace($_.InstanceId)) {
                $presentIds[$_.InstanceId.ToUpperInvariant()] = $true
            }
        }
    } catch {}

    $signedDrivers = @()
    try {
        $signedDrivers = @(
            Get-CompatInstance Win32_PnPSignedDriver -ErrorAction Stop |
            Where-Object {
                if ([string]::IsNullOrWhiteSpace($_.DeviceID)) {
                    return $false
                }

                if ($presentIds.Count -eq 0) {
                    return $true
                }

                return $presentIds.ContainsKey($_.DeviceID.ToUpperInvariant())
            }
        )
    } catch {
        Write-Log ("Win32_PnPSignedDriver недоступен: {0}" -f $_.Exception.Message)
    }

    # BIOS / motherboard
    try {
        $bios = Get-CompatInstance Win32_BIOS -ErrorAction Stop
        $bb   = Get-CompatInstance Win32_BaseBoard -ErrorAction Stop

        $biosAge = Get-AgeMonthsLocal $bios.ReleaseDate
        $biosUpdate = 'OEM CHECK'
        if ($null -ne $biosAge -and $biosAge -lt 0) {
            $biosUpdate = 'DATE ANOMALY'
            $biosAge = $null
        } elseif ($null -ne $biosAge -and $biosAge -ge 36) {
            $biosUpdate = 'REVIEW OEM'
        }

        [void]$inventory.Add([PSCustomObject]@{
            Component = 'BIOS / UEFI'
            Device    = ("{0} {1} rev {2}" -f $bb.Manufacturer, $bb.Product, $bb.Version).Trim()
            Version   = [string]$bios.SMBIOSBIOSVersion
            Date_FW   = $(try { ([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd') } catch { '' })
            Provider  = [string]$bios.Manufacturer
            AgeMonths = $(if ($null -eq $biosAge) { '' } else { $biosAge })
            Update    = $biosUpdate
        })
    } catch {
        [void]$inventory.Add([PSCustomObject]@{
            Component='BIOS / UEFI'; Device='Не удалось получить BIOS/BaseBoard'; Version=''; Date_FW=''; Provider=''; AgeMonths=''; Update='UNKNOWN'
        })
    }

    # CPU: there is no meaningful separate OEM "CPU driver" to compare like GPU/LAN.
    # Microcode/platform fixes normally arrive through BIOS/UEFI and Windows Update.
    try {
        $cpu = Get-CompatInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1
        [void]$inventory.Add([PSCustomObject]@{
            Component = 'CPU / microcode'
            Device    = [string]$cpu.Name
            Version   = 'platform-managed'
            Date_FW   = ''
            Provider  = [string]$cpu.Manufacturer
            AgeMonths = ''
            Update    = 'BIOS/WU'
        })
    } catch {}

    # Chipset / Management Engine / AMD PSP representative platform drivers.
    $platform = @(
        $signedDrivers | Where-Object {
            $_.DeviceClass -match '^SYSTEM$' -and
            $_.DeviceName -match 'Management Engine|SMBus|Chipset|Platform Security Processor|PSP'
        } | Sort-Object DeviceName -Unique
    )
    if ($platform.Count -gt 0) {
        Add-DriverRowsLocal -Component 'Chipset / ME' -Drivers $platform
    }

    # Display
    $video = @(
        $signedDrivers | Where-Object {
            $_.DeviceClass -match '^DISPLAY$' -and $_.DeviceName -notmatch '^Microsoft Remote Display Adapter$'
        } | Sort-Object DeviceName -Unique
    )
    if ($video.Count -gt 0) {
        Add-DriverRowsLocal -Component 'Video' -Drivers $video
    }

    # Audio: prefer real MEDIA devices; skip common software/virtual filters where possible.
    $audio = @(
        $signedDrivers | Where-Object {
            $_.DeviceClass -match '^MEDIA$' -and
            $_.DeviceName -notmatch 'Virtual|Streaming|Capture|Sonic|Nahimic|Voicemeeter'
        } | Sort-Object DeviceName -Unique
    )
    if ($audio.Count -gt 0) {
        Add-DriverRowsLocal -Component 'Audio' -Drivers $audio
    }

    # Physical network adapters; ignore WAN/Bluetooth virtual entries.
    $network = @(
        $signedDrivers | Where-Object {
            $_.DeviceClass -match '^NET$' -and
            $_.DeviceName -notmatch 'WAN Miniport|Bluetooth|Virtual|TAP|VPN|Loopback|Kernel Debug|Debug Network'
        } | Sort-Object DeviceName -Unique
    )
    if ($network.Count -gt 0) {
        Add-DriverRowsLocal -Component 'Network' -Drivers $network
    }

    # Storage controllers: show controllers relevant to the buses of installed physical disks.
    $physical = @()
    try { $physical = @(Get-PhysicalDisk -ErrorAction Stop) } catch {}
    $busTypes = @($physical | ForEach-Object { [string]$_.BusType } | Where-Object { $_ } | Select-Object -Unique)

    $storageDrivers = @(
        $signedDrivers | Where-Object {
            if ($_.DeviceClass -notmatch '^(SCSIADAPTER|HDC)$') { return $false }
            if ($_.DeviceName -match 'Storage Spaces Controller') { return $false }

            $name = [string]$_.DeviceName
            if ($busTypes -contains 'NVMe' -and $name -match 'NVM|NVMe') { return $true }
            if (($busTypes -contains 'SATA' -or $busTypes -contains 'RAID') -and $name -match 'AHCI|SATA|RAID') { return $true }
            if ($busTypes.Count -eq 0 -and $name -match 'NVM|NVMe|AHCI|SATA|RAID|SCSI') { return $true }
            return $false
        } | Sort-Object DeviceName -Unique
    )
    if ($storageDrivers.Count -gt 0) {
        Add-DriverRowsLocal -Component 'Storage driver' -Drivers $storageDrivers
    }

    # Physical disk firmware.
    try {
        if ($physical.Count -eq 0) { $physical = @(Get-PhysicalDisk -ErrorAction Stop) }
        foreach ($disk in $physical) {
            [void]$inventory.Add([PSCustomObject]@{
                Component = 'Disk firmware'
                Device    = [string]$disk.FriendlyName
                Version   = [string]$disk.FirmwareVersion
                Date_FW   = ''
                Provider  = $(if ([string]::IsNullOrWhiteSpace([string]$disk.Manufacturer)) { 'OEM' } else { [string]$disk.Manufacturer })
                AgeMonths = ''
                Update    = 'OEM CHECK'
            })
        }
    } catch {
        Write-Log ("Get-PhysicalDisk firmware inventory недоступен: {0}" -f $_.Exception.Message)
    }

    if ($inventory.Count -eq 0) {
        Write-Log 'Не удалось сформировать инвентарь BIOS/основных драйверов.'
        Set-CheckStatus -Key 'BIOS / Drivers' -Status 'UNKNOWN' -Detail 'Инвентарь ключевых версий не получен.'
        return
    }

    Write-Log 'Краткая таблица:'
    Write-ObjectLog $inventory -Format Table

    Write-Log ''
    Write-Log 'Легенда Update:'
    Write-Log '  NO AGE FLAG = по возрасту драйвера нет автоматического повода для проверки; это НЕ подтверждение latest.'
    Write-Log '  CHECK       = версию разумно сверить с Windows Update / OEM.'
    Write-Log '  AGE INFO    = дата INF старше ~24 месяцев; только информация, возраст сам по себе не находка.'
    Write-Log '  DATE ANOMALY= дата драйвера в будущем (ошибка метаданных); только информация, возраст не показывается.'
    Write-Log '  WINDOWS/WU  = системный Microsoft-драйвер; обновляется вместе с Windows / Windows Update.'
    Write-Log '  OEM/WU      = служебная/синтетическая дата INF; проверять через OEM / Windows Update, возраст не оценивается.'
    Write-Log '  OEM CHECK   = сверить BIOS/firmware с официальным источником производителя.'
    Write-Log '  REVIEW OEM  = BIOS старше ~36 месяцев; приоритетно сверить с официальной страницей платы.'
    Write-Log '  BIOS/WU     = CPU microcode / platform fixes обычно приходят через BIOS и Windows Update.'

    $reviewRows = @(
        $inventory | Where-Object {
            $_.Update -in @('REVIEW OEM')
        }
    )

    $checkRows = @(
        $inventory | Where-Object {
            $_.Update -eq 'CHECK'
        }
    )

    $oemCheckRows = @(
        $inventory | Where-Object {
            $_.Update -in @('OEM CHECK','OEM/WU')
        }
    )

    # DriverDate/INF age is metadata only (v0.3.6): an old INF date alone
    # never elevates this check to WARNING/REVIEW — that conflated a real
    # problem with a purely cosmetic INF timestamp (e.g. a current, DriverAudit
    # OK Realtek 2.5GbE driver flagged only for its old INF date). Current
    # driver version/provider recency is DriverAudit's job, not this
    # inventory listing's; this stays informational (Status=INFO) regardless
    # of the age-based counts, which are still shown for transparency.
    if ($reviewRows.Count -gt 0) {
        $detail = "Версии собраны; по возрасту INF отмечено для сверки: {0}; CHECK: {1}; OEM/WU verification: {2}. Возраст INF сам по себе не является предупреждением/проблемой; актуальность версии определяется Driver Audit." -f $reviewRows.Count, $checkRows.Count, $oemCheckRows.Count
        Set-CheckStatus -Key 'BIOS / Drivers' -Status 'INFO' -Detail $detail
    } elseif ($checkRows.Count -gt 0) {
        $detail = "Версии собраны; CHECK: {0}; OEM/WU verification: {1}. Latest требует внешней сверки." -f $checkRows.Count, $oemCheckRows.Count
        Set-CheckStatus -Key 'BIOS / Drivers' -Status 'INFO' -Detail $detail
    } else {
        $detail = "Версии собраны; возрастных CHECK/REVIEW флагов нет; OEM/WU verification: {0}. Latest требует внешней сверки." -f $oemCheckRows.Count
        Set-CheckStatus -Key 'BIOS / Drivers' -Status 'INFO' -Detail $detail
    }
}
if (-not $continue) { break Diagnostics }

break Diagnostics
}

try {
    Export-ServicingEvidence -Checks @($script:ServicingChecks) -Directory $ReportDirectory
} catch {
    # Collection failure must never replace the SFC/DISM result or cancel reporting.
    Write-Log ("WindowsServicingLogs: PARTIAL — {0}" -f $_.Exception.Message)
    try {
        $failure = @{ status='PARTIAL'; checks=@($script:ServicingChecks); error=$_.Exception.Message; files=@(); snapshot_atomic=$false }
        $failure | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $ReportDirectory ('WindowsServicingLogs__'+[guid]::NewGuid().ToString('N')+'__Result.json')) -Encoding UTF8 -ErrorAction Stop
    } catch { Write-Log ("WindowsServicingLogs metadata could not be saved: {0}" -f $_.Exception.Message) }
}

$EndTime = Get-Date

Write-Section 'EXPC DIAGNOSTIC SUMMARY'

if ($script:Checks.Count -gt 0) {
    $summary = @(
        foreach ($entry in $script:Checks.GetEnumerator()) {
            [PSCustomObject]@{
                Check  = $entry.Value.Check
                Status = $entry.Value.Status
                Detail = $entry.Value.Detail
            }
        }
    )
    Write-ObjectLog $summary -Format Table
} else {
    Write-Log '(нет данных summary)'
}

Write-Section 'ИТОГОВЫЕ МАРКЕРЫ ДЛЯ ИНЖЕНЕРНОГО РАЗБОРА'
Write-Log 'Принцип EXPC: цель — надёжное рабочее состояние; REVIEW/INFO и остаточные маркеры без практического влияния не требуют ремонта ради идеального отчёта.'
Write-Log ''

if ($script:Attention.Count -gt 0) {
    $i = 1
    foreach ($item in $script:Attention) {
        Write-Log ("{0}. {1}" -f $i, $item)
        $i++
    }
} else {
    Write-Log 'Автоматические маркеры внимания не сработали.'
    Write-Log 'Это НЕ означает, что система гарантированно исправна: требуется инженерная интерпретация отчёта.'
}

Write-Section 'ЗАВЕРШЕНИЕ'
Write-Log ("Finished         : {0:yyyy-MM-dd HH:mm:ss}" -f $EndTime)
Write-Log ("Duration         : {0:n1} minutes" -f (($EndTime - $StartTime).TotalMinutes))
Write-Log ("Log              : {0}" -f $LogPath)
Write-Log ("JSON             : {0}" -f $JsonPath)
Write-Log 'Recommendation   : передайте этот TXT для инженерного анализа. Не выполняйте ремонтные команды только по автоматическому маркеру.'

$executionStatus=Get-ExecutionStatus @($script:StepRuns) @($script:Checks.Values)
$coverageStatus=Get-CoverageStatus @($script:StepRuns) @($script:Checks.Values)
$findingsStatus=Get-FindingsStatus @($script:Checks.Values)
Write-Log ('ExecutionStatus : '+$executionStatus)
Write-Log ('CoverageStatus : '+$coverageStatus)
Write-Log ('FindingsStatus : '+$findingsStatus)
$jsonReport = [PSCustomObject][ordered]@{
    Tool='EXPC Diagnostic'; Version=$ScriptVersion; GeneratedAt=$EndTime.ToString('o'); StartedAt=$StartTime.ToString('o')
    ExecutionStatus=$executionStatus; CoverageStatus=$coverageStatus; FindingsStatus=$findingsStatus; CollectorVersion='1.5'; Steps=@($script:StepRuns); ApplicationGroups=@($script:ApplicationGroups); ApplicationEvents=@($script:ApplicationEvents); VssEvidence=$script:VssEvidence; DefenderEvidence=$script:DefenderEvidence; ServicingHistory=(Get-ServicingHistoryEvidence)
    ReadOnly=(!$script:NtfsEvidence -or $script:NtfsEvidence.Mode -ne 'NTFS_ONLINE')
    NtfsEvidence=$script:NtfsEvidence
    A5DefenderStatus=$script:A5DefenderStatus
    Company=$CompanyName; Station=$StationName; Computer=$ComputerName; Mode=$script:Mode
    Checks=@($script:Checks.GetEnumerator() | ForEach-Object { $_.Value }); Attention=@($script:Attention); TxtPath=$LogPath; JsonPath=$JsonPath
}
$jsonStream = [IO.File]::Open($JsonPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
$jsonWriter = New-Object IO.StreamWriter($jsonStream,$script:Utf8Bom)
try { $jsonWriter.Write(($jsonReport | ConvertTo-Json -Depth 8)) } finally { $jsonWriter.Dispose() }

Write-Host ''
Write-Host '============================================================' -ForegroundColor Blue
Write-Host ' EXPC Diagnostic завершён.' -ForegroundColor Green
Write-Host '============================================================' -ForegroundColor Blue
Write-Host 'Лог создан:' -ForegroundColor White
Write-Host $LogPath -ForegroundColor Cyan
Write-Host $JsonPath -ForegroundColor Cyan
Write-Host ''
Write-Host 'Передайте этот TXT для инженерного разбора EXPC.' -ForegroundColor Yellow
Write-Host ''
Read-Host 'Нажмите Enter для выхода'
