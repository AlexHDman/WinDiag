# Fixture-only: no Windows repair, installer, service or actual user cache access.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$fixture=Join-Path $root ('target/repair-center-tests/'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($fixture)
$text=[IO.File]::ReadAllText((Join-Path $root 'embedded/WinStateDiag/RepairCenter.ps1'))
$text=$text.Replace('__THUMBNAIL_B64__',[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes([IO.File]::ReadAllText((Join-Path $root 'embedded/WinStateDiag/ThumbnailCleanup.cs')))))
$text=$text.Replace('Global\EXPC.WinStateDiag.Servicing',('Local\EXPC.FixtureRepair.'+[guid]::NewGuid().ToString('N')))
$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($text,[ref]$t,[ref]$e)
if($e.Count){throw 'syntax errors'}
$n=1
function Assert($ok,$label){if(!$ok){throw $label};$script:n++}
$code='{12345678-1234-1234-1234-123456789ABC}'
function Run-Fixture($operation,$target,$exitCode=0,$busy=$false,$admin=$true,$installedAfter=$true){
 $script:Calls=New-Object Collections.Generic.List[object]
 $script:InventoryCall=0;$script:ExitCode=$exitCode;$script:Busy=$busy;$script:Admin=$admin;$script:InstalledAfter=$installedAfter
 $body=$text
 $replacements=@{
  'Inspect-ProductCache'='function Inspect-ProductCache($ProductCode){@{Status="IDENTITY_VERIFIED";ProductCode=$ProductCode;Path="synthetic-installed.msi"}}'
  'Assert-UpdateIdle'='function Assert-UpdateIdle {if($script:UpdateBusy){throw "Synthetic update active"}}'
  'Search-RepairUpdates'='function Search-RepairUpdates {if($script:SearchFails){throw "Synthetic search unavailable"};@{SearchStatus="SUCCEEDED";SearchResultCode=2;AvailableCount=3}}'
  'Get-PreviousWindows'='function Get-PreviousWindows {$script:PreviousFixture}'
  'Get-RepairBootUtc'='function Get-RepairBootUtc {$script:Boot}'
  'Inspect-Installer'='function Inspect-Installer([string]$Path){if($script:BadSignature){throw "Synthetic invalid signature"};[pscustomobject]@{Path=$Path;Hash=("A"*64);ProductCode="{12345678-1234-1234-1234-123456789ABC}";Name="Synthetic MSI";Publisher="Fixture";Version="1.0";SignaturePublisher="Synthetic certificate"}}'
  'Native'='function Native([string]$Name,[string[]]$Arguments){$script:Calls.Add([pscustomobject]@{Name=$Name;Arguments=$Arguments});[pscustomobject]@{ExitCode=$script:ExitCode;Output="SYNTHETIC native result";RebootRequired=($script:ExitCode -eq 3010)}}'
  'Inventory-Programs'='function Inventory-Programs {$script:InventoryCall++;if($script:InventoryCall -eq 1 -or $script:InstalledAfter){[pscustomobject]@{Name="Synthetic MSI";Publisher="Fixture";Version="1.0";Context="Machine64";ProductCode="{12345678-1234-1234-1234-123456789ABC}"}}}'
  'Assert-ServicingIdle'='function Assert-ServicingIdle {if($script:Busy){throw "Synthetic servicing busy"}}'
  'Test-RepairAdministrator'='function Test-RepairAdministrator {$script:Admin}'
 }
 $functions=$ast.FindAll({param($a)$a -is [Management.Automation.Language.FunctionDefinitionAst]},$true)
 foreach($f in $functions | Sort-Object {$_.Extent.StartOffset} -Descending){if($replacements.ContainsKey($f.Name)){$body=$body.Remove($f.Extent.StartOffset,$f.Extent.EndOffset-$f.Extent.StartOffset).Insert($f.Extent.StartOffset,$replacements[$f.Name])}}
 $HistoryRoot=$fixture;$Evidence=Join-Path $fixture ([guid]::NewGuid().ToString('N'));[void][IO.Directory]::CreateDirectory($Evidence)
 $Operation=$operation;$Target=$target;$ExpectedJSON=$script:ExpectedValue
 $output=& ([scriptblock]::Create($body))
 $line=@($output | Where-Object {$_ -is [string] -and $_.StartsWith('WSD_REPAIR_CENTER ')})[-1]
 if(!$line){throw 'No result'}
 $line.Substring(17) | ConvertFrom-Json
}
$r=Run-Fixture 'MsiRemove' $code 0 $false $true $false
Assert ($r.Status -eq 'REMOVAL_VERIFIED') 'remove independently verified'
Assert ($script:Calls.Count -eq 1) 'one native call'
Assert ($script:Calls[0].Name -eq 'msiexec.exe') 'system MSI executable'
Assert ($script:Calls[0].Arguments -contains '/x') 'MSI selected uninstall'
Assert ($script:Calls[0].Arguments -contains $code) 'exact product GUID'
Assert ($script:Calls[0].Arguments -contains '/norestart') 'no reboot'
$r=Run-Fixture 'MsiRepair' $code
Assert ($r.Status -eq 'COMPLETED_UNVERIFIED') 'repair not invented from registration'
Assert ($script:Calls[0].Arguments -contains '/fomus') 'repair arguments'
foreach($exitCode in @(1603,1618,3010)){$r=Run-Fixture 'MsiRepair' $code $exitCode;Assert ($r.Status -eq $(if($exitCode -eq 3010){'REBOOT_REQUIRED'}else{'FAILED'})) ('exit '+$exitCode)}
$r=Run-Fixture 'MsiRemove' $code 0 $true
Assert ($r.Status -eq 'FAILED' -and $script:Calls.Count -eq 0) 'servicing conflict before launch'
$r=Run-Fixture 'MsiRemove' $code 0 $false $false
Assert ($r.Status -eq 'FAILED' -and $script:Calls.Count -eq 0) 'admin refusal before launch'
$r=Run-Fixture 'MsiRemove' '{evil; command}'
Assert ($r.Status -eq 'FAILED' -and $script:Calls.Count -eq 0) 'injection rejected'
$r=Run-Fixture 'ComponentAnalysis' ''
Assert ($script:Calls[0].Arguments -contains '/AnalyzeComponentStore') 'WinSxS read-only'
$r=Run-Fixture 'ComponentCleanup' ''
Assert ($script:Calls[0].Arguments -contains '/StartComponentCleanup') 'servicing selected'
Assert (!($script:Calls[0].Arguments -contains '/ResetBase')) 'no ResetBase'
Assert (!$text.Contains('Win32_Product')) 'no MSI inventory repairs'

function Get-CimInstance { [pscustomobject]@{DeviceID='C:';DriveType=3;FileSystem='NTFS';VolumeSerialNumber='SYNTHETIC-VOLUME'} }
$r=Run-Fixture 'CheckVolume' 'C:'
Assert ($script:Calls[0].Arguments.Count -eq 1 -and $script:Calls[0].Arguments[0] -eq 'C:') 'read-only CHKDSK'
$script:ExpectedValue='{"VolumeSerialNumber":"SYNTHETIC-VOLUME"}'
$r=Run-Fixture 'RepairVolume' 'C:'
Assert ($script:Calls.Count -eq 2) 'repair then verify'
Assert ($script:Calls[0].Arguments -contains '/spotfix') 'spotfix selected'
Assert (!($script:Calls[0].Arguments -contains '/x') -and !($script:Calls[0].Arguments -contains '/r')) 'no dismount or surface scan'
$r=Run-Fixture 'RepairVolume' 'C:' 3
Assert ($script:Calls.Count -eq 1) 'no blind continuation after repair error'
$script:ExpectedValue=$null
function Get-WinEvent { [pscustomobject]@{TimeCreated=[datetime]'2026-11-16';Id=20;Message='Synthetic update error'} }
function Get-Service {
 param([Parameter(Position=0,ValueFromRemainingArguments=$true)]$Name)
 foreach($nameItem in $Name){foreach($n in @($nameItem)){
  $obj=[pscustomobject]@{Name=$n;Status=$script:States[$n]}
  $obj | Add-Member -MemberType ScriptMethod -Name WaitForStatus -Value {param($state,$timeout)if($script:States[$this.Name] -ne $state){throw 'Synthetic service wait failed'}}
  $obj
 }}
}
function Move-Item {param($LiteralPath,$Destination,$ErrorAction)if($script:MoveFails){throw 'Synthetic cache move failed'};Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -ErrorAction Stop}
function Stop-Service {param($Name)$script:States[$Name]='Stopped';$script:Stops++}
function Start-Service {param($Name)$script:States[$Name]='Running';$script:Starts++}
$savedWindir=$env:windir
try {
 $env:windir=Join-Path $fixture 'SyntheticWindows'
 $download=Join-Path $env:windir 'SoftwareDistribution/Download'
 [void][IO.Directory]::CreateDirectory($download)
 [IO.File]::WriteAllText((Join-Path $download 'original.bin'),'SYNTHETIC CACHE')
 $script:States=@{wuauserv='Running';bits='Stopped';cryptsvc='Running';UsoSvc='Stopped'};$script:Stops=0;$script:Starts=0
 $r=Run-Fixture 'UpdateCache' ''
 Assert ($r.Status -eq 'CACHE_PRESERVED' -and $r.ReclaimedBytes -eq '0') 'renamed cache does not free space'
 Assert ($script:States.wuauserv -eq 'Running' -and $script:States.bits -eq 'Stopped') 'original states restored'
 Assert ($script:Stops -eq 1 -and $script:Starts -eq 1) 'only previously running service changed'
 Assert ([IO.File]::ReadAllText((Join-Path $r.PreservedCache 'original.bin')) -eq 'SYNTHETIC CACHE') 'cache preserved, not deleted'
 $r=Run-Fixture 'UpdateCache' ''
 Assert ($r.Status -eq 'NO_CACHE' -and $r.ReclaimedBytes -eq '0') 'missing cache no action'
 [void][IO.Directory]::CreateDirectory($download)
 $script:Stops=0;$script:Starts=0;$script:MoveFails=$true
 $r=Run-Fixture 'UpdateCache' ''
 Assert ($r.Status -eq 'FAILED') 'cache move failure reported'
 Assert ($script:States.wuauserv -eq 'Running' -and $script:Starts -eq 1) 'service restored after failure'
 $script:MoveFails=$false;$script:UpdateBusy=$true;$script:Stops=0
 $r=Run-Fixture 'UpdateCache' ''
 Assert ($r.Status -eq 'FAILED' -and !$script:Stops) 'active update protected before services are touched'
 $script:UpdateBusy=$false
 $r=Run-Fixture 'UpdateCheck' ''
 Assert ($r.Status -eq 'LOCAL_CHECKED' -and $r.SearchStatus -eq 'NOT_RUN' -and $r.LastError.Id -eq 20) 'local coverage separate from online search'
 $r=Run-Fixture 'UpdateSearch' ''
 Assert ($r.SearchStatus -eq 'SUCCEEDED' -and $r.AvailableCount -eq 3) 'separate online search result'
 $script:SearchFails=$true
 $r=Run-Fixture 'UpdateSearch' ''
 Assert ($r.Status -eq 'PARTIAL' -and $r.SearchStatus -eq 'FAILED' -and $r.Services.Count -eq 4) 'local evidence survives search failure'
 $script:SearchFails=$false
} finally {$env:windir=$savedWindir}

$script:ExpectedValue='{"Name":"Synthetic MSI","Version":"2.0","Publisher":"Fixture","Context":"Machine64"}'
$r=Run-Fixture 'MsiRemove' $code
Assert ($r.Status -eq 'FAILED' -and $script:Calls.Count -eq 0) 'changed product blocked before execution'
$script:ExpectedValue='{"VolumeSerialNumber":"REPLACED"}'
$r=Run-Fixture 'RepairVolume' 'C:'
Assert ($r.Status -eq 'FAILED' -and $script:Calls.Count -eq 0) 'changed volume blocked before execution'
$script:ExpectedValue=$null

$package=Join-Path $fixture 'Тестовый пакет.msi';[IO.File]::WriteAllText($package,'SYNTHETIC: never execute this as MSI')
$r=Run-Fixture 'AnalyzeInstaller' $package
Assert ($r.Status -eq 'INSTALLER_ANALYZED' -and $script:Calls.Count -eq 0) 'MSI inspection never installs'
$script:ExpectedValue=@{Hash=('A'*64);ProductCode=$code;Name='Synthetic MSI';Publisher='Fixture';Version='1.0'}|ConvertTo-Json -Compress
$r=Run-Fixture 'MsiInstall' $package
Assert ($r.Status -eq 'COMPLETED_UNVERIFIED') 'installation not invented as app health'
Assert ($script:Calls[0].Arguments -contains '/i') 'install command'
Assert ($script:Calls[0].Arguments -contains ('"'+$package+'"')) 'Unicode installer path remains one quoted argument'
Assert ($script:Calls[0].Arguments -contains '/norestart') 'installation never reboots'
$script:BadSignature=$true
$r=Run-Fixture 'MsiInstall' $package
Assert ($r.Status -eq 'FAILED' -and $script:Calls.Count -eq 0) 'invalid signature never launches MSI'
$script:BadSignature=$false
$script:ExpectedValue=@{Hash=('B'*64);ProductCode=$code;Name='Synthetic MSI';Publisher='Fixture';Version='1.0'}|ConvertTo-Json -Compress
$r=Run-Fixture 'MsiInstall' $package
Assert ($r.Status -eq 'FAILED' -and $script:Calls.Count -eq 0) 'modified installer never launches MSI'
$script:ExpectedValue=$null
'PASS RepairCenter fixture assertions: '+$n+'; REAL WINDOWS REPAIR NOT RUN'

function Get-WinEvent {
 [pscustomobject]@{TimeCreated=[datetime]'2026-11-17';Id=11708;LevelDisplayName='Error';Message='Failure {12345678-1234-1234-1234-123456789ABC}';Properties=@()}
 [pscustomobject]@{TimeCreated=[datetime]'2026-11-17';Id=11708;LevelDisplayName='Error';Message='Other {87654321-4321-4321-4321-CBA987654321}';Properties=@()}
}
$r=Run-Fixture 'AnalyzeProduct' $code
Assert ($r.Status -eq 'PRODUCT_ANALYZED' -and @($r.Events).Count -eq 1) 'exact product event isolation'
Assert ($script:Calls.Count -eq 0) 'product analysis never executes native repair'
$r=Run-Fixture 'AnalyzeProduct' 'invalid'
Assert ($r.Status -eq 'FAILED') 'invalid ProductCode rejected'
function Get-WinEvent {throw 'Synthetic event access denied'}
$r=Run-Fixture 'AnalyzeProduct' $code
Assert ($r.Status -eq 'PARTIAL' -and $r.EventReadError.Contains('access denied')) 'event failure is partial rather than healthy'
'PASS RepairCenter including selected product events: '+$n

$r=Run-Fixture 'CheckSfc' ''
Assert ($script:Calls.Count -eq 1 -and $script:Calls[0].Arguments[0] -eq '/verifyonly') 'SFC only verifies on Check'
$r=Run-Fixture 'CheckDism' ''
Assert ($script:Calls.Count -eq 1 -and $script:Calls[0].Arguments -contains '/ScanHealth') 'DISM check command'
$r=Run-Fixture 'ComponentResetBase' ''
Assert ($script:Calls[0].Arguments -contains '/ResetBase' -and $script:Calls[0].Arguments -contains '/StartComponentCleanup') 'ResetBase explicitly selected'
$script:PreviousFixture=@{Path='C:\Windows.old';Status='OBSERVED';Bytes='4096';FreeBytes='4096'}
$r=Run-Fixture 'PreviousWindowsCleanup' ''
Assert ($r.Status -eq 'AWAITING_WINDOWS_CLEANUP' -and !$script:Calls.Count) 'no speculative automatic Windows.old deletion'
$script:ExpectedValue='{"BeforePath":"C:\\Windows.old","BeforeBytes":"4096","BeforeFree":"4096"}'
$r=Run-Fixture 'VerifyPreviousWindows' ''
Assert ($r.Status -eq 'PARTIAL' -and $r.Previous.Bytes -eq '4096') 'Windows.old residue remains partial'
$script:PreviousFixture=@{Path='C:\Windows.old';Status='NOT_PRESENT';Bytes='0';FreeBytes='7000'}
$r=Run-Fixture 'VerifyPreviousWindows' ''
Assert ($r.Status -eq 'CLEANUP_VERIFIED' -and $r.FreeSpaceDelta -eq '2904') 'actual measured free-space change, separate from estimate'
$script:ExpectedValue='{"Drive":"C:","VolumeSerialNumber":"SYNTHETIC-VOLUME","BootUtc":"2026-11-21T15:00:00Z","RequestedUtc":"2026-11-22T22:00:00Z","AfterRecordId":100}'
$script:Boot=[datetime]::Parse('2026-11-21T15:00:00Z').ToUniversalTime()
function Get-WinEvent { $script:EventFixture }
$r=Run-Fixture 'ProbeScheduled' ''
Assert ($r.Status -eq 'SCHEDULED') 'prior boot keeps scheduled state'
$script:Boot=[datetime]::Parse('2026-11-23T00:00:00Z').ToUniversalTime()
$when=[datetime]::Parse('2026-11-23T00:03:00Z')
$script:EventFixture=@(
 [pscustomobject]@{RecordId=100;TimeCreated=$when;Message="Checking file system on C:`nold record"}
 [pscustomobject]@{RecordId=101;TimeCreated=$when;Message="Checking file system on D:`nother volume"}
)
$r=Run-Fixture 'ProbeScheduled' ''
Assert ($r.Status -eq 'SCHEDULE_UNVERIFIED') 'no attribution to stale event or different volume'
$script:EventFixture+= [pscustomobject]@{RecordId=102;TimeCreated=$when;Message="Проверка файловой системы на C:`nWindows не обнаружила проблем."}
$r=Run-Fixture 'ProbeScheduled' ''
Assert ($r.Status -eq 'BOOT_CHECK_OBSERVED' -and $r.EventRecordId -eq 102) 'exact boot and volume evidence'
$script:EventFixture+= [pscustomobject]@{RecordId=103;TimeCreated=$when;Message="Checking file system on C:`nsecond run"}
$r=Run-Fixture 'ProbeScheduled' ''
Assert ($r.Status -eq 'SCHEDULE_UNVERIFIED' -and $r.Matches -eq 2) 'refuse ambiguous result attribution'
$diagPath=Join-Path $root 'embedded/EXPC-Diagnostic/EXPC-Diagnostic.ps1'
$diagAst=[Management.Automation.Language.Parser]::ParseFile($diagPath,[ref]$t,[ref]$e)
Assert (!$e.Count) 'diagnostic script parses'
$invokeStep=$diagAst.Find({
 param($node)
 $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-Step'
},$true)
. ([scriptblock]::Create($invokeStep.Extent.Text))
function Get-StepDecision { $script:StepDecision }
function Write-Section {}
function Write-Log {}
function Write-Host {}
function Set-CheckStatus {}
function Add-Attention {}
function Short-Message { param($Message) $Message }
$script:StepRuns=New-Object Collections.Generic.List[object]
$writer=New-Object IO.StringWriter
$stdout=[Console]::Out
try {
 [Console]::SetOut($writer)
 $script:StepDecision='Skip'
 [void](Invoke-Step 1 'Skip fixture' { throw 'Skipped action unexpectedly ran' })
 $script:StepDecision='Run'
 [void](Invoke-Step 2 'Run fixture' {})
 [void](Invoke-Step 3 'Error fixture' { throw 'Synthetic action failure' })
} finally {
 [Console]::SetOut($stdout)
}
$messages=@($writer.ToString().Trim() -split '\r?\n' | ForEach-Object { ($_ -split '\|',3)[2] })
$writer.Dispose()
Assert (($messages -join '|') -eq 'Skip fixture — пропущено|Run fixture|Run fixture — завершено|Error fixture|Error fixture — ошибка') 'A9 emits starts only for actual work and distinguishes skip/error'
Assert (($script:StepRuns.execution_status -join ',') -eq 'NOT_SELECTED,COMPLETED,ERROR') 'A9 state evidence matches emitted results'
'PASS RepairCenter and diagnostic progress fixtures: '+$n
