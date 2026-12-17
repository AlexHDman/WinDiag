# Fixture-only: no Windows repair, installer, service or actual user cache access.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$fixture=Join-Path $root ('target/repair-center-tests/'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($fixture)
$text=[IO.File]::ReadAllText((Join-Path $root 'embedded/WinStateDiag/RepairPreflight.ps1'))+"`n"+[IO.File]::ReadAllText((Join-Path $root 'embedded/WinStateDiag/DismServicing.ps1'))+"`n"+[IO.File]::ReadAllText((Join-Path $root 'embedded/WinStateDiag/RepairCenter.ps1'))
$text=$text.Replace('__THUMBNAIL_B64__',[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes([IO.File]::ReadAllText((Join-Path $root 'embedded/WinStateDiag/ThumbnailCleanup.cs')))))
$text=$text.Replace('Global\EXPC.WinStateDiag.Servicing',('Local\EXPC.FixtureRepair.'+[guid]::NewGuid().ToString('N')))
$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($text,[ref]$t,[ref]$e)
if($e.Count){throw 'syntax errors'}
$n=1
class SyntheticIsoLease {
 [bool]$Disposed
 [void]Dispose() { $this.Disposed=$true }
}
. (Join-Path $root 'embedded/WinStateDiag/NtfsDiagnostics.ps1')
function Get-WinDiagVolumeEvidence([string]$Drive) {
 [pscustomobject]@{Drive=$Drive;DriveType=3;Accessible=$true;FileSystem='NTFS';LockStatus='Unlocked';VolumeSerialNumber='SYNTHETIC-VOLUME'}
}
function Get-WinDiagVolumeCorroboration { @{DirtyBit='UNKNOWN';Events=@()} }
function Assert($ok,$label){if(!$ok){throw $label};$script:n++}
$code='{12345678-1234-1234-1234-123456789ABC}'
function Run-Fixture($operation,$target,$exitCode=0,$busy=$false,$admin=$true,$installedAfter=$true){
 $script:Calls=New-Object Collections.Generic.List[object]
 $script:InventoryCall=0;$script:ReadinessCalls=0;$script:ExitCode=$exitCode;$script:Busy=$busy;$script:Admin=$admin;$script:InstalledAfter=$installedAfter
 $body=$text
 $replacements=@{
  'Inspect-ProductCache'='function Inspect-ProductCache($ProductCode){@{Status="IDENTITY_VERIFIED";ProductCode=$ProductCode;Path="synthetic-installed.msi"}}'
  'Assert-UpdateIdle'='function Assert-UpdateIdle {if($script:UpdateBusy){throw "Synthetic update active"}}'
  'Search-RepairUpdates'='function Search-RepairUpdates {if($script:SearchFails){throw "Synthetic search unavailable"};@{SearchStatus="SUCCEEDED";SearchResultCode=2;AvailableCount=3}}'
  'Get-PreviousWindows'='function Get-PreviousWindows {if($script:Calls.Count -and $script:PreviousAfterFixture){$script:PreviousAfterFixture}else{$script:PreviousFixture}}'
  'Get-RepairBootUtc'='function Get-RepairBootUtc {$script:Boot}'
  'Inspect-Installer'='function Inspect-Installer([string]$Path){if($script:BadSignature){throw "Synthetic invalid signature"};[pscustomobject]@{Path=$Path;Hash=("A"*64);ProductCode="{12345678-1234-1234-1234-123456789ABC}";Name="Synthetic MSI";Publisher="Fixture";Version="1.0";SignaturePublisher="Synthetic certificate"}}'
  'Native'='function Native([string]$Name,[string[]]$Arguments) {
   $script:Calls.Add([pscustomobject]@{Name=$Name;Arguments=$Arguments})
   $output="SYNTHETIC native result"
   if($Arguments -contains "/?"){$output=if($script:SplitSupported){"/SWMFile:<pattern>"}else{"Help without split option"}}
   elseif($Arguments -contains "/Export-Image"){
    $dest=($Arguments | Where-Object{$_ -match "/DestinationImageFile:"}) -replace "^.*?/DestinationImageFile:",""
    [IO.File]::WriteAllText($dest.Trim([char]34),"SYNTHETIC WIM")
   }
   if($Arguments -contains "/AnalyzeComponentStore"){$output="Actual Size of Component Store : 4.30 GB"}
   if($Arguments -contains "/ScanHealth"){$output=if($script:DamagedStore){"The component store is repairable."}else{"No component store corruption detected."}}
   if($Arguments -contains "/CheckHealth"){$output="No component store corruption detected."}
   if($Arguments -contains "/RestoreHealth" -and $script:CancelAfterRestore) {
    [IO.File]::WriteAllText((Join-Path $Evidence "cancel-requested.txt"), "SYNTHETIC CANCEL")
   }
   if($Name -ieq "sfc.exe"){$output=if($script:DamagedSfc){"Windows Resource Protection found corrupt files but was unable to fix some of them."}elseif(@($Arguments | Where-Object{$_ -match "scanfile|scannow"}).Count){"Windows Resource Protection found corrupt files and successfully repaired them."}else{"Windows Resource Protection did not find any integrity violations."}}
   [pscustomobject]@{ExitCode=$script:ExitCode;Output=$output;Stdout="Windows has scanned the file system and found no problems.";Completed=$true;Decoded=$true;RebootRequired=($script:ExitCode -eq 3010)}
  }'
  'Get-RepairPreflight'='function Get-RepairPreflight { @{Allowed=(!$script:BlockedPreflight);Reason="SYNTHETIC_PREFLIGHT"} }'
  'Get-RepairOperatingSystem'='function Get-RepairOperatingSystem { [pscustomobject]@{Version="10.0.26100";Build=26100;Revision=2468;Edition="Professional";Architecture="x64";Languages=@("ru-RU");Drive="C:"} }'
  'Get-RepairProtection'='function Get-RepairProtection { if($script:TestPoint){@{State="QUERY_OK";Latest=$script:TestPoint;Sequence=2}}else{@{State="NO_POINTS";Sequence=-1}} }'
  'Get-StabilizationReadiness'='function Get-StabilizationReadiness { $script:ReadinessCalls++; $blocked=$script:PendingReboot -or ($script:PendingAfterCheck -and $script:ReadinessCalls -gt 1); @{Ready=!$blocked; Reason=if($blocked){"PENDING_REBOOT"}else{"READY"}; RebootPending=$blocked; FreeBytes="90123"} }'
  'Get-RepairCbsBoundary'='function Get-RepairCbsBoundary {$null}'
  'Open-RepairIso'='function Open-RepairIso { if ($script:MountFailed) { throw "Synthetic mount failure" }; @{Root=$script:MountedRoot; Lease=if($script:MountOwned){$script:OwnedHandle}else{$null}; Ownership=if($script:MountOwned){"HANDLE_OWNED"}else{"PREEXISTING"}; Device="SYNTHETIC_CDROM"} }'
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
function Checkpoint-Computer {param($Description,$RestorePointType,$ErrorAction,$WarningAction) if(!$script:Throttle){$script:TestPoint=$Description} }
$script:ExpectedValue='{"CreatePoint":true}'
$script:Throttle=$true
$r=Run-Fixture 'ComponentCleanup' ''
Assert ($script:Calls.Count -eq 0 -and $r.Status -ne 'CLEANUP_COMPLETED') 'throttled restore point blocks cleanup'
$script:Throttle=$false
$r=Run-Fixture 'ComponentCleanup' ''
Assert ($r.Protection.State -eq 'CREATED_VERIFIED' -and $script:Calls.Count -eq 2) 'independent point read before cleanup'
$script:ExpectedValue=$null
Assert (!$text.Contains('Win32_Product')) 'no MSI inventory repairs'

function Get-CimInstance { [pscustomobject]@{DeviceID='C:';DriveType=3;FileSystem='NTFS';VolumeSerialNumber='SYNTHETIC-VOLUME'} }
$r=Run-Fixture 'CheckVolume' 'C:'
Assert (($script:Calls[0].Arguments -join ' ') -eq 'C: /scan') 'selected NTFS volume uses /scan'
Assert ($r.Status -eq 'DISK_CLEAN' -and $r.NtfsEvidence.Execution -eq 'COMPLETED') 'selected scan result and execution are separate'
$script:ExpectedValue='{"VolumeSerialNumber":"STALE"}'
$r=Run-Fixture 'CheckVolume' 'C:'
Assert ($r.Status -eq 'FAILED' -and !$script:Calls.Count) 'replaced drive letter cannot launch a stale CHKDSK'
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
function Move-Item {param($LiteralPath,$Destination,$ErrorAction)if($script:MoveFails -or ($script:MoveFailLeaf -and (Split-Path -Leaf $LiteralPath) -eq $script:MoveFailLeaf)){throw 'Synthetic cache move failed'};Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -ErrorAction Stop}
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
 $softwareDistribution=Split-Path -Parent $download
 $dataStore=Join-Path $softwareDistribution 'DataStore'
 $catroot=Join-Path $env:windir 'System32/catroot2'
 [void][IO.Directory]::CreateDirectory($dataStore)
 [void][IO.Directory]::CreateDirectory($catroot)
 $r=Run-Fixture 'UpdateDeepCleanup' ''
 Assert ($r.Status -eq 'UPDATE_DEEP_CLEANED' -and @($r.PreservedPaths).Count -eq 2) 'deep cleanup clears download and local database'
 Assert ((Test-Path -LiteralPath $catroot) -and $script:States.cryptsvc -eq 'Running') 'deep cleanup does not touch signature catalog'
 [void][IO.Directory]::CreateDirectory($download)
 [void][IO.Directory]::CreateDirectory($dataStore)
 $script:MoveFailLeaf='DataStore'
 $r=Run-Fixture 'UpdateRepair' ''
 Assert ($r.Status -eq 'FAILED' -and (Test-Path -LiteralPath $download) -and !$r.PreservedPaths.Count) 'rollback of earlier cache move on later failure'
 Assert ($script:States.cryptsvc -eq 'Running' -and $script:States.bits -eq 'Stopped') 'repair restores originally running and stopped services'
 $script:MoveFailLeaf=''
 $r=Run-Fixture 'UpdateRepair' ''
 Assert ($r.Status -eq 'UPDATE_REPAIR_VERIFIED' -and $r.SearchStatus -eq 'SUCCEEDED' -and @($r.PreservedPaths).Count -eq 3) 'repair includes catalog reset and verification search'
 Assert (@($r.PreservedPaths.Path | Where-Object {$_ -like '*catroot2'}).Count -eq 1) 'repair signature catalog scoped to catroot2'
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

$r=Run-Fixture 'DismCheckHealth' ''
Assert ($script:Calls.Count -eq 1 -and $script:Calls[0].Arguments -contains '/CheckHealth' -and $script:Calls[0].Arguments -notcontains '/ScanHealth') 'DISM quick health is not a scan'
$r=Run-Fixture 'ComponentResetBase' ''
Assert ($r.Status -eq 'BLOCKED' -and !$script:Calls.Count) 'ResetBase requires two new explicit attestations'
Assert ($r.Readiness.Reason -eq 'RESETBASE_CONSENT_REQUIRED' -and $r.Readiness.NativeStarted -eq $false -and (Test-Path -LiteralPath $r.SnapshotPath)) 'Blocked ResetBase has a persistent preflight receipt'
$script:ExpectedValue='{"BackupConfirmed":true,"IrreversibleConfirmed":false,"VerifyAfter":true}'
$r=Run-Fixture 'ComponentResetBase' ''
Assert ($r.Status -eq 'BLOCKED' -and !$script:Calls.Count) 'Backup attestation does not authorize the irreversible operation'
$script:ExpectedValue='{"BackupConfirmed":true,"IrreversibleConfirmed":true,"VerifyAfter":true}'
$script:PendingReboot=$true
$r=Run-Fixture 'ComponentResetBase' ''
Assert ($r.Status -eq 'STABILIZATION_BLOCKED' -and !$script:Calls.Count) 'ResetBase blocks pending reboot before tool calls'
$script:PendingReboot=$false
$script:DamagedStore=$true
$r=Run-Fixture 'ComponentResetBase' ''
Assert ($r.Status -eq 'STABILIZATION_BLOCKED' -and !@($script:Calls | Where-Object {$_.Arguments -contains '/ResetBase'}).Count) 'Store corruption blocks ResetBase'
$script:DamagedStore=$false
$script:DamagedSfc=$true
$r=Run-Fixture 'ComponentResetBase' ''
Assert ($r.Status -eq 'STABILIZATION_BLOCKED' -and !@($script:Calls | Where-Object {$_.Arguments -contains '/ResetBase'}).Count) 'SFC corruption blocks ResetBase'
$script:DamagedSfc=$false
$script:PendingAfterCheck=$true
$r=Run-Fixture 'ComponentResetBase' ''
Assert ($r.Status -eq 'STABILIZATION_BLOCKED' -and $r.Readiness.RebootPending -and !@($script:Calls | Where-Object {$_.Arguments -contains '/ResetBase'}).Count) 'Pending reboot is rechecked after integrity checks'
$script:PendingAfterCheck=$false
$r=Run-Fixture 'ComponentResetBase' ''
Assert ($r.Status -eq 'CLEANUP_COMPLETED' -and $script:Calls.Count -eq 6 -and $script:Calls[3].Arguments -contains '/ResetBase' -and $script:Calls[3].Arguments -contains '/StartComponentCleanup') 'ResetBase only after three confirmed integrity checks and before verification'
Assert ((Get-Content -LiteralPath $r.SnapshotPath -Raw | ConvertFrom-Json).Type -eq 'DIAGNOSTIC_SNAPSHOT') 'Stabilization saves a diagnostic snapshot'
Assert (!$text.Contains('vssadmin.exe') -and !$text.Contains('Remove-ComputerRestorePoint')) 'No automatic VSS deletion'
$r=Run-Fixture 'StabilizationCheck' ''
Assert ($r.Status -eq 'STABILIZATION_READY' -and $script:Calls.Count -eq 3 -and !@($script:Calls | Where-Object {$_.Arguments -contains '/ResetBase'}).Count) 'Stabilization readiness is independent of ResetBase'

function Get-WindowsImage {
 param([string]$ImagePath,[int]$Index)
 if (!$Index) {
  if ([IO.Path]::GetFileName($ImagePath) -eq "prepared.wim"){[pscustomobject]@{ImageIndex=1};return}
  [pscustomobject]@{ImageIndex=3}
  if ($script:SecondIndex) { [pscustomobject]@{ImageIndex=7} }
  return
 }
 [pscustomobject]@{
  ImageIndex=$Index;ImageName='Synthetic Windows';Version=$script:ImageVersion;EditionId=$script:ImageEdition
  Architecture=$script:ImageArchitecture;Languages=@('ru-RU');ImageSize=4294967296
 }
}
$script:ImageVersion='10.0.26100.2468';$script:ImageEdition='Professional';$script:ImageArchitecture=9
$sourceDir=Join-Path $fixture 'Образы Windows'
$sources=Join-Path $sourceDir 'sources'
[void][IO.Directory]::CreateDirectory($sources)
$imagePath=Join-Path $sources 'install.wim'
[IO.File]::WriteAllText($imagePath,'SYNTHETIC WIM')
$sourceHash=(Get-FileHash -LiteralPath $imagePath -Algorithm SHA256).Hash
$script:ExpectedValue=@{Source=@{Kind='FOLDER';Path=$sourceDir}} | ConvertTo-Json -Compress
$r=Run-Fixture 'DismSourceProbe' $sourceDir
Assert ($r.Status -eq 'SOURCE_PROBED' -and $r.Source.Selected.Index -eq 3 -and $r.Source.Selected.Candidate -eq 'sources\install.wim' -and !$script:Calls.Count) 'Folder WIM automatic detection and only compatible index'
$esdDir=Join-Path $fixture 'ESD'
[void][IO.Directory]::CreateDirectory($esdDir)
$esd=Join-Path $esdDir 'install.esd'
[IO.File]::WriteAllText($esd,'SYNTHETIC ESD')
$script:ExpectedValue=@{Source=@{Kind='FOLDER';Path=$esdDir}} | ConvertTo-Json -Compress
$r=Run-Fixture 'DismSourceProbe' $esdDir
Assert ($r.Source.Selected.Kind -eq 'ESD' -and $r.Source.Selected.Index -eq 3) 'Folder finds install.esd'
$split=Join-Path $esdDir 'install.swm'
[IO.File]::WriteAllText($split,'SYNTHETIC SPLIT')
$script:ExpectedValue=@{Source=@{Kind='WIM_ESD';Path=$split}} | ConvertTo-Json -Compress
$r=Run-Fixture 'DismSourceProbe' $split
Assert ($r.Status -eq 'SOURCE_REVIEW' -and $r.Source.Reason -eq 'SWM_HEADER_INVALID' -and !$script:Calls.Count) 'Malformed SWM must never reach DISM'
function Write-FixtureSplitHeader($Path,[guid]$Id,[uint16]$Part,[uint16]$Count) {
 $bytes=New-Object byte[] 208
 [Array]::Copy([Text.Encoding]::ASCII.GetBytes('MSWIM'),0,$bytes,0,5)
 [Array]::Copy([BitConverter]::GetBytes([uint32]208),0,$bytes,8,4)
 [Array]::Copy($Id.ToByteArray(),0,$bytes,24,16)
 [Array]::Copy([BitConverter]::GetBytes($Part),0,$bytes,40,2)
 [Array]::Copy([BitConverter]::GetBytes($Count),0,$bytes,42,2)
 [IO.File]::WriteAllBytes($Path,$bytes)
}
$set=[guid]::NewGuid()
$part=Join-Path $esdDir 'install2.swm'
Write-FixtureSplitHeader $split $set 1 2
$r=Run-Fixture 'DismSourceProbe' $split
Assert ($r.Source.Reason -eq 'SWM_PARTS_INCOMPLETE' -and !$script:Calls.Count) 'Missing SWM part is reported'
Write-FixtureSplitHeader $part ([guid]::NewGuid()) 2 2
$r=Run-Fixture 'DismSourceProbe' $split
Assert ($r.Source.Reason -eq 'SWM_PARTS_MISMATCH' -and !$script:Calls.Count) 'Different SWM sets are rejected'
Write-FixtureSplitHeader $part $set 2 2
$r=Run-Fixture 'DismSourceProbe' $split
Assert ($r.Source.Reason -eq 'SWM_EXPORT_UNAVAILABLE' -and $script:Calls.Count -eq 1 -and $script:Calls[0].Arguments -contains '/?') 'Target capability must be available before offering preparation'
$script:SplitSupported=$true
$r=Run-Fixture 'DismSourceProbe' $split
Assert ($r.Source.Selected.Index -eq 3 -and $r.Source.Candidates[0].Status -eq 'PREPARATION_REQUIRED') 'Complete SWM can be selected for preparation'
$firstHash=(Get-FileHash -LiteralPath $split -Algorithm SHA256).Hash
$secondHash=(Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash
$script:ExpectedValue=@{Source=@{Kind='WIM_ESD';Path=$split;Index=3};VerifyScanHealth=$true} | ConvertTo-Json -Compress
$r=Run-Fixture 'DismRestore' $split
Assert ($r.Status -eq 'REPAIR_VERIFIED' -and $script:Calls.Count -eq 4 -and $r.Preparation.Parts -eq 2 -and $r.Preparation.Index -eq 1) 'Export selects one index in a separate verified WIM before repair'
Assert (($script:Calls[2].Arguments | Where-Object {$_ -match '/Source:wim:.*prepared\.wim:1'}) -and !(Test-Path -LiteralPath $r.Preparation.Path)) 'Restore uses prepared WIM and removes only owned scratch'
Assert ((Get-FileHash -LiteralPath $split -Algorithm SHA256).Hash -eq $firstHash -and (Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash -eq $secondHash) 'All SWM inputs preserved'
$iso=Join-Path $fixture 'Synthetic ISO.iso'
[IO.File]::WriteAllText($iso,'SYNTHETIC ISO')
$script:MountedRoot=$sourceDir;$script:MountOwned=$true;$script:OwnedHandle=[SyntheticIsoLease]::new()
$script:ExpectedValue=@{Source=@{Kind='ISO';Path=$iso}} | ConvertTo-Json -Compress
$r=Run-Fixture 'DismSourceProbe' $iso
Assert ($r.Source.Selected.Index -eq 3 -and $script:OwnedHandle.Disposed) 'One matching ISO index and release of owned attachment'
$script:SecondIndex=$true;$script:OwnedHandle=[SyntheticIsoLease]::new()
$r=Run-Fixture 'DismSourceProbe' $iso
Assert (!$r.Source.Selected -and $r.Source.Reason -eq 'CHOOSE_IMAGE_INDEX' -and $r.Source.Images.Count -eq 2 -and $script:OwnedHandle.Disposed) 'Ambiguous ISO indexes are not guessed'
$script:MountOwned=$false;$script:OwnedHandle=[SyntheticIsoLease]::new()
$script:ExpectedValue=@{Source=@{Kind='ISO';Path=$iso;Candidate='sources\install.wim';Index=7}} | ConvertTo-Json -Compress
$r=Run-Fixture 'DismSourceProbe' $iso
Assert ($r.Source.Selected.Index -eq 7 -and $r.Source.Mount -eq 'PREEXISTING' -and !$script:OwnedHandle.Disposed) 'Explicit ISO index and pre-existing attachment preserved'
$script:MountFailed=$true
$r=Run-Fixture 'DismSourceProbe' $iso
Assert ($r.Status -eq 'FAILED' -and !$script:Calls.Count -and (Test-Path -LiteralPath $iso -PathType Leaf)) 'Failed attachment does not touch the selected ISO'
$script:MountFailed=$false;$script:SecondIndex=$false
$script:ExpectedValue=@{Source=@{Kind='WIM_ESD';Path=$imagePath;Index=3}} | ConvertTo-Json -Compress
$script:ImageArchitecture=12
$r=Run-Fixture 'DismSourceProbe' $imagePath
Assert ($r.Source.Images[0].Status -eq 'INCOMPATIBLE' -and !$r.Source.Selected) 'Mismatched architecture is incompatible'
$script:ImageArchitecture=9;$script:ImageEdition='Core'
$r=Run-Fixture 'DismSourceProbe' $imagePath
Assert ($r.Source.Images[0].Status -eq 'INCOMPATIBLE' -and !$r.Source.Selected) 'Mismatched edition is incompatible'
$script:ImageEdition='Professional';$script:ImageVersion='10.0.26100'
$r=Run-Fixture 'DismSourceProbe' $imagePath
Assert ($r.Source.Images[0].Status -eq 'POSSIBLY_COMPATIBLE' -and !$r.Source.Selected) 'Missing revision does not choose an index'
$script:ImageVersion='10.0.26100.100'
$r=Run-Fixture 'DismSourceProbe' $imagePath
Assert ($r.Source.Images[0].Status -eq 'POSSIBLY_COMPATIBLE' -and !$r.Source.Selected) 'Older cumulative update does not choose an index'
$script:ImageVersion='10.0.26100.2468'
$script:ExpectedValue=@{AllowWindowsUpdate=$false;VerifyScanHealth=$true;VerifySfc=$true;Source=@{Kind='WIM_ESD';Path=$imagePath;Index=3}} | ConvertTo-Json -Compress
$r=Run-Fixture 'DismRestore' $imagePath
Assert ($r.Status -eq 'REPAIR_VERIFIED' -and $script:Calls.Count -eq 3 -and $script:Calls[0].Arguments -contains '/LimitAccess') 'Local DISM, scan and SFC verification use explicit fallback policy'
Assert ($script:Calls[0].Arguments -contains ('"/Source:wim:{0}:3"' -f $imagePath)) 'WIM source with Cyrillic spaces is one token'
Assert ((Get-FileHash -LiteralPath $imagePath -Algorithm SHA256).Hash -eq $sourceHash) 'Source file preserved'
$script:ExpectedValue=@{AllowWindowsUpdate=$true;VerifyScanHealth=$false;Source=@{Kind='WIM_ESD';Path=$esd;Index=3}} | ConvertTo-Json -Compress
$r=Run-Fixture 'DismRestore' $esd
Assert ($r.Status -eq 'COMPLETED_UNVERIFIED' -and $script:Calls.Count -eq 1 -and $script:Calls[0].Arguments -contains ('"/Source:esd:{0}:3"' -f $esd) -and $script:Calls[0].Arguments -notcontains '/LimitAccess') 'ESD command and Windows Update allowance without fabricated verification'
$script:ExpectedValue=@{Source=@{Kind='WINDOWS_UPDATE'}} | ConvertTo-Json -Compress
$r=Run-Fixture 'DismRestore' ''
Assert ($r.Status -eq 'COMPLETED_UNVERIFIED' -and $script:Calls.Count -eq 1 -and $script:Calls[0].Arguments -notcontains '/LimitAccess') 'Explicit Windows Update does not use LimitAccess'
$script:ExpectedValue=@{VerifyScanHealth=$true;VerifySfc=$true;Source=@{Kind='WINDOWS_UPDATE'}} | ConvertTo-Json -Compress
$script:CancelAfterRestore=$true
$r=Run-Fixture 'DismRestore' ''
Assert ($r.Status -eq 'CANCELLED' -and $r.CancelPhase -eq 'RESTORE_FINISHED' -and $r.Execution.ExitCode -eq 0 -and $script:Calls.Count -eq 1) 'Cancellation waits for RestoreHealth and skips verification'
$script:CancelAfterRestore=$false
$script:BlockedPreflight=$true
$r=Run-Fixture 'DismRestore' ''
Assert ($r.Status -eq 'BLOCKED' -and !$script:Calls.Count) 'Existing preflight remains mandatory before RestoreHealth'
$script:BlockedPreflight=$false
$script:ExpectedValue=$null
$r=Run-Fixture 'SfcRestore' ''
Assert ($r.Status -eq 'REPAIR_VERIFIED' -and $script:Calls[0].Arguments -contains '/scannow' -and $script:Calls[1].Arguments -contains '/verifyonly') 'Explicit SFC restore and second verification'
$systemFile=Join-Path $fixture 'Тестовый файл.dll'
[IO.File]::WriteAllText($systemFile,'SYNTHETIC DLL')
$r=Run-Fixture 'SfcVerifyFile' $systemFile
Assert ($r.Status -eq 'SYSTEM_CHECK' -and $script:Calls.Count -eq 1 -and $script:Calls[0].Arguments -contains ('"/verifyfile={0}"' -f $systemFile)) 'Single-file verify is a quoted, non-repairing command'
$r=Run-Fixture 'SfcRepairFile' $systemFile
Assert ($r.Status -eq 'REPAIR_VERIFIED' -and $script:Calls.Count -eq 2 -and $script:Calls[0].Arguments -contains ('"/scanfile={0}"' -f $systemFile) -and $script:Calls[1].Arguments -contains ('"/verifyfile={0}"' -f $systemFile)) 'Single-file repair verified on the same explicit target'
'PASS new DISM sources, ISO ownership, C3 one-way safety and SFC variants: '+$n

$script:PreviousFixture=@{Path='C:\Windows.old';Status='OBSERVED';Bytes='4096';FreeBytes='4096'}
$r=Run-Fixture 'PreviousWindowsCleanup' '' 0 $false $false
Assert ($r.Status -eq 'FAILED' -and !$script:Calls.Count) 'Windows.old cleanup requires elevation'
$r=Run-Fixture 'PreviousWindowsCleanup' ''
Assert ($r.Status -eq 'PARTIAL' -and $script:Calls.Count -eq 1 -and $r.Previous.Status -eq 'OBSERVED') 'successful process alone does not verify that Windows.old was removed'
Assert ($script:Calls[0].Name -eq 'cleanmgr.exe' -and $script:Calls[0].Arguments[0] -eq '/autoclean' -and $script:Calls[0].Arguments[2] -eq $env:SystemDrive.TrimEnd(':')) 'Windows cleanup is targeted to the actual system drive'
$r=Run-Fixture 'PreviousWindowsCleanup' '' 3010
Assert ($r.Status -eq 'REBOOT_REQUIRED' -and $script:Calls.Count -eq 1) 'Windows.old cleanup awaiting restart'
$script:PreviousAfterFixture=@{Path='C:\Windows.old';Status='NOT_PRESENT';Bytes='0';FreeBytes='7000'}
$r=Run-Fixture 'PreviousWindowsCleanup' ''
Assert ($r.Status -eq 'CLEANUP_VERIFIED' -and $r.FreeSpaceDelta -eq '2904') 'remaining installation and actual free space are independently checked'
$script:PreviousAfterFixture=$null
$script:PreviousFixture=@{Path='C:\Windows.old';Status='NOT_PRESENT';Bytes='0';FreeBytes='7000'}
$r=Run-Fixture 'PreviousWindowsCleanup' ''
Assert ($r.Status -eq 'PREVIOUS_ABSENT' -and !$script:Calls.Count) 'no cleanup command for absent previous installation'
$script:PreviousFixture=@{Path='C:\Windows.old';Status='OBSERVED';Bytes='4096';FreeBytes='4096'}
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
