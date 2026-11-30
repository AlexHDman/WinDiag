[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Evidence)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'embedded\HardwareSupport\Detection.ps1')
. (Join-Path $root 'embedded\HardwareSupport\Install.ps1')
$m=Get-Content -LiteralPath (Join-Path $root 'embedded\HardwareSupport\manifest.json') -Raw | ConvertFrom-Json
[IO.Directory]::CreateDirectory($Evidence)|Out-Null
$script:passed=0
function Check($Value,[string]$Name){if(-not $Value){throw "FAIL: $Name"};$script:passed++;"PASS $Name"}
$cases=@(
 @($false,$true,2,0,'','ABSENT'),
 @($false,$false,2,0,'','INITIALIZATION_ERROR'),
 @($true,$true,2,0,'2.2.0','INITIALIZATION_ERROR'),
 @($true,$true,5,0,'2.2.0','ACCESS_DENIED'),
 @($false,$false,5,0,'','ACCESS_DENIED'),
 @($true,$true,577,0,'2.2.0','BLOCKED_BY_WINDOWS'),
 @($true,$true,2,1275,'2.2.0','BLOCKED_BY_WINDOWS'),
 @($true,$true,0,0,'2.2.0.0','ACCESSIBLE'),
 @($true,$true,0,0,'2.1.0','INCOMPATIBLE'),
 @($true,$true,0,0,'unknown','INITIALIZATION_ERROR'),
 @($false,$true,-1,0,'','INITIALIZATION_ERROR')
)
foreach($c in $cases){Check ((Resolve-WsdPawnState $c[0] $c[1] $c[2] $c[3] $c[4]) -eq $c[5]) ('classification '+$c[5]+' / '+$c[2])}
Check ((Resolve-WsdInstallExit 0)-eq 'INSTALLED') 'installer exit zero'
Check ((Resolve-WsdInstallExit 3010)-eq 'REBOOT_REQUIRED') 'reboot required, never auto reboot'
Check ((Resolve-WsdInstallExit 1223)-eq 'CANCELLED') 'UAC cancellation'
Check ((Resolve-WsdInstallExit 5)-eq 'INSTALLER_ERROR') 'installer denied'
$installer=Join-Path $root 'third_party\PawnIO-2.2.0\PawnIO_setup.exe'
$verified=Test-WsdInstaller $installer $m.installer
Check ($verified.signature -eq 'Valid') 'real offline installer SHA256 / Authenticode / publisher'
$bad=Join-Path $Evidence ('tampered-'+[guid]::NewGuid().ToString('N')+'.exe')
[IO.File]::WriteAllBytes($bad,[byte[]](0,1,2,3))
$rejected=$false
try{Test-WsdInstaller $bad $m.installer|Out-Null}catch{$rejected=$true}
Check $rejected 'tampered installer refused'
$wrong=$m.installer|ConvertTo-Json|ConvertFrom-Json;$wrong.thumbprint='0000000000000000000000000000000000000000'
$rejected=$false
try{Test-WsdInstaller $installer $wrong|Out-Null}catch{$rejected=$true}
Check $rejected 'wrong publisher certificate refused'
$dll=Join-Path $root 'third_party\LibreHardwareMonitorLib-0.9.6\lib\LibreHardwareMonitorLib.dll'
Check ((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash -eq $m.lhm_sha256) 'actual consumer DLL pinned'
$asm=[Reflection.Assembly]::LoadFrom($dll)
$modules=Test-WsdLhmModules $asm $m
Check ($modules.Count -eq 12) '12 exact official module matches'
$modules|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $Evidence 'module-verification.json') -Encoding UTF8
$actual=Get-WsdPawnIo
$actual|ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $Evidence 'actual-pawnio.json') -Encoding UTF8
Check ($actual.state -in @('ACCESSIBLE','ACCESS_DENIED','ABSENT','INCOMPATIBLE','BLOCKED_BY_WINDOWS','INITIALIZATION_ERROR')) 'actual detector has explicit state'
Get-WsdHardwareIdentity | ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $Evidence 'identity.json') -Encoding UTF8
# Negative entry-point tests: no test below can start an installer.
function Get-WsdPawnIo { [ordered]@{state=$script:fixtureState;open_message='fixture';boot_id='fixture';reader_gate='READY'} }
$script:fixtureState='ACCESSIBLE'
$out=Invoke-WsdPawnInstall 'must-not-exist.exe' (Join-Path $Evidence 'already-present') $m
$result=($out|Where-Object {$_ -like 'WSD_HW_RESULT *'}|Select-Object -Last 1).Substring(14)|ConvertFrom-Json
Check ($result.state -eq 'ALREADY_INSTALLED') 'entry point skips installed driver even with absent setup'
$script:fixtureState='ACCESS_DENIED'
$out=Invoke-WsdPawnInstall 'must-not-exist.exe' (Join-Path $Evidence 'denied') $m
$result=($out|Where-Object {$_ -like 'WSD_HW_RESULT *'}|Select-Object -Last 1).Substring(14)|ConvertFrom-Json
Check ($result.state -eq 'PERMISSION_BLOCKED' -and $null -eq $result.exit_code) 'entry point never reinstalls on access denied'
$script:fixtureState='ABSENT'
$out=Invoke-WsdPawnInstall $bad (Join-Path $Evidence 'tampered-entry') $m
$result=($out|Where-Object {$_ -like 'WSD_HW_RESULT *'}|Select-Object -Last 1).Substring(14)|ConvertFrom-Json
Check ($result.state -eq 'VERIFICATION_FAILED' -and $null -eq $result.exit_code) 'entry point refuses corrupted setup before execution'
$fixture=[pscustomobject]@{reader_gate='READY';boot_id='fixture';lease_path=(Join-Path $Evidence ('lease-'+[guid]::NewGuid().ToString('N')+'.json'))}
$lease=Open-WsdHardwareLease $fixture
$rejected=$false;try{Open-WsdHardwareLease $fixture|Out-Null}catch{$rejected=$true}
Check $rejected 'exclusive protected lease prevents replacement'
Close-WsdHardwareLease $lease $true
Check (-not(Test-Path -LiteralPath $fixture.lease_path)) 'successful cleanup removes only own lease'
$lease=Open-WsdHardwareLease $fixture
Close-WsdHardwareLease $lease $false
Check (Test-Path -LiteralPath $fixture.lease_path) 'uncertain cleanup preserves blocking evidence'
# Exercise the real install entry point; only the process execution and device probe are replaced.
function Find-WsdWinGet { if($script:WinGetProvided){'synthetic-winget.exe'} }
function Get-WsdPawnIo {
    $script:ProbeCount++
    [ordered]@{state=$script:fixtureState;open_message='fixture';boot_id='fixture';reader_gate=$script:Gate;reader_gate_reason='fixture'}
}
function Invoke-WsdPawnInstallerProcess($Start,$LogDirectory,$Attempt) {
    $script:ProcessCalls+= $Start
    if ($Attempt.source -eq 'winget') {
        if ($script:WinGetStartError) { throw [ComponentModel.Win32Exception]::new($script:WinGetStartError) }
        $Attempt.exit_code=$script:WinGetExitCode
        if ($script:DriverAfterWinGet) { $script:fixtureState=$script:DriverAfterWinGet }
    } else {
        $Attempt.exit_code=$script:BundledExitCode
        if ($script:DriverAfterBundle) { $script:fixtureState=$script:DriverAfterBundle }
    }
}
function Get-WsdPawnRestartEvidence($Probe) { $script:RestartEvidence }
function Reset-InstallFixture {
    $script:fixtureState='ABSENT'
    $script:Gate='READY'
    $script:ProbeCount=0
    $script:RestartEvidence=$null
    $script:ProcessCalls=@()
    $script:WinGetProvided=$true
    $script:WinGetStartError=0
    $script:WinGetExitCode=0
    $script:BundledExitCode=0
    $script:DriverAfterWinGet=$null
    $script:DriverAfterBundle=$null
}
function Mock-Online([string]$Name, [string]$Setup=$installer) {
    $output=Invoke-WsdPawnInstall $Setup (Join-Path $Evidence $Name) $m -Online
    $script:StageEvents=@($output | Where-Object { $_ -like 'WSD_HW_PROGRESS *' })
    ($output | Where-Object { $_ -like 'WSD_HW_RESULT *' } | Select-Object -Last 1).Substring(14)|ConvertFrom-Json
}

$expected='install --id namazso.PawnIO --exact --source winget --silent --disable-interactivity --accept-package-agreements --accept-source-agreements'
foreach ($source in @('winget','embedded')) {
    $start=New-WsdPawnInstallerStart 'signed-setup.exe' $source $true
    $argsExpected=if ($source -eq 'winget') {$expected}else{'-install -silent'}
    Check ($start.Arguments -ceq $argsExpected -and !$start.UseShellExecute -and $start.CreateNoWindow -and !$start.Verb) ('exact silent arguments, elevated token and no console: '+$source)
    $start=New-WsdPawnInstallerStart 'signed-setup.exe' $source $false
    Check ($start.Verb -eq 'runas' -and $start.UseShellExecute -and $start.WindowStyle -eq 'Hidden' -and !$start.RedirectStandardOutput) ('standard Windows elevation: '+$source)
}
Reset-InstallFixture
$script:fixtureState='ACCESSIBLE'
$reply=Mock-Online 'already-accessible' 'must-not-exist.exe'
Check ($reply.state -eq 'ALREADY_INSTALLED' -and $script:ProcessCalls.Count -eq 0 -and $script:ProbeCount -eq 1) 'accessible driver skips both installers'
Reset-InstallFixture
$script:Gate='BLOCKED_UNCERTAIN_CLEANUP'
$reply=Mock-Online 'reader-gate'
Check ($reply.state -eq 'PERMISSION_BLOCKED' -and $script:ProcessCalls.Count -eq 0) 'uncertain reader cleanup prevents installation'
Reset-InstallFixture
$script:DriverAfterWinGet='ACCESSIBLE'
$reply=Mock-Online 'online-success'
Check ($reply.state -eq 'INSTALLED' -and $reply.source -eq 'winget' -and $reply.after.state -eq 'ACCESSIBLE' -and $script:ProbeCount -eq 2 -and $script:ProcessCalls.Count -eq 1 -and $script:ProcessCalls[0].Arguments -ceq $expected) 'online silent command and independent driver verification'
Check (($script:StageEvents -join ' ') -match 'InstallingWinGet.*VerifyingDriver') 'online progress reports install then verification'
Reset-InstallFixture
$script:WinGetProvided=$false
$script:DriverAfterBundle='ACCESSIBLE'
$reply=Mock-Online 'no-winget'
Check ($reply.source -eq 'embedded' -and $reply.state -eq 'INSTALLED' -and $reply.attempts[0].state -eq 'WINGET_UNAVAILABLE' -and $script:ProcessCalls.Count -eq 1 -and $script:ProcessCalls[0].Arguments -ceq '-install -silent') 'one bundled attempt without WinGet'
Check ($reply.verification.signature -eq 'Valid' -and $reply.verification.sha256 -eq $m.installer.sha256 -and $script:ProbeCount -eq 3) 'fallback hash, signature and actual-class probe sequence'
Check (($script:StageEvents -join ' ') -match 'VerifyingFile.*InstallingBundled.*VerifyingDriver') 'fallback progress sequence'
foreach($case in @(@('8A150107','NETWORK_UNAVAILABLE'),@('80072EFD','NETWORK_UNAVAILABLE'),@('8A150012','SOURCE_UNAVAILABLE'),@('8A150045','SOURCE_UNAVAILABLE'),@('8A15004B','SOURCE_UNAVAILABLE'))) {
    Reset-InstallFixture
    $script:WinGetExitCode=[Convert]::ToInt32($case[0],16)
    $script:DriverAfterBundle='ACCESSIBLE'
    $reply=Mock-Online $case[0]
    Check ($reply.state -eq 'INSTALLED' -and $reply.attempts.Count -eq 2 -and $reply.attempts[0].state -eq $case[1] -and $reply.attempts[0].exit_code_hex -eq ('0x'+$case[0]) -and $script:ProcessCalls.Count -eq 2) ('one automatic fallback for '+$case[0])
}
foreach($case in @(@('8A15010C','CANCELLED'),@('8A150109','REBOOT_REQUIRED'),@('8A15010F','INSTALLER_ERROR'),@('8A150011','INSTALLER_ERROR'),@('8A15005E','INSTALLER_ERROR'),@('8A150041','INSTALLER_ERROR'))) {
    Reset-InstallFixture
    $script:WinGetExitCode=[Convert]::ToInt32($case[0],16)
    $reply=Mock-Online $case[0]
    Check ($reply.state -eq $case[1] -and $reply.exit_code -eq $script:WinGetExitCode -and $reply.attempts.Count -eq 1 -and $script:ProbeCount -eq 2) ('terminal exit with no second installation: '+$case[0])
}
Reset-InstallFixture
$script:DriverAfterWinGet='ACCESS_DENIED'
$reply=Mock-Online 'unverified-access'
Check ($reply.state -eq 'INSTALLED_NOT_READY' -and $reply.after.state -eq 'ACCESS_DENIED' -and $script:ProcessCalls.Count -eq 1) 'exit zero does not imply access and cannot trigger fallback'
Reset-InstallFixture
$script:DriverAfterWinGet='INITIALIZATION_ERROR'
$script:RestartEvidence='PawnIO CM_PROB_NEED_RESTART (14)'
$reply=Mock-Online 'winget-normalized-reboot'
Check ($reply.state -eq 'REBOOT_REQUIRED' -and $reply.reboot_required -and $reply.exit_code -eq 0 -and $reply.restart_evidence -eq $script:RestartEvidence -and $script:ProcessCalls.Count -eq 1) 'device-specific reboot evidence after a WinGet zero'
Reset-InstallFixture
$script:WinGetExitCode=[Convert]::ToInt32('8A150045',16)
$script:DriverAfterWinGet='ACCESSIBLE'
$reply=Mock-Online 'device-now-accessible'
Check ($reply.state -eq 'ALREADY_INSTALLED' -and $script:ProcessCalls.Count -eq 1) 'fallback rechecks device and skips when it became accessible'
Reset-InstallFixture
$script:WinGetStartError=2
$script:DriverAfterBundle='ACCESSIBLE'
$reply=Mock-Online 'winget-disappeared'
Check ($reply.state -eq 'INSTALLED' -and $reply.attempts[0].start_error -eq 2 -and $script:ProcessCalls.Count -eq 2) 'file missing at launch still allows one fallback'
Reset-InstallFixture
$script:WinGetStartError=1223
$reply=Mock-Online 'uac-declined'
Check ($reply.state -eq 'CANCELLED' -and $reply.start_error -eq 1223 -and $script:ProcessCalls.Count -eq 1) 'declined UAC is terminal'
Reset-InstallFixture
$script:WinGetProvided=$false
$script:BundledExitCode=3010
$reply=Mock-Online 'bundle-deferred'
Check ($reply.state -eq 'REBOOT_REQUIRED' -and $reply.reboot_required -and $reply.exit_code -eq 3010 -and $script:ProcessCalls.Count -eq 1 -and $script:ProbeCount -eq 3) 'offline reboot is reported and does not start another setup'
Reset-InstallFixture
$script:WinGetProvided=$false
$script:BundledExitCode=5
$reply=Mock-Online 'bundle-error'
Check ($reply.state -eq 'INSTALLER_ERROR' -and $reply.exit_code -eq 5 -and $script:ProcessCalls.Count -eq 1) 'actual bundle exit recorded on failure'
Reset-InstallFixture
$script:WinGetProvided=$false
$reply=Mock-Online 'offline-tampered' $bad
Check ($reply.state -eq 'VERIFICATION_FAILED' -and $script:ProcessCalls.Count -eq 0) 'tampered fallback rejected before process launch'
Check ((Resolve-WsdInstallExit 1641) -eq 'REBOOT_REQUIRED') 'installer initiated restart is reported as requiring restart'

$summary=[ordered]@{status='PASS';tests=$script:passed;windows_powershell=$PSVersionTable.PSVersion.ToString();actual_state=$actual.state;installer_execution='MOCKED';uac='MOCKED';physical_sensor_live='NOT RUN'}
$summary|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $Evidence 'summary.json') -Encoding UTF8
$summary|ConvertTo-Json
