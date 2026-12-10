# Fixture-only tests of the actual guard and dispatch code. No Windows volume is used.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$source=Join-Path $root 'embedded/WinStateDiag/StorageOptimization.ps1'
$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$parseErrors)
if ($parseErrors.Count) { throw 'StorageOptimization.ps1 has syntax errors.' }
$number=1
foreach ($def in $ast.EndBlock.Statements) {
    if ($def -is [Management.Automation.Language.FunctionDefinitionAst]) {
        $definition=$def.Extent.Text.Replace('Global\EXPC.WinDiag.StorageOptimization.','Local\EXPC.WinDiag.FixtureStorage.')
        . ([scriptblock]::Create($definition))
    }
}
$fixture=Join-Path $root ('target/storage-optimization-fixtures/'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($fixture)
$diskKey='a'*64
$volumeKey='b'*64
$boot='2026-12-06T07:30:00.0000000Z'
$marker=Join-Path $fixture ($diskKey+'.pending')
$request=[pscustomobject]@{
    disk_key=$diskKey; volume_key=$volumeKey; action='ReTrim'; bus='NVMe'; media='SSD'
    letter='Q'; fs='NTFS'; offset=[long]1048576; state_dir=$fixture
    cancel_path=(Join-Path $fixture 'fixture.cancel')
}
$nativeVolume = [pscustomobject]@{ tag='EXPLICIT FAKE VOLUME' }
function Reset-Mock {
    $script:records=[Collections.Generic.List[object]]::new()
    $script:calls=0
    $script:admin=$true
    $script:busy=$false
    $script:mode='success'
    $script:disk=@{key=$diskKey;index=41;direct=$true;media=$request.media;bus=$request.bus;health_state='Healthy'}
    $script:volume=@{key=$volumeKey;disk_key=$diskKey;offset=$request.offset;letter=$request.letter;fs='NTFS';ready=$true;trim=@{supported=$true}}
    $script:fsPolicy=@{NTFS=$true}
    if ([IO.File]::Exists($marker)) { [IO.File]::Delete($marker) }
    if ([IO.File]::Exists($request.cancel_path)) { [IO.File]::Delete($request.cancel_path) }
}
function Test-Administrator { $script:admin }
function Read-Inventory([bool]$readSettings) {
    if ($readSettings) { throw 'Execution must probe the exact fresh target without settings side work' }
    @{
        snapshot=@{disk_key=$diskKey; boot=$boot; disks=@($script:disk); volumes=@($script:volume); at='fixture'; trim_policy=$script:fsPolicy}
        native=@{$volumeKey=$nativeVolume}; disks=@(@{Number=41})
    }
}
function Get-StorageJob {
    param($Disk,$Volume)
    if ($script:busy) { [pscustomobject]@{JobState='Running'} }
}
function Send-Record($tag,$data) {
    $script:records.Add([pscustomobject]@{tag=$tag; data=$data})
}
function Optimize-Volume {
    [CmdletBinding(SupportsShouldProcess)]
    param($InputObject,[switch]$AsJob,[switch]$Analyze,[switch]$Defrag,[switch]$ReTrim)
    $script:calls++
    if ($InputObject -ne $nativeVolume -or -not $AsJob -or -not $VerbosePreference -or -not $PSBoundParameters.ContainsKey('Confirm') -or $PSBoundParameters.Confirm) { throw 'Target or switches differ' }
    $activeActions=@('Analyze','Defrag','ReTrim' | Where-Object { $PSBoundParameters.ContainsKey($_) })
    if ($activeActions.Count -ne 1 -or $activeActions[0] -cne $request.action) { throw 'Action was not explicit and exclusive' }
    switch ($script:mode) {
        success { Start-Job -Name 'EXPC synthetic optimizer' -ScriptBlock { Write-Verbose 'Fixture measured fragmentation: 3%' -Verbose } }
        failure { throw [ComponentModel.Win32Exception]::new(123, 'Synthetic provider failure') }
        cancel {
            [IO.File]::WriteAllText($request.cancel_path,'fixture requested cancellation')
            Start-Job -Name 'EXPC synthetic optimizer' -ScriptBlock { Start-Sleep -Seconds 30 }
        }
    }
}
function Check($condition,[string]$label) {
    if (-not $condition) { throw $label }
    $script:number++
}
function Invoke-Mock([string]$status,[string]$reason,[int]$calls) {
    Optimize-RequestedVolume $request
    $result=@($script:records|Where-Object tag -eq 'WD_OPT_RESULT')[-1].data
    Check ($script:calls -eq $calls) "Expected $calls fixture dispatches, got $script:calls"
    Check ($result.status -eq $status) "Expected $status, got $($result.status): $($result.detail)"
    if ($reason) { Check ($result.detail -eq $reason) "Expected $reason, got $($result.detail)" }
    return $result
}

Reset-Mock
$null=Invoke-Mock 'Completed' 'WINDOWS_JOB_COMPLETED' 1
Check (-not [IO.File]::Exists($marker)) 'A confirmed success released the per-disk marker'
Check (@($script:records|Where-Object tag -eq 'WD_OPT_BEFORE').Count -eq 1) 'Snapshot was recorded before dispatch'
Check (@($script:records|Where-Object tag -eq 'WD_OPT_DETAIL').Count -eq 1) 'Measured provider details are stored once'

Reset-Mock
$admin=$false
$denied=Invoke-Mock 'Blocked' 'ADMIN_REQUIRED' 0
Check ($denied.code -eq 5) 'Missing administrator rights are recorded'

foreach($field in 'letter','offset','fs','key','disk_key') {
    Reset-Mock
    $volume[$field]='CHANGED'
    $null=Invoke-Mock 'Blocked' 'TARGET_CHANGED' 0
}
Reset-Mock
$volume.ready=$false
$null=Invoke-Mock 'Blocked' 'SUPPORT_OR_ACCESS_CHANGED' 0
Reset-Mock
$volume.trim.supported=$null
$null=Invoke-Mock 'Blocked' 'SUPPORT_OR_ACCESS_CHANGED' 0
Reset-Mock
$fsPolicy.NTFS=$false
$null=Invoke-Mock 'Blocked' 'SUPPORT_OR_ACCESS_CHANGED' 0
Reset-Mock
$busy=$true
$null=Invoke-Mock 'Blocked' 'DISK_BUSY' 0
Reset-Mock
[IO.File]::WriteAllText($request.cancel_path,'fixture cancelled before start')
$null=Invoke-Mock 'Cancelled' 'CANCELLED_BEFORE_START' 0
Reset-Mock
[IO.File]::WriteAllText($marker,$boot)
$null=Invoke-Mock 'Blocked' 'PREVIOUS_STOP_UNVERIFIED' 0
Reset-Mock
$mode='failure'
$failed=Invoke-Mock 'StopUnverified' '' 1
Check ($null -ne $failed.code -and $failed.detail -match 'Synthetic provider failure') 'Provider failure retains its real fixture code and explanation'
Check ([IO.File]::Exists($marker)) 'A provider failure leaves the protection marker'
Reset-Mock
$mode='cancel'
$null=Invoke-Mock 'StopUnverified' 'WINDOWS_JOB_STOP_UNVERIFIED' 1
Check ([IO.File]::Exists($marker)) 'Stopping a local job does not prove the Windows service stopped'
Reset-Mock
$request.media='HDD'
$request.bus='SATA'
foreach($method in 'Analyze','Defrag') {
    $request.action=$method
    Reset-Mock
    $null=Invoke-Mock 'Completed' 'WINDOWS_JOB_COMPLETED' 1
}
Reset-Mock
$request.action='ReTrim'
$null=Invoke-Mock 'Blocked' 'SUPPORT_OR_ACCESS_CHANGED' 0

Get-Job -Name 'EXPC synthetic optimizer' -ErrorAction SilentlyContinue | Remove-Job -ErrorAction SilentlyContinue
Write-Output "$number storage optimization fixture checks PASS"
