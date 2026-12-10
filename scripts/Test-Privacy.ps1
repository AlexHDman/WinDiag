# Registry and machine state are mocked. Only the test receipt is written.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$dir=Join-Path $root ('target/privacy-fixtures/'+[guid]::NewGuid().ToString('N'))
$script:ReceiptPath=Join-Path $dir 'policies-v1.json'
$PrivacyRequest=$null
$source=[IO.File]::ReadAllText((Join-Path $root 'embedded/WinStateDiag/Privacy.ps1'))
$source=$source.Replace('Global\EXPC.WinDiag.Privacy',('Local\EXPC.FixturePrivacy.'+[guid]::NewGuid().ToString('N')))
. ([scriptblock]::Create($source))
$script:Registry=@{}
$script:Writes=0
$script:Environment=@{Supported=$true;Build=26100; Edition='Professional'; Managed='LOCAL';Sid='SYNTHETIC';Admin=$true;Boot='boot-a'}
function Get-PrivacyEnvironment { $script:Environment }
function Get-PrivacyPolicySources { if ($script:PolicySources) { $script:PolicySources } else { @{} } }
function Get-PrivacyReceiptPath { $script:ReceiptPath }
function Read-PrivacyValue($Rule, [bool]$OtherHive=$false) {
    $id=if ($OtherHive) {'other-'+$Rule.Id}else{$Rule.Id}
    if($script:Registry.ContainsKey($id)){return $script:Registry[$id].Clone()}
    @{Present=$false; Kind='MISSING'; Value=$null}
}
function Set-PrivacyValue($Rule,[bool]$Restrict) {
    $script:Writes++
    if ($Rule.Id -eq $script:WriteFailure) {throw 'synthetic failure'}
    if($Restrict){$script:Registry[$Rule.Id]=@{Present=$true;Kind='DWord';Value=$Rule.Value}}
    else{$script:Registry.Remove($Rule.Id)}
}
$n=0
function Assert($ok,$why){if(!$ok){throw $why};$script:n++}
function Change([string]$Id,[string]$From='UNCONFIGURED',[bool]$Restrict=$true) {@{id=$Id;from=$From;restrict=$Restrict}}
$r=Invoke-Privacy Probe @()
Assert ($r.Status -eq 'READY' -and $r.Rows.Count -eq 5 -and !$script:Writes -and !(Test-Path -LiteralPath $script:ReceiptPath)) 'Read-only discovery'
Assert (@($r.Rows | Where-Object Scope -EQ 'USER').Count -eq 1) 'Only Tailored is user scope'
$script:Environment.Managed='ORGANIZATION'
$r=Invoke-Privacy Apply @((Change 'diagnostics'))
Assert ($r.Results[0].Result -eq 'ORGANIZATION' -and !$script:Writes) 'Managed Windows refusal'
$script:Environment.Managed='UNCONFIRMED'
$r=Invoke-Privacy Apply @((Change 'tailored'))
Assert ($r.Results[0].Result -eq 'UNCONFIRMED' -and !$script:Writes) 'Indeterminate management refusal'
foreach ($managed in @('DOMAIN','MDM','DIRECTORY_JOINED','WORKPLACE_REGISTERED')) {
    $script:Environment.Managed=$managed
    $r=Invoke-Privacy Apply @((Change 'tips'))
    Assert ($r.Management -eq $managed -and $r.Results[0].Result -eq $managed -and !$script:Writes) "Management source $managed blocks writes"
}
$script:Environment.Managed='LOCAL'
$script:PolicySources=@{tips='LOCAL_GPO'}
$r=Invoke-Privacy Apply @((Change 'tips'))
$row=$r.Rows | Where-Object Id -EQ 'tips'
Assert ($row.Origin -eq 'LOCAL_GPO' -and $r.Results[0].Result -eq 'LOCAL_GPO' -and !$script:Writes) 'Local GPO evidence blocks writes even with a missing value'
$script:PolicySources=@{USER='PROBE_ACCESS_DENIED'}
$r=Invoke-Privacy Apply @((Change 'tailored'))
Assert ($r.Results[0].Result -eq 'PROBE_ACCESS_DENIED' -and !$script:Writes) 'Access denied remains distinguishable'
$script:PolicySources=@{}
$script:Environment.Admin=$false
$r=Invoke-Privacy Apply @((Change 'tips'))
Assert ($r.Results[0].Result -eq 'ADMIN_REQUIRED' -and !$script:Writes) 'Machine operation refuses unavailable or cancelled elevation'
$script:Environment.Admin=$true
$script:Environment.Supported=$false
$r=Invoke-Privacy Apply @((Change 'tips'))
Assert ($r.Results[0].Result -eq 'UNSUPPORTED' -and !$script:Writes) 'Unsupported edition refusal'
$script:Environment.Supported=$true
$script:Registry['other-diagnostics']=@{Present=$true;Kind='DWord';Value=3}
$r=Invoke-Privacy Apply @((Change 'diagnostics'))
Assert ($r.Results[0].Result -eq 'EXTERNAL_POLICY' -and !$script:Writes) 'User telemetry policy takes precedence'
$script:Registry.Clear()
$script:WriteFailure='tips'
$r=Invoke-Privacy Apply @((Change 'diagnostics'),(Change 'tips'))
Assert ($r.Results[0].Result -eq 'APPLIED' -and $r.Results[1].Result -eq 'UNCONFIRMED') 'Per-row success and failure states'
$savedState=[IO.File]::ReadAllText($script:ReceiptPath) | ConvertFrom-Json
Assert ($savedState.Items.diagnostics.Original.Kind -eq 'MISSING' -and !$savedState.Items.diagnostics.Original.Present) 'The saved original precedes writes'
Assert ($savedState.Items.tips.Phase -eq 'APPLY_PENDING' -and !$script:Registry.ContainsKey('tips')) 'An interrupted change is never labelled applied'
$writes=$script:Writes
$r=Invoke-Privacy Apply @((Change 'diagnostics' 'RESTRICTED'))
Assert ($r.Results[0].Result -eq 'NO_CHANGE' -and $writes -eq $script:Writes) 'No-op runs no write'
$script:Environment.Boot='boot-b'
$r=Invoke-Privacy Probe @()
Assert ($r.AfterBootVerified -eq $false -and !$r.RebootRequired) 'Re-open after boot reports incomplete readback without a fictitious reboot'
$r=Invoke-Privacy Apply @((Change 'diagnostics' 'RESTRICTED' $false))
Assert ($r.Results[0].Result -eq 'RESTORED' -and !$script:Registry.ContainsKey('diagnostics')) 'Restore the absence of the policy'
$script:WriteFailure=$null
$r=Invoke-Privacy Apply @((Change 'advertising'))
Assert ($r.Results[0].Result -eq 'APPLIED') 'A second setting has an independent receipt'
$row=$r.Rows | Where-Object Id -EQ 'advertising'
Assert ($row.Origin -eq 'WINDIAG' -and $row.Dword -eq 1 -and $row.Mechanism -like '*DisabledByGroupPolicy*') 'Only matching WinDiag receipt proves its own write'
$script:Registry['feedback']=@{Present=$true;Kind='DWord';Value=1}
$r=Invoke-Privacy Probe @()
$row=$r.Rows | Where-Object Id -EQ 'feedback'
Assert ($row.Origin -eq 'UNKNOWN' -and $row.Reason -eq 'EXTERNAL_POLICY') 'Registry value alone does not prove organization management'
$script:Registry.advertising.Value=0
$writes=$script:Writes
$r=Invoke-Privacy Apply @((Change 'advertising' 'RESTRICTED' $false))
Assert ($r.Results[0].Result -eq 'EXTERNAL_CHANGE' -and $script:Registry.advertising.Value -eq 0 -and $writes -eq $script:Writes) 'Rollback never overwrites an external value'
$r=Invoke-Privacy Apply @((Change 'advertising'),(Change 'advertising'))
Assert ($r.Status -eq 'ERROR' -and $r.Error -eq 'INVALID_CHANGE' -and $writes -eq $script:Writes) 'Duplicate rows fail closed'
"PASS Privacy fixture assertions: $n"
