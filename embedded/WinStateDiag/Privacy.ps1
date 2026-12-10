# Registry values below are the Windows Administrative Templates mappings.
function Get-PrivacyRules {
    $policy = 'SOFTWARE\Policies\Microsoft\Windows\'
    @(
        @{Id='diagnostics'; Scope='MACHINE'; Key=($policy+'DataCollection'); Name='AllowTelemetry'; Value=1; Build=10240; Machine=$true}
        @{Id='advertising'; Scope='MACHINE'; Key=($policy+'AdvertisingInfo'); Name='DisabledByGroupPolicy'; Value=1; Build=14393; Machine=$true}
        @{Id='tailored'; Scope='USER'; Key=($policy+'CloudContent'); Name='DisableTailoredExperiencesWithDiagnosticData'; Value=1; Build=15063; Machine=$false}
        @{Id='tips'; Scope='MACHINE'; Key=($policy+'CloudContent'); Name='DisableSoftLanding'; Value=1; Build=14393; Machine=$true}
        @{Id='feedback'; Scope='MACHINE'; Key=($policy+'DataCollection'); Name='DoNotShowFeedbackNotifications'; Value=1; Build=14393; Machine=$true}
    )
}

function Read-PrivacyValue($Rule, [bool]$OtherHive=$false) {
    $hive = if ($Rule.Machine -xor $OtherHive) { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }
    $key = $hive.OpenSubKey($Rule.Key, $false)
    try {
        if ($key -and $key.GetValueNames() -contains $Rule.Name) {
            return @{Present=$true; Kind=[string]$key.GetValueKind($Rule.Name); Value=$key.GetValue($Rule.Name,$null,'DoNotExpandEnvironmentNames')}
        }
        @{Present=$false; Kind='MISSING'; Value=$null}
    } finally { if ($key) { $key.Dispose() } }
}

function Get-PrivacyEnvironment([string]$MdmStatus) {
    $system = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 5 -ErrorAction Stop
    $os = Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 5 -ErrorAction Stop
    $edition = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).EditionID
    $supported = [int]$os.ProductType -eq 1 -and $os.Version -like '10.*' -and
        $edition -match '^(Professional(N|EducationN?|WorkstationN?)?|Enterprise(N|S|SN|Subscription|SubscriptionN)?|EducationN?|IoTEnterprise(S|SK)?)$'
    $join = @{}
    if ($supported) {
        $dsreg = Join-Path ([Environment]::GetFolderPath('Windows')) 'System32\dsregcmd.exe'
        $joinOutput = & $dsreg /status 2>$null
        if ($LASTEXITCODE -eq 0) {
            foreach ($line in $joinOutput) {
                if ($line -match '^\s*(AzureAdJoined|EnterpriseJoined|WorkplaceJoined|DomainJoined)\s*:\s*(YES|NO)\s*$') {
                    $join[$Matches[1]] = $Matches[2]
                }
            }
        }
    }
    $managed = if ($system.PartOfDomain -or $join.DomainJoined -eq 'YES') {'DOMAIN'}
        elseif ($MdmStatus -eq 'REGISTERED') {'MDM'}
        elseif ($join.AzureAdJoined -eq 'YES' -or $join.EnterpriseJoined -eq 'YES') {'DIRECTORY_JOINED'}
        elseif ($join.WorkplaceJoined -eq 'YES') {'WORKPLACE_REGISTERED'}
        elseif ($MdmStatus -eq 'NOT_REGISTERED' -and $null -ne $system.PartOfDomain -and $join.Count -eq 4) {'LOCAL'}
        else {'UNCONFIRMED'}
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        @{
            Supported=$supported; Build=[int]$os.BuildNumber; Edition=$edition; Managed=$managed
            Mdm=$MdmStatus
            Sid=$identity.User.Value
            Admin=([Security.Principal.WindowsPrincipal]$identity).IsInRole('Administrator')
            Boot=$os.LastBootUpTime.ToUniversalTime().ToString('o')
        }
    } finally {$identity.Dispose()}
}

function Get-PrivacyPolicySources($Rules,$Environment) {
    $sources=@{}
    if (!$Environment.Supported -or !$Environment.Sid) { return $sources }
    $windows=[Environment]::GetFolderPath('Windows').TrimEnd('\')
    foreach ($scope in @('MACHINE','USER')) {
        $namespace=if ($scope -eq 'MACHINE') {'root\RSOP\Computer'}
            else {'root\RSOP\User\'+$Environment.Sid.Replace('-','_')}
        try {
            $policies=@(Get-CimInstance -Namespace $namespace -ClassName RSOP_RegistryPolicySetting -Filter 'precedence = 1 AND deleted = FALSE' -OperationTimeoutSec 3 -ErrorAction Stop)
            if (!$policies.Count) { continue }
            $gpos=@(Get-CimInstance -Namespace $namespace -ClassName RSOP_GPO -OperationTimeoutSec 3 -ErrorAction Stop)
            foreach ($rule in $Rules | Where-Object Scope -EQ $scope) {
                $matching=@($policies | Where-Object {
                    $_.valueName -eq $rule.Name -and
                    ($_.registryKey -replace '^(HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|MACHINE|USER)\\','') -eq $rule.Key
                })
                if (!$matching.Count) { continue }
                $gpo=if ($matching.Count -eq 1) { @($gpos | Where-Object id -EQ $matching[0].GPOID) }
                $path=if (@($gpo).Count -eq 1) { ([string]$gpo[0].fileSystemPath).TrimEnd('\') } else { '' }
                $sources[$rule.Id]=if ($path -eq ($windows+'\System32\GroupPolicy') -or
                    $path.StartsWith($windows+'\System32\GroupPolicyUsers\',[StringComparison]::OrdinalIgnoreCase)) {'LOCAL_GPO'}
                    elseif ($path -match '^\\\\[^\\]+\\SYSVOL\\') {'DOMAIN_GPO'}
                    else {'GPO_UNCONFIRMED'}
            }
        } catch [Microsoft.Management.Infrastructure.CimException] {
            if ($_.Exception.StatusCode -notin @('InvalidNamespace','InvalidClass','NotFound')) {
                $sources[$scope]=if ($_.Exception.StatusCode -eq 'AccessDenied') {'PROBE_ACCESS_DENIED'} else {'PROBE_INCOMPLETE'}
            }
        } catch {
            $sources[$scope]='PROBE_INCOMPLETE'
        }
    }
    $sources
}

function Get-PrivacyReceiptPath {
    $local = [Environment]::GetFolderPath('LocalApplicationData')
    $dir = Join-Path $local 'EXPC\WinDiag\Privacy'
    if (!$local -or $dir -notmatch '^[a-zA-Z]:\\') { throw 'LOCAL_STATE_UNAVAILABLE' }
    $at=$dir
    while ($at) {
        if (Test-Path -LiteralPath $at -ErrorAction Stop) {
            $item = Get-Item -LiteralPath $at -Force -ErrorAction Stop
            if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'LOCAL_STATE_UNAVAILABLE' }
        }
        $at = [IO.Path]::GetDirectoryName($at)
    }
    Join-Path $dir 'policies-v1.json'
}

function Read-PrivacyReceipt([string]$Path,[string]$Sid) {
    $receipt = @{Schema=1; Sid=$Sid; Items=@{}; Boot=''}
    if (!(Test-Path -LiteralPath $Path -ErrorAction Stop)) { return $receipt }
    $info = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($info.PSIsContainer -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $info.Length -gt 32768) { throw 'INVALID_RECEIPT' }
    $state = [IO.File]::ReadAllText($info.FullName) | ConvertFrom-Json -ErrorAction Stop
    if ($state.Schema -ne 1 -or $state.Sid -cne $Sid -or $null -eq $state.Items) { throw 'INVALID_RECEIPT' }
    $receipt.Boot = [string]$state.Boot
    $ids = @(Get-PrivacyRules | ForEach-Object Id)
    foreach ($entry in $state.Items.PSObject.Properties) {
        $item = $entry.Value
        if ($entry.Name -cnotin $ids -or $item.Original.Present -isnot [bool] -or $item.Original.Present -or
            $item.Original.Kind -cne 'MISSING' -or $item.Owned -ne 1 -or $item.Phase -notin @('APPLY_PENDING','APPLIED','UNDO_PENDING')) {
            throw 'INVALID_RECEIPT'
        }
        $receipt.Items[$entry.Name] = $item
    }
    $receipt
}


function Save-PrivacyReceipt([string]$Path,$Receipt) {
    $dir=[IO.Path]::GetDirectoryName($Path)
    [void][IO.Directory]::CreateDirectory($dir)
    $temp=Join-Path $dir ([guid]::NewGuid().ToString('N')+'.tmp')
    $payload=[Text.Encoding]::UTF8.GetBytes(($Receipt | ConvertTo-Json -Depth 6 -Compress))
    $stream=[IO.File]::Open($temp,'CreateNew','Write','None')
    try { $stream.Write($payload,0,$payload.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temp,$Path,[NullString]::Value) } else { [IO.File]::Move($temp,$Path) }
}

function Get-PrivacyRow($Rule,$Environment,$Receipt) {
    $hive=if ($Rule.Machine) {'HKLM'} else {'HKCU'}
    $row=@{Id=$Rule.Id; Scope=$Rule.Scope; State='UNKNOWN'; Reason='UNCONFIRMED'; CanChange=$false; Owned=$false
        Origin='UNKNOWN'; Mechanism=($hive+'\'+$Rule.Key+' → '+$Rule.Name+' (REG_DWORD='+$Rule.Value+')')}
    try {
        $value=Read-PrivacyValue $Rule
        $differentScope=$Rule.Id -eq 'diagnostics' -and (Read-PrivacyValue $Rule $true).Present
    } catch [System.UnauthorizedAccessException] {
        $row.Reason='PROBE_ACCESS_DENIED'; return $row
    } catch {
        $row.Reason='PROBE_INCOMPLETE'; return $row
    }
    $owned=$Receipt.Items[$Rule.Id]
    $matches=$value.Kind -eq 'DWord' -and $value.Value -eq $Rule.Value
    $resumable=$owned -and $owned.Phase -eq 'APPLY_PENDING' -and !$value.Present
    $gpo=if ($Environment.ContainsKey('PolicySources')) { $Environment.PolicySources[$Rule.Id] }
    $probe=if ($Environment.ContainsKey('PolicySources')) { $Environment.PolicySources[$Rule.Scope] }
    $row.Reason=if (!$Environment.Supported -or $Environment.Build -lt $Rule.Build) {'UNSUPPORTED'}
        elseif ($Environment.Managed -ne 'LOCAL') {$Environment.Managed}
        elseif ($gpo) {$gpo}
        elseif ($differentScope) {'EXTERNAL_POLICY'}
        elseif ($owned -and !$matches -and !$resumable) {'EXTERNAL_CHANGE'}
        elseif ($owned -and $matches -and $owned.Phase -ne 'APPLIED') {'PROBE_INCOMPLETE'}
        elseif ($value.Present -and !$owned) {'EXTERNAL_POLICY'}
        elseif ($Rule.Machine -and !$Environment.Admin) {'ADMIN_REQUIRED'}
        elseif ($probe) {$probe}
        else {'AVAILABLE'}
    $row.State=if (!$value.Present) {'UNCONFIGURED'}
        elseif ($matches) {'RESTRICTED'}
        elseif ($value.Kind -ne 'DWord') {'UNKNOWN'}
        elseif (($Rule.Id -eq 'diagnostics' -and $value.Value -eq 3) -or
                 ($Rule.Id -ne 'diagnostics' -and $value.Value -eq 0)) {'PERMITTED'}
        else {'UNKNOWN'}
    $row.Origin=if ($gpo) {$gpo}
        elseif ($owned -and $owned.Phase -eq 'APPLIED' -and $matches -and !$differentScope) {'WINDIAG'}
        elseif (!$value.Present -and !$differentScope) {'UNCONFIGURED'}
        else {'UNKNOWN'}
    $row.CanChange=$row.Reason -eq 'AVAILABLE'
    $row.Owned=[bool]$owned -and $matches -and $owned.Phase -eq 'APPLIED'
    $row.Present=$value.Present
    $row.Kind=$value.Kind
    if ($value.Kind -eq 'DWord') { $row.Dword=[int64]$value.Value }
    $row
}

function Set-PrivacyValue($Rule,[bool]$Restrict) {
    $hive=if ($Rule.Machine) {[Microsoft.Win32.Registry]::LocalMachine} else {[Microsoft.Win32.Registry]::CurrentUser}
    $key=if ($Restrict) {$hive.CreateSubKey($Rule.Key,$true)} else {$hive.OpenSubKey($Rule.Key,$true)}
    if (!$key) { throw 'POLICY_KEY_UNAVAILABLE' }
    try {
        if ($Restrict) { $key.SetValue($Rule.Name,[int]$Rule.Value,'DWord') }
        else { $key.DeleteValue($Rule.Name,$false) }
        $key.Flush()
    } finally {$key.Dispose()}
}

function Invoke-PrivacyChange($Rules,$Environment,$Receipt,[string]$Path,$Changes) {
    foreach ($change in $Changes) {
        $rule=@($Rules | Where-Object Id -CEQ $change.id)[0]
        $response=@{Id=$change.id; Result='UNCONFIRMED'}
        try {
            if (!$rule -or $change.restrict -isnot [bool] -or $change.from -notin @('UNCONFIGURED','RESTRICTED')) { throw 'INVALID_CHANGE' }
            $row=Get-PrivacyRow $rule $Environment $Receipt
            if (!$row.CanChange) { $response.Result=$row.Reason; continue }
            if ($row.State -cne $change.from) { $response.Result='EXTERNAL_CHANGE'; continue }
            if ($row.Owned -eq $change.restrict) { $response.Result='NO_CHANGE'; continue }
            if ($change.restrict) {
                $original=Read-PrivacyValue $rule
                if ($original.Present) { $response.Result='EXTERNAL_POLICY'; continue }
                $receipt.Items[$rule.Id]=@{Original=$original; Owned=$rule.Value; Phase='APPLY_PENDING'}
            } else {
                if (!(Read-PrivacyValue $rule).Present) { $response.Result='EXTERNAL_CHANGE'; continue }
                $receipt.Items[$rule.Id].Phase='UNDO_PENDING'
            }
            $receipt.Boot=$Environment.Boot
            Save-PrivacyReceipt $Path $receipt
            $immediate=Read-PrivacyValue $rule
            $unchanged=if ($change.restrict) {!$immediate.Present} else {$immediate.Kind -eq 'DWord' -and $immediate.Value -eq $rule.Value}
            if (!$unchanged) { $response.Result='EXTERNAL_CHANGE'; continue }
            Set-PrivacyValue $rule $change.restrict
            $after=Read-PrivacyValue $rule
            $passed=if ($change.restrict) {$after.Kind -eq 'DWord' -and $after.Value -eq $rule.Value} else {!$after.Present}
            if (!$passed) { $response.Result='VERIFY_FAILED'; continue }
            if ($change.restrict) {$receipt.Items[$rule.Id].Phase='APPLIED'}
            else {$receipt.Items.Remove($rule.Id)}
            Save-PrivacyReceipt $Path $receipt
            $response.Result=if ($change.restrict) {'APPLIED'} else {'RESTORED'}
        } catch {
            $response.Detail=[string]$_.Exception.Message
        } finally { $response }
    }
}

function Invoke-Privacy([string]$Mode,$Changes,[string]$MdmStatus='UNKNOWN') {
    $ErrorActionPreference='Stop'
    $OutputEncoding=[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
    $result=@{Status='ERROR'; Rows=@(); Results=@(); RebootRequired=$false}
    $lock=$null; $held=$false
    try {
        if ($Mode -notin @('Probe','Apply')) { throw 'INVALID_OPERATION' }
        $lock=[Threading.Mutex]::new($false,'Global\EXPC.WinDiag.Privacy')
        try { $held=$lock.WaitOne(300) } catch [Threading.AbandonedMutexException] { $held=$true }
        if (!$held) { throw 'PRIVACY_BUSY' }
        $rules=@(Get-PrivacyRules)
        $environment=Get-PrivacyEnvironment $MdmStatus
        $environment.PolicySources=Get-PrivacyPolicySources $rules $environment
        $result.Management=$environment.Managed
        $result.Mdm=$environment.Mdm
        $path=Get-PrivacyReceiptPath
        $receipt=Read-PrivacyReceipt $path $environment.Sid
        if ($Mode -eq 'Apply') {
            if (@($Changes).Count -gt $rules.Count -or @($Changes | ForEach-Object id | Sort-Object -Unique).Count -ne @($Changes).Count) { throw 'INVALID_CHANGE' }
            $result.Results=@(Invoke-PrivacyChange $rules $environment $receipt $path $Changes)
        }
        $result.Rows=@($rules | ForEach-Object { Get-PrivacyRow $_ $environment $receipt })
        $result.Status='READY'
        $result.Edition=$environment.Edition
        $result.Build=$environment.Build
        if ($receipt.Items.Count -and $receipt.Boot -and $receipt.Boot -ne $environment.Boot) {
            $result.AfterBootVerified=(@($result.Rows | Where-Object Owned).Count -eq $receipt.Items.Count)
        }
    } catch {$result.Error=[string]$_.Exception.Message}
    finally {if ($held) {$lock.ReleaseMutex()}; if($lock){ $lock.Dispose() }}
    $result
}

if ($null -ne $PrivacyRequest) {
    $json=Invoke-Privacy $PrivacyRequest.mode $PrivacyRequest.changes $PrivacyRequest.mdm | ConvertTo-Json -Depth 8 -Compress
    [Console]::WriteLine('WINDIAG_PRIVACY '+$json)
}
