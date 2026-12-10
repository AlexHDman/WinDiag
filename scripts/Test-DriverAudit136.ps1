#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$base = Split-Path -Parent $PSScriptRoot
$main = Join-Path $base 'embedded\WinStateDiag\DriverAudit.ps1'
$observations = Join-Path $base 'embedded\WinStateDiag\DriverAuditObservations.ps1'
$checks = 0
function Assert-That([bool]$condition, [string]$description) {
    if (-not $condition) { throw $description }
    $script:checks++
}
$trees = foreach ($file in @($main,$observations)) {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
    Assert-That ($errors.Count -eq 0) "Parser error in $file"
    $ast
}
foreach ($ast in $trees) {
    $commands = $ast.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true)
    Assert-That (-not @($commands | Where-Object {
        $_.GetCommandName() -match '^(Set-(ItemProperty|Service|NetAdapterBinding|MpPreference)|Start-Service|Stop-Service|Remove-(Item|ItemProperty|WindowsDriver)|Install-|Disable-|Enable-PnpDevice|Invoke-WebRequest)'
    }).Count) 'A5 contains a system mutation or network command'
}
$source = [IO.File]::ReadAllText($main)
Assert-That (-not $source.Contains('-MaxEvents')) 'A5 event query still has a cap'
Assert-That (([regex]::Matches($source,'Get-WinEvent ')).Count -eq 1) 'SCM is queried again for driver names'
Assert-That ($source.Contains('DriverDate($id, [ref]$stamp)')) 'Configuration Manager date reader missing'
Assert-That ($source.Contains('0xC0040009')) 'Package-query error classification missing'
. $observations

function Emit-AuditJson([string]$tag,[hashtable]$row) {
    $script:seen.Add([pscustomobject]@{tag=$tag;row=$row})
}
function Get-WinEvent {
    param($FilterHashtable,$ErrorAction)
    foreach ($i in 1..641) {
        $event = [pscustomobject]@{
            Id=7031; RecordId=$i; TimeCreated=[datetime]'2026-12-05T10:00:00'; LogName='System';
            ProviderName='Service Control Manager'; Level=2;
            Message=('Evidence ' * 120) + " TESTTOKEN-NOT-A-SECRET TestUserValue end $i";
            Properties=@([pscustomobject]@{Value='test-service'},[pscustomobject]@{Value='TESTTOKEN-NOT-A-SECRET'},[pscustomobject]@{Value='TestUserValue'});
        }
        $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value {
            '<Event><System/><EventData><Data Name="ServiceName">test-service</Data><Data Name="Authorization">TESTTOKEN-NOT-A-SECRET</Data><Data Name="UserName">TestUserValue</Data></EventData></Event>'
        }
        $event
    }
}
function Emit-A5Coverage([string]$tag,[string]$status,[string]$reason) { $script:coverage = $status }
function IsoTime($time) { $time.ToString('s') }

$script:seen = [Collections.Generic.List[object]]::new()
$eventReader = $trees[0].Find({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Emit-Events'
},$true)
. ([scriptblock]::Create($eventReader.Extent.Text))
Emit-Events @{LogName='System';Id=7031} 'SCMERR'
Assert-That ($seen.Count -eq 641) 'Some event records were lost'
Assert-That ($seen[0].row.record_id -eq 1 -and $seen[640].row.record_id -eq 641) 'RecordID lost'
Assert-That ($seen[640].row.message.EndsWith('end 641')) 'Event message was truncated'
Assert-That ($coverage -eq 'COMPLETE') 'Successful query marked partial'
foreach ($row in @($seen[0].row,$seen[640].row)) {
    $converted = ConvertTo-Json -InputObject $row -Compress -Depth 8
    Assert-That (-not $converted.Contains('TESTTOKEN-NOT-A-SECRET')) 'Credential was copied to another representation'
    Assert-That (-not $converted.Contains('TestUserValue')) 'User name was copied to another representation'
}

$fake = Get-A5DeviceProperties ([pscustomobject]@{
    HardwareID=@('PCI\VEN_8086&DEV_0001');CompatibleID=@('PCI\CC_0000');Present=$false;ClassGuid='{00000000-0000-0000-0000-000000000001}';Status='Unknown'
}) $null 'PCI\VEN_8086&DEV_0001\PrivateFixture' ([pscustomobject]@{Source='CfgMgr32.NOT_PRESENT';Code=''})
$facts = ConvertFrom-Json -InputObject $fake
Assert-That ($facts.hardware_ids[0] -eq 'PCI\VEN_8086&DEV_0001') 'Hardware ID changed'
Assert-That ($facts.compatible_ids[0] -eq 'PCI\CC_0000') 'Compatible ID lost'
Assert-That ($facts.present -eq $false) 'Absence was lost'
Assert-That ((Resolve-A5Image '\SystemRoot\System32\svchost.exe -k test').state -eq 'PRESENT') 'NT SystemRoot path failed'
Assert-That ((Resolve-A5Image '"%SystemRoot%\System32\svchost.exe" -k test').state -eq 'PRESENT') 'Quoted env path failed'
Assert-That ((Resolve-A5Image '\\?\C:\Windows\System32\svchost.exe').state -eq 'PRESENT') 'Win32 extended path failed'
Assert-That ((Resolve-A5Image '\\fixture.invalid\share\agent.exe').state -eq 'UNKNOWN') 'UNC path was probed'
Assert-That ((Resolve-A5Image "$env:SystemRoot\System32\EXPC_1_36_TEST_MISSING_IMAGE.sys").state -eq 'MISSING') 'Missing local file not recognized'
$wow = Resolve-A5Image '%SystemRoot%\System32\kernel32.dll' $true $true
Assert-That ($wow.state -eq 'PRESENT' -and $wow.path -match '\\SysWOW64\\kernel32.dll$') 'x86 CSP path used the x64 directory'
"PASS: $checks DriverAudit 1.36 PowerShell assertions"
