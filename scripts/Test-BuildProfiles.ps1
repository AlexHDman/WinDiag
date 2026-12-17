# Offline PE contract. Run the guest checks in a clean Windows Sandbox only.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Production,
    [string]$Development,
    [switch]$Guest
)
$ErrorActionPreference='Stop'
function Test-WinDiagImage([string]$File, [bool]$Qa) {
    $bytes=[IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $File).Path)
    $pe=[BitConverter]::ToInt32($bytes,60)
    if ([BitConverter]::ToUInt32($bytes,$pe) -ne 17744 -or [BitConverter]::ToUInt16($bytes,$pe+4) -ne 34404){throw 'Expected a Windows x64 image'}
    $text=[Text.Encoding]::ASCII.GetString($bytes)
    foreach($token in 'WD-QA-146','WinDiagDevelopment','Development.owner-binding','cycles.enable','diagnose.enable') {
        if($text.Contains($token) -ne $Qa){throw "Unexpected development marker state for $token"}
    }
    foreach($token in 'OWNER_AUTH_REQUIRED','WinDiag.owner-binding'){
        if($text.Contains($token) -eq $Qa){throw "Unexpected production marker state for $token"}
    }
    (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash
}
Test-WinDiagImage $Production $false
if ($Development){Test-WinDiagImage $Development $true}
if ($Guest) {
    if([Environment]::UserName -ne 'WDAGUtilityAccount'){throw 'Run the negative command tests only in a fresh Sandbox'}
    $exe=(Resolve-Path -LiteralPath $Production).Path
    $env:WINDIAG_DEVELOPMENT='1'
    $env:WSD_TEST_IDENTITY='1'
    foreach ($argsLine in '--portable-live-check','--portable-live-check --development --no-auth'){
        $p=Start-Process -FilePath $exe -WorkingDirectory (Split-Path -Parent $exe) -ArgumentList $argsLine -WindowStyle Hidden -PassThru
        if(!$p.WaitForExit(15000) -or $p.ExitCode -ne 77){throw "Unauthorized CLI was not denied: $($p.ExitCode)"}
    }
    'DENIED twice, including test flags and environment.'
}
