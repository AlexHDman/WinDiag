$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw -Encoding utf8 (Join-Path $PSScriptRoot '../embedded/EXPC-Diagnostic/EXPC-Diagnostic.ps1')
$begin = $source.IndexOf('$continue = Invoke-Step -Number 8 -Title ')
$end = $source.IndexOf('if (-not $continue) { break Diagnostics }', $begin)
if ($begin -lt 0 -or $end -le $begin) { throw 'Applications step not found' }
$step = [scriptblock]::Create($source.Substring($begin, $end - $begin))
function Invoke-Step { param($Number, $Title, $Action); & $Action; return $true }
function Get-WinEvent { return $script:inputRows }
function Get-ApplicationEventCategory { param($Event); if ($Event.Id -eq 33) {'SoftwareComponent'} else {'CrashHang'} }
function Get-ApplicationIssueSignature { param($Event); "CrashHang|fixture|$($Event.Id)|Fixture.exe|fixture.dll|0x1" }
function Test-ApplicationContextOnly { param($Name); return $false }
function Write-ObjectLog { param($Value, $Format) }
function Write-Log { param($Text) }
function Set-CheckStatus { param($Key, $Status, $Detail); $script:status = $Status }
function Add-Attention { param($Text); $script:attention++ }

$stamp = [DateTime]::UtcNow.AddHours(-1)
function New-EventFixture($Id, $Record, $Computer, $Time) {
    [pscustomobject]@{ Computer=$Computer; MachineName=$Computer; LogName='Application'; RecordId=$Record; Id=$Id
        TimeCreated=$Time; ProviderName='Fixture'; Message='Synthetic' }
}
$history = New-EventFixture 1000 11 'FIXTURE' $stamp
$runtime = New-EventFixture 1000 12 'FIXTURE' $stamp.AddMinutes(1)
$foreign = New-EventFixture 1000 11 'OTHER' $stamp
$otherGeneration = New-EventFixture 1000 11 'FIXTURE' $stamp.AddMinutes(2)
$component = New-EventFixture 33 13 'FIXTURE' $stamp
$path = Join-Path ([IO.Path]::GetTempPath()) ('wd-application-' + [guid]::NewGuid() + '.json')
$old = $env:WSD_APPLICATION_SHUTDOWN_HISTORY
try {
    ConvertTo-Json -InputObject @([ordered]@{ computer='fixture'; log='application'; record_id=11; utc=$stamp.ToString('o') }) |
        Set-Content -Encoding UTF8 -LiteralPath $path
    $env:WSD_APPLICATION_SHUTDOWN_HISTORY = $path
    foreach ($case in @(
        @{ Rows=@($history); Expected='INFO'; Attention=0; Eligible=0; Historic=1 }
        @{ Rows=@($history,$runtime); Expected='ATTENTION'; Attention=1; Eligible=1; Historic=1 }
        @{ Rows=@($history,$foreign); Expected='ATTENTION'; Attention=1; Eligible=1; Historic=1 }
        @{ Rows=@($history,$otherGeneration); Expected='ATTENTION'; Attention=1; Eligible=1; Historic=1 }
        @{ Rows=@($history,$component); Expected='ATTENTION'; Attention=1; Eligible=0; Historic=1 }
    )){
        $script:inputRows = $case.Rows
        $script:attention = 0
        $script:status = $null
        & $step
        if ($script:status -ne $case.Expected -or $script:attention -ne $case.Attention -or
            $script:ApplicationEvents.Count -ne $case.Rows.Count -or
            @($script:ApplicationEvents | Where-Object ShutdownHistory).Count -ne $case.Historic -or
            [int](($script:ApplicationGroups | Measure-Object -Property Count -Sum).Sum) -ne $case.Eligible) {
            throw "Applications parity failed: expected=$($case.Expected) observed=$script:status"
        }
    }
    'PASS: Applications history-only, mixed runtime, distinct host, reused ID, unrelated SideBySide.'
} finally {
    $env:WSD_APPLICATION_SHUTDOWN_HISTORY = $old
    Remove-Item -LiteralPath $path
}
