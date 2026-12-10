# Run on the agreed Windows test desktop as a user authorized in both builds.
# Measures native window and process timing. Per-stage events are in the WinDiag logs.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ControlExe,
    [Parameter(Mandatory)][string]$CandidateExe,
    [Parameter(Mandatory)][string]$Output,
    [ValidateRange(1, 50)][int]$Runs = 20
)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::UserInteractive) { throw 'A native test desktop is required.' }
if (Test-Path -LiteralPath $Output) { throw 'Use a new output path.' }
if (Get-Process WinDiag -ErrorAction SilentlyContinue) { throw 'WinDiag is already running.' }

$logRoot = Join-Path $env:LOCALAPPDATA 'EXPC\WinStateDiag\Logs'
$samples = [Collections.Generic.List[object]]::new()
$hashes = [ordered]@{}
$targets = [ordered]@{ Control = $ControlExe; Candidate = $CandidateExe }

function Find-Renderer([string]$Exe, [datetime]$Since) {
    foreach ($proc in (Get-Process WinDiag -ErrorAction SilentlyContinue)) {
        try {
            if ($proc.Path -eq $Exe -and $proc.StartTime -ge $Since -and
                $proc.MainWindowHandle -ne [IntPtr]::Zero -and
                $proc.MainWindowTitle.StartsWith('EXPC WinDiag', [StringComparison]::Ordinal)) {
                return $proc
            }
        } catch [System.ComponentModel.Win32Exception] {
            continue
        }
    }
}

function Measure-One([string]$Exe, [string]$Build, [int]$Run) {
    $start = Get-Date
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $parent = Start-Process -FilePath $Exe -WorkingDirectory (Split-Path -Parent $Exe) -PassThru
    $launcher = $clock.Elapsed.TotalMilliseconds
    $renderer = $null
    while (-not $renderer -and $clock.Elapsed.TotalSeconds -lt 35) {
        $renderer = Find-Renderer $Exe $start.AddMilliseconds(-250)
        if (-not $renderer) { Start-Sleep -Milliseconds 15 }
    }
    if (-not $renderer) { throw "Visible renderer unavailable in 35 s ($Build, $Run)." }
    $visible = $clock.Elapsed.TotalMilliseconds
    Start-Sleep -Milliseconds 2000
    $log = Join-Path $logRoot 'startup.log'
    $pidMatch = " pid=$($renderer.Id) "
    $stages = if (Test-Path -LiteralPath $log) {
        @(Get-Content -LiteralPath $log -Tail 300 -ErrorAction SilentlyContinue |
            Where-Object { $_.Contains($pidMatch) -and $_ -match 'stage=(first-frame-presented|dashboard-interactive|first-sensor-frame-applied) ' })
    }
    $clock.Restart()
    if (-not $renderer.CloseMainWindow()) { throw "Normal close request failed (PID $($renderer.Id))." }
    if (-not $renderer.WaitForExit(25000)) { throw "Renderer still active (PID $($renderer.Id)). Inspect its window and logs." }
    $rendererExit = $clock.Elapsed.TotalMilliseconds
    if (-not $parent.WaitForExit(5000)) { throw "Bootstrap still active (PID $($parent.Id))." }
    [pscustomobject]@{
        Build = $Build; Run = $Run; FirstOfSeries = ($Run -eq 1)
        LauncherReturnedMs = [math]::Round($launcher, 2)
        VisibleMs = [math]::Round($visible, 2)
        RendererExitMs = [math]::Round($rendererExit, 2)
        BootstrapExitMs = [math]::Round($clock.Elapsed.TotalMilliseconds, 2)
        RendererPid = $renderer.Id; ExitCode = $parent.ExitCode; Milestones = $stages
    }
}

try {
    foreach ($build in $targets.Keys) {
        $exe = (Resolve-Path -LiteralPath $targets[$build]).ProviderPath
        $hashes[$build] = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        for ($i = 1; $i -le $Runs; $i++) {
            $samples.Add((Measure-One $exe $build $i))
        }
    }
} finally {
    $stats = foreach ($build in $targets.Keys) {
        foreach ($metric in 'VisibleMs','RendererExitMs','BootstrapExitMs') {
            $values = @($samples | Where-Object { $_.Build -eq $build -and -not $_.FirstOfSeries } |
                ForEach-Object { $_.$metric } | Sort-Object)
            if ($values.Count -eq 0) { continue }
            $middle = [int][math]::Floor($values.Count / 2)
            $median = if ($values.Count % 2) { $values[$middle] } else { ($values[$middle - 1] + $values[$middle]) / 2 }
            $p95 = [int][math]::Ceiling($values.Count * 0.95) - 1
            [pscustomobject]@{ Build = $build; Metric = $metric; N = $values.Count
                Median = $median; P95 = $values[$p95]; Maximum = $values[-1] }
        }
    }
    [pscustomobject]@{ SHA256 = $hashes; Samples = $samples; WarmSummary = @($stats) } |
        ConvertTo-Json -Depth 6 | Out-File -LiteralPath $Output -Encoding utf8 -NoClobber
}
