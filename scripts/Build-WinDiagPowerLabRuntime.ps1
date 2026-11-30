#requires -Version 7.0
# Rebuild the WinDiag-owned collector using the archived corresponding source.
param([Parameter(Mandatory=$true)][string]$EvidenceDir)

$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$EvidenceDir = [IO.Path]::GetFullPath($EvidenceDir)
$staging = Join-Path $EvidenceDir 'helper-publish'
New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
Push-Location -LiteralPath $project
try {
    $lhmSource = Join-Path $project 'third_party\lhm-expc-source'
    $archive = Join-Path $project 'licenses\hardware\LibreHardwareMonitor-0.9.6-EXPC-source.zip'
    if (-not (Test-Path -LiteralPath $lhmSource)) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($archive, $lhmSource)
    }

    $sampler = 'third_party/powerlab-sampler/Cargo.toml'
    cargo test --locked --offline --manifest-path $sampler
    if ($LASTEXITCODE -ne 0) { throw 'Sampler tests failed' }
    cargo build --release --locked --offline --manifest-path $sampler
    if ($LASTEXITCODE -ne 0) { throw 'Sampler release build failed' }

    $dotnetArgs = @('publish', 'third_party/powerlab-hardware-helper/PowerLab.HardwareHelper.csproj',
        '-c', 'Release', '-o', $staging, '--ignore-failed-sources', '-p:TargetFrameworks=net10.0',
        '-p:RuntimeIdentifiers=win-x64', '-p:GeneratePackageOnBuild=false', '-p:Platform=x64', '-p:PlatformTarget=x64')
    dotnet @dotnetArgs
    if ($LASTEXITCODE -ne 0) { throw 'LHM/helper publish failed' }
    & (Join-Path $staging 'powerlab-hardware-helper.exe') --self-test
    if ($LASTEXITCODE -ne 0) { throw 'LHM/helper self-test failed' }

    $runtime = Join-Path $project 'third_party\powerlab-runtime'
    $published = @(
        'powerlab-hardware-helper.exe', 'powerlab-hardware-helper.dll',
        'powerlab-hardware-helper.pdb', 'powerlab-hardware-helper.deps.json',
        'powerlab-hardware-helper.runtimeconfig.json',
        'LibreHardwareMonitorLib.dll', 'LibreHardwareMonitorLib.pdb', 'LibreHardwareMonitorLib.xml'
    )
    foreach ($name in $published) {
        Copy-Item -LiteralPath (Join-Path $staging $name) -Destination (Join-Path $runtime "hardware-helper\$name") -Force
    }
    $samplerOutput = Join-Path $project 'third_party\powerlab-sampler\target\release\powerlab-sampler.exe'
    Copy-Item -LiteralPath $samplerOutput -Destination (Join-Path $runtime 'powerlab-sampler.exe') -Force
    $lock = Join-Path $runtime 'SHA256SUMS.json'
    $pins = Get-Content -LiteralPath $lock -Raw | ConvertFrom-Json -AsHashtable
    foreach ($key in @('powerlab-sampler.exe') + @($published | ForEach-Object { "hardware-helper/$_" })) {
        if ($pins.Contains($key)) {
            $pins[$key] = (Get-FileHash -LiteralPath (Join-Path $runtime $key)).Hash
        }
    }
    $pins | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $lock -Encoding utf8
    & (Join-Path $runtime 'hardware-helper\powerlab-hardware-helper.exe') --identify
    if ($LASTEXITCODE -ne 0) { throw 'Unable to verify the DLL actually loaded by the bundled helper' }
} finally {
    Pop-Location
}
