# Read-only discovery started by the native Windows PowerShell system binary.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$OutputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$pf = @(
    [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
) | Where-Object { $_ } | Select-Object -Unique
$roots = [Collections.Generic.List[string]]::new()
foreach ($dir in $pf) {
    foreach ($folder in Get-ChildItem -LiteralPath (Join-Path $dir 'PowerShell') -Directory) {
        $roots.Add($folder.FullName)
    }
}
foreach ($key in @(
    'HKLM:\SOFTWARE\Microsoft\PowerShellCore\InstalledVersions',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\PowerShellCore\InstalledVersions'
)) {
    foreach ($app in Get-ChildItem -LiteralPath $key) {
        $dir = (Get-ItemProperty -LiteralPath $app.PSPath -Name InstallLocation).InstallLocation
        if ($dir) { $roots.Add($dir) }
    }
}
$packages = @{}
foreach ($id in @('Microsoft.PowerShell', 'Microsoft.PowerShellPreview')) {
    foreach ($package in Get-AppxPackage -Name $id) {
        if ($package.PackageFamilyName -eq ($id + '_8wekyb3d8bbwe') -and $package.InstallLocation) {
            $packages[$package.InstallLocation] = $true
            $roots.Add($package.InstallLocation)
        }
    }
}
foreach ($dir in ($env:Path -split ';')) {
    if ($dir -and [IO.Path]::IsPathRooted($dir)) { $roots.Add($dir) }
}
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$result = [Collections.Generic.List[object]]::new()
foreach ($raw in $roots) {
    if ($result.Count -ge 40 -or $raw.StartsWith('\\')) { continue }
    try { $dir = [IO.Path]::GetFullPath($raw.Trim('"')).TrimEnd('\') } catch { continue }
    $protected = $false
    foreach ($base in $pf) {
        if ($dir.StartsWith($base + '\PowerShell\', [StringComparison]::OrdinalIgnoreCase) -or
            ($dir.StartsWith($base + '\WindowsApps\', [StringComparison]::OrdinalIgnoreCase) -and $packages.ContainsKey($dir))) {
            $protected = $true
            break
        }
        # Registered or PATH installations under a protected Program Files folder.
        if ($dir.StartsWith($base + '\', [StringComparison]::OrdinalIgnoreCase) -and
            !$dir.StartsWith($base + '\WindowsApps\', [StringComparison]::OrdinalIgnoreCase)) {
            $protected = $true
            break
        }
    }
    if (!$protected) { continue }
    $file = Join-Path $dir 'pwsh.exe'
    if (!$seen.Add($file)) { continue }
    $item = Get-Item -LiteralPath $file -Force
    if (!$item -or $item.PSIsContainer -or $item.Length -eq 0) { continue }
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.Subject -notmatch '(?:^|, *)O=Microsoft Corporation(?:,|$)') { continue }
    $version = [string]$item.VersionInfo.ProductVersion
    if (!$version) { continue }
    $result.Add([pscustomobject]@{
        path = $item.FullName
        version = $version
        preview = ($dir -match '(?i)PowerShellPreview|\\7-preview(?:\\|$)')
    })
}
Write-Output ('WSD_SHELL ' + (ConvertTo-Json -InputObject $result.ToArray() -Compress))

