use super::{cache, crash::DebuggerStatus};
use crate::ps_exec::{self, CaptureExit};
use serde::Deserialize;
use std::{path::Path, process::Command, sync::atomic::AtomicBool, time::Duration};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AnalyzerCheck {
    Missing,
    Damaged {
        reason: String,
        registered_package: bool,
    },
    Unavailable(String),
    Ready {
        path: String,
        version: String,
    },
}

impl AnalyzerCheck {
    pub(crate) fn debugger_status(&self) -> DebuggerStatus {
        match self {
            Self::Missing => DebuggerStatus::NotInstalled,
            Self::Damaged { reason, .. } | Self::Unavailable(reason) => {
                DebuggerStatus::Error(reason.clone())
            }
            Self::Ready { path, .. } => DebuggerStatus::Installed { cdb: path.clone() },
        }
    }
}

#[derive(Deserialize)]
struct Discovery {
    paths: Vec<String>,
    registered_package: bool,
    package_query_ok: bool,
    #[serde(default)]
    package_version: Option<String>,
    #[serde(default)]
    package_tampered: bool,
}

const DISCOVERY: &str = r#"
$paths = @()
$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' {'x64'} 'ARM64' {'arm64'} 'x86' {'x86'}
}
$alias = Join-Path $env:LOCALAPPDATA "Microsoft\WindowsApps\cdb$arch.exe"
if (Get-Item -LiteralPath $alias -Force -ErrorAction SilentlyContinue) { $paths += $alias }
$roots = @(
    foreach ($name in @('ProgramFiles(x86)', 'ProgramFiles')) {
        $root = [Environment]::GetEnvironmentVariable($name)
        if ($root) { Join-Path $root 'Windows Kits\10' }
    }
    foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots')) {
        $root = (Get-ItemProperty -LiteralPath $key -Name KitsRoot10 -ErrorAction SilentlyContinue).KitsRoot10
        if ($root) { $root }
    }
)
foreach ($root in @($roots | Select-Object -Unique)) {
    $path = Join-Path $root "Debuggers\$arch\cdb.exe"
    if (Test-Path -LiteralPath $path -PathType Leaf) { $paths += $path }
}
$paths += @(Get-Command cdb.exe -CommandType Application -All -ErrorAction SilentlyContinue | ForEach-Object Source)
$packageQueryOk = $true
$packages = @()
try {
    $packages = @(Get-AppxPackage -Name 'Microsoft.WinDbg' -ErrorAction Stop | Sort-Object Version -Descending)
    $subfolder = if ($arch -eq 'x64') { 'amd64' } else { $arch }
    foreach ($package in $packages) {
        if ($package.InstallLocation -and $package.PackageFamilyName -eq 'Microsoft.WinDbg_8wekyb3d8bbwe') {
            $paths += (Join-Path $package.InstallLocation "$subfolder\cdb.exe")
        }
    }
} catch {
    $packageQueryOk = $false
}
$version = if ($packages.Count -gt 0) { [string]$packages[0].Version }
[pscustomobject]@{
    paths = @($paths | Select-Object -Unique)
    registered_package = $packages.Count -gt 0
    package_query_ok = $packageQueryOk
    package_version = $version
    package_tampered = [bool]($packages | Where-Object { [string]$_.Status -match '(?:^|,\s*)Tampered(?:,|$)' })
} | ConvertTo-Json -Compress
"#;

static MANUAL: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static PACKAGE: std::sync::Mutex<Option<(bool, Option<String>)>> = std::sync::Mutex::new(None);

impl AnalyzerCheck {
    pub(super) fn summary(&self) -> serde_json::Value {
        let package = PACKAGE.lock().ok().and_then(|data| data.clone());
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x64",
            "aarch64" => "arm64",
            other => other,
        };
        let (status, version, source, error) = match self {
            Self::Ready { path, version } => {
                let lower = path.to_ascii_lowercase();
                let (status, source) = if MANUAL
                    .lock()
                    .ok()
                    .is_some_and(|p| p.as_ref().is_some_and(|p| p.eq_ignore_ascii_case(path)))
                {
                    ("READY_CUSTOM", "CUSTOM")
                } else if lower.contains(r"\windowsapps\") {
                    ("READY_WINDBG", "WINDBG")
                } else if lower.contains(r"\debuggers\") {
                    ("READY_SDK", "SDK")
                } else {
                    ("READY_CUSTOM", "CUSTOM")
                };
                (status, Some(version.as_str()), Some(source), None)
            }
            Self::Missing => ("NOT_INSTALLED", None, None, None),
            Self::Damaged { .. } => ("PACKAGE_TAMPERED", None, None, None),
            Self::Unavailable(reason) => {
                let code = reason.split(['\n', ':']).next().unwrap_or("UNKNOWN");
                let code = match code {
                    "ACCESS_DENIED" | "INCOMPATIBLE" | "ALIAS_UNAVAILABLE" | "UNTRUSTED" => code,
                    _ => "UNKNOWN",
                };
                (code, None, None, (code == "ACCESS_DENIED").then_some(5))
            }
        };
        serde_json::json!({
            "state": status, "windbg_package_installed": package.as_ref().map(|p| p.0),
            "windbg_package_version": package.as_ref().and_then(|p| p.1.as_deref()),
            "offline_probe": version.map(|_|"USER_MDMP_MODULE_EXCEPTION_VERIFIED"),"last_verified":verification(),
            "cdb_available": version.is_some(), "cdb_version": version,
            "cdb_architecture": version.map(|_| arch), "discovery_source": source,
            "signature_verification": version.map(|_| "MICROSOFT_VALID"),
            "execution_probe": version.map(|_| "PASSED"), "execution_error_code": error,
            "fallback_used": source == Some("SDK") && package.is_some_and(|p| p.0),
        })
    }
}

type ProbeCache = std::sync::Mutex<Option<(std::time::Instant, AnalyzerCheck)>>;
static PROBE_CACHE: ProbeCache = std::sync::Mutex::new(None);

pub(crate) fn probe() -> AnalyzerCheck {
    resolve(false)
}

pub(crate) fn reprobe() -> AnalyzerCheck {
    resolve(true)
}

fn resolve(force: bool) -> AnalyzerCheck {
    let mut cached = PROBE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if !force
        && let Some((when, result)) = cached.as_ref()
        && when.elapsed() < Duration::from_secs(30)
        && match result {
            AnalyzerCheck::Ready { path, .. } => std::fs::symlink_metadata(path).is_ok(),
            _ => true,
        }
    {
        return result.clone();
    }
    let result = discover();
    *cached = Some((std::time::Instant::now(), result.clone()));
    result
}

#[cfg(test)]
thread_local! {static QA_PACKAGE: std::cell::Cell<Option<bool>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
pub(crate) fn sample_package(installed: bool) {
    QA_PACKAGE.set(Some(installed));
}
pub(crate) fn package() -> Option<(bool, Option<String>)> {
    #[cfg(test)]
    if let Some(installed) = QA_PACKAGE.get() {
        return Some((installed, installed.then(|| "1.2612.1001.0".to_owned())));
    }
    PACKAGE.lock().ok().and_then(|v| v.clone())
}
static VERIFIED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
pub(crate) fn verification() -> Option<String> {
    VERIFIED.lock().ok().and_then(|v| v.clone())
}
fn discover() -> AnalyzerCheck {
    if let Ok(mut cache) = PACKAGE.lock() {
        *cache = None;
    }

    if let Ok(mut verified) = VERIFIED.lock() {
        *verified = None;
    }
    let search = ps_exec::run_powershell("powershell.exe", DISCOVERY, Duration::from_secs(20))
        .map_err(|err| err.to_string())
        .and_then(|out| {
            serde_json::from_str::<Discovery>(out.trim()).map_err(|err| err.to_string())
        });
    match search {
        Ok(mut discovery) => {
            if let Ok(mut package) = PACKAGE.lock() {
                *package = discovery.package_query_ok.then(|| {
                    (
                        discovery.registered_package,
                        discovery.package_version.clone(),
                    )
                });
            }
            let manual = manual_path();
            if let Ok(mut previous) = MANUAL.lock() {
                *previous = manual.clone();
            }
            if let Some(path) = manual {
                discovery.paths.insert(0, path);
            }
            check_candidates(discovery, probe_candidate)
        }
        Err(err) => AnalyzerCheck::Unavailable(err),
    }
}

fn check_candidates(
    discovery: Discovery,
    mut verify: impl FnMut(&str) -> Result<String, String>,
) -> AnalyzerCheck {
    let mut errors = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for path in discovery.paths {
        if !seen.insert(path.to_ascii_lowercase()) {
            continue;
        }
        match verify(&path) {
            Ok(version) => return AnalyzerCheck::Ready { path, version },
            Err(err) => errors.push(format!("{path}: {err}")),
        }
    }
    if discovery.package_tampered {
        return AnalyzerCheck::Damaged {
            reason: "Windows reported a tampered WinDbg package".into(),
            registered_package: true,
        };
    }
    if !errors.is_empty() {
        let code = ["ACCESS_DENIED", "INCOMPATIBLE", "UNTRUSTED"]
            .into_iter()
            .find(|code| errors.iter().any(|line| line.contains(code)))
            .unwrap_or(if discovery.registered_package {
                "ALIAS_UNAVAILABLE"
            } else {
                "UNKNOWN"
            });
        AnalyzerCheck::Unavailable(format!("{code}\n{}", errors.join("\n")))
    } else if discovery.registered_package {
        AnalyzerCheck::Unavailable(
            "ALIAS_UNAVAILABLE: Microsoft.WinDbg is registered; no working CDB was found".into(),
        )
    } else if !discovery.package_query_ok {
        AnalyzerCheck::Unavailable(
            "UNKNOWN: Microsoft.WinDbg registration could not be read".into(),
        )
    } else {
        AnalyzerCheck::Missing
    }
}

fn probe_candidate(path: &str) -> Result<String, String> {
    let verified = cache::verify_debugger(path)?;
    let mut command = Command::new(&verified.program);
    command.arg("-version");
    let (out, exit) = ps_exec::run_capture_observed_controlled(
        command,
        Duration::from_secs(8),
        &AtomicBool::new(false),
        |_| {},
    )
    .map_err(|err| {
        let reason = err.to_string();
        if reason.contains("os error 5") {
            format!("ACCESS_DENIED: {reason}")
        } else {
            reason
        }
    })?;
    match exit {
        CaptureExit::Exited(code) if code.success() => {
            let version = version_in(&out).ok_or("CDB exited without its version banner")?;
            verify_engine(&verified.program)?;
            if let Ok(mut v) = VERIFIED.lock() {
                *v = Some(crate::repair::timestamp());
            }
            Ok(version)
        }
        CaptureExit::Exited(code) => Err(format!("cdb -version: {code}")),
        CaptureExit::TimedOut => Err("cdb -version timed out".into()),
        CaptureExit::Cancelled => Err("CDB verification cancelled".into()),
    }
}

// Synthetic x64 MINIDUMP. No customer bytes or executable content.
// Five streams: SystemInfo, ThreadList, ModuleList, Exception, MiscInfo.
fn health_dump() -> [u8; 2048] {
    let mut b = [0u8; 2048];
    for (offset, value) in [
        (0, 0x504d444du32),
        (4, 0xa793),
        (8, 5),
        (12, 32),
        (20, 1711111111),
        (96, 0x60009),
        (100, 0x01010001),
        (104, 10),
        (112, 19045),
        (116, 2),
        (120, 152),
        (160, 1),
        (164, 1),
        (188, 0x500000),
        (196, 64),
        (200, 600),
        (204, 1232),
        (208, 704),
        (224, 1),
        (228, 0x400000),
        (236, 0x3000),
        (244, 1711111111),
        (248, 536),
        (352, 1),
        (360, 0x80000003),
        (376, 0x401000),
        (512, 1232),
        (516, 704),
        (752, 0x100003),
        (856, 0x500000),
        (952, 0x401000),
        (1940, 24),
        (1944, 1),
        (1948, 1234),
    ] {
        b[offset..offset + 4].copy_from_slice(&value.to_le_bytes())
    }
    for (i, v) in [
        7u32, 56, 96, 3, 52, 160, 4, 112, 224, 6, 168, 352, 15, 24, 1940,
    ]
    .iter()
    .enumerate()
    {
        b[32 + i * 4..36 + i * 4].copy_from_slice(&v.to_le_bytes());
    }
    b[536] = 22;
    for (i, c) in b"WDProbe.exe".iter().enumerate() {
        b[540 + 2 * i] = *c;
    }
    b
}
fn health_output(out: &str) -> bool {
    out.lines()
        .any(|s| s.starts_with("Last event:") && s.contains("80000003"))
        && out
            .lines()
            .any(|s| s.split_whitespace().nth(2) == Some("WDProbe"))
        && out.contains("Windows 10 Version 19045")
        && !out.contains("WaitForEvent failed")
}
fn verify_engine(program: impl AsRef<std::ffi::OsStr>) -> Result<(), String> {
    use std::{fs, io::Write, os::windows::fs::OpenOptionsExt};
    let root =
        std::env::temp_dir().join(format!("WinDiag-Probe-{}", crate::repair::operation_id()));
    fs::create_dir(&root).map_err(|e| e.to_string())?;
    let file = root.join("probe.dmp");
    let test = || -> Result<(), String> {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(1)
            .open(&file)
            .map_err(|e| e.to_string())?;
        f.write_all(&health_dump()).map_err(|e| e.to_string())?;
        drop(f);
        let _locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&file)
            .map_err(|e| e.to_string())?;
        let mut c = Command::new(program);
        c.current_dir(&root).args([
            "-sins",
            "-y",
            ".",
            "-i",
            ".",
            "-z",
            "probe.dmp",
            "-c",
            ".lastevent;lm m WDProbe;q",
        ]);
        let (out, exit) = ps_exec::run_capture_observed_controlled(
            c,
            Duration::from_secs(18),
            &AtomicBool::new(false),
            |_| {},
        )
        .map_err(|e| e.to_string())?;
        if matches!(exit,CaptureExit::Exited(code) if code.success()) && health_output(&out) {
            Ok(())
        } else {
            Err("ENGINE_UNAVAILABLE: CDB did not return the expected module and exception from the local test dump".into())
        }
    };
    let result = test();
    let _ = fs::remove_file(file);
    let _ = fs::remove_dir(root);
    result
}
fn version_in(out: &str) -> Option<String> {
    out.lines().find_map(|line| {
        let lower = line.trim().to_ascii_lowercase();
        let data = lower
            .strip_prefix("cdb version ")
            .or_else(|| lower.strip_prefix("microsoft (r) windows debugger version "))?;
        let version = data.split_whitespace().next()?;
        let mut count = 0;
        for part in version.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            count += 1;
        }
        (count >= 3).then(|| version.to_owned())
    })
}

fn manual_path() -> Option<String> {
    let path = cache::root().ok()?.join("manual-cdb.txt");
    let data = std::fs::symlink_metadata(&path).ok()?;
    if !data.is_file() || data.file_type().is_symlink() || data.len() > 8_192 {
        return None;
    }
    Some(std::fs::read_to_string(path).ok()?.trim().to_owned())
}

pub(super) fn explicit(path: &Path) -> AnalyzerCheck {
    match path
        .to_str()
        .ok_or_else(|| "Invalid CDB path".to_owned())
        .and_then(probe_candidate)
    {
        Ok(version) => AnalyzerCheck::Ready {
            path: path.to_string_lossy().into_owned(),
            version,
        },
        Err(reason) => AnalyzerCheck::Unavailable(reason),
    }
}

pub(super) fn select_manual(path: &Path) -> AnalyzerCheck {
    let result = explicit(path);
    if let AnalyzerCheck::Ready { path, .. } = &result
        && let Ok(root) = cache::root()
    {
        let preference = root.join("manual-cdb.txt");
        let stage = root.join(format!("manual-cdb-{}.tmp", std::process::id()));
        if let Ok(mut dest) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stage)
        {
            use std::io::Write;
            let written = dest
                .write_all(path.as_bytes())
                .and_then(|()| dest.sync_all());
            drop(dest);
            if written.is_ok() {
                let _ = crate::report_package::rename_archive(&stage, &preference, true);
            }
            let _ = std::fs::remove_file(stage);
        }
        if let Ok(mut previous) = MANUAL.lock() {
            *previous = Some(path.clone());
        }
        *PROBE_CACHE.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((std::time::Instant::now(), result.clone()));
    }
    result
}

const LOCAL_PACKAGE: &str = r#"
$ErrorActionPreference='Stop'
try {
    if ([Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) {
        throw 'No user session is available for per-user MSIX registration.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $package
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
        throw 'The local package does not have a valid Microsoft Authenticode signature.'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($package)
    try {
        $entry = $zip.GetEntry('AppxManifest.xml')
        if (!$entry) { $entry = $zip.GetEntry('AppxMetadata/AppxBundleManifest.xml') }
        if (!$entry -or $entry.Length -gt 1048576) { throw 'The WinDbg package manifest is unavailable.' }
        $stream = $entry.Open()
        try {
            $settings = [Xml.XmlReaderSettings]::new()
            $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
            $settings.XmlResolver = $null
            $settings.MaxCharactersInDocument = 1048576
            $reader = [Xml.XmlReader]::Create($stream, $settings)
            try {
                $manifest = [Xml.XmlDocument]::new()
                $manifest.XmlResolver = $null
                $manifest.Load($reader)
                $id = $manifest.SelectSingleNode("/*/*[local-name()='Identity']")
                if (!$id -or $id.GetAttribute('Name') -cne 'Microsoft.WinDbg' -or $id.GetAttribute('Publisher') -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
                    throw 'The package identity is not Microsoft.WinDbg.'
                }
                if ($id.HasAttribute('ProcessorArchitecture')) {
                    if ($id.GetAttribute('ProcessorArchitecture') -notin @('x64','neutral')) {throw 'INCOMPATIBLE MSIX'}
                } elseif (!$manifest.SelectSingleNode("//*[local-name()='Package' and @Type='application' and (@Architecture='x64' or @Architecture='neutral')]")) {throw 'INCOMPATIBLE bundle'}
            } finally { $reader.Dispose() }
        } finally { $stream.Dispose() }
    } finally { $zip.Dispose() }
    Add-AppxPackage -Path $package -ErrorAction Stop
    [pscustomobject]@{ok=$true; message='Microsoft.WinDbg package registered.'} | ConvertTo-Json -Compress
} catch {
    [pscustomobject]@{ok=$false; message=('{0} (0x{1:X8})' -f $_.Exception.Message,$_.Exception.HResult)} | ConvertTo-Json -Compress
}
"#;

fn package_path(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    matches!(path.components().next(),Some(Component::Prefix(prefix)) if matches!(prefix.kind(),Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        && path.is_absolute()
        && path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "msix" | "msixbundle" | "appx" | "appxbundle"
                )
            })
}

pub(crate) fn install_package(path: &Path) -> Result<(), String> {
    use std::{
        fs::{self, OpenOptions},
        os::windows::fs::{MetadataExt, OpenOptionsExt},
    };
    if !package_path(path) {
        return Err("Select a local Microsoft WinDbg MSIX/AppX package".into());
    }
    super::wer::plain_directory(path.parent().ok_or("Unknown package folder")?)
        .map_err(|e| e.to_string())?;
    let path = path.canonicalize().map_err(|e| e.to_string())?;
    let mut components = path.components();
    if !matches!(components.next(), Some(std::path::Component::Prefix(prefix)) if matches!(prefix.kind(),std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err("The package is not on a local drive".into());
    }
    // Prevent renaming or rewriting the selected package during verification/deployment.
    let guard = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
        .map_err(|e| e.to_string())?;
    let meta = guard.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file()
        || meta.file_attributes() & 0x400 != 0
        || meta.len() > 2 * 1024 * 1024 * 1024
        || fs::symlink_metadata(&path).is_err()
    {
        return Err("Invalid local WinDbg package".into());
    }
    // The AppX cmdlet receives a literal argument. Never splice a path into a command line.
    let absolute = path.to_string_lossy();
    let ordinary = absolute.strip_prefix(r"\\?\").unwrap_or(&absolute);
    let path = ordinary.replace('\'', "''");
    let script = format!("$package = '{path}'\n{LOCAL_PACKAGE}");
    let output = ps_exec::run_powershell("powershell.exe", &script, Duration::from_secs(300))
        .map_err(|e| e.to_string())?;
    drop(guard);
    #[derive(Deserialize)]
    struct ResultMessage {
        ok: bool,
        message: String,
    }
    let result: ResultMessage = serde_json::from_str(output.trim())
        .map_err(|e| format!("WinDbg local setup result: {e}"))?;
    if result.ok {
        Ok(())
    } else {
        Err(result.message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_needs_both_structured_observations() {
        assert!(!health_output(
            "Windows 10 Version 19045\nLast event: 80000003"
        ));
        assert!(health_output(
            "Windows 10 Version 19045\nLast event: x 80000003\n0 1 WDProbe T"
        ));
    }
    #[test]
    fn actual_version_banner_is_required() {
        assert_eq!(
            version_in("cdb version 10.0.29708.1000\r\n").as_deref(),
            Some("10.0.29708.1000")
        );
        assert_eq!(
            version_in("Microsoft (R) Windows Debugger Version 10.0.1.2 AMD64").as_deref(),
            Some("10.0.1.2")
        );
        assert!(version_in("Windows found file version 10.0.1.2").is_none());
        assert!(version_in("cdb version 0xdeadbeef").is_none());
    }

    #[test]
    fn broken_sdk_does_not_hide_a_working_registered_analyzer() {
        let discovery = Discovery {
            paths: vec!["broken SDK".into(), "working app".into()],
            registered_package: true,
            package_query_ok: true,
            package_version: None,
            package_tampered: false,
        };
        let result = check_candidates(discovery, |path| {
            if path == "working app" {
                Ok("10.0.1.2".into())
            } else {
                Err("exit 1".into())
            }
        });
        assert_eq!(
            result,
            AnalyzerCheck::Ready {
                path: "working app".into(),
                version: "10.0.1.2".into()
            }
        );
    }

    #[test]
    fn package_registration_without_cdb_and_failed_discovery_are_unavailable() {
        let no_candidates = |registered_package, package_query_ok| Discovery {
            paths: Vec::new(),
            registered_package,
            package_query_ok,
            package_version: None,
            package_tampered: false,
        };
        fn never(_: &str) -> Result<String, String> {
            panic!("no executable should be run")
        }
        assert_eq!(
            check_candidates(no_candidates(false, true), never),
            AnalyzerCheck::Missing
        );
        assert!(matches!(
            check_candidates(no_candidates(true, true), never),
            AnalyzerCheck::Unavailable(_)
        ));
        assert!(matches!(
            check_candidates(no_candidates(false, false), never),
            AnalyzerCheck::Unavailable(_)
        ));
    }

    #[test]
    fn denied_candidate_continues_to_sdk_and_duplicate_is_probed_once() {
        let discovery = |paths: &[&str]| Discovery {
            paths: paths.iter().map(|path| (*path).to_owned()).collect(),
            registered_package: true,
            package_query_ok: true,
            package_version: Some("1.2612.1001.0".into()),
            package_tampered: false,
        };
        let mut calls = Vec::new();
        let result = check_candidates(discovery(&["CDB alias", "cdb ALIAS", "SDK"]), |name| {
            calls.push(name.to_owned());
            if name == "SDK" {
                Ok("10.0.1.2".into())
            } else {
                Err("ACCESS_DENIED: os error 5".into())
            }
        });
        assert_eq!(calls, ["CDB alias", "SDK"]);
        assert!(matches!(result, AnalyzerCheck::Ready { path, .. } if path == "SDK"));
        assert!(matches!(
            check_candidates(discovery(&["Store"]), |_| Err("ACCESS_DENIED: os error 5".into())),
            AnalyzerCheck::Unavailable(reason) if reason.starts_with("ACCESS_DENIED")
        ));
    }

    #[test]
    #[ignore = "read-only native version probe for a signed local CDB"]
    fn native_local_analyzer_version() {
        let result = probe();
        let AnalyzerCheck::Ready { path, version } = result else {
            panic!("a working official CDB was not detected: {result:?}");
        };
        println!("CDB_VERSION={version} PATH={path}");
    }
}
