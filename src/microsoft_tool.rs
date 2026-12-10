//! Verify the specific Microsoft Install and Uninstall diagnostic package.
use std::{
    fs::OpenOptions,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};

const SHA: &str = "8CAD66ADB36B1F4F64204A4328A063AE33695DBBD5386F761CFB56C2C0987471";
pub(crate) const HELP: &str = "https://support.microsoft.com/en-us/windows/experience/deprecation-of-microsoft-support-diagnostic-tool-msdt-and-msdt-troubleshooters";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Status {
    Missing,
    Access,
    WrongPackage,
    Untrusted,
    Unknown,
    Policy,
    NoHandler,
    Ready,
    Dispatched,
    Error,
}

impl Status {
    pub fn trusted(self) -> bool {
        matches!(
            self,
            Self::Policy | Self::NoHandler | Self::Ready | Self::Dispatched | Self::Error
        )
    }
    pub fn code(self) -> &'static str {
        match self {
            Self::Missing => "PACKAGE_MISSING",
            Self::Access => "PACKAGE_ACCESS",
            Self::WrongPackage => "PACKAGE_HASH",
            Self::Untrusted => "PACKAGE_SIGNATURE",
            Self::Unknown => "VERIFICATION_UNAVAILABLE",
            Self::Policy => "MSDT_POLICY",
            Self::NoHandler => "MSDT_UNAVAILABLE",
            Self::Ready => "READY_TO_REQUEST",
            Self::Dispatched => "LAUNCH_REQUESTED",
            Self::Error => "LAUNCH_FAILED",
        }
    }
    pub fn label(self, ru: bool) -> &'static str {
        let (a, b) = match self {
            Self::Missing => ("Пакет не найден", "Package not found"),
            Self::Access => ("Не удалось прочитать пакет", "Could not read the package"),
            Self::WrongPackage => (
                "SHA256 не соответствует мастеру Microsoft",
                "SHA256 does not match this Microsoft troubleshooter",
            ),
            Self::Untrusted => (
                "Подпись Microsoft недействительна",
                "Microsoft signature is invalid",
            ),
            Self::Unknown => (
                "Подлинность или политика запуска не подтверждена",
                "Trust or launch policy could not be verified",
            ),
            Self::Policy => (
                "MSDT отключён политикой Windows",
                "Windows policy disabled MSDT",
            ),
            Self::NoHandler => (
                "Штатный обработчик MSDT недоступен",
                "The Windows MSDT handler is unavailable",
            ),
            Self::Ready => (
                "Можно запросить запуск. Поддержку проверит Windows",
                "Launch can be requested. Windows will check support",
            ),
            Self::Dispatched => (
                "Запрос открытия мастера передан Windows",
                "The request to open the troubleshooter was sent to Windows",
            ),
            Self::Error => ("Windows отказала в запуске", "Windows rejected launch"),
        };
        if ru { a } else { b }
    }
}

pub(crate) fn check(path: &Path, launch: bool) -> (Status, String) {
    let none = |s| (s, String::new());
    if !path.is_absolute()
        || !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("diagcab"))
    {
        return none(Status::WrongPackage);
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && m.file_attributes() & 0x400 == 0 && m.len() < 16 * 1024 * 1024 => m,
        Ok(_) => return none(Status::WrongPackage),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return none(Status::Missing),
        Err(e) => return (Status::Access, e.to_string()),
    };
    // Keep the checked cabinet open without write/delete sharing until the
    // signature probe and shell request have returned.
    let file = match OpenOptions::new().read(true).share_mode(1).open(path) {
        Ok(f) => f,
        Err(e) => return (Status::Access, e.to_string()),
    };
    if file.metadata().map(|m| m.len()).ok() != Some(meta.len()) {
        return none(Status::WrongPackage);
    }
    match crate::content_hash::sha256(&file) {
        Ok(digest) if digest.eq_ignore_ascii_case(SHA) => {}
        Ok(_) => return none(Status::WrongPackage),
        Err(e) => return (Status::Access, e.to_string()),
    }
    let Some(root) = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
    else {
        return none(Status::Unknown);
    };
    let system = root.join("System32");
    let host = system.join("WindowsPowerShell/v1.0/powershell.exe");
    let Some(path) = path.to_str() else {
        return none(Status::Access);
    };
    let literal = path.replace('\'', "''");
    let script = format!(
        r#"
$ErrorActionPreference='Stop'
try {{
    $s=Get-AuthenticodeSignature -LiteralPath '{literal}'
    if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch '(?:^|, *)O=Microsoft Corporation(?:,|$)') {{
        'SIGNATURE:' + [string]$s.Status
        return
    }}
    foreach ($hive in 'HKLM','HKCU') {{
        $policy=$hive+':\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnostics'
        if ((Test-Path -LiteralPath $policy) -and (Get-ItemProperty -LiteralPath $policy).EnableDiagnostics -eq 0) {{
            'POLICY'
            return
        }}
    }}
    'READY'
}} catch {{ 'UNAVAILABLE:' + [string]$_.Exception.HResult }}
"#
    );
    let mut command = std::process::Command::new(host);
    command.env_remove("PSModulePath").args([
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        &crate::ps_exec::encoded_command(&script),
    ]);
    let probe = match crate::ps_exec::run_capture(command, Duration::from_secs(12)) {
        Ok(result) => result,
        Err(e) => return (Status::Unknown, e.to_string()),
    };
    let outcome = String::from_utf8_lossy(&probe);
    match outcome.trim() {
        "READY" => {}
        "POLICY" => return none(Status::Policy),
        s if s.starts_with("SIGNATURE:") => return (Status::Untrusted, s.into()),
        s => return (Status::Unknown, s.into()),
    }
    let system_handler = system.join("msdt.exe");
    if crate::portable_tools::diagcab_handler()
        .and_then(|p| p.canonicalize().ok())
        .zip(system_handler.canonicalize().ok())
        .is_none_or(|(actual, expected)| {
            !actual
                .as_os_str()
                .eq_ignore_ascii_case(expected.as_os_str())
        })
    {
        return none(Status::NoHandler);
    }
    if !launch {
        return none(Status::Ready);
    }
    match crate::engine::shell_open_in(Path::new(path), Path::new(path).parent()) {
        Ok(()) => none(Status::Dispatched),
        Err(e) => (Status::Error, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrong_type_or_forged_cab_never_reaches_shell() {
        let folder = std::env::temp_dir();
        let path = folder.join(format!("windiag-fake-{}.meta.diagcab", std::process::id()));
        std::fs::write(&path, b"MSCF test only").unwrap();
        assert_eq!(check(&path, true).0, Status::WrongPackage);
        std::fs::remove_file(path).unwrap();
        assert_eq!(
            check(&folder.join("some.cab"), true).0,
            Status::WrongPackage
        );
        assert_eq!(
            check(&folder.join("missing-forecast.meta.diagcab"), true).0,
            Status::Missing
        );
    }
}

#[cfg(test)]
#[test]
#[ignore = "Requires the authorised local Microsoft package path"]
fn check_real_microsoft_package_without_launch() {
    let path = std::env::var_os("WSD_MS_PKG").expect("Select Microsoft DIAGCAB explicitly");
    let (status, detail) = check(Path::new(&path), false);
    println!("PACKAGE_CHECK={} {}", status.code(), detail);
    assert!(status.trusted());
}
