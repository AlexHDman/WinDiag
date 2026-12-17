//! Microsoft-only installer. Never remove a working SDK or AppX, never reinstall
//! after cancellation, policy failure or an indeterminate deployment result.
use super::analyzer;
use crate::{
    crash_dump::{InstallResult, winget_install_args},
    ps_exec::{self, CaptureExit},
};
use std::{
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
const SOURCE: &str = include_str!("../../scripts/WinDbgDelivery.ps1");
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Op {
    #[default]
    Install,
    Update,
    Repair,
}
impl Op {
    pub fn args(self) -> Vec<String> {
        let mut a = winget_install_args(self == Self::Repair);
        if self == Self::Update {
            a[0] = "upgrade".into()
        }
        a
    }
}
pub(super) fn version(s: &str) -> Option<[u16; 4]> {
    let v = s
        .trim()
        .split('.')
        .map(|x| x.parse::<u16>().ok())
        .collect::<Option<Vec<_>>>()?;
    v.try_into().ok()
}
pub(super) fn lookup(symbols: bool) -> Result<String, String> {
    let mode = if symbols { "Symbols" } else { "Catalog" };
    let s = ps_exec::run_powershell(
        "powershell.exe",
        &format!("$Mode='{mode}'\n{SOURCE}"),
        Duration::from_secs(25),
    )
    .map_err(|e| e.to_string())?;
    let value = s.trim();
    if (symbols && value.starts_with("HTTPS ")) || (!symbols && version(value).is_some()) {
        Ok(value.into())
    } else {
        Err(value.chars().take(300).collect())
    }
}
#[derive(PartialEq, Debug)]
enum Route {
    Done,
    Direct,
    Cancelled,
    Restart,
    Pending,
    Policy,
    Failed,
    Current,
}
fn route(exit: u32) -> Route {
    match exit {
        0 => Route::Done,
        0x8A15002B => Route::Current,
        1223 | 1602 | 0x800704C7 | 0x80073CF8 | 0x8A150077 | 0x8A15010C | 0x8A150005 => {
            Route::Cancelled
        }
        1641 | 3010 | 0x8A150109 | 0x8A15010A | 0x8A15010B => Route::Restart,
        1618 | 0x80073D02 | 0x8A150101 | 0x8A150102 | 0x8A150103 => Route::Pending,
        5 | 1260 | 0x80070005 | 0x800704EC | 0x80073D01 | 0x8A15003A | 0x8A15001B => Route::Policy,
        // Only failure to resolve a source/package/installer, never an
        // arbitrary installer error, may fall through to another method.
        0x8A15000F | 0x8A150010 | 0x8A150045 | 0x8A150012 | 0x8A150014 | 0x8A150015
        | 0x8A150008 | 0x80072EE7 | 0x80072EFD => Route::Direct,
        _ => Route::Failed,
    }
}
fn outcome(success: bool, msg: impl Into<String>) -> InstallResult {
    InstallResult {
        success,
        exit_text: msg.into(),
        log: String::new(),
    }
}
pub(crate) fn deliver(
    op: Op,
    stop: Arc<AtomicBool>,
    on_line: impl Fn(&str) + Send + Sync + 'static,
) -> InstallResult {
    let emit = Arc::new(on_line);
    emit("WinGet · Microsoft.WinDbg");
    let wanted = op.args();
    let Some(root) = std::env::var_os("LOCALAPPDATA") else {
        return outcome(false, "NO_USER_PROFILE");
    };
    let winget = std::path::PathBuf::from(root).join(r"Microsoft\WindowsApps\winget.exe");
    let mut cmd = Command::new(&winget);
    cmd.args(&wanted);
    let lines = emit.clone();
    let available = winget.try_exists();
    let result = match available {
        Ok(true) => {
            let mut help = Command::new(&winget);
            help.args([wanted[0].as_str(), "--help"]);
            match ps_exec::run_capture_observed_controlled(
                help,
                Duration::from_secs(12),
                &stop,
                |_| {},
            ) {
                Ok((help, CaptureExit::Exited(rc))) if rc.success() => {
                    if wanted
                        .iter()
                        .filter(|a| a.starts_with("--"))
                        .any(|a| !help.contains(a))
                    {
                        Route::Direct
                    } else {
                        match ps_exec::run_capture_observed_controlled(
                            cmd,
                            Duration::from_secs(900),
                            &AtomicBool::new(false),
                            move |s| lines(s),
                        ) {
                            Ok((_, CaptureExit::Exited(rc))) => {
                                let n = rc.code().unwrap_or(-1) as u32;
                                emit(&format!("WinGet exit 0x{n:08X}"));
                                route(n)
                            }
                            Ok(_) => return outcome(false, "WINGET_TIMEOUT"),
                            Err(e) => return outcome(false, e.to_string()),
                        }
                    }
                }
                Ok((_, CaptureExit::Cancelled)) => Route::Cancelled,
                _ => Route::Failed,
            }
        }
        Ok(false) => Route::Direct,
        Err(_) => Route::Policy,
    };
    if result != Route::Direct {
        return outcome(
            matches!(result, Route::Done | Route::Current),
            format!("WinGet {result:?}"),
        );
    }
    if stop.load(Ordering::Acquire) {
        return outcome(false, "CANCELLED");
    }
    let policy = ps_exec::run_powershell(
        "powershell.exe",
        r"$p=Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' -ErrorAction SilentlyContinue
 if([Diagnostics.Process]::GetCurrentProcess().SessionId -ne 0 -and $p.EnableAppInstaller -ne 0 -and $p.EnableWindowsPackageManagerCommandLineInterfaces -ne 0 -and $p.EnableDefaultSource -ne 0 -and (Get-Command Add-AppxPackage -ErrorAction SilentlyContinue)){'OK'}",
        Duration::from_secs(12),
    );
    if !policy.is_ok_and(|s| s.trim() == "OK") {
        return outcome(false, "Check Windows deployment policy / AppX");
    }
    emit("Microsoft MSIX · HTTPS");
    let dir =
        std::env::temp_dir().join(format!("WinDiag-WinDbg-{}", crate::repair::operation_id()));
    if let Err(e) = std::fs::create_dir(&dir) {
        return outcome(false, e.to_string());
    }
    let file = dir.join("windbg.msixbundle");
    let mut cmd = Command::new("powershell.exe");
    cmd.env("WSD_WINDBG_DEST", &file).args([
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        &ps_exec::encoded_command(&format!(
            "{}$Mode='Download'\n{SOURCE}",
            ps_exec::PS_PRELUDE
        )),
    ]);
    let lines = emit.clone();
    let verdict = match ps_exec::run_capture_observed_controlled(
        cmd,
        Duration::from_secs(600),
        &stop,
        move |s| lines(s),
    ) {
        Ok((_, CaptureExit::Exited(code))) if code.success() && !stop.load(Ordering::Acquire) => {
            emit("Authenticode · Microsoft.WinDbg · AppX");
            match analyzer::install_package(&file) {
                Ok(()) => outcome(true, "Microsoft MSIX registered"),
                Err(e) => outcome(false, e),
            }
        }
        Ok((_, CaptureExit::Cancelled)) => outcome(false, "CANCELLED"),
        Ok((log, _)) => outcome(
            false,
            format!(
                "MSIX: {}",
                log.lines().last().unwrap_or("download unavailable")
            ),
        ),
        Err(e) => outcome(false, e.to_string()),
    };
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir(&dir);
    verdict
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fail_closed() {
        for n in [1223, 1602, 0x800704c7, 0x80073d01, 5, 3010, 0xffffffff] {
            assert_ne!(route(n), Route::Direct)
        }
        assert_eq!(route(0x8a150011), Route::Failed);
        assert_eq!(route(0x8a150045), Route::Direct);
        assert_eq!(route(0x8a15002b), Route::Current);
    }
    #[test]
    fn direct_download_observation_and_transitions() {
        let (stage, percent) =
            crate::crash_dump::install_progress_of_line("Download 37% 370 B / 1000 B");
        assert_eq!(percent, Some(37));
        assert_eq!(stage, Some(crate::crash_dump::InstallStage::Downloading));
        let (stage, percent) =
            crate::crash_dump::install_progress_of_line("Authenticode · Microsoft.WinDbg · AppX");
        assert_eq!(percent, None);
        assert_eq!(stage, Some(crate::crash_dump::InstallStage::Installing));
    }
    #[test]
    fn versions() {
        assert!(version("1.100.9.0") > version("1.99.11.0"));
        assert_eq!(version("1.x"), None);
        assert_eq!(Op::Update.args()[0], "upgrade");
    }
    #[test]
    #[ignore = "MS public descriptor and symbol server"]
    fn native_microsoft() {
        println!(
            "PUBLIC={} {}",
            lookup(false).unwrap(),
            lookup(true).unwrap()
        );
    }
}
