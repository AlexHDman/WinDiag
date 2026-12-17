//! Interactive, explicitly requested administrator PowerShell.
use serde::Deserialize;
use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::CloseHandle,
    Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
    System::SystemInformation::GetWindowsDirectoryW,
    UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
    UI::WindowsAndMessaging::SW_SHOWNORMAL,
};

#[derive(Debug)]
pub enum LaunchError {
    Missing,
    SelectionUnavailable,
    Discovery(String),
    Cancelled,
    Windows(i32),
}
impl LaunchError {
    pub fn message(&self, ru: bool) -> String {
        match self {
            Self::Missing => (if ru {
                "Доверенная установка PowerShell не найдена."
            } else {
                "No trusted PowerShell installation was found."
            })
            .into(),
            Self::SelectionUnavailable => (if ru {
                "Выбранная установка PowerShell недоступна. Открой список и выбери оболочку снова."
            } else {
                "The chosen PowerShell installation is unavailable. Select a shell again."
            })
            .into(),
            Self::Discovery(error) => {
                if ru {
                    format!("Не удалось проверить установки PowerShell ({error}).")
                } else {
                    format!("PowerShell discovery failed ({error}).")
                }
            }
            Self::Cancelled => (if ru {
                "Запуск PowerShell отменён в UAC."
            } else {
                "PowerShell launch was cancelled in UAC."
            })
            .into(),
            Self::Windows(code) => {
                if ru {
                    format!("PowerShell: ошибка запуска Windows {code}.")
                } else {
                    format!("PowerShell launch failed with Windows error {code}.")
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Shell {
    pub path: PathBuf,
    version: [u32; 4],
    pub label: String,
    pub preview: bool,
    native: bool,
}

#[derive(Deserialize)]
struct Observed {
    path: PathBuf,
    version: String,
    preview: bool,
}

fn product_version(raw: &str) -> Option<([u32; 4], &str, bool)> {
    let token = raw.split_whitespace().next()?;
    let token = token.split('+').next()?;
    let (numbers, preview) = token
        .split_once('-')
        .map_or((token, false), |(v, _)| (v, true));
    let mut values = [0; 4];
    let mut count = 0;
    for (i, piece) in numbers.split('.').enumerate() {
        *values.get_mut(i)? = piece.parse().ok()?;
        count += 1;
    }
    (count >= 2).then_some((values, token, preview))
}

fn machine(path: &Path) -> Option<u16> {
    let mut file = File::open(path).ok()?;
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos).ok()?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let offset = u32::from_le_bytes(dos[60..64].try_into().ok()?);
    if offset > 4 * 1024 * 1024 {
        return None;
    }
    file.seek(SeekFrom::Start(u64::from(offset))).ok()?;
    let mut pe = [0u8; 6];
    file.read_exact(&mut pe).ok()?;
    (&pe[..4] == b"PE\0\0").then(|| u16::from_le_bytes([pe[4], pe[5]]))
}

fn trusted_file(path: &Path) -> bool {
    path.is_absolute()
        && !path.as_os_str().to_string_lossy().starts_with(r"\\")
        && path.is_file()
        && path.ancestors().all(|p| {
            std::fs::symlink_metadata(p)
                .is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
        })
}

fn windows_dir() -> Option<PathBuf> {
    let mut windows = [0u16; 260];
    let len = unsafe { GetWindowsDirectoryW(windows.as_mut_ptr(), windows.len() as u32) } as usize;
    (len != 0 && len < windows.len()).then(|| PathBuf::from(OsString::from_wide(&windows[..len])))
}

fn system_shell(windows: &Path) -> PathBuf {
    windows.join("System32/WindowsPowerShell/v1.0/powershell.exe")
}

pub fn discover() -> Result<Vec<Shell>, LaunchError> {
    let windows = windows_dir().ok_or(LaunchError::Missing)?;
    let fallback = system_shell(&windows);
    if !trusted_file(&fallback) {
        return Err(LaunchError::Missing);
    }
    let script = include_str!("../scripts/Find-InteractivePowerShell.ps1");
    let mut cmd = Command::new(&fallback);
    let protected_modules = fallback
        .parent()
        .ok_or(LaunchError::Missing)?
        .join("Modules");
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
    ])
    .arg(crate::ps_exec::encoded_command(script))
    .current_dir(windows.join("System32"))
    .env("PSModulePath", protected_modules)
    .creation_flags(0x08000000); // CREATE_NO_WINDOW
    let raw = crate::ps_exec::run_capture(cmd, Duration::from_secs(12))
        .map_err(|e| LaunchError::Discovery(e.to_string()))?;
    let text = String::from_utf8_lossy(&raw);
    let result = text
        .lines()
        .find_map(|line| line.strip_prefix("WSD_SHELL "))
        .ok_or_else(|| LaunchError::Discovery("discovery receipt missing".into()))?;
    let observed: Vec<Observed> = serde_json::from_str(result)
        .map_err(|_| LaunchError::Discovery("invalid discovery receipt".into()))?;
    let mut shells: Vec<_> = observed
        .into_iter()
        .filter_map(|entry| {
            let (version, shown, pre) = product_version(&entry.version)?;
            if version[0] <= 5 || !trusted_file(&entry.path) {
                return None;
            }
            let arch = machine(&entry.path)?;
            if !matches!(arch, 0x8664 | 0x014c) {
                return None;
            }
            Some(Shell {
                path: entry.path,
                version,
                label: format!(
                    "PowerShell {shown} · {}",
                    if arch == 0x8664 { "x64" } else { "x86" }
                ),
                preview: entry.preview || pre,
                native: arch == 0x8664,
            })
        })
        .collect();
    shells.push(Shell {
        path: fallback,
        version: [5, 1, 0, 0],
        label: "Windows PowerShell 5.1 · x64".into(),
        preview: false,
        native: true,
    });
    shells.sort_by(|a, b| {
        a.preview
            .cmp(&b.preview)
            .then(b.version.cmp(&a.version))
            .then(b.native.cmp(&a.native))
            .then(a.path.cmp(&b.path))
    });
    Ok(shells)
}

pub fn selected<'a>(shells: &'a [Shell], manual: Option<&Path>) -> Option<&'a Shell> {
    if let Some(path) = manual {
        let requested = path.to_string_lossy();
        shells
            .iter()
            .find(|s| s.path.to_string_lossy().eq_ignore_ascii_case(&requested))
    } else {
        shells
            .iter()
            .filter(|s| !s.preview)
            .max_by_key(|s| (s.version, s.native))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

use windows_sys::Win32::Foundation::RECT;

fn fitted(window: RECT, work: RECT) -> Option<Placement> {
    let win_w = window.right - window.left;
    let win_h = window.bottom - window.top;
    let work_w = work.right - work.left;
    let work_h = work.bottom - work.top;
    if [win_w, win_h, work_w, work_h].into_iter().any(|n| n <= 0) {
        return None;
    }
    let width = ((win_w * 59 + 50) / 100).clamp(work_w.min(340), work_w);
    let height = ((win_h * 90 + 50) / 100).clamp(work_h.min(240), work_h);
    Some(Placement {
        x: (window.left + (win_w * 6 + 50) / 100).clamp(work.left, work.right - width),
        y: (window.top + (win_h * 3 + 50) / 100).clamp(work.top, work.bottom - height),
        width,
        height,
    })
}

pub fn capture_placement() -> Option<Placement> {
    use windows_sys::Win32::{
        Graphics::Gdi::{
            GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
        },
        UI::Input::KeyboardAndMouse::GetActiveWindow,
        UI::WindowsAndMessaging::GetWindowRect,
    };
    let hwnd = unsafe { GetActiveWindow() };
    if hwnd.is_null() {
        return None;
    }
    let mut window = Default::default();
    let mut monitor = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    let screen = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    if screen.is_null()
        || unsafe { GetWindowRect(hwnd, &mut window) } == 0
        || unsafe { GetMonitorInfoW(screen, &mut monitor) } == 0
    {
        return None;
    }
    fitted(window, monitor.rcWork)
}

// Do not run a resizing PowerShell script in an interactive buffer. Let
// conhost initialize its window before the first PSReadLine prompt instead.
fn launch_args(_place: Option<Placement>) -> String {
    "-NoLogo -NoProfile".into()
}
fn new_console(
    path: &Path,
    dir: &[u16],
    file: &[u16],
    place: Placement,
) -> Result<(), LaunchError> {
    use windows_sys::Win32::System::Threading::*;
    let mut cmd: Vec<u16> = format!("\"{}\" {}", path.display(), launch_args(None))
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USEPOSITION | STARTF_USESIZE,
        dwX: place.x as u32,
        dwY: place.y as u32,
        dwXSize: place.width as u32,
        dwYSize: place.height as u32,
        ..Default::default()
    };
    let mut proc = PROCESS_INFORMATION::default();
    // Both the system shell and approved pwsh installations have absolute paths.
    // No inherited I/O handles or command payload from the discovery worker.
    unsafe {
        if CreateProcessW(
            file.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NEW_CONSOLE,
            std::ptr::null(),
            dir.as_ptr(),
            &startup,
            &mut proc,
        ) == 0
        {
            return Err(LaunchError::Windows(
                std::io::Error::last_os_error().raw_os_error().unwrap_or(1),
            ));
        }
        CloseHandle(proc.hThread);
        CloseHandle(proc.hProcess);
    }
    Ok(())
}

pub fn resolve_mode(catalog: &[Shell], mode: u8) -> Option<&Shell> {
    catalog
        .iter()
        .filter(|s| {
            !s.preview
                && match mode {
                    1 => s.version[0] == 5,
                    2 => s.version[0] > 5 && s.native,
                    _ => true,
                }
        })
        .max_by_key(|s| (s.version, s.native))
}
pub fn update_stable(
    send: std::sync::mpsc::Sender<String>,
    cancel: &Path,
) -> Result<PathBuf, LaunchError> {
    let dir = windows_dir().ok_or(LaunchError::Missing)?;
    let system = system_shell(&dir);
    if !trusted_file(&system) {
        return Err(LaunchError::Missing);
    }
    let installed = discover()?;
    let v = resolve_mode(&installed, 2).map_or([0; 4], |s| s.version);
    let mut cmd = Command::new(&system);
    cmd.args([
        "-NoLogo",
        "-NonInteractive",
        "-NoProfile",
        "-EncodedCommand",
    ])
    .arg(crate::ps_exec::encoded_command(include_str!(
        "../scripts/Install-InteractivePowerShell.ps1"
    )))
    .current_dir(dir.join("System32"))
    .env("WSD_PS_CANCEL", cancel)
    .env("WSD_LOCAL_STABLE", format!("{}.{}.{}", v[0], v[1], v[2]))
    .env("PSModulePath", system.parent().unwrap().join("Modules"))
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::null());
    let err = |e: std::io::Error| LaunchError::Discovery(e.to_string());
    let mut child = crate::engine::ProcessGuard::spawn_servicing(cmd).map_err(err)?;
    let pipe = child
        .child_mut()
        .stdout
        .take()
        .ok_or(LaunchError::Missing)?;
    let mut status = String::new();
    use std::io::BufRead;
    for line in std::io::BufReader::new(pipe).lines().map_while(Result::ok) {
        if let Some(state) = line.strip_prefix("WSD_PS ") {
            status = state.into();
            let _ = send.send(status.clone());
        }
    }
    let code = child.child_mut().wait().map_err(err)?;
    let _ = std::fs::remove_file(cancel);
    if status == "ERROR CANCELLED" {
        return Err(LaunchError::Cancelled);
    }
    let Some((expected, _, false)) = status.strip_prefix("READY ").and_then(product_version) else {
        return Err(LaunchError::Discovery(format!("{status} · {code}")));
    };
    let list = discover()?;
    let found = resolve_mode(&list, 2)
        .filter(|s| s.version >= expected && code.success())
        .ok_or(LaunchError::SelectionUnavailable)?;
    let mut probe = Command::new(&found.path);
    probe
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Write($PSVersionTable.PSVersion.ToString())",
        ])
        .creation_flags(0x08000000);
    let output = crate::ps_exec::run_capture(probe, Duration::from_secs(12))
        .map_err(|e| LaunchError::Discovery(e.to_string()))?;
    if product_version(String::from_utf8_lossy(&output).trim())
        .is_none_or(|(real, _, pre)| pre || real[..3] != found.version[..3])
    {
        return Err(LaunchError::SelectionUnavailable);
    }
    Ok(found.path.clone())
}
pub fn launch(manual: Option<&Path>, place: Option<Placement>) -> Result<(), LaunchError> {
    let shells = discover()?;
    let program = selected(&shells, manual).ok_or(if manual.is_some() {
        LaunchError::SelectionUnavailable
    } else {
        LaunchError::Missing
    })?;
    if !trusted_file(&program.path) {
        return Err(LaunchError::SelectionUnavailable);
    }
    let system = windows_dir().ok_or(LaunchError::Missing)?.join("System32");
    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<_>>();
    let file = wide(program.path.as_os_str());
    let dir = wide(system.as_os_str());
    if crate::repair::elevated()
        && let Some(placement) = place
    {
        return new_console(&program.path, &dir, &file, placement);
    }
    let args = wide(std::ffi::OsStr::new(&launch_args(place)));
    let verb = wide(std::ffi::OsStr::new(if crate::repair::elevated() {
        "open"
    } else {
        "runas"
    }));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: args.as_ptr(),
        lpDirectory: dir.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    let result = unsafe { ShellExecuteExW(&mut info) };
    if result == 0 {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
        return Err(match code {
            1223 => LaunchError::Cancelled,
            code => LaunchError::Windows(code),
        });
    }
    if !info.hProcess.is_null() {
        unsafe { CloseHandle(info.hProcess) };
    }
    Ok(())
}

#[cfg(test)]
pub fn fixture_catalog() -> Vec<Shell> {
    [
        (r"C:\Program Files\PowerShell\7\pwsh.exe", "7.7.0"),
        (
            r"C:\Program Files\PowerShell\7-preview\pwsh.exe",
            "7.8.0-preview.2",
        ),
        (
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "5.1",
        ),
    ]
    .into_iter()
    .map(|(path, label)| {
        let (version, _, preview) = product_version(label).unwrap();
        Shell {
            path: path.into(),
            version,
            label: format!("PowerShell {label} · x64"),
            preview,
            native: true,
        }
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn shell(version: &str, file: &str, native: bool) -> Shell {
        let (version_n, _, preview) = product_version(version).unwrap();
        Shell {
            path: PathBuf::from(file),
            version: version_n,
            label: version.into(),
            preview,
            native,
        }
    }
    #[test]
    fn console_follows_its_owner_on_both_monitors() {
        let rect = |left, top, right, bottom| RECT {
            left,
            top,
            right,
            bottom,
        };
        let normal = fitted(rect(132, 97, 1510, 1325), rect(0, 0, 1920, 1400)).unwrap();
        assert_eq!(
            normal,
            Placement {
                x: 215,
                y: 134,
                width: 813,
                height: 1105
            }
        );
        let secondary = fitted(rect(-1120, 40, -200, 820), rect(-1440, 0, 0, 720)).unwrap();
        assert_eq!(
            secondary,
            Placement {
                x: -1065,
                y: 18,
                width: 543,
                height: 702
            }
        );
        assert_eq!(launch_args(Some(secondary)), "-NoLogo -NoProfile");
        assert_eq!(launch_args(None), "-NoLogo -NoProfile");
    }

    #[test]
    fn auto_orders_numerically_prefers_x64_and_never_selects_preview() {
        let shells = [
            shell(
                "7.11.0-preview.2",
                r"C:\Program Files\PowerShell\7-preview\pwsh.exe",
                true,
            ),
            shell("7.9.99", "older", true),
            shell("7.10.0 SHA: abc", "stable x64", true),
            shell("7.10.0", "stable x86", false),
            shell("5.1", "fallback", true),
        ];
        assert_eq!(
            selected(&shells, None).unwrap().path,
            Path::new("stable x64")
        );
        assert_eq!(
            selected(&shells[4..], None).unwrap().path,
            Path::new("fallback")
        );
        assert!(selected(&shells, Some(&shells[0].path)).unwrap().preview);
        assert!(selected(&shells, Some(Path::new("missing previous path"))).is_none());
        assert!(product_version("unknown").is_none());
    }
}

#[test]
fn explicit_modes_prefer_stable_and_keep_51() {
    let mut list = fixture_catalog();
    assert_eq!(resolve_mode(&list, 0).unwrap().version[0], 7);
    assert_eq!(resolve_mode(&list, 1).unwrap().version[0], 5);
    assert!(!resolve_mode(&list, 2).unwrap().preview);
    list.retain(|s| s.preview || s.version[0] == 5);
    assert!(resolve_mode(&list, 2).is_none());
    assert_eq!(resolve_mode(&list, 0).unwrap().version[0], 5);
}
