//! v1.0 standard Windows "Save As" dialog for the Details windows
//! (`GetSaveFileNameW`, comdlg32). Saves only what the caller passes — the
//! current module's text — never the global journal.

use std::path::{Path, PathBuf};

/// Result of one Save As interaction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(any(not(windows), test), allow(dead_code))]
pub enum SavePick {
    /// The user chose this file.
    Path(PathBuf),
    /// The user closed the dialog without choosing.
    Cancelled,
    /// The dialog could not be shown (no Windows dialog available).
    Unavailable,
}

/// Shows the modal Save As dialog: initial folder `dir`, proposed
/// `file_name`, filter "Text (*.txt)". Blocks the calling (UI) thread while
/// open, exactly like any native modal dialog.
pub fn save_as(dir: &Path, file_name: &str, title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    {
        imp::save_as(dir, file_name, title)
    }
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, file_name, title);
        SavePick::Unavailable
    }
}

/// Native selection only; no export confirmation or filesystem mutation.
pub fn open_zip(dir: &Path) -> SavePick {
    open_zip_named(dir, "Выбери диагностический ZIP")
}

pub(crate) fn open_zip_named(dir: &Path, title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    {
        imp::pick(dir, "", title, imp::Kind::Zip)
    }
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, title);
        SavePick::Unavailable
    }
}

pub(crate) fn open_wim(dir: &Path, title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    {
        imp::pick(dir, "", title, imp::Kind::Wim)
    }
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, title);
        SavePick::Unavailable
    }
}

pub(crate) fn open_repair_file(dir: &Path, title: &str, iso: bool, system_file: bool) -> SavePick {
    #[cfg(all(windows, not(test)))]
    return imp::pick(
        dir,
        "",
        title,
        if system_file {
            imp::Kind::SystemFile
        } else if iso {
            imp::Kind::Iso
        } else {
            imp::Kind::RepairImage
        },
    );
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, title, iso, system_file);
        SavePick::Unavailable
    }
}

pub(crate) fn open_tool(dir: &Path, title: &str, exe_only: bool) -> SavePick {
    #[cfg(all(windows, not(test)))]
    {
        let kind = if exe_only {
            imp::Kind::Exe
        } else {
            imp::Kind::Tool
        };
        imp::pick(dir, "", title, kind)
    }
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, title, exe_only);
        SavePick::Unavailable
    }
}

#[allow(dead_code)] // Legacy MSI picker, exercised by the MSI backend fixtures.
pub(crate) fn open_msi(dir: &Path, title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    return imp::pick(dir, "", title, imp::Kind::Msi);
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, title);
        SavePick::Unavailable
    }
}

pub(crate) fn save_markdown(dir: &Path, name: &str, title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    return imp::pick(dir, name, title, imp::Kind::SaveMarkdown);
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, name, title);
        SavePick::Unavailable
    }
}

pub(crate) fn open_diagcab(dir: &Path, title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    return imp::pick(dir, "", title, imp::Kind::Diagcab);
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, title);
        SavePick::Unavailable
    }
}

pub(crate) fn open_storage_text(dir: &Path, title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    {
        imp::pick(dir, "", title, imp::Kind::StorageText)
    }
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, title);
        SavePick::Unavailable
    }
}

pub(crate) fn open_debugger_package(dir: &Path, title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    {
        imp::pick(dir, "", title, imp::Kind::DebuggerPackage)
    }
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, title);
        SavePick::Unavailable
    }
}

pub(crate) fn open_dumps(dir: &Path, title: &str) -> Result<Vec<PathBuf>, SavePick> {
    #[cfg(all(windows, not(test)))]
    return imp::pick_paths(dir, "", title, imp::Kind::Dump, true);
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, title);
        Err(SavePick::Unavailable)
    }
}

pub(crate) fn open_cleanup_update(dir: &Path, title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    return imp::pick(dir, "", title, imp::Kind::CleanupRules);
    #[cfg(any(not(windows), test))]
    {
        let _ = (dir, title);
        SavePick::Unavailable
    }
}

pub(crate) fn open_owner_profile(title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    return imp::pick(Path::new(""), "", title, imp::Kind::Owner);
    #[cfg(any(not(windows), test))]
    {
        let _ = title;
        SavePick::Unavailable
    }
}

pub(crate) fn open_folder(title: &str) -> SavePick {
    #[cfg(all(windows, not(test)))]
    {
        imp::open_folder(title)
    }
    #[cfg(any(not(windows), test))]
    {
        let _ = title;
        SavePick::Unavailable
    }
}

#[cfg(all(windows, not(test)))]
mod imp {
    use super::SavePick;
    use std::path::{Path, PathBuf};
    use std::{
        ffi::OsString,
        os::windows::ffi::{OsStrExt, OsStringExt},
    };

    #[repr(C)]
    #[allow(non_snake_case)]
    struct OpenFileNameW {
        lStructSize: u32,
        hwndOwner: isize,
        hInstance: isize,
        lpstrFilter: *const u16,
        lpstrCustomFilter: *mut u16,
        nMaxCustFilter: u32,
        nFilterIndex: u32,
        lpstrFile: *mut u16,
        nMaxFile: u32,
        lpstrFileTitle: *mut u16,
        nMaxFileTitle: u32,
        lpstrInitialDir: *const u16,
        lpstrTitle: *const u16,
        Flags: u32,
        nFileOffset: u16,
        nFileExtension: u16,
        lpstrDefExt: *const u16,
        lCustData: isize,
        lpfnHook: *const std::ffi::c_void,
        lpTemplateName: *const u16,
        pvReserved: *const std::ffi::c_void,
        dwReserved: u32,
        FlagsEx: u32,
    }

    const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
    const OFN_HIDEREADONLY: u32 = 0x0000_0004;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_EXPLORER: u32 = 0x0008_0000;

    #[link(name = "comdlg32")]
    unsafe extern "system" {
        fn GetSaveFileNameW(ofn: *mut OpenFileNameW) -> i32;
        fn GetOpenFileNameW(ofn: *mut OpenFileNameW) -> i32;
        fn CommDlgExtendedError() -> u32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetActiveWindow() -> isize;
    }

    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) fn open_folder(title: &str) -> SavePick {
        use std::ffi::{OsString, c_void};
        use std::os::windows::ffi::OsStringExt;
        #[repr(C)]
        struct BrowseInfo {
            owner: isize,
            root: *const c_void,
            display: *mut u16,
            title: *const u16,
            flags: u32,
            callback: Option<unsafe extern "system" fn(isize, u32, isize, isize) -> i32>,
            param: isize,
            image: i32,
        }
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn SHBrowseForFolderW(info: *mut BrowseInfo) -> *mut c_void;
            fn SHGetPathFromIDListEx(
                id: *const c_void,
                path: *mut u16,
                len: u32,
                flags: u32,
            ) -> i32;
        }
        #[link(name = "ole32")]
        unsafe extern "system" {
            fn CoInitializeEx(reserved: *mut c_void, model: u32) -> i32;
            fn CoUninitialize();
            fn CoTaskMemFree(ptr: *mut c_void);
        }
        let title = wide(title);
        let mut display = [0u16; 260];
        let mut buffer = vec![0u16; 32_768];
        unsafe {
            let owner = GetActiveWindow();
            if owner == 0 {
                return SavePick::Unavailable;
            }
            // The newer shell picker requires a single-threaded COM apartment.
            if CoInitializeEx(std::ptr::null_mut(), 2) < 0 {
                return SavePick::Unavailable;
            }
            let mut info = BrowseInfo {
                owner,
                root: std::ptr::null(),
                display: display.as_mut_ptr(),
                title: title.as_ptr(),
                flags: 0x51,
                callback: None,
                param: 0,
                image: 0,
            };
            let id = SHBrowseForFolderW(&mut info);
            let picked = if id.is_null() {
                SavePick::Cancelled
            } else {
                let ok = SHGetPathFromIDListEx(id, buffer.as_mut_ptr(), buffer.len() as u32, 0);
                CoTaskMemFree(id);
                if ok == 0 {
                    SavePick::Unavailable
                } else {
                    let len = buffer
                        .iter()
                        .position(|&ch| ch == 0)
                        .unwrap_or(buffer.len());
                    SavePick::Path(PathBuf::from(OsString::from_wide(&buffer[..len])))
                }
            };
            CoUninitialize();
            picked
        }
    }

    pub fn save_as(dir: &Path, file_name: &str, title: &str) -> SavePick {
        pick(dir, file_name, title, Kind::SaveText)
    }

    #[derive(Clone, Copy)]
    pub(super) enum Kind {
        SaveText,
        SaveMarkdown,
        #[allow(dead_code)]
        Msi,
        Zip,
        Tool,
        Exe,
        Diagcab,
        Wim,
        Iso,
        RepairImage,
        SystemFile,
        Dump,
        StorageText,
        DebuggerPackage,
        Owner,
        CleanupRules,
    }

    pub(super) fn pick(dir: &Path, file_name: &str, title: &str, kind: Kind) -> SavePick {
        match pick_paths(dir, file_name, title, kind, false) {
            Ok(paths) => paths
                .into_iter()
                .next()
                .map_or(SavePick::Unavailable, SavePick::Path),
            Err(error) => error,
        }
    }

    pub(super) fn pick_paths(
        dir: &Path,
        file_name: &str,
        title: &str,
        kind: Kind,
        many: bool,
    ) -> Result<Vec<PathBuf>, SavePick> {
        let open = !matches!(kind, Kind::SaveText | Kind::SaveMarkdown);
        if !open {
            let _ = std::fs::create_dir_all(dir);
        }
        let buffer_len = if many {
            262_144
        } else if matches!(kind, Kind::Iso | Kind::RepairImage | Kind::SystemFile) {
            8192
        } else {
            1024
        };
        let mut buf = vec![0u16; buffer_len];
        for (i, c) in file_name.encode_utf16().take(1000).enumerate() {
            buf[i] = c;
        }
        let (filter, extension) = match kind {
            Kind::Msi => ("Windows Installer package (*.msi)\0*.msi\0\0", "msi"),
            Kind::SaveMarkdown => ("Markdown (*.md)\0*.md\0\0", "md"),
            Kind::Zip => ("Diagnostic ZIP (*.zip)\0*.zip\0\0", "zip"),
            Kind::Tool => ("EXE, BAT, CMD\0*.exe;*.bat;*.cmd\0\0", "exe"),
            Kind::Wim => ("Windows image (*.wim)\0*.wim\0\0", "wim"),
            Kind::Iso => ("ISO (*.iso)\0*.iso\0\0", "iso"),
            Kind::RepairImage => (
                "Windows image (*.wim;*.esd;*.swm)\0*.wim;*.esd;*.swm\0\0",
                "wim",
            ),
            Kind::SystemFile => ("System file (*.*)\0*.*\0\0", ""),
            Kind::StorageText => ("SMART (*.txt;*.log)\0*.txt;*.log\0\0", "txt"),
            Kind::DebuggerPackage => (
                "Microsoft MSIX/AppX\0*.msix;*.msixbundle;*.appx;*.appxbundle\0\0",
                "msix",
            ),
            Kind::Dump => ("Windows dumps (*.dmp;*.mdmp)\0*.dmp;*.mdmp\0\0", "dmp"),
            Kind::Owner => ("WinDiag owner profile (*.txt)\0*.txt\0\0", "txt"),
            Kind::CleanupRules => ("Signed Cleanup Database (*.json)\0*.json\0\0", "json"),
            Kind::Exe => ("EXE (*.exe)\0*.exe\0\0", "exe"),
            Kind::Diagcab => (
                "Microsoft troubleshooter (*.diagcab)\0*.diagcab\0\0",
                "diagcab",
            ),
            Kind::SaveText => ("Text (*.txt)\0*.txt\0All files (*.*)\0*.*\0\0", "txt"),
        };
        let filter: Vec<u16> = filter.encode_utf16().collect();
        let initial: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let title_w = wide(title);
        let ext = wide(extension);
        let mut ofn = OpenFileNameW {
            lStructSize: std::mem::size_of::<OpenFileNameW>() as u32,
            hwndOwner: unsafe { GetActiveWindow() },
            hInstance: 0,
            lpstrFilter: filter.as_ptr(),
            lpstrCustomFilter: std::ptr::null_mut(),
            nMaxCustFilter: 0,
            nFilterIndex: 1,
            lpstrFile: buf.as_mut_ptr(),
            nMaxFile: buf.len() as u32,
            lpstrFileTitle: std::ptr::null_mut(),
            nMaxFileTitle: 0,
            lpstrInitialDir: initial.as_ptr(),
            lpstrTitle: title_w.as_ptr(),
            Flags: (if open {
                0x0000_1000
            } else {
                OFN_OVERWRITEPROMPT
            }) | OFN_HIDEREADONLY
                | OFN_NOCHANGEDIR
                | OFN_PATHMUSTEXIST
                | OFN_EXPLORER
                | if many { 0x200 } else { 0 }, // OFN_ALLOWMULTISELECT
            nFileOffset: 0,
            nFileExtension: 0,
            lpstrDefExt: ext.as_ptr(),
            lCustData: 0,
            lpfnHook: std::ptr::null(),
            lpTemplateName: std::ptr::null(),
            pvReserved: std::ptr::null(),
            dwReserved: 0,
            FlagsEx: 0,
        };
        // SAFETY: every pointer refers to a live, NUL-terminated buffer
        // owned by this frame for the whole (modal) call.
        let ok = unsafe {
            if open {
                GetOpenFileNameW(&mut ofn)
            } else {
                GetSaveFileNameW(&mut ofn)
            }
        };
        if ok != 0 {
            let mut parts = buf.split(|c| *c == 0).take_while(|part| !part.is_empty());
            let first = parts
                .next()
                .map(|p| PathBuf::from(OsString::from_wide(p)))
                .ok_or(SavePick::Unavailable)?;
            let selected: Vec<_> = parts
                .map(|name| first.join(OsString::from_wide(name)))
                .collect();
            return Ok(if selected.is_empty() {
                vec![first]
            } else {
                selected
            });
        }
        if unsafe { CommDlgExtendedError() } == 0 {
            Err(SavePick::Cancelled)
        } else {
            Err(SavePick::Unavailable)
        }
    }
}

/// Writes `text` as UTF-8 with BOM (Notepad-friendly) to `path`.
pub fn write_text(path: &Path, text: &str) -> Result<PathBuf, String> {
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(text.replace("\r\n", "\n").replace('\n', "\r\n").as_bytes());
    std::fs::write(path, bytes)
        .map(|_| path.to_path_buf())
        .map_err(|e| format!("{e} — {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tests_never_open_a_modal_dialog_and_write_text_is_utf8_bom_crlf() {
        assert_eq!(
            save_as(Path::new("C:\\"), "x.txt", "t"),
            SavePick::Unavailable
        );
        let dir = std::env::temp_dir().join(format!("wsd_dlg_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.txt");
        write_text(&p, "Строка 1\nline 2").unwrap();
        let b = std::fs::read(&p).unwrap();
        assert!(b.starts_with(&[0xEF, 0xBB, 0xBF]));
        assert!(String::from_utf8(b[3..].to_vec()).unwrap() == "Строка 1\r\nline 2");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
