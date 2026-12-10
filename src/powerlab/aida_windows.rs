use super::{MAX_BYTES, Platform};
use std::{
    ffi::{OsStr, c_void},
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, HANDLE, HWND, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
    },
    Globalization::{CP_ACP, MultiByteToWideChar},
    System::{
        Diagnostics::{
            Debug::ReadProcessMemory,
            ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
        },
        Memory::{
            FILE_MAP_READ, MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
            OpenFileMappingW, UnmapViewOfFile, VirtualQuery,
        },
        RemoteDesktop::ProcessIdToSessionId,
        Threading::{
            CreateProcessW, GetCurrentProcess, GetCurrentProcessId, OpenProcess,
            PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW, STARTF_USESHOWWINDOW, STARTUPINFOW, WaitForSingleObject,
        },
    },
    UI::WindowsAndMessaging::{
        EnumWindows, GetMenu, GetMenuItemCount, GetMenuItemID, GetMenuStringW, GetSubMenu,
        GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible, MF_BYPOSITION, PostMessageW,
        SW_SHOWMINNOACTIVE, ShowWindowAsync, WM_CLOSE, WM_COMMAND,
    },
};

#[derive(Default)]
pub(super) struct Local;

pub(super) struct Child {
    handle: OwnedHandle,
    pid: u32,
    minimize_until: Instant,
    minimized: bool,
}

impl Platform for Local {
    type Child = Child;

    fn running(&self, configured_path: &Path) -> io::Result<bool> {
        running_in_session(configured_path)
    }

    fn launch(&self, path: &Path) -> io::Result<Child> {
        let metadata = std::fs::metadata(path)?;
        if !metadata.is_file()
            || !path.is_absolute()
            || !path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "C8 must point to an AIDA64 executable",
            ));
        }
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "No AIDA64 working directory")
        })?;
        let app = wide(path.as_os_str());
        let mut command = Vec::with_capacity(app.len() + 2);
        command.push(b'"' as u16);
        command.extend_from_slice(&app[..app.len() - 1]);
        command.extend_from_slice(&[b'"' as u16, 0]);
        let working_dir = wide(parent.as_os_str());

        let si = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESHOWWINDOW,
            wShowWindow: SW_SHOWMINNOACTIVE as u16,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        // Explicit executable and working directory; no shell or inherited handles.
        if unsafe {
            CreateProcessW(
                app.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                0,
                0,
                null(),
                working_dir.as_ptr(),
                &si,
                &mut pi,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // CreateProcessW returned both handles with ownership.
        drop(unsafe { OwnedHandle::from_raw_handle(pi.hThread) });
        Ok(Child {
            handle: unsafe { OwnedHandle::from_raw_handle(pi.hProcess) },
            pid: pi.dwProcessId,
            minimize_until: Instant::now() + Duration::from_secs(6),
            minimized: false,
        })
    }

    fn alive(&self, child: &Child) -> bool {
        unsafe { WaitForSingleObject(child.handle.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }

    fn minimize_new(&self, child: &mut Child) {
        if !child.minimized
            && Instant::now() < child.minimize_until
            && self.alive(child)
            && let Some(window) = main_window(child.pid, true)
            && self.alive(child)
        {
            unsafe { ShowWindowAsync(window, SW_SHOWMINNOACTIVE) };
            child.minimized = true;
        }
    }

    fn read(&self) -> io::Result<Option<String>> {
        let Some(bytes) = read_mapping(OsStr::new("AIDA64_SensorValues"))? else {
            return Ok(None);
        };
        if let Ok(text) = std::str::from_utf8(&bytes) {
            return Ok(Some(text.to_owned()));
        }
        decode_ansi(&bytes).map(Some)
    }

    fn close(&self, child: Child) -> bool {
        // The stored process handle belongs to the process we created. Never
        // send exit to a reused PID or to a borrowed instance.
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.alive(&child) {
            if let Some(window) = main_window(child.pid, false) {
                if self.alive(&child) {
                    request_exit(window);
                    unsafe { WaitForSingleObject(child.handle.as_raw_handle(), 2000) };
                }
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
        // A failed wait or a process still running must not be marked stopped.
        unsafe { WaitForSingleObject(child.handle.as_raw_handle(), 0) == 0 }
    }
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn session(pid: u32) -> io::Result<u32> {
    let mut id = 0;
    if unsafe { ProcessIdToSessionId(pid, &mut id) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(id)
}

fn running_in_session(configured_path: &Path) -> io::Result<bool> {
    let current = session(unsafe { GetCurrentProcessId() })?;
    let list = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if list == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let list = unsafe { OwnedHandle::from_raw_handle(list) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut present = unsafe { Process32FirstW(list.as_raw_handle(), &mut entry) };
    while present != 0 {
        let len = entry
            .szExeFile
            .iter()
            .position(|ch| *ch == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        let known_name = name.eq_ignore_ascii_case("aida64.exe");
        let edited_name = configured_path
            .file_name()
            .is_some_and(|exe| exe.eq_ignore_ascii_case(&name));
        if (known_name || edited_name)
            && session(entry.th32ProcessID).ok() == Some(current)
            && (known_name || same_image(entry.th32ProcessID, configured_path))
        {
            return Ok(true);
        }
        present = unsafe { Process32NextW(list.as_raw_handle(), &mut entry) };
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
        Ok(false)
    } else {
        Err(error)
    }
}

fn same_image(pid: u32, expected: &Path) -> bool {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return false;
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut name = vec![0u16; 32768];
    let mut len = name.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            PROCESS_NAME_WIN32,
            name.as_mut_ptr(),
            &mut len,
        )
    } == 0
    {
        return false;
    }
    let name = String::from_utf16_lossy(&name[..len as usize]);
    let actual = std::fs::canonicalize(name);
    let expected = std::fs::canonicalize(expected);
    matches!((actual, expected), (Ok(actual), Ok(expected)) if actual == expected)
}

fn main_window(pid: u32, visible_only: bool) -> Option<HWND> {
    struct Lookup {
        pid: u32,
        visible_only: bool,
        window: HWND,
    }
    unsafe extern "system" fn observe(hwnd: HWND, ptr: isize) -> i32 {
        // EnumWindows invokes the callback synchronously with the Lookup alive.
        let lookup = unsafe { &mut *(ptr as *mut Lookup) };
        let mut pid = 0;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if pid != lookup.pid || (lookup.visible_only && unsafe { IsWindowVisible(hwnd) } == 0) {
            return 1;
        }
        let mut title = [0u16; 128];
        let n = unsafe { GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32) };
        if n > 0 && String::from_utf16_lossy(&title[..n as usize]).starts_with("AIDA64") {
            lookup.window = hwnd;
            return 0;
        }
        1
    }
    let mut lookup = Lookup {
        pid,
        visible_only,
        window: null_mut(),
    };
    unsafe { EnumWindows(Some(observe), (&mut lookup as *mut Lookup) as isize) };
    (!lookup.window.is_null()).then_some(lookup.window)
}

fn request_exit(window: HWND) {
    // Use the app's own File > Exit when exposed as a Win32 menu. This
    // preserves Close-to-tray preferences. Otherwise ask for a normal close.
    let menu = unsafe { GetMenu(window) };
    if !menu.is_null() {
        let file = unsafe { GetSubMenu(menu, 0) };
        if !file.is_null() {
            for i in 0..unsafe { GetMenuItemCount(file) }.max(0) as u32 {
                let mut title = [0u16; 96];
                let n = unsafe {
                    GetMenuStringW(
                        file,
                        i,
                        title.as_mut_ptr(),
                        title.len() as i32,
                        MF_BYPOSITION,
                    )
                };
                if n <= 0 {
                    continue;
                }
                let name = String::from_utf16_lossy(&title[..n as usize]).replace('&', "");
                if matches!(
                    name.split('\t').next().map(str::trim),
                    Some("Exit" | "Выход")
                ) {
                    let id = unsafe { GetMenuItemID(file, i as i32) };
                    if id != u32::MAX {
                        unsafe { PostMessageW(window, WM_COMMAND, id as usize, 0) };
                        return;
                    }
                }
            }
        }
    }
    unsafe { PostMessageW(window, WM_CLOSE, 0, 0) };
}

struct MappedView(MEMORY_MAPPED_VIEW_ADDRESS);

impl Drop for MappedView {
    fn drop(&mut self) {
        unsafe { UnmapViewOfFile(self.0) };
    }
}

fn read_mapping(name: &OsStr) -> io::Result<Option<Vec<u8>>> {
    // This unqualified name is in the caller's Windows session namespace.
    let mapping = unsafe { OpenFileMappingW(FILE_MAP_READ, 0, wide(name).as_ptr()) };
    if mapping.is_null() {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            Ok(None)
        } else {
            Err(error)
        };
    }
    let mapping = unsafe { OwnedHandle::from_raw_handle(mapping) };
    let view = unsafe { MapViewOfFile(mapping.as_raw_handle(), FILE_MAP_READ, 0, 0, 0) };
    if view.Value.is_null() {
        return Err(io::Error::last_os_error());
    }
    let view = MappedView(view);
    let mut info = MEMORY_BASIC_INFORMATION::default();
    if unsafe {
        VirtualQuery(
            view.0.Value,
            &mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let len = info.RegionSize.min(MAX_BYTES);
    let mut first = vec![0; len];
    let mut second = vec![0; len];
    for _ in 0..3 {
        let a = copy_c_string(view.0.Value, &mut first)?;
        let b = copy_c_string(view.0.Value, &mut second)?;
        if let (Some(a), Some(b)) = (a, b)
            && a == b
        {
            return Ok(Some(a.to_vec()));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "unterminated or changing sensor snapshot",
    ))
}

fn copy_c_string(address: *const c_void, dest: &mut [u8]) -> io::Result<Option<&[u8]>> {
    // Copy through Windows rather than borrow a Rust slice into memory which
    // the publisher can change at the same time.
    let process: HANDLE = unsafe { GetCurrentProcess() };
    let mut read = 0;
    if unsafe {
        ReadProcessMemory(
            process,
            address,
            dest.as_mut_ptr().cast(),
            dest.len(),
            &mut read,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(dest[..read]
        .iter()
        .position(|b| *b == 0)
        .map(|len| &dest[..len]))
}

fn decode_ansi(bytes: &[u8]) -> io::Result<String> {
    let mut text = vec![0u16; bytes.len()];
    let n = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            text.as_mut_ptr(),
            text.len() as i32,
        )
    };
    if n <= 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&text[..n as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Memory::{CreateFileMappingW, FILE_MAP_WRITE, PAGE_READWRITE};

    #[test]
    fn aida_read_only_mapping_reads_past_first_page_and_releases_all_handles() {
        let name = format!("WinDiag.Aida64.Test.{}", std::process::id());
        let name = OsStr::new(&name);
        assert!(read_mapping(name).unwrap().is_none());
        let handle = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE,
                0,
                32768,
                wide(name).as_ptr(),
            )
        };
        assert!(!handle.is_null(), "{}", io::Error::last_os_error());
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        let view = unsafe { MapViewOfFile(handle.as_raw_handle(), FILE_MAP_WRITE, 0, 0, 0) };
        assert!(!view.Value.is_null(), "{}", io::Error::last_os_error());
        let view = MappedView(view);
        let payload = vec![b'X'; 19000];
        unsafe {
            std::ptr::copy_nonoverlapping(
                payload.as_ptr(),
                view.0.Value.cast::<u8>(),
                payload.len(),
            )
        };
        assert_eq!(read_mapping(name).unwrap(), Some(payload));
        drop(view);
        drop(handle);
        assert!(
            read_mapping(name).unwrap().is_none(),
            "no consumer handle keeps the old mapping alive"
        );
    }

    #[test]
    #[ignore = "Reads a user-authorized running AIDA64 on the reference PC"]
    fn aida_native_shared_memory_two_minute_component_check() {
        use super::super::{Reader, SOURCE, STATUS_ID, Status};
        let mut reader = Reader::<Local>::default();
        let path = Path::new(r"C:\TOOLS\WinDiag\=CLEAN=\AIDA64\aida64.exe");
        assert!(
            reader.platform.running(path).unwrap(),
            "start the reference AIDA64 first"
        );
        reader.path = Some(path.to_path_buf()); // Observe the borrowed process. No launch or close.
        let mut universe = std::collections::BTreeSet::new();
        let mut observed_counts = Vec::new();
        let mut times = Vec::new();
        let start = Instant::now();
        for index in 0..=40 {
            let wait =
                (start + Duration::from_secs(index * 3)).saturating_duration_since(Instant::now());
            thread::sleep(wait);
            let readings = reader.poll(None);
            times.push(start.elapsed().as_millis());
            let status = readings
                .iter()
                .find(|metric| metric.id == STATUS_ID)
                .unwrap();
            assert_eq!(Status::from_metric(status), Status::Reading, "{status:?}");
            assert!(readings.iter().all(|metric| metric.source == SOURCE));
            universe.extend(
                readings
                    .iter()
                    .filter(|m| m.id != STATUS_ID)
                    .map(|m| (m.id.clone(), m.unit.clone())),
            );
            observed_counts.push(readings.len() - 1);
        }
        let gaps = times.windows(2).map(|s| s[1] - s[0]).collect::<Vec<_>>();
        println!(
            "AIDA64 mapping native component: frames={}, elapsed_ms={}, count_range={:?}..{:?}, gap_ms_min={:?}, max={:?}, mean={:.2}",
            times.len(),
            times.last().unwrap(),
            observed_counts.iter().min(),
            observed_counts.iter().max(),
            gaps.iter().min(),
            gaps.iter().max(),
            gaps.iter().sum::<u128>() as f64 / gaps.len() as f64
        );
        let expected = [
            "aida64.volt.VP12V",
            "aida64.volt.VP5V",
            "aida64.volt.V33V",
            "aida64.fan.FCHA4",
            "aida64.fan.FWPUMP",
            "aida64.pwr.PCPUPKG",
            "aida64.pwr.PGPU1",
        ];
        for id in expected {
            assert!(
                universe.iter().any(|(actual, _)| actual == id),
                "missing {id}"
            );
        }
        assert!(reader.owned.is_none());
    }
}
