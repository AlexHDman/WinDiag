//! Bounded, read-only preview. Cleanup reopens each planned file exclusively
//! and checks its final path and Windows file identity on the deletion handle.
use super::rules::valid_segment;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
    path::{Component, Path, PathBuf, Prefix},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
        FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_NO_RECALL,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FileBasicInfo, FileDispositionInfo,
        FileIdInfo, FileStandardInfo, GetDiskFreeSpaceExW, GetDriveTypeW,
        GetFileInformationByHandleEx, GetFinalPathNameByHandleW, SetFileInformationByHandle,
    },
    System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    },
};

const MAX_OBJECTS: u64 = 500_000;
const MAX_CANDIDATES: usize = 100_000;
const MAX_ISSUES: usize = 96;
const DELETE_ACCESS: u32 = 0x0001_0000;
const WINDOWS_TO_UNIX_SECONDS: u64 = 11_644_473_600;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FileId {
    volume: u64,
    bytes: [u8; 16],
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Stamp {
    id: FileId,
    created: i64,
    written: i64,
    modified: i64,
    allocated: u64,
    size: u64,
    links: u32,
    attributes: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Cleanup,
    Preview,
    Diagnostic,
}

#[derive(Clone, Debug)]
pub struct Job {
    pub rule: String,
    pub root: PathBuf,
    pub profile: String,
    pub age: Duration,
    pub access: Access,
    pub blocked_by: &'static [&'static str],
    pub exclude: Vec<String>,
}
#[derive(Clone, Debug)]
pub struct Object {
    pub job: usize,
    root_id: Option<FileId>,
    pub path: PathBuf,
    stamp: Stamp,
}
impl Object {
    #[cfg(test)]
    pub(super) fn screenshot_fixture(path: &str, size: u64, id: u8) -> Self {
        Self {
            job: 0,
            root_id: None,
            path: PathBuf::from(path),
            stamp: Stamp {
                id: FileId {
                    volume: 1,
                    bytes: [id; 16],
                },
                created: 134090000000000000,
                written: 134090000000000000,
                modified: 134090000000000000,
                allocated: size,
                size,
                links: 1,
                attributes: 0x80,
            },
        }
    }
    pub fn size(&self) -> u64 {
        self.stamp.size
    }
    pub fn can_clean(&self, jobs: &[Job]) -> bool {
        jobs[self.job].access == Access::Cleanup
    }

    pub(super) fn allocated(&self) -> u64 {
        self.stamp.allocated
    }

    pub(super) fn dates(&self) -> (u64, u64) {
        let unix =
            |value: i64| (value.max(0) as u64 / 10_000_000).saturating_sub(WINDOWS_TO_UNIX_SECONDS);
        (unix(self.stamp.created), unix(self.stamp.written))
    }

    pub(super) fn removable_duplicate(&self) -> bool {
        self.stamp.links == 1 && !protected(&self.path) && !self.cloud_placeholder()
    }

    fn cloud_placeholder(&self) -> bool {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_RECALL_ON_OPEN,
        };
        self.stamp.attributes
            & (FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
            != 0
    }

    pub(super) fn read_verified(&self) -> io::Result<File> {
        if self.cloud_placeholder() {
            return Err(io::Error::other("Cloud data is not local"));
        }
        let (file, stamp, _) = opened_for(&self.path, false, true)?;
        if stamp != self.stamp {
            return Err(io::Error::other("File changed since scan"));
        }
        Ok(file)
    }
}

#[derive(Clone, Default)]
pub struct Control(Arc<AtomicU8>);
impl Control {
    pub fn pause(&self, pause: bool) {
        let changed = if pause { (0, 1) } else { (1, 0) };
        let _ = self
            .0
            .compare_exchange(changed.0, changed.1, Ordering::AcqRel, Ordering::Acquire);
    }
    pub fn stop(&self) {
        self.0.store(2, Ordering::Release);
    }
    pub(super) fn proceed(&self) -> bool {
        loop {
            match self.0.load(Ordering::Acquire) {
                0 => return true,
                1 => std::thread::sleep(Duration::from_millis(25)),
                _ => return false,
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Progress {
    pub checked: u64,
    pub found: u64,
    pub bytes: u64,
    pub elapsed: Duration,
    pub action: String,
}

#[derive(Debug, Default)]
pub struct Preview {
    pub objects: Vec<Object>,
    pub logical: u64,
    pub estimated: u64,
    pub skipped: u64,
    pub issues: Vec<String>,
    pub checked: u64,
    pub elapsed_ms: u64,
    pub stopped: bool,
    pub limited: bool,
}
impl Preview {
    fn skip(&mut self, path: &Path, reason: &str) {
        self.skipped += 1;
        if self.issues.len() < MAX_ISSUES {
            self.issues.push(format!("{} · {reason}", path.display()));
        }
    }
}

pub fn volume(path: &Path) -> Option<PathBuf> {
    let mut it = path.components();
    let Component::Prefix(prefix) = it.next()? else {
        return None;
    };
    let letter = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
        _ => return None,
    };
    if !matches!(it.next(), Some(Component::RootDir)) {
        return None;
    }
    let root = PathBuf::from(format!("{}:\\", char::from(letter).to_ascii_uppercase()));
    let wide = wide(root.as_os_str());
    // DRIVE_REMOVABLE or DRIVE_FIXED, never UNC, redirected network or optical.
    matches!(unsafe { GetDriveTypeW(wide.as_ptr()) }, 2 | 3).then_some(root)
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}

fn local_spelling(path: &Path) -> Option<PathBuf> {
    let mut root = volume(path)?;
    for component in path.components().skip(2) {
        let Component::Normal(name) = component else {
            return None;
        };
        if !valid_segment(name.to_str()?) {
            return None;
        }
        root.push(name);
    }
    Some(root)
}

pub fn free_bytes(path: &Path) -> Option<u64> {
    let root = volume(path)?;
    let name = wide(root.as_os_str());
    let mut bytes = 0;
    (unsafe {
        GetDiskFreeSpaceExW(
            name.as_ptr(),
            &mut bytes,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } != 0)
        .then_some(bytes)
}

fn forbidden_segment(name: &str) -> bool {
    matches!(
        name,
        "winsxs"
            | "installer"
            | "driverstore"
            | "catroot2"
            | "system volume information"
            | "$recycle.bin"
            | "minidump"
            | "livekernelreports"
            | "crashdumps"
            | "wer"
            | "reportarchive"
            | "reportqueue"
            | "memory.dmp"
            | "winevt"
            | "cbs"
            | "dism"
            | "repairhistory"
            | "memoryhistory"
            | "windiag"
            | "winstatediag"
            | "expc"
            | "reports"
            | "backup"
            | "backups"
            | "documents"
            | "downloads"
            | "desktop"
            | "windows.old"
            | "onedrive"
            | "projects"
            | "saved games"
            | "ollama"
            | ".ollama"
            | "colibri"
            | "models"
            | ".git"
            | ".venv"
            | "venv"
            | "login data"
            | "login data for account"
            | "bookmarks"
            | "extensions"
            | "web data"
            | "preferences"
            | "secure preferences"
            | "history"
            | "cookies"
            | "local storage"
            | "session storage"
            | "sessions"
            | "settings"
            | "state"
            | "logins.json"
            | "key4.db"
            | "places.sqlite"
            | "cookies.sqlite"
    )
}

pub(super) fn protected(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        let name = name.to_string_lossy().to_ascii_lowercase();
        name.ends_with(".ai.md")
            || name.ends_with(".owner-profile.txt")
            || name == "windiag.owner-binding"
    }) || path
        .iter()
        .any(|part| forbidden_segment(&part.to_string_lossy().to_ascii_lowercase()))
        || path.extension().is_some_and(|ext| {
            matches!(
                ext.to_string_lossy().to_ascii_lowercase().as_str(),
                "dmp"
                    | "mdmp"
                    | "evtx"
                    | "etl"
                    | "wer"
                    | "zip"
                    | "7z"
                    | "rar"
                    | "cab"
                    | "vhd"
                    | "vhdx"
                    | "pfx"
                    | "p12"
                    | "key"
                    | "msi"
                    | "msp"
                    | "msu"
                    | "gguf"
                    | "safetensors"
                    | "pst"
                    | "ost"
                    | "sqlite"
                    | "sqlite3"
                    | "doc"
                    | "docx"
                    | "odt"
                    | "rtf"
                    | "pdf"
                    | "xls"
                    | "xlsx"
                    | "ods"
                    | "csv"
                    | "ppt"
                    | "pptx"
                    | "odp"
                    | "md"
                    | "log"
            )
        })
}

fn excluded(path: &Path, job: &Job) -> bool {
    job.access == Access::Cleanup && protected(path)
        || path
            .strip_prefix(&job.root)
            .unwrap_or(path)
            .components()
            .any(|part| {
                job.exclude.iter().any(|name| {
                    part.as_os_str()
                        .to_str()
                        .is_some_and(|value| value.eq_ignore_ascii_case(name))
                })
            })
}

fn win_info<T: Copy + Default>(handle: HANDLE, class: i32) -> io::Result<T> {
    let mut info = T::default();
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            class,
            (&mut info as *mut T).cast(),
            std::mem::size_of::<T>() as u32,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(info)
    }
}

fn opened(path: &Path, deleting: bool) -> io::Result<(File, Stamp, PathBuf)> {
    opened_for(path, deleting, false)
}

fn allowed_file(path: &Path, job: &Job) -> bool {
    if !matches!(
        job.rule.as_str(),
        "user-temp" | "windows-temp" | "thumbnail"
    ) {
        return true;
    }
    if job.rule == "thumbnail" {
        return path
            .file_name()
            .and_then(|part| part.to_str())
            .is_some_and(|name| {
                let name = name.to_ascii_lowercase();
                name.starts_with("thumbcache_") && name.ends_with(".db")
            });
    }
    path.extension()
        .and_then(|part| part.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp") || ext.eq_ignore_ascii_case("temp"))
}

fn opened_for(path: &Path, deleting: bool, content: bool) -> io::Result<(File, Stamp, PathBuf)> {
    checked_open(path, deleting, content, false)
}

fn checked_open(
    path: &Path,
    deleting: bool,
    content: bool,
    pin_directory: bool,
) -> io::Result<(File, Stamp, PathBuf)> {
    let file = OpenOptions::new()
        .access_mode(
            FILE_READ_ATTRIBUTES
                | if deleting { DELETE_ACCESS } else { 0 }
                | if content {
                    windows_sys::Win32::Foundation::GENERIC_READ
                } else {
                    0
                },
        )
        .share_mode(if deleting {
            0
        } else if pin_directory {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        } else if content {
            FILE_SHARE_READ
        } else {
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        })
        .custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_NO_RECALL,
        )
        .open(path)?;
    let handle = file.as_raw_handle();
    let attrs: FILE_BASIC_INFO = win_info(handle, FileBasicInfo)?;
    if attrs.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other("junction/reparse point"));
    }
    let mut final_name = vec![0u16; 512];
    let mut len = unsafe {
        GetFinalPathNameByHandleW(handle, final_name.as_mut_ptr(), final_name.len() as u32, 0)
    };
    if len >= final_name.len() as u32 && len < 32768 {
        final_name.resize(len as usize + 1, 0);
        len = unsafe {
            GetFinalPathNameByHandleW(handle, final_name.as_mut_ptr(), final_name.len() as u32, 0)
        };
    }
    if len == 0 || len >= final_name.len() as u32 {
        return Err(io::Error::last_os_error());
    }
    let final_name = String::from_utf16(&final_name[..len as usize])
        .map_err(|_| io::Error::other("invalid Unicode path"))?;
    let actual =
        local_spelling(Path::new(&final_name)).ok_or_else(|| io::Error::other("non-local path"))?;
    let planned = local_spelling(path).ok_or_else(|| io::Error::other("non-local path"))?;
    // Exact comparison of the underlying file's path prevents redirection through
    // an ancestor junction, including redirection introduced during the scan.
    if !actual
        .to_str()
        .zip(planned.to_str())
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && actual != planned
    {
        return Err(io::Error::other("redirected path"));
    }
    let id: FILE_ID_INFO = win_info(handle, FileIdInfo)?;
    let info: FILE_STANDARD_INFO = win_info(handle, FileStandardInfo)?;
    if info.DeletePending {
        return Err(io::Error::other("delete pending"));
    }
    let stamp = Stamp {
        id: FileId {
            volume: id.VolumeSerialNumber,
            bytes: id.FileId.Identifier,
        },
        created: attrs.CreationTime,
        written: attrs.LastWriteTime,
        modified: attrs.ChangeTime,
        allocated: info.AllocationSize.max(0) as u64,
        size: info.EndOfFile.max(0) as u64,
        links: info.NumberOfLinks,
        attributes: attrs.FileAttributes,
    };
    Ok((file, stamp, actual))
}

fn old_enough(stamp: &Stamp, age: Duration, now: SystemTime) -> bool {
    if age.is_zero() {
        return true;
    }
    let cutoff = now
        .checked_sub(age)
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok());
    cutoff.is_some_and(|limit| {
        let seconds = (stamp.created.max(stamp.written).max(stamp.modified) as u64) / 10_000_000;
        seconds >= WINDOWS_TO_UNIX_SECONDS && seconds - WINDOWS_TO_UNIX_SECONDS <= limit.as_secs()
    })
}

pub fn scan(jobs: &[Job], control: &Control, mut progress: impl FnMut(Progress)) -> Preview {
    let started = Instant::now();
    let now = SystemTime::now();
    let mut last = started;
    let mut preview = Preview::default();
    let mut files = HashSet::<FileId>::new();
    let mut dirs = HashSet::new();
    let mut pending = Vec::new();
    let mut root_ids = vec![None; jobs.len()];
    for (number, job) in jobs.iter().enumerate() {
        pending.push((number, job.root.clone()));
    }
    pending.reverse();
    while let Some((number, path)) = pending.pop() {
        if !control.proceed() {
            preview.stopped = true;
            break;
        }
        if preview.checked >= MAX_OBJECTS || preview.objects.len() >= MAX_CANDIDATES {
            preview.limited = true;
            break;
        }
        preview.checked += 1;
        let job = &jobs[number];
        if last.elapsed() >= Duration::from_millis(125) {
            progress(Progress {
                checked: preview.checked,
                found: preview.objects.len() as u64,
                bytes: preview.logical,
                elapsed: started.elapsed(),
                action: job.rule.clone(),
            });
            last = Instant::now();
        }
        if excluded(&path, job) {
            continue;
        }
        if local_spelling(&path).is_none() {
            preview.skip(&path, "non-local or unsupported path");
            continue;
        }
        let (file, stamp, actual) = match opened(&path, false) {
            Ok(value) => value,
            Err(error) => {
                preview.skip(&path, &error.to_string());
                continue;
            }
        };
        if path == job.root {
            root_ids[number] = Some(stamp.id);
        }
        if stamp.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            if !dirs.insert((stamp.id, job.access as u8, job.age.as_secs())) {
                continue;
            }
            match fs::read_dir(&actual) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(item) if pending.len() < MAX_OBJECTS as usize => {
                                pending.push((number, item.path()))
                            }
                            Ok(_) => {
                                preview.limited = true;
                                break;
                            }
                            Err(error) => preview.skip(&actual, &error.to_string()),
                        }
                    }
                }
                Err(error) => preview.skip(&actual, &error.to_string()),
            }
        } else if !excluded(&actual, job)
            && allowed_file(&actual, job)
            && old_enough(&stamp, job.age, now)
        {
            if stamp.links != 1 && job.access != Access::Preview {
                preview.skip(&actual, "hard links");
                continue;
            }
            if files.insert(stamp.id) {
                preview.logical = preview.logical.saturating_add(stamp.size);
                preview.estimated = preview.estimated.saturating_add(stamp.allocated);
                preview.objects.push(Object {
                    job: number,
                    root_id: root_ids[number],
                    path: actual,
                    stamp,
                });
            }
        }
        drop(file);
    }
    preview.elapsed_ms = started.elapsed().as_millis() as u64;
    preview
}

#[derive(serde::Serialize, Clone, Debug, Default)]
pub struct Outcome {
    pub planned: u64,
    pub removed: u64,
    pub skipped: u64,
    pub unattempted: u64,
    pub deleted_logical_bytes: u64,
    pub chosen_logical_bytes: u64,
    pub volume_free_delta_bytes: BTreeMap<String, i64>,
    pub errors: Vec<String>,
    pub stopped: bool,
    pub elapsed_ms: u64,
}

pub fn clean(
    jobs: &[Job],
    choices: &[Object],
    allow_diagnostic: bool,
    control: &Control,
    mut progress: impl FnMut(Progress),
) -> Outcome {
    let start = Instant::now();
    let mut outcome = Outcome {
        planned: choices.len() as u64,
        chosen_logical_bytes: choices
            .iter()
            .map(Object::size)
            .fold(0, u64::saturating_add),
        ..Default::default()
    };
    let volumes: BTreeSet<_> = choices
        .iter()
        .filter_map(|item| volume(&item.path))
        .collect();
    let roots: BTreeMap<_, _> = volumes
        .into_iter()
        .map(|drive| {
            let before = free_bytes(&drive);
            (drive, before)
        })
        .collect();
    let mut last = start;
    let mut process_cache = ProcessCache::default();
    for (index, item) in choices.iter().enumerate() {
        if !control.proceed() {
            outcome.stopped = true;
            break;
        }
        let job = &jobs[item.job];
        match remove_explicit(item, job, allow_diagnostic, &mut process_cache) {
            Ok(()) => {
                outcome.removed += 1;
                outcome.deleted_logical_bytes =
                    outcome.deleted_logical_bytes.saturating_add(item.size());
            }
            Err(reason) => {
                outcome.skipped += 1;
                if outcome.errors.len() < MAX_ISSUES {
                    // Detail is local; no document content is read.
                    outcome
                        .errors
                        .push(format!("{} · {reason}", item.path.display()));
                }
            }
        }
        if last.elapsed() >= Duration::from_millis(125) {
            progress(Progress {
                checked: (index + 1) as u64,
                found: outcome.removed,
                bytes: outcome.deleted_logical_bytes,
                elapsed: start.elapsed(),
                action: job.rule.clone(),
            });
            last = Instant::now();
        }
    }
    for (root, before) in roots {
        if let Some((after, before)) = free_bytes(&root).zip(before) {
            let delta =
                (i128::from(after) - i128::from(before)).clamp(i64::MIN as i128, i64::MAX as i128);
            outcome
                .volume_free_delta_bytes
                .insert(root.display().to_string(), delta as i64);
        }
    }
    outcome.unattempted = outcome
        .planned
        .saturating_sub(outcome.removed + outcome.skipped);
    outcome.elapsed_ms = start.elapsed().as_millis() as u64;
    outcome
}

fn remove_explicit(
    item: &Object,
    job: &Job,
    allow_diagnostic: bool,
    processes: &mut ProcessCache,
) -> io::Result<()> {
    let is_diagnostic = job.access == Access::Diagnostic
        && allow_diagnostic
        && item.path.extension().is_some_and(|extension| {
            matches!(
                extension.to_string_lossy().to_ascii_lowercase().as_str(),
                "dmp" | "mdmp" | "evtx" | "wer" | "zip" | "log" | "cab" | "txt" | "json"
            )
        });
    if !(job.access == Access::Cleanup || is_diagnostic)
        || !item.path.starts_with(&job.root)
        || excluded(&item.path, job)
        || !allowed_file(&item.path, job)
    {
        return Err(io::Error::other("protected or outside the previewed scope"));
    }
    if !job.blocked_by.is_empty() && processes.check(job.blocked_by)? {
        return Err(io::Error::other("application or installer is running"));
    }

    // Hold the validated path to the previewed root open without delete sharing.
    let mut directories = Vec::new();
    if item.path != job.root {
        let mut matched = false;
        for dir in item.path.ancestors().skip(1) {
            let (handle, stamp, _) = checked_open(dir, false, false, true)?;
            if stamp.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                return Err(io::Error::other("parent is no longer a directory"));
            }
            directories.push(handle);
            if dir == job.root {
                matched = Some(stamp.id) == item.root_id;
                break;
            }
        }
        if !matched {
            return Err(io::Error::other("cleanup root changed since the preview"));
        }
    }
    let (file, stamp, actual) = opened(&item.path, true)?;
    if actual != item.path
        || stamp != item.stamp
        || stamp.links != 1
        || stamp.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        || !old_enough(&stamp, job.age, SystemTime::now())
    {
        return Err(io::Error::other("object changed since the preview"));
    }
    let mut disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: an exclusive, non-reparse file handle was independently checked
    // against the preview. No path-based delete is performed.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&mut disposition as *mut FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    drop(file);
    drop(directories);
    match fs::symlink_metadata(&item.path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other("object still exists or was replaced")),
    }
}

#[derive(Default)]
struct ProcessCache {
    checked: Option<Instant>,
    names: HashSet<String>,
}
impl ProcessCache {
    fn check(&mut self, names: &[&str]) -> io::Result<bool> {
        if self
            .checked
            .is_none_or(|t| t.elapsed() >= Duration::from_millis(125))
        {
            self.names = processes()?;
            self.checked = Some(Instant::now());
        }
        Ok(names.iter().any(|name| self.names.contains(*name)))
    }
}

fn processes() -> io::Result<HashSet<String>> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut row = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = HashSet::new();
    let mut valid = unsafe { Process32FirstW(snapshot, &mut row) };
    if valid == 0 {
        let error = io::Error::last_os_error();
        unsafe { CloseHandle(snapshot) };
        return Err(error);
    }
    while valid != 0 {
        let end = row
            .szExeFile
            .iter()
            .position(|n| *n == 0)
            .unwrap_or(row.szExeFile.len());
        found.insert(String::from_utf16_lossy(&row.szExeFile[..end]).to_ascii_lowercase());
        valid = unsafe { Process32NextW(snapshot, &mut row) };
    }
    unsafe { CloseHandle(snapshot) };
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let stamp = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "wsd-maint-{}-{stamp}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&root).unwrap();
            Self(
                root.canonicalize()
                    .map(|p| local_spelling(&p).unwrap())
                    .unwrap(),
            )
        }
        fn job(&self) -> Job {
            Job {
                rule: "fixture".into(),
                root: self.0.clone(),
                profile: String::new(),
                age: Duration::ZERO,
                access: Access::Cleanup,
                blocked_by: &[],
                exclude: vec![],
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn scan_excludes_artifacts_and_changed_files() {
        let root = Fixture::new();
        fs::create_dir(root.0.join("Minidump")).unwrap();
        fs::write(root.0.join("Minidump/latest.dmp"), [1, 2]).unwrap();
        fs::write(root.0.join("Report1.zip"), [3, 4]).unwrap();
        fs::write(root.0.join("Что-то.tmp"), [5, 6]).unwrap();
        fs::write(root.0.join("cache.tmp"), [7, 8]).unwrap();
        let jobs = [root.job(), root.job()];
        let control = Control::default();
        let preview = scan(&jobs, &control, |_| {});
        assert_eq!(preview.objects.len(), 2, "{:#?}", preview.issues);
        fs::write(root.0.join("cache.tmp"), [9, 10, 11]).unwrap();
        fs::write(root.0.join("new.tmp"), [12]).unwrap();
        let result = clean(&jobs, &preview.objects, false, &control, |_| {});
        assert_eq!(result.removed, 1, "{:#?}", result.errors);
        assert_eq!(result.skipped, 1);
        assert!(root.0.join("cache.tmp").exists());
        assert!(root.0.join("new.tmp").exists());
        assert!(root.0.join("Report1.zip").exists());
        assert!(root.0.join("Minidump/latest.dmp").exists());
    }

    #[test]
    fn temporary_masks_and_report_paths_protect_non_cache_objects() {
        let root = Fixture::new();
        let mut job = root.job();
        job.rule = "user-temp".into();
        for (name, data) in [
            ("пример.tmp", b"tmp"),
            ("draft.docx", b"doc"),
            ("report.log", b"log"),
            ("report.AI.md", b"md!"),
            ("picture.png", b"png"),
        ] {
            fs::write(root.0.join(name), data).unwrap();
        }
        for parent in ["Downloads", "CrashDumps", "Backup", "OneDrive"] {
            fs::create_dir(root.0.join(parent)).unwrap();
            fs::write(root.0.join(parent).join("keep.tmp"), b"keep").unwrap();
        }
        let mut mask_matching = [job.clone(), job];
        let preview = scan(&mask_matching, &Control::default(), |_| {});
        assert_eq!(preview.objects.len(), 1, "{:?}", preview.issues);
        assert_eq!(preview.logical, 3);
        mask_matching[0].exclude.push("пример.tmp".into());
        let selected = clean(
            &mask_matching,
            &preview.objects,
            false,
            &Control::default(),
            |_| {},
        );
        assert_eq!(selected.removed, 0);
        assert_eq!(selected.skipped, 1);
        assert!(root.0.join("пример.tmp").is_file());
        assert!(root.0.join("draft.docx").is_file());
        assert!(root.0.join("Downloads/keep.tmp").is_file());
    }

    #[test]
    fn a_junction_or_replaced_root_keeps_external_sentinel() {
        let parent = Fixture::new();
        let root = parent.0.join("cache");
        fs::create_dir(&root).unwrap();
        let control = Control::default();
        let mut job = parent.job();
        job.root = root.clone();
        let path = root.join("remove.tmp");
        fs::write(&path, b"abc").unwrap();
        let preview = scan(&[job.clone()], &control, |_| {});
        assert_eq!(preview.objects.len(), 1);
        fs::rename(&root, parent.0.join("original")).unwrap();
        fs::create_dir(&root).unwrap();
        fs::write(&path, b"abc").unwrap();
        let out = clean(&[job.clone()], &preview.objects, false, &control, |_| {});
        assert_eq!((out.removed, out.skipped), (0, 1));
        assert_eq!(fs::read(&path).unwrap(), b"abc");
        // Symlink creation is optional on Windows accounts without Developer Mode.
        let outside = Fixture::new();
        fs::write(outside.0.join("sentinel.tmp"), b"outside").unwrap();
        let link = root.join("link");
        if std::os::windows::fs::symlink_dir(&outside.0, &link).is_ok() {
            let after = scan(&[job], &control, |_| {});
            assert!(
                after
                    .objects
                    .iter()
                    .all(|item| !item.path.starts_with(&link))
            );
            assert_eq!(
                fs::read(outside.0.join("sentinel.tmp")).unwrap(),
                b"outside"
            );
            fs::remove_dir(link).unwrap();
        }
    }

    #[test]
    fn cancellation_balances_plan_and_repeated_scan_after_disappearance() {
        let root = Fixture::new();
        let jobs = [root.job()];
        for name in ["a.tmp", "b.tmp", "c.tmp"] {
            fs::write(root.0.join(name), b"x").unwrap();
        }
        let preview = scan(&jobs, &Control::default(), |_| {});
        assert_eq!(preview.objects.len(), 3);
        fs::remove_file(root.0.join("a.tmp")).unwrap();
        let cancelled = Control::default();
        cancelled.stop();
        let outcome = clean(&jobs, &preview.objects, false, &cancelled, |_| {});
        assert_eq!(
            (
                outcome.planned,
                outcome.removed,
                outcome.skipped,
                outcome.unattempted
            ),
            (3, 0, 0, 3)
        );
        assert!(outcome.stopped);
        let finished = clean(&jobs, &preview.objects, false, &Control::default(), |_| {});
        assert_eq!(
            (finished.removed, finished.skipped, finished.unattempted),
            (2, 1, 0)
        );
        assert!(scan(&jobs, &Control::default(), |_| {}).objects.is_empty());
    }

    #[test]
    #[ignore = "explicit, reproducible analysis timing and working-set sample"]
    fn measure_smart_clean_analysis_2500_files() {
        let root = Fixture::new();
        for dir in 0..25 {
            let parent = root.0.join(format!("cache{dir}"));
            fs::create_dir(&parent).unwrap();
            for file in 0..100 {
                fs::write(parent.join(format!("{file}.tmp")), [5; 4096]).unwrap();
            }
        }
        let before = working_set();
        let start = Instant::now();
        let mut job = root.job();
        job.rule = "user-temp".into();
        let found = scan(&[job], &Control::default(), |_| {});
        let elapsed = start.elapsed().as_millis();
        let after = working_set();
        assert_eq!(found.objects.len(), 2500, "{:?}", found.issues);
        assert_eq!(found.logical, 10240000);
        println!(
            "SmartClean analysis fixture: files={} bytes={} elapsed_ms={elapsed} working_set_before_bytes={before:?} working_set_after_bytes={after:?}",
            found.objects.len(),
            found.logical
        );
    }

    fn working_set() -> Option<usize> {
        use windows_sys::Win32::System::{
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::GetCurrentProcess,
        };
        let mut info = PROCESS_MEMORY_COUNTERS::default();
        let bytes = std::mem::size_of_val(&info) as u32;
        info.cb = bytes;
        (unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut info, bytes) } != 0)
            .then_some(info.WorkingSetSize)
    }

    #[test]
    fn a_running_browser_protects_its_previewed_cache_file() {
        let root = Fixture::new();
        let path = root.0.join("browser-cache.tmp");
        fs::write(&path, b"fixture").unwrap();
        let mut job = root.job();
        job.blocked_by = &["chrome.exe"];
        let preview = scan(&[job.clone()], &Control::default(), |_| {});
        assert_eq!(preview.objects.len(), 1);
        let mut current = ProcessCache {
            checked: Some(Instant::now()),
            names: HashSet::from(["chrome.exe".to_owned()]),
        };
        let failure = remove_explicit(&preview.objects[0], &job, false, &mut current).unwrap_err();
        assert!(failure.to_string().contains("running"));
        assert_eq!(fs::read(path).unwrap(), b"fixture");
    }

    #[test]
    fn hardlinks_and_locked_files_are_skipped() {
        let root = Fixture::new();
        let file = root.0.join("locked");
        fs::write(&file, b"x").unwrap();
        fs::write(root.0.join("source"), b"x").unwrap();
        fs::hard_link(root.0.join("source"), root.0.join("duplicate")).unwrap();
        let jobs = [root.job()];
        let control = Control::default();
        let result = scan(&jobs, &control, |_| {});
        assert_eq!(result.objects.len(), 1, "{:#?}", result.issues);
        let _lock = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&file)
            .unwrap();
        let outcome = clean(&jobs, &result.objects, false, &control, |_| {});
        assert!(file.exists());
        assert_eq!(outcome.skipped, 1);
        assert_eq!(outcome.removed, 0);
    }

    #[test]
    fn long_unicode_paths_and_large_lists_remain_selectable() {
        let root = Fixture::new();
        let deep = (0..39).fold(root.0.clone(), |path, _| path.join("длинный"));
        fs::create_dir_all(&deep).unwrap();
        for i in 0..1050 {
            fs::write(deep.join(format!("файл{i}.tmp")), b"x").unwrap();
        }
        let mut excluded = root.job();
        excluded.exclude.push("ignored".into());
        fs::create_dir(root.0.join("ignored")).unwrap();
        fs::write(root.0.join("ignored/excluded"), b"x").unwrap();
        let preview = scan(&[excluded], &Control::default(), |_| {});
        assert_eq!(preview.objects.len(), 1050, "{:?}", preview.issues);
        assert!(preview.objects[0].path.as_os_str().len() > 260);
    }

    #[test]
    fn junction_does_not_enter_another_tree() {
        let root = Fixture::new();
        let outside = Fixture::new();
        let sentinel = outside.0.join("protected.txt");
        fs::write(&sentinel, b"keep").unwrap();
        let link = root.0.join("redirected");
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/j"])
            .arg(&link)
            .arg(&outside.0)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mock junction: {:?}",
            output.status
        );
        let preview = scan(&[root.job()], &Control::default(), |_| {});
        assert!(preview.objects.is_empty() && preview.skipped == 1);
        assert_eq!(fs::read(sentinel).unwrap(), b"keep");
    }

    #[test]
    fn stop_unblocks_pause() {
        let control = Control::default();
        control.pause(true);
        let root = Fixture::new();
        let jobs = [root.job()];
        let worker = control.clone();
        let task = std::thread::spawn(move || scan(&jobs, &worker, |_| {}));
        std::thread::sleep(Duration::from_millis(40));
        control.stop();
        let result = task.join().unwrap();
        assert!(result.stopped);
        assert_eq!(result.checked, 0);
    }
}
