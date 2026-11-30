//! Read-only local volume inventory for C4. Candidate totals count each file identity once.
use std::{
    cmp::Reverse,
    collections::{HashSet, VecDeque},
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

const MAX_NODES: usize = 750_000;
const MAX_SKIP_DETAILS: usize = 32;
const TEMP_AGE: Duration = Duration::from_secs(7 * 86_400);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum View {
    #[default]
    Space,
    Candidates,
    Diagnostics,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Filter {
    #[default]
    All,
    Files,
    Folders,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    OldTemp,
    Thumbnails,
    OldUpdateCache,
    CrashDump,
    Wer,
    Cbs,
    Dism,
    UpdateLog,
}

impl Reason {
    pub fn name(self, ru: bool) -> &'static str {
        use Reason::*;
        match (self, ru) {
            (OldTemp, true) => "Temp · старше 7 дней",
            (OldTemp, false) => "Temp · older than 7 days",
            (Thumbnails, true) => "Кэш эскизов Windows",
            (Thumbnails, false) => "Windows thumbnail cache",
            (OldUpdateCache, true) => "Кэш загрузок Windows Update · старше 7 дней",
            (OldUpdateCache, false) => "Windows Update download cache · older than 7 days",
            (CrashDump, _) => "BSOD / LiveKernelReports",
            (Wer, _) => "WER",
            (Cbs, _) => "CBS",
            (Dism, _) => "DISM",
            (UpdateLog, _) => "Windows Update",
        }
    }

    fn candidate(self) -> bool {
        matches!(
            self,
            Self::OldTemp | Self::Thumbnails | Self::OldUpdateCache
        )
    }
}

#[derive(Default)]
pub(crate) struct Rules {
    folders: Vec<(String, Reason)>,
    files: Vec<(String, Reason)>,
}

impl Rules {
    pub fn windows() -> Self {
        let mut rules = Self::default();
        let win = std::env::var_os("SystemRoot").map(PathBuf::from);
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let data = std::env::var_os("ProgramData").map(PathBuf::from);
        if let Some(win) = win {
            for (path, reason) in [
                ("Temp", Reason::OldTemp),
                ("Minidump", Reason::CrashDump),
                ("LiveKernelReports", Reason::CrashDump),
                ("Logs/CBS", Reason::Cbs),
                ("Logs/DISM", Reason::Dism),
                ("Logs/WindowsUpdate", Reason::UpdateLog),
                ("SoftwareDistribution/Download", Reason::OldUpdateCache),
            ] {
                rules.add_folder(&win.join(path), reason);
            }
            for (path, reason) in [
                ("MEMORY.DMP", Reason::CrashDump),
                ("WindowsUpdate.log", Reason::UpdateLog),
                (
                    "System32/winevt/Logs/Microsoft-Windows-WindowsUpdateClient%4Operational.evtx",
                    Reason::UpdateLog,
                ),
                (
                    "SoftwareDistribution/ReportingEvents.log",
                    Reason::UpdateLog,
                ),
            ] {
                rules.files.push((normalized(&win.join(path)), reason));
            }
        }
        if let Some(local) = local {
            rules.add_folder(&local.join("Temp"), Reason::OldTemp);
            rules.add_folder(
                &local.join("Microsoft/Windows/Explorer"),
                Reason::Thumbnails,
            );
            rules.add_folder(&local.join("Microsoft/Windows/WER"), Reason::Wer);
        }
        if let Some(data) = data {
            rules.add_folder(&data.join("Microsoft/Windows/WER"), Reason::Wer);
        }
        rules
    }

    pub fn add_folder(&mut self, path: &Path, reason: Reason) {
        if path.is_absolute() && path.parent().is_some() {
            self.folders.push((
                format!("{}/", normalized(path).trim_end_matches('/')),
                reason,
            ));
        }
    }

    fn classify(
        &self,
        path: &Path,
        modified: Option<SystemTime>,
        now: SystemTime,
    ) -> Option<Reason> {
        let full = normalized(path);
        let name = full.rsplit('/').next().unwrap_or("");
        let folders = || {
            self.folders
                .iter()
                .filter(|(root, _)| full.starts_with(root))
        };
        if let Some((_, reason)) = self.files.iter().find(|(file, _)| file == &full) {
            return Some(*reason);
        }
        if let Some((_, reason)) = folders().find(|(_, reason)| !reason.candidate()) {
            return Some(*reason);
        }
        if let Some(extension) = name.rsplit_once('.').map(|(_, ext)| ext)
            && matches!(
                extension,
                "bak"
                    | "trn"
                    | "mdf"
                    | "ndf"
                    | "ldf"
                    | "1cd"
                    | "dt"
                    | "vhd"
                    | "vhdx"
                    | "vmdk"
                    | "vdi"
                    | "qcow2"
                    | "iso"
                    | "zip"
                    | "7z"
                    | "rar"
                    | "tar"
                    | "gz"
                    | "dmp"
                    | "mdmp"
                    | "hdmp"
                    | "wer"
                    | "log"
                    | "evtx"
                    | "etl"
            )
        {
            return None;
        }
        let old = modified
            .and_then(|v| now.duration_since(v).ok())
            .is_some_and(|age| age > TEMP_AGE);
        folders()
            .map(|(_, reason)| *reason)
            .find(|reason| match reason {
                Reason::OldTemp | Reason::OldUpdateCache => old,
                Reason::Thumbnails => name.starts_with("thumbcache_") && name.ends_with(".db"),
                _ => false,
            })
    }
}

fn normalized(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/").to_lowercase()
}

#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct Totals {
    pub bytes: u64,
    pub files: u64,
    pub paths: u64,
}

impl Totals {
    fn add(&mut self, other: Self) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.files = self.files.saturating_add(other.files);
        self.paths = self.paths.saturating_add(other.paths);
    }
}

#[derive(Debug)]
pub(crate) struct Node {
    pub name: OsString,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    pub folder: bool,
    pub modified: Option<SystemTime>,
    pub reason: Option<Reason>,
    pub collision: bool,
    totals: [Totals; 3],
}

impl Node {
    fn directory(name: OsString, parent: Option<usize>) -> Self {
        Self {
            name,
            parent,
            children: vec![],
            folder: true,
            modified: None,
            reason: None,
            collision: false,
            totals: [Totals::default(); 3],
        }
    }

    pub fn totals(&self, view: View) -> Totals {
        self.totals[view as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Complete,
    Partial,
    Cancelled,
    Error,
}

impl Status {
    pub fn name(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Complete, true) => "Анализ завершён",
            (Self::Complete, false) => "Analysis complete",
            (Self::Partial, true) => "Анализ неполный",
            (Self::Partial, false) => "Partial analysis",
            (Self::Cancelled, true) => "Отменено · частичный результат",
            (Self::Cancelled, false) => "Cancelled · partial results",
            (Self::Error, true) => "Ошибка анализа",
            (Self::Error, false) => "Analysis failed",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Complete => "SPACE_COMPLETE",
            Self::Partial => "SPACE_PARTIAL",
            Self::Cancelled => "SPACE_CANCELLED",
            Self::Error => "SPACE_ERROR",
        }
    }
}

#[derive(Default, Clone)]
pub(crate) struct Progress {
    pub folder: PathBuf,
    pub files: u64,
}

#[derive(Debug)]
pub(crate) struct Scan {
    pub root: PathBuf,
    pub nodes: Vec<Node>,
    pub status: Status,
    pub visited: u64,
    pub inaccessible: u64,
    pub links_skipped: u64,
    pub identity_unavailable: u64,
    pub limited: bool,
    pub skips: Vec<PathBuf>,
}

impl Scan {
    pub fn skipped(&self) -> u64 {
        self.inaccessible + self.links_skipped + self.identity_unavailable
    }

    pub fn path(&self, index: usize) -> PathBuf {
        let mut parts = Vec::new();
        let mut current = &self.nodes[index];
        while let Some(parent) = current.parent {
            parts.push(&current.name);
            current = &self.nodes[parent];
        }
        let mut full = self.root.clone();
        for part in parts.into_iter().rev() {
            full.push(part);
        }
        full
    }

    fn matches_view(&self, index: usize, view: View) -> bool {
        let node = &self.nodes[index];
        if node.folder {
            view == View::Space || node.totals(view).paths > 0
        } else {
            match view {
                View::Space => true,
                View::Candidates => node.reason.is_some_and(Reason::candidate),
                View::Diagnostics => node.reason.is_some_and(|r| !r.candidate()),
            }
        }
    }

    pub fn rows(
        &self,
        view: View,
        filter: Filter,
        query: &str,
        expanded: &HashSet<usize>,
    ) -> Vec<(usize, usize)> {
        let query = query.trim().replace('\\', "/").to_lowercase();
        let matches = |i| self.matches_view(i, view);
        let sort = |indices: &mut Vec<usize>| {
            indices.sort_unstable_by_key(|&i| (Reverse(self.nodes[i].totals(view).bytes), i));
        };
        if filter == Filter::Files || !query.is_empty() {
            let mut path_matches = vec![];
            if !query.is_empty() {
                path_matches.reserve(self.nodes.len());
                path_matches.push(normalized(&self.root).contains(&query));
                for (i, node) in self.nodes.iter().enumerate().skip(1) {
                    let parent_matches = path_matches[node.parent.expect("scan tree parent")];
                    path_matches.push(
                        parent_matches
                            || if query.contains('/') {
                                normalized(&self.path(i)).contains(&query)
                            } else {
                                node.name.to_string_lossy().to_lowercase().contains(&query)
                            },
                    );
                }
            }
            let mut indices: Vec<_> = (1..self.nodes.len())
                .filter(|&i| {
                    let node = &self.nodes[i];
                    matches(i)
                        && (filter != Filter::Files || !node.folder)
                        && (filter != Filter::Folders || node.folder)
                        && (query.is_empty() || path_matches[i])
                })
                .collect();
            sort(&mut indices);
            return indices.into_iter().map(|i| (i, 0)).collect();
        }

        let mut result = vec![];
        let mut pending = VecDeque::from([(0, 0)]);
        while let Some((i, depth)) = pending.pop_front() {
            if i != 0 {
                result.push((i, depth));
            }
            if i == 0 || expanded.contains(&i) {
                let mut next: Vec<_> = self.nodes[i]
                    .children
                    .iter()
                    .copied()
                    .filter(|&child| {
                        matches(child) && (filter != Filter::Folders || self.nodes[child].folder)
                    })
                    .collect();
                sort(&mut next);
                for child in next.into_iter().rev() {
                    pending.push_front((child, depth + usize::from(i != 0)));
                }
            }
        }
        result
    }

    fn skip(&mut self, path: PathBuf) {
        self.inaccessible += 1;
        if self.skips.len() < MAX_SKIP_DETAILS {
            self.skips.push(path);
        }
    }

    fn push(&mut self, parent: usize, node: Node) -> usize {
        let index = self.nodes.len();
        self.nodes[parent].children.push(index);
        self.nodes.push(node);
        index
    }
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 || meta.is_symlink()
    }
    #[cfg(not(windows))]
    {
        meta.is_symlink()
    }
}

pub(crate) fn scan(
    root: PathBuf,
    rules: &Rules,
    cancel: &AtomicBool,
    progress: &Mutex<Progress>,
) -> Scan {
    let mut result = Scan {
        nodes: vec![Node::directory(root.as_os_str().to_owned(), None)],
        root: root.clone(),
        status: Status::Complete,
        visited: 0,
        inaccessible: 0,
        links_skipped: 0,
        identity_unavailable: 0,
        limited: false,
        skips: vec![],
    };
    let now = SystemTime::now();
    let mut pending = vec![(root, 0)];
    let mut identities = HashSet::new();

    'walk: while let Some((path, parent)) = pending.pop() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let update = |files| {
            let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
            p.folder.clone_from(&path);
            p.files = files;
        };
        update(result.visited);
        match fs::symlink_metadata(&path) {
            Ok(meta) if is_link(&meta) => {
                result.links_skipped += 1;
                if parent == 0 {
                    result.status = Status::Error;
                }
                continue;
            }
            Ok(meta) if meta.is_dir() => {}
            _ => {
                if parent == 0 {
                    result.status = Status::Error;
                }
                result.skip(path);
                continue;
            }
        }
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(_) => {
                if parent == 0 {
                    result.status = Status::Error;
                }
                result.skip(path);
                continue;
            }
        };
        for entry in entries {
            if cancel.load(Ordering::Relaxed) {
                break 'walk;
            }
            if result.nodes.len() >= MAX_NODES {
                result.limited = true;
                break 'walk;
            }
            let Ok(entry) = entry else {
                result.skip(path.clone());
                continue;
            };
            let child = entry.path();
            let Ok(meta) = entry.metadata() else {
                result.skip(child);
                continue;
            };
            if is_link(&meta) {
                result.links_skipped += 1;
            } else if meta.is_dir() {
                let index = result.push(parent, Node::directory(entry.file_name(), Some(parent)));
                pending.push((child, index));
            } else if meta.is_file() {
                result.visited += 1;
                let modified = meta.modified().ok();
                let reason = rules.classify(&child, modified, now);
                let bytes = meta.len();
                let mut totals = [Totals::default(); 3];
                totals[View::Space as usize] = Totals {
                    bytes,
                    files: 1,
                    paths: 1,
                };
                let mut collision = false;
                if let Some(reason) = reason {
                    if reason.candidate() {
                        let candidate = &mut totals[View::Candidates as usize];
                        candidate.paths = 1;
                        match file_identity(&child, &meta) {
                            Ok(id) if identities.insert(id) => {
                                candidate.bytes = bytes;
                                candidate.files = 1;
                            }
                            Ok(_) => collision = true,
                            Err(_) => result.identity_unavailable += 1,
                        }
                    } else {
                        totals[View::Diagnostics as usize] = Totals {
                            bytes,
                            files: 1,
                            paths: 1,
                        };
                    }
                }
                result.push(
                    parent,
                    Node {
                        name: entry.file_name(),
                        parent: Some(parent),
                        children: vec![],
                        folder: false,
                        modified,
                        reason,
                        totals,
                        collision,
                    },
                );
                if result.visited.is_multiple_of(128) {
                    update(result.visited);
                }
            } else {
                result.skip(child);
            }
        }
    }
    for i in (1..result.nodes.len()).rev() {
        let counts = result.nodes[i].totals;
        let parent = result.nodes[i].parent.expect("scan tree parent");
        for (sum, counts) in result.nodes[parent].totals.iter_mut().zip(counts) {
            sum.add(counts);
        }
    }
    if cancel.load(Ordering::Relaxed) {
        result.status = Status::Cancelled;
    } else if result.status != Status::Error
        && (result.inaccessible > 0 || result.identity_unavailable > 0 || result.limited)
    {
        result.status = Status::Partial;
    }
    result
}

#[cfg(windows)]
fn file_identity(path: &Path, _: &fs::Metadata) -> std::io::Result<(u64, u128)> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    #[repr(C)]
    #[derive(Default)]
    struct Info {
        attr: u32,
        creation_access_write: [u32; 6],
        volume: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct FileIdInfo {
        volume: u64,
        id: [u8; 16],
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(handle: *mut std::ffi::c_void, info: *mut Info) -> i32;
        fn GetFileInformationByHandleEx(
            handle: *mut std::ffi::c_void,
            class: i32,
            info: *mut FileIdInfo,
            size: u32,
        ) -> i32;
    }
    let file = fs::OpenOptions::new()
        .access_mode(0x80)
        .share_mode(7)
        .custom_flags(0x0020_0000)
        .open(path)?;
    let mut info = Info::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if info.attr & 0x400 != 0 {
        return Err(std::io::Error::other("reparse point"));
    }
    // FileIdInfo preserves the full 128-bit identifier on ReFS.
    let mut identity = FileIdInfo::default();
    let size = std::mem::size_of::<FileIdInfo>() as u32;
    if unsafe { GetFileInformationByHandleEx(file.as_raw_handle(), 18, &mut identity, size) } != 0 {
        let id = u128::from_le_bytes(identity.id);
        if id != 0 {
            return Ok((identity.volume, id));
        }
    }
    let id = u128::from(info.index_high) << 32 | u128::from(info.index_low);
    if id == 0 {
        return Err(std::io::Error::other("file identifier unavailable"));
    }
    Ok((u64::from(info.volume), id))
}

#[cfg(unix)]
fn file_identity(_: &Path, meta: &fs::Metadata) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Ok((meta.dev(), meta.ino()))
}

#[derive(Clone)]
pub(crate) struct Volume {
    pub root: PathBuf,
    pub capacity: Option<(u64, u64)>,
}

#[cfg(windows)]
pub(crate) fn volumes() -> Vec<Volume> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(name: *const u16) -> u32;
        fn GetDiskFreeSpaceExW(
            name: *const u16,
            available: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
    }
    let mask = unsafe { GetLogicalDrives() };
    (0..26)
        .filter_map(|i| {
            if mask & (1 << i) == 0 {
                return None;
            }
            let letter = b'A' + i;
            let wide = [u16::from(letter), b':' as u16, b'\\' as u16, 0];
            if !matches!(unsafe { GetDriveTypeW(wide.as_ptr()) }, 2 | 3 | 6) {
                return None;
            }
            let mut total = 0;
            let mut free = 0;
            let measured = unsafe {
                GetDiskFreeSpaceExW(wide.as_ptr(), std::ptr::null_mut(), &mut total, &mut free)
            } != 0;
            Some(Volume {
                root: PathBuf::from(format!("{}:\\", char::from(letter))),
                capacity: measured.then_some((total.saturating_sub(free), free)),
            })
        })
        .collect()
}

#[cfg(not(windows))]
pub(crate) fn volumes() -> Vec<Volume> {
    Vec::new()
}

pub(crate) fn bytes(n: u64, ru: bool) -> String {
    if n < 1024 {
        return format!("{n} {}", if ru { "Б" } else { "B" });
    }
    let (value, suffix) = [
        (1 << 40, ("ТиБ", "TiB")),
        (1 << 30, ("ГиБ", "GiB")),
        (1 << 20, ("МиБ", "MiB")),
        (1 << 10, ("КиБ", "KiB")),
    ]
    .into_iter()
    .find(|(base, _)| n >= *base)
    .expect("known size unit");
    let number = format!("{:.2}", n as f64 / value as f64);
    if ru {
        format!("{} {}", number.replace('.', ","), suffix.0)
    } else {
        format!("{number} {}", suffix.1)
    }
}

#[cfg(test)]
pub(crate) fn test_inventory(root: &Path) -> Scan {
    fn file(path: &Path, bytes: usize, old: bool) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![0; bytes]).unwrap();
        if old {
            let previous = SystemTime::now() - Duration::from_secs(10 * 86_400);
            fs::OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(previous))
                .unwrap();
        }
    }
    let temp = root.join("Temp");
    file(&temp.join("old.tmp"), 91, true);
    fs::hard_link(temp.join("old.tmp"), temp.join("alias.tmp")).unwrap();
    file(&temp.join("new.tmp"), 15, false);
    file(&temp.join("nested/данные.tmp"), 18, true);
    file(&temp.join("Ежедневный.bak"), 2048, true);
    file(&root.join("Windows/Logs/CBS/CBS.log"), 300, true);
    file(&root.join("Explorer/thumbcache_96.db"), 44, false);
    let mut rules = Rules::default();
    rules.add_folder(&temp, Reason::OldTemp);
    rules.add_folder(&temp.join("nested"), Reason::OldUpdateCache);
    rules.add_folder(&root.join("Windows"), Reason::OldTemp);
    rules.add_folder(&root.join("Windows/Logs/CBS"), Reason::Cbs);
    rules.add_folder(&root.join("Explorer"), Reason::Thumbnails);
    scan(
        root.to_owned(),
        &rules,
        &AtomicBool::new(false),
        &Mutex::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn temp(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "windiag-c4-{label}-{}",
            crate::repair::operation_id()
        ))
    }

    #[test]
    fn size_views_protection_and_hard_link_deduplication() {
        let result = test_inventory(&temp("totals"));
        assert_eq!(result.status, Status::Complete);
        assert_eq!(result.visited, 7);
        let usage = result.nodes[0].totals(View::Space);
        assert_eq!((usage.bytes, usage.files), (2607, 7));
        let candidates = result.nodes[0].totals(View::Candidates);
        assert_eq!(
            (candidates.bytes, candidates.files, candidates.paths),
            (153, 3, 4)
        );
        assert_eq!(result.nodes.iter().filter(|n| n.collision).count(), 1);
        let evidence = result.nodes[0].totals(View::Diagnostics);
        assert_eq!((evidence.bytes, evidence.files), (300, 1));
        for (name, expected) in [
            ("Ежедневный.bak", None),
            ("new.tmp", None),
            ("данные.tmp", Some(Reason::OldTemp)),
            ("CBS.log", Some(Reason::Cbs)),
        ] {
            let found = result.nodes.iter().find(|n| n.name == name).unwrap();
            assert_eq!(found.reason, expected);
        }
    }

    #[test]
    fn folder_expansion_filters_and_unicode_search_share_one_scan() {
        let result = test_inventory(&temp("browse"));
        let mut expanded = HashSet::new();
        let top = result.rows(View::Space, Filter::All, "", &expanded);
        assert_eq!(top.len(), 3);
        assert_eq!(result.nodes[top[0].0].name, "Temp");
        expanded.insert(top[0].0);
        let files = result.rows(View::Space, Filter::All, "", &expanded);
        assert!(
            files
                .iter()
                .any(|&(i, level)| level == 1 && result.nodes[i].name == "Ежедневный.bak")
        );
        let query = result.rows(
            View::Candidates,
            Filter::Files,
            "TEMP\\nested\\ДАННЫЕ",
            &expanded,
        );
        assert_eq!(query.len(), 1);
        assert!(result.path(query[0].0).ends_with("данные.tmp"));
        assert!(
            result
                .rows(View::Candidates, Filter::All, "Ежедневный", &expanded)
                .is_empty()
        );
        for (i, _) in result.rows(View::Diagnostics, Filter::Folders, "", &expanded) {
            assert!(result.nodes[i].folder);
        }
        for (i, _) in result.rows(View::Space, Filter::Files, "", &expanded) {
            assert!(!result.nodes[i].folder);
        }
    }

    #[test]
    fn unknown_root_and_cancel_do_not_poison_a_fresh_scan() {
        let root = temp("retry");
        let rules = Rules::default();
        let stop = AtomicBool::new(false);
        let progress = Mutex::default();
        let missing = scan(root.to_owned(), &rules, &stop, &progress);
        assert_eq!(missing.status, Status::Error);
        assert_eq!(missing.inaccessible, 1);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("sample"), b"321").unwrap();
        stop.store(true, Ordering::Relaxed);
        let cancelled = scan(root.to_owned(), &rules, &stop, &progress);
        assert_eq!(cancelled.status, Status::Cancelled);
        assert_eq!(cancelled.visited, 0);
        let retried = scan(root, &rules, &AtomicBool::new(false), &Mutex::default());
        assert_eq!(retried.status, Status::Complete);
        assert_eq!(retried.nodes[0].totals(View::Space).bytes, 3);
    }

    #[test]
    #[ignore = "isolated Windows fixture with a junction and a directory with ListDirectory denied"]
    fn inaccessible_child_and_junction_do_not_hide_readable_neighbor() {
        let root = PathBuf::from(std::env::var_os("WSD_C4_RESTRICTED_FIXTURE").unwrap());
        let result = scan(
            root,
            &Rules::default(),
            &AtomicBool::new(false),
            &Mutex::default(),
        );
        assert_eq!(result.status, Status::Partial);
        assert_eq!(result.inaccessible, 1);
        assert_eq!(result.links_skipped, 1);
        assert_eq!(result.visited, 1);
        assert_eq!(result.nodes[0].totals(View::Space).bytes, 8);
        assert!(result.skips[0].ends_with("недоступно"));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "short read-only probe on the real system and a second local volume"]
    fn local_volume_probe() {
        let found = volumes();
        for volume in &found {
            println!(
                "local disk {} capacity={:?}",
                volume.root.display(),
                volume.capacity
            );
        }
        let system = std::env::var("SystemDrive").unwrap();
        assert!(
            found
                .iter()
                .any(|v| v.root.to_string_lossy().starts_with(&system) && v.capacity.is_some())
        );
        println!("local volume count={}", found.len());
        let mut found = found
            .into_iter()
            .filter(|v| v.capacity.is_some())
            .collect::<Vec<_>>();
        found.sort_by_key(|v| !v.root.to_string_lossy().starts_with(&system));
        assert!(found.len() >= 2, "second local volume required");
        for volume in found.into_iter().take(2) {
            let root = volume.root;
            let cancel = AtomicBool::new(false);
            let progress = Mutex::default();
            let result = std::thread::scope(|s| {
                s.spawn(|| {
                    std::thread::sleep(Duration::from_millis(500));
                    cancel.store(true, Ordering::Relaxed);
                });
                scan(root.clone(), &Rules::default(), &cancel, &progress)
            });
            println!(
                "{} {:?}: visited={} skipped={}",
                root.display(),
                result.status,
                result.visited,
                result.skipped()
            );
            assert!(result.visited > 0 && result.status != Status::Error);
        }
    }
}
