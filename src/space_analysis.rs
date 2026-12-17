//! Read-only local volume inventory for C4. Candidate totals count each file identity once.
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

#[cfg(test)]
use std::{cmp::Reverse, collections::VecDeque};

const MAX_NODES: usize = 750_000;
const MAX_SKIP_DETAILS: usize = 32;
const PUBLISH_EVERY: Duration = Duration::from_millis(250);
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
    pub folders: u64,
    pub allocated: u64,
    pub allocation_unknown: u64,
}

impl Totals {
    fn add(&mut self, other: Self) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.files = self.files.saturating_add(other.files);
        self.paths = self.paths.saturating_add(other.paths);
        self.folders = self.folders.saturating_add(other.folders);
        self.allocated = self.allocated.saturating_add(other.allocated);
        self.allocation_unknown = self
            .allocation_unknown
            .saturating_add(other.allocation_unknown);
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
    pub physical_alias: bool,
    pub created: Option<SystemTime>,
    pub attributes: u32,
    pub issue: Option<NodeIssue>,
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
            physical_alias: false,
            created: None,
            attributes: 0,
            issue: None,
            totals: [Totals::default(); 3],
        }
    }

    pub fn totals(&self, view: View) -> Totals {
        self.totals[view as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeIssue {
    Inaccessible,
    Reparse,
    Symlink,
    Offline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Running,
    Complete,
    Partial,
    Cancelled,
    Error,
}

impl Status {
    pub fn name(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Running, true) => "Выполняется анализ",
            (Self::Running, false) => "Analysis in progress",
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
            Self::Running => "SPACE_RUNNING",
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
    pub folders: u64,
    pub skipped: u64,
    pub elapsed: Duration,
}

#[derive(Debug)]
pub(crate) struct Scan {
    pub root: PathBuf,
    pub nodes: Vec<Node>,
    pub status: Status,
    pub visited: u64,
    pub inaccessible: u64,
    pub links_skipped: u64,
    pub offline_skipped: u64,
    pub batched_directories: u64,
    pub compatible_directories: u64,
    pub identity_unavailable: u64,
    pub limited: bool,
    pub skips: Vec<PathBuf>,
    pub types: BTreeMap<String, Totals>,
}

impl Scan {
    pub fn running(root: PathBuf) -> Self {
        Self {
            nodes: vec![Node::directory(root.as_os_str().to_owned(), None)],
            root,
            status: Status::Running,
            visited: 0,
            inaccessible: 0,
            links_skipped: 0,
            offline_skipped: 0,
            batched_directories: 0,
            compatible_directories: 0,
            identity_unavailable: 0,
            limited: false,
            skips: Vec::new(),
            types: BTreeMap::new(),
        }
    }

    pub fn skipped(&self) -> u64 {
        self.inaccessible + self.links_skipped + self.offline_skipped + self.identity_unavailable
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

    pub fn matches_view(&self, index: usize, view: View) -> bool {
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

    #[cfg(test)]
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

    pub fn folder_rows(&self, expanded: &HashSet<usize>) -> Vec<(usize, usize)> {
        let mut result = Vec::new();
        let mut pending = vec![(0, 0)];
        while let Some((index, depth)) = pending.pop() {
            if index != 0 {
                result.push((index, depth));
            }
            if index == 0 || expanded.contains(&index) {
                pending.extend(
                    self.nodes[index]
                        .children
                        .iter()
                        .rev()
                        .copied()
                        .filter(|&child| self.nodes[child].folder)
                        .map(|child| (child, depth + usize::from(index != 0))),
                );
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

#[cfg(windows)]
#[path = "space_analysis_ntfs.rs"]
mod ntfs;

struct EntryData {
    folder: bool,
    file: bool,
    attributes: u32,
    issue: Option<NodeIssue>,
    length: u64,
    created: Option<SystemTime>,
    modified: Option<SystemTime>,
    evidence: Option<(FileIdentity, Option<u64>)>,
}

struct Entry {
    name: OsString,
    folder_hint: bool,
    data: std::io::Result<EntryData>,
}

enum Entries {
    #[cfg(windows)]
    Ntfs(ntfs::Directory),
    Compatible(Box<fs::ReadDir>),
}

impl Iterator for Entries {
    type Item = std::io::Result<Entry>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            #[cfg(windows)]
            Self::Ntfs(dir) => dir.next(),
            Self::Compatible(dir) => dir.next().map(|entry| {
                let entry = entry?;
                let meta = entry.metadata();
                let folder_hint = meta.as_ref().map_or_else(
                    |_| entry.file_type().is_ok_and(|t| t.is_dir()),
                    |m| m.is_dir(),
                );
                Ok(Entry {
                    name: entry.file_name(),
                    folder_hint,
                    data: meta.map(|m| EntryData {
                        folder: m.is_dir(),
                        file: m.is_file(),
                        attributes: attributes(&m),
                        issue: issue(&m),
                        length: m.len(),
                        created: m.created().ok(),
                        modified: m.modified().ok(),
                        evidence: None,
                    }),
                })
            }),
        }
    }
}

fn directory_entries(path: &Path, volume: Option<u64>) -> std::io::Result<Entries> {
    #[cfg(windows)]
    if let Some(volume) = volume {
        // Unsupported enumeration falls back before producing any entry.
        // A verified access/redirect error remains visible.
        if let Some(entries) = ntfs::Directory::open(path, volume)? {
            return Ok(Entries::Ntfs(entries));
        }
    }
    #[cfg(not(windows))]
    let _ = volume;
    fs::read_dir(path).map(Box::new).map(Entries::Compatible)
}

const ATTR_REPARSE: u32 = 0x400;
const ATTR_REMOTE_CONTENT: u32 = 0x1000 | 0x0004_0000 | 0x0040_0000;

fn attributes(meta: &fs::Metadata) -> u32 {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
    }
    #[cfg(not(windows))]
    {
        if meta.is_symlink() { ATTR_REPARSE } else { 0 }
    }
}

fn issue(meta: &fs::Metadata) -> Option<NodeIssue> {
    let flags = attributes(meta);
    if flags & ATTR_REMOTE_CONTENT != 0 {
        Some(NodeIssue::Offline)
    } else if meta.is_symlink() {
        Some(NodeIssue::Symlink)
    } else if flags & ATTR_REPARSE != 0 {
        Some(NodeIssue::Reparse)
    } else {
        None
    }
}

#[derive(Default)]
pub(crate) struct Batch {
    nodes: Vec<Node>,
    edits: BTreeMap<usize, ([Totals; 3], Option<NodeIssue>)>,
    skipped: Vec<PathBuf>,
    counts: [u64; 7],
    types: BTreeMap<String, Totals>,
}

impl Batch {
    pub fn merge(&mut self, newer: Self) {
        self.nodes.extend(newer.nodes);
        self.edits.extend(newer.edits);
        self.skipped = newer.skipped;
        self.counts = newer.counts;
        self.types = newer.types;
    }

    pub fn apply(self, scan: &mut Scan) -> bool {
        // Edits always refer to nodes the consumer received in an earlier
        // batch, or to earlier appended nodes in this pending batch.
        let added_folders = self.nodes.iter().any(|node| node.folder);
        for node in self.nodes {
            let parent = node.parent.expect("non-root batch node");
            scan.push(parent, node);
        }
        for (index, (totals, issue)) in self.edits {
            scan.nodes[index].totals = totals;
            scan.nodes[index].issue = issue;
        }
        scan.skips = self.skipped;
        [
            scan.visited,
            scan.inaccessible,
            scan.links_skipped,
            scan.offline_skipped,
            scan.identity_unavailable,
            scan.batched_directories,
            scan.compatible_directories,
        ] = self.counts;
        scan.types = self.types;
        added_folders
    }
}

struct Publication {
    cursor: usize,
    at: Instant,
    totals: BTreeMap<usize, [Totals; 3]>,
    modified: BTreeSet<usize>,
}
impl Publication {
    fn report(&mut self, result: &mut Scan, publish: &mut impl FnMut(Batch)) {
        self.reconcile(result);
        let mut nodes = Vec::with_capacity(result.nodes.len() - self.cursor);
        for node in &result.nodes[self.cursor..] {
            nodes.push(Node {
                name: node.name.clone(),
                parent: node.parent,
                children: Vec::new(),
                folder: node.folder,
                modified: node.modified,
                reason: node.reason,
                collision: node.collision,
                physical_alias: node.physical_alias,
                created: node.created,
                attributes: node.attributes,
                issue: node.issue,
                totals: node.totals,
            });
        }
        let edits = std::mem::take(&mut self.modified)
            .into_iter()
            .filter(|index| *index < self.cursor)
            .map(|index| {
                (
                    index,
                    (result.nodes[index].totals, result.nodes[index].issue),
                )
            })
            .collect();
        self.cursor = result.nodes.len();
        self.at = Instant::now();
        publish(Batch {
            nodes,
            edits,
            skipped: result.skips.clone(),
            types: result.types.clone(),
            counts: [
                result.visited,
                result.inaccessible,
                result.links_skipped,
                result.offline_skipped,
                result.identity_unavailable,
                result.batched_directories,
                result.compatible_directories,
            ],
        });
    }

    fn reconcile(&mut self, result: &mut Scan) {
        // Every parent was assigned an earlier index. Fold dirty aggregates
        // backwards so each affected ancestor is updated once per batch.
        while let Some((index, delta)) = self.totals.pop_last() {
            let node = &mut result.nodes[index];
            for (total, add) in node.totals.iter_mut().zip(delta) {
                total.add(add);
            }
            self.modified.insert(index);
            if let Some(parent) = node.parent {
                self.add(parent, delta);
            }
        }
    }

    fn add(&mut self, index: usize, delta: [Totals; 3]) {
        for (total, add) in self.totals.entry(index).or_default().iter_mut().zip(delta) {
            total.add(add);
        }
    }
}

#[cfg(test)]
pub(crate) fn scan(
    root: PathBuf,
    rules: &Rules,
    cancel: &AtomicBool,
    progress: &Mutex<Progress>,
) -> Scan {
    walk(
        root,
        rules,
        cancel,
        &AtomicBool::new(false),
        progress,
        None::<fn(Batch)>,
        true,
    )
}

pub(crate) fn scan_live(
    root: PathBuf,
    rules: &Rules,
    cancel: &AtomicBool,
    paused: &AtomicBool,
    progress: &Mutex<Progress>,
    publish: impl FnMut(Batch),
) -> Scan {
    walk(root, rules, cancel, paused, progress, Some(publish), true)
}

fn walk(
    root: PathBuf,
    rules: &Rules,
    cancel: &AtomicBool,
    paused: &AtomicBool,
    progress: &Mutex<Progress>,
    mut publish: Option<impl FnMut(Batch)>,
    prefer_batch: bool,
) -> Scan {
    let mut result = Scan::running(root.clone());
    // The user can select an arbitrary folder. Refuse a reparse/offline
    // ancestor as well as rejecting reparse entries during the traversal.
    for ancestor in root.ancestors().skip(1).filter(|path| path.is_absolute()) {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if issue(&meta).is_none() => {}
            _ => {
                result.status = Status::Error;
                result.nodes[0].issue = Some(NodeIssue::Inaccessible);
                result.skip(ancestor.to_owned());
                return result;
            }
        }
    }
    let native_volume = {
        #[cfg(windows)]
        {
            prefer_batch.then(|| ntfs::ntfs_volume(&root)).flatten()
        }
        #[cfg(not(windows))]
        {
            let _ = prefer_batch;
            None
        }
    };
    let now = SystemTime::now();
    let started = Instant::now();
    let mut pending = vec![(root, 0)];
    let mut identities = HashSet::new();
    // Eligibility of a cleaning candidate is independent of its pathname
    // being the physical owner in the space inventory.
    let mut candidates = HashSet::new();
    let mut publication = Publication {
        cursor: 1,
        at: started,
        totals: BTreeMap::new(),
        modified: BTreeSet::new(),
    };
    let mut folders = 0;
    let proceed = || {
        while paused.load(Ordering::Acquire) && !cancel.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(25));
        }
        !cancel.load(Ordering::Acquire)
    };
    let update_progress = |path: &Path, result: &Scan, folders| {
        let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
        p.folder = path.to_owned();
        p.files = result.visited;
        p.folders = folders;
        p.skipped = result.skipped();
        p.elapsed = started.elapsed();
    };
    'walk: while let Some((path, parent)) = pending.pop() {
        if !proceed() {
            break;
        }
        update_progress(&path, &result, folders);
        let inaccessible = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                issue(&meta).or_else(|| (!meta.is_dir()).then_some(NodeIssue::Inaccessible))
            }
            Err(_) => Some(NodeIssue::Inaccessible),
        };
        if let Some(problem) = inaccessible {
            if parent == 0 {
                result.status = Status::Error;
            }
            result.nodes[parent].issue = Some(problem);
            publication.modified.insert(parent);
            match problem {
                NodeIssue::Offline => result.offline_skipped += 1,
                NodeIssue::Reparse | NodeIssue::Symlink => result.links_skipped += 1,
                NodeIssue::Inaccessible => result.skip(path),
            }
            continue;
        }
        let entries = match directory_entries(&path, native_volume) {
            Ok(entries) => entries,
            Err(_) => {
                if parent == 0 {
                    result.status = Status::Error;
                }
                result.nodes[parent].issue = Some(NodeIssue::Inaccessible);
                publication.modified.insert(parent);
                result.skip(path);
                continue;
            }
        };
        folders += 1;
        match &entries {
            #[cfg(windows)]
            Entries::Ntfs(_) => result.batched_directories += 1,
            Entries::Compatible(_) => result.compatible_directories += 1,
        }
        for entry in entries {
            if !proceed() {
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
            let child = path.join(&entry.name);
            let Ok(meta) = entry.data else {
                let mut node = Node::directory(entry.name, Some(parent));
                node.folder = entry.folder_hint;
                node.issue = Some(NodeIssue::Inaccessible);
                publication.modified.insert(result.push(parent, node));
                result.skip(child);
                continue;
            };
            let observed_issue = meta.issue;
            let folder = meta.folder;
            if folder || observed_issue.is_some() {
                let mut node = Node::directory(entry.name, Some(parent));
                node.folder = folder;
                node.modified = meta.modified;
                node.created = meta.created;
                node.attributes = meta.attributes;
                node.issue = observed_issue;
                let index = result.push(parent, node);
                if folder {
                    let mut change = [Totals::default(); 3];
                    change[View::Space as usize].folders = 1;
                    publication.add(parent, change);
                }
                match observed_issue {
                    Some(NodeIssue::Offline) => result.offline_skipped += 1,
                    Some(_) => result.links_skipped += 1,
                    None => pending.push((child, index)),
                }
            } else if meta.file {
                result.visited += 1;
                let modified = meta.modified;
                let reason = rules.classify(&child, modified, now);
                let bytes = meta.length;
                let mut totals = [Totals::default(); 3];
                let metadata = meta
                    .evidence
                    .map_or_else(|| file_metadata(&child, bytes), Ok);
                if metadata.is_err() {
                    result.identity_unavailable += 1;
                }
                let first = metadata
                    .as_ref()
                    .is_ok_and(|(id, _)| identities.insert(*id));
                let allocated = metadata.as_ref().ok().and_then(|(_, bytes)| *bytes);
                totals[View::Space as usize] = Totals {
                    bytes,
                    files: 1,
                    paths: 1,
                    allocated: if first { allocated.unwrap_or(0) } else { 0 },
                    allocation_unknown: u64::from(
                        metadata.is_err() || (first && allocated.is_none()),
                    ),
                    ..Totals::default()
                };
                let collision = reason.is_some_and(Reason::candidate)
                    && metadata
                        .as_ref()
                        .is_ok_and(|(id, _)| !candidates.insert(*id));
                if let Some(reason) = reason {
                    if reason.candidate() {
                        totals[View::Candidates as usize].paths = 1;
                        if !collision && metadata.is_ok() {
                            totals[View::Candidates as usize] = Totals {
                                allocated: allocated.unwrap_or(0),
                                allocation_unknown: u64::from(allocated.is_none()),
                                ..totals[View::Space as usize]
                            };
                        }
                    } else {
                        totals[View::Diagnostics as usize] = totals[View::Space as usize];
                    }
                }
                let extension = child
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or_default();
                let key = if extension.len() <= 24 {
                    extension.to_lowercase()
                } else {
                    "*".into()
                };
                let key = if result.types.len() < 512 || result.types.contains_key(&key) {
                    key
                } else {
                    "*".into()
                };
                result
                    .types
                    .entry(key)
                    .or_default()
                    .add(totals[View::Space as usize]);
                result.push(
                    parent,
                    Node {
                        name: entry.name,
                        parent: Some(parent),
                        children: vec![],
                        folder: false,
                        modified,
                        reason,
                        collision,
                        physical_alias: metadata.is_ok() && !first,
                        created: meta.created,
                        attributes: meta.attributes,
                        issue: None,
                        totals,
                    },
                );
                publication.add(parent, totals);
                if result.visited.is_multiple_of(128) {
                    update_progress(&path, &result, folders);
                }
            } else {
                result.skip(child);
            }
            if let Some(sink) = publish.as_mut()
                && publication.at.elapsed() >= PUBLISH_EVERY
            {
                update_progress(&path, &result, folders);
                publication.report(&mut result, sink);
            }
        }
        if parent == 0
            && let Some(sink) = publish.as_mut()
        {
            update_progress(&path, &result, folders);
            publication.report(&mut result, sink);
        }
    }
    if let Some(sink) = publish.as_mut() {
        publication.report(&mut result, sink);
    } else {
        publication.reconcile(&mut result);
    }
    update_progress(&result.root, &result, folders);
    if cancel.load(Ordering::Acquire) {
        result.status = Status::Cancelled;
    } else if result.status != Status::Error {
        result.status = if result.inaccessible > 0
            || result.identity_unavailable > 0
            || result.offline_skipped > 0
            || result.nodes[0].totals(View::Space).allocation_unknown > 0
            || result.limited
        {
            Status::Partial
        } else {
            Status::Complete
        };
    }
    result
}

type FileIdentity = (u64, u128);

#[cfg(windows)]
fn file_metadata(path: &Path, observed_size: u64) -> std::io::Result<(FileIdentity, Option<u64>)> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_SPARSE_FILE,
        FILE_COMPRESSION_INFO, FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_STANDARD_INFO, FileCompressionInfo, FileIdInfo, FileStandardInfo,
        GetFileInformationByHandle, GetFileInformationByHandleEx,
    };
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL)
        .open(path)?;
    let handle = file.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // The file may have been replaced between read_dir and open.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if info.dwFileAttributes & (ATTR_REPARSE | ATTR_REMOTE_CONTENT) != 0 {
        return Err(std::io::Error::other("reparse point or offline content"));
    }
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if size != observed_size {
        return Err(std::io::Error::other("file size changed during scan"));
    }
    let query = |class, value: *mut std::ffi::c_void, length| {
        (unsafe { GetFileInformationByHandleEx(handle, class, value, length) }) != 0
    };
    let mut identity = FILE_ID_INFO::default();
    let preferred = query(
        FileIdInfo,
        (&mut identity as *mut FILE_ID_INFO).cast(),
        std::mem::size_of_val(&identity) as u32,
    )
    .then(|| {
        (
            identity.VolumeSerialNumber,
            u128::from_le_bytes(identity.FileId.Identifier),
        )
    });
    let fallback = (
        u64::from(info.dwVolumeSerialNumber),
        u128::from(info.nFileIndexHigh) << 32 | u128::from(info.nFileIndexLow),
    );
    let id = preferred.filter(|(_, id)| *id != 0).unwrap_or(fallback);
    if id.1 == 0 {
        return Err(std::io::Error::other("file identifier unavailable"));
    }
    let allocated =
        if info.dwFileAttributes & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTRIBUTE_SPARSE_FILE) != 0 {
            let mut compressed = FILE_COMPRESSION_INFO::default();
            query(
                FileCompressionInfo,
                (&mut compressed as *mut FILE_COMPRESSION_INFO).cast(),
                std::mem::size_of_val(&compressed) as u32,
            )
            .then(|| u64::try_from(compressed.CompressedFileSize).ok())
            .flatten()
        } else {
            let mut standard = FILE_STANDARD_INFO::default();
            query(
                FileStandardInfo,
                (&mut standard as *mut FILE_STANDARD_INFO).cast(),
                std::mem::size_of_val(&standard) as u32,
            )
            .then(|| u64::try_from(standard.AllocationSize).ok())
            .flatten()
        };
    Ok((id, allocated))
}

#[cfg(unix)]
fn file_metadata(path: &Path, _: u64) -> std::io::Result<(FileIdentity, Option<u64>)> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    Ok((
        (meta.dev(), u128::from(meta.ino())),
        meta.blocks().checked_mul(512),
    ))
}

#[cfg(not(any(windows, unix)))]
fn file_metadata(_: &Path, _: u64) -> std::io::Result<(FileIdentity, Option<u64>)> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "file identity unavailable",
    ))
}

#[derive(Clone)]
pub(crate) struct Volume {
    pub root: PathBuf,
    pub info: String,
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
            let mut label = [0u16; 261];
            let mut fs = [0u16; 64];
            let info = if measured
                && unsafe {
                    windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW(
                        wide.as_ptr(),
                        label.as_mut_ptr(),
                        261,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        fs.as_mut_ptr(),
                        64,
                    )
                } != 0
            {
                format!(
                    "{} {}",
                    String::from_utf16_lossy(&label).trim_end_matches('\0'),
                    String::from_utf16_lossy(&fs).trim_end_matches('\0')
                )
            } else {
                "—".into()
            };
            Some(Volume {
                info,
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
    crate::measure::display(n, ru)
}

#[derive(Clone, Copy)]
pub(crate) enum ExportFormat {
    Csv,
    Html,
    Markdown,
}

impl ExportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Html => "html",
            Self::Markdown => "md",
        }
    }
}

fn csv_value(s: &str) -> String {
    let guard = if s.trim_start().starts_with(['=', '+', '-', '@']) {
        "'"
    } else {
        ""
    };
    format!("\"{guard}{}\"", s.replace('"', "\"\""))
}

fn html_value(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn md_value(s: &str) -> String {
    html_value(s)
        .replace(['\r', '\n'], " ")
        .replace('|', "&#124;")
}

impl Scan {
    pub fn export(&self, path: &Path, format: ExportFormat) -> std::io::Result<()> {
        use std::io::{BufWriter, Write};
        let file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)?;
        let mut out = BufWriter::new(file);
        let scope = self.root.to_string_lossy();
        let status = self.status.code();
        match format {
            ExportFormat::Csv => {
                // BOM is useful for Windows Excel when opening a UTF-8 CSV directly.
                out.write_all(b"\xef\xbb\xbf")?;
                writeln!(
                    out,
                    "path,kind,logical_bytes,observed_allocated_bytes,unknown_allocation,files,folders,status_or_issue"
                )?;
            }
            ExportFormat::Html => writeln!(
                out,
                "<!doctype html><html lang=\"en\"><meta charset=\"UTF-8\"><title>EXPC Disk Analyzer</title><h1>EXPC Disk Analyzer</h1><p>{}: {status} ({} skipped)</p><table><thead><tr><th>Path</th><th>Kind</th><th>Logical bytes</th><th>Observed allocated bytes</th><th>Unknown allocation</th><th>Files</th><th>Folders</th><th>Status or issue</th></tr></thead><tbody>",
                html_value(&scope),
                self.skipped()
            )?,
            ExportFormat::Markdown => writeln!(
                out,
                "# EXPC Disk Analyzer\n\n{} · {status} · {} skipped\n\n| Path | Kind | Logical bytes | Observed allocated bytes | Unknown allocation | Files | Folders | Status or issue |\n|---|---|---:|---:|---:|---:|---:|---|",
                md_value(&scope),
                self.skipped()
            )?,
        }
        for (index, node) in self.nodes.iter().enumerate() {
            let path = self.path(index);
            let label = path.to_string_lossy();
            let totals = node.totals(View::Space);
            let kind = if node.folder { "folder" } else { "file" };
            let issue = match node.issue {
                Some(NodeIssue::Inaccessible) => "INACCESSIBLE",
                Some(NodeIssue::Reparse) => "REPARSE_SKIPPED",
                Some(NodeIssue::Symlink) => "SYMLINK_SKIPPED",
                Some(NodeIssue::Offline) => "OFFLINE_SKIPPED",
                None if node.physical_alias => "HARDLINK_ALLOCATION_COUNTED_ONCE",
                None if index == 0 => status,
                None => "",
            };
            let a = totals.allocated;
            let u = totals.allocation_unknown;
            let b = totals.bytes;
            let n = totals.files;
            let d = totals.folders;
            match format {
                ExportFormat::Csv => writeln!(
                    out,
                    "{},{kind},{b},{a},{u},{n},{d},{issue}",
                    csv_value(&label)
                )?,
                ExportFormat::Html => writeln!(
                    out,
                    "<tr><td>{}</td><td>{kind}</td><td>{b}</td><td>{a}</td><td>{u}</td><td>{n}</td><td>{d}</td><td>{issue}</td></tr>",
                    html_value(&label)
                )?,
                ExportFormat::Markdown => writeln!(
                    out,
                    "| {} | {kind} | {b} | {a} | {u} | {n} | {d} | {issue} |",
                    md_value(&label)
                )?,
            }
        }
        if matches!(format, ExportFormat::Html) {
            writeln!(out, "</tbody></table></html>")?;
        }
        out.flush()
    }
}

#[cfg(test)]
pub(crate) fn render_fixture() -> Scan {
    let mut scan = Scan::running(PathBuf::from("E:\\"));
    let mut sum = Totals::default();
    for (ordinal, (name, family)) in [
        (
            "Projects",
            &["snapshot.img", "workspace.zip", "catalog.json"][..],
        ),
        ("Windows", &["installer.wim", "events.evtx"][..]),
        ("Media", &["demo.mp4", "capture.png", "thumbnail.db"][..]),
        ("Tools", &["portable.zip", "app.exe"][..]),
        ("Logs", &["audit.json", "archive.log", "trace.txt"][..]),
    ]
    .into_iter()
    .enumerate()
    {
        let i = scan.push(0, Node::directory(name.into(), Some(0)));
        let mut totals = Totals::default();
        for (j, &file) in family.iter().enumerate() {
            let size = ((5 - ordinal) as u64 * (j + 1) as u64 * 64) * 1_048_576;
            let mut node = Node::directory(file.into(), Some(i));
            node.folder = false;
            node.modified = Some(
                SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_375_000 + (i as u64 * 512)),
            );
            node.totals[0] = Totals {
                bytes: size,
                allocated: size,
                files: 1,
                paths: 1,
                ..Default::default()
            };
            totals.add(node.totals[0]);
            let ext = file.rsplit_once('.').unwrap().1;
            scan.types
                .entry(ext.into())
                .or_default()
                .add(node.totals[0]);
            scan.push(i, node);
        }
        scan.nodes[i].totals[0] = totals;
        sum.add(totals);
        sum.folders += 1;
    }
    scan.nodes[0].totals[0] = sum;
    scan.visited = sum.files;
    scan.status = Status::Complete;
    scan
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

    #[test]
    fn live_batches_publish_topology_before_completion_and_fold_totals_once() {
        let root = temp("incremental");
        let a = root.join("alpha");
        let b = root.join("omega");
        fs::create_dir_all(a.join("nested")).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("nested/payload.txt"), b"payload").unwrap();
        fs::write(b.join("another.bin"), b"binary").unwrap();
        let mut preview = Scan::running(root.clone());
        let mut arrivals = 0;
        let final_scan = scan_live(
            root.clone(),
            &Rules::default(),
            &AtomicBool::new(false),
            &AtomicBool::new(false),
            &Mutex::default(),
            |batch| {
                batch.apply(&mut preview);
                arrivals += 1;
                if arrivals == 1 {
                    assert_eq!(preview.nodes[0].children.len(), 2);
                    assert_eq!(preview.visited, 0);
                    assert_eq!(preview.nodes[0].totals(View::Space).folders, 2);
                }
            },
        );
        assert!(arrivals >= 2);
        assert_eq!(preview.nodes.len(), final_scan.nodes.len());
        let observed = preview.nodes[0].totals(View::Space);
        let finals = final_scan.nodes[0].totals(View::Space);
        assert_eq!(observed.bytes, 13);
        assert_eq!(observed.allocated, finals.allocated);
        assert_eq!(observed.folders, 3);
        assert_eq!(observed.files, 2);
        assert_eq!(preview.types.keys().collect::<Vec<_>>(), ["bin", "txt"]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_pause_and_resume_keep_the_first_tree_and_wait_to_read_children() {
        use std::sync::mpsc;
        let root = temp("pause");
        let child = root.join("directory");
        fs::create_dir_all(&child).unwrap();
        fs::write(child.join("one.bin"), b"test").unwrap();
        let paused = AtomicBool::new(false);
        let cancel = AtomicBool::new(false);
        let (report, ready) = mpsc::sync_channel::<()>(1);
        std::thread::scope(|scope| {
            let task = scope.spawn(|| {
                let mut first = true;
                scan_live(
                    root.clone(),
                    &Rules::default(),
                    &cancel,
                    &paused,
                    &Mutex::default(),
                    |_| {
                        if first {
                            first = false;
                            paused.store(true, Ordering::Release);
                            report.send(()).unwrap();
                        }
                    },
                )
            });
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            std::thread::sleep(Duration::from_millis(40));
            assert!(!task.is_finished());
            paused.store(false, Ordering::Release);
            let result = task.join().unwrap();
            assert_eq!(result.status, Status::Complete);
            assert_eq!(result.visited, 1);
        });
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_cancel_during_pause_preserves_known_partial_catalog() {
        let root = temp("partial");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("root.txt"), b"keep").unwrap();
        fs::write(root.join("sub/later.txt"), b"later").unwrap();
        let cancel = AtomicBool::new(false);
        let paused = AtomicBool::new(false);
        let result = scan_live(
            root.clone(),
            &Rules::default(),
            &cancel,
            &paused,
            &Mutex::default(),
            |_| {
                paused.store(true, Ordering::Release);
                cancel.store(true, Ordering::Release);
            },
        );
        assert_eq!(result.status, Status::Cancelled);
        assert_eq!(result.nodes[0].totals(View::Space).bytes, 4);
        assert_eq!(result.nodes[0].totals(View::Space).folders, 1);
        assert_eq!(result.visited, 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn physical_space_is_attributed_once_for_hard_links() {
        let root = temp("allocated");
        fs::create_dir_all(&root).unwrap();
        let input = root.join("payload.bin");
        fs::write(&input, vec![7; 8193]).unwrap();
        fs::hard_link(&input, root.join("copy.bin")).unwrap();
        let meta = fs::metadata(&input).unwrap();
        let (_, allocated) = file_metadata(&input, meta.len()).unwrap();
        let result = scan(
            root.clone(),
            &Rules::default(),
            &AtomicBool::new(false),
            &Mutex::default(),
        );
        let sizes = result.nodes[0].totals(View::Space);
        assert_eq!(sizes.files, 2);
        assert_eq!(sizes.bytes, 16_386);
        assert_eq!(sizes.allocated, allocated.unwrap());
        assert_eq!(sizes.allocation_unknown, 0);
        assert_eq!(result.nodes.iter().filter(|n| n.physical_alias).count(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn exports_preserve_bytes_and_escape_markup_or_formula_leads() {
        let root = temp("export");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("файл.txt"), b"same").unwrap();
        let result = scan(
            root.clone(),
            &Rules::default(),
            &AtomicBool::new(false),
            &Mutex::default(),
        );
        for fmt in [
            ExportFormat::Csv,
            ExportFormat::Html,
            ExportFormat::Markdown,
        ] {
            let output = root.join(format!("report.{}", fmt.extension()));
            result.export(&output, fmt).unwrap();
            let text = fs::read_to_string(&output).unwrap();
            assert!(text.contains("файл.txt"));
            assert!(text.contains("SPACE_COMPLETE"));
            assert!(result.export(&output, fmt).is_err());
        }
        assert_eq!(csv_value(" =3+6"), "\"' =3+6\"");
        assert_eq!(html_value("<tag>&"), "&lt;tag&gt;&amp;");
        assert_eq!(md_value("a|\nb"), "a&#124; b");
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn ntfs_batch_and_compatible_observe_exactly_the_same_fixture() {
        let root = temp("ntfs-parity");
        fs::create_dir_all(root.join("Каталог")).unwrap();
        let probe_path = root.join("Каталог").join("имя.txt");
        for (path, bytes) in [
            (root.join("resident.bin"), 24),
            (probe_path.clone(), 8_193),
            (root.join("empty"), 0),
            (root.join(format!("{}.txt", "a".repeat(150))), 3_511),
        ] {
            fs::write(path, vec![b'x'; bytes]).unwrap();
        }
        fs::hard_link(&probe_path, root.join("another-path.txt")).unwrap();
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "DeviceIoControl"]
            fn device_io_control(
                handle: *mut std::ffi::c_void,
                code: u32,
                input: *mut std::ffi::c_void,
                input_len: u32,
                output: *mut std::ffi::c_void,
                output_len: u32,
                written: *mut u32,
                overlapped: *mut std::ffi::c_void,
            ) -> i32;
        }
        let sparse = fs::File::create(root.join("sparse.bin")).unwrap();
        let mut done = 0;
        let sparse_ok = unsafe {
            // FSCTL_SET_SPARSE on the created fixture only.
            device_io_control(
                sparse.as_raw_handle(),
                0x000900c4,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                0,
                &mut done,
                std::ptr::null_mut(),
            )
        } != 0;
        if sparse_ok {
            sparse.set_len(1_000_000).unwrap();
        }
        drop(sparse);
        let fast = scan(
            root.clone(),
            &Rules::default(),
            &AtomicBool::new(false),
            &Mutex::default(),
        );
        let fallback = walk(
            root.clone(),
            &Rules::default(),
            &AtomicBool::new(false),
            &AtomicBool::new(false),
            &Mutex::default(),
            None::<fn(Batch)>,
            false,
        );
        let a = fast.nodes[0].totals(View::Space);
        let b = fallback.nodes[0].totals(View::Space);
        assert_eq!(
            (
                a.bytes,
                a.allocated,
                a.files,
                a.folders,
                a.allocation_unknown
            ),
            (
                b.bytes,
                b.allocated,
                b.files,
                b.folders,
                b.allocation_unknown
            )
        );
        assert_eq!(fast.skipped(), fallback.skipped());
        assert_eq!(fast.nodes.iter().filter(|n| n.physical_alias).count(), 1);
        assert_eq!(fallback.batched_directories, 0);
        assert_eq!(fallback.compatible_directories, 2);
        assert_eq!(fast.batched_directories + fast.compatible_directories, 2);
        println!(
            "NTFS parity: batch={} fallback={} sparse={} files={} logical={} allocated={}",
            fast.batched_directories,
            fast.compatible_directories,
            sparse_ok,
            a.files,
            a.bytes,
            a.allocated
        );
        fs::remove_dir_all(root).unwrap();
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

pub(crate) fn redirected(m: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}
