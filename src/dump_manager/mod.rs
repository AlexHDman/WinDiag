//! Read-only inventory and comparative analysis. DMP contents stay with the
//! original file, opened by the existing debugger. Reports carry facts only.
pub(crate) mod analyzer;
mod cache;
mod counters;
pub(crate) mod delivery;
mod recording;
mod tools;
pub use counters::{Counters, RecentIncident};
mod checkpoints;
mod cleanup;
mod cper;
mod header;
#[cfg(test)]
mod regression;
mod rules;
mod stowed;
mod time;

mod timeline;
mod view;
mod wer;

pub(crate) use cache::verified_debugger;
pub(crate) const REPORT_SCHEMA: &str = "windiag.intellibsod/3";
pub(crate) fn report_version(schema: &str) -> Option<&'static str> {
    match schema {
        REPORT_SCHEMA => Some("3.0"),
        "windiag.intellibsod/2" => Some("2.0"),
        _ => None,
    }
}

pub(crate) fn epoch_of_evidence(raw: &str) -> Option<i64> {
    time::unix(raw)
}

pub(crate) fn validate_dump_path(path: &Path) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("unknown dump directory"))?;
    wer::plain_directory(directory)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_attributes() & 0x400 != 0 {
        return Err(io::Error::other("not a regular local dump file"));
    }
    Ok(())
}

#[cfg(not(test))]
pub(crate) fn preserve_transcript(raw: &str, module: Option<&crash::ModuleInfo>) -> io::Result<()> {
    if raw.is_empty() {
        return Ok(());
    }
    let transcript = cache::Transcript {
        analysis: raw.into(),
        module: module.map(|info| (info.module.clone(), info.raw.clone())),
    };
    cache::store(None, &transcript).map(|_| ())
}

use crate::{
    crash_dump::{
        self as crash, AnalysisStatus, BugcheckEvent, DebuggerStatus, DumpAnalysis, DumpFile,
        DumpKind, Inventory,
    },
    report_package::EvidenceFile,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const PS: &str = "powershell.exe";
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Kind {
    #[serde(rename = "BSOD")]
    Kernel,
    #[serde(rename = "LIVE_KERNEL_EVENT")]
    LiveKernel,
    ApplicationCrash,
    ApplicationHang,
    UnexpectedShutdown,
    SystemHang,
    HardwareError,
    HardwareContext,
    #[serde(rename = "UNKNOWN")]
    Unidentified,
}
impl Kind {
    fn description(self, ru: bool) -> &'static str {
        match self {
            Self::Kernel => "BSOD",
            Self::LiveKernel if ru => "Событие ядра",
            Self::LiveKernel => "Live kernel event",
            Self::ApplicationCrash if ru => "Сбой приложения",
            Self::ApplicationCrash => "Application crash",
            Self::ApplicationHang if ru => "Зависание приложения",
            Self::ApplicationHang => "Application hang",
            Self::UnexpectedShutdown if ru => "Неожиданное выключение",
            Self::UnexpectedShutdown => "Unexpected shutdown",
            Self::SystemHang if ru => "Зависание системы",
            Self::SystemHang => "System hang",
            Self::HardwareError if ru => "Аппаратное событие WHEA",
            Self::HardwareError => "WHEA hardware event",
            Self::HardwareContext if ru => "Событие устройства или драйвера",
            Self::HardwareContext => "Device or driver event",
            Self::Unidentified if ru => "Тип не подтверждён",
            Self::Unidentified => "Unverified type",
        }
    }
}

#[derive(Clone)]
struct Row {
    dump: DumpFile,
    kind: Kind,
    local: bool,
    group: Group,
    event: Option<BugcheckEvent>,
    category: String,
}

impl Row {
    fn group_name(&self) -> String {
        if !self.category.is_empty() {
            return self.category.clone();
        }
        match self.kind {
            Kind::ApplicationCrash | Kind::ApplicationHang => {
                app_name(&self.dump.name).unwrap_or_default()
            }
            _ => String::new(),
        }
    }
}

fn app_name(name: &str) -> Option<String> {
    let index = name.to_ascii_lowercase().find(".exe")? + 4;
    Some(name.get(..index)?.to_owned())
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize)]
enum Group {
    #[default]
    Unassigned,
    BeforeService,
    AfterService,
    AfterDriverUpdate,
    AfterWindowsUpdate,
}
impl Group {
    fn label(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Unassigned, true) => "Без группы",
            (Self::Unassigned, false) => "No group",
            (Self::BeforeService, true) => "До обслуживания",
            (Self::BeforeService, false) => "Before maintenance",
            (Self::AfterService, true) => "После обслуживания",
            (Self::AfterService, false) => "After maintenance",
            (Self::AfterDriverUpdate, true) => "После обновления драйвера",
            (Self::AfterDriverUpdate, false) => "After driver update",
            (Self::AfterWindowsUpdate, true) => "После обновления Windows",
            (Self::AfterWindowsUpdate, false) => "After Windows update",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
struct Facts {
    date: Option<String>,
    date_source: Option<&'static str>,
    modified_utc: String,
    header: Option<&'static str>,
    windows: Option<String>,
    build: Option<String>,
    bugcheck: Option<String>,
    bugcheck_name: Option<String>,
    bugcheck_source: Option<&'static str>,
    bugcheck_parameters: Vec<String>,
    bucket: Option<String>,
    module: Option<String>,
    image: Option<String>,
    version: Option<String>,
    verified_vendor: Option<String>,
    process: Option<String>,
    uptime: Option<String>,
    stack: Vec<String>,
    subsystem: Option<String>,
    hardware: Vec<String>,
    symbols: Option<&'static str>,
    quality: Option<&'static str>,
    status: &'static str,
    file_state: Option<FileState>,
    content_hash: Option<String>,
    header_facts: Option<header::Header>,
    debugger_dump_format: Option<String>,
    clocks: Vec<time::Stamp>,
    exception: Option<String>,
    stowed: Option<stowed::Evidence>,
    symbol_name: Option<String>,
    module_timestamp: Option<String>,
    memory_corruption: bool,
    hypervisor: Vec<String>,
    blackbox: Vec<String>,
    whea: Vec<String>,
    linked: Vec<DriverLink>,
    conflict: Option<&'static str>,
    cache_hit: bool,
    #[serde(skip)]
    raw_log: Option<PathBuf>,
    #[serde(skip)]
    failure: Option<String>,
}
impl Facts {
    fn named_module(&self) -> Option<&str> {
        self.module
            .as_deref()
            .or(self.image.as_deref())
            .filter(|module| {
                self.symbols != Some("FAILED")
                    && !crash::is_generic_module(&crash::module_stem(module))
            })
    }

    fn primary_time(&self) -> Option<i64> {
        self.clocks
            .iter()
            .find_map(|s| {
                matches!(
                    s.source,
                    "Crash time" | "Dump header" | "Debugger session time"
                )
                .then_some(s.unix_seconds)
                .flatten()
            })
            .or_else(|| self.date.as_deref().and_then(time::unix))
    }
}
#[derive(Clone, Debug, Serialize)]
struct DriverLink {
    source: String,
    id: String,
    time: String,
    verified_near_crash: bool,
}
#[derive(Debug, Serialize)]
struct Compared<'a> {
    id: usize,
    name: String,
    source: String,
    kind: Kind,
    group: Group,
    facts: &'a Facts,
}
#[derive(Debug, Serialize)]
struct Repeat {
    field: &'static str,
    value: String,
    dumps: Vec<usize>,
    local_only: bool,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct AppEvent {
    time: String,
    event_id: u32,
    kind: String,
    application: String,
    version: String,
    module: String,
    module_version: String,
    process_id: String,
    error: String,
    source: String,
    device: String,
    #[serde(skip_serializing)]
    record_id: String,
    channel: String,
    #[serde(skip_serializing)]
    computer: String,
    #[serde(skip_serializing)]
    message: String,
    #[serde(skip_serializing)]
    report_id: String,
    #[serde(skip_serializing)]
    dump_path: String,
    #[serde(skip_serializing)]
    raw_cper: String,
}
impl AppEvent {
    fn identity(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}:{}",
            self.computer.to_ascii_lowercase(),
            self.channel.to_ascii_lowercase(),
            self.source.to_ascii_lowercase(),
            self.event_id,
            self.record_id,
            self.time,
            self.group_name().to_ascii_lowercase()
        )
    }

    fn has_report_id(&self) -> bool {
        let id = self.report_id.trim().trim_matches(['{', '}']);
        id.len() == 36
            && id.as_bytes().iter().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    *b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
            && id.bytes().any(|b| b != b'0' && b != b'-')
    }

    fn group_name(&self) -> String {
        app_name(&self.application).unwrap_or_else(|| {
            if self.kind.eq_ignore_ascii_case("LiveKernelEvent") {
                self.application.clone()
            } else {
                String::new()
            }
        })
    }

    fn evidence_summary(&self) -> String {
        [
            &self.kind,
            &self.application,
            &self.module,
            &self.error,
            &self.device,
        ]
        .into_iter()
        .filter(|v| !v.is_empty())
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(" · ")
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct ApplicationEvidence {
    #[serde(skip_serializing)]
    local_dump_folders: Vec<String>,
    #[serde(skip)]
    source_folders: Vec<FolderProbe>,
    events: Vec<AppEvent>,
    state: String,
    wer_reports: Option<u32>,
    wer_coverage: String,
    graphics_state: String,
    observed_from: String,
    observed_to: String,
    log_cleared_at: String,
    system_state: String,
    auxiliary_state: BTreeMap<String, String>,
    #[serde(skip_deserializing)]
    wer_details: Vec<wer::Details>,
}
struct FolderProbe {
    path: PathBuf,
    state: &'static str,
    count: Option<usize>,
    error: String,
}

struct Catalog {
    rows: Vec<Row>,
    analyzer: analyzer::AnalyzerCheck,
    apps: ApplicationEvidence,
    inventory: Option<Inventory>,
    checkpoints: Vec<checkpoints::Checkpoint>,
    problem: Option<String>,
    availability: BTreeMap<String, FileState>,
}
enum Msg {
    Catalog(Box<Catalog>),
    Analyzer {
        outcome: analyzer::AnalyzerCheck,
        path: Option<PathBuf>,
        issue: Option<String>,
    },
    BeginFile {
        index: usize,
        position: usize,
        total: usize,
    },
    Stage(crash::AnalysisStage),
    Facts(usize, Box<Facts>),
    End {
        cancelled: bool,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Page {
    #[default]
    Overview,
    Summary,
    Compare,
    Reports,
    Repair,
    Details,
    Analyzer,
}

struct Batch {
    cancel: Arc<AtomicBool>,
    started: Instant,
    current: Option<usize>,
    done: usize,
    total: usize,
    stage: Option<crash::AnalysisStage>,
    file_started: Option<Instant>,
    successful: usize,
    errors: usize,
    reused: usize,
}

#[derive(Clone)]
struct JournalRow {
    when: String,
    file: String,
    status: &'static str,
    detail: Option<String>,
    seconds: Option<u64>,
}

#[derive(Default)]
pub struct Manager {
    tools: tools::Tools,
    pub open: bool,
    rx: Option<Receiver<Msg>>,
    rows: Vec<Row>,
    checked: BTreeSet<usize>,
    facts: BTreeMap<usize, Facts>,
    comparison: Vec<usize>,
    debugger: Option<DebuggerStatus>,
    analyzer_check: Option<analyzer::AnalyzerCheck>,
    dashboard_action: Option<crate::ui::vm::Action>,
    apps: ApplicationEvidence,
    issue: Option<String>,
    sort_oldest: bool,
    query: String,
    completed: bool,
    export: Option<Vec<EvidenceFile>>,
    inventory: Option<Inventory>,
    incidents: Vec<timeline::CrashIncident>,
    related_index: Vec<(i64, usize)>,
    groups: Vec<timeline::IncidentGroup>,
    category_hidden: u8,
    repeats_only: bool,
    focused_incident: Option<String>,
    plotted_cluster: Vec<String>,
    comparison_events: BTreeSet<String>,
    expanded_history: BTreeSet<(Kind, String)>,
    availability: BTreeMap<String, FileState>,
    comparison_snapshot: Vec<usize>,
    back_stack: Vec<Page>,
    analysis_scope: u8,
    force_analysis: bool,
    install_notice: Option<String>,
    analyzer_issue: Option<String>,
    install_running: bool,
    installer_failed: bool,
    installer_percent: Option<u8>,
    manual_cdb: Option<PathBuf>,
    local_kit: Option<PathBuf>,
    batch_receipt: Option<(usize, usize, usize, usize)>,
    last_successful_analysis: Option<String>,
    file_filter: u8,
    cleanup: cleanup::Cleanup,
    page: Page,
    selected: Option<(Kind, String)>,
    journal_target: Option<String>,
    reveal_selection: bool,
    selected_file: Option<usize>,
    result_journal: bool,
    period: u16,
    range_start: String,
    range_end: String,
    online_symbols: bool,
    batch: Option<Batch>,
    cancelled: bool,
    journal: Vec<JournalRow>,
    raw_text: Option<String>,
    raw_query: String,
    checkpoints: Vec<checkpoints::Checkpoint>,
    checkpoint: usize,
    repair_date: String,
    repair_note: String,
    automatic_evidence: bool,
    analysis_started: bool,
    last_report_dir: Option<PathBuf>,
    bound_session: Option<(String, String, Option<String>)>,
    unverified_attempts: BTreeSet<usize>,
    export_bound: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum FileState {
    #[default]
    Found,
    Missing,
    AccessDenied,
    Unavailable,
}

impl FileState {
    fn from_error(error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => Self::Missing,
            io::ErrorKind::PermissionDenied => Self::AccessDenied,
            _ => Self::Unavailable,
        }
    }

    fn read(path: &Path) -> Self {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() && meta.file_attributes() & 0x400 == 0 => Self::Found,
            Ok(_) => Self::Unavailable,
            Err(error) => Self::from_error(&error),
        }
    }
}

impl Manager {
    fn row_state(&self, index: usize) -> FileState {
        self.rows
            .get(index)
            .and_then(|row| {
                self.availability
                    .get(&timeline::normalized_path(&row.dump.path))
                    .copied()
            })
            .unwrap_or_default()
    }

    fn queueable(&self, index: usize) -> bool {
        self.rows.get(index).is_some() && self.row_state(index) == FileState::Found
    }
}

impl Manager {
    #[cfg(test)]
    pub fn seed_comparison_screen(&mut self) {
        self.open = true;
        self.completed = true;
        self.debugger = Some(DebuggerStatus::NotInstalled);
        for (i, name) in ["Fixture-01.dmp", "Fixture-02.dmp"].into_iter().enumerate() {
            self.rows.push(Row {
                dump: DumpFile {
                    path: format!(r"C:\QA\Dumps\{name}"),
                    name: name.into(),
                    size: 64000,
                    modified: "2026-12-03T19:10:25".into(),
                    kind: DumpKind::Mini,
                },
                kind: Kind::Kernel,
                local: i == 0,
                group: if i == 0 {
                    Group::BeforeService
                } else {
                    Group::Unassigned
                },
                event: None,
                category: String::new(),
            });
            self.facts.insert(
                i,
                Facts {
                    date: Some("03.12.2026 19:10".into()),
                    bugcheck: Some("0x0000001A".into()),
                    bugcheck_name: Some("MEMORY_MANAGEMENT".into()),
                    quality: Some("PARTIAL"),
                    symbols: Some("MISSING"),
                    status: "RECORDED",
                    ..Default::default()
                },
            );
            self.comparison.push(i);
        }
        self.page = Page::Compare;
        self.rebuild_timeline();
    }

    pub fn busy(&self) -> bool {
        self.rx.is_some() || self.cleanup.running() || self.tools.waiting()
    }

    pub(crate) fn cleaning(&self) -> bool {
        self.cleanup.running()
    }

    pub(crate) fn cancel_read(&self) {
        if let Some(batch) = &self.batch {
            batch
                .cancel
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    pub fn bind_session(&mut self, client: &str, computer: &str, session: Option<&str>) -> bool {
        let binding = (
            client.trim().into(),
            computer.into(),
            session.map(str::to_owned),
        );
        if self.bound_session.as_ref() == Some(&binding) {
            return true;
        }
        if self.bound_session.is_none() {
            self.bound_session = Some(binding);
            return true;
        }
        if self.busy() {
            return false;
        }
        *self = Self {
            bound_session: Some(binding),
            analyzer_check: self.analyzer_check.take(),
            debugger: self.debugger.take(),
            tools: std::mem::take(&mut self.tools),
            ..Default::default()
        };
        true
    }

    pub fn adopt_started_session(&mut self, session: Option<String>) {
        if let Some((_, _, current)) = &mut self.bound_session {
            *current = session;
        }
    }

    fn replace_catalog(&mut self, mut new_rows: Vec<Row>) {
        let identity = |row: &Row| {
            (
                timeline::normalized_path(&row.dump.path),
                row.dump.size,
                row.dump.modified.clone(),
            )
        };
        let mut keys: BTreeMap<_, _> = new_rows
            .iter()
            .enumerate()
            .map(|(i, row)| (identity(row), i))
            .collect();
        let mut facts = BTreeMap::new();
        let mut checked = BTreeSet::new();
        let mut comparison = Vec::new();
        let mut unverified = BTreeSet::new();
        let mut selected_file = None;
        for (old, row) in self.rows.iter().enumerate() {
            let key = identity(row);
            let index = if let Some(&index) = keys.get(&key) {
                index
            } else if (!row.local || self.facts.contains_key(&old))
                && !new_rows
                    .iter()
                    .any(|new| timeline::normalized_path(&new.dump.path) == key.0)
            {
                let index = new_rows.len();
                new_rows.push(row.clone());
                keys.insert(key, index);
                index
            } else {
                continue;
            };
            new_rows[index].group = row.group;
            if let Some(f) = self.facts.remove(&old) {
                facts.insert(index, f);
            }
            if self.checked.contains(&old) {
                checked.insert(index);
            }
            if self.comparison.contains(&old) {
                comparison.push(index);
            }
            if self.unverified_attempts.contains(&old) {
                unverified.insert(index);
            }
            if self.selected_file == Some(old) {
                selected_file = Some(index);
            }
        }
        self.rows = new_rows;
        self.facts = facts;
        self.checked = checked;
        self.comparison = comparison;
        self.unverified_attempts = unverified;
        self.selected_file = selected_file;
    }

    pub fn pump(&mut self) {
        self.tools.poll();
        while let Some(rx) = &self.rx {
            match rx.try_recv() {
                Ok(Msg::Catalog(value)) => {
                    self.availability = value.availability;
                    self.replace_catalog(value.rows);
                    self.apply_analyzer_check(value.analyzer);
                    self.apps = value.apps;
                    self.inventory = value.inventory;
                    self.checkpoints = value.checkpoints;
                    self.issue = value.problem;
                    self.rx = None;
                    self.completed = true;
                    self.tools.auto_pending = self.tools.auto_analysis;
                    self.online_symbols = cache::load_network_preference();
                    self.rebuild_timeline();
                }
                Ok(Msg::Analyzer {
                    outcome,
                    path,
                    issue,
                }) => {
                    if issue.is_none() {
                        self.manual_cdb = path;
                        self.apply_analyzer_check(outcome);
                    }
                    self.analyzer_issue = issue;
                    self.rx = None;
                }
                Ok(Msg::BeginFile {
                    index,
                    position,
                    total,
                }) => {
                    if let Some(batch) = &mut self.batch {
                        batch.current = Some(index);
                        batch.done = position;
                        batch.total = total;
                        batch.stage = Some(crash::AnalysisStage::PrepareDump);
                        batch.file_started = Some(Instant::now());
                    }
                }
                Ok(Msg::Stage(stage)) => {
                    if let Some(batch) = &mut self.batch {
                        batch.stage = Some(stage);
                    }
                }
                Ok(Msg::Facts(index, facts)) => {
                    if let Some(state) = facts.file_state {
                        self.availability.insert(
                            timeline::normalized_path(&self.rows[index].dump.path),
                            state,
                        );
                    }
                    self.journal.push(JournalRow {
                        when: system_time(Some(SystemTime::now())),
                        file: self.rows[index].dump.name.clone(),
                        status: if facts.cache_hit {
                            "CACHE_HIT"
                        } else {
                            facts.status
                        },
                        detail: facts.failure.clone().or_else(|| {
                            facts
                                .symbols
                                .filter(|s| *s != "OK")
                                .map(|s| format!("CDB symbols: {s}"))
                        }),
                        seconds: self
                            .batch
                            .as_ref()
                            .and_then(|b| b.file_started.map(|t| t.elapsed().as_secs())),
                    });
                    let keep_completed = self.facts.get(&index).is_some_and(|previous| {
                        previous.status == "COMPLETED"
                            && facts.status != "COMPLETED"
                            && (facts.content_hash.is_none()
                                || facts.content_hash == previous.content_hash)
                    });
                    if keep_completed && facts.content_hash.is_none() {
                        self.unverified_attempts.insert(index);
                    } else {
                        self.unverified_attempts.remove(&index);
                    }
                    if let Some(batch) = &mut self.batch {
                        if facts.status == "COMPLETED" {
                            batch.successful += 1;
                        }
                        if !matches!(
                            facts.status,
                            "COMPLETED" | "CANCELLED" | "DEBUGGER_UNAVAILABLE"
                        ) {
                            batch.errors += 1;
                        }
                        if facts.cache_hit {
                            batch.reused += 1;
                        }
                        batch.done = (batch.done + 1).min(batch.total);
                    }
                    if !keep_completed {
                        if facts.status == "COMPLETED" && !facts.cache_hit {
                            self.last_successful_analysis = Some(crate::repair::timestamp());
                        }
                        self.facts.insert(index, *facts);
                    }
                }
                Ok(Msg::End { cancelled }) => {
                    self.rx = None;
                    if let Some(batch) = self.batch.take() {
                        self.batch_receipt = Some((
                            batch.successful,
                            batch.errors,
                            batch.total.saturating_sub(batch.successful + batch.errors),
                            batch.reused,
                        ));
                    }
                    self.cancelled = cancelled;
                    self.rebuild_timeline();
                    if self.automatic_evidence {
                        self.export = Some(self.report());
                        self.export_bound = true;
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.issue = Some("WORKER_ERROR".into());
                    self.rx = None;
                    self.batch = None;
                    self.completed = true;
                    self.rebuild_timeline();
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
    }

    pub(crate) fn open_center_analyzer(&mut self) {
        self.open = true;
        if self.page != Page::Analyzer {
            self.back_stack.push(self.page);
            self.page = Page::Analyzer;
        }
    }

    pub(crate) fn sync_installer(
        &mut self,
        running: bool,
        failed: bool,
        percent: Option<u8>,
        notice: Option<String>,
    ) {
        self.install_running = running;
        self.installer_failed = failed;
        self.installer_percent = percent;
        self.install_notice = notice;
    }

    pub(crate) fn check_analyzer(&mut self, ctx: &egui::Context, path: Option<PathBuf>) {
        if self.busy() || self.install_running {
            return;
        }
        self.analyzer_issue = Some("CDB · …".into());
        self.start(ctx, move |tx, ui| {
            let outcome = path
                .as_deref()
                .map_or_else(analyzer::reprobe, analyzer::select_manual);
            let rejected =
                path.is_some() && !matches!(outcome, analyzer::AnalyzerCheck::Ready { .. });
            let issue = match &outcome {
                analyzer::AnalyzerCheck::Unavailable(reason) if rejected => Some(reason.clone()),
                _ => None,
            };
            emit(
                &tx,
                &ui,
                Msg::Analyzer {
                    outcome,
                    path,
                    issue,
                },
            );
        });
    }

    fn start_local_debugger(&mut self, ctx: &egui::Context, path: PathBuf) {
        if self.busy() || self.install_running || cfg!(test) {
            return;
        }
        self.analyzer_issue = Some("Microsoft.WinDbg · MSIX…".into());
        self.start(ctx, move |tx, ui| {
            let issue = analyzer::install_package(&path).err();
            let outcome = analyzer::reprobe();
            emit(
                &tx,
                &ui,
                Msg::Analyzer {
                    outcome,
                    path: None,
                    issue,
                },
            );
        });
    }

    fn start(
        &mut self,
        ctx: &egui::Context,
        task: impl FnOnce(Sender<Msg>, egui::Context) + Send + 'static,
    ) {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        self.rx = Some(rx);
        std::thread::spawn(move || task(tx, ctx));
    }

    pub fn discover(
        &mut self,
        ctx: &egui::Context,
        current: Option<Inventory>,
        since: Option<i64>,
    ) {
        if self.busy() {
            return;
        }
        let tracked = self
            .rows
            .iter()
            .map(|row| row.dump.path.clone())
            .collect::<Vec<_>>();
        self.start(ctx, move |tx, ui| {
            let mut catalog = discover(current, since);
            let present: BTreeSet<_> = catalog
                .rows
                .iter()
                .map(|r| timeline::normalized_path(&r.dump.path))
                .collect();
            catalog.availability = tracked
                .into_iter()
                .filter_map(|path| {
                    let key = timeline::normalized_path(&path);
                    (!present.contains(&key)).then(|| (key, FileState::read(Path::new(&path))))
                })
                .collect();
            emit(&tx, &ui, Msg::Catalog(Box::new(catalog)));
        });
    }

    fn import(&mut self, path: &Path) -> Result<(), String> {
        validate_dump_path(path).map_err(|e| e.to_string())?;
        let path = path.canonicalize().map_err(|e| e.to_string())?;
        let absolute = path.to_string_lossy().into_owned();
        if let Some(index) = self
            .rows
            .iter()
            .position(|row| row.dump.path.eq_ignore_ascii_case(&absolute))
        {
            self.checked.insert(index);
            self.selected_file = Some(index);
            return Ok(());
        }
        let info = fs::metadata(&path).map_err(|e| e.to_string())?;
        if !info.is_file()
            || !path
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("dmp") || x.eq_ignore_ascii_case("mdmp"))
        {
            return Err("Select a DMP or MDMP file".into());
        }
        let name = path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy()
            .into_owned();
        let row = Row {
            dump: DumpFile {
                path: absolute,
                name,
                size: info.len(),
                modified: system_time(info.modified().ok()),
                kind: DumpKind::Mini,
            },
            kind: Kind::Unidentified,
            local: false,
            group: Group::Unassigned,
            event: None,
            category: String::new(),
        };
        self.checked.insert(self.rows.len());
        self.selected_file = Some(self.rows.len());
        self.rows.push(row);
        self.rebuild_timeline();
        Ok(())
    }

    fn rebuild_timeline(&mut self) {
        self.related_index = timeline::related_index(&self.apps);
        self.incidents =
            timeline::from_catalog(self.inventory.as_ref(), &self.apps, &self.rows, &self.facts);
        timeline::append_file_observations(&mut self.incidents, &self.rows, &self.facts);
        self.groups = timeline::groups(&self.rows, &self.incidents, &self.facts);
    }

    fn analysis(
        &mut self,
        ctx: &egui::Context,
        selected: Vec<usize>,
        force: bool,
        symbols: PathBuf,
        audit: Option<&crate::driver_audit::AuditReport>,
    ) {
        if self.busy() || selected.is_empty() {
            return;
        }
        let symbols = self
            .tools
            .cache
            .as_ref()
            .filter(|p| tools::managed(p))
            .cloned()
            .unwrap_or(symbols);
        self.comparison = selected.clone();
        self.batch_receipt = None;
        let queue: Vec<_> = selected
            .into_iter()
            .filter_map(|i| self.rows.get(i).map(|r| (i, r.clone())))
            .collect();
        if queue.is_empty() {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let total = queue.len();
        self.batch = Some(Batch {
            cancel: Arc::clone(&cancel),
            started: Instant::now(),
            current: None,
            done: 0,
            total,
            stage: None,
            file_started: None,
            successful: 0,
            errors: 0,
            reused: 0,
        });
        self.cancelled = false;
        self.automatic_evidence = true;
        self.analysis_started = true;
        let debugger = self.debugger.clone();
        let audit = audit.cloned();
        let online = self.online_symbols;
        self.start(ctx, move |tx, ui| {
            let cdb = match debugger {
                Some(DebuggerStatus::Installed { cdb }) => cache::verified_debugger(&cdb),
                _ => None,
            };
            let input = AnalysisInput {
                debugger: cdb.as_ref(),
                symbols: &symbols,
                cancel: &cancel,
                online,
                force,
                audit: audit.as_ref(),
            };
            for (position, (index, row)) in queue.into_iter().enumerate() {
                if cancel.load(Ordering::Relaxed)
                    || !emit(
                        &tx,
                        &ui,
                        Msg::BeginFile {
                            index,
                            position,
                            total,
                        },
                    )
                {
                    break;
                }
                let line_tx = tx.clone();
                let painter = ui.clone();
                let values = input.read(&row, move |event| {
                    emit(&line_tx, &painter, Msg::Stage(event));
                });
                if !emit(&tx, &ui, Msg::Facts(index, Box::new(values))) {
                    return;
                }
            }
            emit(
                &tx,
                &ui,
                Msg::End {
                    cancelled: cancel.load(Ordering::Relaxed),
                },
            );
        });
    }

    fn report(&self) -> Vec<EvidenceFile> {
        use std::fmt::Write;
        let pair = if self.comparison_snapshot.len() == 2 {
            &self.comparison_snapshot
        } else {
            &self.comparison
        };
        let selected: Vec<_> = pair
            .iter()
            .filter_map(|&i| {
                let row = self.rows.get(i)?;
                let facts = self.facts.get(&i)?;
                Some(Compared {
                    id: i + 1,
                    name: row.dump.name.clone(),
                    source: if row.local {
                        "This Windows installation".into()
                    } else {
                        "Imported; origin unverified".into()
                    },
                    kind: row.kind,
                    group: row.group,
                    facts,
                })
            })
            .collect();
        let hypothesis = timeline::assess(
            &self.incidents.iter().collect::<Vec<_>>(),
            &self.apps,
            &self.facts,
        );
        let successful = self
            .facts
            .values()
            .filter(|f| f.status == "COMPLETED")
            .count();
        let basic = self.facts.values().filter(|f| f.header.is_some()).count();
        let pending = self.rows.len().saturating_sub(self.facts.len());
        let covered = self.inventory.is_some()
            && self.issue.is_none()
            && self.apps.state == "COLLECTED"
            && self.apps.system_state == "COLLECTED"
            && !self
                .apps
                .auxiliary_state
                .values()
                .any(|s| s.starts_with("UNAVAILABLE") || s.starts_with("PARTIAL"))
            && self.apps.wer_coverage != "PARTIAL";
        let coverage = if self.cancelled
            || !covered
            || pending > 0
            || successful < self.rows.len()
            || !self.unverified_attempts.is_empty()
            || self
                .facts
                .values()
                .any(|f| f.conflict.is_some() || f.symbols.is_some_and(|s| s != "OK"))
        {
            "PARTIAL"
        } else if self.rows.is_empty() {
            "INVENTORY_ONLY"
        } else {
            "COMPLETE"
        };
        let index: Vec<_> = self.rows.iter().enumerate().map(|(i,row)| {
            serde_json::json!({
                "artifact_id":i+1, "file":row.dump.name, "origin_kind":row.kind,
                "bytes":row.dump.size,"file_modified":time::Stamp::new(&row.dump.modified,"File modification (approximation)"),
                "local_origin":row.local,"group":row.group,"binary_included":false,
                "file_state":self.row_state(i),
                "binary_exclusion":"Original DMP retained locally",
                "facts":self.facts.get(&i),
                "current_identity_unverified":self.unverified_attempts.contains(&i)
            })
        }).collect();
        let mut ambient_links = BTreeMap::new();
        let mut rule_index = BTreeMap::new();
        let mut event_rules = BTreeMap::new();
        for event in &self.incidents {
            let near = timeline::related(event, &self.apps, &self.related_index);
            if !near.is_empty() {
                ambient_links.insert(&event.id, near);
            }
            let matches = rules::matched(event, &self.facts);
            if matches.is_empty() {
                continue;
            }
            for rule in &matches {
                rule_index.insert(rule.id.as_str(), *rule);
            }
            event_rules.insert(
                &event.id,
                matches
                    .into_iter()
                    .map(|rule| rule.id.as_str())
                    .collect::<Vec<_>>(),
            );
        }
        let mut events = self.incidents.clone();
        for event in &mut events {
            for ix in &mut event.artifacts {
                *ix += 1;
            }
        }
        let refs: Vec<_> = events.iter().collect();
        let recurring = timeline::repeats(&refs);
        let comparison = self
            .checkpoints
            .get(self.checkpoint)
            .map(|marker| checkpoints::compare(marker, &self.incidents, &self.apps));
        let confirmed = events
            .iter()
            .filter(|item| item.independently_identified())
            .count();
        let record_count: usize = events.iter().map(|item| item.evidence.len()).sum();
        let counts = events
            .iter()
            .fold(BTreeMap::<Kind, usize>::new(), |mut result, event| {
                *result.entry(event.kind).or_default() += 1;
                result
            });
        let timed: Vec<_> = events
            .iter()
            .filter_map(timeline::CrashIncident::epoch)
            .collect();
        let unique: BTreeSet<_> = self
            .facts
            .values()
            .filter_map(|f| f.content_hash.as_ref())
            .collect();
        let ambient: Vec<_> = self
            .apps
            .events
            .iter()
            .filter(|e| timeline::event_kind(e).is_none())
            .collect();
        let mut keys = serde_json::json!({
            "schema":REPORT_SCHEMA,"producer":crate::APP_VERSION,"rules":rules::database().version,
            "correlation_rules":timeline::RULES_VERSION,"event_rules":event_rules,"rule_definitions":rule_index,
            "repair_markers":self.checkpoints,"nearby_observations":ambient_links,
            "coverage":coverage,"files":index.len(),"confirmed_incidents":confirmed,"source_records":record_count,"observation_groups":events.len(),"counts":counts,
            "overview_counters":self.counters(),
            "analyzer": self.analyzer_check().map(analyzer::AnalyzerCheck::summary),
            "last_successful_analysis":self.last_successful_analysis,
            "last_batch":self.batch_receipt,"debugger_completed":successful,"header_read":basic,"files_not_processed":pending,"cancelled":self.cancelled,
            "unique_content_when_hashed":unique.len(),
            "observation_start":self.apps.observed_from,"observation_end":self.apps.observed_to,
            "first_occurrence":timed.iter().min(),"last_occurrence":timed.iter().max(),
            "source_status":self.apps.auxiliary_state,"system_status":self.apps.system_state,
            "application_status":self.apps.state,"wer_status":self.apps.wer_coverage,
            "log_cleared_at":self.apps.log_cleared_at,
            "diagnosis":hypothesis,
            "conclusion":hypothesis.topic.name(true),
            "recommendation":hypothesis.topic.next(true),
            "artifact_registry":index,"incident_registry":events,"recurrence":recurring,
            "control_comparison":comparison,"associated_events":ambient,
            "binary_policy":"DMP originals excluded, raw debugger transcripts retained in the local user profile",
        });
        keys["crash_readiness"] = self.tools.readiness.as_ref().map(safe_readiness).into();
        keys["update_checked"] = self.tools.checked.clone().into();
        keys["windbg_latest"] = self.tools.latest.clone().into();
        keys["symbols"] = self.tools.symbol_result().into();
        let overview_counters = self.counters();
        let matches = repeats(&selected);
        let comparisons = serde_json::json!({
            "format":"windiag.bsod_comparison/1","producer":crate::APP_VERSION,
            "compared_dumps":selected,"repeats":matches,"note":"File signatures are observations; incident counts are in IntelliBSOD.json"
        });

        let show_count = |n: Option<usize>| n.map_or_else(|| "—".into(), |n| n.to_string());
        let card_counts = format!(
            "Сводка B6 · Файлы дампов {} · Подтверждённые BSOD {} · Сбои приложений {} · Зависания приложений {} · Неожиданные выключения {} · Записи сводки {}\n",
            show_count(overview_counters.dump_files),
            show_count(overview_counters.confirmed_bsods),
            show_count(overview_counters.application_crashes),
            show_count(overview_counters.application_hangs),
            show_count(overview_counters.unexpected_shutdowns),
            show_count(overview_counters.summary_records),
        );
        let card_scope = format!(
            "Период сводки B6: {} → {} · покрытие {}
",
            time::shown(&overview_counters.observed_from, true),
            time::shown(&overview_counters.observed_to, true),
            if overview_counters.partial {
                "PARTIAL"
            } else {
                "COMPLETE"
            }
        );
        let mut summary = format!(
            "WinDiag {} · IntelliBSOD 3.0\nПокрытие: {coverage}\nФайлы: {}\nПодтверждённые инциденты: {confirmed}\nЗаписи источников: {record_count}\nCDB завершил: {successful}\nПрочитаны заголовки: {basic}\nНе обработано: {pending}\nПокрытие журналов: {} → {}\n{} · {}\n{}\n",
            crate::APP_VERSION,
            index.len(),
            time::shown(&self.apps.observed_from, true),
            time::shown(&self.apps.observed_to, true),
            hypothesis.topic.name(true),
            hypothesis.confidence,
            hypothesis.topic.next(true)
        );
        summary.push_str(&card_counts);
        summary.push_str(&card_scope);
        for occurrence in &events {
            let _ = writeln!(
                summary,
                "{} · {} · {:?} · {}",
                occurrence.id,
                occurrence.kind.description(true),
                occurrence.artifacts,
                occurrence.association
            );
        }
        for item in &recurring {
            let _ = writeln!(
                summary,
                "Повтор · {:?} · {} из {}",
                item.signature,
                item.incidents.len(),
                item.eligible
            );
        }
        let report = protected_evidence;
        let as_json =
            |item: &serde_json::Value| serde_json::to_string_pretty(item).unwrap_or_default();
        let mut files = vec![
            report("IntelliBSOD.json", as_json(&keys), true),
            report(
                "BSOD_Index.json",
                serde_json::to_string_pretty(&index).unwrap_or_default(),
                true,
            ),
            report("BSOD_Analysis.txt", summary, false),
            report(
                "Application_Hangs.txt",
                applications_text(&self.apps),
                false,
            ),
        ];
        if selected.len() == 2 {
            files.push(report("BSOD_Comparison.json", as_json(&comparisons), true));
            files.push(report(
                "BSOD_Comparison.html",
                comparison_html(&selected, &matches),
                false,
            ));
        }
        files
    }

    pub fn take_analysis_started(&mut self) -> bool {
        std::mem::take(&mut self.analysis_started)
    }

    pub fn take_evidence(&mut self) -> Option<(bool, Vec<EvidenceFile>)> {
        self.export
            .take()
            .map(|files| (std::mem::take(&mut self.export_bound), files))
    }
}

fn safe_readiness(v: &serde_json::Value) -> serde_json::Value {
    let mut out = serde_json::json!({});
    for key in [
        "type",
        "filter",
        "assessment",
        "accessible",
        "free_mib",
        "ram_mib",
        "managed",
        "failures",
        "pending",
        "verified_at",
        "auto",
        "keep",
        "overwrite",
        "dedicated_mib",
    ] {
        out[key] = v[key].clone();
    }
    out["system_pagefile_mib"] = v["pagefiles"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .filter(|p| p["system"] == true)
                .filter_map(|p| p["size"].as_u64())
                .max()
        })
        .into();
    out
}

#[cfg(not(test))]
pub(crate) fn readiness_evidence() -> EvidenceFile {
    let analyzer = analyzer::probe().summary();
    let readiness = recording::read(0, "")
        .map(|v| safe_readiness(&v))
        .unwrap_or_else(|_| serde_json::json!({"assessment":"UNKNOWN"}));
    protected_evidence(
        "WinDbg_Readiness.json",
        serde_json::json!({"analyzer":analyzer,"crash_readiness":readiness}).to_string(),
        true,
    )
}

pub(crate) fn protected_evidence(name: &str, text: String, json: bool) -> EvidenceFile {
    static ABSOLUTE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    fn scrub_paths(text: &str) -> String {
        let paths = ABSOLUTE.get_or_init(|| {
            regex::Regex::new(r#"(?i)(?:[a-z]:[\\/]|\\{2}|\\device\\)[^\r\n<>"'|\])}]*"#).unwrap()
        });
        paths.replace_all(text, "[local path]").into_owned()
    }
    fn scrub(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(text) => *text = scrub_paths(text),
            serde_json::Value::Array(items) => items.iter_mut().for_each(scrub),
            serde_json::Value::Object(items) => items.values_mut().for_each(scrub),
            _ => {}
        }
    }
    let protected = if json {
        serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|mut value| {
                scrub(&mut value);
                serde_json::to_string_pretty(&value).ok()
            })
    } else {
        Some(scrub_paths(&text))
    };
    let seeds = [
        std::env::var("COMPUTERNAME").unwrap_or_default(),
        std::env::var("USERNAME").unwrap_or_default(),
    ];
    let masked = protected.and_then(|safe| {
        crate::ai_export::report_mask(&safe, &seeds, json, "b6-local")
            .ok()
            .map(|(masked, _)| masked)
    });
    let verified =
        masked.filter(|text| !json || serde_json::from_str::<serde_json::Value>(text).is_ok());
    let controlled = verified.unwrap_or_else(|| {
        if json {
            "{\"coverage\":\"PARTIAL\",\"status\":\"EXPORT_MASK_FAILED\"}".into()
        } else {
            "PARTIAL: OUTPUT MASK FAILED".into()
        }
    });
    EvidenceFile::new(name, controlled.into_bytes())
}

fn emit(tx: &Sender<Msg>, ui: &egui::Context, message: Msg) -> bool {
    let sent = tx.send(message).is_ok();
    if sent {
        ui.request_repaint_of(egui::ViewportId::ROOT);
    }
    sent
}

fn system_time(time: Option<SystemTime>) -> String {
    time.and_then(|v| v.duration_since(UNIX_EPOCH).ok())
        .map(|v| format!("unix-ms:{}", v.as_millis()))
        .unwrap_or_default()
}

fn discover(current: Option<Inventory>, since: Option<i64>) -> Catalog {
    let inventory = current
        .map(Ok)
        .unwrap_or_else(|| crash::collect_inventory_since(PS, since));
    let (mut rows, mut problem, inventory) = match inventory {
        Ok(inv) => {
            let mut rows: Vec<_> = inv
                .dumps
                .iter()
                .cloned()
                .map(|dump| {
                    let event = timeline::explicit_event(&inv, &dump.path);
                    Row {
                        dump,
                        kind: Kind::Kernel,
                        local: true,
                        category: String::new(),
                        group: Group::Unassigned,
                        event,
                    }
                })
                .collect();
            rows.extend(
                inv.live_kernel_reports
                    .iter()
                    .filter(|r| !r.path.is_empty())
                    .map(|report| Row {
                        dump: DumpFile {
                            path: report.path.clone(),
                            name: report.name.clone(),
                            size: report.size,
                            modified: report.time.clone(),
                            kind: DumpKind::Mini,
                        },
                        kind: Kind::LiveKernel,
                        local: true,
                        group: Group::Unassigned,
                        event: None,
                        category: report.kind(),
                    }),
            );
            let problem = (!inv.notes.is_empty()).then(|| inv.notes.join("\n"));
            (rows, problem, Some(inv))
        }
        Err(error) => (vec![], Some(error), None),
    };
    let mut apps = application_events(since);
    let analyzer = analyzer::probe();
    let core_coverage = match &inventory {
        Some(inv) if inv.notes.is_empty() => "COLLECTED",
        Some(_) => "PARTIAL",
        None => "UNAVAILABLE",
    };
    apps.auxiliary_state
        .insert("Shutdown and BugCheck".into(), core_coverage.into());
    apps.auxiliary_state
        .insert("Live kernel reports".into(), core_coverage.into());
    let fallback = crate::maintenance::active_local_appdata().map(|p| p.join("CrashDumps"));
    let mut directories: Vec<PathBuf> = apps.local_dump_folders.iter().map(PathBuf::from).collect();
    directories.extend(fallback);
    let mut seen_dirs = BTreeSet::new();
    for folder in directories {
        if !seen_dirs.insert(timeline::normalized_path(&folder.to_string_lossy())) {
            continue;
        }
        let before = rows.len();
        let (state, error) = match add_app_dumps(&folder, &mut rows) {
            Ok(()) if rows.len() == before => ("EMPTY", String::new()),
            Ok(()) => ("COLLECTED", String::new()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (
                "ABSENT",
                e.raw_os_error().map_or_else(String::new, |x| x.to_string()),
            ),
            Err(e) if rows.len() > before => ("PARTIAL", e.to_string()),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                ("ACCESS_DENIED", e.to_string())
            }
            Err(e) => ("UNAVAILABLE", e.to_string()),
        };
        if matches!(state, "PARTIAL" | "UNAVAILABLE" | "ACCESS_DENIED") {
            problem
                .get_or_insert_with(String::new)
                .push_str(&format!("\nCrashDumps: {state}"));
        }
        apps.source_folders.push(FolderProbe {
            path: folder,
            state,
            count: (matches!(state, "EMPTY" | "COLLECTED" | "PARTIAL"))
                .then_some(rows.len() - before),
            error,
        });
    }
    let app_state = if apps
        .source_folders
        .iter()
        .any(|p| matches!(p.state, "PARTIAL" | "UNAVAILABLE" | "ACCESS_DENIED"))
    {
        "PARTIAL"
    } else if apps.source_folders.is_empty() {
        "NOT_CHECKED"
    } else {
        "COLLECTED"
    };
    apps.auxiliary_state
        .insert("Local CrashDumps".into(), app_state.into());
    let mut seen = BTreeSet::new();
    rows.retain(|row| seen.insert(timeline::normalized_path(&row.dump.path)));
    Catalog {
        availability: BTreeMap::new(),
        rows,
        analyzer,
        apps,
        inventory,
        checkpoints: checkpoints::history(),
        problem,
    }
}

fn add_app_dumps(dir: &Path, rows: &mut Vec<Row>) -> io::Result<()> {
    wer::plain_directory(dir)?;
    let mut first_error = None;
    for entry in fs::read_dir(dir)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                first_error.get_or_insert(error);
                continue;
            }
        };
        let path = entry.path();
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("dmp") || s.eq_ignore_ascii_case("mdmp"))
        {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) => {
                first_error.get_or_insert(error);
                continue;
            }
        };
        if !meta.is_file() || meta.file_attributes() & 0x400 != 0 {
            continue;
        }
        rows.push(Row {
            dump: DumpFile {
                path: path.to_string_lossy().into_owned(),
                name: entry.file_name().to_string_lossy().into_owned(),
                size: meta.len(),
                modified: system_time(meta.modified().ok()),
                kind: DumpKind::Mini,
            },
            kind: Kind::ApplicationCrash,
            local: true,
            group: Group::Unassigned,
            event: None,
            category: String::new(),
        });
    }
    first_error.map_or(Ok(()), Err)
}

struct AnalysisInput<'a> {
    debugger: Option<&'a cache::Debugger>,
    symbols: &'a Path,
    cancel: &'a AtomicBool,
    online: bool,
    force: bool,
    audit: Option<&'a crate::driver_audit::AuditReport>,
}

struct CancelRead<'a> {
    file: &'a File,
    stop: &'a AtomicBool,
}
impl Read for CancelRead<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(io::Error::other("CANCELLED"));
        }
        self.file.read(buffer)
    }
}

impl AnalysisInput<'_> {
    fn read(&self, row: &Row, stage: impl Fn(crash::AnalysisStage) + Send + 'static) -> Facts {
        let mut fallback = event_facts(row);
        let open = || {
            let path = Path::new(&row.dump.path);
            wer::plain_directory(
                path.parent()
                    .ok_or_else(|| io::Error::other("unknown dump folder"))?,
            )?;
            let file = OpenOptions::new()
                .read(true)
                .share_mode(1)
                .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?;
            let info = file.metadata()?;
            if !info.is_file() || info.file_attributes() & 0x400 != 0 {
                return Err(io::Error::other("not a regular local dump file"));
            }
            Ok((file, info))
        };
        let (mut guard, info) = match open() {
            Ok(value) => value,
            Err(e) => {
                return Facts {
                    status: "OPEN_FAILED",
                    file_state: Some(FileState::from_error(&e)),
                    failure: Some(e.to_string()),
                    ..fallback
                };
            }
        };
        let hdr = match header::read(&mut guard, info.len()) {
            Ok(hdr) => hdr,
            Err(e) => {
                return Facts {
                    status: "DAMAGED_OR_UNSUPPORTED",
                    failure: Some(e.to_string()),
                    ..fallback
                };
            }
        };
        stage(crash::AnalysisStage::PrepareDump);
        let hash = match std::io::Seek::rewind(&mut guard).and_then(|_| {
            crate::content_hash::sha256(CancelRead {
                file: &guard,
                stop: self.cancel,
            })
        }) {
            Ok(hash) => hash,
            Err(error) => {
                return Facts {
                    status: if self.cancel.load(Ordering::Relaxed) {
                        "CANCELLED"
                    } else {
                        "READ_FAILED"
                    },
                    failure: Some(error.to_string()),
                    ..fallback
                };
            }
        };
        fallback.content_hash = Some(hash.clone());
        if let Some(recorded) = hdr.recorded_unix {
            let raw = format!("unix:{recorded}");
            let source = if row.kind == Kind::Kernel && !hdr.user_mode() {
                "Crash time"
            } else {
                "Dump header"
            };
            fallback.clocks.insert(0, time::Stamp::new(&raw, source));
            fallback.date = Some(raw);
            fallback.date_source = Some(source);
        }
        if let Some(code) = hdr.bugcheck {
            let params: Vec<_> = hdr
                .parameters
                .unwrap_or_default()
                .iter()
                .map(|v| format!("0x{v:X}"))
                .collect();
            if row.event.as_ref().is_some_and(|e| {
                e.code != code
                    || !e
                        .params
                        .iter()
                        .zip(hdr.parameters.unwrap_or_default())
                        .all(|(a, b)| *a == b)
            }) {
                fallback.conflict = Some("DUMP_HEADER_AND_EVENT_DISAGREE");
            }
            fallback.bugcheck = Some(format!("0x{code:08X}"));
            fallback.bugcheck_source = Some("Kernel dump header");
            fallback.bugcheck_parameters = params;
        }
        if hdr.user_mode() && hdr.exception == Some(stowed::CODE) {
            fallback.stowed = Some(stowed::read(
                &mut guard,
                info.len(),
                hdr.machine,
                self.cancel,
            ));
        }
        fallback.exception = hdr.exception.map(|c| format!("0x{c:08X}"));
        fallback.build = hdr.os_build.map(|n| n.to_string());
        fallback.uptime = hdr.uptime_100ns.map(|n| format!("{} s", n / 10_000_000));
        fallback.header = Some(hdr.format);
        fallback.header_facts = Some(hdr);
        let Some(debugger) = self.debugger else {
            return Facts {
                status: "DEBUGGER_UNAVAILABLE",
                ..fallback
            };
        };

        let key = cache::key(&hash, debugger, self.symbols, self.online);
        if !self.force
            && let Some((transcript, path)) = key.as_deref().and_then(cache::get)
        {
            let mut analysis = DumpAnalysis::build(
                row.dump.clone(),
                row.event.clone(),
                AnalysisStatus::Completed,
                transcript.analysis,
                self.audit.filter(|_| row.local),
            );
            if let Some((module, raw)) = transcript.module {
                analysis.module_info = crash::parse_lmvm(&module, &raw);
            }
            let mut output = from_analysis(&analysis, fallback);
            output.raw_log = Some(path);
            output.cache_hit = true;
            return output;
        }
        let (status, raw) = crash::run_analysis_controlled(
            &debugger.program,
            &row.dump.path,
            self.symbols,
            Duration::from_secs(crash::ANALYSIS_TIMEOUT_SECS),
            self.cancel,
            self.online,
            move |line| {
                if let Some(stage_id) = crash::stage_of_cdb_line(line) {
                    stage(stage_id);
                }
            },
        );
        let audit = self.audit.filter(|_| row.local);
        let mut analysis =
            DumpAnalysis::build(row.dump.clone(), row.event.clone(), status, raw, audit);
        if let Some(module) = analysis.third_party_module()
            && !self.cancel.load(Ordering::Relaxed)
        {
            analysis.module_info = crash::run_lmvm_controlled(
                &debugger.program,
                &row.dump.path,
                self.symbols,
                &module,
                Duration::from_secs(60),
                self.cancel,
                self.online,
            );
        }
        let mut output = from_analysis(&analysis, fallback);
        let transcript = cache::Transcript {
            analysis: analysis.raw_output,
            module: analysis.module_info.map(|m| (m.module, m.raw)),
        };
        if !transcript.analysis.is_empty() {
            let completed_key = (output.status == "COMPLETED"
                && !self.cancel.load(Ordering::Relaxed)
                && output.conflict.is_none()
                && output.symbols == Some("OK"))
            .then(|| cache::key(&hash, debugger, self.symbols, self.online))
            .flatten();
            match cache::store(completed_key.as_deref(), &transcript) {
                Ok(path) => output.raw_log = Some(path),
                Err(error) => {
                    let note = format!("Transcript: {error}");
                    if let Some(failure) = &mut output.failure {
                        failure.push_str(&format!("; {note}"));
                    } else {
                        output.failure = Some(note);
                    }
                }
            }
        }
        output
    }
}

fn event_facts(row: &Row) -> Facts {
    let mut facts = Facts {
        modified_utc: row.dump.modified.clone(),
        clocks: vec![time::Stamp::new(
            &row.dump.modified,
            "File modification (approximation)",
        )],
        status: "NOT_ANALYZED",
        ..Default::default()
    };
    if let Some(event) = &row.event {
        facts.bugcheck = Some(format!("0x{:08X}", event.code));
        facts.bugcheck_source = Some("Correlated Windows event");
        if !event.time.is_empty() {
            facts.date = Some(event.time.clone());
            facts.date_source = Some("Windows event time");
            facts
                .clocks
                .push(time::Stamp::new(&event.time, "Event record"));
        }
        facts.bugcheck_parameters = event.params.iter().map(|v| format!("0x{v:X}")).collect();
    }
    facts
}

fn from_analysis(a: &DumpAnalysis, mut base: Facts) -> Facts {
    let field = |key: &str| {
        a.raw_output.lines().find_map(|line| {
            bounded(
                line.trim_start()
                    .strip_prefix(key)?
                    .trim_start_matches([' ', ':', '=']),
            )
        })
    };
    let parsed = &a.parsed;
    if let Some(raw) = field("Debug session time") {
        base.clocks
            .push(time::Stamp::new(&raw, "Debugger session time"));
        if base.date.is_none() {
            base.date = Some(raw);
            base.date_source = Some("Debugger session time");
        }
    }
    base.clocks.push(time::Stamp::new(
        &system_time(Some(SystemTime::now())),
        "Analysis time",
    ));
    base.debugger_dump_format = a.raw_output.lines().find_map(|line| {
        let line = line.trim();
        [
            "Mini Kernel Dump File",
            "Kernel Memory Dump",
            "Kernel Bitmap Dump File",
            "Kernel Dump File",
            "Complete Memory Dump",
            "Full Memory Dump",
            "Active Memory Dump",
            "Active Dump File",
            "User Mini Dump File",
            "User Dump File",
            "Live Kernel Dump",
        ]
        .into_iter()
        .find(|prefix| line.starts_with(prefix))
        .map(str::to_owned)
    });
    base.windows = field("OS_VERSION")
        .or_else(|| field("Windows 10 Kernel Version"))
        .or_else(|| field("Windows 11 Kernel Version"));
    base.build = field("OSBUILD").or(base.build);
    base.version = a
        .module_info
        .as_ref()
        .and_then(|m| bounded(&m.file_version))
        .or_else(|| field("IMAGE_VERSION"));

    base.module_timestamp = a.module_info.as_ref().and_then(|m| bounded(&m.timestamp));
    base.verified_vendor = a.module_info.as_ref().and_then(|m| bounded(&m.company));
    base.module = parsed
        .module_name
        .clone()
        .or_else(|| field("FAULTING_MODULE"));
    base.image = parsed.image_name.clone();
    base.process = parsed.process_name.clone();
    base.exception = field("EXCEPTION_CODE")
        .or_else(|| field("ExceptionCode"))
        .or(base.exception);
    base.symbol_name = parsed.symbol_name.clone();
    base.uptime = field("System Uptime").or(base.uptime);
    base.bugcheck_name = parsed.bugcheck_name.clone();
    base.bucket = parsed.failure_bucket_id.clone();
    if let Some(code) = parsed.bugcheck_code {
        let debugger = format!("0x{code:08X}");
        if base
            .bugcheck
            .as_ref()
            .is_some_and(|other| other != &debugger)
        {
            base.conflict = Some("DUMP_HEADER_OR_EVENT_AND_CDB_DISAGREE");
        } else {
            base.bugcheck = Some(debugger);
            base.bugcheck_source = Some("CDB");
        }
    }
    for i in 0..4 {
        if let Some(value) = a.bugcheck_argument(i) {
            base.bugcheck_parameters
                .resize(base.bugcheck_parameters.len().max(i + 1), String::new());
            base.bugcheck_parameters[i] = format!("0x{value:X}");
        }
    }
    base.stack = parsed.stack_text.clone();
    base.subsystem = field("Failure.Name");
    base.hardware = ["BIOS.Version", "System.Manufacturer", "System.ProductName"]
        .into_iter()
        .filter_map(|name| field(name).map(|value| format!("{name} = {value}")))
        .collect();
    let evidence_lines = |prefix: &str| {
        a.raw_output
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with(prefix))
            .map(str::to_owned)
            .collect()
    };
    base.hypervisor = evidence_lines("Hypervisor.");
    base.blackbox = evidence_lines("BLACKBOX");
    base.whea = evidence_lines("WHEA");
    base.memory_corruption = parsed.memory_corruption();
    let symbols = parsed.symbol_status().code();
    base.symbols = Some(
        if a.status == AnalysisStatus::Completed && parsed.stack_text.is_empty() && symbols == "OK"
        {
            "UNVERIFIED"
        } else {
            symbols
        },
    );
    base.status = a.status.code();
    base.quality = Some(
        if base.symbols == Some("UNVERIFIED") || base.conflict.is_some() {
            "INSUFFICIENT_DATA"
        } else {
            a.confidence.code()
        },
    );
    if let AnalysisStatus::Failed(error) = &a.status {
        base.failure = Some(error.clone());
    }
    let occurrence = base
        .clocks
        .iter()
        .find(|stamp| stamp.source == "Crash time")
        .and_then(|stamp| stamp.unix_seconds);
    base.linked = a
        .linked
        .iter()
        .map(|item| DriverLink {
            source: "DriverAudit 2.0".into(),
            id: item
                .event_id
                .map_or_else(|| format!("{:?}", item.kind), |id| format!("{id}")),
            time: item.last_seen.clone(),
            verified_near_crash: occurrence
                .zip(time::unix(&item.last_seen))
                .is_some_and(|(a, b)| (a - b).abs() <= 120),
        })
        .collect();
    base
}

fn bounded(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| {
        trimmed
            .chars()
            .filter(|ch| !ch.is_control())
            .take(280)
            .collect()
    })
}

fn repeats(rows: &[Compared<'_>]) -> Vec<Repeat> {
    let mut groups = BTreeMap::<(&str, String, bool), BTreeSet<usize>>::new();
    let mut add = |field, key: &str, row: &Compared<'_>| {
        if !key.trim().is_empty() {
            groups
                .entry((
                    field,
                    key.to_ascii_lowercase(),
                    row.source == "This Windows installation",
                ))
                .or_default()
                .insert(row.id);
        }
    };
    for row in rows {
        let facts = row.facts;
        for (tag, value) in [
            ("BugCheck", &facts.bugcheck),
            ("Failure Bucket", &facts.bucket),
            ("Subsystem", &facts.subsystem),
        ] {
            if let Some(value) = value {
                add(tag, value, row);
            }
        }
        if let Some(module) = &facts.module {
            let stem = crash::module_stem(module);
            if !crash::is_generic_module(&stem) && stem != "unknown" {
                let third_party = facts
                    .verified_vendor
                    .as_ref()
                    .is_some_and(|name| !name.to_ascii_lowercase().contains("microsoft"));
                add(
                    if third_party {
                        "Non-Microsoft module in debugger output"
                    } else {
                        "Module in debugger output"
                    },
                    &stem,
                    row,
                );
                if let Some(version) = &facts.version {
                    add("Module and version", &format!("{stem} {version}"), row);
                }
            }
        }
        for frame in &facts.stack {
            let module = frame.split_once('!').map(|(m, _)| crash::module_stem(m));
            if module.is_some_and(|m| !crash::is_generic_module(&m)) {
                add("Common stack frame", frame, row);
            }
        }
    }
    groups
        .into_iter()
        .filter_map(|((field, value, local_only), dumps)| {
            (dumps.len() >= 2).then(|| Repeat {
                field,
                value,
                dumps: dumps.into_iter().collect(),
                local_only,
            })
        })
        .take(96)
        .collect()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn comparison_html(rows: &[Compared<'_>], matches: &[Repeat]) -> String {
    use std::fmt::Write;
    let mut text = String::from(
        "<!doctype html><html lang=\"ru\"><meta charset=\"utf-8\"><title>WinDiag · Сравнение дампов</title><style>body{font:16px system-ui;margin:2em}td,th{padding:.45em;border:1px solid #aaa;text-align:left}table{border-collapse:collapse}</style><h1>Сравнение дампов</h1><table><thead><tr><th>Дамп</th><th>Источник</th><th>BugCheck</th><th>Bucket</th><th>Модуль</th><th>Символы</th><th>Статус</th></tr></thead><tbody>",
    );
    for row in rows {
        let f = row.facts;
        let _ = write!(
            text,
            "<tr id=\"dump-{}\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            row.id,
            escape(&row.name),
            escape(&row.source),
            escape(f.bugcheck.as_deref().unwrap_or("—")),
            escape(f.bucket.as_deref().unwrap_or("—")),
            escape(f.module.as_deref().unwrap_or("—")),
            escape(f.symbols.unwrap_or("—")),
            escape(f.status)
        );
    }
    text.push_str("</tbody></table><h2>Совпадения</h2><ul>");
    for m in matches {
        let _ = write!(text, "<li>{} · {} · ", escape(m.field), escape(&m.value));
        for id in &m.dumps {
            let _ = write!(text, "<a href=\"#dump-{id}\">#{id}</a> ");
        }
        text.push_str("</li>");
    }
    text.push_str("</ul><p>Совпадения описывают наблюдения. Причина сбоя требует дополнительных доказательств.</p></html>");
    text
}

const APP_EVENTS: &str = r#"
$since=(Get-Date).AddDays(-30)
$now=Get-Date
$r=[ordered]@{events=@();state='COLLECTED';system_state='COLLECTED';wer_reports=$null;wer_coverage='UNKNOWN';graphics_state='COLLECTED';observed_from='';observed_to=$now.ToString('o');log_cleared_at='';auxiliary_state=@{}}
$rows=New-Object 'System.Collections.Generic.List[object]'
function Read-Events([string]$key,[hashtable]$query) {
    $r.auxiliary_state[$key]='COLLECTED'
    try { Get-WinEvent -FilterHashtable $query -ErrorAction Stop }
    catch {
        if($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { $r.auxiliary_state[$key]='EMPTY' }
        else { $r.auxiliary_state[$key]='UNAVAILABLE:'+$_.Exception.GetType().Name }
    }
}
function Fields($event) {
    $fields=@{}
    $xml=[xml]$event.ToXml()
    foreach($item in $xml.Event.EventData.Data) {
        if($item.Name) { $fields[[string]$item.Name]=[string]$item.'#text' }
    }
    return $fields
}
function Add-Record($e,[string]$kind,$fields,[string]$name,[string]$module,[string]$error,[string]$device,[string]$raw) {
    $report = if($fields.ReportId) {[string]$fields.ReportId} elseif($fields.IntegratorReportId) {[string]$fields.IntegratorReportId} else {''}
    if($report -eq '00000000-0000-0000-0000-000000000000') {$report=''}
    $version=[string]$fields.AppVersion
    if(!$version -and $e.Id -eq 1001) {$version=[string]$fields.P2}
    $path=[string]$fields.DumpPath
    $processId=if($fields.ProcessId){[string]$fields.ProcessId}else{[string]$fields.FaultingProcessId}
    $moduleVersion=[string]$fields.ModuleVersion
    $detail=''
    if($e.LogName -eq 'Application'){
        try {
            $detail=[string]$e.Message
            if($detail.Length -gt 8192){$detail=$detail.Substring(0,8192)}
        } catch {}
    }
    if($name){$name=[IO.Path]::GetFileName($name)}
    if($module){$module=[IO.Path]::GetFileName($module)}
    $rows.Add([ordered]@{time=$e.TimeCreated.ToString('o');event_id=$e.Id;kind=$kind;application=$name;version=$version;module=$module;module_version=$moduleVersion;process_id=$processId;error=$error;source=[string]$e.ProviderName;channel=[string]$e.LogName;computer=([string]$e.MachineName).Split('.')[0];record_id=[string]$e.RecordId;report_id=$report;dump_path=$path;device=$device;raw_cper=$raw;message=$detail})
}
$limits=@()
foreach($log in @('System','Application')) {
  try{ $old=Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop
       if($old.TimeCreated){$limits+=@($old.TimeCreated)} }
  catch {
       if($log -eq 'System'){$r.system_state='PARTIAL'}else{$r.state='PARTIAL'}
  }
}
if($limits.Count -eq 2){$r.observed_from=(@($limits+@($since) | Sort-Object -Descending)[0]).ToString('o')}
foreach($event in @(Read-Events 'Application Error, Hang and WER' @{LogName='Application';Id=1000,1001,1002;StartTime=$since})){
   if (($event.Id -eq 1000 -and $event.ProviderName -ne 'Application Error') -or
       ($event.Id -eq 1001 -and $event.ProviderName -ne 'Windows Error Reporting') -or
       ($event.Id -eq 1002 -and $event.ProviderName -ne 'Application Hang')) {continue}
   try {
     $f=Fields $event; $name=[string]$f.AppName; $mod=[string]$f.ModuleName; $kind='ApplicationCrash'
     if($event.Id -eq 1002){$kind='ApplicationHang'}
     if($event.Id -eq 1001){
       $kind=[string]$f.EventName
       if($kind -notmatch '^(APPCRASH|AppHang\w*|LiveKernelEvent|BEX64|BEX)$'){continue}
       $name=[string]$f.P1
     }
     if(!$name -and $event.Id -ne 1001 -and $event.Properties.Count -gt 0){$name=[string]$event.Properties[0].Value}
     Add-Record $event $kind $f $name $mod ([string]$f.ExceptionCode) '' ''
   } catch { $r.state='PARTIAL' }
}
if($r.auxiliary_state['Application Error, Hang and WER'] -like 'UNAVAILABLE*'){$r.state='UNAVAILABLE'}
foreach($event in @(Read-Events 'Display 4101' @{LogName='System';ProviderName='Display';Id=4101;StartTime=$since})){
   $module=if($event.Properties.Count -gt 0){[string]$event.Properties[0].Value}else{''}
   Add-Record $event 'DisplayRecovered' @{} '' $module '' '' ''
}
$r.graphics_state=$r.auxiliary_state['Display 4101']
foreach($event in @(Read-Events 'WHEA / CPER' @{LogName='System';ProviderName='Microsoft-Windows-WHEA-Logger';StartTime=$since})){
   try {
     $f=Fields $event
     $raw=[string]$f.RawData
     if($raw.Length -gt 2097152){$raw='';$r.auxiliary_state['WHEA / CPER']='PARTIAL_RECORD_LIMIT'}
     Add-Record $event 'HardwareError' $f '' '' ([string]$f.ErrorType) ([string]$f.ApICID) $raw
   } catch { $r.auxiliary_state['WHEA / CPER']='PARTIAL' }
}
foreach($provider in @('disk','Ntfs','volmgr','storahci','stornvme','Microsoft-Windows-StorPort','Microsoft-Windows-Kernel-PnP','Microsoft-Windows-WindowsUpdateClient','Microsoft-Windows-MemoryDiagnostics-Results')){
   foreach($event in @(Read-Events $provider @{LogName='System';ProviderName=$provider;StartTime=$since})){
     if($provider -eq 'Microsoft-Windows-WindowsUpdateClient' -and $event.Id -notin 19,20){continue}
     if($provider -eq 'Microsoft-Windows-Kernel-PnP' -and $event.Id -ne 219){continue}
     if($provider -match '^(disk|Ntfs|volmgr|storahci|stornvme|Microsoft-Windows-StorPort)$' -and $event.Level -notin 1,2,3){continue}
     try {
       $f=Fields $event
       $kind=switch -Regex ($provider) {
         '^Ntfs$' {'Filesystem';break}
         '^volmgr$' {'DumpAvailability';break}
         '^Microsoft-Windows-Kernel-PnP$' {'DriverPnP';break}
         '^Microsoft-Windows-WindowsUpdateClient$' {'WindowsUpdate';break}
         '^Microsoft-Windows-MemoryDiagnostics-Results$' {'MemoryTest';break}
         default {'StorageHardware'}
       }
       $device=if($f.DeviceName){[string]$f.DeviceName}elseif($f.DeviceId){[string]$f.DeviceId}elseif($f.DeviceInstanceId){[string]$f.DeviceInstanceId}else{''}
       $error=if($f.ErrorCode){[string]$f.ErrorCode}elseif($f.Status){[string]$f.Status}else{''}
       Add-Record $event $kind $f '' '' $error $device ''
     } catch {$r.auxiliary_state[$provider]='PARTIAL'}
   }
}
$cleared = @(Read-Events 'Log cleared (104)' @{LogName='System';ProviderName='Microsoft-Windows-Eventlog';Id=104;StartTime=$since} | Sort-Object TimeCreated -Descending | Select-Object -First 1)
if($cleared.Count){$r.log_cleared_at=$cleared[0].TimeCreated.ToString('o')}
if($r.auxiliary_state['Log cleared (104)'] -like 'UNAVAILABLE*'){$r.system_state='PARTIAL'}
$r.local_dump_folders=@()
foreach($key in @('HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps',
                  'HKCU:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps')){
  try {
    if (!(Test-Path -LiteralPath $key -ErrorAction Stop)) { continue }
    $nodes=@(Get-Item -LiteralPath $key -ErrorAction Stop)
    $children=@(Get-ChildItem -LiteralPath $key -ErrorAction Stop | Select-Object -First 257)
    if($children.Count -gt 256){$r.auxiliary_state['LocalDumps configuration']='PARTIAL';$children=@($children|Select-Object -First 256)}
    $nodes+= $children
    foreach($node in $nodes) {
      $v=$node.GetValue('DumpFolder',$null,'DoNotExpandEnvironmentNames')
      if($v -is [string] -and $v) {
        $r.local_dump_folders += [Environment]::ExpandEnvironmentVariables($v)
      }
    }
  } catch {$r.auxiliary_state['LocalDumps configuration']='UNAVAILABLE:'+ $_.Exception.HResult}
}
$r.events=$rows.ToArray()
'WSD_APPEVENTS '+($r|ConvertTo-Json -Compress -Depth 5)
"#;

fn application_events(since: Option<i64>) -> ApplicationEvidence {
    let script = since.map(|start| {
        APP_EVENTS.replacen(
            "(Get-Date).AddDays(-30)",
            &format!("([DateTimeOffset]::FromUnixTimeSeconds({start})).LocalDateTime"),
            1,
        )
    });
    let mut evidence = match crate::ps_exec::run_powershell(
        PS,
        script.as_deref().unwrap_or(APP_EVENTS),
        Duration::from_secs(45),
    )
    .ok()
    .and_then(|text| {
        crate::ps_exec::marked_line(&text, "WSD_APPEVENTS ")
            .and_then(|row| serde_json::from_str::<ApplicationEvidence>(row).ok())
    }) {
        Some(evidence) => evidence,
        None => ApplicationEvidence {
            state: "UNAVAILABLE".into(),
            graphics_state: "UNAVAILABLE".into(),
            ..Default::default()
        },
    };
    let wer = wer::collect();
    for report in &wer.details {
        if let (Some(when), Some(id)) = (&report.time, &report.report_id) {
            evidence.events.push(AppEvent {
                time: when.clone(),
                kind: report.event.clone(),
                application: report.application.clone().unwrap_or_default(),
                version: report.version.clone().unwrap_or_default(),
                module: report.module.clone().unwrap_or_default(),
                error: report.exception.clone().unwrap_or_default(),
                source: "WER Report.wer".into(),
                channel: report.store.into(),
                computer: std::env::var("COMPUTERNAME").unwrap_or_default(),
                report_id: id.clone(),
                dump_path: report.dump_path.clone().unwrap_or_default(),
                ..Default::default()
            });
        }
    }
    evidence.wer_reports = Some(wer.found);
    evidence.wer_coverage = wer.coverage.into();
    evidence.wer_details = wer.details;
    evidence
}

fn applications_text(evidence: &ApplicationEvidence) -> String {
    use std::fmt::Write;
    let mut result = format!(
        "Application events: {}\nDisplay events: {}\nWER: {} ({:?})\n",
        evidence.state, evidence.graphics_state, evidence.wer_coverage, evidence.wer_reports
    );
    for report in &evidence.wer_details {
        let _ = writeln!(
            result,
            "  Report.wer · {} · {} · {} {} · {} · {}",
            report.store,
            report.event,
            report.application.as_deref().unwrap_or("—"),
            report.version.as_deref().unwrap_or("—"),
            report.module.as_deref().unwrap_or("—"),
            report.exception.as_deref().unwrap_or("—"),
        );
    }
    let mut groups = BTreeMap::new();
    for event in &evidence.events {
        let key = (
            &event.application,
            &event.version,
            &event.kind,
            &event.module,
            &event.error,
        );
        let events: &mut Vec<_> = groups.entry(key).or_default();
        events.push(event);
    }
    for ((name, version, kind, module, error), events) in groups {
        let _ = writeln!(
            result,
            "{name} {version} · {kind} · {module} {error} · {} occurrence(s)",
            events.len()
        );
        for event in events {
            let _ = writeln!(result, "  {} · {}", event.time, event.event_id);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn facts(bugcheck: &str, module: &str) -> Facts {
        Facts {
            bugcheck: Some(bugcheck.into()),
            module: Some(module.into()),
            status: "COMPLETED",
            ..Default::default()
        }
    }
    #[test]
    fn counts_recurrent_bugchecks_without_blaming_windows_kernel() {
        let fixtures = [
            facts("0x1A", "ntoskrnl.exe"),
            facts("0x1A", "ntoskrnl.exe"),
            facts("0x3B", "ntoskrnl.exe"),
        ];
        let rows: Vec<_> = fixtures
            .iter()
            .enumerate()
            .map(|(i, f)| Compared {
                id: i + 1,
                name: format!("fixture{i}.dmp"),
                source: "This Windows installation".into(),
                kind: Kind::Kernel,
                group: Group::Unassigned,
                facts: f,
            })
            .collect();
        let found = repeats(&rows);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].field, found[0].dumps.as_slice()),
            ("BugCheck", &[1, 2][..])
        );
        let html = comparison_html(&rows, &found);
        assert_eq!(html, comparison_html(&rows, &found));
        assert!(html.contains("href=\"#dump-2\""));
        assert_eq!(escape("<script>"), "&lt;script&gt;");
    }
    #[test]
    fn hangs_survive_when_wer_has_been_removed() {
        let evt = AppEvent {
            time: "2026-12-03T10:25:13+03:00".into(),
            event_id: 1002,
            kind: "ApplicationHang".into(),
            application: "explorer.exe".into(),
            version: "10.0.26100.9974".into(),
            ..Default::default()
        };
        let text = applications_text(&ApplicationEvidence {
            state: "COLLECTED".into(),
            wer_reports: Some(0),
            wer_coverage: "ABSENT".into(),
            events: vec![
                evt.clone(),
                AppEvent {
                    time: "2026-12-03T10:25:26+03:00".into(),
                    ..evt
                },
            ],
            ..Default::default()
        });
        assert!(text.contains("WER: ABSENT"));
        assert!(text.contains("explorer.exe 10.0.26100.9974"));
        assert!(text.contains("2 occurrence(s)"));
    }
}
