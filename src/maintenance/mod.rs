//! WinDiag Maintenance. Rule discovery and execution are isolated from the UI.
mod discover;
pub(crate) use discover::{active_local_appdata, windows as windows_root};
mod file_tools;
mod files;
pub(crate) mod hosts;
mod native;
mod rules;
mod smart;
mod startup;
mod ui;

use crate::{repair_center::Operation as CenterOp, report_package::EvidenceFile};
use discover::Host;
pub(crate) use files::Control as DiskDuplicateControl;

pub(crate) struct DiskDuplicateResult {
    pub groups: Vec<Vec<(PathBuf, u64)>>,
    pub incomplete: bool,
}

pub(crate) fn read_disk_duplicates(
    root: &Path,
    control: &DiskDuplicateControl,
) -> DiskDuplicateResult {
    if files::volume(root).is_none() {
        return DiskDuplicateResult {
            groups: Vec::new(),
            incomplete: true,
        };
    }
    let job = Job {
        rule: "repair_space_duplicates".into(),
        root: root.to_owned(),
        profile: String::new(),
        age: std::time::Duration::ZERO,
        access: Access::Preview,
        blocked_by: &[],
        exclude: vec!["$Recycle.Bin".into(), "System Volume Information".into()],
    };
    let inventory = files::scan(&[job], control, |_| {});
    let (groups, limited) = if inventory.stopped {
        (Vec::new(), true)
    } else {
        file_tools::duplicate_groups(&inventory.objects, control)
    };
    DiskDuplicateResult {
        groups: groups
            .into_iter()
            .map(|group| {
                group
                    .into_iter()
                    .map(|idx| {
                        let object = &inventory.objects[idx];
                        (object.path.clone(), object.size())
                    })
                    .collect()
            })
            .collect(),
        incomplete: limited || inventory.stopped || inventory.limited || inventory.skipped != 0,
    }
}

use files::{Access, Control, Job, Object, Outcome, Preview, Progress};
use rules::{Database, Operation, Rule};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Selection {
    selected: BTreeSet<String>,
    disabled_scopes: BTreeSet<String>,
    #[serde(default)]
    analysis_only: BTreeSet<String>,
    #[serde(default)]
    browser_profiles: BTreeMap<String, BTreeSet<String>>,
}
impl Selection {
    fn defaults(base: &Database, full: bool) -> Self {
        Self {
            selected: base
                .rules
                .iter()
                .filter(|r| r.selected_by_default || full && r.general_selection())
                .map(|rule| rule.id.clone())
                .collect(),
            disabled_scopes: BTreeSet::new(),
            analysis_only: BTreeSet::new(),
            browser_profiles: BTreeMap::new(),
        }
    }

    fn active(&self, rule: &Rule) -> bool {
        self.selected.contains(&rule.id)
            && !self.disabled_scopes.contains(&rule.category)
            && !self
                .disabled_scopes
                .contains(&format!("{}:{}", rule.category, rule.application))
    }

    fn enable_scope(&mut self, name: &str, rules: &[&Rule]) {
        self.toggle_scope(name, true);
        if rules.iter().any(|r| self.selected.contains(&r.id)) {
            return;
        }
        let recommended = rules.iter().any(|r| r.selected_by_default);
        for rule in rules
            .iter()
            .filter(|r| !recommended || r.selected_by_default)
        {
            self.selected.insert(rule.id.clone());
            if !rule.general_selection() {
                self.analysis_only.insert(rule.id.clone());
            }
        }
    }

    fn toggle_scope(&mut self, name: &str, enabled: bool) {
        if enabled {
            self.disabled_scopes.remove(name);
        } else {
            self.disabled_scopes.insert(name.to_owned());
        }
    }
}

struct FilePlan {
    jobs: Vec<Job>,
    choices: Vec<Object>,
    rules: BTreeSet<String>,
    logical: u64,
    estimate: u64,
    selected_estimate: u64,
    diagnostic: bool,
}

struct PreviewResult {
    jobs: Vec<Job>,
    data: Preview,
    sources: BTreeMap<String, usize>,
    recycle: Option<smart::RecycleObservation>,
}
struct Loaded {
    host: Host,
    smart_roots: BTreeMap<String, Vec<Job>>,
    db: Database,
    selection: Selection,
    warning: Option<String>,
    history: Vec<String>,
}
enum Event {
    Loaded(Result<Box<Loaded>, String>),
    Database(Result<Database, String>),
    Progress(Progress),
    RecyclePlan(Result<native::Plan, String>),
    Preview(PreviewResult),
    Complete(Record, Result<(), String>, Vec<String>),
}

#[derive(Clone, Serialize, Deserialize)]
struct Record {
    format: u16,
    timestamp_utc: u64,
    profile: String,
    database_version: u32,
    categories: Vec<String>,
    measures: PublicOutcome,
}
#[derive(Clone, Serialize, Deserialize)]
struct PublicOutcome {
    found_logical_bytes: u64,
    estimated_allocated_bytes: u64,
    chosen_logical_bytes: u64,
    deleted_logical_bytes: u64,
    #[serde(default)]
    planned: u64,
    removed: u64,
    skipped: u64,
    #[serde(default)]
    unattempted: u64,
    volume_free_delta_bytes: BTreeMap<String, i64>,
    errors: Vec<String>,
    interrupted: bool,
    elapsed_ms: u64,
}
impl Record {
    fn label(&self) -> String {
        format!(
            "{} · {} · {} B · {} removed · {} skipped",
            self.timestamp_utc,
            self.profile,
            self.measures.deleted_logical_bytes,
            self.measures.removed,
            self.measures.skipped
        )
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Dialog {
    Normal,
    Diagnostic,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Preset {
    Quick,
    Full,
    #[default]
    Custom,
}

#[derive(Default)]
pub struct Maintenance {
    host: Option<Host>,
    db: Option<Database>,
    busy: Option<Receiver<Event>>,
    selection: Selection,
    drive: usize,
    profile: usize,
    control: Control,
    paused: bool,
    cleaning: bool,
    preview: Option<PreviewResult>,
    scan_stats: BTreeMap<String, (usize, u64)>,
    deselected: BTreeSet<usize>,
    chosen_diagnostics: BTreeSet<usize>,
    progress: Progress,
    pending: Option<Dialog>,
    native_pending: Option<native::Plan>,
    delivery_choices: BTreeSet<String>,
    blocked: Option<String>,
    message: Option<String>,
    record: Option<Record>,
    export: Option<Vec<EvidenceFile>>,
    selected_summary: (usize, u64),
    history: Vec<String>,
    query: String,
    list_rule: Option<String>,
    list_filter: String,
    list_ids: Vec<usize>,
    preset: Preset,
    expanded: BTreeSet<String>,
    settings_open: bool,
    file_tools: file_tools::Tools,
    startup_tools: startup::Tools,
    pub(crate) hosts: hosts::Editor,
    result_open: bool,
    smart: Option<smart::State>,
    operation_started: bool,
}
impl Maintenance {
    #[cfg(test)]
    pub fn seed_fixture(&mut self) {
        let db = Database::bundled().expect("bundled rules");
        self.selection = Selection::defaults(&db, false);
        self.host = Some(Host::fixture());
        self.db = Some(db);
    }

    #[cfg(test)]
    pub fn seed_render_state(&mut self, state: &str) {
        let fixtures = || {
            vec![
                Object::screenshot_fixture(r"C:\QA\Фото\Снимок.png", 24 << 20, 1),
                Object::screenshot_fixture(r"C:\QA\Фото\Копия.png", 24 << 20, 2),
                Object::screenshot_fixture(r"C:\QA\Видео\Клип.mp4", 425 << 20, 3),
                Object::screenshot_fixture(r"C:\QA\Models\fixture.gguf", 2520 << 20, 4),
                Object::screenshot_fixture(r"C:\QA\Notes\Сводка.txt", 3 << 20, 5),
            ]
        };
        match state {
            "maintenance-browsers" => {
                self.expanded.insert("browsers".into());
                self.expanded.insert("browsers:Google Chrome".into());
                self.scan_stats
                    .insert("chrome-cache".into(), (120, 81 << 20));
                self.scan_stats.insert("chrome-gpu".into(), (31, 29 << 20));
                self.scan_stats.insert("edge-cache".into(), (53, 29 << 20));
                self.scan_stats
                    .insert("firefox-cache".into(), (22, 12 << 20));
            }
            "maintenance-expanded" => {
                self.expanded.insert("temporaries".into());
            }
            "maintenance-scan" => {
                let (sender, rx) = mpsc::channel();
                self.busy = Some(rx);
                std::mem::forget(sender);
                self.progress = Progress {
                    checked: 435,
                    found: 71,
                    bytes: 217 << 20,
                    elapsed: std::time::Duration::from_secs(3),
                    action: "windows-temp".into(),
                };
            }
            "maintenance-results" => {
                let outcome = files::Outcome {
                    removed: 17,
                    chosen_logical_bytes: 95 << 20,
                    deleted_logical_bytes: 87 << 20,
                    volume_free_delta_bytes: BTreeMap::from([("C:".into(), 81 << 20)]),
                    ..Default::default()
                };
                self.record = Some(make_record(
                    outcome,
                    100 << 20,
                    96 << 20,
                    1,
                    "fixture",
                    BTreeSet::from(["windows-temp".into()]),
                ));
                self.result_open = true;
            }
            "maintenance-duplicates" | "maintenance-space-map" => {
                self.file_tools
                    .seed_render_state(fixtures(), state == "maintenance-duplicates");
            }
            _ => {}
        }
    }

    pub fn launch(&mut self, root: PathBuf, reports: PathBuf, ctx: &egui::Context) {
        if self.host.is_some() || self.busy.is_some() || self.blocked.is_some() {
            return;
        }
        let smart = self.smart.is_some();
        self.spawn(ctx, move |tx, ui| {
            let (db, warning) = if smart {
                (Database::bundled(), None)
            } else {
                rules::active(&root)
            };
            let loaded = db.map(|db| {
                let host = Host::current(reports, root.clone(), &db.rules, smart);
                let smart_roots = if smart {
                    smart::available_roots(&host, &db)
                } else {
                    BTreeMap::new()
                };
                let selection = if smart {
                    smart::selection(&db, &smart_roots, true)
                } else {
                    load_profile(&root).unwrap_or_else(|| Selection::defaults(&db, false))
                };
                Box::new(Loaded {
                    host,
                    smart_roots,
                    db,
                    selection,
                    warning,
                    history: load_history(&root),
                })
            });
            emit(&tx, &ui, Event::Loaded(loaded));
        });
    }

    fn preview_recycle(&mut self, ctx: &egui::Context, drive: PathBuf) {
        if self.busy.is_some() {
            return;
        }
        self.message = None;
        self.progress = Progress::default();
        self.spawn(ctx, move |tx, ui| {
            emit(&tx, &ui, Event::RecyclePlan(native::prepare_recycle(drive)));
        });
    }

    fn update_database(&mut self, ctx: &egui::Context, root: PathBuf, file: Option<PathBuf>) {
        if self.busy.is_some() {
            return;
        }
        self.spawn(ctx, move |tx, ui| {
            emit(
                &tx,
                &ui,
                Event::Database(rules::install(&root, file.as_deref())),
            );
        });
    }

    fn spawn(
        &mut self,
        ui: &egui::Context,
        work: impl FnOnce(mpsc::Sender<Event>, egui::Context) + Send + 'static,
    ) {
        let (tx, rx) = mpsc::channel();
        let ctx = ui.clone();
        self.busy = Some(rx);
        std::thread::spawn(move || work(tx, ctx));
    }

    pub fn pump(&mut self) {
        self.file_tools.pump();
        self.startup_tools.pump();
        while let Some(rx) = &self.busy {
            match rx.try_recv() {
                Ok(Event::Loaded(Ok(loaded))) => {
                    self.drive = loaded
                        .host
                        .windows
                        .as_ref()
                        .and_then(|path| files::volume(path))
                        .and_then(|drive| loaded.host.volumes.iter().position(|p| *p == drive))
                        .unwrap_or(0);
                    self.host = Some(loaded.host);
                    self.db = Some(loaded.db);
                    self.selection = loaded.selection;
                    if let Some(smart) = &mut self.smart {
                        smart.roots = loaded.smart_roots;
                    }
                    self.message = loaded.warning;
                    self.history = loaded.history;
                    self.busy = None;
                }
                Ok(Event::Loaded(Err(error))) => {
                    self.blocked = Some(error);
                    self.busy = None;
                }
                Ok(Event::Database(result)) => {
                    match result {
                        Ok(database) => {
                            self.selection
                                .selected
                                .retain(|id| database.rules.iter().any(|r| &r.id == id));
                            self.db = Some(database);
                            self.invalidate();
                            self.message = None;
                        }
                        Err(reason) => {
                            self.message = Some(reason);
                        }
                    }
                    self.busy = None;
                }
                Ok(Event::Progress(progress)) => self.progress = progress,
                Ok(Event::RecyclePlan(plan)) => {
                    match plan {
                        Ok(plan) => self.native_pending = Some(plan),
                        Err(reason) => self.message = Some(reason),
                    }
                    self.busy = None;
                }
                Ok(Event::Preview(preview)) => {
                    self.scan_stats.clear();
                    for item in &preview.data.objects {
                        let value = self
                            .scan_stats
                            .entry(preview.jobs[item.job].rule.clone())
                            .or_default();
                        value.0 += 1;
                        value.1 = value.1.saturating_add(item.size());
                    }
                    self.message = if preview.data.stopped {
                        Some("CANCELLED".into())
                    } else if preview.data.skipped > 0
                        || preview.data.limited
                        || (self.smart.is_some()
                            && preview.sources.values().any(|count| *count == 0))
                    {
                        Some("PARTIAL".into())
                    } else {
                        None
                    };
                    if let Some(smart) = &mut self.smart {
                        smart.recycle = preview.recycle.clone();
                    }
                    self.preview = Some(preview);
                    self.deselected.clear();
                    self.chosen_diagnostics.clear();
                    self.refresh_summary();
                    self.refresh_list();
                    if self.smart.is_some() {
                        self.export = self.smart_scan_evidence();
                    }
                    self.busy = None;
                }
                Ok(Event::Complete(result, saved, errors)) => {
                    if let Some(smart) = &mut self.smart {
                        smart.errors = errors;
                    }
                    self.message = saved.err();
                    self.history.push(result.label());
                    if self.history.len() > 100 {
                        self.history.remove(0);
                    }
                    self.record = Some(result);
                    self.cleaning = false;
                    self.busy = None;
                    self.preview = None;
                    self.scan_stats.clear();
                    self.list_ids.clear();
                    self.selected_summary = (0, 0);
                    self.result_open = true;
                    if self.smart.is_some() {
                        self.export = Some(self.make_evidence());
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.message = Some("WORKER_ERROR".into());
                    self.cleaning = false;
                    self.busy = None;
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
    }

    pub fn mutating(&self) -> bool {
        self.cleaning || self.file_tools.cleaning
    }
    pub fn stop(&mut self) {
        self.control.stop();
    }

    pub fn take_operation_started(&mut self) -> bool {
        std::mem::take(&mut self.operation_started)
    }

    pub fn take_hosts_journal(&mut self) -> Option<String> {
        let entry = self.hosts.take_journal()?;
        self.history.push(entry.clone());
        Some(entry)
    }

    pub fn take_evidence(&mut self) -> Option<Vec<EvidenceFile>> {
        let mut result = self.export.take().unwrap_or_default();
        result.extend(self.startup_tools.take_evidence());
        (!result.is_empty()).then_some(result)
    }

    fn invalidate(&mut self) {
        self.preview = None;
        self.pending = None;
        self.scan_stats.clear();
        self.deselected.clear();
        self.chosen_diagnostics.clear();
        self.list_ids.clear();
        self.selected_summary = (0, 0);
    }

    fn scan(&mut self, ctx: &egui::Context) {
        if self.busy.is_some() {
            return;
        }
        let Some((host, db)) = self.host.as_ref().zip(self.db.as_ref()) else {
            return;
        };
        let smart = self.smart.is_some();
        let Some(disk) = host.volumes.get(self.drive).cloned() else {
            return;
        };
        let host = host.clone();
        let profile = self.profile;
        let browser_profiles = self.selection.browser_profiles.clone();
        let analysis_only = self.selection.analysis_only.clone();
        let selected: Vec<_> = db
            .rules
            .iter()
            .filter(|rule| self.selection.active(rule) && (!smart || smart::rule(rule)))
            .cloned()
            .collect();
        if selected.is_empty() {
            return;
        }
        self.invalidate();
        self.message = None;
        self.progress = Progress::default();
        self.control = Control::default();
        self.paused = false;
        let control = self.control.clone();
        if smart {
            self.operation_started = true;
        }
        self.spawn(ctx, move |tx, ui| {
            let mut jobs = vec![];
            let mut sources = BTreeMap::new();
            for rule in &selected {
                let mut found = if smart {
                    host.smart_roots(rule)
                } else {
                    host.roots(rule, host.profiles.get(profile), &disk)
                };
                if rule.category == "browsers" {
                    let scope = browser_profile_key(host.profiles.get(profile), &rule.application);
                    if let Some(selected) = browser_profiles.get(&scope) {
                        found.retain(|job| selected.contains(&job.profile));
                    }
                }
                if !smart && analysis_only.contains(&rule.id) {
                    for job in &mut found {
                        job.access = Access::Preview;
                    }
                }
                sources.insert(rule.id.clone(), found.len());
                jobs.extend(found);
            }
            let data = files::scan(&jobs, &control, |p| emit(&tx, &ui, Event::Progress(p)));
            let recycle = (smart && !data.stopped).then(|| {
                host.volumes
                    .iter()
                    .cloned()
                    .zip(host.recycle.iter().copied())
                    .collect()
            });
            emit(
                &tx,
                &ui,
                Event::Preview(PreviewResult {
                    jobs,
                    data,
                    sources,
                    recycle,
                }),
            );
        });
    }

    fn file_plan(&self, kind: Dialog) -> Option<FilePlan> {
        let preview = self.preview.as_ref()?;
        if preview.data.stopped {
            return None;
        }
        let mut choices = Vec::<Object>::new();
        let mut selected_rules = BTreeSet::new();
        for (index, item) in preview.data.objects.iter().enumerate() {
            let rule = &preview.jobs[item.job];
            let allowed = match kind {
                Dialog::Normal => {
                    item.can_clean(&preview.jobs) && !self.deselected.contains(&index)
                }
                Dialog::Diagnostic => {
                    rule.access == Access::Diagnostic && self.chosen_diagnostics.contains(&index)
                }
            };
            if allowed {
                choices.push(item.clone());
                selected_rules.insert(rule.rule.clone());
            }
        }
        if choices.is_empty() {
            return None;
        }
        Some(FilePlan {
            selected_estimate: choices
                .iter()
                .map(Object::allocated)
                .fold(0, u64::saturating_add),
            jobs: preview.jobs.clone(),
            choices,
            rules: selected_rules,
            logical: preview.data.logical,
            estimate: preview.data.estimated,
            diagnostic: kind == Dialog::Diagnostic,
        })
    }

    fn begin(&mut self, ctx: &egui::Context, kind: Dialog, profile_dir: &Path) {
        if let Some(plan) = self.file_plan(kind) {
            self.begin_file_plan(ctx, plan, profile_dir);
        }
    }

    fn begin_file_plan(&mut self, ctx: &egui::Context, plan: FilePlan, profile_dir: &Path) {
        if self.busy.is_some()
            || self.file_tools.cleaning
            || (self.smart.is_some() && plan.diagnostic)
        {
            return;
        }
        let root = profile_dir.to_path_buf();
        let db = self.db.as_ref().map_or(0, |data| data.version);
        let profile = if self.smart.is_some() {
            "smart-clean-current-user"
        } else if self.profile == 0 {
            "current-user"
        } else {
            "explicit-other-user"
        };
        self.control = Control::default();
        self.paused = false;
        self.progress = Progress::default();
        self.cleaning = true;
        self.operation_started = true;
        self.message = None;
        let control = self.control.clone();
        self.spawn(ctx, move |tx, ui| {
            let out = files::clean(
                &plan.jobs,
                &plan.choices,
                plan.diagnostic,
                &control,
                |progress| emit(&tx, &ui, Event::Progress(progress)),
            );
            let errors = out.errors.clone();
            let result = make_record(out, plan.logical, plan.estimate, db, profile, plan.rules);
            let saved = append_record(&root, &result);
            emit(&tx, &ui, Event::Complete(result, saved, errors));
        });
    }

    fn begin_native(&mut self, ctx: &egui::Context, plan: native::Plan, root: &Path) {
        if self.busy.is_some() || self.file_tools.cleaning {
            return;
        }
        let categories = BTreeSet::from([plan.rule().to_owned()]);
        let (_, bytes) = plan.totals();
        let version = self.db.as_ref().map_or(0, |db| db.version);
        let root = root.to_path_buf();
        self.cleaning = true;
        self.progress = Progress::default();
        self.control = Control::default();
        self.paused = false;
        let control = self.control.clone();
        self.spawn(ctx, move |tx, ui| {
            let out = native::run(plan, &control, |progress| {
                emit(&tx, &ui, Event::Progress(progress))
            });
            let record = make_record(out, bytes, bytes, version, "native-selected", categories);
            let saved = append_record(&root, &record);
            emit(&tx, &ui, Event::Complete(record, saved, Vec::new()));
        });
    }

    fn refresh_summary(&mut self) {
        self.selected_summary = (0, 0);
        if let Some(preview) = &self.preview {
            for (index, item) in preview.data.objects.iter().enumerate() {
                if item.can_clean(&preview.jobs) && !self.deselected.contains(&index) {
                    self.selected_summary.0 += 1;
                    self.selected_summary.1 = self.selected_summary.1.saturating_add(item.size());
                }
            }
        }
    }

    fn refresh_list(&mut self) {
        self.list_ids.clear();
        let Some(preview) = &self.preview else { return };
        let filter = self.list_filter.trim().to_lowercase();
        if let Some(rule) = &self.list_rule {
            self.list_ids
                .extend(
                    preview
                        .data
                        .objects
                        .iter()
                        .enumerate()
                        .filter_map(|(i, entry)| {
                            if preview.jobs[entry.job].rule != *rule {
                                return None;
                            }
                            (filter.is_empty()
                                || entry
                                    .path
                                    .to_string_lossy()
                                    .to_lowercase()
                                    .contains(&filter))
                            .then_some(i)
                        }),
                );
        }
    }

    fn make_evidence(&self) -> Vec<EvidenceFile> {
        let Some(record) = &self.record else {
            return vec![];
        };
        let text = format!(
            "WinDiag {} · Cleanup\n{}\nDatabase: {}\nRules: {}\nFound: {} B\nSelected: {} B\nDeleted: {} B\nEstimated allocation: {} B\nPlanned: {}\nRemoved: {}\nSkipped: {}\nUnattempted: {}\nMeasured free-space change per volume: {:?}\nDuration: {} ms\nInterrupted: {}\nReasons: {}\n",
            crate::APP_VERSION,
            record.label(),
            record.database_version,
            record.categories.join(", "),
            record.measures.found_logical_bytes,
            record.measures.chosen_logical_bytes,
            record.measures.deleted_logical_bytes,
            record.measures.estimated_allocated_bytes,
            record.measures.planned,
            record.measures.removed,
            record.measures.skipped,
            record.measures.unattempted,
            record.measures.volume_free_delta_bytes,
            record.measures.elapsed_ms,
            record.measures.interrupted,
            record.measures.errors.join(" · "),
        );
        let data = serde_json::to_vec_pretty(record).unwrap_or_default();
        vec![
            EvidenceFile::new("Cleanup_Summary.txt", text.into_bytes()),
            EvidenceFile::new("Cleanup_Result.json", data),
            EvidenceFile::new("Cleanup_History.txt", self.history.join("\n").into_bytes()),
        ]
    }
}

impl Drop for Maintenance {
    fn drop(&mut self) {
        self.control.stop();
    }
}

fn browser_profile_key(profile: Option<&discover::Profile>, app: &str) -> String {
    format!(
        "{}:{app}",
        profile.map_or_else(String::new, |value| value
            .root
            .to_string_lossy()
            .to_lowercase())
    )
}

fn emit(tx: &mpsc::Sender<Event>, ui: &egui::Context, event: Event) {
    if tx.send(event).is_ok() {
        ui.request_repaint_of(egui::ViewportId::ROOT);
    }
}

fn make_record(
    out: Outcome,
    logical: u64,
    estimate: u64,
    db: u32,
    profile: &str,
    rules: BTreeSet<String>,
) -> Record {
    // Public report carries counts, categories and reasons without personal paths.
    let mut errors = BTreeSet::new();
    for message in out.errors {
        {
            let reason = message
                .rsplit_once(" · ")
                .map_or(message.as_str(), |(_, reason)| reason);
            if reason.contains("os error 32") || reason.contains("running") {
                errors.insert("BUSY".into());
            } else if reason.contains("os error 5") {
                errors.insert("ACCESS_DENIED".into());
            } else if reason.contains("os error 2)") || reason.contains("os error 3)") {
                errors.insert("MISSING".into());
            } else if reason.contains("changed") || reason.contains("replaced") {
                errors.insert("CHANGED_SINCE_PREVIEW".into());
            } else {
                errors.insert("SKIPPED_DURING_VERIFICATION".into());
            }
        }
    }
    Record {
        format: 1,
        timestamp_utc: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        profile: profile.into(),
        database_version: db,
        categories: rules.into_iter().collect(),
        measures: PublicOutcome {
            found_logical_bytes: logical,
            estimated_allocated_bytes: estimate,
            chosen_logical_bytes: out.chosen_logical_bytes,
            deleted_logical_bytes: out.deleted_logical_bytes,
            planned: out.planned,
            removed: out.removed,
            skipped: out.skipped,
            unattempted: out.unattempted,
            volume_free_delta_bytes: out.volume_free_delta_bytes,
            errors: errors.into_iter().collect(),
            interrupted: out.stopped,
            elapsed_ms: out.elapsed_ms,
        },
    }
}

fn load_profile(root: &Path) -> Option<Selection> {
    let mut bytes = Vec::new();
    fs::File::open(root.join("CleanupProfile.json"))
        .ok()?
        .take(65537)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 65536 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn save_profile(root: &Path, selection: &Selection) -> Result<(), String> {
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let encoded = serde_json::to_vec_pretty(selection).map_err(|e| e.to_string())?;
    fs::write(root.join("CleanupProfile.json"), encoded).map_err(|e| e.to_string())
}

fn load_history(root: &Path) -> Vec<String> {
    use std::io::{BufRead, Seek, SeekFrom};
    let Ok(mut file) = fs::File::open(root.join("CleanupHistory.jsonl")) else {
        return vec![];
    };
    let length = file.metadata().map_or(0, |m| m.len());
    let offset = length.saturating_sub(512 * 1024);
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return vec![];
    }
    let mut rows = std::collections::VecDeque::new();
    for line in std::io::BufReader::new(file.take(512 * 1024))
        .lines()
        .map_while(Result::ok)
    {
        if let Ok(record) = serde_json::from_str::<Record>(&line) {
            rows.push_back(record.label());
            if rows.len() > 100 {
                rows.pop_front();
            }
        }
    }
    rows.into_iter().collect()
}

fn append_record(root: &Path, record: &Record) -> Result<(), String> {
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(root.join("CleanupHistory.jsonl"))
        .map_err(|e| e.to_string())?;
    let mut entry = serde_json::to_vec(record).map_err(|e| e.to_string())?;
    entry.push(b'\n');
    file.write_all(&entry).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parent_toggle_restores_child_choices() {
        let db = Database::bundled().unwrap();
        let mut selection = Selection::defaults(&db, true);
        let safe = db.rules.iter().find(|r| r.id == "chrome-cache").unwrap();
        let other = db.rules.iter().find(|r| r.id == "chrome-gpu").unwrap();
        selection.selected.remove(&other.id);
        assert!(selection.active(safe));
        selection.toggle_scope("browsers", false);
        assert!(!selection.active(safe));
        selection.toggle_scope("browsers", true);
        assert!(selection.active(safe));
        assert!(!selection.active(other));
        assert!(!selection.selected.contains("archives"));
        let encoded = serde_json::to_vec(&selection).unwrap();
        let read: Selection = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(selection.selected, read.selected);
    }

    #[test]
    fn first_scope_toggle_can_select_preview_only_without_granting_cleanup() {
        let db = Database::bundled().unwrap();
        let rule = db
            .rules
            .iter()
            .find(|r| r.category == "windows_old" && !r.general_selection())
            .unwrap();
        let mut selection = Selection::default();
        assert!(!selection.active(rule));
        selection.enable_scope(&rule.category, &[rule]);
        assert!(selection.active(rule));
        assert!(selection.analysis_only.contains(&rule.id));
        selection.toggle_scope(&rule.category, false);
        assert!(!selection.active(rule));
        selection.enable_scope(&rule.category, &[rule]);
        assert!(selection.active(rule) && selection.analysis_only.contains(&rule.id));
    }

    #[test]
    fn evidence_uses_counts_and_never_contains_paths() {
        let outcome = Outcome {
            errors: vec![r"C:\Users\private-profile\secrets\pw · os error 32".into()],
            skipped: 1,
            ..Default::default()
        };
        let record = make_record(
            outcome,
            4,
            4096,
            1,
            "current-user",
            BTreeSet::from(["fixture".into()]),
        );
        let data = serde_json::to_string(&record).unwrap();
        assert!(data.contains("BUSY"));
        assert!(!data.contains("private-profile"));
    }
}
