//! One durable, local view of the evidence selected by SessionPackage.
mod field;
mod integrity;
mod lifecycle;
mod operations;
pub(crate) use operations::{CURRENT_OPERATION, HISTORICAL_REPAIR};
mod source;
pub(crate) mod writer;
#[cfg(not(test))]
pub(crate) use lifecycle::recover;

use crate::{
    content_hash,
    report_package::{EvidenceFile, SessionIdentity, rename_archive},
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Instant,
};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const HEADINGS: [&str; 31] = [
    "Паспорт диагностической сессии",
    "Итоговое заключение",
    "Критические проблемы и предупреждения",
    "Состояние выполнения диагностики",
    "Паспорт компьютера",
    "Windows и конфигурация системы",
    "Процессор",
    "Материнская плата и BIOS",
    "Оперативная память и SPD",
    "Видеосистема",
    "Накопители и SMART",
    "Производительность накопителей",
    "PowerLab и аппаратные датчики",
    "Драйверы и устройства",
    "WHEA и аппаратные ошибки",
    "BSOD и анализ дампов",
    "Kernel-Power и аварийные выключения",
    "Системные журналы Windows",
    "Целостность Windows",
    "Windows Update",
    "CBS и DISM",
    "WinSxS и хранилище компонентов",
    "VSS и точки восстановления",
    "Службы и системные компоненты",
    "Сеть и сетевые адаптеры",
    "Безопасность и параметры загрузки",
    "История ремонта и обслуживания",
    "Корреляция инцидентов",
    "Рекомендации и дальнейшие проверки",
    "Технические приложения",
    "Контроль полноты экспорта",
];

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
enum Status {
    Ok,
    Info,
    Warning,
    Critical,
    NotRun,
    Skipped,
    CollectionError,
    Running,
    Cancelled,
    Partial,
    Failed,
    Unavailable,
    NotSupported,
    #[default]
    Unknown,
}
impl Status {
    fn read(value: &Value) -> Self {
        ["Status", "status", "state", "overall_status", "overall"]
            .iter()
            .find_map(|k| value.get(k).and_then(Value::as_str))
            .map_or(Self::Unknown, Self::parse)
    }
    fn parse(value: &str) -> Self {
        let value = value.trim().to_ascii_uppercase();
        match value.as_str() {
            "OK" | "CLEAN" | "PASS" | "HEALTHY" | "NO_VIOLATIONS" => Self::Ok,
            "INFO" | "HISTORICAL" | "COMPLETED" | "COMPLETE" | "VERIFIED" | "REPAIRED"
            | "COLLECTED" => Self::Info,
            "WARNING" | "WARN" | "ATTENTION" | "REPAIRABLE" | "INTEGRITY_VIOLATIONS" => {
                Self::Warning
            }
            "CRITICAL" | "NOT_REPAIRABLE" | "NOT_REPAIRED" => Self::Critical,
            "NOT_RUN" => Self::NotRun,
            "SKIPPED" => Self::Skipped,
            "COLLECTION_ERROR" | "COLLECTOR_ERROR" | "SERVICE_ERROR" | "PROVIDER_ERROR" => {
                Self::CollectionError
            }
            "RUNNING" | "PENDING" => Self::Running,
            "CANCELLED" => Self::Cancelled,
            "PARTIAL" | "LIMITED" | "INCOMPLETE" | "REBOOT_PENDING" => Self::Partial,
            "PROBLEM" => Self::Critical,
            "NOT_APPLICABLE" | "N/A" => Self::NotSupported,
            "FAILED" | "ERROR" | "FAIL" | "COMPLETED_WITH_ERRORS" => Self::Failed,
            "UNAVAILABLE" | "ACCESS_DENIED" | "NO_DATA" => Self::Unavailable,
            "NOT_SUPPORTED" | "UNSUPPORTED" => Self::NotSupported,
            _ if value.starts_with("ATTENTION_") => Self::Warning,
            _ if value.starts_with("CRITICAL_") => Self::Critical,
            _ => Self::Unknown,
        }
    }
    fn code(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Info => "INFO",
            Self::Warning => "WARNING",
            Self::Critical => "CRITICAL",
            Self::NotRun => "NOT_RUN",
            Self::Skipped => "SKIPPED",
            Self::CollectionError => "COLLECTION_ERROR",
            Self::Running => "RUNNING",
            Self::Cancelled => "CANCELLED",
            Self::Partial => "PARTIAL",
            Self::Failed => "FAILED",
            Self::Unavailable => "UNAVAILABLE",
            Self::NotSupported => "NOT_SUPPORTED",
            Self::Unknown => "UNKNOWN",
        }
    }
    fn execution(self) -> &'static str {
        match self {
            Self::NotRun => "NOT_RUN",
            Self::Skipped => "SKIPPED",
            Self::CollectionError => "COLLECTION_ERROR",
            Self::Running => "RUNNING",
            Self::Cancelled => "CANCELLED",
            Self::Failed => "FAILED",
            Self::Unavailable | Self::Partial => "UNAVAILABLE",
            Self::NotSupported => "NOT_SUPPORTED",
            Self::Ok | Self::Info | Self::Warning | Self::Critical => "COMPLETED",
            Self::Unknown => "UNAVAILABLE",
        }
    }
    fn finding(self) -> &'static str {
        match self {
            Self::Ok | Self::Info | Self::Warning | Self::Critical => self.code(),
            _ => "UNKNOWN",
        }
    }
    fn is_issue(self) -> bool {
        matches!(
            self,
            Self::Warning | Self::Critical | Self::Failed | Self::CollectionError
        )
    }
    fn weight(self) -> u8 {
        match self {
            Self::Critical => 9,
            Self::Failed | Self::CollectionError => 8,
            Self::Warning => 7,
            Self::Partial => 6,
            Self::Unavailable | Self::Cancelled => 5,
            Self::Running => 4,
            Self::Unknown => 3,
            Self::Info => 2,
            Self::Ok => 1,
            _ => 0,
        }
    }
}

#[derive(Default, Eq, PartialEq)]
enum Coverage {
    #[default]
    Included,
    Binary,
    Empty,
    Unreadable,
    InvalidJson,
    Schema,
    PartialSource,
    MaskFailed,
    PriorExport,
}
impl Coverage {
    fn label(&self) -> &'static str {
        match self {
            Self::Included => "Включён",
            Self::Binary => "Оригинал по запросу в ZIP; двоичные байты в MD не помещаются",
            Self::Empty => "Пустой источник",
            Self::Unreadable => "Кодировка или представление не поддержаны",
            Self::InvalidJson => "Ошибка JSON; доступен защищённый текст",
            Self::Schema => "Структура отличается; данные приведены без агрегации",
            Self::PartialSource => "Источник собран или проанализирован частично",
            Self::MaskFailed => "Защищённый вывод недоступен",
            Self::PriorExport => "Предыдущий экспорт; повторное включение исключено",
        }
    }
    #[cfg(test)]
    fn parity(&self) -> &'static str {
        match self {
            Self::Included | Self::Empty => "FULL_TEXT_PARITY",
            Self::Binary => "BINARY_ONLY",
            Self::PriorExport => "PRIOR_EXPORT",
            Self::InvalidJson
            | Self::Unreadable
            | Self::Schema
            | Self::PartialSource
            | Self::MaskFailed => "EXPORT_ERROR",
        }
    }
    fn applicable(&self) -> bool {
        !matches!(self, Self::Binary | Self::PriorExport)
    }
    fn is_loss(&self) -> bool {
        matches!(
            self,
            Self::Unreadable
                | Self::InvalidJson
                | Self::Schema
                | Self::PartialSource
                | Self::MaskFailed
        )
    }
}

struct Finding {
    section: usize,
    status: Status,
    label: String,
    detail: String,
}

struct PrimaryEvidence {
    text: String,
    language: &'static str,
}

#[derive(Default)]
struct Projection {
    measured: Vec<usize>,
    blocks: BTreeMap<usize, Vec<String>>,
    status: Status,
    checks: Vec<(String, Status, usize)>,
    findings: Vec<Finding>,
    state_summary: Option<BTreeMap<String, String>>,
    repair: Option<(String, String, bool)>,
    repair_started: Option<String>,
    coverage: Coverage,
    encoding: String,
    items: Option<usize>,
    removed_fields: usize,
    aggregated: usize,
    unexplained: usize,
    structured: bool,
    adapter: &'static str,
    primary: Option<PrimaryEvidence>,
    passport: BTreeMap<&'static str, String>,
    source_times: (Option<String>, Option<String>),
    event_evidence: Option<field::EventEvidence>,
}
impl Projection {
    fn accounted(&self) -> Option<(usize, usize, usize, usize)> {
        let total = self.items?;
        if matches!(self.coverage, Coverage::MaskFailed | Coverage::Unreadable) {
            return Some((total, 0, 0, total));
        }
        let missing = self.unexplained;
        Some((
            total,
            total.saturating_sub(missing + self.aggregated),
            self.aggregated,
            missing,
        ))
    }

    fn export(&self) -> &'static str {
        match self.coverage {
            Coverage::Binary | Coverage::PriorExport => "NOT_APPLICABLE",
            Coverage::Unreadable | Coverage::MaskFailed => "FAILED",
            Coverage::InvalidJson | Coverage::Schema | Coverage::PartialSource => "PARTIAL",
            _ => "COMPLETE",
        }
    }

    #[cfg(test)]
    fn parity(&self) -> &'static str {
        if self.coverage == Coverage::Included {
            if self.removed_fields > 0 {
                return "INTENTIONALLY_REDACTED";
            }
            if self.structured || self.aggregated > 0 {
                return "SEMANTIC_PARITY";
            }
        }
        self.coverage.parity()
    }
    fn block(&mut self, section: usize, body: String) {
        if !body.trim().is_empty() {
            self.blocks.entry(section).or_default().push(body);
        }
    }
    fn integrity(&self, duplicate: bool) -> &'static str {
        match self.coverage {
            Coverage::Binary => "BINARY_REFERENCE",
            Coverage::PriorExport => "PRIOR_EXPORT",
            Coverage::MaskFailed | Coverage::Unreadable => "FAILED",
            Coverage::InvalidJson | Coverage::Schema | Coverage::PartialSource => "PARTIAL",
            _ if duplicate => "DEDUPLICATED",
            _ if self.removed_fields > 0 => "REDACTED",
            _ => "FULL",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Published {
    pub hash: String,
    pub bytes: u64,
    pub sources: usize,
    pub incomplete: usize,
    pub limit: bool,
    pub status: String,
    pub snapshot_id: String,
    pub captured_at: String,
}
struct Note {
    name: String,
    digest: String,
    observed: String,
    observation: u64,
    operation: String,
    bytes: usize,
    data: Projection,
}

#[derive(serde::Serialize)]
struct DiagnosticSnapshot {
    revision: u64,
    operation_id: Option<String>,
}

pub(crate) struct Report {
    path: PathBuf,
    session: SessionIdentity,
    started: String,
    clock: Instant,
    records: BTreeMap<String, Note>,
    previous: Vec<Note>,
    operations: Vec<operations::Operation>,
    diagnostic_snapshot: Option<DiagnosticSnapshot>,
    contributed: BTreeMap<String, Option<String>>,
    sequence: u64,
    published: Option<Published>,
    closed: Option<String>,
    running_snapshot: bool,
    run_start: u64,
    owner: Option<lifecycle::Owner>,
    completed: bool,
    problem: bool,
    manual_zip: bool,
    dirty: bool,
}

fn stamp() -> String {
    let t = crate::ui::sysinfo::local_time();
    let zone = time_zone();
    format!(
        "{:04}-{:02}-{:02}T{}{}",
        t.year,
        t.month,
        t.day,
        t.hms(),
        zone.strip_prefix("UTC").unwrap_or(" [UNKNOWN OFFSET]")
    )
}

fn now() -> String {
    let time = crate::ui::sysinfo::local_time();
    format!("{} {}", time.date_dmy(), time.hms())
}

impl Report {
    pub fn new(root: &Path, base: &str, session: &SessionIdentity) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        let mut report = Self {
            path: PathBuf::new(),
            session: session.clone(),
            started: now(),
            clock: Instant::now(),
            records: BTreeMap::new(),
            previous: Vec::new(),
            operations: Vec::new(),
            diagnostic_snapshot: None,
            contributed: BTreeMap::new(),
            sequence: 0,
            published: None,
            closed: None,
            running_snapshot: false,
            run_start: 1,
            owner: None,
            completed: false,
            problem: false,
            manual_zip: false,
            dirty: true,
        };
        for i in 1..1000 {
            let name = if i == 1 {
                format!("{base}.AI.md")
            } else {
                format!("{base} ({i}).AI.md")
            };
            report.path = root.join(name);
            if report.path.exists() {
                continue;
            }
            match lifecycle::Owner::new(root, &report.path, &session.session_id) {
                Ok(owner) => report.owner = Some(owner),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
            match report.flush() {
                Ok(()) => return Ok(report),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other("No free diagnostic Markdown name"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn usable(&self) -> bool {
        self.published
            .as_ref()
            .is_some_and(|receipt| receipt.incomplete == 0)
            && !self.records.is_empty()
            && !self.dirty
            && self.records.values().all(|r| !r.data.coverage.is_loss())
    }
    #[cfg(test)]
    pub fn set_run_started(&mut self) -> io::Result<()> {
        self.begin_run("UNSPECIFIED")
    }

    pub fn begin_run(&mut self, mode: &'static str) -> io::Result<()> {
        if let Some(current) = self.operations.last_mut()
            && current.state == "RUNNING"
        {
            current.close("CANCELLED");
        }
        self.operations.push(operations::Operation::started(
            format!(
                "{}:op-{}",
                self.session.session_id,
                self.operations.len() + 1
            ),
            mode,
        ));
        self.run_start = self.sequence + 1;
        self.diagnostic_snapshot = None;
        self.completed = false;
        self.problem = false;
        self.running_snapshot = false;
        self.dirty = true;
        self.flush()
    }
    pub fn set_output(
        &mut self,
        completed: bool,
        problem: bool,
        manual_zip: bool,
    ) -> io::Result<()> {
        if completed
            && let Some(operation) = self.operations.last_mut()
            && operation.state == "RUNNING"
        {
            let evidence = self
                .records
                .values()
                .filter(|note| note.operation == operation.id)
                .find_map(|note| note.data.state_summary.as_ref());
            let status = evidence
                .and_then(|state| state.get("execution_status"))
                .map_or(Status::Unknown, |value| Status::parse(value));
            operation.coverage = operations::coverage(
                evidence
                    .and_then(|state| state.get("coverage_status"))
                    .map(String::as_str),
            );
            operation.close(match status {
                Status::Cancelled => "CANCELLED",
                Status::Failed | Status::CollectionError => "COLLECTION_ERROR",
                _ if problem => "COLLECTION_ERROR",
                _ => "COMPLETED",
            });
            self.dirty = true;
        }
        if (self.completed, self.problem, self.manual_zip) != (completed, problem, manual_zip) {
            self.completed = completed;
            self.problem = problem;
            self.manual_zip = manual_zip;
            self.dirty = true;
        }
        self.flush()
    }
    pub fn remember_contribution(&mut self, names: Vec<String>, operation: Option<String>) {
        for name in names {
            self.contributed.insert(name, operation.clone());
        }
    }

    pub fn record(&mut self, files: &[EvidenceFile]) -> io::Result<()> {
        self.record_batch(files, None)
    }

    #[cfg(test)]
    fn record_archive(&mut self, files: &[EvidenceFile]) -> io::Result<()> {
        self.operations = operations::from_archive(files);
        self.completed = self.operations.iter().any(|op| op.state == "COMPLETED");
        self.record_batch(
            files,
            Some(
                &files
                    .iter()
                    .map(|file| {
                        (
                            file.name.clone(),
                            operations::archived_scope(file, &self.operations),
                        )
                    })
                    .collect(),
            ),
        )
    }

    fn record_batch(
        &mut self,
        files: &[EvidenceFile],
        imported: Option<&BTreeMap<String, String>>,
    ) -> io::Result<()> {
        if self.closed.is_some() {
            return Err(io::Error::other("Markdown session is finalized"));
        }
        let seeds = [self.session.client.clone(), self.session.computer.clone()];
        let observed = stamp();
        let seq = self.sequence + 1;
        for file in files {
            let submitted = self.contributed.remove(&file.name);
            let digest = content_hash::sha256(file.bytes.as_slice())?;
            let operation = imported
                .and_then(|scopes| scopes.get(&file.name))
                .cloned()
                .or_else(|| {
                    submitted
                        .as_ref()
                        .and_then(|id| id.as_ref())
                        .filter(|id| {
                            matches!(id.as_str(), CURRENT_OPERATION | HISTORICAL_REPAIR)
                                || self.operations.iter().any(|op| &op.id == *id)
                        })
                        .cloned()
                })
                .unwrap_or_else(|| operations::live_scope(&file.name, &self.operations).to_owned());
            if self.records.get(&file.name).is_some_and(|old| {
                let occurrence =
                    (submitted.is_some() || rollup(&file.name)) && old.operation != operation;
                old.digest == digest && !occurrence
            }) {
                continue;
            }
            if file.name == "manifest.json"
                && let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(&file.bytes)
                && manifest["session"]["session_id"].as_str()
                    == Some(self.session.session_id.as_str())
                && let Some(revision) = manifest["diagnostic_revision"].as_u64()
            {
                self.diagnostic_snapshot = Some(DiagnosticSnapshot {
                    revision,
                    operation_id: manifest["operation_id"].as_str().map(str::to_owned),
                });
            }
            let journal_extends_previous = file.name == "Logs/Session_Journal.txt"
                && if let Some(old) = self.records.get(&file.name) {
                    old.operation == operation
                        && file.bytes.len() > old.bytes
                        && content_hash::sha256(&file.bytes[..old.bytes])? == old.digest
                } else {
                    false
                };
            let entry = Note {
                name: mask(&file.name, &seeds).unwrap_or_else(|_| String::from("[имя недоступно]")),
                digest,
                observed: observed.clone(),
                observation: seq,
                operation,
                bytes: file.bytes.len(),
                data: if operations::export_artifact(&file.name) {
                    Projection {
                        coverage: Coverage::PriorExport,
                        adapter: "previous-export",
                        ..Default::default()
                    }
                } else {
                    source::project(file, &seeds, &self.session.session_id)
                },
            };
            if let Some(old) = self.records.insert(file.name.clone(), entry)
                && !journal_extends_previous
                && (self.records[&file.name].operation != old.operation || !rollup(&file.name))
            {
                self.previous.push(old);
            }
            self.dirty = true;
            self.sequence = seq;
        }
        self.flush()
    }
    #[cfg(test)]
    fn snapshot(&mut self, pending: bool, target: Option<&Path>) -> io::Result<PathBuf> {
        self.snapshot_cancellable(pending, target, &AtomicBool::new(false))
    }

    pub fn snapshot_cancellable(
        &mut self,
        pending: bool,
        target: Option<&Path>,
        cancel: &AtomicBool,
    ) -> io::Result<PathBuf> {
        check_cancel(Some(cancel))?;
        let previous = (self.running_snapshot, self.dirty);
        self.running_snapshot = pending;
        self.dirty = true;
        if let Err(error) = self.publish(Some(cancel)) {
            (self.running_snapshot, self.dirty) = previous;
            return Err(error);
        }
        if let Some(target) = target {
            let receipt = self
                .published
                .as_ref()
                .ok_or_else(|| io::Error::other("No verified source report"))?;
            let mut source = integrity::protected_read(&self.path)?;
            write_atomic_checked(
                target,
                false,
                |file| {
                    io::copy(&mut source, file)?;
                    Ok(())
                },
                |file| {
                    if content_hash::sha256(file)? != receipt.hash {
                        return Err(io::Error::other(
                            "Markdown copy does not match the verified snapshot",
                        ));
                    }
                    check_cancel(Some(cancel))
                },
            )?;
            Ok(target.to_path_buf())
        } else {
            Ok(self.path.clone())
        }
    }

    pub fn finish(&mut self, pending: bool) -> io::Result<()> {
        if self.closed.is_none() {
            if let Some(operation) = self.operations.last_mut()
                && operation.state == "RUNNING"
            {
                operation.close(if pending {
                    "CANCELLED"
                } else {
                    "COLLECTION_ERROR"
                });
            }
            self.closed = Some(stamp());
            self.running_snapshot = pending;
            self.problem |= pending;
            self.dirty = true;
        }
        self.flush()?;
        self.owner = None;
        Ok(())
    }

    pub(crate) fn publication(&self) -> Option<Published> {
        self.published.clone()
    }

    fn flush(&mut self) -> io::Result<()> {
        self.publish(None)
    }

    fn publish(&mut self, cancel: Option<&AtomicBool>) -> io::Result<()> {
        check_cancel(cancel)?;
        if !self.dirty {
            return Ok(());
        }
        if let Some(previous) = &self.published
            && content_hash::sha256(integrity::protected_read(&self.path)?)? != previous.hash
        {
            return Err(io::Error::other(
                "Markdown changed outside this session; previous file retained",
            ));
        }
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let stage = self
            .path
            .with_extension(format!("md-stage-{}-{sequence}", std::process::id()));
        let snapshot_id = format!("{}:md-{sequence}", self.session.session_id);
        let stored = (|| {
            let plan = integrity::Plan::new(self, snapshot_id, stamp())?;
            check_cancel(cancel)?;
            let preverified = plan.status == "FULL";
            if preverified {
                let (file, _) = integrity::stage(&stage, &plan, "VERIFYING", false, |out| {
                    self.render(out, &plan, "VERIFYING")
                })
                .map_err(|e| contextual("предварительная проверка", e))?;
                drop(file);
                check_cancel(cancel)?;
            }
            let (verified_file, receipt) =
                integrity::stage(&stage, &plan, plan.status, preverified, |out| {
                    self.render(out, &plan, plan.status)
                })
                .map_err(|e| contextual("запись и сверка с диска", e))?;
            check_cancel(cancel)?;
            if let Some(owner) = &self.owner {
                owner
                    .prepare(&receipt, self.published.as_ref())
                    .map_err(|e| contextual("запись квитанции", e))?;
            } else {
                return Err(io::Error::other("No active Markdown publication owner"));
            }
            check_cancel(cancel)?;
            rename_archive(&stage, &self.path, self.published.is_some())
                .map_err(|e| contextual("публикация", e))?;
            drop(verified_file);
            Ok(receipt)
        })();
        match stored {
            Ok(receipt) => {
                self.published = Some(receipt);
                self.dirty = false;
                Ok(())
            }
            Err(error) => {
                let _ = fs::remove_file(stage);
                Err(error)
            }
        }
    }

    fn render(
        &self,
        out: &mut impl Write,
        plan: &integrity::Plan<'_>,
        phase: &str,
    ) -> io::Result<()> {
        let notes = &plan.notes;
        let last_complete = self
            .operations
            .iter()
            .rev()
            .find(|op| op.state == "COMPLETED");
        let summary_notes: Vec<_> = notes
            .iter()
            .copied()
            .filter(|note| {
                last_complete.is_some_and(|op| note.operation == op.id)
                    || (self.operations.is_empty() && note.observation >= self.run_start)
            })
            .collect();
        let mut available = summary_notes.clone();
        available.extend(
            notes
                .iter()
                .copied()
                .filter(|n| n.operation == operations::SHARED),
        );
        // Only top-level receipts from this session can supersede checks.
        // A later failed attempt or new diagnostic invalidates an earlier success.
        let mut repairs = BTreeMap::new();
        for n in notes {
            if n.operation == operations::HISTORICAL_REPAIR {
                continue;
            }
            if let Some((check, at, ok)) = &n.data.repair
                && let Some(op) = last_complete
                && let Some(end) = op.finished.as_deref()
                && let (Some(end), Some(at_key)) = (local_clock(end), local_clock(at))
                && at_key >= end
                && self.operations.last().is_some_and(|o| o.id == op.id)
            {
                let e = repairs
                    .entry(check.as_str())
                    .or_insert((at_key, *ok, n.name.as_str()));
                if at_key > e.0 {
                    *e = (at_key, *ok, n.name.as_str());
                } else if at_key == e.0 {
                    e.1 &= *ok;
                }
            }
        }
        let resolved = |label: &str| repairs.get(label).is_some_and(|(_, verified, _)| *verified);
        let combined_status = |area: usize| {
            let checks = summary_notes
                .iter()
                .flat_map(|n| n.data.checks.iter())
                .filter(|(_, _, s)| *s == area);
            // A verified SFC may share section 18 with healthy DISM and CHKDSK.
            // Keep independent findings, including unverified or missing checks.
            if checks.clone().any(|(label, _, _)| resolved(label))
                && checks.clone().all(|(label, status, _)| {
                    resolved(label) || matches!(status, Status::Ok | Status::Info)
                })
                && !summary_notes.iter().any(|n| {
                    n.data
                        .findings
                        .iter()
                        .any(|f| f.section == area && !resolved(&f.label))
                })
            {
                return Status::Ok;
            }
            if matches!(area, 8 | 10 | 11 | 12) {
                let reported = area_status(&available, area);
                if !reported.is_issue()
                    && available.iter().any(|n| n.data.measured.contains(&area))
                    && matches!(
                        reported,
                        Status::Unavailable
                            | Status::Unknown
                            | Status::NotSupported
                            | Status::NotRun
                            | Status::Skipped
                    )
                {
                    Status::Partial
                } else {
                    reported
                }
            } else {
                area_status(&summary_notes, area)
            }
        };
        let mut findings: Vec<_> = summary_notes
            .iter()
            .flat_map(|n| n.data.findings.iter())
            .filter(|f| !resolved(&f.label))
            .collect();
        findings.sort_by_key(|v| std::cmp::Reverse(v.status.weight()));
        let state = summary_notes
            .iter()
            .rev()
            .find_map(|n| n.data.state_summary.as_ref());
        let code = |key| {
            state
                .and_then(|s| s.get(key))
                .map_or(Status::Unknown, |s| Status::parse(s))
        };
        let current_state = notes
            .iter()
            .rev()
            .filter(|note| {
                self.operations
                    .last()
                    .map_or(note.observation >= self.run_start, |op| {
                        note.operation == op.id
                    })
            })
            .find_map(|note| note.data.state_summary.as_ref());
        let current_code = |key| {
            current_state
                .and_then(|s| s.get(key))
                .map_or(Status::Unknown, |s| Status::parse(s))
        };
        let mut passport = BTreeMap::new();
        for note in notes
            .iter()
            .filter(|note| note.operation == operations::SHARED)
            .chain(summary_notes.iter())
        {
            passport.extend(
                note.data
                    .passport
                    .iter()
                    .map(|(label, value)| (*label, value.as_str())),
            );
        }
        let source_start = notes
            .iter()
            .filter(|n| n.data.adapter == "intellibsod")
            .filter_map(|n| n.data.source_times.0.as_deref())
            .min();
        let source_end = notes
            .iter()
            .filter(|n| n.data.adapter == "intellibsod")
            .filter_map(|n| n.data.source_times.1.as_deref())
            .max();
        writeln!(out, "# EXPC WinDiag Diagnostic Report")?;
        for (index, title) in HEADINGS.iter().enumerate() {
            writeln!(out, "\n## {index:02}. {title}\n")?;
            match index {
                0 => {
                    let lifecycle = if self.closed.is_some() {
                        "Сессия закрыта"
                    } else if self.completed {
                        "Результаты последней операции сохранены"
                    } else {
                        "Сессия открыта"
                    };
                    writeln!(
                        out,
                        "| Поле | Значение |\n| --- | --- |\n| WinDiag | {} |\n| Клиент | {} |\n| Компьютер | {} |\n| Сессия | {} |\n| Начало | {} |\n| Состояние | {lifecycle} |",
                        crate::APP_VERSION,
                        identity_cell(&self.session.client),
                        identity_cell(&self.session.computer),
                        Cell(&self.session.session_id),
                        self.started
                    )?;
                    writeln!(
                        out,
                        "| Schema Version | windiag.ai.md/3 |\n| Часовой пояс | {} |\n| Session State | {} |\n| Export State | {phase} |\n| Snapshot Time | {} |\n| Snapshot ID | {} |",
                        time_zone(),
                        if self.closed.is_some() {
                            "FINALIZED"
                        } else {
                            "OPEN"
                        },
                        Cell(&plan.timestamp),
                        Cell(&plan.snapshot_id)
                    )?;
                    if let Some(snapshot) = &self.diagnostic_snapshot {
                        writeln!(
                            out,
                            "| Diagnostic Revision | {} |\n| Snapshot Operation ID | {} |",
                            snapshot.revision,
                            Cell(snapshot.operation_id.as_deref().unwrap_or("SESSION"))
                        )?;
                    }
                    if self.running_snapshot {
                        writeln!(
                            out,
                            "| Проверки в момент снимка | RUNNING · в отчёте сохранены завершённые результаты |"
                        )?;
                    }
                    if let Some(op) = last_complete
                        && let Some(end) = &op.finished
                    {
                        writeln!(
                            out,
                            "| {} {} | {} → {} · {} |",
                            if op.id.starts_with("archive:") {
                                "Только модуль EXPC"
                            } else {
                                "Диагностика"
                            },
                            op.mode,
                            Cell(&op.started),
                            Cell(end),
                            span_text(&op.started, end)
                        )?;
                    }
                    for n in notes {
                        if let Some((check, end, _)) = &n.data.repair {
                            let id = n
                                .name
                                .strip_prefix("Repair_")
                                .and_then(|v| v.strip_suffix(".json"))
                                .unwrap_or_default();
                            let path = format!("Repair/{id}/{check}/repair-command.json");
                            if let Some(start) = notes
                                .iter()
                                .find(|x| x.name == path)
                                .and_then(|x| x.data.repair_started.as_ref())
                            {
                                writeln!(
                                    out,
                                    "| Ремонт {} | {} → {} · {} |",
                                    Cell(check),
                                    Cell(start),
                                    Cell(end),
                                    span_text(start, end)
                                )?;
                            }
                        }
                    }
                    if let Some(start) = source_start {
                        writeln!(out, "| Исторический охват событий с | {} |", Cell(start))?;
                    }
                    if let Some(end) = source_end {
                        writeln!(out, "| Исторический охват событий по | {} |", Cell(end))?;
                    }
                    for (label, value) in &passport {
                        writeln!(out, "| {label} | {} |", Cell(value))?;
                    }
                    if let Some(end) = &self.closed {
                        writeln!(
                            out,
                            "| Закрытие | {end} |\n| Продолжительность | {} с |",
                            self.clock.elapsed().as_secs()
                        )?;
                    }
                    if phase == "PARTIAL" {
                        // Keep the cause visible in the compact two-file ZIP, even
                        // when the long source inventory is moved to Evidence.json.
                        if notes.is_empty() {
                            writeln!(out, "| Ограничение | Источники пока не поступили |")?;
                        }
                        if self.running_snapshot {
                            writeln!(out, "| Ограничение | Снимок во время диагностики |")?;
                        }
                        if self.problem {
                            writeln!(
                                out,
                                "| Ограничение | Сбор прерван или завершился с ошибкой |"
                            )?;
                        }
                        if let Some(op) = self.operations.last()
                            && (matches!(op.coverage, "LIMITED" | "UNAVAILABLE")
                                || matches!(op.state, "RUNNING" | "CANCELLED" | "COLLECTION_ERROR"))
                        {
                            writeln!(
                                out,
                                "| Покрытие операции | {} · {} · {} · сведения о проверках в §03 |",
                                Cell(&op.id),
                                op.state,
                                op.coverage
                            )?;
                        }
                        for n in notes.iter().filter(|n| n.data.coverage.is_loss()) {
                            writeln!(
                                out,
                                "| Ограничение источника | {} · {} |",
                                Cell(&n.name),
                                n.data.coverage.label()
                            )?;
                        }
                    }
                }
                1 => {
                    writeln!(out, "### AI QUICK SUMMARY\n")?;
                    writeln!(
                        out,
                        "Компьютер {}. Паспорт §04–§09, состояние выполнения §03, покрытие §30.\n",
                        identity_cell(&self.session.computer)
                    )?;
                    if let Some(operation) = last_complete {
                        writeln!(
                            out,
                            "Заключение по операции **{}** · {} · {} — {} · покрытие {}. Уверенность определяется результатами §03 и источниками §30.\n",
                            Cell(&operation.id),
                            Cell(operation.mode),
                            Cell(&operation.started),
                            Cell(operation.finished.as_deref().unwrap_or("UNKNOWN")),
                            operation.coverage
                        )?;
                    } else {
                        writeln!(
                            out,
                            "Предварительный снимок. Завершённая операция с доказанной принадлежностью результатов отсутствует.\n"
                        )?;
                    }
                    if let Some(operation) = self.operations.last()
                        && Some(operation) != last_complete
                    {
                        writeln!(
                            out,
                            "Последняя операция {} · **{}**. Её недостающие данные не заполняются сведениями предыдущей операции.\n",
                            Cell(&operation.id),
                            Cell(operation.state)
                        )?;
                    }
                    let mut aggregate = code("system");
                    let hardware = code("hardware");
                    if hardware.weight() > aggregate.weight() && hardware != Status::Unknown {
                        aggregate = hardware;
                    }
                    if aggregate == Status::Ok
                        && (!self.completed
                            || hardware != Status::Ok
                            || code("coverage_status") == Status::Partial)
                    {
                        aggregate = Status::Partial;
                    }
                    if self.problem && !aggregate.is_issue() {
                        aggregate = Status::Partial;
                    }
                    writeln!(
                        out,
                        "| Направление | Подтверждённое состояние |\n| --- | --- |\n| Система и оборудование | {} |\n| Windows | {} |\n| Аппаратная стабильность | {} |\n| Ремонт | {} |",
                        aggregate.code(),
                        code("system").code(),
                        hardware.code(),
                        state
                            .and_then(|s| s.get("repair_status"))
                            .map(String::as_str)
                            .filter(|s| *s != "NOT_RUN")
                            .unwrap_or_else(|| if repairs.is_empty() {
                                "NOT_RUN"
                            } else if repairs.values().all(|(_, ok, _)| *ok) {
                                "REPAIR_SUCCESS"
                            } else {
                                "RESULT_UNKNOWN"
                            })
                    )?;
                    for (label, sec) in [
                        ("Накопители", 10),
                        ("Память", 8),
                        ("Температуры и датчики", 12),
                        ("Драйверы", 13),
                        ("WHEA", 14),
                        ("BSOD", 15),
                        ("Аварийные выключения", 16),
                        ("Выполненные работы", 26),
                    ] {
                        let status = combined_status(sec);
                        writeln!(out, "| {label} | {} · §{sec:02} |", status.code())?;
                    }
                    writeln!(
                        out,
                        "\nКритических результатов: {}. Предупреждений: {}. Ошибок проверок: {}.\n",
                        findings
                            .iter()
                            .filter(|f| f.status == Status::Critical)
                            .count(),
                        findings
                            .iter()
                            .filter(|f| f.status == Status::Warning)
                            .count(),
                        findings
                            .iter()
                            .filter(|f| f.status == Status::Failed)
                            .count()
                    )?;
                    if let Some(reason) = state
                        .and_then(|s| s.get("reason"))
                        .filter(|s| !s.is_empty())
                    {
                        out.write_all(raw_block(reason).as_bytes())?;
                    }
                }
                2 => {
                    let mut seen = BTreeSet::new();
                    for (check, (_, ok, file)) in &repairs {
                        if *ok {
                            writeln!(
                                out,
                                "- **{} · исправлено и проверено** · SUCCESS_VERIFIED · {}. Исходная находка сохранена в истории.",
                                Cell(check),
                                Cell(file)
                            )?;
                        }
                    }
                    for item in &findings {
                        if seen.insert((
                            item.section,
                            item.status.code(),
                            &item.label,
                            &item.detail,
                        )) {
                            writeln!(
                                out,
                                "- **{}** · §{:02} · {}. {}",
                                item.status.code(),
                                item.section,
                                Cell(&item.label),
                                Cell(&item.detail)
                            )?;
                        }
                    }
                    if seen.is_empty() {
                        writeln!(
                            out,
                            "INFO · зарегистрированных критических результатов и предупреждений нет. Охват проверок указан в §03 и §30."
                        )?;
                    }
                }
                3 => {
                    writeln!(
                        out,
                        "Execution: **{}**. Покрытие сбора: **{}**.\n",
                        match current_code("execution_status") {
                            Status::Unknown if self.problem => "FAILED",
                            Status::Unknown if self.completed => "COMPLETED",
                            Status::Unknown if self.closed.is_none() => "RUNNING",
                            status => status.execution(),
                        },
                        current_code("coverage_status").code()
                    )?;
                    operations::render(out, &self.operations, notes)?;
                    writeln!(
                        out,
                        "| Проверка | Execution | Finding | Export | Раздел | Источник | Operation ID |\n| --- | --- | --- | --- | --- | --- | --- |"
                    )?;
                    for entry in notes {
                        for (label, status, section) in &entry.data.checks {
                            writeln!(
                                out,
                                "| {} | {} | {} | {} | §{section:02} | {} | {} |",
                                Cell(label),
                                status.execution(),
                                if resolved(label)
                                    && last_complete.is_some_and(|op| op.id == entry.operation)
                                {
                                    "RESOLVED · SUCCESS_VERIFIED"
                                } else {
                                    status.finding()
                                },
                                if phase == "VERIFYING" {
                                    "VERIFYING"
                                } else {
                                    entry.data.export()
                                },
                                Cell(&entry.name),
                                Cell(&entry.operation)
                            )?;
                        }
                    }
                    for (i, title) in HEADINGS.iter().enumerate().take(28).skip(4) {
                        let status = combined_status(i);
                        let mut sources = notes
                            .iter()
                            .filter(|n| n.data.blocks.contains_key(&i))
                            .peekable();
                        let export = if sources.peek().is_none() {
                            "NOT_APPLICABLE"
                        } else if sources.any(|n| n.data.coverage.is_loss()) {
                            "PARTIAL"
                        } else {
                            "COMPLETE"
                        };
                        writeln!(
                            out,
                            "| {title} | {} | {} | {export} | §{i:02} | Наличие результатов |",
                            if status == Status::Partial {
                                "PARTIAL"
                            } else {
                                status.execution()
                            },
                            status.finding()
                        )?;
                    }
                }
                27 => field::compare_events(out, &self.operations, notes)?,
                28 => {
                    let mut sections = BTreeSet::new();
                    for finding in &findings {
                        sections.insert(finding.section);
                    }
                    for section in sections {
                        let next = match section {
                            10 => "Сверить SMART и признаки ошибок передачи по каждому накопителю.",
                            12 | 14 => {
                                "Сопоставить повторяемость аппаратных показаний и время событий."
                            }
                            13 => {
                                "Проверить текущее состояние PnP и происхождение проблемного драйвера."
                            }
                            15..=17 => {
                                "Сопоставить запись события, отметку времени и результат анализа дампа."
                            }
                            18 | 20 | 21 => {
                                "Сверить результат проверки целостности с заключением и журналами текущего запуска."
                            }
                            _ => "Проверить исходное значение и повторяемость отклонения.",
                        };
                        writeln!(out, "- §{section:02}. {next}")?;
                    }
                    if !self.completed || self.problem {
                        writeln!(
                            out,
                            "- Завершить запланированные проверки. Уточнить недоступные источники в §03 и §30."
                        )?;
                    }
                    if findings.is_empty() && self.completed && !self.problem {
                        writeln!(
                            out,
                            "- Дополнительные действия по подтверждённым отклонениям не сформированы. Уточнить непройденные проверки в §03."
                        )?;
                    }
                }
                29 => plan.attachments(out)?,
                30 => plan.coverage(out, phase, self.manual_zip)?,
                _ => {}
            }
            let mut rendered = BTreeSet::new();
            for note in notes {
                let Some(blocks) = note.data.blocks.get(&index) else {
                    continue;
                };
                let rows: Vec<_> = blocks
                    .iter()
                    .filter(|body| rendered.insert(body.as_str()))
                    .collect();
                if rows.is_empty() && index != 3 && !matches!(index, 12 | 13 | 18 | 26) {
                    continue;
                }
                write!(
                    out,
                    "\n### {} · {} · наблюдение {} · {}\n\n",
                    note.observed,
                    Cell(&note.name),
                    note.observation,
                    Cell(&note.operation)
                )?;
                if rows.is_empty() {
                    writeln!(
                        out,
                        "Содержимое совпадает с уже приведёнными сведениями этого раздела."
                    )?;
                } else {
                    for body in rows {
                        write!(out, "{body}\n\n")?;
                    }
                }
            }
            if (4..=27).contains(&index) && rendered.is_empty() {
                writeln!(
                    out,
                    "**{}** · Сведения для этого раздела не поступили.",
                    area_status(notes, index).code()
                )?;
            }
        }
        writeln!(out, "{}", integrity::END)
    }
}

fn check_cancel(cancel: Option<&AtomicBool>) -> io::Result<()> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Экспорт Markdown отменён до публикации",
        ));
    }
    Ok(())
}

fn contextual(phase: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("AI.md · {phase}: {error}"))
}

fn rollup(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "state_summary.json"
            | "state_summary.txt"
            | "expc_user_report_v3.json"
            | "expc_user_report_v3.txt"
            | "manifest.json"
    )
}

fn binary_purpose(name: &str) -> &'static str {
    let name = name.to_ascii_lowercase();
    if name.ends_with(".dmp") {
        "Дамп для независимого разбора сбоя"
    } else if name.ends_with(".evtx") {
        "Первичный журнал событий Windows"
    } else if name.ends_with(".cab") {
        "Архив первичных журналов обслуживания Windows"
    } else if name.ends_with(".png") || name.ends_with(".jpg") || name.ends_with(".webp") {
        "Графическое доказательство"
    } else if name.ends_with("_stdout.bin") || name.ends_with("_stderr.bin") {
        "Нативный вывод, который не удалось распознать как текст"
    } else {
        "Первичное двоичное доказательство для технической проверки"
    }
}

fn payload_fence(text: &str) -> String {
    let longest = text
        .as_bytes()
        .split(|b| *b != 96)
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    char::from(96).to_string().repeat((longest + 1).max(3))
}

fn write_fenced(out: &mut impl Write, evidence: &PrimaryEvidence) -> io::Result<()> {
    let fence = payload_fence(&evidence.text);
    writeln!(out, "{fence}{}", evidence.language)?;
    out.write_all(evidence.text.as_bytes())?;
    if !evidence.text.ends_with('\n') {
        writeln!(out)?;
    }
    writeln!(out, "{fence}")
}

fn local_clock(s: &str) -> Option<i64> {
    // Native command receipts use local wall time, without an offset.
    let local = s.get(..19)?;
    if local.as_bytes().get(10) != Some(&b'T') {
        return None;
    }
    crate::dump_manager::epoch_of_evidence(&format!("{local}Z"))
}
fn span_text(start: &str, end: &str) -> String {
    let span = crate::dump_manager::epoch_of_evidence(start)
        .zip(crate::dump_manager::epoch_of_evidence(end))
        .or_else(|| local_clock(start).zip(local_clock(end)));
    match span {
        Some((a, b)) if b >= a => format!("{} мин {} с", (b - a) / 60, (b - a) % 60),
        _ => "длительность неизвестна".into(),
    }
}
fn area_status(notes: &[&Note], section: usize) -> Status {
    let mut present = false;
    let mut incomplete = false;
    let mut selected = Status::NotRun;
    for note in notes.iter().rev() {
        if note.data.blocks.contains_key(&section) {
            present = true;
            incomplete |= note.data.coverage.is_loss();
            if note.data.status != Status::Unknown && note.data.status.weight() > selected.weight()
            {
                selected = note.data.status;
            }
        }
        for (_, status, area) in &note.data.checks {
            if *area == section && status.weight() > selected.weight() {
                selected = *status;
            }
        }
    }
    if selected.is_issue() {
        selected
    } else if incomplete {
        Status::Partial
    } else if selected != Status::NotRun {
        selected
    } else if present {
        Status::Info
    } else {
        Status::NotRun
    }
}

fn identity_cell(value: &str) -> String {
    mask(value, &[]).map_or_else(
        |_| "—".to_owned(),
        |v| {
            if v.is_empty() {
                "—".to_owned()
            } else {
                Cell(&v).to_string()
            }
        },
    )
}

fn raw_block(text: &str) -> String {
    let mut result = String::from("\n");
    for line in text.lines() {
        result.push_str("    ");
        result.push_str(line);
        result.push('\n');
    }
    result
}

fn mask(text: &str, seeds: &[String]) -> Result<String, String> {
    crate::ai_export::analysis_mask(text, seeds)
}

struct Cell<'a>(&'a str);
impl Cell<'_> {
    fn from_value(v: Option<&Value>) -> String {
        match v {
            None => "—".into(),
            Some(Value::Null) => "null".into(),
            Some(Value::String(s)) if s.is_empty() => "\"\"".into(),
            Some(Value::String(s)) => Cell(s).to_string(),
            Some(v) => Cell(&v.to_string()).to_string(),
        }
    }
}
impl fmt::Display for Cell<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for ch in self.0.chars() {
            match ch {
                '|' => f.write_str("\\|")?,
                '&' => f.write_str("&amp;")?,
                '<' => f.write_str("&lt;")?,
                '>' => f.write_str("&gt;")?,
                '\r' => {}
                '\n' => f.write_str("<br>")?,
                ch if ch.is_control() => {}
                ch => fmt::Write::write_char(f, ch)?,
            }
        }
        Ok(())
    }
}

fn time_zone() -> String {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut zone: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    let kind = unsafe { GetTimeZoneInformation(&mut zone) };
    if kind == u32::MAX {
        return "UNKNOWN".into();
    }
    let extra = match kind {
        1 => zone.StandardBias,
        2 => zone.DaylightBias,
        _ => 0,
    };
    let minutes = -(zone.Bias + extra);
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.abs();
    format!("UTC{sign}{:02}:{:02}", minutes / 60, minutes % 60)
}

pub(crate) fn write_atomic(
    target: &Path,
    replace: bool,
    write: impl FnOnce(&mut BufWriter<File>) -> io::Result<()>,
) -> io::Result<()> {
    write_atomic_checked(target, replace, write, |_| Ok(()))
}

fn write_atomic_checked(
    target: &Path,
    replace: bool,
    write: impl FnOnce(&mut BufWriter<File>) -> io::Result<()>,
    check: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let stage = target.with_extension(format!(
        "md-stage-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&stage)?;
    let result = (|| {
        let mut writer = BufWriter::new(file);
        write(&mut writer)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
        drop(writer);
        let checked = integrity::protected_read(&stage)?;
        check(&checked)?;
        rename_archive(&stage, target, replace)
    })();
    if result.is_err() {
        let _ = fs::remove_file(stage);
    }
    result
}

#[cfg(test)]
mod tests;
