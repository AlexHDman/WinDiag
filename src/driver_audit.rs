//! Driver Audit — read-only check of the drivers that matter for system
//! stability (display/GPU, chipset/system, storage, network, audio and
//! kernel drivers that show up in failure evidence).
//!
//! Collection is done by the embedded, read-only `DriverAudit.ps1`
//! and local Windows inventory APIs. Everything else — parsing,
//! correlation, severity, summary and the report — is pure Rust in this
//! module, so it is unit tested without Windows.
//!
//! Status rules (never age-based):
//! * PROBLEM — concrete evidence of a fault: a current PnP device error,
//!   a Code Integrity
//!   failure of a kernel driver, or a boot driver that failed to load and is
//!   not running now.
//! * WARNING — application crashes in driver modules, or display
//!   driver timeouts that recovered (TDR), a load failure in the past for a
//!   device that works now, an unsigned driver, a display adapter running on
//!   the Microsoft basic driver, a Code Integrity event for a user-mode
//!   component of the driver.
//! * OK — no such evidence. An old driver date alone is never a finding.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[cfg_attr(not(windows), allow(dead_code))]
pub const COLLECTOR_PS1: &[u8] = include_bytes!("../embedded/WinStateDiag/DriverAudit.ps1");
pub const SCHEMA: &str = "winstatediag.driver_audit/1";
#[cfg(windows)]
const OBSERVATIONS_PS1: &[u8] =
    include_bytes!("../embedded/WinStateDiag/DriverAuditObservations.ps1");

#[path = "driver_audit_conflicts.rs"]
pub mod conflicts;
#[path = "driver_audit_inventory.rs"]
pub mod inventory;
#[path = "driver_audit_support.rs"]
pub mod support;
/// Event look-back window passed to the collector.
pub const WINDOW_DAYS: u32 = 30;

// ---------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum Severity {
    #[default]
    Ok,
    Incomplete,
    Warning,
    Problem,
}

impl Severity {
    pub fn code(self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Incomplete => "INCOMPLETE",
            Severity::Warning => "WARNING",
            Severity::Problem => "PROBLEM",
        }
    }
    pub fn label_ru(self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Incomplete => "НЕПОЛНЫЕ ДАННЫЕ",
            Severity::Warning => "Внимание",
            Severity::Problem => "Проблема",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Category {
    Display,
    Chipset,
    Audio,
    Network,
    Storage,
    KernelDriver,
    Other,
}

impl Category {
    pub fn code(self) -> &'static str {
        match self {
            Category::Display => "display",
            Category::Chipset => "chipset",
            Category::Audio => "audio",
            Category::Network => "network",
            Category::Storage => "storage",
            Category::KernelDriver => "kernel_driver",
            Category::Other => "other",
        }
    }
}

/// One `DEV` record from the collector.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct RawDevice {
    pub class: String,
    pub name: String,
    pub manufacturer: String,
    pub provider: String,
    pub version: String,
    pub date: String,
    pub date_source: String,
    pub date_raw: String,
    pub inf: String,
    pub error_code: Option<u32>,
    pub pnp_source: String,
    pub pnp_query_error: String,
    pub signed: Option<bool>,
    pub pnp_id: String,
    pub service: String,
    #[serde(flatten)]
    pub properties: inventory::DeviceProperties,
}

/// One `SYS` record (Win32_SystemDriver).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawSysDriver {
    pub name: String,
    pub display_name: String,
    pub path: String,
    pub state: String,
    pub start_mode: String,
    /// "Kernel Driver", "File System Driver", ...
    pub service_type: String,
    /// Optional component policy; currently EnableLUA for luafv, never inferred from name.
    pub component_enabled: Option<bool>,
}

/// One `DRVFILE` record: read-only facts about the image of a driver named
/// in SCM 7026.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawDriverFile {
    pub service: String,
    pub path: String,
    pub exists: bool,
    /// Authenticode status ("Valid", "NotSigned", "HashMismatch", ...).
    pub signature: String,
    pub signer: String,
    pub company: String,
    pub version: String,
}

/// One `EVT` record.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawEvent {
    pub tag: String,
    pub id: u32,
    pub time: String,
    pub provider: String,
    pub props: Vec<String>,
    pub message: String,
    /// Windows event level: 1 critical, 2 error, 3 warning, 4 information.
    pub level: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawAudit {
    pub generated: String,
    pub window_days: u32,
    pub complete: bool,
    pub devices: Vec<RawDevice>,
    pub sys_drivers: Vec<RawSysDriver>,
    pub driver_files: Vec<RawDriverFile>,
    pub events: Vec<RawEvent>,
    pub errors: Vec<String>,
    /// v1.0 independent signature verification (`SIGCHK`).
    pub sig_checks: Vec<RawSigCheck>,
    /// v1.0 authoritative driver-package identity (`PKG`).
    pub packages: Vec<DriverPackage>,
    pub observations: inventory::Observations,
}

/// v1.0 `SIGCHK`: Authenticode facts of the image and the INF of a device
/// whose `Win32_PnPSignedDriver.IsSigned` is False.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RawSigCheck {
    pub pnp_id: String,
    pub image: String,
    pub image_status: String,
    pub image_signer: String,
    pub inf_status: String,
    pub inf_signer: String,
}

/// v1.0 `PKG`: one driver package (one PublishedName = one identity).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DriverPackage {
    pub published: String,
    pub original: String,
    pub provider: String,
    pub class: String,
    pub version: String,
    pub date: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EvidenceKind {
    PnpError,
    Crash,
    CodeIntegrity,
    BootDriverLoadFailure,
    DeviceLoadFailure,
    DisplayTimeout,
    Unsigned,
    /// v1.0: driver-package identity conflict (never a removal advice).
    PackageMapping,
    BasicDriver,
    Disabled,
    ExpectedInactive,
    /// v1.0: a crash dump names this kernel module (dump-driven Driver
    /// Audit extension; kernel-driver failure evidence, priority 2).
    BugcheckDump,
}

impl EvidenceKind {
    pub fn code(self) -> &'static str {
        match self {
            EvidenceKind::PnpError => "pnp_error",
            EvidenceKind::Crash => "crash",
            EvidenceKind::CodeIntegrity => "code_integrity",
            EvidenceKind::BootDriverLoadFailure => "boot_driver_load_failure",
            EvidenceKind::DeviceLoadFailure => "device_driver_load_failure",
            EvidenceKind::DisplayTimeout => "display_timeout_recovered",
            EvidenceKind::Unsigned => "unsigned_driver",
            EvidenceKind::PackageMapping => "package_mapping",
            EvidenceKind::BasicDriver => "basic_microsoft_driver",
            EvidenceKind::Disabled => "device_disabled",
            EvidenceKind::ExpectedInactive => "expected_inactive_driver",
            EvidenceKind::BugcheckDump => "bugcheck_dump_module",
        }
    }
}

/// A concrete, deduplicated piece of evidence.
#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    pub kind: EvidenceKind,
    pub severity: Severity,
    /// "Application / Application Error", "System / Display", "PnP" ...
    pub source: String,
    pub event_id: Option<u32>,
    pub first_seen: String,
    pub last_seen: String,
    pub count: u32,
    pub module: String,
    pub module_version: String,
    pub exception: String,
    pub process: String,
    /// Human-readable reason (Russian), shown in the UI and the report.
    pub reason: String,
}

impl Evidence {
    fn fact(kind: EvidenceKind, severity: Severity, source: &str, reason: String) -> Self {
        Self {
            kind,
            severity,
            source: source.into(),
            event_id: None,
            first_seen: String::new(),
            last_seen: String::new(),
            count: 1,
            module: String::new(),
            module_version: String::new(),
            exception: String::new(),
            process: String::new(),
            reason,
        }
    }

    fn dedup_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.kind.code(),
            self.event_id.unwrap_or(0),
            self.module.to_lowercase(),
            self.module_version,
            self.exception.to_lowercase(),
            self.process.to_lowercase()
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditItem {
    pub category: Category,
    /// Short label for the dashboard ("Intel UHD Graphics 630", "Аудио (Realtek)").
    pub label: String,
    pub device: String,
    pub vendor: String,
    pub provider: String,
    pub version: String,
    pub date: String,
    pub date_source: String,
    pub date_raw: String,
    pub inf: String,
    pub service: String,
    pub pnp_id: String,
    pub pnp_error_code: Option<u32>,
    pub pnp_source: String,
    pub pnp_query_error: String,
    pub signed: Option<bool>,
    pub status: Severity,
    pub evidence: Vec<Evidence>,
}

impl AuditItem {
    pub fn status_code(&self) -> &'static str {
        if self.status == Severity::Ok {
            if self.pnp_error_code == Some(45) {
                return "NOT_PRESENT";
            }
            match self.pnp_source.as_str() {
                "CfgMgr32.NOT_PRESENT" | "Win32_PnPEntity.Present=False" => return "NOT_PRESENT",
                "Win32_Printer.PRINT_QUEUE_NOT_PNP" => return "NOT_APPLICABLE",
                _ => {}
            }
        }
        self.status.code()
    }

    fn recompute_status(&mut self) {
        self.status = self
            .evidence
            .iter()
            .map(|e| e.severity)
            .max()
            .unwrap_or(Severity::Ok);
    }

    /// Adds evidence, merging duplicates (same kind/event/module/version/
    /// exception/process) into one entry with a count and first/last time.
    pub fn add_evidence(&mut self, mut ev: Evidence) {
        if ev.event_id.is_some()
            && (matches!(self.pnp_error_code, Some(22 | 45))
                || matches!(
                    self.pnp_source.as_str(),
                    "CfgMgr32.NOT_PRESENT" | "Win32_PnPEntity.Present=False"
                ))
        {
            ev.severity = Severity::Ok;
            ev.reason
                .push_str(" · История: устройство отключено или сейчас отсутствует.");
        }
        let key = ev.dedup_key();
        if let Some(existing) = self.evidence.iter_mut().find(|e| e.dedup_key() == key) {
            existing.count += ev.count;
            if !ev.first_seen.is_empty()
                && (existing.first_seen.is_empty() || ev.first_seen < existing.first_seen)
            {
                existing.first_seen = ev.first_seen.clone();
            }
            if ev.last_seen > existing.last_seen {
                existing.last_seen = ev.last_seen.clone();
            }
            existing.severity = existing.severity.max(ev.severity);
        } else {
            self.evidence.push(ev);
        }
        self.recompute_status();
    }

    /// Main reason for the status (most severe evidence first).
    pub fn primary_reason(&self) -> Option<&Evidence> {
        self.evidence
            .iter()
            .filter(|e| e.severity == self.status && self.status != Severity::Ok)
            .max_by_key(|e| e.count)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuditReport {
    pub generated: String,
    pub window_days: u32,
    pub complete: bool,
    pub devices_scanned: usize,
    pub device_inventory: Vec<RawDevice>,
    pub overall: Severity,
    /// Audited drivers: the relevant categories plus anything with evidence.
    pub items: Vec<AuditItem>,
    /// Evidence that could not be attributed to a present device/driver.
    /// Reported for context only; it never changes a status.
    pub unattributed: Vec<Evidence>,
    /// v1.0: Code Integrity findings that are not tied to a present device
    /// (user-mode blocked DLL / process image, unmapped kernel image). Kept
    /// as independent SOFTWARE / SECURITY findings: "no device mapping"
    /// means "not a device-driver finding", never "problem absent".
    pub software_findings: Vec<Evidence>,
    /// Drivers that are inactive by design (only an informational SCM 7026,
    /// intact Microsoft-signed image, valid configuration, no failures).
    /// Internal INFO: not an item, not counted, not in the text report.
    pub expected_inactive: Vec<Evidence>,
    pub errors: Vec<String>,
    pub analysis: std::sync::Arc<conflicts::Analysis>,
}

/// v1.1 RC: the event logs and queries the collector reads (DriverAudit.ps1).
/// Shown in the text / JSON report so every status names its sources.
pub const EVENT_SOURCES: &[&str] = &[
    "System / Service Control Manager 7026, 7000, 7001, 7009, 7011, 7023, 7024, 7031, 7034",
    "System / Schannel",
    "System / Microsoft-Windows-Kernel-PnP 219",
    "System / Display 4101",
    "Application / Application Error 1000",
    "Microsoft-Windows-CodeIntegrity/Operational 3001, 3002, 3004, 3033, 3063, 3077",
    "CIM Win32_PnPEntity, Win32_PnPSignedDriver, Win32_SystemDriver; Get-WindowsDriver",
];

pub fn generic_absent(item: &AuditItem) -> bool {
    let name = item.device.to_lowercase();
    item.status_code() == "NOT_PRESENT"
        && item.status == Severity::Ok
        && (name.contains("generic software device")
            || name.contains("универсальное программное устройство"))
}
impl AuditReport {
    pub fn scope_counts(&self) -> (usize, usize, usize) {
        let context = self
            .items
            .iter()
            .filter(|i| matches!(i.status_code(), "NOT_PRESENT" | "NOT_APPLICABLE"))
            .count();
        let ci = self
            .items
            .iter()
            .flat_map(|i| &i.evidence)
            .chain(&self.software_findings)
            .chain(&self.unattributed)
            .filter(|e| e.kind == EvidenceKind::CodeIntegrity && e.severity >= Severity::Warning)
            .count();
        let pnp = self
            .items
            .iter()
            .filter(|i| {
                i.evidence
                    .iter()
                    .any(|e| e.kind == EvidenceKind::PnpError && e.severity >= Severity::Warning)
            })
            .count();
        (pnp, ci, context)
    }
    pub fn context_summary(&self) -> String {
        format!(
            "Generic software device NOT_PRESENT: {}; здоровье NOT TESTED. Полные идентификаторы и исходные доказательства — в DriverAudit JSON.",
            self.items.iter().filter(|i| generic_absent(i)).count()
        )
    }
    pub fn scope_summary(&self) -> String {
        let (pnp, ci, context) = self.scope_counts();
        format!(
            "PnP: устройств с ошибками {pnp}; записи драйверов: проблем {}, предупреждений {}; Code Integrity: групп предупреждений {ci}; отсутствуют/не применимо: {context} (здоровье NOT TESTED)",
            self.count(Severity::Problem),
            self.count(Severity::Warning)
        )
    }
    pub fn package_inventory_status(&self) -> &'static str {
        if self
            .errors
            .iter()
            .any(|e| e.starts_with("Get-WindowsDriver:"))
        {
            "LIMITED"
        } else if self.complete {
            "COMPLETE"
        } else {
            "UNKNOWN"
        }
    }
    pub fn pnp_status(&self) -> &'static str {
        if self.devices_scanned == 0 {
            "NO_DATA"
        } else {
            self.overall.code()
        }
    }
    pub fn count(&self, s: Severity) -> usize {
        self.items
            .iter()
            .filter(|i| i.status == s && (s != Severity::Ok || i.status_code() == "OK"))
            .count()
    }

    /// v1.1 RC: why the collection cannot back an "OK": collector errors
    /// (access denied, query failure, unreadable log) and a run that did not
    /// reach its end marker. Empty means the evidence basis is complete.
    pub fn coverage_gaps(&self) -> Vec<String> {
        let mut gaps = self.errors.clone();
        if self.devices_scanned == 0
            || self
                .items
                .iter()
                .all(|i| matches!(i.status_code(), "NOT_PRESENT" | "NOT_APPLICABLE"))
        {
            gaps.push(if self.complete && self.errors.is_empty() {
                "PnP inventory completed, but no present devices were observed (NO DATA)".into()
            } else {
                "PnP inventory unavailable or incomplete: no present devices observed".into()
            });
        }
        for item in &self.items {
            if item
                .evidence
                .iter()
                .any(|e| e.severity == Severity::Incomplete)
            {
                gaps.push(format!(
                    "PnP UNKNOWN: {} [{}]; {}",
                    item.device, item.pnp_id, item.pnp_query_error
                ));
            }
        }
        if !self.complete {
            gaps.push("сбор не завершён (нет маркера окончания)".into());
        }
        gaps
    }

    pub fn combined_severity(&self) -> Severity {
        self.analysis
            .findings
            .iter()
            .filter(|f| f.timing == conflicts::Timing::Current)
            .fold(self.overall, |severity, f| {
                severity.max(match f.severity {
                    "PROBLEM" => Severity::Problem,
                    "WARNING" => Severity::Warning,
                    _ => Severity::Ok,
                })
            })
    }

    /// v1.1 RC: an OK with gaps in the evidence is not an OK. PROBLEM and
    /// WARNING stand on their own evidence and are never weakened.
    pub fn is_incomplete_ok(&self) -> bool {
        matches!(
            self.combined_severity(),
            Severity::Ok | Severity::Incomplete
        ) && !self.coverage_gaps().is_empty()
    }

    /// Verdict code for reports: OK / WARNING / PROBLEM / INCOMPLETE.
    pub fn verdict_code(&self) -> &'static str {
        if self.is_incomplete_ok() {
            "INCOMPLETE"
        } else {
            self.combined_severity().code()
        }
    }

    pub fn verdict_label_ru(&self) -> &'static str {
        if self.is_incomplete_ok() {
            "НЕПОЛНЫЕ ДАННЫЕ"
        } else {
            self.overall.label_ru()
        }
    }

    /// Event window "<from> — <to>" from the collector's own clock; the
    /// day count alone when the start time is unknown.
    pub fn window_text(&self) -> String {
        match window_start(&self.generated, self.window_days) {
            Some(from) => format!("{from} — {} ({} дн.)", self.generated, self.window_days),
            None => format!("{} дн.", self.window_days),
        }
    }
}

/// Metadata observation only: never changes driver health or PnP coverage.
fn driver_date_is_future(date: &str, generated: &str) -> bool {
    let iso = |s: &str| {
        s.len() == 10
            && s.bytes().enumerate().all(|(i, b)| {
                if i == 4 || i == 7 {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            })
    };
    generated
        .get(..10)
        .is_some_and(|today| iso(date) && iso(today) && date > today)
}

/// `generated` (yyyy-MM-ddTHH:mm:ss) minus `days`, as yyyy-MM-ddTHH:mm:ss.
fn window_start(generated: &str, days: u32) -> Option<String> {
    let (date, time) = generated.split_once('T')?;
    let mut it = date.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from civil (Howard Hinnant), then back.
    let civil = |y: i64, m: i64, d: i64| {
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146097 + doe - 719468
    };
    let z = civil(y, m, d) - days as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dd = doy - (153 * mp + 2) / 5 + 1;
    let mm = if mp < 10 { mp + 3 } else { mp - 9 };
    let yy = yoe + era * 400 + if mm <= 2 { 1 } else { 0 };
    Some(format!("{yy:04}-{mm:02}-{dd:02}T{time}"))
}

// ---------------------------------------------------------------------
// Parsing the collector output
// ---------------------------------------------------------------------

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
pub fn parse_collector_output(text: &str) -> RawAudit {
    let mut raw = RawAudit {
        window_days: WINDOW_DAYS,
        ..Default::default()
    };
    for line in text.lines() {
        parse_collector_line(line, &mut raw);
    }
    raw
}

fn parse_observation<T: serde::de::DeserializeOwned>(
    json: &str,
    source: &str,
    errors: &mut Vec<String>,
) -> Option<T> {
    match serde_json::from_str(json) {
        Ok(row) => Some(row),
        Err(err) => {
            let message = format!("{source}: malformed observation at column {}", err.column());
            if !errors.contains(&message) {
                errors.push(message);
            }
            None
        }
    }
}

fn extend_observations<T: serde::de::DeserializeOwned>(
    field: Option<&&str>,
    source: &str,
    rows: &mut Vec<T>,
    errors: &mut Vec<String>,
) {
    rows.extend(parse_observation(
        field.copied().unwrap_or_default(),
        source,
        errors,
    ));
}

fn parse_collector_line(line: &str, raw: &mut RawAudit) {
    let line = line.trim_start_matches('\u{feff}').trim_end_matches('\r');
    let f: Vec<&str> = line.split('\t').collect();
    let get = |i: usize| f.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
    match f.first().copied() {
        Some("META") => match get(1).as_str() {
            "generated" => raw.generated = get(2),
            "window_days" => raw.window_days = get(2).parse().unwrap_or(WINDOW_DAYS),
            "done" => raw.complete = true,
            _ => {}
        },
        Some("DEV") => raw.devices.push(RawDevice {
            class: get(1),
            name: get(2),
            manufacturer: get(3),
            provider: get(4),
            version: get(5),
            date: get(6),
            inf: get(7),
            error_code: get(8).parse().ok(),
            pnp_source: get(12),
            pnp_query_error: get(13),
            date_source: if get(14).is_empty() {
                "Win32_PnPSignedDriver.DriverDate (legacy)".into()
            } else {
                get(14)
            },
            date_raw: if get(15).is_empty() { get(6) } else { get(15) },
            signed: parse_bool(&get(9)),
            pnp_id: get(10),
            service: get(11),
            properties: if let Some(json) = f.get(16).filter(|s| !s.is_empty()) {
                parse_observation(json, "DEV properties", &mut raw.errors).unwrap_or_default()
            } else {
                inventory::DeviceProperties::default()
            },
        }),
        Some("SYS") => raw.sys_drivers.push(RawSysDriver {
            name: get(1),
            display_name: get(2),
            path: get(3),
            state: get(4),
            start_mode: get(5),
            service_type: get(6),
            component_enabled: parse_bool(&get(7)),
        }),
        Some("DRVFILE") => raw.driver_files.push(RawDriverFile {
            service: get(1),
            path: get(2),
            exists: parse_bool(&get(3)) == Some(true),
            signature: get(4),
            signer: get(5),
            company: get(6),
            version: get(7),
        }),
        Some("EVT") => raw.events.push(RawEvent {
            tag: get(1),
            id: get(2).parse().unwrap_or(0),
            time: get(3),
            provider: get(4),
            props: get(5).split(" | ").map(|s| s.trim().to_string()).collect(),
            message: get(6),
            level: get(7).parse().ok(),
        }),
        Some("SIGCHK") => raw.sig_checks.push(RawSigCheck {
            pnp_id: get(1),
            image: get(2),
            image_status: get(3),
            image_signer: get(4),
            inf_status: get(5),
            inf_signer: get(6),
        }),
        Some("PKG") => raw.packages.push(DriverPackage {
            published: get(1),
            original: get(2),
            provider: get(3),
            class: get(4),
            version: get(5),
            date: get(6),
        }),
        Some("EVT2") => {
            if let Some(record) = parse_observation::<inventory::EventRecord>(
                f.get(1).copied().unwrap_or_default(),
                "EVT2",
                &mut raw.errors,
            ) {
                if matches!(
                    record.tag.as_str(),
                    "APPCRASH" | "SCM7026" | "SCM7000" | "SCMERR" | "KPNP219" | "TDR4101" | "CI"
                ) {
                    raw.events.push(record.legacy());
                }
                raw.observations.events.push(record);
            }
        }
        Some("SERVICE2") => extend_observations(
            f.get(1),
            "SERVICE2",
            &mut raw.observations.services,
            &mut raw.errors,
        ),
        Some("AV2") => extend_observations(
            f.get(1),
            "AV2",
            &mut raw.observations.protection,
            &mut raw.errors,
        ),
        Some("CRYPTO2") => extend_observations(
            f.get(1),
            "CRYPTO2",
            &mut raw.observations.crypto,
            &mut raw.errors,
        ),
        Some("REF2") => extend_observations(
            f.get(1),
            "REF2",
            &mut raw.observations.references,
            &mut raw.errors,
        ),
        Some("COVER") => {
            raw.observations.coverage.insert(get(1), get(2));
        }
        Some("SYSTEM2") => {
            if let Some(identity) = parse_observation::<serde_json::Value>(
                f.get(1).copied().unwrap_or_default(),
                "SYSTEM2",
                &mut raw.errors,
            ) {
                let field = |key| identity[key].as_str().unwrap_or_default().to_owned();
                raw.observations.manufacturer = field("manufacturer");
                raw.observations.system_model = field("system_model");
                raw.observations.board_vendor = field("board_vendor");
                raw.observations.board_model = field("board_model");
                raw.observations.portable = identity["portable"].as_bool();
            }
        }
        Some("ERR") => raw.errors.push(format!("{}: {}", get(1), get(2))),
        _ => {}
    }
}

// ---------------------------------------------------------------------
// Categorisation and labels
// ---------------------------------------------------------------------

fn contains_any(hay: &str, needles: &[&str]) -> bool {
    let h = hay.to_lowercase();
    needles.iter().any(|n| h.contains(&n.to_lowercase()))
}

const VIRTUAL_NET: &[&str] = &[
    "wan miniport",
    "virtual",
    "kernel debug",
    "loopback",
    "hyper-v",
    "vpn",
    "tap-",
    "wintun",
    "wi-fi direct",
    "teredo",
    "6to4",
    "ip-https",
    "bluetooth device",
    "remote ndis",
];

const CHIPSET_KEYWORDS: &[&str] = &[
    "chipset",
    "smbus",
    "lpc",
    "espi",
    "pci express root",
    "management engine",
    "mei ",
    "serial io",
    "gpio",
    "host bridge",
    "dram",
    "spi (flash)",
    "thermal subsystem",
    "psp",
    "amd gpio",
    "platform",
    "pcie controller",
];

pub fn categorize(dev: &RawDevice) -> Category {
    let class = dev.class.to_ascii_lowercase();
    let name = &dev.name;
    let vendorish = format!("{} {}", dev.manufacturer, dev.provider);
    match class.as_str() {
        "display" => Category::Display,
        "scsiadapter" | "hdc" => Category::Storage,
        "net" => {
            if contains_any(name, VIRTUAL_NET) {
                Category::Other
            } else {
                Category::Network
            }
        }
        "media" => Category::Audio,
        "system" => {
            if contains_any(
                &vendorish,
                &["intel", "amd", "advanced micro devices", "nvidia"],
            ) && contains_any(name, CHIPSET_KEYWORDS)
            {
                Category::Chipset
            } else {
                Category::Other
            }
        }
        _ => Category::Other,
    }
}

/// Removes ®/™/(R)/(TM) and doubled spaces.
pub fn clean_name(name: &str) -> String {
    let mut s = name.to_string();
    for t in ["(R)", "(r)", "(TM)", "(tm)", "®", "™"] {
        s = s.replace(t, "");
    }
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_generic_vendor(v: &str) -> bool {
    let l = v.to_lowercase();
    l.is_empty()
        || l.starts_with("(standard")
        || l.starts_with("(стандарт")
        || l.contains("стандартн")
        || l == "microsoft"
        || l.starts_with("generic")
}

/// Best vendor name for a device: manufacturer unless generic, then the
/// driver provider, then "Microsoft".
pub fn vendor_of(dev: &RawDevice) -> String {
    let pick = if !is_generic_vendor(&dev.manufacturer) {
        dev.manufacturer.clone()
    } else if !is_generic_vendor(&dev.provider) {
        dev.provider.clone()
    } else if !dev.provider.is_empty() || !dev.manufacturer.is_empty() {
        "Microsoft".to_string()
    } else {
        String::new()
    };
    let first = clean_name(&pick);
    // "Intel Corporation" -> "Intel", "Realtek Semiconductor Corp." -> "Realtek"
    let short = first
        .split([' ', ','])
        .next()
        .unwrap_or_default()
        .to_string();
    if short.eq_ignore_ascii_case("advanced") {
        "AMD".into()
    } else {
        short
    }
}

fn short_label(cat: Category, dev: &RawDevice) -> String {
    let vendor = vendor_of(dev);
    let with_vendor = |base: &str| {
        if vendor.is_empty() {
            base.to_string()
        } else {
            format!("{base} ({vendor})")
        }
    };
    match cat {
        Category::Display => clean_name(&dev.name),
        Category::Chipset => with_vendor("Чипсет"),
        Category::Audio => with_vendor("Аудио"),
        Category::Network => {
            let kind = if contains_any(&dev.name, &["wi-fi", "wifi", "wireless", "wlan", "802.11"])
            {
                "Wi-Fi"
            } else {
                "Ethernet"
            };
            if vendor.is_empty() {
                format!("Сеть ({kind})")
            } else {
                format!("Сеть ({vendor} {kind})")
            }
        }
        Category::Storage => {
            let base = if contains_any(&dev.name, &["nvm", "nvme"]) {
                "NVMe"
            } else if contains_any(&dev.name, &["raid", "rst", "optane", "vmd"]) {
                "RAID/VMD"
            } else if contains_any(&dev.name, &["sata", "ahci"]) {
                "SATA"
            } else {
                "Накопители"
            };
            with_vendor(base)
        }
        Category::KernelDriver | Category::Other => clean_name(&dev.name),
    }
}

fn pnp_error_text(code: u32) -> &'static str {
    match code {
        1 => "устройство настроено неправильно",
        3 => "драйвер повреждён или не хватает ресурсов",
        10 => "устройство не может запуститься",
        12 => "недостаточно свободных ресурсов",
        14 => "требуется перезагрузка",
        18 => "требуется переустановка драйвера",
        19 => "повреждены сведения о конфигурации в реестре",
        21 => "устройство удаляется",
        28 => "драйверы не установлены",
        29 => "устройство отключено микропрограммой",
        31 => "Windows не может загрузить драйвер",
        32 => "служба драйвера отключена",
        37 => "драйвер вернул ошибку при инициализации",
        39 => "драйвер повреждён или отсутствует",
        40 => "повреждены сведения о службе драйвера в реестре",
        41 => "драйвер загружен, но устройство не найдено",
        43 => "устройство сообщило о сбое",
        48 => "драйвер заблокирован из-за известных проблем",
        52 => "не удалось проверить цифровую подпись драйвера",
        _ => "ошибка устройства",
    }
}

// ---------------------------------------------------------------------
// Module/driver -> device correlation
// ---------------------------------------------------------------------

/// User-mode and kernel components of display drivers, by file-name prefix.
const DISPLAY_MODULES: &[(&str, &[&str])] = &[
    (
        "intel",
        &[
            "igvk", "igd", "igc", "igx", "igfx", "ig9icd", "ig8icd", "ig7icd", "ig75icd", "ig4icd",
            "igxelp", "igxess",
        ],
    ),
    (
        "nvidia",
        &[
            "nvwgf",
            "nvldumd",
            "nvoglv",
            "nvd3dum",
            "nvapi",
            "nvcuda",
            "nvlddmkm",
            "nvgpucomp",
            "nvcuvid",
            "nvencodeapi",
            "nvumdshim",
            "nvppe",
            "nvofapi",
            "nvrtum",
        ],
    ),
    (
        "amd",
        &[
            "atiumd", "atidxx", "atiadl", "aticfx", "atio6axx", "atig6", "amdxc", "amdxx",
            "amdvlk", "amdkmdag", "amdkmdap", "amdihk", "atikmdag", "amdenc", "amfrt",
        ],
    ),
];

fn file_stem_lower(path_or_name: &str) -> String {
    let base = path_or_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path_or_name)
        .trim()
        .to_lowercase();
    match base.rsplit_once('.') {
        Some((stem, _)) => stem.to_string(),
        None => base,
    }
}

fn file_name(path_or_name: &str) -> String {
    path_or_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path_or_name)
        .trim()
        .to_string()
}

/// Vendor keyword of the display driver a module belongs to, if any.
pub fn display_vendor_for_module(module: &str) -> Option<&'static str> {
    let stem = file_stem_lower(module);
    DISPLAY_MODULES
        .iter()
        .find(|(_, prefixes)| prefixes.iter().any(|p| stem.starts_with(p)))
        .map(|(v, _)| *v)
}

fn device_matches_vendor(dev: &AuditItem, vendor: &str) -> bool {
    let hay = format!("{} {} {}", dev.device, dev.vendor, dev.provider).to_lowercase();
    match vendor {
        "amd" => hay.contains("amd") || hay.contains("advanced micro") || hay.contains("ati "),
        v => hay.contains(v),
    }
}

// ---------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------

/// Display validation only: raw compatibility metadata is retained unchanged.
pub fn is_numeric_driver_version(version: &str) -> bool {
    let parts: Vec<_> = version.trim().split('.').collect();
    (2..=4).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn item_from_device(cat: Category, dev: &RawDevice) -> AuditItem {
    AuditItem {
        category: cat,
        label: short_label(cat, dev),
        device: if dev.name.trim().is_empty() {
            if dev.pnp_id.trim().is_empty() {
                let label = short_label(cat, dev);
                if label.trim().is_empty() {
                    "PnP device (name unavailable)".into()
                } else {
                    label
                }
            } else {
                dev.pnp_id.clone()
            }
        } else {
            clean_name(&dev.name)
        },
        vendor: vendor_of(dev),
        provider: dev.provider.clone(),
        version: dev.version.clone(),
        date: dev.date.clone(),
        date_source: dev.date_source.clone(),
        date_raw: dev.date_raw.clone(),
        inf: dev.inf.clone(),
        service: dev.service.clone(),
        pnp_id: dev.pnp_id.clone(),
        pnp_error_code: dev.error_code,
        pnp_source: dev.pnp_source.clone(),
        pnp_query_error: dev.pnp_query_error.clone(),
        signed: dev.signed,
        status: Severity::Ok,
        evidence: Vec::new(),
    }
}

/// v1.0 signature semantics. `Win32_PnPSignedDriver.IsSigned = False` alone
/// is not proof (real cases: Aladdin, PowerShell 7 hosts returning empty
/// data). WARNING only when Authenticode confirms a missing / invalid
/// signature for an identified device; otherwise "not confirmed by the
/// current method" (information). A record without identity (no name, no
/// INF, no instance id) is INSUFFICIENT DATA, never "unsigned driver".
fn signature_evidence(dev: &RawDevice, checks: &[RawSigCheck]) -> Option<Evidence> {
    if dev.signed != Some(false) {
        return None;
    }
    let identified =
        !dev.name.trim().is_empty() || !dev.inf.trim().is_empty() || !dev.pnp_id.trim().is_empty();
    if !identified {
        return Some(Evidence::fact(
            EvidenceKind::Unsigned,
            Severity::Ok,
            "Win32_PnPSignedDriver",
            "НЕДОСТАТОЧНО ДАННЫХ: запись IsSigned=False без имени устройства, INF и InstanceId — подпись не оценивается".into(),
        ));
    }
    let valid = |s: &str| s.eq_ignore_ascii_case("Valid");
    let bad = |s: &str| {
        ["NotSigned", "HashMismatch", "NotTrusted", "Incompatible"]
            .iter()
            .any(|b| s.eq_ignore_ascii_case(b))
    };
    let chk = checks
        .iter()
        .find(|c| !c.pnp_id.is_empty() && c.pnp_id.eq_ignore_ascii_case(&dev.pnp_id));
    Some(match chk {
        Some(c) if valid(&c.image_status) || valid(&c.inf_status) => Evidence::fact(
            EvidenceKind::Unsigned,
            Severity::Ok,
            "Authenticode / каталог",
            format!(
                "IsSigned=False в Win32_PnPSignedDriver, но подпись подтверждена ({}: {}) — информация",
                if valid(&c.image_status) { "образ драйвера" } else { "каталог INF" },
                if valid(&c.image_status) { &c.image_signer } else { &c.inf_signer }
            ),
        ),
        Some(c) if bad(&c.image_status) && !valid(&c.inf_status) => Evidence::fact(
            EvidenceKind::Unsigned,
            Severity::Warning,
            "Authenticode",
            format!(
                "подпись драйвера не подтверждена Authenticode ({}; {}){}",
                c.image_status,
                if c.image.is_empty() { "образ н/д" } else { &c.image },
                if dev.inf.is_empty() { String::new() } else { format!("; INF {}", dev.inf) }
            ),
        ),
        _ => Evidence::fact(
            EvidenceKind::Unsigned,
            Severity::Ok,
            "Win32_PnPSignedDriver",
            "подпись не подтверждена текущим методом проверки (IsSigned=False; независимая проверка недоступна) — информация".into(),
        ),
    })
}

/// v1.0 package identity: one PublishedName (oemNN.inf) = one package. When
/// devices reference the same PublishedName with different providers, the
/// mapping is flagged (information) — no removal advice is ever derived.
fn package_conflicts(items: &mut [AuditItem], packages: &[DriverPackage]) {
    use std::collections::BTreeMap;
    let mut by_inf: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, it) in items.iter().enumerate() {
        let inf = it.inf.trim().to_ascii_lowercase();
        // Audited categories only (unrelated clean devices are not listed).
        if it.category != Category::Other && inf.starts_with("oem") && inf.ends_with(".inf") {
            by_inf.entry(inf).or_default().push(i);
        }
    }
    for (inf, idx) in by_inf {
        let mut providers: Vec<String> = idx
            .iter()
            .map(|&i| items[i].provider.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        providers.sort_by_key(|p| p.to_lowercase());
        providers.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        if providers.len() < 2 {
            continue;
        }
        let pkg = packages
            .iter()
            .find(|p| p.published.eq_ignore_ascii_case(&inf));
        let reason = format!(
            "КОНФЛИКТ СОПОСТАВЛЕНИЯ ПАКЕТА: {inf} указан для разных поставщиков ({}); пакет по данным Get-WindowsDriver: {} — сопоставление не подтверждено, рекомендаций по удалению нет",
            providers.join(", "),
            match pkg {
                Some(p) => format!("{} / {} / {}", p.original, p.provider, p.class),
                None => "н/д".into(),
            }
        );
        for &i in &idx {
            items[i].add_evidence(Evidence::fact(
                EvidenceKind::PackageMapping,
                Severity::Ok,
                "PKG",
                reason.clone(),
            ));
        }
    }
}

fn device_facts(item: &mut AuditItem, dev: &RawDevice) {
    if dev.properties.present == Some(false) && dev.error_code != Some(45) {
        item.pnp_source = "Win32_PnPEntity.Present=False".into();
    }
    if conflicts::absent(dev) {
        item.add_evidence(Evidence::fact(
            EvidenceKind::ExpectedInactive,
            Severity::Ok,
            &item.pnp_source,
            "NOT_PRESENT: текущее устройство отсутствует, состояние не проверялось".into(),
        ));
        return;
    }
    match dev.error_code {
        Some(0) => {}
        Some(24) => {
            item.add_evidence(Evidence::fact(EvidenceKind::PnpError, Severity::Warning, "PnP", "Код 24: устройство отсутствует, не работает или не имеет полного комплекта драйверов; текущая причина не подтверждена".into()));
        }
        None if dev.pnp_source == "Win32_Printer.PRINT_QUEUE_NOT_PNP" => {
            item.add_evidence(Evidence::fact(
                EvidenceKind::ExpectedInactive,
                Severity::Ok,
                &dev.pnp_source,
                "PnP NOT APPLICABLE: confirmed software print queue; queue health NOT TESTED"
                    .into(),
            ));
        }
        None => item.add_evidence(Evidence::fact(
            EvidenceKind::PnpError,
            Severity::Incomplete,
            "CIM Win32_PnPEntity",
            "PnP UNKNOWN: текущий код состояния не получен; неисправность не подтверждена".into(),
        )),
        Some(22) => item.add_evidence(Evidence::fact(
            EvidenceKind::Disabled,
            Severity::Ok,
            "PnP",
            "устройство отключено (код 22) — не считается неисправностью".into(),
        )),
        Some(code) => {
            let mut ev = Evidence::fact(
                EvidenceKind::PnpError,
                Severity::Problem,
                "PnP",
                format!(
                    "ошибка устройства PnP, код {code}: {}",
                    pnp_error_text(code)
                ),
            );
            ev.detail_code(code);
            item.add_evidence(ev);
        }
    }
    if item.category == Category::Display
        && (contains_any(&dev.name, &["basic display", "basic render"])
            || (dev.inf.eq_ignore_ascii_case("display.inf")
                && dev.provider.eq_ignore_ascii_case("microsoft")))
    {
        item.add_evidence(Evidence::fact(
            EvidenceKind::BasicDriver,
            Severity::Warning,
            "Win32_PnPSignedDriver",
            "видеоадаптер работает на базовом драйвере Microsoft — драйвер производителя не установлен"
                .into(),
        ));
    }
}

impl Evidence {
    fn detail_code(&mut self, code: u32) {
        self.exception = format!("CM_PROB {code}");
    }
    fn from_event(
        kind: EvidenceKind,
        severity: Severity,
        ev: &RawEvent,
        source: &str,
        reason: String,
    ) -> Self {
        Self {
            kind,
            severity,
            source: source.into(),
            event_id: Some(ev.id),
            first_seen: ev.time.clone(),
            last_seen: ev.time.clone(),
            count: 1,
            module: String::new(),
            module_version: String::new(),
            exception: String::new(),
            process: String::new(),
            reason,
        }
    }
}

pub const HISTORICAL_PREFIX: &str =
    "Историческая ошибка предыдущей версии — на текущий статус не влияет";

fn parse_version(v: &str) -> Option<Vec<u64>> {
    let parts: Option<Vec<u64>> = v.trim().split('.').map(|p| p.trim().parse().ok()).collect();
    parts.filter(|p| p.len() >= 2)
}

/// `Some(current version)` when the crashing module version is OLDER than
/// every matching installed display driver. Only for vendors whose user-mode
/// module version equals the driver version (Intel, NVIDIA); anything
/// unparsable, equal or newer stays a current problem.
fn superseded_by(
    vendor: &str,
    module_version: &str,
    targets: &[usize],
    items: &[AuditItem],
) -> Option<String> {
    if !matches!(vendor, "intel" | "nvidia") || targets.is_empty() {
        return None;
    }
    let old = parse_version(module_version)?;
    let mut current = None;
    for &i in targets {
        let installed = parse_version(&items[i].version)?;
        if installed <= old {
            return None;
        }
        current = Some(items[i].version.clone());
    }
    current
}

fn prop(ev: &RawEvent, i: usize) -> String {
    ev.props.get(i).cloned().unwrap_or_default()
}

fn normalise_exception(s: &str) -> String {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    if t.is_empty() {
        String::new()
    } else {
        format!("0x{}", t.to_uppercase())
    }
}

struct Ctx<'a> {
    items: Vec<AuditItem>,
    generated: &'a str,
    sys: &'a [RawSysDriver],
    observations: &'a inventory::Observations,
    files: &'a [RawDriverFile],
    events: &'a [RawEvent],
    unattributed: Vec<Evidence>,
    software_findings: Vec<Evidence>,
    expected_inactive: Vec<Evidence>,
}

impl Ctx<'_> {
    /// Items whose service / sys-driver name matches a driver name.
    fn by_driver_name(&self, driver: &str) -> Vec<usize> {
        let d = file_stem_lower(driver);
        if d.is_empty() {
            return Vec::new();
        }
        self.items
            .iter()
            .enumerate()
            .filter(|(_, it)| it.service.to_lowercase() == d)
            .map(|(i, _)| i)
            .collect()
    }

    fn sys_driver(&self, driver: &str) -> Option<&RawSysDriver> {
        let d = file_stem_lower(driver);
        self.sys.iter().find(|s| {
            s.name.to_lowercase() == d
                || file_stem_lower(&s.path) == d
                || s.display_name.eq_ignore_ascii_case(driver.trim())
        })
    }

    /// Kernel-driver item for a system driver not tied to a listed device.
    fn kernel_item(&mut self, driver: &str) -> usize {
        let sd = self.sys_driver(driver).cloned();
        let name = sd
            .as_ref()
            .map(|s| s.name.clone())
            .unwrap_or_else(|| file_stem_lower(driver));
        if let Some(i) = self.items.iter().position(|it| {
            it.category == Category::KernelDriver && it.service.eq_ignore_ascii_case(&name)
        }) {
            return i;
        }
        let display = sd
            .as_ref()
            .map(|s| s.display_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| name.clone());
        self.items.push(AuditItem {
            category: Category::KernelDriver,
            label: format!("Драйвер {}", file_name(driver)),
            device: display,
            vendor: String::new(),
            provider: String::new(),
            version: String::new(),
            date: String::new(),
            date_source: String::new(),
            date_raw: String::new(),
            inf: String::new(),
            service: name,
            pnp_id: String::new(),
            pnp_error_code: None,
            pnp_source: String::new(),
            pnp_query_error: String::new(),
            signed: None,
            status: Severity::Ok,
            evidence: Vec::new(),
        });
        self.items.len() - 1
    }

    /// Display items for a module/driver: exact driver-version match wins,
    /// otherwise every display device of that vendor.
    fn display_targets(&self, vendor: &str, version: &str) -> Vec<usize> {
        let candidates: Vec<usize> = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, it)| it.category == Category::Display && device_matches_vendor(it, vendor))
            .map(|(i, _)| i)
            .collect();
        let exact: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&i| !version.is_empty() && self.items[i].version == version)
            .collect();
        if exact.is_empty() { candidates } else { exact }
    }

    fn display_placeholder(&mut self, vendor: &str, module: &str) -> usize {
        let vendor_name = match vendor {
            "intel" => "Intel",
            "nvidia" => "NVIDIA",
            "amd" => "AMD",
            v => v,
        };
        self.items.push(AuditItem {
            category: Category::Display,
            label: format!("{vendor_name} Graphics"),
            device: format!("{vendor_name} Graphics (устройство не найдено, модуль {module})"),
            vendor: vendor_name.into(),
            provider: String::new(),
            version: String::new(),
            date: String::new(),
            date_source: String::new(),
            date_raw: String::new(),
            inf: String::new(),
            service: String::new(),
            pnp_id: String::new(),
            pnp_error_code: None,
            pnp_source: String::new(),
            pnp_query_error: String::new(),
            signed: None,
            status: Severity::Ok,
            evidence: Vec::new(),
        });
        self.items.len() - 1
    }

    fn attach(&mut self, targets: &[usize], ev: &Evidence) {
        for &i in targets {
            self.items[i].add_evidence(ev.clone());
        }
    }

    fn expected_inactive_note(&mut self, ev: Evidence) {
        let key = ev.dedup_key();
        if let Some(e) = self
            .expected_inactive
            .iter_mut()
            .find(|e| e.dedup_key() == key)
        {
            e.count += 1;
            if ev.first_seen < e.first_seen {
                e.first_seen = ev.first_seen;
            }
            if ev.last_seen > e.last_seen {
                e.last_seen = ev.last_seen;
            }
        } else {
            self.expected_inactive.push(ev);
        }
    }

    /// v1.0 independent software / security finding (Code Integrity not
    /// mapped to a device), aggregated by process + module + event.
    fn software_finding(&mut self, ev: Evidence) {
        let key = ev.dedup_key();
        if let Some(e) = self
            .software_findings
            .iter_mut()
            .find(|e| e.dedup_key() == key)
        {
            e.count += 1;
            if ev.first_seen < e.first_seen {
                e.first_seen = ev.first_seen;
            }
            if ev.last_seen > e.last_seen {
                e.last_seen = ev.last_seen;
            }
        } else {
            self.software_findings.push(ev);
        }
    }

    fn unattributed(&mut self, mut ev: Evidence) {
        // Context only: never changes a status.
        ev.severity = Severity::Ok;
        let key = ev.dedup_key();
        if let Some(e) = self.unattributed.iter_mut().find(|e| e.dedup_key() == key) {
            e.count += 1;
            if ev.first_seen < e.first_seen {
                e.first_seen = ev.first_seen;
            }
            if ev.last_seen > e.last_seen {
                e.last_seen = ev.last_seen;
            }
        } else {
            self.unattributed.push(ev);
        }
    }
}

/// Is this SCM 7026 driver inactive by design? `Ok(detail)` only when ALL
/// facts are confirmed; otherwise `Err(failed checks)` and the normal
/// severity rules apply. Driver state (e.g. STOPPED, exit code 31) is not a
/// fault on its own and is not part of the test.
fn expected_inactive_check(
    ctx: &Ctx<'_>,
    name: &str,
    ev: &RawEvent,
) -> Result<String, Vec<String>> {
    let mut failed = Vec::new();
    let stem = file_stem_lower(name);
    let Some(sd) = ctx.sys_driver(name) else {
        return Err(vec!["служба драйвера не найдена".into()]);
    };
    let disabled = sd.start_mode.eq_ignore_ascii_case("Disabled")
        || (sd.name.eq_ignore_ascii_case("luafv") && sd.component_enabled == Some(false));
    // The service name alone never suppresses an error. A policy-disabled luafv
    // needs both the current policy and the expected load-blocked error (1275).
    let policy_block = |e: &RawEvent| {
        e.tag == "SCM7000"
            && sd.name.eq_ignore_ascii_case("luafv")
            && sd.component_enabled == Some(false)
            && e.props
                .iter()
                .any(|p| matches!(p.trim(), "%%1275" | "1275" | "0x000004fb"))
    };
    let blocked_by_policy = policy_block(ev);
    if !(ev.tag == "SCM7026" && (ev.level == Some(4) || disabled)
        || ev.tag == "SCM7000" && blocked_by_policy)
    {
        failed.push("нет подтверждения штатного неактивного состояния".to_string());
    }
    if !matches!(
        sd.service_type.to_ascii_lowercase().as_str(),
        "kernel driver" | "file system driver"
    ) {
        failed.push(format!("тип службы «{}»", sd.service_type));
    }
    let image = file_name(&sd.path).to_lowercase();
    if !image.ends_with(".sys") || file_stem_lower(&image) != sd.name.to_lowercase() {
        failed.push(format!(
            "ImagePath «{}» не указывает на {}.sys",
            sd.path, sd.name
        ));
    }
    match ctx
        .files
        .iter()
        .find(|f| f.service.eq_ignore_ascii_case(&sd.name))
    {
        None => failed.push("нет сведений о файле драйвера".into()),
        Some(f) => {
            if !f.exists {
                let state = ctx
                    .observations
                    .services
                    .iter()
                    .find(|s| s.name.eq_ignore_ascii_case(&sd.name))
                    .map(|s| s.path_state);
                failed.push(if state == Some(inventory::FileState::Missing) {
                    format!("файл {} отсутствует", f.path)
                } else {
                    format!("наличие файла {} не подтверждено", f.path)
                });
            } else {
                if file_name(&f.path).to_lowercase() != image {
                    failed.push("файл не совпадает с ImagePath".into());
                }
                if !f.signature.eq_ignore_ascii_case("Valid") {
                    failed.push(format!("подпись: {}", f.signature));
                } else if !f.signer.to_lowercase().contains("microsoft") {
                    failed.push("подпись не Microsoft".into());
                }
            }
        }
    }
    let mentions = |e: &RawEvent| {
        e.props.iter().any(|p| {
            p.split(|c: char| c.is_whitespace() || c == ',' || c == '\\')
                .any(|t| {
                    let t = t.trim().to_lowercase();
                    t == stem || t == format!("{stem}.sys")
                })
                || p.trim().eq_ignore_ascii_case(sd.display_name.trim())
        })
    };
    if ctx.events.iter().any(|e| e.tag == "CI" && mentions(e)) {
        failed.push("есть события Code Integrity".into());
    }
    if ctx
        .events
        .iter()
        .any(|e| (e.tag == "SCM7000" || e.tag == "SCMERR") && mentions(e) && !policy_block(e))
    {
        failed.push("есть ошибки запуска службы (SCM 7000/7001/7009)".into());
    }
    if ctx
        .events
        .iter()
        .any(|e| e.tag == "SCM7026" && e.level != Some(4) && mentions(e) && !disabled)
    {
        failed.push("есть неинформационные события 7026".into());
    }
    if failed.is_empty() {
        let label = if sd.display_name.is_empty() {
            sd.name.clone()
        } else {
            sd.display_name.clone()
        };
        if disabled {
            return Ok(format!(
                "{label}: компонент отключён текущей конфигурацией (StartMode={}, EnableLUA={:?}); событие сохранено как контекст. Файл и подпись Microsoft проверены; работоспособность отключённого компонента не проверялась.",
                sd.start_mode, sd.component_enabled
            ));
        }
        Ok(format!(
            "{label}: драйвер сейчас неактивен (ожидаемо); файл, конфигурация и цифровая подпись Microsoft в порядке. Исправление не требуется."
        ))
    } else {
        Err(failed)
    }
}

fn apply_event(ctx: &mut Ctx<'_>, ev: &RawEvent) {
    match ev.tag.as_str() {
        "APPCRASH" => {
            // Application Error 1000: 0 app, 1 app version, 3 module,
            // 4 module version, 6 exception code, 11 module path.
            let module = prop(ev, 3);
            let Some(vendor) = display_vendor_for_module(&module) else {
                return; // not a driver component: not driver evidence
            };
            let version = prop(ev, 4);
            let exception = normalise_exception(&prop(ev, 6));
            let process = prop(ev, 0);
            let mut e = Evidence::from_event(
                EvidenceKind::Crash,
                Severity::Warning,
                ev,
                "Application / Application Error",
                format!(
                    "сбой приложения {process} в модуле видеодрайвера {module} {version}{}; сам по себе не подтверждает текущую неисправность GPU/драйвера; отсутствие TDR/LiveKernelEvent не доказывает исправность",
                    if exception.is_empty() {
                        String::new()
                    } else {
                        format!(" (исключение {exception})")
                    }
                ),
            );
            e.module = module.clone();
            e.module_version = version.clone();
            e.exception = exception;
            e.process = process;
            let mut targets = ctx.display_targets(vendor, &version);
            // A crash in an OLDER driver build than the one installed now
            // stays as evidence but no longer drives the current status.
            if let Some(current) = superseded_by(vendor, &version, &targets, &ctx.items) {
                e.severity = Severity::Ok;
                e.reason = format!("{HISTORICAL_PREFIX}: {} (установлен {current})", e.reason);
            }
            if targets.is_empty() {
                targets = vec![ctx.display_placeholder(vendor, &module)];
            }
            ctx.attach(&targets, &e);
        }
        "TDR4101" => {
            let driver = prop(ev, 0);
            let mut e = Evidence::from_event(
                EvidenceKind::DisplayTimeout,
                Severity::Warning,
                ev,
                "System / Display",
                format!("видеодрайвер {driver} перестал отвечать и был восстановлен (TDR)"),
            );
            e.module = driver.clone();
            let mut targets = ctx.by_driver_name(&driver);
            if targets.is_empty() {
                if let Some(v) = display_vendor_for_module(&driver) {
                    targets = ctx.display_targets(v, "");
                }
            }
            if targets.is_empty() {
                targets = ctx
                    .items
                    .iter()
                    .enumerate()
                    .filter(|(_, it)| it.category == Category::Display)
                    .map(|(i, _)| i)
                    .collect();
            }
            if targets.is_empty() {
                ctx.unattributed(e);
            } else {
                ctx.attach(&targets, &e);
            }
        }
        "SCM7026" => {
            // One event lists every boot/system-start driver that failed.
            let list = ev.props.join(" ");
            for name in list
                .split(|c: char| c.is_whitespace() || c == ',' || c == '|')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                // Semantic check: an informational 7026 for an intact,
                // Microsoft-signed, correctly configured kernel driver with no
                // related failures means "inactive by design" (e.g. the
                // Desktop Activity Moderator driver `dam`), not a fault.
                let failed_checks = match expected_inactive_check(ctx, name, ev) {
                    Ok(detail) => {
                        let mut e = Evidence::from_event(
                            EvidenceKind::ExpectedInactive,
                            Severity::Ok,
                            ev,
                            "System / Service Control Manager",
                            detail,
                        );
                        e.module = name.to_string();
                        ctx.expected_inactive_note(e);
                        continue;
                    }
                    Err(failed) => failed,
                };
                let running = ctx
                    .sys_driver(name)
                    .map(|s| s.state.eq_ignore_ascii_case("running"))
                    .unwrap_or(false);
                let active_start = ctx.sys_driver(name).is_some_and(|s| {
                    matches!(
                        s.start_mode.to_ascii_lowercase().as_str(),
                        "boot" | "system"
                    )
                });
                let recent = crate::diag_state::recent(&ev.time, ctx.generated);
                let (sev, tail) = if running || !active_start || !recent {
                    (
                        Severity::Warning,
                        if running {
                            "; сейчас драйвер работает"
                        } else {
                            "; прошлое событие или запуск по требованию; текущая неисправность не подтверждена"
                        },
                    )
                } else {
                    (Severity::Problem, "; сейчас драйвер не запущен")
                };
                let mut e = Evidence::from_event(
                    EvidenceKind::BootDriverLoadFailure,
                    sev,
                    ev,
                    "System / Service Control Manager",
                    format!(
                        "драйвер {name} не загрузился при старте системы{tail}{}",
                        if failed_checks.is_empty() {
                            String::new()
                        } else {
                            format!(" (проверка: {})", failed_checks.join("; "))
                        }
                    ),
                );
                e.module = name.to_string();
                let mut targets = ctx.by_driver_name(name);
                if targets.is_empty() {
                    if ctx.sys_driver(name).is_none() {
                        // v1.1 RC: a load failure inside the window is a
                        // confirmed failure even when the driver is no longer
                        // registered (or the driver list was unreadable):
                        // past load failure -> WARNING, never a silent OK.
                        e.severity = Severity::Warning;
                        e.reason = format!(
                            "драйвер {name} не загрузился при старте системы; сейчас драйвер не найден в списке системных драйверов (прошлый сбой загрузки)"
                        );
                    }
                    targets = vec![ctx.kernel_item(name)];
                }
                ctx.attach(&targets, &e);
            }
        }
        "SCM7000" => {
            // Only kernel drivers count; ordinary services are out of scope.
            let display = prop(ev, 0);
            let Some(sd) = ctx.sys_driver(&display).cloned() else {
                return;
            };
            if let Ok(detail) = expected_inactive_check(ctx, &sd.name, ev) {
                let mut e = Evidence::from_event(
                    EvidenceKind::ExpectedInactive,
                    Severity::Ok,
                    ev,
                    "System / Service Control Manager",
                    detail,
                );
                e.module = sd.name.clone();
                let mut targets = ctx.by_driver_name(&sd.name);
                if targets.is_empty() {
                    targets.push(ctx.kernel_item(&sd.name));
                }
                ctx.attach(&targets, &e);
                ctx.expected_inactive_note(e);
                return;
            }
            let running = sd.state.eq_ignore_ascii_case("running");
            let mut e = Evidence::from_event(
                EvidenceKind::BootDriverLoadFailure,
                if running
                    || !matches!(
                        sd.start_mode.to_ascii_lowercase().as_str(),
                        "boot" | "system"
                    )
                    || !crate::diag_state::recent(&ev.time, ctx.generated)
                {
                    Severity::Warning
                } else {
                    Severity::Problem
                },
                ev,
                "System / Service Control Manager",
                format!(
                    "не удалось запустить драйвер {} ({}){}",
                    sd.name,
                    prop(ev, 1),
                    if running {
                        "; сейчас драйвер работает"
                    } else {
                        ""
                    }
                ),
            );
            e.module = sd.name.clone();
            let mut targets = ctx.by_driver_name(&sd.name);
            if targets.is_empty() {
                targets = vec![ctx.kernel_item(&sd.name)];
            }
            ctx.attach(&targets, &e);
        }
        "KPNP219" => {
            // "The driver \Driver\X failed to load for the device Y".
            let driver = ev
                .props
                .iter()
                .find(|p| p.to_lowercase().starts_with("\\driver\\"))
                .map(|p| p["\\Driver\\".len()..].to_string())
                .unwrap_or_default();
            let device = ev
                .props
                .iter()
                .find(|p| p.contains('\\') && !p.to_lowercase().starts_with("\\driver\\"))
                .cloned()
                .unwrap_or_default();
            let target = ctx
                .items
                .iter()
                .position(|it| !it.pnp_id.is_empty() && it.pnp_id.eq_ignore_ascii_case(&device));
            let mut e = Evidence::from_event(
                EvidenceKind::DeviceLoadFailure,
                Severity::Warning,
                ev,
                "System / Kernel-PnP",
                format!("драйвер {driver} не удалось загрузить для устройства"),
            );
            e.module = driver;
            match target {
                Some(i) => {
                    // Current error -> confirmed fault. v0.4.2 (confirmed on
                    // several real machines): a historical 219 for a device
                    // that exists now with PnP ErrorCode 0 is HISTORICAL /
                    // INFO — kept visible as evidence, but it does not by
                    // itself raise the audit to WARNING, whatever the event
                    // count. Any other current trouble on the same device is
                    // its own evidence and still drives the status. An
                    // unknown current PnP state stays WARNING (fail closed).
                    match ctx.items[i].pnp_error_code {
                        Some(c) if c != 0 && c != 22 => e.severity = Severity::Problem,
                        Some(0) => {
                            e.severity = Severity::Ok;
                            e.reason.push_str(
                                " (исторически; сейчас устройство работает, код PnP 0 — информация)",
                            );
                        }
                        _ => e
                            .reason
                            .push_str(" (в прошлом; текущее состояние устройства не подтверждено)"),
                    }
                    ctx.items[i].add_evidence(e);
                }
                None => ctx.unattributed(e),
            }
        }
        "CI" => {
            // v1.0: the blocked image can be a .sys, a .dll or a process
            // image (.exe, e.g. CI 3004 DefenderSessionHelper.exe); a record
            // with an image is never dropped.
            let image = |exts: &[&str]| {
                ev.props
                    .iter()
                    .find(|p| {
                        let l = p.to_lowercase();
                        exts.iter().any(|x| l.ends_with(x))
                    })
                    .cloned()
            };
            let file = image(&[".sys", ".dll"])
                .or_else(|| image(&[".exe"]))
                .unwrap_or_default();
            if file.is_empty() {
                return;
            }
            let process = ev
                .props
                .iter()
                .filter(|p| p.to_lowercase().ends_with(".exe"))
                .map(|p| file_name(p))
                .find(|p| !p.eq_ignore_ascii_case(&file_name(&file)))
                .or_else(|| {
                    file.to_lowercase()
                        .ends_with(".exe")
                        .then(|| file_name(&file))
                })
                .unwrap_or_default();
            let fname = file_name(&file);
            let is_kernel = fname.to_lowercase().ends_with(".sys");
            let mut e = Evidence::from_event(
                EvidenceKind::CodeIntegrity,
                if is_kernel
                    && !matches!(ev.id, 3033 | 3063)
                    && crate::diag_state::recent(&ev.time, ctx.generated)
                {
                    Severity::Problem
                } else {
                    Severity::Warning
                },
                ev,
                "Microsoft-Windows-CodeIntegrity/Operational",
                format!(
                    "Code Integrity (событие {}): {} не прошёл проверку целостности/подписи{}",
                    ev.id,
                    fname,
                    if process.is_empty() {
                        String::new()
                    } else {
                        format!(" в процессе {process}")
                    }
                ),
            );
            if matches!(ev.id, 3033 | 3063) {
                e.reason.push_str("; SECURITY: политика уровня подписи/блокировки; не доказательство неисправности устройства");
            }
            if !crate::diag_state::recent(&ev.time, ctx.generated) {
                e.reason
                    .push_str("; HISTORICAL_OR_UNDATED: текущая неисправность не подтверждена");
            }
            e.module = fname.clone();
            e.process = process;
            let mut targets = ctx.by_driver_name(&fname);
            if targets.is_empty() {
                if let Some(v) = display_vendor_for_module(&fname) {
                    targets = ctx.display_targets(v, "");
                }
            }
            if targets.is_empty() && is_kernel {
                if ctx.sys_driver(&fname).is_none() {
                    // v1.1 RC: kernel CI failure for a driver that is not
                    // registered now: a confirmed in-window failure (WARNING),
                    // not only a side note that leaves the audit OK.
                    e.severity = Severity::Warning;
                    e.reason.push_str(
                        "; драйвер сейчас не найден в списке системных драйверов (прошлый сбой)",
                    );
                }
                targets = vec![ctx.kernel_item(&fname)];
            }
            if targets.is_empty() {
                // Not a device-driver finding — but still a finding.
                e.reason = format!(
                    "{}: {}",
                    if is_kernel {
                        "KERNEL CI (без привязки к устройству)"
                    } else {
                        "SOFTWARE / SECURITY"
                    },
                    e.reason
                );
                ctx.software_finding(e);
            } else {
                ctx.attach(&targets, &e);
            }
        }
        _ => {}
    }
}

/// Turns raw collector records into the audit report.
pub fn classify(raw: &RawAudit) -> AuditReport {
    let mut ctx = Ctx {
        items: Vec::new(),
        generated: &raw.generated,
        sys: &raw.sys_drivers,
        observations: &raw.observations,
        files: &raw.driver_files,
        events: &raw.events,
        unattributed: Vec::new(),
        software_findings: Vec::new(),
        expected_inactive: Vec::new(),
    };
    let mut scanned = 0usize;
    for dev in &raw.devices {
        // All enumerated records stay accounted for, including phantom devices.
        scanned += 1;
        let cat = categorize(dev);
        let mut item = item_from_device(cat, dev);
        device_facts(&mut item, dev);
        if let Some(e) = item
            .evidence
            .iter_mut()
            .find(|e| e.kind == EvidenceKind::PnpError)
        {
            if !dev.pnp_source.is_empty() {
                e.source = dev.pnp_source.clone();
            }
            if !dev.pnp_query_error.is_empty() {
                e.reason.push_str(&format!("; {}", dev.pnp_query_error));
            }
        }
        if !conflicts::absent(dev)
            && let Some(e) = signature_evidence(dev, &raw.sig_checks)
        {
            item.add_evidence(e);
        }
        // Every device is kept for event correlation (service / instance id
        // match); clean devices outside the relevant categories are dropped
        // after the events are applied.
        ctx.items.push(item);
    }
    let mut events: Vec<&RawEvent> = raw.events.iter().collect();
    events.sort_by(|a, b| a.time.cmp(&b.time));
    for ev in events {
        apply_event(&mut ctx, ev);
    }
    package_conflicts(&mut ctx.items, &raw.packages);
    let mut items: Vec<AuditItem> = ctx.items.into_iter().collect();
    items.sort_by(|a, b| {
        b.status
            .cmp(&a.status)
            .then(a.category.cmp(&b.category))
            .then(a.label.cmp(&b.label))
    });
    let overall = items.iter().map(|i| i.status).max().unwrap_or(Severity::Ok);
    AuditReport {
        generated: raw.generated.clone(),
        window_days: raw.window_days,
        complete: raw.complete,
        devices_scanned: scanned,
        device_inventory: enrich_inventory(raw),
        overall,
        analysis: conflicts::correlate(raw, &items, &ctx.expected_inactive).into(),
        items,
        unattributed: ctx.unattributed,
        software_findings: ctx.software_findings,
        expected_inactive: ctx.expected_inactive,
        errors: raw.errors.clone(),
    }
}

fn enrich_inventory(raw: &RawAudit) -> Vec<RawDevice> {
    use std::collections::BTreeMap;
    let packages: BTreeMap<_, _> = raw
        .packages
        .iter()
        .map(|p| (p.published.to_ascii_lowercase(), p))
        .collect();
    let services: BTreeMap<_, _> = raw
        .observations
        .services
        .iter()
        .map(|s| (s.name.to_ascii_lowercase(), s))
        .collect();
    let files: BTreeMap<_, _> = raw
        .driver_files
        .iter()
        .map(|f| (f.service.to_ascii_lowercase(), f))
        .collect();
    let checks: BTreeMap<_, _> = raw
        .sig_checks
        .iter()
        .map(|s| (s.pnp_id.to_ascii_lowercase(), s))
        .collect();
    raw.devices
        .iter()
        .cloned()
        .map(|mut dev| {
            let facts = &mut dev.properties;
            facts.identify();
            if facts.present.is_none() {
                if dev.error_code == Some(45) || dev.pnp_source == "CfgMgr32.NOT_PRESENT" {
                    facts.present = Some(false);
                } else if dev.pnp_source == "CfgMgr32.CM_Get_DevNode_Status" {
                    facts.present = Some(true);
                }
            }
            if let Some(p) = packages.get(&dev.inf.to_ascii_lowercase()) {
                facts.original_inf.clone_from(&p.original);
                facts
                    .sources
                    .push("Get-WindowsDriver / package identity".into());
            }
            if let Some(s) = services.get(&dev.service.to_ascii_lowercase())
                && !s.path.is_empty()
            {
                facts.image_path.clone_from(&s.path);
                facts.sources.push(s.source.clone());
            }
            if let Some(file) = files.get(&dev.service.to_ascii_lowercase())
                && file.exists
                && !file.path.is_empty()
                && (facts.image_path.is_empty()
                    || facts.image_path.eq_ignore_ascii_case(&file.path))
            {
                facts.image_path.clone_from(&file.path);
                facts.image_signature.clone_from(&file.signature);
                if !file.signer.is_empty() {
                    facts.signer.clone_from(&file.signer);
                }
                facts.sources.push("Authenticode / driver image".into());
            }
            if let Some(s) = checks.get(&dev.pnp_id.to_ascii_lowercase()) {
                facts.image_signature.clone_from(&s.image_status);
                if !s.image_signer.is_empty() {
                    facts.signer.clone_from(&s.image_signer);
                }
                if !s.image.is_empty() {
                    facts.image_path.clone_from(&s.image);
                }
                facts.sources.push("Authenticode".into());
            }
            dev
        })
        .collect()
}

// ---------------------------------------------------------------------
// Dashboard summary
// ---------------------------------------------------------------------

fn representative_score(it: &AuditItem) -> i32 {
    let n = it.device.to_lowercase();
    match it.category {
        Category::Chipset => {
            if n.contains("chipset") {
                0
            } else if n.contains("management engine") || n.contains("mei") {
                1
            } else if n.contains("smbus") || n.contains("lpc") || n.contains("espi") {
                2
            } else {
                5
            }
        }
        Category::Audio => {
            let v = it.vendor.to_lowercase();
            if v == "microsoft"
                || v == "nvidia"
                || n.contains("display audio")
                || n.contains("hdmi")
            {
                5
            } else {
                0
            }
        }
        Category::Network => {
            if contains_any(&n, &["wi-fi", "wifi", "wireless", "wlan", "802.11"]) {
                0
            } else {
                1
            }
        }
        Category::Storage => {
            if n.contains("nvm") {
                0
            } else if contains_any(&n, &["raid", "vmd", "rst"]) {
                1
            } else if contains_any(&n, &["sata", "ahci"]) {
                2
            } else {
                5
            }
        }
        Category::Display => {
            if contains_any(&n, &["basic display", "basic render"]) {
                5
            } else {
                0
            }
        }
        _ => 5,
    }
}

/// Compact, meaningful rows for the dashboard card: every non-OK item, plus
/// one representative per core category (up to two GPUs), ordered by
/// category; limited to `max`. Returns the rows and how many flagged items
/// did not fit.
pub fn summary_rows(report: &AuditReport, max: usize) -> (Vec<&AuditItem>, usize) {
    let mut chosen: Vec<&AuditItem> = report
        .items
        .iter()
        .filter(|i| i.status != Severity::Ok)
        .collect();
    let core = [
        (Category::Display, 2usize),
        (Category::Chipset, 1),
        (Category::Audio, 1),
        (Category::Network, 1),
        (Category::Storage, 1),
    ];
    for (cat, want) in core {
        let have = chosen.iter().filter(|i| i.category == cat).count();
        if have >= want {
            continue;
        }
        let mut pool: Vec<&AuditItem> = report
            .items
            .iter()
            .filter(|i| i.category == cat && i.status == Severity::Ok)
            .collect();
        pool.sort_by_key(|i| (representative_score(i), i.label.clone()));
        chosen.extend(pool.into_iter().take(want - have));
    }
    // Flagged items keep priority when truncating.
    chosen.sort_by(|a, b| b.status.cmp(&a.status).then(a.category.cmp(&b.category)));
    let flagged_total = chosen.iter().filter(|i| i.status != Severity::Ok).count();
    let mut rows: Vec<&AuditItem> = chosen.into_iter().take(max).collect();
    let flagged_shown = rows.iter().filter(|i| i.status != Severity::Ok).count();
    rows.sort_by(|a, b| a.category.cmp(&b.category).then(b.status.cmp(&a.status)));
    (rows, flagged_total - flagged_shown)
}

// ---------------------------------------------------------------------
// Report serialisation
// ---------------------------------------------------------------------

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(s: &str) -> String {
    if s.is_empty() {
        "null".into()
    } else {
        json_str(s)
    }
}

fn evidence_json(e: &Evidence, ind: &str) -> String {
    format!(
        "{ind}{{\"kind\": {}, \"severity\": {}, \"source\": {}, \"event_id\": {}, \"first_seen\": {}, \"last_seen\": {}, \"count\": {}, \"module\": {}, \"module_version\": {}, \"exception\": {}, \"process\": {}, \"reason\": {}}}",
        json_str(e.kind.code()),
        json_str(if e.kind == EvidenceKind::ExpectedInactive {
            "INFO"
        } else {
            e.severity.code()
        }),
        json_str(&e.source),
        e.event_id
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".into()),
        json_opt_str(&e.first_seen),
        json_opt_str(&e.last_seen),
        e.count,
        json_opt_str(&e.module),
        json_opt_str(&e.module_version),
        json_opt_str(&e.exception),
        json_opt_str(&e.process),
        json_str(&e.reason),
    )
}

/// Structured report for the diagnostic ZIP (schema `SCHEMA`). Every item
/// says which device, which driver/version, the status and why, with the
/// concrete evidence and its source.
pub fn to_json(r: &AuditReport) -> String {
    let mut o = String::new();
    o.push_str("{\n");
    let (pnp, ci, context) = r.scope_counts();
    let _ = writeln!(
        o,
        "  \"scope_counts\": {{\"pnp_issue_devices\": {pnp}, \"code_integrity_warning_groups\": {ci}, \"not_present_or_not_applicable\": {context}}},"
    );

    let _ = writeln!(o, "  \"scope_summary\": {},", json_str(&r.scope_summary()));
    let _ = writeln!(o, "  \"schema\": {},", json_str(SCHEMA));
    let _ = writeln!(
        o,
        "  \"producer_version\": {},",
        json_str(crate::APP_VERSION)
    );
    let _ = writeln!(o, "  \"pnp_status\": {},", json_str(r.pnp_status()));
    let _ = writeln!(
        o,
        "  \"package_inventory_status\": {},",
        json_str(r.package_inventory_status())
    );
    let _ = writeln!(o, "  \"generated\": {},", json_opt_str(&r.generated));
    let _ = writeln!(o, "  \"window_days\": {},", r.window_days);
    let _ = writeln!(o, "  \"collection_complete\": {},", r.complete);
    let _ = writeln!(o, "  \"devices_scanned\": {},", r.devices_scanned);
    let _ = writeln!(o, "  \"overall\": {},", json_str(r.verdict_code()));
    let _ = writeln!(o, "  \"verdict\": {},", json_str(r.verdict_code()));
    let _ = writeln!(o, "  \"event_window\": {},", json_str(&r.window_text()));
    let _ = writeln!(
        o,
        "  \"event_sources\": [{}],",
        EVENT_SOURCES
            .iter()
            .map(|x| json_str(x))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(
        o,
        "  \"coverage_gaps\": [{}],",
        r.coverage_gaps()
            .iter()
            .map(|x| json_str(x))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(
        o,
        "  \"counts\": {{\"problem\": {}, \"warning\": {}, \"ok\": {}}},",
        r.count(Severity::Problem),
        r.count(Severity::Warning),
        r.count(Severity::Ok)
    );
    let _ = writeln!(
        o,
        "  \"status_rules\": {},",
        json_str(
            "PROBLEM requires concrete fault evidence (current PnP error, kernel Code Integrity failure, boot driver not loaded); WARNING includes application crashes in driver modules and recovered display timeouts, not proof of a current device fault. Unknown PnP is INCOMPLETE; driver age alone is never a finding."
        )
    );
    let inventory = serde_json::to_string(&r.device_inventory).unwrap_or_else(|_| "null".into());
    let _ = writeln!(o, "  \"device_inventory\": {inventory},");
    o.push_str("  \"items\": [");
    for (n, it) in r.items.iter().enumerate() {
        o.push_str(if n == 0 { "\n" } else { ",\n" });
        o.push_str("    {\n");
        let _ = writeln!(o, "      \"category\": {},", json_str(it.category.code()));
        let _ = writeln!(o, "      \"label\": {},", json_str(&it.label));
        let _ = writeln!(o, "      \"device\": {},", json_str(&it.device));
        let _ = writeln!(o, "      \"vendor\": {},", json_opt_str(&it.vendor));
        let _ = writeln!(
            o,
            "      \"driver_provider\": {},",
            json_opt_str(&it.provider)
        );
        let _ = writeln!(
            o,
            "      \"driver_version\": {},",
            json_opt_str(if is_numeric_driver_version(&it.version) {
                &it.version
            } else {
                ""
            })
        );
        let _ = writeln!(
            o,
            "      \"driver_version_raw\": {},",
            json_opt_str(&it.version)
        );
        let _ = writeln!(o, "      \"driver_date\": {},", json_opt_str(&it.date));
        let _ = writeln!(
            o,
            "      \"driver_date_in_future\": {},",
            driver_date_is_future(&it.date, &r.generated)
        );
        let _ = writeln!(
            o,
            "      \"driver_date_source\": {},",
            json_opt_str(&it.date_source)
        );
        let _ = writeln!(
            o,
            "      \"driver_date_raw_cim\": {},",
            json_opt_str(&it.date_raw)
        );
        let _ = writeln!(o, "      \"inf\": {},", json_opt_str(&it.inf));
        let _ = writeln!(o, "      \"service\": {},", json_opt_str(&it.service));
        let _ = writeln!(o, "      \"pnp_device_id\": {},", json_opt_str(&it.pnp_id));
        let _ = writeln!(o, "      \"pnp_source\": {},", json_opt_str(&it.pnp_source));
        let _ = writeln!(
            o,
            "      \"pnp_query_error\": {},",
            json_opt_str(&it.pnp_query_error)
        );
        let _ = writeln!(
            o,
            "      \"pnp_error_code\": {},",
            it.pnp_error_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "null".into())
        );
        let _ = writeln!(
            o,
            "      \"signed\": {},",
            it.signed
                .map(|b| b.to_string())
                .unwrap_or_else(|| "null".into())
        );
        let _ = writeln!(o, "      \"status\": {},", json_str(it.status_code()));
        let reasons: Vec<String> = it
            .evidence
            .iter()
            .filter(|e| e.severity == it.status && it.status != Severity::Ok)
            .map(|e| json_str(&e.reason))
            .collect();
        let _ = writeln!(o, "      \"status_reasons\": [{}],", reasons.join(", "));
        o.push_str("      \"evidence\": [");
        for (k, e) in it.evidence.iter().enumerate() {
            o.push_str(if k == 0 { "\n" } else { ",\n" });
            o.push_str(&evidence_json(e, "        "));
        }
        o.push_str(if it.evidence.is_empty() {
            "]\n"
        } else {
            "\n      ]\n"
        });
        o.push_str("    }");
    }
    o.push_str(if r.items.is_empty() {
        "],\n"
    } else {
        "\n  ],\n"
    });
    o.push_str("  \"expected_inactive_drivers\": [");
    for (k, e) in r.expected_inactive.iter().enumerate() {
        o.push_str(if k == 0 { "\n" } else { ",\n" });
        o.push_str(&evidence_json(e, "    "));
    }
    o.push_str(if r.expected_inactive.is_empty() {
        "],\n"
    } else {
        "\n  ],\n"
    });
    o.push_str("  \"software_security_findings\": [");
    for (k, e) in r.software_findings.iter().enumerate() {
        o.push_str(if k == 0 { "\n" } else { ",\n" });
        o.push_str(&evidence_json(e, "    "));
    }
    o.push_str(if r.software_findings.is_empty() {
        "],\n"
    } else {
        "\n  ],\n"
    });
    o.push_str("  \"unattributed_evidence\": [");
    for (k, e) in r.unattributed.iter().enumerate() {
        o.push_str(if k == 0 { "\n" } else { ",\n" });
        o.push_str(&evidence_json(e, "    "));
    }
    o.push_str(if r.unattributed.is_empty() {
        "],\n"
    } else {
        "\n  ],\n"
    });
    let _ = writeln!(o, "  \"driver_audit_revision\": 2,");
    let analysis = serde_json::to_string(&*r.analysis).expect("A5 evidence is serializable");
    let _ = writeln!(o, "  \"analysis\": {analysis},");
    let errs: Vec<String> = r.errors.iter().map(|e| json_str(e)).collect();
    let _ = writeln!(o, "  \"collection_errors\": [{}]", errs.join(", "));
    o.push_str("}\n");
    o
}

/// Human-readable companion to the JSON (same facts).
pub fn to_text(r: &AuditReport) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "WinStateDiag {} — Проверка драйверов",
        crate::APP_VERSION
    );
    let _ = writeln!(o, "{}", r.scope_summary());
    let _ = writeln!(o, "Сформировано: {}", r.generated);
    let _ = writeln!(
        o,
        "Устройства PnP: {}; покрытие пакетов драйверов: {}",
        r.pnp_status(),
        r.package_inventory_status()
    );
    let _ = writeln!(
        o,
        "Итог: {}  (проблем: {}, предупреждений: {}, без замечаний: {}); устройств просмотрено: {}; окно событий: {}",
        r.verdict_label_ru(),
        r.count(Severity::Problem),
        r.count(Severity::Warning),
        r.count(Severity::Ok),
        r.devices_scanned,
        r.window_text()
    );
    let _ = writeln!(o, "Источники событий: {}", EVENT_SOURCES.join("; "));
    let gaps = r.coverage_gaps();
    if !gaps.is_empty() {
        let _ = writeln!(
            o,
            "Сбор неполный — отсутствие находок не означает отсутствие проблем: {}",
            gaps.join("; ")
        );
    }
    let _ = writeln!(
        o,
        "Правило: статус ставится только по конкретным признакам; возраст драйвера сам по себе не считается проблемой.\n"
    );
    let _ = writeln!(o, "{}", r.context_summary());
    for it in r.items.iter().filter(|i| !generic_absent(i)) {
        let _ = writeln!(
            o,
            "[{}] {} — {}",
            if it.status_code() != it.status.code() {
                it.status_code()
            } else {
                it.status.label_ru()
            },
            it.label,
            it.device
        );
        let _ = writeln!(
            o,
            "    версия: {}; дата: {}; поставщик: {}; INF: {}; служба: {}",
            or_na(if is_numeric_driver_version(&it.version) {
                &it.version
            } else {
                ""
            }),
            or_na(&it.date),
            or_na(&it.provider),
            or_na(&it.inf),
            or_na(&it.service)
        );
        let _ = writeln!(
            o,
            "  DriverDate source: {}; raw CIM: {}",
            it.date_source, it.date_raw
        );
        if driver_date_is_future(&it.date, &r.generated) {
            let _ = writeln!(
                o,
                "    Дата из Win32_PnPSignedDriver позже даты диагностики; сохранена без исправления. Сверьте свойства устройства/INF. Это не ошибка PnP."
            );
        }
        if !it.version.is_empty() && !is_numeric_driver_version(&it.version) {
            let _ = writeln!(o, "    raw driver metadata (not a version): {}", it.version);
        }
        for e in &it.evidence {
            let _ = writeln!(
                o,
                "    • {} [{}{}]{}{}",
                e.reason,
                e.source,
                e.event_id
                    .map(|i| format!(", событие {i}"))
                    .unwrap_or_default(),
                if e.count > 1 {
                    format!(" ×{}", e.count)
                } else {
                    String::new()
                },
                if e.first_seen.is_empty() {
                    String::new()
                } else if e.first_seen == e.last_seen {
                    format!(" {}", e.first_seen)
                } else {
                    format!(" {} … {}", e.first_seen, e.last_seen)
                }
            );
        }
    }
    if !r.software_findings.is_empty() {
        let _ = writeln!(
            o,
            "\nCode Integrity — программные / защитные находки (не драйверы устройств):"
        );
        for e in &r.software_findings {
            let _ = writeln!(
                o,
                "    • {} [{}{}] ×{} {} … {}",
                e.reason,
                e.source,
                e.event_id
                    .map(|i| format!(", событие {i}"))
                    .unwrap_or_default(),
                e.count,
                e.first_seen,
                e.last_seen
            );
        }
    }
    if !r.unattributed.is_empty() {
        let _ = writeln!(
            o,
            "\nНе привязанные к текущим устройствам события (на статус не влияют):"
        );
        for e in &r.unattributed {
            let _ = writeln!(o, "    • {} [{}] ×{}", e.reason, e.source, e.count);
        }
    }
    if !r.errors.is_empty() {
        let _ = writeln!(o, "\nОшибки сбора данных:");
        for e in &r.errors {
            let _ = writeln!(o, "    • {e}");
        }
    }
    if !r.analysis.devices.is_empty() || !r.analysis.findings.is_empty() {
        let _ = writeln!(
            o,
            "\nDriverAudit 2.0 · программные конфликты: {}",
            r.analysis.software_count()
        );
        for (source, status) in &r.analysis.observations.coverage {
            let _ = writeln!(o, "  {source}: {status}");
        }
        for finding in &r.analysis.findings {
            let _ = writeln!(
                o,
                "  [{}] {} · {} · {} · {} ×{} | {} — {} | {} | {} | {:?} | {} | {}",
                finding.rule_id,
                finding.component,
                finding.category.label(true),
                finding.confidence.label(true),
                finding.timing.label(true),
                finding.count,
                finding.first_seen,
                finding.last_seen,
                finding.path,
                finding.source,
                finding.event_ids,
                finding.codes.join(", "),
                finding.explanation
            );
            let _ = writeln!(o, "    {}", finding.recommendation);
        }
        for device in &r.analysis.devices {
            if let Some(dev) = r.device_inventory.get(device.inventory_index)
                && !conflicts::absent(dev)
            {
                let states: Vec<_> = device.states.iter().map(|s| s.label(true)).collect();
                let _ = writeln!(o, "  {} | {} | {}", dev.name, dev.pnp_id, states.join(", "));
                let _ = writeln!(
                    o,
                    "    Class {} {} | Hardware IDs: {} | Compatible IDs: {} | {}",
                    dev.class,
                    dev.properties.class_guid,
                    dev.properties.hardware_ids.join(", "),
                    dev.properties.compatible_ids.join(", "),
                    dev.properties.sources.join(", ")
                );
                let _ = writeln!(
                    o,
                    "    {} / {} / {} / {} | {} | {} | {}",
                    dev.inf,
                    dev.properties.original_inf,
                    dev.provider,
                    dev.version,
                    dev.date,
                    dev.service,
                    dev.properties.image_path
                );
            }
        }
        let _ = writeln!(
            o,
            "  Исходные события с RecordID: {} (DriverAudit JSON).",
            r.analysis.observations.events.len()
        );
    }
    o
}

fn or_na(s: &str) -> &str {
    if s.is_empty() { "н/д" } else { s }
}

/// Writes `DriverAudit_<tag>.json` and `.txt` into `dir`.
pub fn write_report(report: &AuditReport, dir: &Path, tag: &str) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("Driver Audit: {e}"))?;
    let json = dir.join(format!("DriverAudit_{tag}.json"));
    std::fs::write(&json, to_json(report)).map_err(|e| format!("Driver Audit JSON: {e}"))?;
    let txt = dir.join(format!("DriverAudit_{tag}.txt"));
    // UTF-8 with BOM so Notepad on older Windows shows Cyrillic correctly.
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(to_text(report).as_bytes());
    std::fs::write(&txt, bytes).map_err(|e| format!("Driver Audit TXT: {e}"))?;
    Ok(json)
}

// ---------------------------------------------------------------------
// Collection (Windows only)
// ---------------------------------------------------------------------

/// Runs the read-only collector from `work_dir` and classifies the result;
/// `cancel` (Stop, a superseding diagnostic, app close) ends the collector
/// process early. Classification is unchanged.
pub type ProgressSink = std::sync::Arc<dyn Fn(String) + Send + Sync>;

pub fn progress_fraction(text: &str) -> Option<f32> {
    let (phase, _) = text.split_once(';')?;
    let (_, numbers) = phase.split_once(": ")?;
    let (done, total) = numbers.split_once('/')?;
    let done = done.parse::<u32>().ok()?;
    let total = total.parse::<u32>().ok()?;
    (total > 0 && done <= total).then(|| done as f32 / total as f32)
}

pub fn progress_text(line: &str) -> Option<String> {
    let fields: Vec<_> = line.trim().split('\t').collect();
    if fields.first().copied() != Some("PROGRESS") || fields.len() != 5 {
        return None;
    }
    let done = fields[2].parse::<usize>().ok()?;
    let total = fields[3].parse::<usize>().ok()?;
    let elapsed = fields[4].parse::<f64>().ok()?;
    if !elapsed.is_finite() || elapsed < 0.0 || done > total {
        return None;
    }
    Some(if total > 0 {
        format!("{}: {done}/{total}; {elapsed:.1} s", fields[1])
    } else {
        format!("{}; {elapsed:.1} s", fields[1])
    })
}
#[cfg(test)]
pub fn run_audit_with_cancel(
    work_dir: &Path,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<AuditReport, String> {
    run_audit_with_progress(work_dir, cancel, None)
}
pub fn run_audit_with_progress(
    work_dir: &Path,
    cancel: &std::sync::atomic::AtomicBool,
    progress: Option<ProgressSink>,
) -> Result<AuditReport, String> {
    run_audit_in_session(work_dir, cancel, progress, None)
}

pub fn run_audit_in_session(
    work_dir: &Path,
    cancel: &std::sync::atomic::AtomicBool,
    progress: Option<ProgressSink>,
    defender_snapshot: Option<&str>,
) -> Result<AuditReport, String> {
    let mut raw = run_collector(work_dir, cancel, progress.clone(), defender_snapshot)?;
    if raw.devices.is_empty()
        && raw.observations.events.is_empty()
        && raw.observations.services.is_empty()
        && raw.observations.protection.is_empty()
        && raw.observations.references.is_empty()
        && raw.observations.crypto.is_empty()
    {
        return Err(format!(
            "Проверка драйверов: не удалось получить список устройств ({})",
            raw.errors.join("; ")
        ));
    }
    #[cfg(windows)]
    if raw.complete && !cancel.load(std::sync::atomic::Ordering::Relaxed) {
        inventory::collect_native(&mut raw.observations, &mut raw.errors);
    }
    if let Some(sink) = &progress {
        sink("Evidence correlation".into());
    }
    let result = classify(&raw);
    if let Some(sink) = progress {
        sink("Preparing findings".into());
    }
    Ok(result)
}

#[cfg(windows)]
fn run_collector(
    work_dir: &Path,
    cancel: &std::sync::atomic::AtomicBool,
    progress: Option<ProgressSink>,
    defender_snapshot: Option<&str>,
) -> Result<RawAudit, String> {
    use crate::engine::{ProcessGuard, WaitEnd};
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    std::fs::create_dir_all(work_dir).map_err(|e| format!("Driver Audit: {e}"))?;
    let script = work_dir.join("DriverAudit.ps1");
    std::fs::write(&script, COLLECTOR_PS1).map_err(|e| format!("Driver Audit: {e}"))?;
    std::fs::write(
        work_dir.join("DriverAuditObservations.ps1"),
        OBSERVATIONS_PS1,
    )
    .map_err(|e| format!("Driver Audit: {e}"))?;
    let mut cmd = Command::new("powershell.exe");
    cmd.env_remove("WSD_A5_DEFENDER_SNAPSHOT");
    if let Some(snapshot) = defender_snapshot {
        cmd.env("WSD_A5_DEFENDER_SNAPSHOT", snapshot);
    }
    let logs = crate::app_paths::data_root(work_dir)
        .join("Logs")
        .join("DriverAudit");
    if std::fs::create_dir_all(&logs).is_ok() {
        cmd.env("WSD_A5_LOG_DIR", &logs);
    }
    cmd.env_remove("PSModulePath")
        .env("TEMP", work_dir)
        .env("TMP", work_dir);
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ])
    .arg(&script)
    .arg("-Days")
    .arg(WINDOW_DAYS.to_string())
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    // Hidden, and owned by this WinStateDiag (its process tree only).
    let mut guard = ProcessGuard::spawn(cmd)
        .map_err(|e| format!("Не удалось запустить проверку драйверов: {e}"))?;
    let stdout = guard
        .child_mut()
        .stdout
        .take()
        .ok_or("Driver Audit: нет stdout")?;
    let reader = std::thread::spawn(move || {
        let mut raw = RawAudit {
            window_days: WINDOW_DAYS,
            ..Default::default()
        };
        let mut reader = BufReader::new(stdout);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) => {
                    raw.errors.push(format!("A5 stdout: {err}"));
                    break;
                }
            }
            let line = String::from_utf8_lossy(&line);
            if let (Some(sink), Some(text)) = (&progress, progress_text(&line)) {
                sink(text);
            } else {
                parse_collector_line(line.trim_end_matches(['\r', '\n']), &mut raw);
            }
        }
        raw
    });
    let outcome = guard.wait_or_cancel(cancel, Some(Duration::from_secs(180)));
    drop(guard);
    let mut raw = reader
        .join()
        .map_err(|_| "Driver Audit stdout worker failed".to_string())?;
    let failure = match outcome {
        Ok(status) if status.success() => None,
        Ok(status) => Some(format!("A5 collector exit {status}")),
        Err(WaitEnd::Cancelled) => {
            raw.observations.interrupted = true;
            Some("Проверка драйверов остановлена пользователем.".into())
        }
        Err(WaitEnd::TimedOut) => Some("Проверка драйверов прервана по таймауту (180 с).".into()),
        Err(WaitEnd::Io(e)) => Some(format!("Driver Audit: {e}")),
    };
    if let Some(failure) = failure {
        raw.complete = false;
        raw.errors.push(failure);
    }
    Ok(raw)
}

#[cfg(not(windows))]
fn run_collector(
    _work_dir: &Path,
    _cancel: &std::sync::atomic::AtomicBool,
    _progress: Option<ProgressSink>,
    _defender_snapshot: Option<&str>,
) -> Result<RawAudit, String> {
    Err("Проверка драйверов доступна только в Windows.".into())
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1211_radeon_disabled_matches_stage03_but_fault_codes_survive() {
        for code in [22, 10, 28, 31, 43] {
            let r = report(
                vec![dev(
                    "DISPLAY",
                    "AMD Radeon HD 7450",
                    "AMD",
                    "8.970.100.9001",
                    code,
                )],
                vec![],
            );
            assert_eq!(
                item(&r, "7450").status,
                if code == 22 {
                    Severity::Ok
                } else {
                    Severity::Problem
                }
            );
            assert_eq!(r.devices_scanned, 1);
        }
    }
    #[test]
    fn rc7_field_retained_items_replay_keeps_unknown_without_native_evidence() {
        let Ok(root) = std::env::var("WSD_RC7_FIELD_ROOT") else {
            return;
        };
        for (machine, expected) in [
            ("LAB-A-SERVER", 37),
            ("LAB-B-SERVER", 17),
            ("LAB-C-SERVER", 33),
            ("LAB-E-SERVER", 72),
            ("LAB-D-SERVER", 80),
        ] {
            let text = std::fs::read_to_string(
                std::path::Path::new(&root)
                    .join(machine)
                    .join("retained-items.tsv"),
            )
            .unwrap();
            let raw = parse_collector_output(&text);
            let report = classify(&raw);
            let unknown = report
                .items
                .iter()
                .filter(|i| i.status == Severity::Incomplete && i.pnp_error_code.is_none())
                .count();
            assert_eq!(unknown, expected, "{machine}: no invented native evidence");
            assert!(
                !report
                    .items
                    .iter()
                    .any(|i| i.pnp_error_code.is_none() && i.status == Severity::Problem)
            );
            assert!(crate::deep_checks::json::parse(&to_json(&report)).is_some());
            std::fs::write(
                std::path::Path::new(&root)
                    .join(machine)
                    .join("rc7-replay-driver.json"),
                to_json(&report),
            )
            .unwrap();
            println!(
                "{machine}: {unknown} UNKNOWN retained; current native presence requires LIVE rerun"
            );
        }
    }

    #[test]
    fn rc7_native_absence_never_means_device_ok_or_masks_real_fault() {
        let mut raw = RawAudit {
            complete: true,
            devices: vec![
                RawDevice {
                    name: "PCI device".into(),
                    class: "DISPLAY".into(),
                    error_code: Some(0),
                    ..Default::default()
                },
                RawDevice {
                    name: "RDP historical node".into(),
                    pnp_source: "CfgMgr32.NOT_PRESENT".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let r = classify(&raw);
        assert_eq!(r.devices_scanned, 2);
        assert_eq!(r.count(Severity::Ok), 1, "NOT_PRESENT is not an OK device");
        let it = r
            .items
            .iter()
            .find(|i| i.device == "RDP historical node")
            .unwrap();
        assert_eq!(it.status_code(), "NOT_PRESENT");
        assert!(to_json(&r).contains("NOT_PRESENT"));
        assert!(to_text(&r).contains("NOT_PRESENT"));
        raw.devices[1].pnp_source = "UNAVAILABLE".into();
        assert_eq!(classify(&raw).verdict_code(), "INCOMPLETE");
        raw.devices[1].error_code = Some(43);
        assert_eq!(classify(&raw).verdict_code(), "PROBLEM");
    }

    #[test]
    fn rc6_queue_unknown_and_fault_are_distinct() {
        let queue = RawDevice {
            name: "Confirmed queue".into(),
            pnp_id: "Confirmed queue".into(),
            pnp_source: "Win32_Printer.PRINT_QUEUE_NOT_PNP".into(),
            ..Default::default()
        };
        let mut raw = RawAudit {
            complete: true,
            devices: vec![queue],
            ..Default::default()
        };
        let report = classify(&raw);
        assert_eq!(report.devices_scanned, 1);
        assert_eq!(report.verdict_code(), "INCOMPLETE");
        assert!(to_text(&report).contains("NOT APPLICABLE"));
        raw.devices.push(RawDevice {
            class: "DISPLAY".into(),
            name: "GPU".into(),
            error_code: Some(0),
            ..Default::default()
        });
        assert_eq!(classify(&raw).verdict_code(), "OK");
        raw.devices[1].error_code = None;
        raw.devices[1].pnp_query_error = "Access denied".into();
        assert_eq!(classify(&raw).verdict_code(), "INCOMPLETE");
        assert!(to_json(&classify(&raw)).contains("Access denied"));
        raw.devices[1].error_code = Some(43);
        assert_eq!(classify(&raw).verdict_code(), "PROBLEM");
    }

    #[test]
    fn rc6_live_trace_preserves_coverage_errors() {
        let Some(path) = std::env::var_os("WSD_RC6_DRIVER_TRACE") else {
            return;
        };
        let raw = parse_collector_output(&std::fs::read_to_string(path).unwrap());
        assert!(raw.complete && !raw.devices.is_empty());
        let report = classify(&raw);
        assert!(!report.items.iter().any(
            |i| i.pnp_source == "Win32_Printer.PRINT_QUEUE_NOT_PNP" && i.status != Severity::Ok
        ));
        assert_eq!(report.errors, raw.errors);
        if !raw.errors.is_empty() {
            assert_ne!(report.verdict_code(), "OK");
        }
    }

    #[test]
    fn phase06_friendly_name_fallback_and_raw_version_preserved() {
        let mut dev = intel_gpu();
        dev.name = "Intel Arc friendly PnP name".into();
        dev.version = "Windows 10 / Windows 11".into();
        let r = report(vec![dev.clone()], vec![]);
        assert_eq!(r.items[0].device, dev.name);
        assert!(to_json(&r).contains(&dev.version));
        assert!(to_json(&r).contains("\"driver_version\": null"));
        assert!(to_json(&r).contains("\"driver_version_raw\": \"Windows 10 / Windows 11\""));
        assert!(to_text(&r).contains(&dev.version));
        assert!(!is_numeric_driver_version(&dev.version));
        assert!(is_numeric_driver_version("32.0.101.6739"));
        dev.name.clear();
        assert_eq!(item_from_device(Category::Display, &dev).device, dev.pnp_id);
        dev.pnp_id.clear();
        assert!(!item_from_device(Category::Display, &dev).device.is_empty());
    }

    #[test]
    fn phase03_b2_unknown_pnp_is_incomplete_not_ok_or_problem() {
        let mut gpu = intel_gpu();
        gpu.error_code = None;
        let r = report(vec![gpu.clone()], vec![]);
        assert_eq!(r.verdict_code(), "INCOMPLETE");
        assert_eq!(r.items[0].status, Severity::Incomplete);
        assert!(to_text(&r).contains("[НЕПОЛНЫЕ ДАННЫЕ]"));
        assert!(!to_text(&r).contains("[OK]"));
        let json = crate::deep_checks::json::parse(&to_json(&r)).unwrap();
        assert_eq!(
            json.get("overall").and_then(|x| x.as_str()),
            Some("INCOMPLETE")
        );
        gpu.error_code = Some(0);
        assert_eq!(report(vec![gpu.clone()], vec![]).verdict_code(), "OK");
        gpu.error_code = Some(43);
        assert_eq!(report(vec![gpu], vec![]).verdict_code(), "PROBLEM");
    }

    #[test]
    fn phase04_empty_inventory_and_unknown_details_preserve_coverage() {
        let r = report(vec![], vec![]);
        assert_eq!(r.verdict_code(), "INCOMPLETE");
        assert!(to_text(&r).contains("PnP inventory completed"));
        let json = crate::deep_checks::json::parse(&to_json(&r)).unwrap();
        assert_eq!(
            json.get("overall").and_then(|v| v.as_str()),
            Some("INCOMPLETE")
        );
        let mut gpu = intel_gpu();
        gpu.error_code = None;
        let r = report(vec![gpu], vec![]);
        for d in [&crate::i18n::RU, &crate::i18n::EN] {
            let text = crate::details::driver_issues_text(&r, d, &str::to_string);
            assert!(!text.contains(d.driver_issues_none));
            assert!(text.contains("PnP UNKNOWN"));
            for e in &r.items[0].evidence {
                assert!(text.contains(&e.reason));
            }
        }
    }

    #[test]
    fn diag_101_application_crash_does_not_mask_current_pnp_fault() {
        let crash = app_crash("2026-09-24T09:00:00", "igvk64.dll", "30.0.101.1273");
        let mut gpu = intel_gpu();
        let report_ok = report(vec![gpu.clone()], vec![crash.clone(), crash.clone()]);
        let row = item(&report_ok, "UHD");
        assert_eq!(row.status, Severity::Warning);
        assert_eq!(row.evidence[0].count, 2);
        assert_eq!(row.evidence[0].event_id, Some(1000));
        assert_eq!(row.evidence[0].last_seen, "2026-09-24T09:00:00");
        assert!(row.evidence[0].reason.contains("не доказывает исправность"));
        assert!(to_json(&report_ok).contains("WARNING"));
        assert!(to_text(&report_ok).contains("сам по себе не подтверждает"));
        gpu.error_code = Some(43);
        assert_eq!(
            item(&report(vec![gpu], vec![crash]), "UHD").status,
            Severity::Problem
        );
    }

    fn dev(class: &str, name: &str, mfr: &str, ver: &str, code: u32) -> RawDevice {
        RawDevice {
            class: class.into(),
            name: name.into(),
            manufacturer: mfr.into(),
            provider: mfr.into(),
            version: ver.into(),
            date: "2021-06-01".into(),
            inf: "oem12.inf".into(),
            error_code: Some(code),
            signed: Some(true),
            pnp_id: format!("PCI\\VEN_TEST&DEV_{}", name.len()),
            service: String::new(),
            ..Default::default()
        }
    }

    fn evt(tag: &str, id: u32, time: &str, props: &[&str]) -> RawEvent {
        RawEvent {
            tag: tag.into(),
            id,
            time: time.into(),
            provider: String::new(),
            props: props.iter().map(|s| s.to_string()).collect(),
            message: String::new(),
            level: if tag == "SCM7026" { Some(4) } else { Some(2) },
        }
    }

    fn intel_gpu() -> RawDevice {
        let mut d = dev(
            "Display",
            "Intel(R) UHD Graphics 630",
            "Intel Corporation",
            "30.0.101.1273",
            0,
        );
        d.service = "igfx".into();
        d
    }

    fn app_crash(time: &str, module: &str, ver: &str) -> RawEvent {
        evt(
            "APPCRASH",
            1000,
            time,
            &[
                "win_state_diag.exe",
                "0.1.0.0",
                "0x00000000",
                module,
                ver,
                "0x5f3c0a11",
                "c0000005",
                "0x0000000000123456",
                "0x1a2c",
                "0x01d9",
                "C:\\AI\\WinStateDiag\\win_state_diag.exe",
                "C:\\Windows\\System32\\DriverStore\\FileRepository\\iigd_dch.inf_amd64\\igvk64.dll",
            ],
        )
    }

    fn report(devices: Vec<RawDevice>, events: Vec<RawEvent>) -> AuditReport {
        classify(&RawAudit {
            generated: "2026-09-24T10:00:00".into(),
            window_days: 30,
            complete: true,
            devices,
            sys_drivers: vec![RawSysDriver {
                name: "iaStorVD".into(),
                display_name: "Intel RST VMD Controller".into(),
                path: "C:\\Windows\\System32\\drivers\\iaStorVD.sys".into(),
                state: "Stopped".into(),
                start_mode: "Boot".into(),
                service_type: "Kernel Driver".into(),
                component_enabled: None,
            }],
            driver_files: vec![],
            events,
            errors: vec![],
            sig_checks: Vec::new(),
            packages: Vec::new(),
            observations: Default::default(),
        })
    }

    fn item<'a>(r: &'a AuditReport, needle: &str) -> &'a AuditItem {
        r.items
            .iter()
            .find(|i| i.device.contains(needle) || i.label.contains(needle))
            .unwrap_or_else(|| panic!("item {needle} not found in {:?}", r.items))
    }

    #[test]
    fn collector_script_is_read_only() {
        let ps = String::from_utf8_lossy(COLLECTOR_PS1).to_lowercase();
        assert!(ps.contains("#requires -version 5.0"));
        assert!(ps.contains("get-ciminstance") && ps.contains("get-winevent"));
        for verb in [
            "set-",
            "remove-",
            "new-item",
            "out-file",
            "add-content",
            "invoke-cimmethod",
            "start-process",
            "stop-",
            "restart-",
            "disable-",
            "enable-",
            "pnputil",
            "dism.exe",
            "dism /",
            "/restorehealth",
            "/add-driver",
            "/remove-driver",
        ] {
            assert!(!ps.contains(verb), "collector must stay read-only: {verb}");
        }
    }

    #[test]
    fn healthy_driver_is_ok() {
        let r = report(vec![intel_gpu()], vec![]);
        let it = item(&r, "UHD");
        assert_eq!(it.status, Severity::Ok);
        assert!(it.evidence.is_empty());
        assert_eq!(r.overall, Severity::Ok);
        assert_eq!(it.label, "Intel UHD Graphics 630");
    }

    #[test]
    fn pnp_error_is_problem() {
        let r = report(
            vec![dev(
                "Net",
                "Intel(R) Wi-Fi 6 AX201",
                "Intel",
                "22.1.0.3",
                43,
            )],
            vec![],
        );
        let it = item(&r, "Wi-Fi");
        assert_eq!(it.status, Severity::Problem);
        assert!(it.evidence[0].reason.contains("код 43"));
        assert_eq!(it.label, "Сеть (Intel Wi-Fi)");
    }

    #[test]
    fn disabled_device_is_not_a_fault() {
        let r = report(
            vec![dev("MEDIA", "Realtek Audio", "Realtek", "6.0.9815.1", 22)],
            vec![],
        );
        assert_eq!(item(&r, "Realtek").status, Severity::Ok);
    }

    #[test]
    fn crash_evidence_real_case_intel_igvk64() {
        let r = report(
            vec![intel_gpu()],
            vec![app_crash(
                "2026-09-20T12:00:00",
                "igvk64.dll",
                "30.0.101.1273",
            )],
        );
        let it = item(&r, "UHD");
        assert_eq!(it.status, Severity::Warning);
        let e = &it.evidence[0];
        assert_eq!(e.kind, EvidenceKind::Crash);
        assert_eq!(e.module, "igvk64.dll");
        assert_eq!(e.module_version, "30.0.101.1273");
        assert_eq!(e.exception, "0xC0000005");
        assert_eq!(e.process, "win_state_diag.exe");
        assert_eq!(e.event_id, Some(1000));
        assert_eq!(r.overall, Severity::Warning);
    }

    fn intel_uhd750(ver: &str) -> RawDevice {
        let mut d = dev(
            "Display",
            "Intel(R) UHD Graphics 750",
            "Intel Corporation",
            ver,
            0,
        );
        d.service = "igfx".into();
        d
    }

    /// Field case: UHD 750 now on 32.0.101.7088, old igvk64.dll 30.0.101.1273
    /// crashes remain in the log -> historical evidence, status OK.
    #[test]
    fn crash_of_previous_driver_version_is_historical_not_current() {
        let r = report(
            vec![intel_uhd750("32.0.101.7088")],
            vec![
                app_crash("2026-09-18T07:00:00", "igvk64.dll", "30.0.101.1273"),
                app_crash("2026-09-20T12:00:00", "igvk64.dll", "30.0.101.1273"),
            ],
        );
        let it = item(&r, "UHD");
        assert_eq!(
            it.status,
            Severity::Ok,
            "historical crash must not raise status"
        );
        assert_eq!(r.overall, Severity::Ok);
        assert_eq!(it.evidence.len(), 1, "evidence kept (deduplicated)");
        let e = &it.evidence[0];
        assert_eq!(e.severity, Severity::Ok);
        assert_eq!(e.count, 2);
        assert!(e.reason.starts_with(HISTORICAL_PREFIX), "{}", e.reason);
        assert!(e.reason.contains("32.0.101.7088"));
        assert!(to_text(&r).contains(HISTORICAL_PREFIX));
    }

    #[test]
    fn crash_of_the_current_driver_version_is_not_a_confirmed_driver_fault() {
        let r = report(
            vec![intel_uhd750("32.0.101.7088")],
            vec![
                app_crash("2026-09-18T07:00:00", "igvk64.dll", "30.0.101.1273"),
                app_crash("2026-09-24T09:00:00", "igvk64.dll", "32.0.101.7088"),
            ],
        );
        let it = item(&r, "UHD");
        assert_eq!(it.status, Severity::Warning);
        assert_eq!(r.overall, Severity::Warning);
        assert!(
            it.evidence
                .iter()
                .any(|e| e.module_version == "32.0.101.7088" && e.severity == Severity::Warning)
        );
        assert!(
            it.evidence
                .iter()
                .any(|e| e.module_version == "30.0.101.1273" && e.severity == Severity::Ok)
        );
    }

    #[test]
    fn newer_or_unparsable_crash_versions_stay_current() {
        for v in ["33.0.101.1", "", "n/a"] {
            let r = report(
                vec![intel_uhd750("32.0.101.7088")],
                vec![app_crash("2026-09-24T09:00:00", "igvk64.dll", v)],
            );
            assert_eq!(item(&r, "UHD").status, Severity::Warning, "version {v:?}");
        }
    }

    #[test]
    fn crash_prefers_exact_version_match_among_gpus() {
        let mut nv = dev(
            "Display",
            "NVIDIA GeForce RTX 3060",
            "NVIDIA",
            "32.0.15.6169",
            0,
        );
        nv.service = "nvlddmkm".into();
        let mut old_intel = intel_gpu();
        old_intel.name = "Intel(R) Iris Xe Graphics".into();
        old_intel.version = "31.0.101.5000".into();
        let r = report(
            vec![intel_gpu(), old_intel, nv],
            vec![app_crash(
                "2026-09-20T12:00:00",
                "igvk64.dll",
                "30.0.101.1273",
            )],
        );
        assert_eq!(item(&r, "UHD").status, Severity::Warning);
        assert_eq!(item(&r, "Iris").status, Severity::Ok);
        assert_eq!(item(&r, "NVIDIA").status, Severity::Ok);
    }

    #[test]
    fn crash_in_non_driver_module_is_ignored() {
        let r = report(
            vec![intel_gpu()],
            vec![app_crash(
                "2026-09-20T12:00:00",
                "ntdll.dll",
                "10.0.26100.1",
            )],
        );
        assert_eq!(r.overall, Severity::Ok);
    }

    #[test]
    fn crash_without_device_creates_warning_placeholder() {
        let r = report(
            vec![],
            vec![app_crash(
                "2026-09-20T12:00:00",
                "igvk64.dll",
                "30.0.101.1273",
            )],
        );
        assert_eq!(r.overall, Severity::Warning);
        assert!(r.items[0].device.contains("igvk64.dll"));
    }

    #[test]
    fn ci_3033_is_security_warning_not_device_fault() {
        let mut stor = dev(
            "SCSIAdapter",
            "Intel RST VMD Controller 9A0B",
            "Intel",
            "19.0.1.1",
            0,
        );
        stor.service = "iaStorVD".into();
        let r = report(
            vec![stor],
            vec![evt(
                "CI",
                3033,
                "2026-09-21T08:00:00",
                &[
                    "0x0000004c",
                    "\\Device\\HarddiskVolume3\\Windows\\System32\\drivers\\iaStorVD.sys",
                    "0x00000010",
                    "System",
                ],
            )],
        );
        let it = item(&r, "VMD");
        assert_eq!(it.status, Severity::Warning);
        assert_eq!(it.evidence[0].kind, EvidenceKind::CodeIntegrity);
        assert_eq!(it.evidence[0].module, "iaStorVD.sys");
    }

    #[test]
    fn code_integrity_user_mode_component_is_warning() {
        let r = report(
            vec![intel_gpu()],
            vec![evt(
                "CI",
                3033,
                "2026-09-21T08:00:00",
                &[
                    "0x10",
                    "C:\\Windows\\System32\\igdusc64.dll",
                    "0x1",
                    "C:\\Program Files\\x\\svc.exe",
                ],
            )],
        );
        let it = item(&r, "UHD");
        assert_eq!(it.status, Severity::Warning);
        assert_eq!(it.evidence[0].process, "svc.exe");
    }

    /// v1.0 real case: CI 3004 for DefenderSessionHelper.exe (process image,
    /// no device mapping) was dropped. It is now an independent
    /// SOFTWARE / SECURITY finding; device statuses are unaffected.
    #[test]
    fn ci_3004_process_image_without_device_is_a_software_finding() {
        let e = |t: &str| {
            evt(
                "CI",
                3004,
                t,
                &[
                    "\\Device\\HarddiskVolume3\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\DefenderSessionHelper.exe",
                    "0x1",
                ],
            )
        };
        let r = report(
            vec![intel_gpu()],
            vec![e("2026-10-08T08:00:00"), e("2026-10-09T09:00:00")],
        );
        assert_eq!(item(&r, "UHD").status, Severity::Ok, "no device blamed");
        assert_eq!(r.software_findings.len(), 1, "{:?}", r.software_findings);
        let f = &r.software_findings[0];
        assert_eq!(f.module, "DefenderSessionHelper.exe");
        assert_eq!(f.count, 2);
        assert_eq!(f.event_id, Some(3004));
        assert!(f.reason.starts_with("SOFTWARE / SECURITY"), "{}", f.reason);
        assert_eq!(f.first_seen, "2026-10-08T08:00:00");
        assert!(to_json(&r).contains("\"software_security_findings\": [\n"));
        assert!(to_text(&r).contains("Code Integrity — программные / защитные находки"));
    }

    /// A repeated blocked DLL in a process with no PnP mapping stays a
    /// finding (never "problem absent").
    #[test]
    fn ci_user_mode_dll_without_device_is_kept_with_process_and_module() {
        let r = report(
            vec![intel_gpu()],
            vec![evt(
                "CI",
                3033,
                "2026-10-01T10:00:00",
                &[
                    "0x10",
                    "C:\\Program Files\\Vendor\\hook64.dll",
                    "0x1",
                    "C:\\Program Files\\App\\app.exe",
                ],
            )],
        );
        assert_eq!(r.software_findings.len(), 1);
        assert_eq!(r.software_findings[0].process, "app.exe");
        assert_eq!(r.software_findings[0].module, "hook64.dll");
        assert!(r.unattributed.is_empty(), "not silently context-only");
    }

    #[test]
    fn display_timeout_is_warning() {
        let r = report(
            vec![intel_gpu()],
            vec![evt("TDR4101", 4101, "2026-09-22T09:00:00", &["igfx", ""])],
        );
        assert_eq!(item(&r, "UHD").status, Severity::Warning);
    }

    #[test]
    fn past_load_failure_on_working_device_is_historical_info() {
        let mut d = dev(
            "MEDIA",
            "Realtek High Definition Audio",
            "Realtek",
            "6.0.9815.1",
            0,
        );
        d.pnp_id = "HDAUDIO\\FUNC_01&VEN_10EC".into();
        let r = report(
            vec![d],
            vec![evt(
                "KPNP219",
                219,
                "2026-09-22T09:00:00",
                &[
                    "HDAUDIO\\FUNC_01&VEN_10EC",
                    "\\Driver\\RTKVHD64",
                    "0xc0000365",
                ],
            )],
        );
        let it = item(&r, "Realtek");
        assert_eq!(it.status, Severity::Ok, "historical 219, device works now");
        assert_eq!(it.evidence.len(), 1, "kept visible as evidence");
        assert_eq!(it.evidence[0].module, "RTKVHD64");
        assert!(it.evidence[0].reason.contains("исторически"));
        assert_eq!(r.overall, Severity::Ok);
    }

    fn wudf_device(code: Option<u32>) -> RawDevice {
        let mut d = dev("WPD", "Portable Device", "Microsoft", "10.0.26100.1", 0);
        d.pnp_id = "SWD\\WPDBUSENUM\\_??_USBSTOR#DISK".into();
        d.error_code = code;
        d
    }

    fn wudf_219(time: &str) -> RawEvent {
        evt(
            "KPNP219",
            219,
            time,
            &[
                "SWD\\WPDBUSENUM\\_??_USBSTOR#DISK",
                "\\Driver\\WUDFRd",
                "0xc0000365",
            ],
        )
    }

    /// Real case (several machines): WUDFRd 219 ×3 in the past, device
    /// present and working now -> INFO / HISTORICAL; count does not matter.
    #[test]
    fn historical_wudfrd_219_x3_on_healthy_device_is_not_a_warning() {
        let r = report(
            vec![wudf_device(Some(0))],
            vec![
                wudf_219("2026-09-10T08:00:00"),
                wudf_219("2026-09-15T08:00:00"),
                wudf_219("2026-09-22T08:00:00"),
            ],
        );
        let it = item(&r, "Portable");
        assert_eq!(it.status, Severity::Ok);
        assert_eq!(it.evidence.len(), 1, "merged, still visible");
        assert_eq!(it.evidence[0].count, 3);
        assert_eq!(r.overall, Severity::Ok, "count alone never raises severity");
    }

    #[test]
    fn wudfrd_219_with_current_pnp_failure_stays_a_problem() {
        let r = report(
            vec![wudf_device(Some(31))],
            vec![wudf_219("2026-09-22T08:00:00")],
        );
        assert_eq!(item(&r, "Portable").status, Severity::Problem);
        assert_eq!(r.overall, Severity::Problem);
    }

    #[test]
    fn wudfrd_219_with_unknown_current_state_stays_a_warning() {
        let r = report(
            vec![wudf_device(None)],
            vec![wudf_219("2026-09-22T08:00:00")],
        );
        assert_eq!(item(&r, "Portable").status, Severity::Warning);
    }

    #[test]
    fn unattributed_load_failure_does_not_change_status() {
        let r = report(
            vec![intel_gpu()],
            vec![evt(
                "KPNP219",
                219,
                "2026-09-22T09:00:00",
                &["SWD\\WPDBUSENUM\\GONE", "\\Driver\\WudfRd", "0xc0000365"],
            )],
        );
        assert_eq!(r.overall, Severity::Ok);
        assert_eq!(r.unattributed.len(), 1);
        assert_eq!(r.unattributed[0].severity, Severity::Ok);
    }

    #[test]
    fn boot_driver_not_running_is_problem() {
        let r = report(
            vec![],
            vec![evt("SCM7026", 7026, "2026-09-22T09:00:00", &["iaStorVD"])],
        );
        let it = item(&r, "iaStorVD");
        assert_eq!(it.category, Category::KernelDriver);
        assert_eq!(it.status, Severity::Problem);
    }

    #[test]
    fn duplicate_evidence_is_merged_with_count_and_range() {
        let r = report(
            vec![intel_gpu()],
            vec![
                app_crash("2026-09-20T12:00:00", "igvk64.dll", "30.0.101.1273"),
                app_crash("2026-09-18T07:00:00", "igvk64.dll", "30.0.101.1273"),
                app_crash("2026-09-23T21:00:00", "igvk64.dll", "30.0.101.1273"),
            ],
        );
        let it = item(&r, "UHD");
        assert_eq!(it.evidence.len(), 1);
        let e = &it.evidence[0];
        assert_eq!(e.count, 3);
        assert_eq!(e.first_seen, "2026-09-18T07:00:00");
        assert_eq!(e.last_seen, "2026-09-23T21:00:00");
    }

    #[test]
    fn missing_driver_date_and_version_is_not_a_finding() {
        let mut d = dev(
            "HDC",
            "Standard SATA AHCI Controller",
            "(Standard SATA/AHCI controller)",
            "",
            0,
        );
        d.date = String::new();
        d.provider = "Microsoft".into();
        let r = report(vec![d], vec![]);
        let it = item(&r, "SATA");
        assert_eq!(it.status, Severity::Ok);
        assert!(it.version.is_empty());
        assert_eq!(it.label, "SATA (Microsoft)");
        assert!(to_json(&r).contains("\"driver_version\": null"));
    }

    #[test]
    fn rc8_future_windows_driver_date_is_preserved_without_fault() {
        let mut d = dev(
            "MEDIA",
            "UGREEN Camera Audio",
            "Microsoft",
            "10.0.26100.9457",
            0,
        );
        d.date = "2026-12-09".into();
        let r = report(vec![d], vec![]);
        assert_eq!(item(&r, "UGREEN").date, "2026-12-09");
        assert_eq!(r.overall, Severity::Ok);
        assert!(to_json(&r).contains("\"driver_date\": \"2026-12-09\""));
        assert!(to_json(&r).contains("\"driver_date_in_future\": true"));
        assert!(to_text(&r).contains("сохранена без исправления"));
        assert!(!driver_date_is_future("09.12.2026", &r.generated));
        assert!(!driver_date_is_future("2026-12-09", ""));
        assert!(!driver_date_is_future("2026-10-23", "2026-10-23T17:29:00"));
    }

    #[test]
    fn old_driver_alone_is_not_a_warning() {
        let mut d = dev(
            "MEDIA",
            "Realtek High Definition Audio",
            "Realtek",
            "6.0.1.7541",
            0,
        );
        d.date = "2015-07-15".into();
        let r = report(vec![d], vec![]);
        assert_eq!(item(&r, "Realtek").status, Severity::Ok);
        assert_eq!(r.overall, Severity::Ok);
    }

    #[test]
    fn unsigned_and_basic_display_driver_are_warnings() {
        let mut basic = dev(
            "Display",
            "Microsoft Basic Display Adapter",
            "(Standard display types)",
            "10.0.26100.1",
            0,
        );
        basic.provider = "Microsoft".into();
        basic.inf = "display.inf".into();
        let mut unsigned = dev("MEDIA", "Some Audio", "Acme", "1.0", 0);
        unsigned.signed = Some(false);
        let mut raw = RawAudit {
            devices: vec![basic, unsigned.clone()],
            ..Default::default()
        };
        // v1.0: WARNING only when Authenticode confirms the missing signature.
        raw.sig_checks.push(RawSigCheck {
            pnp_id: unsigned.pnp_id.clone(),
            image: "C:\\Windows\\System32\\drivers\\acme.sys".into(),
            image_status: "NotSigned".into(),
            inf_status: "NotSigned".into(),
            ..Default::default()
        });
        let r = classify(&raw);
        assert_eq!(item(&r, "Basic Display").status, Severity::Warning);
        assert_eq!(item(&r, "Some Audio").status, Severity::Warning);
    }

    /// v1.0 real case: an "unsigned driver" WARNING without device name,
    /// INF or InstanceId is not evidence — INSUFFICIENT DATA, no warning.
    #[test]
    fn unsigned_record_without_identity_is_insufficient_data() {
        let mut empty = dev("", "", "", "", 0);
        empty.inf.clear();
        empty.pnp_id.clear();
        empty.signed = Some(false);
        let r = report(vec![empty], vec![]);
        assert!(
            r.items.iter().all(|i| i.status == Severity::Ok),
            "{:?}",
            r.items
        );
        assert!(
            r.items
                .iter()
                .flat_map(|i| i.evidence.iter())
                .any(|e| e.reason.starts_with("НЕДОСТАТОЧНО ДАННЫХ"))
        );
        assert_eq!(r.count(Severity::Warning), 0);
    }

    /// v1.0 real case (Aladdin): IsSigned=False but no independent
    /// confirmation → "not confirmed by the current method", not a fault;
    /// a catalog-valid INF clears it.
    #[test]
    fn aladdin_is_signed_false_is_not_a_categorical_fault() {
        let mut d = dev(
            "SmartCardReader",
            "Aladdin Token JC",
            "Aladdin R.D.",
            "1.0",
            0,
        );
        d.signed = Some(false);
        let r = report(vec![d.clone()], vec![]);
        let it = item(&r, "Aladdin");
        assert_eq!(it.status, Severity::Ok);
        assert!(it.evidence.iter().any(|e| {
            e.reason
                .starts_with("подпись не подтверждена текущим методом проверки")
        }));
        let r = classify(&RawAudit {
            devices: vec![d.clone()],
            sig_checks: vec![RawSigCheck {
                pnp_id: d.pnp_id.clone(),
                image_status: "NotFound".into(),
                inf_status: "Valid".into(),
                inf_signer: "CN=Microsoft Windows Hardware Compatibility Publisher".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(
            item(&r, "Aladdin")
                .evidence
                .iter()
                .any(|e| e.reason.contains("подпись подтверждена (каталог INF"))
        );
    }

    /// v1.0 real case: oem16.inf linked to both Kaspersky and Intel Graphics.
    /// The conflict is flagged; nothing recommends removing a package.
    #[test]
    fn conflicting_package_mapping_is_flagged_without_removal_advice() {
        let mut gpu = dev(
            "Display",
            "Intel(R) UHD Graphics",
            "Intel Corporation",
            "31.0",
            0,
        );
        gpu.inf = "oem16.inf".into();
        let mut kav = dev(
            "Net",
            "Kaspersky Lab NDIS 6 Filter",
            "AO Kaspersky Lab",
            "30.0",
            0,
        );
        kav.inf = "oem16.inf".into();
        let r = classify(&RawAudit {
            devices: vec![gpu, kav],
            packages: vec![DriverPackage {
                published: "oem16.inf".into(),
                original: "iigd_dch.inf".into(),
                provider: "Intel Corporation".into(),
                class: "Display".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        let all: Vec<&Evidence> = r.items.iter().flat_map(|i| i.evidence.iter()).collect();
        let c: Vec<&&Evidence> = all
            .iter()
            .filter(|e| e.kind == EvidenceKind::PackageMapping)
            .collect();
        assert!(!c.is_empty());
        assert!(
            c[0].reason
                .contains("iigd_dch.inf / Intel Corporation / Display")
        );
        assert!(c.iter().all(|e| e.severity == Severity::Ok));
        let text = to_text(&r).to_lowercase();
        assert!(
            !text.contains("удалить") && !text.contains("pnputil /delete"),
            "no removal advice"
        );
    }

    #[test]
    fn severity_precedence_problem_over_warning_over_ok() {
        assert!(Severity::Problem > Severity::Warning && Severity::Warning > Severity::Ok);
        let r = report(
            vec![intel_gpu()],
            vec![
                evt("TDR4101", 4101, "2026-09-22T09:00:00", &["igfx", ""]),
                app_crash("2026-09-20T12:00:00", "igvk64.dll", "30.0.101.1273"),
            ],
        );
        let it = item(&r, "UHD");
        assert_eq!(it.evidence.len(), 2);
        assert_eq!(it.status, Severity::Warning);
        assert_eq!(
            it.primary_reason().unwrap().kind,
            EvidenceKind::DisplayTimeout
        );
        // Items are ordered PROBLEM first.
        let r2 = report(
            vec![
                dev("MEDIA", "Realtek Audio", "Realtek", "1", 0),
                dev("Net", "Intel Ethernet I219-V", "Intel", "12.19", 10),
            ],
            vec![],
        );
        assert_eq!(r2.items[0].status, Severity::Problem);
        assert_eq!(r2.overall, Severity::Problem);
    }

    #[test]
    fn virtual_and_unrelated_devices_are_not_listed_when_clean() {
        let r = report(
            vec![
                dev("Net", "WAN Miniport (IP)", "Microsoft", "10.0", 0),
                dev("Keyboard", "HID Keyboard Device", "Microsoft", "10.0", 0),
                dev("Keyboard", "Broken Keyboard", "Acme", "1.0", 10),
            ],
            vec![],
        );
        assert_eq!(r.items.len(), 3);
        assert_eq!(r.count(Severity::Problem), 1);
        assert_eq!(r.devices_scanned, 3);
    }

    #[test]
    fn parse_collector_output_reads_all_record_types() {
        let text = "\u{feff}META\tgenerated\t2026-09-24T10:00:00\n\
            DEV\tDisplay\tIntel(R) UHD Graphics 630\tIntel Corporation\tIntel Corporation\t30.0.101.1273\t2022-01-10\toem45.inf\t0\tTrue\tPCI\\VEN_8086&DEV_3E92\tigfx\r\n\
            SYS\tigfx\tigfx\tC:\\Windows\\System32\\drivers\\igdkmd64.sys\tRunning\tManual\n\
            EVT\tAPPCRASH\t1000\t2026-09-20T12:00:00\tApplication Error\twin_state_diag.exe | 0.1.0.0 | x | igvk64.dll | 30.0.101.1273 | y | c0000005\tmsg\n\
            ERR\tCI\taccess denied\n\
            META\tdone\t1\n";
        let raw = parse_collector_output(text);
        assert!(raw.complete);
        assert_eq!(raw.generated, "2026-09-24T10:00:00");
        assert_eq!(raw.devices.len(), 1);
        assert_eq!(raw.devices[0].error_code, Some(0));
        assert_eq!(raw.devices[0].signed, Some(true));
        assert_eq!(raw.devices[0].service, "igfx");
        assert_eq!(raw.sys_drivers[0].state, "Running");
        assert_eq!(raw.events[0].props[3], "igvk64.dll");
        assert_eq!(raw.errors, vec!["CI: access denied".to_string()]);
        let r = classify(&raw);
        assert_eq!(r.overall, Severity::Warning);
    }

    #[test]
    fn report_serialization_carries_device_driver_status_reason_and_evidence() {
        let r = report(
            vec![
                intel_gpu(),
                dev("MEDIA", "Realtek \"HD\" Audio", "Realtek", "6.0", 0),
            ],
            vec![app_crash(
                "2026-09-20T12:00:00",
                "igvk64.dll",
                "30.0.101.1273",
            )],
        );
        let j = to_json(&r);
        assert!(j.contains("\"schema\": \"winstatediag.driver_audit/1\""));
        assert!(j.contains("\"overall\": \"WARNING\""));
        assert!(j.contains("\"device\": \"Intel UHD Graphics 630\""));
        assert!(j.contains("\"driver_version\": \"30.0.101.1273\""));
        assert!(j.contains("\"status\": \"WARNING\""));
        assert!(j.contains("\"kind\": \"crash\""));
        assert!(j.contains("\"module\": \"igvk64.dll\""));
        assert!(j.contains("\"exception\": \"0xC0000005\""));
        assert!(j.contains("\"source\": \"Application / Application Error\""));
        assert!(j.contains("Realtek \\\"HD\\\" Audio"));
        // Balanced braces/brackets as a cheap well-formedness check.
        let opens = j.matches('{').count() + j.matches('[').count();
        let closes = j.matches('}').count() + j.matches(']').count();
        assert_eq!(opens, closes);
        let t = to_text(&r);
        assert!(t.contains("[Внимание] Intel UHD Graphics 630"));
        assert!(t.contains("igvk64.dll"));
    }

    #[test]
    fn write_report_creates_json_and_txt() {
        let dir = std::env::temp_dir().join(format!("wsd-da-test-{}", std::process::id()));
        let r = report(vec![intel_gpu()], vec![]);
        let json = write_report(&r, &dir, "24-09-26_10-00-00").unwrap();
        assert!(json.is_file());
        assert!(dir.join("DriverAudit_24-09-26_10-00-00.txt").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn summary_rows_show_flagged_first_then_representatives() {
        let mut chip = dev(
            "System",
            "Intel(R) 200 Series Chipset Family SMBus",
            "Intel",
            "10.1.19600.8418",
            0,
        );
        chip.pnp_id = "PCI\\SMB".into();
        let mut chip2 = dev("System", "Intel(R) Serial IO GPIO", "Intel", "30.100", 0);
        chip2.pnp_id = "PCI\\GPIO".into();
        let r = report(
            vec![
                intel_gpu(),
                dev(
                    "Display",
                    "NVIDIA GeForce RTX 3060",
                    "NVIDIA",
                    "32.0.15.6169",
                    0,
                ),
                chip,
                chip2,
                dev(
                    "MEDIA",
                    "Realtek High Definition Audio",
                    "Realtek",
                    "6.0.9815.1",
                    0,
                ),
                dev("MEDIA", "NVIDIA High Definition Audio", "NVIDIA", "1.3", 0),
                dev("Net", "Intel(R) Wi-Fi 6 AX201", "Intel", "23.110.1.2", 0),
                dev(
                    "SCSIAdapter",
                    "Standard NVM Express Controller",
                    "(Standard NVM Express Controller)",
                    "10.0.26100.1",
                    0,
                ),
            ],
            vec![app_crash(
                "2026-09-20T12:00:00",
                "igvk64.dll",
                "30.0.101.1273",
            )],
        );
        let (rows, more) = summary_rows(&r, 6);
        assert_eq!(more, 0);
        let labels: Vec<&str> = rows.iter().map(|i| i.label.as_str()).collect();
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[0].label, "Intel UHD Graphics 630");
        assert_eq!(rows[0].status, Severity::Warning);
        assert!(labels.contains(&"Чипсет (Intel)"));
        assert!(labels.contains(&"Аудио (Realtek)"));
        assert!(labels.contains(&"Сеть (Intel Wi-Fi)"));
        assert!(labels.contains(&"NVMe (Microsoft)"));
        // Many flagged items: the overflow is counted, flagged ones win.
        let many: Vec<RawDevice> = (0..9)
            .map(|i| {
                let mut d = dev("Keyboard", &format!("Broken {i}"), "Acme", "1", 10);
                d.pnp_id = format!("X\\{i}");
                d
            })
            .collect();
        let r2 = report(many, vec![]);
        let (rows2, more2) = summary_rows(&r2, 6);
        assert_eq!(rows2.len(), 6);
        assert_eq!(more2, 3);
    }

    // --- expected inactive drivers (e.g. Desktop Activity Moderator) -----

    fn dam_audit(
        file: RawDriverFile,
        sys_type: &str,
        image: &str,
        extra_events: Vec<RawEvent>,
        level_7026: Option<u32>,
    ) -> AuditReport {
        let mut e7026 = evt("SCM7026", 7026, "2026-09-24T08:00:00", &["dam"]);
        e7026.level = level_7026;
        let mut e2 = e7026.clone();
        e2.time = "2026-09-24T18:00:00".into();
        let mut events = vec![e7026, e2];
        events.extend(extra_events);
        classify(&RawAudit {
            generated: "2026-09-24T19:00:00".into(),
            window_days: 30,
            complete: true,
            devices: vec![intel_gpu()],
            sys_drivers: vec![RawSysDriver {
                name: "dam".into(),
                display_name: "Desktop Activity Moderator Driver".into(),
                path: image.into(),
                state: "Stopped".into(),
                start_mode: "System".into(),
                service_type: sys_type.into(),
                component_enabled: None,
            }],
            driver_files: vec![file],
            events,
            errors: vec![],
            sig_checks: Vec::new(),
            packages: Vec::new(),
            observations: Default::default(),
        })
    }

    #[test]
    fn v1212_component_policy_is_evidence_not_name_allowlist() {
        for (name, start, policy, tag, code, expected) in [
            (
                "luafv",
                "Auto",
                Some(false),
                "SCM7000",
                "%%1275",
                Severity::Ok,
            ),
            (
                "luafv",
                "Auto",
                Some(true),
                "SCM7000",
                "%%1275",
                Severity::Warning,
            ),
            (
                "luafv",
                "Auto",
                None,
                "SCM7000",
                "%%1275",
                Severity::Warning,
            ),
            (
                "luafv",
                "System",
                Some(false),
                "SCM7000",
                "%%2",
                Severity::Problem,
            ),
            ("wesp", "Disabled", None, "SCM7026", "", Severity::Ok),
            ("wesp", "System", None, "SCM7026", "", Severity::Problem),
        ] {
            let mut sd = vbox_sys("Stopped");
            sd.name = name.into();
            sd.display_name = name.into();
            sd.path = format!("C:\\Windows\\System32\\drivers\\{name}.sys");
            sd.start_mode = start.into();
            sd.component_enabled = policy;
            if name == "luafv" {
                sd.service_type = "File System Driver".into();
            }
            let mut f = dam_file();
            f.service = name.into();
            f.path = sd.path.clone();
            let mut e = evt(
                tag,
                if tag == "SCM7000" { 7000 } else { 7026 },
                "2026-10-12T08:00:00",
                &[name, code],
            );
            e.level = Some(2);
            let mut repeated = e.clone();
            repeated.time = "2026-10-12T08:01:00".into();
            let mut raw = raw_with(vec![sd], vec![e, repeated]);
            raw.driver_files = vec![f];
            let r = classify(&raw);
            assert_eq!(
                r.overall,
                expected,
                "{name}/{start}/{policy:?}/{code}: {}",
                to_text(&r)
            );
            assert!(to_json(&r).contains(name));
            if expected == Severity::Ok {
                raw.driver_files[0].signature = "HashMismatch".into();
                assert_ne!(
                    classify(&raw).overall,
                    Severity::Ok,
                    "invalid file must not be suppressed"
                );
                raw.driver_files[0].signature = "Valid".into();
                raw.events.push(evt(
                    "CI",
                    3004,
                    "2026-10-12T08:00:00",
                    &[&format!("{name}.sys")],
                ));
                assert_ne!(classify(&raw).overall, Severity::Ok, "CI remains visible");
            }
        }
    }

    fn dam_file() -> RawDriverFile {
        RawDriverFile {
            service: "dam".into(),
            path: "C:\\Windows\\system32\\drivers\\dam.sys".into(),
            exists: true,
            signature: "Valid".into(),
            signer: "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond".into(),
            company: "Microsoft Corporation".into(),
            version: "10.0.26100.9444".into(),
        }
    }

    const DAM_IMAGE: &str = "C:\\WINDOWS\\system32\\drivers\\dam.sys";

    #[test]
    fn dam_informational_7026_is_expected_inactive_not_a_problem() {
        let r = dam_audit(dam_file(), "Kernel Driver", DAM_IMAGE, vec![], Some(4));
        assert_eq!(r.overall, Severity::Ok);
        assert_eq!(r.count(Severity::Problem), 0);
        assert_eq!(r.count(Severity::Warning), 0);
        assert!(r.items.iter().all(|i| !i.label.contains("dam")));
        assert_eq!(r.expected_inactive.len(), 1);
        let e = &r.expected_inactive[0];
        assert_eq!(e.count, 2, "repeated 7026 merged");
        assert!(e.reason.contains("Desktop Activity Moderator Driver"));
        assert!(e.reason.contains("Исправление не требуется"));
        let j = to_json(&r);
        assert!(j.contains("\"expected_inactive_drivers\""));
        assert!(j.contains("\"severity\": \"INFO\""));
        assert!(j.contains("\"overall\": \"OK\""));
        // Client-facing text report does not mention it.
        assert!(!to_text(&r).contains("dam"));
        // The dashboard card shows no problem row for it.
        let (rows, more) = summary_rows(&r, 6);
        assert!(rows.iter().all(|i| i.status == Severity::Ok) && more == 0);
    }

    #[test]
    fn damaged_or_invalid_dam_is_still_a_problem() {
        let cases: Vec<(&str, AuditReport)> = vec![
            ("invalid signature", {
                let mut f = dam_file();
                f.signature = "HashMismatch".into();
                dam_audit(f, "Kernel Driver", DAM_IMAGE, vec![], Some(4))
            }),
            ("missing file", {
                let mut f = dam_file();
                f.exists = false;
                dam_audit(f, "Kernel Driver", DAM_IMAGE, vec![], Some(4))
            }),
            ("non-Microsoft signer", {
                let mut f = dam_file();
                f.signer = "CN=Someone Else".into();
                dam_audit(f, "Kernel Driver", DAM_IMAGE, vec![], Some(4))
            }),
            (
                "wrong ImagePath",
                dam_audit(
                    dam_file(),
                    "Kernel Driver",
                    "C:\\x\\evil.sys",
                    vec![],
                    Some(4),
                ),
            ),
            (
                "wrong service type",
                dam_audit(dam_file(), "Own Process", DAM_IMAGE, vec![], Some(4)),
            ),
            (
                "Code Integrity failure",
                dam_audit(
                    dam_file(),
                    "Kernel Driver",
                    DAM_IMAGE,
                    vec![evt(
                        "CI",
                        3033,
                        "2026-09-24T09:00:00",
                        &[
                            "0x4c",
                            "\\Device\\HarddiskVolume3\\Windows\\System32\\drivers\\dam.sys",
                        ],
                    )],
                    Some(4),
                ),
            ),
            (
                "real SCM error",
                dam_audit(
                    dam_file(),
                    "Kernel Driver",
                    DAM_IMAGE,
                    vec![evt(
                        "SCMERR",
                        7009,
                        "2026-09-24T09:00:00",
                        &["30000", "Desktop Activity Moderator Driver"],
                    )],
                    Some(4),
                ),
            ),
            (
                "7026 at error level",
                dam_audit(dam_file(), "Kernel Driver", DAM_IMAGE, vec![], Some(2)),
            ),
        ];
        for (what, r) in cases {
            assert_eq!(r.overall, Severity::Problem, "{what}");
            assert!(r.expected_inactive.is_empty(), "{what}");
            let it = item(&r, "dam");
            assert_eq!(it.status, Severity::Problem, "{what}");
            assert!(
                it.evidence.iter().any(|e| e.reason.contains("проверка:")),
                "{what}"
            );
        }
    }

    #[test]
    fn parse_reads_driver_file_records_level_and_service_type() {
        let raw = parse_collector_output(
            "SYS\tdam\tDesktop Activity Moderator Driver\tC:\\WINDOWS\\system32\\drivers\\dam.sys\tStopped\tSystem\tKernel Driver\n\
             EVT\tSCM7026\t7026\t2026-09-24T08:00:00\tService Control Manager\tdam\tmsg\t4\n\
             DRVFILE\tdam\tC:\\WINDOWS\\system32\\drivers\\dam.sys\tTrue\tValid\tCN=Microsoft Windows\tMicrosoft Corporation\t10.0.26100.9444\n",
        );
        assert_eq!(raw.sys_drivers[0].service_type, "Kernel Driver");
        assert_eq!(raw.events[0].level, Some(4));
        let f = &raw.driver_files[0];
        assert!(f.exists && f.signature == "Valid" && f.version == "10.0.26100.9444");
        let r = classify(&raw);
        assert_eq!(r.overall, Severity::Ok);
        assert_eq!(r.expected_inactive.len(), 1);
    }

    // ---- v1.1 RC stabilization: driver / service failures in the window ----

    fn vbox_sys(state: &str) -> RawSysDriver {
        RawSysDriver {
            name: "VBoxNetLwf".into(),
            display_name: "VirtualBox NDIS6 Bridged Networking Driver".into(),
            path: "C:\\Windows\\system32\\DRIVERS\\VBoxNetLwf.sys".into(),
            state: state.into(),
            start_mode: "System".into(),
            service_type: "Kernel Driver".into(),
            component_enabled: None,
        }
    }

    fn raw_with(sys: Vec<RawSysDriver>, events: Vec<RawEvent>) -> RawAudit {
        RawAudit {
            generated: "2026-10-13T22:49:52".into(),
            window_days: 30,
            complete: true,
            devices: vec![intel_gpu()],
            sys_drivers: sys,
            events,
            ..Default::default()
        }
    }

    #[test]
    fn vboxnetlwf_7026_registered_and_stopped_is_problem() {
        let r = classify(&raw_with(
            vec![vbox_sys("Stopped")],
            vec![evt("SCM7026", 7026, "2026-10-12T08:00:00", &["VBoxNetLwf"])],
        ));
        assert_eq!(r.overall, Severity::Problem);
        assert_eq!(item(&r, "VBoxNetLwf").status, Severity::Problem);
        assert_ne!(r.verdict_code(), "OK");
    }

    #[test]
    fn vboxnetlwf_7000_by_display_name_is_reported() {
        let r = classify(&raw_with(
            vec![vbox_sys("Running")],
            vec![evt(
                "SCM7000",
                7000,
                "2026-10-12T08:00:00",
                &["VirtualBox NDIS6 Bridged Networking Driver", "%%1275"],
            )],
        ));
        assert_eq!(r.overall, Severity::Warning);
    }

    #[test]
    fn unregistered_driver_7026_in_window_is_warning_not_ok() {
        // Driver no longer (or not readably) registered: the in-window load
        // failure is still a confirmed failure, never a silent OK.
        let r = classify(&raw_with(
            vec![],
            vec![evt("SCM7026", 7026, "2026-10-12T08:00:00", &["VBoxNetLwf"])],
        ));
        assert_eq!(r.overall, Severity::Warning);
        assert!(r.unattributed.is_empty());
        let it = item(&r, "VBoxNetLwf");
        assert!(it.evidence[0].reason.contains("прошлый сбой"));
        assert_eq!(it.evidence[0].event_id, Some(7026));
        assert_eq!(it.evidence[0].first_seen, "2026-10-12T08:00:00");
    }

    #[test]
    fn kernel_ci_for_unregistered_sys_is_warning_not_software_note() {
        let r = classify(&raw_with(
            vec![],
            vec![evt(
                "CI",
                3033,
                "2026-10-12T08:00:00",
                &[
                    "\\Device\\HarddiskVolume3\\Windows\\System32\\drivers\\VBoxNetLwf.sys",
                    "System",
                ],
            )],
        ));
        assert_eq!(r.overall, Severity::Warning);
        assert!(r.software_findings.is_empty());
    }

    #[test]
    fn ci_3063_running_driver_is_security_warning() {
        let r = classify(&raw_with(
            vec![vbox_sys("Running")],
            vec![evt(
                "CI",
                3063,
                "2026-10-12T08:00:00",
                &[
                    "\\Device\\HarddiskVolume3\\Windows\\System32\\drivers\\VBoxNetLwf.sys",
                    "System",
                ],
            )],
        ));
        assert_eq!(r.overall, Severity::Warning);
    }

    #[test]
    fn user_mode_ci_stays_software_finding() {
        // Real MSI session class (3033 vulkan-1.dll): kept visible, not a
        // device-driver status.
        let r = classify(&raw_with(
            vec![],
            vec![evt(
                "CI",
                3033,
                "2026-10-12T08:00:00",
                &[
                    "\\Device\\HarddiskVolume3\\Windows\\System32\\vulkan-1.dll",
                    "C:\\Program Files\\App\\app.exe",
                ],
            )],
        ));
        assert_eq!(r.overall, Severity::Ok);
        assert_eq!(r.software_findings.len(), 1);
        assert_eq!(r.verdict_code(), "OK");
    }

    #[test]
    fn collector_error_makes_ok_incomplete() {
        let mut raw = raw_with(vec![], vec![]);
        raw.errors.push("SCM7026: Access is denied".into());
        let r = classify(&raw);
        assert_eq!(r.overall, Severity::Ok);
        assert!(r.is_incomplete_ok());
        assert_eq!(r.verdict_code(), "INCOMPLETE");
        let txt = to_text(&r);
        assert!(txt.contains("НЕПОЛНЫЕ ДАННЫЕ"));
        assert!(txt.contains("Access is denied"));
        let json = to_json(&r);
        assert!(json.contains("\"verdict\": \"INCOMPLETE\""));
        assert!(json.contains("\"overall\": \"INCOMPLETE\""));
    }

    #[test]
    fn missing_done_marker_makes_ok_incomplete() {
        let mut raw = raw_with(vec![], vec![]);
        raw.complete = false;
        assert_eq!(classify(&raw).verdict_code(), "INCOMPLETE");
    }

    #[test]
    fn incomplete_never_weakens_problem() {
        let mut raw = raw_with(
            vec![vbox_sys("Stopped")],
            vec![evt("SCM7026", 7026, "2026-10-12T08:00:00", &["VBoxNetLwf"])],
        );
        raw.errors.push("CI: log unreadable".into());
        assert_eq!(classify(&raw).verdict_code(), "PROBLEM");
    }

    #[test]
    fn report_names_window_and_sources() {
        let r = classify(&raw_with(vec![], vec![]));
        assert_eq!(
            r.window_text(),
            "2026-09-13T22:49:52 — 2026-10-13T22:49:52 (30 дн.)"
        );
        let txt = to_text(&r);
        assert!(txt.contains("2026-09-13T22:49:52 — 2026-10-13T22:49:52"));
        assert!(txt.contains("Источники событий: System / Service Control Manager 7026"));
        let json = to_json(&r);
        assert!(json.contains("\"event_window\""));
        assert!(json.contains("\"coverage_gaps\": []"));
    }

    #[test]
    fn window_start_crosses_year_and_leap_day() {
        assert_eq!(
            window_start("2026-01-10T01:02:03", 30).as_deref(),
            Some("2025-12-11T01:02:03")
        );
        assert_eq!(
            window_start("2024-03-01T00:00:00", 1).as_deref(),
            Some("2024-02-29T00:00:00")
        );
        assert_eq!(window_start("garbage", 30), None);
    }
}

#[cfg(test)]
#[path = "driver_audit_v2_tests.rs"]
mod driver_audit_v2_tests;
