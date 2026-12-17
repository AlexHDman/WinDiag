//! Shared B6 model. A file, a source observation, and an independently
//! recorded incident have separate identities.
use super::{AppEvent, ApplicationEvidence, Facts, Kind, Row, cper, time};
use crate::crash_dump::{BugcheckEvent, BugcheckSource, Inventory, is_generic_module, module_stem};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const RULES_VERSION: &str = "IntelliBSOD-correlation-3.0.2";

#[derive(Clone, Debug, Serialize)]
pub(super) struct Evidence {
    pub source: String,
    pub event_id: Option<u32>,
    pub record_id: Option<u64>,
    #[serde(skip_serializing)]
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub channel: String,
    #[serde(skip_serializing)]
    pub computer: String,
    #[serde(skip_serializing)]
    pub report_id: String,
    pub time: Option<time::Stamp>,
    pub description: String,
    pub cper: Option<cper::Record>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub app_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub module_version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(super) struct CrashSignature {
    pub bugcheck: Option<String>,
    pub parameter: Option<String>,
    pub bucket: Option<String>,
    pub module: Option<String>,
    pub version: Option<String>,
    pub frames: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct CrashIncident {
    pub id: String,
    pub kind: Kind,
    pub group: String,
    pub observed: Option<time::Stamp>,
    pub boot: Option<time::Stamp>,
    pub occurred: Option<time::Stamp>,
    pub artifacts: Vec<usize>,
    pub evidence: Vec<Evidence>,
    pub signature: Option<CrashSignature>,
    pub local: bool,
    pub association: &'static str,
}

impl CrashIncident {
    pub(super) fn independently_identified(&self) -> bool {
        match self.association {
            "EVENT_RECORD" | "UNLINKED_WER" | "AMBIGUOUS_REPORT" | "FILE_OBSERVATION" => false,
            _ => {
                !self.evidence.is_empty()
                    && !matches!(
                        self.kind,
                        Kind::HardwareError | Kind::HardwareContext | Kind::Unidentified
                    )
            }
        }
    }

    pub fn epoch(&self) -> Option<i64> {
        self.occurred
            .as_ref()
            .and_then(|t| t.unix_seconds)
            .or_else(|| self.observed.as_ref().and_then(|t| t.unix_seconds))
    }
}

#[derive(Clone, Debug)]
pub(super) struct IncidentGroup {
    pub kind: Kind,
    pub name: String,
    pub artifacts: Vec<usize>,
    pub incidents: Vec<usize>,
    pub newest: Option<i64>,
}

impl IncidentGroup {
    pub fn title(&self, ru: bool) -> &str {
        match self.name.to_ascii_lowercase().as_str() {
            "startmenuexperiencehost.exe" => {
                if ru {
                    "Меню «Пуск»"
                } else {
                    "Start menu"
                }
            }
            "ledkeeper2.exe" => "LEDKeeper2",
            "python.exe" => "Python",
            "xray.exe" => "Xray",
            "watchdog" => "WATCHDOG",
            "resourcetimeout" => "ResourceTimeout",
            "" => self.kind.description(ru),
            _ => &self.name,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum Topic {
    Unknown,
    Memory,
    Processor,
    Pcie,
    Graphics,
    Storage,
    Driver,
}

impl Topic {
    pub fn name(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Unknown, true) => "Причина пока не установлена",
            (Self::Unknown, false) => "Cause not yet established",
            (Self::Memory, true) => "Память и контроллер",
            (Self::Memory, false) => "Memory and controller",
            (Self::Processor, true) => "Процессор и его подсистемы",
            (Self::Processor, false) => "Processor and related subsystems",
            (Self::Pcie, _) => "PCIe",
            (Self::Graphics, true) => "Графика и видеодрайвер",
            (Self::Graphics, false) => "Graphics and display driver",
            (Self::Storage, true) => "Накопитель, контроллер и файловая система",
            (Self::Storage, false) => "Storage, controller and filesystem",
            (Self::Driver, true) => "Драйвер или фильтр",
            (Self::Driver, false) => "Driver or filter",
        }
    }

    pub fn next(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Unknown, true) => "Сверь время сбоя, дампы и события той же загрузочной сессии.",
            (Self::Unknown, false) => {
                "Compare the crash time, dumps and events from the same boot session."
            }
            (Self::Memory, true) => {
                "Сверь поля CPER с картой слотов. При повторении проверь штатный профиль памяти и модули по отдельности."
            }
            (Self::Memory, false) => {
                "Compare CPER fields with the slot map. If repeated, check memory at stock settings and test modules individually."
            }
            (Self::Processor, true) => {
                "Проверь источник аппаратной записи и повторяемость банка или канала при штатных настройках."
            }
            (Self::Processor, false) => {
                "Check the hardware record source and bank or channel recurrence at stock settings."
            }
            (Self::Pcie, true) => {
                "Сопоставь PCIe-адрес и события устройства. Запись корневого порта не локализует конечное устройство."
            }
            (Self::Pcie, false) => {
                "Match the PCIe address and device events. A root-port report does not identify the endpoint."
            }
            (Self::Graphics, true) => {
                "Сравни TDR и стеки независимых аварий с версией драйвера на их даты."
            }
            (Self::Graphics, false) => {
                "Compare TDR and stacks from independent incidents with the driver version at each date."
            }
            (Self::Storage, true) => {
                "Сопоставь идентификатор физического диска, SMART/NVMe и ошибки контроллера за время сбоя."
            }
            (Self::Storage, false) => {
                "Match the physical disk identity, SMART/NVMe and controller errors at the crash time."
            }
            (Self::Driver, true) => {
                "Сверь модуль со стеком, версией из дампа и независимыми событиями DriverAudit."
            }
            (Self::Driver, false) => {
                "Match the module against the stack, dump-time version and independent DriverAudit records."
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct Hypothesis {
    pub topic: Topic,
    pub confidence: &'static str,
    pub supporting: Vec<String>,
    pub contradicting: Vec<String>,
    pub alternatives: Vec<Topic>,
    pub limitations: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct Recurrence {
    pub signature: CrashSignature,
    pub incidents: Vec<String>,
    pub eligible: usize,
    pub first: Option<i64>,
    pub last: Option<i64>,
}

pub(super) fn evidence(source: &str, id: Option<u32>, raw: &str, description: &str) -> Evidence {
    Evidence {
        source: source.into(),
        event_id: id,
        record_id: None,
        channel: String::new(),
        computer: String::new(),
        message: String::new(),
        report_id: String::new(),
        time: (!raw.is_empty()).then(|| time::Stamp::new(raw, "Event record")),
        description: description.into(),
        cper: None,
        pid: None,
        app_version: String::new(),
        module_version: String::new(),
    }
}

fn bug_evidence(bug: &BugcheckEvent) -> Evidence {
    let (source, id) = match bug.source {
        BugcheckSource::Wer1001 => ("WER-SystemErrorReporting", 1001),
        BugcheckSource::KernelPower41 => ("Kernel-Power", 41),
    };
    evidence(
        source,
        Some(id),
        &bug.time,
        &format!("BugCheck 0x{:08X} · {:?}", bug.code, bug.params),
    )
}

pub(super) fn normalized_path(path: &str) -> String {
    let path = path.replace('/', "\\");
    path.trim_start_matches(r"\\?\").to_lowercase()
}

pub(super) fn explicit_event(inventory: &Inventory, row: &str) -> Option<BugcheckEvent> {
    let path = normalized_path(row);
    let mut exact = inventory.bugchecks.iter().filter(|event| {
        event
            .dump_path
            .as_deref()
            .is_some_and(|named| normalized_path(named) == path)
    });
    let only = exact.next()?;
    exact.next().is_none().then(|| only.clone())
}

fn incident_key(scope: &str, identity: &str) -> String {
    // Keeps machine-specific event identifiers and paths out of exported IDs.
    let key = format!("{scope}\0{identity}");
    crate::content_hash::sha256(key.as_bytes())
        .map(|hash| format!("{scope}-{}", &hash[..16]))
        .unwrap_or_else(|_| format!("{scope}-unknown"))
}

fn signature(facts: &Facts) -> Option<CrashSignature> {
    let module = facts
        .named_module()
        .map(module_stem)
        .filter(|module| module != "memory_corruption");
    let mut frames = Vec::new();
    for text in &facts.stack {
        for value in text.split_ascii_whitespace().filter(|s| s.contains('!')) {
            let key = value
                .split('+')
                .next()
                .unwrap_or(value)
                .to_ascii_lowercase();
            if !frames.contains(&key) {
                frames.push(key);
            }
        }
    }
    let signature = CrashSignature {
        bugcheck: facts.bugcheck.clone(),
        parameter: matches!(
            facts.bugcheck.as_deref(),
            Some("0x0000001A" | "0x00000133" | "0x00000124")
        )
        .then(|| facts.bugcheck_parameters.first().cloned())
        .flatten(),
        bucket: facts.bucket.clone(),
        version: facts.version.clone().filter(|_| module.is_some()),
        module,
        frames,
    };
    (signature.bugcheck.is_some() || signature.bucket.is_some() || signature.module.is_some())
        .then_some(signature)
}

pub(super) fn event_kind(record: &AppEvent) -> Option<Kind> {
    match record.kind.to_ascii_lowercase().as_str() {
        "applicationcrash" | "appcrash" | "bex" | "bex64" => Some(Kind::ApplicationCrash),
        "applicationhang" | "apphang" | "apphangb1" | "apphangxprocb1" => {
            Some(Kind::ApplicationHang)
        }
        "livekernelevent" => Some(Kind::LiveKernel),
        "hardwareerror" => Some(Kind::HardwareError),
        "displayrecovered" | "storagehardware" | "filesystem" | "driverpnp"
        | "dumpavailability" => Some(Kind::HardwareContext),
        "systemhangconfirmed" => Some(Kind::SystemHang),
        _ => None,
    }
}

fn parse_pid(value: &str) -> Option<u32> {
    if let Some(hex) = value
        .trim()
        .strip_prefix("0x")
        .or_else(|| value.trim().strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.trim().parse().ok()
    }
    .filter(|pid| *pid > 0)
}

#[derive(Serialize)]
pub(super) struct Nearby<'a> {
    pub source: &'a str,
    pub event_id: u32,
    pub channel: &'a str,
    pub record_id: Option<u64>,
    pub time: &'a str,
    pub kind: &'a str,
    pub seconds_apart: i64,
    relation: &'static str,
}

pub(super) fn related_index(apps: &ApplicationEvidence) -> Vec<(i64, usize)> {
    let mut index: Vec<_> = apps
        .events
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            matches!(
                e.kind.as_str(),
                "DisplayRecovered"
                    | "DriverPnP"
                    | "WindowsUpdate"
                    | "StorageHardware"
                    | "Filesystem"
                    | "DumpAvailability"
                    | "MemoryTest"
                    | "HardwareError"
            )
        })
        .filter_map(|(i, e)| time::unix(&e.time).map(|t| (t, i)))
        .collect();
    index.sort_unstable();
    index
}

pub(super) fn related<'a>(
    event: &CrashIncident,
    apps: &'a ApplicationEvidence,
    index: &[(i64, usize)],
) -> Vec<Nearby<'a>> {
    let Some(epoch) = event.epoch().filter(|_| event.local) else {
        return vec![];
    };
    let boot = event.boot.as_ref().and_then(|b| b.unix_seconds);
    let not_before = boot.unwrap_or(i64::MIN).max(epoch.saturating_sub(1800));
    let begin = index.partition_point(|&(t, _)| t < not_before);
    let end = index.partition_point(|&(t, _)| t <= epoch.saturating_add(600));
    let host = event
        .evidence
        .iter()
        .find(|e| !e.computer.is_empty())
        .map(|e| e.computer.as_str());
    let mut matches: Vec<_> = index
        .get(begin..end)
        .unwrap_or_default()
        .iter()
        .filter_map(|&(t, i)| {
            let source = apps.events.get(i)?;
            if host.is_some_and(|name| {
                !source.computer.is_empty() && !source.computer.eq_ignore_ascii_case(name)
            }) {
                return None;
            }
            let record_id = source.record_id.parse().ok();
            if event.evidence.iter().any(|e| {
                e.record_id.is_some() && e.record_id == record_id && e.channel == source.channel
            }) {
                return None;
            }
            Some(Nearby {
                source: &source.source,
                event_id: source.event_id,
                channel: &source.channel,
                record_id,
                time: &source.time,
                kind: &source.kind,
                seconds_apart: t - epoch,
                relation: "TEMPORAL_CONTEXT_ONLY",
            })
        })
        .collect();
    // Keep the nearest context bounded for a storm of events. Full records live in associated_events.
    if matches.len() > 100 {
        matches.sort_by_key(|item| item.seconds_apart.abs());
        matches.truncate(100);
        matches.sort_by_key(|item| item.seconds_apart);
    }
    matches
}

pub(super) fn from_catalog(
    inventory: Option<&Inventory>,
    apps: &ApplicationEvidence,
    rows: &[Row],
    facts: &BTreeMap<usize, Facts>,
) -> Vec<CrashIncident> {
    let mut incidents = Vec::new();
    let mut boot_ids = BTreeMap::new();
    if let Some(inv) = inventory {
        for boot in &inv.incidents {
            if boot.boot.is_empty()
                && !boot.sources.iter().any(|source| source == "KP41")
                && inv.incidents.iter().any(|other| {
                    other.boot.is_empty()
                        && other.sources.iter().any(|source| source == "KP41")
                        && time::unix(&other.logged)
                            .zip(time::unix(&boot.logged))
                            .is_some_and(|(a, b)| (a - b).abs() <= 120)
                })
            {
                // There is no proof that the 6008 describes a different shutdown.
                continue;
            }
            let id = incident_key(
                "Boot",
                if boot.boot.is_empty() {
                    &boot.logged
                } else {
                    &boot.boot
                },
            );
            let kind = if boot.bugcheck_code != 0 {
                Kind::Kernel
            } else {
                Kind::UnexpectedShutdown
            };
            let sources = boot.sources.iter().map(|name| {
                evidence(
                    name,
                    if name == "KP41" {
                        Some(41)
                    } else if name == "EL6008" {
                        Some(6008)
                    } else {
                        None
                    },
                    &boot.logged,
                    "Unexpected shutdown observed at next boot",
                )
            });
            boot_ids.insert(boot.logged.as_str(), incidents.len());
            incidents.push(CrashIncident {
                id,
                kind,
                group: String::new(),
                artifacts: vec![],
                observed: Some(time::Stamp::new(&boot.logged, "Shutdown event record")),
                boot: (!boot.boot.is_empty())
                    .then(|| time::Stamp::new(&boot.boot, "Following boot")),
                occurred: None,
                evidence: sources.collect(),
                local: true,
                signature: None,
                association: "BOOT",
            });
        }
        for bug in &inv.bugchecks {
            let exact_boot = if bug.boot.is_empty() {
                None
            } else {
                inv.incidents
                    .iter()
                    .find(|event| event.boot == bug.boot)
                    .and_then(|event| boot_ids.get(event.logged.as_str()).copied())
            };
            let exact_boot = exact_boot
                .or_else(|| boot_ids.get(bug.time.as_str()).copied())
                .or_else(|| {
                    let sec = time::unix(&bug.time)?;
                    let mut possible = inv.incidents.iter().filter(|boot| {
                        !boot.boot.is_empty()
                            && boot.bugcheck_code == u64::from(bug.code)
                            && boot.bugcheck_code != 0
                            && bug.boot.is_empty()
                            && time::unix(&boot.logged).is_some_and(|other| sec == other)
                    });
                    let only = possible.next()?;
                    if possible.next().is_none() {
                        boot_ids.get(only.logged.as_str()).copied()
                    } else {
                        None
                    }
                });
            if let Some(i) = exact_boot {
                let incident = &mut incidents[i];
                incident.kind = Kind::Kernel;
                incident.evidence.push(bug_evidence(bug));
                incident.signature = Some(CrashSignature {
                    bugcheck: Some(format!("0x{:08X}", bug.code)),
                    parameter: None,
                    bucket: None,
                    module: None,
                    version: None,
                    frames: vec![],
                });
            } else {
                let key = format!(
                    "{}:{:x}:{:?}:{:?}",
                    bug.time, bug.code, bug.params, bug.source
                );
                incidents.push(CrashIncident {
                    id: incident_key("BugCheck", &key),
                    kind: Kind::Kernel,
                    group: String::new(),
                    observed: Some(time::Stamp::new(&bug.time, "BugCheck event record")),
                    boot: None,
                    occurred: None,
                    artifacts: vec![],
                    evidence: vec![bug_evidence(bug)],
                    local: true,
                    association: "EVENT",
                    signature: Some(CrashSignature {
                        bugcheck: Some(format!("0x{:08X}", bug.code)),
                        parameter: None,
                        bucket: None,
                        module: None,
                        version: None,
                        frames: vec![],
                    }),
                });
            }
        }
    }
    let mut report_incidents = BTreeMap::<String, Vec<usize>>::new();
    let mut records_seen = BTreeSet::new();
    let mut named_dumps = BTreeMap::<String, Vec<usize>>::new();
    let mut ordered: Vec<_> = apps.events.iter().collect();
    ordered.sort_by_key(|record| matches!(record.event_id, 1001) || record.source.contains("WER"));
    for record in ordered {
        let Some(kind) = event_kind(record) else {
            continue;
        };
        let named = if kind == Kind::HardwareContext {
            record.source.clone()
        } else {
            record.group_name().to_ascii_lowercase()
        };
        let raw_key = record.identity();
        let report_key = record.has_report_id().then(|| {
            format!(
                "{:?}:{}:{}:{}",
                kind,
                record.computer.to_ascii_lowercase(),
                named,
                record.report_id.trim().to_ascii_lowercase(),
            )
        });
        // Never merge two distinct records written by the same event source.
        // A copied export matches the exact record key. A second source can
        // corroborate the GUID only on the same machine and for the same kind.
        if !records_seen.insert(raw_key.clone()) {
            continue;
        }
        let fact_key = report_key.as_ref().and_then(|id| {
            let indices: &Vec<usize> = report_incidents.get(id)?;
            let mut eligible = indices.iter().copied().filter(|i| {
                let existing = &incidents[*i];
                !existing.evidence.iter().any(|p| {
                    p.source == record.source
                        || p.pid
                            .zip(parse_pid(&record.process_id))
                            .is_some_and(|(a, b)| a != b)
                        || (!p.app_version.is_empty()
                            && !record.version.is_empty()
                            && p.app_version != record.version)
                        || (!p.module_version.is_empty()
                            && !record.module_version.is_empty()
                            && p.module_version != record.module_version)
                }) && existing
                    .epoch()
                    .zip(time::unix(&record.time))
                    .is_some_and(|(a, b)| a.abs_diff(b) <= 300)
            });
            let one = eligible.next()?;
            eligible.next().is_none().then_some(one)
        });
        let mut item = evidence(
            &record.source,
            Some(record.event_id),
            &record.time,
            &record.evidence_summary(),
        );
        item.record_id = record.record_id.parse().ok();
        item.channel.clone_from(&record.channel);
        item.computer.clone_from(&record.computer);
        item.message.clone_from(&record.message);
        item.report_id.clone_from(&record.report_id);
        item.pid = parse_pid(&record.process_id);
        item.app_version.clone_from(&record.version);
        item.module_version.clone_from(&record.module_version);
        if kind == Kind::HardwareError {
            item.cper = cper::decode(&record.raw_cper);
        }
        if let Some(index) = fact_key {
            let existing: &mut CrashIncident = &mut incidents[index];
            existing.evidence.push(item);
            existing.association = "CORROBORATED_REPORT";
            if !record.dump_path.is_empty() {
                named_dumps
                    .entry(normalized_path(&record.dump_path))
                    .or_default()
                    .push(index);
            }
            continue;
        }
        if !record.dump_path.is_empty() {
            named_dumps
                .entry(normalized_path(&record.dump_path))
                .or_default()
                .push(incidents.len());
        }
        if let Some(id) = &report_key {
            report_incidents
                .entry(id.clone())
                .or_default()
                .push(incidents.len());
        }
        incidents.push(CrashIncident {
            id: incident_key("Event", &raw_key),
            kind,
            group: record.group_name(),
            local: true,
            observed: Some(time::Stamp::new(&record.time, "Event record")),
            boot: None,
            occurred: None,
            artifacts: vec![],
            evidence: vec![item],
            signature: None,
            association: if report_key.is_some() && matches!(record.event_id, 1000 | 1002) {
                "IDENTIFIED_REPORT"
            } else if record.source.contains("WER") || record.event_id == 1001 {
                "UNLINKED_WER"
            } else {
                "EVENT_RECORD"
            },
        });
    }
    for candidates in report_incidents.values().filter(|c| c.len() > 1) {
        for &i in candidates {
            incidents[i].association = "AMBIGUOUS_REPORT";
        }
    }
    let mut hashes = BTreeMap::new();
    let mut order: Vec<_> = rows.iter().enumerate().collect();
    order.sort_by_key(|(_, row)| row.event.is_none());
    for (i, row) in order {
        let all_facts = facts;
        let facts = all_facts.get(&i);
        let hash = facts.and_then(|f| f.content_hash.as_deref());
        if let Some(&index) = hash.and_then(|hash| hashes.get(hash)) {
            let existing: &mut CrashIncident = &mut incidents[index];
            existing.artifacts.push(i);
            continue;
        }
        let recorded = facts
            .and_then(|f| f.header_facts.as_ref())
            .and_then(|h| h.recorded_unix)
            .map(|n| time::Stamp::new(&format!("unix:{n}"), "Dump header"));
        let matched = row
            .event
            .as_ref()
            .and_then(|bug| {
                let proof = bug_evidence(bug);
                let matching = incidents.iter().position(|inc| {
                    inc.evidence.iter().any(|e| {
                        e.event_id == proof.event_id
                            && e.source == proof.source
                            && e.time == proof.time
                            && e.description == proof.description
                    })
                });
                let reusable = row.dump.kind == super::DumpKind::Full
                    || row.dump.name.eq_ignore_ascii_case("MEMORY.DMP");
                let proven = if reusable {
                    facts
                        .and_then(|f| f.header_facts.as_ref())
                        .is_some_and(|h| {
                            h.bugcheck == Some(bug.code)
                                && h.parameters.is_some_and(|p| bug.params.as_slice() == p)
                                && h.recorded_unix.zip(time::unix(&bug.time)).is_some_and(
                                    |(dump, log)| dump <= log + 5 && log - dump <= 86400,
                                )
                        })
                } else {
                    true
                };
                matching.filter(|_| proven && facts.is_none_or(|f| f.conflict.is_none()))
            })
            .or_else(|| {
                if !row.local {
                    return None;
                }
                let paths = named_dumps.get(&normalized_path(&row.dump.path))?;
                let mut indices = paths
                    .iter()
                    .copied()
                    .filter(|i| incidents[*i].kind == row.kind)
                    .collect::<Vec<_>>();
                indices.sort_unstable();
                indices.dedup();
                if indices.len() == 1 {
                    indices.first().copied()
                } else {
                    None
                }
            });
        let index = if let Some(index) = matched {
            let inc = &mut incidents[index];
            inc.artifacts.push(i);
            inc.association = "EXACT_WER_DUMP_PATH";
            if facts.is_some_and(|f| f.header_facts.as_ref().is_some_and(|h| !h.user_mode())) {
                inc.occurred = inc.occurred.clone().or(recorded);
            }
            if let Some(value) = facts.and_then(signature)
                && inc
                    .signature
                    .as_ref()
                    .is_none_or(|old| old.module.is_none() && old.bucket.is_none())
            {
                inc.signature = Some(value);
            }
            index
        } else if row.local
            && row.kind == Kind::Kernel
            && facts.is_some_and(|f| {
                f.header_facts
                    .as_ref()
                    .is_some_and(|h| h.bugcheck.is_some())
                    && f.conflict.is_none()
            })
        {
            let proof = facts.and_then(|f| f.header_facts.as_ref()).unwrap();
            // A second kernel dump only joins the first when all stop
            // parameters and header time prove the same occurrence.
            let same = recorded
                .as_ref()
                .and_then(|stamp| stamp.unix_seconds)
                .and_then(|epoch| {
                    let mut same = incidents.iter().enumerate().filter(|(_, inc)| {
                        inc.local
                            && inc.kind == Kind::Kernel
                            && inc.occurred.as_ref().and_then(|t| t.unix_seconds) == Some(epoch)
                            && inc.artifacts.iter().any(|a| {
                                all_facts
                                    .get(a)
                                    .and_then(|f| f.header_facts.as_ref())
                                    .is_some_and(|other| {
                                        other.bugcheck == proof.bugcheck
                                            && other.parameters == proof.parameters
                                    })
                            })
                    });
                    let only = same.next()?.0;
                    same.next().is_none().then_some(only)
                });
            if let Some(index) = same {
                incidents[index].artifacts.push(i);
                if let Some(hash) = hash {
                    hashes.insert(hash, index);
                }
                continue;
            }
            let index = incidents.len();
            let key = format!("{}:{:?}", row.dump.path, proof.recorded_unix);
            incidents.push(CrashIncident {
                id: incident_key("DumpStop", &key),
                kind: Kind::Kernel,
                group: String::new(),
                observed: None,
                boot: None,
                occurred: recorded,
                artifacts: vec![i],
                evidence: vec![evidence(
                    "Kernel dump header",
                    None,
                    "",
                    "Non-zero BugCheck in a local crash dump",
                )],
                signature: facts.and_then(signature),
                local: true,
                association: "KERNEL_HEADER",
            });
            index
        } else {
            continue;
        };
        if let Some(hash) = hash {
            hashes.insert(hash, index);
        }
    }
    incidents
}

/// An unlinked artifact is still selectable. Its metadata is an observation,
/// separate from the count of corroborated incidents or Windows log records.
pub(super) fn append_file_observations(
    events: &mut Vec<CrashIncident>,
    rows: &[Row],
    facts: &BTreeMap<usize, Facts>,
) {
    let attached: BTreeSet<_> = events
        .iter()
        .flat_map(|e| e.artifacts.iter().copied())
        .collect();
    let mut hashes = BTreeMap::<&str, usize>::new();
    for (i, row) in rows.iter().enumerate() {
        if attached.contains(&i) {
            continue;
        }
        let data = facts.get(&i);
        let hash = data
            .and_then(|f| f.content_hash.as_deref())
            .filter(|_| data.is_some_and(|f| f.conflict.is_none()));
        if let Some(&previous) = hash.and_then(|hash| hashes.get(hash)) {
            events[previous].artifacts.push(i);
            continue;
        }
        if let Some(hash) = hash {
            hashes.insert(hash, events.len());
        }
        let observed = time::Stamp::new(&row.dump.modified, "File modification (approximation)");
        let occurred = data
            .and_then(Facts::primary_time)
            .filter(|&stamp| Some(stamp) != observed.unix_seconds)
            .map(|stamp| time::Stamp::new(&format!("unix:{stamp}"), "Dump-recorded time"));
        let group = row.group_name();
        let kind = if row.kind == Kind::Kernel
            || row.kind == Kind::Unidentified
                && data.is_some_and(|f| {
                    f.header_facts
                        .as_ref()
                        .is_some_and(super::header::Header::user_mode)
                        && f.exception.is_none()
                }) {
            Kind::Unidentified
        } else {
            row.kind
        };
        events.push(CrashIncident {
            id: incident_key(
                "FileObservation",
                &format!(
                    "{}:{}:{}",
                    normalized_path(&row.dump.path),
                    row.dump.size,
                    row.dump.modified
                ),
            ),
            kind,
            group,
            observed: Some(observed),
            boot: None,
            occurred,
            artifacts: vec![i],
            evidence: vec![],
            signature: data.and_then(signature),
            local: row.local,
            association: "FILE_OBSERVATION",
        });
    }
}

pub(super) fn groups(
    rows: &[Row],
    incidents: &[CrashIncident],
    facts: &BTreeMap<usize, Facts>,
) -> Vec<IncidentGroup> {
    let mut groups: BTreeMap<(Kind, String), IncidentGroup> = BTreeMap::new();
    let mut row_groups = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        let name = row.group_name();
        let kind = if row.kind == Kind::Kernel
            && !incidents
                .iter()
                .any(|e| e.kind == Kind::Kernel && e.artifacts.contains(&i))
        {
            Kind::Unidentified
        } else {
            row.kind
        };
        let group = groups
            .entry((kind, name.to_lowercase()))
            .or_insert_with(|| IncidentGroup {
                kind,
                name,
                artifacts: vec![],
                incidents: vec![],
                newest: None,
            });
        group.artifacts.push(i);
        let date = facts
            .get(&i)
            .and_then(|f| f.primary_time())
            .or_else(|| time::unix(&row.dump.modified));
        group.newest = group.newest.max(date);
        row_groups.insert(i, (group.kind, group.name.to_lowercase()));
    }
    for (i, incident) in incidents.iter().enumerate() {
        let key = incident
            .artifacts
            .iter()
            .find_map(|r| row_groups.get(r))
            .cloned()
            .unwrap_or_else(|| (incident.kind, incident.group.to_lowercase()));
        let group = groups.entry(key).or_insert_with(|| IncidentGroup {
            kind: incident.kind,
            name: incident.group.clone(),
            artifacts: vec![],
            incidents: vec![],
            newest: None,
        });
        group.incidents.push(i);
        group.newest = group.newest.max(incident.epoch());
    }
    groups.into_values().collect()
}

pub(super) fn repeats(incidents: &[&CrashIncident]) -> Vec<Recurrence> {
    let mut map = BTreeMap::<CrashSignature, Vec<&CrashIncident>>::new();
    for incident in incidents {
        if let Some(signature) = &incident.signature {
            map.entry(signature.clone()).or_default().push(incident);
        }
    }
    let eligible = map.values().map(Vec::len).sum();
    map.into_iter()
        .filter(|(_, occurrences)| occurrences.len() >= 2)
        .map(|(signature, occurrences)| {
            let periods = occurrences.iter().filter_map(|event| event.epoch());
            Recurrence {
                signature,
                eligible,
                incidents: occurrences.iter().map(|event| event.id.clone()).collect(),
                first: periods.clone().min(),
                last: periods.max(),
            }
        })
        .collect()
}

pub(super) fn assess(
    incidents: &[&CrashIncident],
    apps: &ApplicationEvidence,
    facts: &BTreeMap<usize, Facts>,
) -> Hypothesis {
    let mut result = Hypothesis {
        topic: Topic::Unknown,
        confidence: "INSUFFICIENT_DATA",
        supporting: vec![],
        contradicting: vec![],
        alternatives: vec![],
        limitations: vec![],
    };
    let mut scores = BTreeMap::<u8, (Topic, BTreeSet<String>)>::new();
    let mut note = |topic: Topic, id: &str| {
        scores
            .entry(topic as u8)
            .or_insert_with(|| (topic, BTreeSet::new()))
            .1
            .insert(id.into());
    };
    let mut weak = false;
    let only_hardware =
        !incidents.is_empty() && incidents.iter().all(|e| e.kind == Kind::HardwareError);
    let mut corrected_only = true;
    for incident in incidents {
        for e in &incident.evidence {
            if let Some(cper) = &e.cper {
                let tied_to_crash = incidents.iter().any(|other| {
                    other.kind == Kind::Kernel
                        && other
                            .occurred
                            .as_ref()
                            .and_then(|stamp| stamp.unix_seconds)
                            .zip(e.time.as_ref().and_then(|stamp| stamp.unix_seconds))
                            .is_some_and(|(a, b)| (a - b).abs() <= 120)
                });
                if !only_hardware && (cper.severity >= 2 || !tied_to_crash) {
                    continue;
                }
                corrected_only &= cper.severity >= 2;
                for section in &cper.sections {
                    match section.kind.as_str() {
                        "MEMORY" => note(Topic::Memory, &incident.id),
                        "PCIE" => note(Topic::Pcie, &incident.id),
                        "PROCESSOR" => note(Topic::Processor, &incident.id),
                        _ => {}
                    }
                }
            }
        }
        let reported = incident
            .occurred
            .as_ref()
            .and_then(|time| time.unix_seconds);
        let overlap = |candidate: &AppEvent| {
            incident.local
                && reported
                    .zip(time::unix(&candidate.time))
                    .is_some_and(|(x, y)| (x - y).abs() <= 120)
        };
        for &index in &incident.artifacts {
            let Some(result) = facts.get(&index) else {
                continue;
            };
            if let Some(conflict) = &result.conflict {
                // Header and debugger or event recorded different stop data.
                weak = true;
                if !conflict.is_empty() {
                    continue;
                }
            }
            let good_symbols = result.symbols.is_some_and(|s| s == "OK" || s == "PARTIAL");
            if result.memory_corruption {
                weak = true;
            }
            let module = result
                .module
                .as_deref()
                .map(module_stem)
                .unwrap_or_default();
            if good_symbols
                && !is_generic_module(&module)
                && !module.is_empty()
                && result.linked.iter().any(|link| link.verified_near_crash)
            {
                note(Topic::Driver, &incident.id);
            }
            if matches!(
                result.bugcheck.as_deref(),
                Some("0x00000116" | "0x00000119")
            ) && apps
                .events
                .iter()
                .any(|e| overlap(e) && e.kind == "DisplayRecovered")
            {
                note(Topic::Graphics, &incident.id);
            }
        }
        if apps.events.iter().any(|e| {
            overlap(e)
                && e.kind == "StorageHardware"
                && e.device.starts_with("SCSI\\Disk")
                && e.device.split('\\').count() >= 3
        }) {
            note(Topic::Storage, &incident.id);
        }
    }
    let mut topics: Vec<_> = scores.into_values().collect();
    topics.sort_by_key(|(topic, ids)| (std::cmp::Reverse(ids.len()), *topic as u8));
    if let Some((topic, ids)) = topics.first() {
        result.topic = *topic;
        result.confidence = if ids.len() >= 2 && !weak && (!only_hardware || !corrected_only) {
            "MEDIUM"
        } else {
            "LOW"
        };
        result.supporting.extend(ids.iter().cloned());
        result
            .alternatives
            .extend(topics.iter().skip(1).map(|(other, _)| *other));
        if *topic == Topic::Memory {
            result.alternatives.push(Topic::Driver);
        }
        if *topic == Topic::Graphics {
            result.alternatives.push(Topic::Pcie);
        }
    }
    if weak {
        result
            .contradicting
            .push("CONFLICTING_STOP_DATA_OR_UNLOCALIZED_CORRUPTION".into());
    }
    if result.topic != Topic::Unknown {
        result
            .limitations
            .push("A faulting part has not been isolated");
    }
    if incidents.is_empty() {
        result
            .limitations
            .push("No independently recorded incident in selection");
    }
    result
}
