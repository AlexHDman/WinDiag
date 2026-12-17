use super::external::{Reading, Workspace};
use super::*;
use crate::portable_tools::{CRYSTALDISKINFO, VICTORIA};
use crate::report_package::EvidenceFile;
use serde_json::json;
use std::sync::{Arc, atomic::Ordering};
impl Disk {
    pub(super) fn fingerprint(&self) -> Option<String> {
        let serial = self.serial.trim().to_ascii_uppercase();
        if self.key.is_none()
            || self.model.trim().is_empty()
            || serial.len() < 3
            || serial.chars().all(|c| matches!(c, '0' | ' ' | '-' | 'F'))
            || matches!(
                serial.as_str(),
                "UNKNOWN" | "NONE" | "N/A" | "DEFAULT STRING" | "123456789"
            )
        {
            return None;
        }
        crate::content_hash::sha256(
            format!(
                "{}|{}|{}|{}",
                self.model.trim().to_ascii_uppercase(),
                serial,
                self.bus.to_ascii_uppercase(),
                self.size
            )
            .as_bytes(),
        )
        .ok()
    }
}
pub(super) fn severity(a: &ata_smart::Attribute) -> u8 {
    if a.failing() {
        return 4;
    }
    match a.id {
        197 | 198 | 187 if a.raw > 0 => 4,
        5 | 196 if a.raw > 0 => 3,
        199 | 10 if a.raw > 0 => 2,
        9 if a.raw >= 50_000 => 2,
        194 if a.raw & 255 >= 60 && a.raw & 255 < 120 => 3,
        5 | 10 | 187 | 196..=199 if a.raw == 0 => 1,
        _ if a.threshold.is_some_and(|t| t > 0)
            && !ata_smart::attribute_name(a.id).is_empty()
            && !ata_smart::attribute_name(a.id).contains("vendor") =>
        {
            1
        }
        _ => 0,
    }
}
impl Health {
    pub(super) fn usable(&self) -> bool {
        !self.ata_attributes.is_empty()
            || self.critical_warning.is_some()
            || self.temperature_c.is_some()
            || self.hours.is_some()
            || !self.errors.is_empty()
    }
    pub(super) fn metrics(&self) -> BTreeMap<String, String> {
        let mut r = self.errors.clone();
        for (k, v) in [
            ("°C", self.temperature_c.map(|v| v.round().to_string())),
            ("Hours", self.hours.clone()),
            ("Cycles", self.power_cycles.clone()),
            ("Used %", self.used_percent.map(|n| n.to_string())),
            (
                "Critical warning",
                self.critical_warning.map(|n| n.to_string()),
            ),
            ("Unsafe shutdowns", self.unsafe_shutdowns.clone()),
            ("Spare %", self.available_spare.map(|a| a.0.to_string())),
            (
                "Read GB",
                self.read_bytes.map(|v| (v / 1_000_000_000).to_string()),
            ),
            (
                "Written GB",
                self.written_bytes.map(|v| (v / 1_000_000_000).to_string()),
            ),
        ] {
            if let Some(v) = v {
                r.insert(k.into(), v);
            }
        }
        r
    }
    pub(super) fn level(&self) -> u8 {
        let n = if self.critical
            || self.critical_warning.is_some_and(|n| n != 0)
            || self.available_spare.is_some_and(|(a, b)| a < b)
        {
            4
        } else if self.used_percent.is_some_and(|n| n >= 100)
            || self.temperature_c.is_some_and(|n| n >= 70.)
        {
            3
        } else if self
            .hours
            .as_deref()
            .and_then(|h| h.parse::<u64>().ok())
            .is_some_and(|h| h >= 50000)
            || self.used_percent.is_some_and(|n| n >= 90)
        {
            2
        } else {
            u8::from(self.status == "OK" && self.usable())
        };
        self.ata_attributes
            .iter()
            .map(severity)
            .max()
            .unwrap_or(0)
            .max(n)
    }
}
pub(super) fn difference(k: &str, values: &[&str]) -> u8 {
    if values.len() < 2 {
        return 0;
    }
    if values.windows(2).all(|w| w[0] == w[1]) {
        return 1;
    }
    let nums = values
        .iter()
        .map(|v| v.parse::<u128>())
        .collect::<Result<Vec<_>, _>>();
    if let Ok(v) = nums {
        let range = v.iter().max().unwrap() - v.iter().min().unwrap();
        if (k == "°C" && range <= 3)
            || (matches!(k, "Hours" | "Read GB" | "Written GB") && range <= 1)
        {
            return 2;
        }
    }
    if matches!(
        k,
        "REALLOCATED"
            | "PENDING"
            | "UNCORRECTABLE"
            | "Critical warning"
            | "MEDIA_DATA_INTEGRITY"
            | "Health"
    ) {
        4
    } else {
        3
    }
}
// The front row represents the latest *attempt*. Never fall through a failed
// acquisition to a previous measurement when populating a current column.
pub(super) fn latest<'a>(readings: &'a [Reading], name: &str) -> Option<&'a Reading> {
    readings.iter().find(|r| r.source == name)
}
fn merge_attempts(history: &mut Vec<Reading>, fresh: &[Reading]) {
    for r in fresh {
        history.retain(|v| v.source != r.source || (r.metrics.is_empty() && !v.metrics.is_empty()));
        history.insert(0, r.clone());
    }
}
fn compare_snapshot(h: &Health, history: &[Reading]) -> BTreeMap<String, &'static str> {
    let native = h.metrics();
    let sources = [
        Some(&native),
        latest(history, VICTORIA.name).map(|r| &r.metrics),
        latest(history, CRYSTALDISKINFO.name).map(|r| &r.metrics),
    ];
    let keys = sources
        .iter()
        .flatten()
        .flat_map(|m| m.keys())
        .collect::<std::collections::BTreeSet<_>>();
    keys.into_iter()
        .map(|k| {
            let values = sources
                .iter()
                .flatten()
                .filter_map(|m| m.get(k).map(String::as_str))
                .collect::<Vec<_>>();
            (
                k.clone(),
                ["UNAVAILABLE", "MATCH", "TOLERANCE", "INSPECT", "CONFLICT"]
                    [difference(k, &values) as usize],
            )
        })
        .collect()
}
pub(super) fn combined(h: &Health, sources: &[Reading]) -> u8 {
    let mut level = h.level();
    if let (Some(a), Some(b)) = (
        latest(sources, VICTORIA.name),
        latest(sources, CRYSTALDISKINFO.name),
    ) && a.metrics.iter().any(|(k, v)| {
        b.metrics
            .get(k)
            .is_some_and(|x| difference(k, &[v, x]) >= 3)
    }) {
        level = level.max(3);
    }
    let native = h.metrics();
    for r in sources {
        // Treat a prior serious warning conservatively but do not present it as a fresh value.
        let fresh = latest(sources, &r.source).is_some_and(|v| std::ptr::eq(v, r));
        for (k, v) in &r.metrics {
            if v == "BAD"
                || (matches!(
                    k.as_str(),
                    "PENDING" | "UNCORRECTABLE" | "Critical warning" | "MEDIA_DATA_INTEGRITY"
                ) && v != "0")
            {
                if fresh {
                    return 4;
                }
                level = level.max(3);
            }
            if v == "CAUTION"
                || k == "REALLOCATED" && v != "0"
                || k == "Used %" && v.parse::<u64>().is_ok_and(|n| n >= 100)
                || k == "°C" && v.parse::<u64>().is_ok_and(|n| n >= 70)
                || native.get(k).is_some_and(|n| difference(k, &[n, v]) >= 3)
            {
                level = level.max(3)
            }
            if k == "INTERFACE_CRC" && v != "0"
                || k == "Hours" && v.parse::<u64>().is_ok_and(|n| n >= 50000)
                || k == "Used %" && v.parse::<u64>().is_ok_and(|n| n >= 90)
            {
                level = level.max(2)
            }
        }
    }
    level
}
#[derive(Default)]
pub(super) struct Center {
    pub opened: Option<SystemTime>,
    pub target: Option<PhysicalDiskInfo>,
    pub previous: BTreeMap<String, Health>,
    pub sources: BTreeMap<String, Vec<Reading>>,
    pub job: Option<Job>,
    pub workspace: Workspace,
    pub claim: bool,
    pub expanded: bool,
    pub selected: Option<u8>,
    pub sort: usize,
    pub descending: bool,
    pub decimal: bool,
    pub minimized: bool,
    pub message: String,
    pub log: Vec<String>,
    pub workspace_opened: bool,
    pub acknowledged: BTreeMap<String, u8>,
    pub performance: BTreeMap<String, String>,
}
pub(super) struct Job {
    pub stage: usize,
    pub name: String,
    pub timer: Instant,
    pub cancel: Arc<AtomicBool>,
    rx: mpsc::Receiver<Step>,
    rev: u64,
    entries: Vec<EvidenceFile>,
    pub mode: Mode,
}
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Mode {
    Selected,
    All,
    Advanced,
    Visual,
    Import,
}
enum Step {
    Stage(usize, String),
    Value(Box<(Disk, Health, Vec<Reading>)>),
    End,
}
impl Window {
    pub(super) fn rating(&self, d: &Disk) -> u8 {
        if d.health_state.eq_ignore_ascii_case("Unhealthy") {
            return 4;
        }
        let Some(k) = d.key.as_ref() else { return 0 };
        let Some(h) = self.health.get(k) else {
            return 0;
        };
        let mut rating = combined(h, self.intel.sources.get(k).map_or(&[], Vec::as_slice));
        if let Some(prev) = self
            .samples
            .points(k)
            .iter()
            .find(|p| p.at != h.at && p.evidence["source"] == h.source)
        {
            for (key, v) in &h.errors {
                if let (Some(a), Ok(b)) = (
                    prev.evidence["errors"][key]
                        .as_str()
                        .and_then(|s| s.parse::<u128>().ok()),
                    v.parse::<u128>(),
                ) && b > a
                {
                    rating = rating.max(if key == "REALLOCATED" { 4 } else { 3 })
                }
            }
        }
        rating
    }
    pub fn take_target(&mut self) -> Option<PhysicalDiskInfo> {
        self.intel.target.take()
    }
    pub fn link_performance(&mut self, d: &PhysicalDiskInfo, summary: String) {
        self.intel
            .performance
            .insert(physical_disk_identity(d), summary);
    }
    pub fn benchmark_hold(&self, physical: Option<&PhysicalDiskInfo>, ru: bool) -> Option<String> {
        if self.storage_busy() {
            return Some(
                if ru {
                    "B4 · идёт сбор данных накопителей, дождитесь завершения"
                } else {
                    "B4 · drive acquisition in progress, wait for completion"
                }
                .into(),
            );
        }
        let physical = physical?;
        if !self.risky(physical) {
            return None;
        }
        let d = self
            .snapshot
            .as_ref()?
            .disks
            .iter()
            .find(|d| d.matches_native_device(physical) && self.rating(d) >= 3)?;
        let h = d.key.as_ref().and_then(|k| self.health.get(k));
        let reason = if d.health_state.eq_ignore_ascii_case("Unhealthy") {
            "Windows · Unhealthy".into()
        } else if h.is_some_and(|h| h.temperature_c.is_some_and(|v| v >= 70.)) {
            format!("SMART · {} °C", h?.temperature_c?)
        } else if let Some(v) = h.and_then(|h| h.warnings.first()) {
            v.clone()
        } else if let Some(n) = self.crc_delta(d).filter(|v| *v > 0) {
            format!(
                "CRC +{n} · {}",
                if ru {
                    "проверьте подключение"
                } else {
                    "check the connection"
                }
            )
        } else if h.is_some_and(|h| h.used_percent.is_some_and(|v| v >= 100)) {
            "SMART · Used ≥ 100%".into()
        } else if ru {
            "критические показатели или расхождения источников SMART".into()
        } else {
            "unsafe SMART readings or source disagreement".into()
        };
        Some(format!("B4 · {} · {reason}", d.model))
    }
    pub(super) fn crc_delta(&self, d: &Disk) -> Option<u64> {
        let k = d.key.as_ref()?;
        let h = self.health.get(k)?;
        let old = self
            .samples
            .points(k)
            .iter()
            .find(|p| p.at != h.at && p.evidence["source"] == h.source)?;
        h.errors
            .get("INTERFACE_CRC")?
            .parse::<u64>()
            .ok()?
            .checked_sub(
                old.evidence["errors"]["INTERFACE_CRC"]
                    .as_str()?
                    .parse()
                    .ok()?,
            )
    }
    pub fn risky(&self, physical: &PhysicalDiskInfo) -> bool {
        self.snapshot.as_ref().is_some_and(|s| {
            s.disks
                .iter()
                .any(|d| d.matches_native_device(physical) && self.rating(d) >= 3)
        })
    }
    pub fn take_storage_claim(&mut self) -> bool {
        std::mem::take(&mut self.intel.claim)
    }
    pub(super) fn request_storage(&mut self, mode: Mode, import: Option<(PathBuf, SystemTime)>) {
        if self.busy_read() || self.running() || self.observing() {
            return;
        }
        let Some(d) = self.selected_disk().cloned() else {
            return;
        };
        let Some(s) = self.snapshot.as_ref() else {
            return;
        };
        let items: Vec<_> = s
            .disks
            .iter()
            .filter(|p| {
                (mode == Mode::All || p.index == d.index)
                    && p.can_read_smart()
                    && p.fingerprint().is_some()
                    && s.disks
                        .iter()
                        .filter(|b| b.serial.trim().eq_ignore_ascii_case(p.serial.trim()))
                        .count()
                        == 1
            })
            .cloned()
            .collect();
        if items.is_empty() {
            self.intel.message = "IDENTITY_UNVERIFIED".into();
            return;
        }
        self.intel.message.clear();
        self.intel.log.clear();
        self.intel.claim = true;
        self.intel.minimized = false;
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        self.intel.job = Some(Job {
            mode,
            stage: 1,
            timer: Instant::now(),
            name: d.model,
            rx,
            cancel: cancel.clone(),
            rev: self.inventory_revision,
            entries: Vec::new(),
        });
        std::thread::spawn(move || {
            for d in items {
                let progress = |i| {
                    let _ = tx.send(Step::Stage(i, format!("#{} · {}", d.index, d.model)));
                };
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                progress(1);
                progress(2);
                progress(3);
                let h = read_health(&d);
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let mut sources = vec![];
                if !h.detail.as_ref().is_some_and(|s| s.contains("IDENTITY")) {
                    if let Some((path, since)) = &import {
                        progress(4);
                        let mut result = external::ingest(&d, path, *since, true)
                            .unwrap_or_else(|e| Reading::unavailable(VICTORIA, &e));
                        if let Ok(p) = external::resolve(VICTORIA) {
                            result.version = external::version(&p)
                        }
                        sources.push(result);
                    }
                    if matches!(mode, Mode::Advanced | Mode::Visual) {
                        progress(4);
                        sources.push(Reading::unavailable(
                            VICTORIA,
                            if external::resolve(VICTORIA).is_ok() {
                                "MANUAL_REQUIRED"
                            } else {
                                "EXE_MISSING"
                            },
                        ));
                        progress(5);
                        sources.push(
                            external::collect(&d, &cancel)
                                .unwrap_or_else(|e| Reading::unavailable(CRYSTALDISKINFO, &e)),
                        );
                    }
                }
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                progress(6);
                if !sources.is_empty() && !same_device(&d) {
                    let _ = tx.send(Step::Value(Box::new((
                        d,
                        unavailable_health("SMART_IDENTITY_CHANGED"),
                        Vec::new(),
                    ))));
                    continue;
                }
                if tx.send(Step::Value(Box::new((d, h, sources)))).is_err() {
                    return;
                }
            }
            let _ = tx.send(Step::End);
        });
    }
    pub fn pump_storage(&mut self) -> Option<Vec<EvidenceFile>> {
        self.intel.workspace.poll();
        let mut j = self.intel.job.take()?;
        loop {
            match j.rx.try_recv() {
                Ok(Step::Stage(i, name)) => {
                    j.stage = i;
                    self.intel.log.push(format!(
                        "{:.2} s · {name} · {i}/9",
                        j.timer.elapsed().as_secs_f32()
                    ));
                    j.name = name;
                }
                Ok(Step::Value(v)) => {
                    let (d, h, sources) = *v;
                    if !self.valid_result(&d, j.rev)
                        || h.detail.as_ref().is_some_and(|s| s.contains("IDENTITY"))
                    {
                        self.intel.message = "DISK_CHANGED".into();
                        continue;
                    }
                    let k = d.key.clone()?;
                    self.intel
                        .log
                        .push(format!("{} · {} · {}", d.model, h.source, h.status));
                    for r in &sources {
                        self.intel
                            .log
                            .push(format!("{} · {} · {}", r.at, r.source, r.status));
                    }
                    j.stage = 7;
                    let prev = self.samples.points(&k).first().map(|p| p.at.clone());
                    let mut changes = BTreeMap::new();
                    if let Some(last) = self.samples.points(&k).first()
                        && last.evidence["source"] == h.source
                    {
                        for (name, v) in &h.errors {
                            if let (Ok(n), Some(old)) = (
                                v.parse::<u128>(),
                                last.evidence["errors"][name]
                                    .as_str()
                                    .and_then(|s| s.parse::<u128>().ok()),
                            ) {
                                changes.insert(
                                    name,
                                    n.checked_sub(old)
                                        .map_or_else(|| "RESET".to_owned(), |v| v.to_string()),
                                );
                            }
                        }
                    }
                    let previous = self.intel.sources.entry(k.clone()).or_default();
                    merge_attempts(previous, &sources);
                    let comparison = compare_snapshot(&h, previous);
                    let references=[VICTORIA.name,CRYSTALDISKINFO.name].into_iter().filter_map(|name| latest(previous,name)).map(|r|json!({"source":r.source,"sha256":r.sha256,"at":r.at,"status":r.status})).collect::<Vec<_>>();
                    self.remember_health(k.clone(), h.clone());
                    j.stage = 8;
                    let level = self.rating(&d);
                    let info = json!({"format":"windiag.storage_observation/1","captured_at":now(),"mode":format!("{:?}",j.mode),"disk":d,"identity_sha256":d.fingerprint(),"native":h,"external":sources,"severity":level,"previous_at":prev,"comparison":comparison,"comparison_inputs":references,"deltas":changes,"elapsed_ms":j.timer.elapsed().as_millis()});
                    j.entries.push(EvidenceFile::new(
                        format!(
                            "StorageObservation_{}_{}.json",
                            d.index,
                            SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_nanos()
                        ),
                        serde_json::to_vec_pretty(&info).unwrap_or_default(),
                    ));
                    if j.mode == Mode::Visual && !j.cancel.load(Ordering::Relaxed) {
                        self.intel.workspace.open(&d);
                        self.intel.workspace_opened = true;
                    }
                    j.stage = 9;
                }
                Ok(Step::End) | Err(mpsc::TryRecvError::Disconnected) => {
                    if j.cancel.load(Ordering::Relaxed) {
                        self.intel.message = "CANCELLED".into()
                    } else if self.intel.message.is_empty() {
                        self.intel.message = if j.entries.is_empty() {
                            "INCOMPLETE"
                        } else {
                            "EVIDENCE_READY"
                        }
                        .into()
                    }
                    self.intel.log.push(format!(
                        "{:.2} s · {}",
                        j.timer.elapsed().as_secs_f32(),
                        self.intel.message
                    ));
                    if j.entries.is_empty() {
                        return None;
                    }
                    j.entries.push(self.inventory_evidence());
                    return Some(j.entries);
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.intel.job = Some(j);
                    return None;
                }
            }
        }
    }
    pub(super) fn valid_result(&self, d: &Disk, rev: u64) -> bool {
        self.inventory_revision == rev
            && d.fingerprint().is_some()
            && self.snapshot.as_ref().is_some_and(|s| {
                s.disks.iter().any(|x| {
                    x.key == d.key && x.index == d.index && x.fingerprint() == d.fingerprint()
                })
            })
    }
    pub fn arranging(&self) -> bool {
        self.intel.workspace.request.is_some()
    }
    pub fn storage_busy(&self) -> bool {
        self.intel.job.is_some()
    }
    pub fn stop_storage(&self) {
        if let Some(j) = &self.intel.job {
            j.cancel.store(true, Ordering::Relaxed)
        }
    }
}

#[cfg(test)]
impl Center {
    pub(super) fn seed_progress(&mut self, d: &Disk) {
        self.job = Some(Job {
            mode: Mode::Advanced,
            stage: 5,
            name: d.model.clone(),
            timer: Instant::now() - Duration::from_secs(4),
            cancel: Default::default(),
            rx: mpsc::channel().1,
            rev: 1,
            entries: vec![],
        });
    }
}

#[cfg(feature = "development")]
impl Window {
    pub fn qa_workspace(&mut self) -> bool {
        if self.intel.workspace_opened {
            return true;
        }
        if let Some(d) = self
            .snapshot
            .as_ref()
            .and_then(|s| s.disks.first())
            .cloned()
        {
            self.choose(&d);
            self.tab = view::Tab::Compare;
            self.intel.workspace.open(&d);
            self.intel.workspace_opened = true;
            return true;
        }
        false
    }
    pub fn qa_smart(&mut self) {
        if let Some(d) = self
            .snapshot
            .as_ref()
            .and_then(|s| s.disks.first())
            .cloned()
        {
            self.choose(&d);
        }
        self.tab = view::Tab::Smart;
    }
}

#[cfg(test)]
mod regression {
    use super::*;
    #[test]
    fn storage149_failed_refresh_keeps_prior_warning_out_of_current_column() {
        let reading = |tool: crate::portable_tools::Tool, n: &str| Reading {
            source: tool.name.into(),
            metrics: BTreeMap::from([("PENDING".into(), n.into())]),
            ..Default::default()
        };
        let mut history = vec![];
        let h = Health::default();
        merge_attempts(&mut history, &[reading(VICTORIA, "2")]);
        merge_attempts(&mut history, &[reading(CRYSTALDISKINFO, "0")]);
        assert_eq!(compare_snapshot(&h, &history)["PENDING"], "CONFLICT");
        assert_eq!(combined(&h, &history), 4);
        for _ in 0..30 {
            merge_attempts(&mut history, &[Reading::unavailable(VICTORIA, "TIMEOUT")]);
        }
        assert_eq!(history.len(), 3);
        assert!(latest(&history, VICTORIA.name).unwrap().metrics.is_empty());
        assert_eq!(compare_snapshot(&h, &history)["PENDING"], "UNAVAILABLE");
        assert_eq!(combined(&h, &history), 3);
        merge_attempts(&mut history, &[reading(VICTORIA, "0")]);
        assert_eq!(compare_snapshot(&h, &history)["PENDING"], "MATCH");
        assert_eq!(history.len(), 2);
    }
}
