use crate::{
    ata_smart, nvme_health, ps_exec,
    storage_topology::{PhysicalDiskInfo, physical_disk_identity},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::{atomic::AtomicBool, mpsc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

mod external;
mod intelli;
mod inventory;
mod live;
mod panel;
mod view;
pub(crate) use panel::Panel;

#[cfg(test)]
mod tests;

const SCRIPT: &str = include_str!("../embedded/WinStateDiag/StorageOptimization.ps1");
const READ_LIMIT: Duration = Duration::from_secs(35);
const RUN_LIMIT: Duration = Duration::from_secs(60 * 60);
const HISTORY_LIMIT: usize = 256;

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Deserialize, Serialize)]
pub(super) enum Media {
    Ssd,
    Hdd,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) struct Disk {
    pub key: Option<String>,
    index: u32,
    model: String,
    bus: String,
    #[serde(deserialize_with = "read_media")]
    media: Media,
    direct: bool,
    size: u64,
    health_state: String,
    #[serde(default)]
    firmware: String,
    #[serde(skip_serializing)]
    serial: String,
}

fn read_media<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Media, D::Error> {
    match String::deserialize(d)?.as_str() {
        "SSD" | "Ssd" => Ok(Media::Ssd),
        "HDD" | "Hdd" => Ok(Media::Hdd),
        _ => Ok(Media::Unknown),
    }
}

impl Disk {
    pub fn physical(&self) -> PhysicalDiskInfo {
        PhysicalDiskInfo {
            index: self.index,
            model: self.model.clone(),
            serial: self.serial.clone(),
            bus_type: self.bus.clone(),
            size_bytes: self.size,
            is_ssd_like: self.media == Media::Ssd,
        }
    }

    fn matches_native_device(&self, device: &PhysicalDiskInfo) -> bool {
        self.index == device.index
            && !self.serial.trim().is_empty()
            && !device.serial.is_empty()
            && self
                .serial
                .trim()
                .eq_ignore_ascii_case(device.serial.trim())
            && self.bus.eq_ignore_ascii_case(&device.bus_type)
            && (self.size == 0 || device.size_bytes == 0 || device.size_bytes == self.size)
    }

    pub fn cache_identity(&self, source_model: &str) -> String {
        let mut identity = self.physical();
        identity.model = source_model.into();
        physical_disk_identity(&identity)
    }

    fn can_read_smart(&self) -> bool {
        self.key.is_some()
            && !self.serial.is_empty()
            && (self.bus == "NVMe" || nvme_health::is_ata_bus(&self.bus))
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct Trim {
    supported: Option<bool>,
    reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Volume {
    key: Option<String>,
    disk_key: Option<String>,
    disk_index: Option<u32>,
    offset: Option<u64>,
    letter: String,
    #[serde(default)]
    partition_number: Option<u32>,
    #[serde(default)]
    purpose: String,
    fs: String,
    size: Option<u64>,
    free: Option<u64>,
    ready: bool,
    mapping: String,
    trim: Trim,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct Service {
    state: String,
    start: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct Settings {
    schedule_enabled: Option<bool>,
    schedule_state: Option<String>,
    schedule_triggers: Option<u32>,
    schedule_next: Option<String>,
    schedule_last: Option<String>,
    schedule_code: Option<i64>,
    #[serde(rename = "WSearch")]
    search: Option<Service>,
    #[serde(rename = "SysMain")]
    sysmain: Option<Service>,
    hibernate: Option<bool>,
    pagefile_auto: Option<bool>,
    #[serde(default)]
    pagefiles: Vec<String>,
    protection_disabled_by_policy: Option<bool>,
    restore_points: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(super) struct Snapshot {
    at: String,
    #[serde(default, deserialize_with = "inventory::one_or_many")]
    disks: Vec<Disk>,
    #[serde(default, deserialize_with = "inventory::one_or_many")]
    volumes: Vec<Volume>,
    trim_policy: BTreeMap<String, bool>,
    settings: Settings,
    warnings: Vec<String>,
    boot: Option<String>,
}

impl Snapshot {
    fn policy(&self, fs: &str) -> Option<bool> {
        self.trim_policy.get(&fs.to_ascii_uppercase()).copied()
    }

    fn volume_for(&self, disk: &Disk, select: &Selection) -> Option<&Volume> {
        let key = select.volume_key.as_ref()?;
        self.volumes.iter().find(|v| {
            v.key.as_ref() == Some(key)
                && v.disk_index == Some(disk.index)
                && disk.key.is_some()
                && v.disk_key == disk.key
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct Selection {
    disk_key: Option<String>,
    volume_key: Option<String>,
    #[serde(skip)]
    index: Option<u32>,
}

impl Selection {
    fn disk<'a>(&self, snapshot: &'a Snapshot) -> Option<&'a Disk> {
        match &self.disk_key {
            Some(k) => snapshot.disks.iter().find(|d| d.key.as_ref() == Some(k)),
            None => snapshot.disks.iter().find(|d| Some(d.index) == self.index),
        }
    }

    fn choose_disk(&mut self, disk: &Disk) {
        self.disk_key = disk.key.clone();
        self.volume_key = None;
        self.index = Some(disk.index);
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
enum Action {
    ReTrim,
    Analyze,
    Defrag,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
struct Plan {
    disk_key: String,
    volume_key: String,
    offset: u64,
    letter: String,
    model: String,
    media: Media,
    bus: String,
    fs: String,
    action: Action,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Block {
    NoVolume,
    LinkUnverified,
    AccessUnverified,
    Elevation,
    Critical,
    Unsupported,
    TrimPolicy,
    TrimUnverified,
}

fn plan(
    disk: &Disk,
    volume: Option<&Volume>,
    policy: Option<bool>,
    health: Option<&Health>,
    elevated: bool,
    action: Action,
) -> Result<Plan, Block> {
    let volume = volume.ok_or(Block::NoVolume)?;
    let (Some(disk_key), Some(volume_key), Some(offset)) = (&disk.key, &volume.key, volume.offset)
    else {
        return Err(Block::LinkUnverified);
    };
    if volume.disk_key.as_ref() != Some(disk_key)
        || volume.disk_index != Some(disk.index)
        || volume.mapping != "PARTITION_GUID"
    {
        return Err(Block::LinkUnverified);
    }
    if health.is_some_and(|h| h.critical) || disk.health_state != "Healthy" {
        return Err(Block::Critical);
    }
    if !disk.direct || !matches!(disk.bus.as_str(), "SATA" | "ATA" | "SAS" | "NVMe") {
        return Err(Block::Unsupported);
    }
    if !volume.ready
        || volume.letter.len() != 1
        || !volume.letter.as_bytes()[0].is_ascii_uppercase()
    {
        return Err(Block::AccessUnverified);
    }
    if !elevated {
        return Err(Block::Elevation);
    }
    match (disk.media, action) {
        (Media::Ssd, Action::ReTrim)
            if volume.fs.eq_ignore_ascii_case("NTFS") || volume.fs.eq_ignore_ascii_case("ReFS") =>
        {
            if volume.trim.supported != Some(true) {
                return Err(Block::TrimUnverified);
            }
            if policy != Some(true) {
                return Err(Block::TrimPolicy);
            }
        }
        (Media::Hdd, Action::Analyze | Action::Defrag)
            if volume.fs.eq_ignore_ascii_case("NTFS") => {}
        _ => return Err(Block::Unsupported),
    }
    Ok(Plan {
        disk_key: disk_key.clone(),
        volume_key: volume_key.clone(),
        offset,
        letter: volume.letter.clone(),
        model: disk.model.clone(),
        media: disk.media,
        bus: disk.bus.clone(),
        fs: volume.fs.clone(),
        action,
    })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Health {
    at: String,
    source: String,
    status: String,
    detail: Option<String>,
    temperature_c: Option<f64>,
    hours: Option<String>,
    used_percent: Option<u8>,
    written_bytes: Option<u64>,
    #[serde(default)]
    windows_wear_reported: Option<f64>,
    #[serde(default)]
    read_bytes: Option<u64>,
    #[serde(default)]
    power_cycles: Option<String>,
    #[serde(default)]
    unsafe_shutdowns: Option<String>,
    available_spare: Option<(u8, u8)>,
    critical_warning: Option<u8>,
    remaining_percent: Option<u8>,
    /// ATA normalised vendor attribute. It is not a wear percentage.
    vendor_wear: Option<(u8, u8)>,
    #[serde(default)]
    ata_attributes: Vec<ata_smart::Attribute>,
    #[serde(default)]
    nvme_temperature_k: Option<u16>,
    #[serde(default)]
    nvme_critical_c: Option<f64>,
    #[serde(default)]
    nvme_written_units: Option<String>,
    #[serde(default)]
    counters: BTreeMap<String, String>,
    errors: BTreeMap<String, String>,
    warnings: Vec<String>,
    critical: bool,
}

fn nvme_reading(h: &nvme_health::NvmeHealth) -> Health {
    let mut r = Health {
        at: h.captured_at.clone(),
        source: "NVMe SMART / IOCTL_STORAGE_QUERY_PROPERTY".into(),
        status: h.status.as_str().into(),
        detail: h.status_detail.clone(),
        temperature_c: nvme_health::temperature_provenance(h).map(|(value, _)| value),
        windows_wear_reported: h
            .reliability
            .as_ref()
            .and_then(|counter| counter.reported_wear_percent),
        ..Health::default()
    };
    if let Some(s) = &h.smart {
        for (k, v) in [
            ("Data units read", s.data_units_read),
            ("Data units written", s.data_units_written),
            ("Host reads", s.host_read_commands),
            ("Host writes", s.host_write_commands),
            ("Busy · min", s.controller_busy_time_minutes),
            ("Warning · min", s.warning_temperature_time_minutes as u128),
            (
                "Critical · min",
                s.critical_temperature_time_minutes as u128,
            ),
        ] {
            r.counters.insert(k.into(), v.to_string());
        }
        for (i, t) in s.temperature_sensors_k.iter().enumerate() {
            if let Some(k) = t.filter(|k| *k > 0) {
                r.counters.insert(
                    format!("Sensor {} · °C", i + 1),
                    format!("{:.1}", k as f64 - 273.15),
                );
            }
        }
        r.nvme_temperature_k =
            (s.composite_temperature_k != 0).then_some(s.composite_temperature_k);
        r.nvme_critical_c = h.temp_critical_c;
        r.nvme_written_units = Some(s.data_units_written.to_string());
        r.hours = Some(s.power_on_hours.to_string());
        r.used_percent = Some(s.percentage_used);
        let bytes =
            |units| nvme_health::data_units_to_bytes(units).and_then(|v| u64::try_from(v).ok());
        r.written_bytes = bytes(s.data_units_written);
        r.read_bytes = bytes(s.data_units_read);
        r.power_cycles = Some(s.power_cycles.to_string());
        r.unsafe_shutdowns = Some(s.unsafe_shutdowns.to_string());
        r.available_spare = Some((
            s.available_spare_percent,
            s.available_spare_threshold_percent,
        ));
        r.critical_warning = Some(s.critical_warning);
        r.remaining_percent = Some(100_u8.saturating_sub(s.percentage_used));
        r.errors.insert(
            "MEDIA_DATA_INTEGRITY".into(),
            s.media_and_data_integrity_errors.to_string(),
        );
        r.errors.insert(
            "ERROR_LOG_ENTRIES".into(),
            s.error_information_log_entries.to_string(),
        );
        r.warnings = nvme_health::critical_warning_flags(s.critical_warning)
            .iter()
            .map(|s| (*s).into())
            .collect();
        if s.media_and_data_integrity_errors != 0 {
            r.warnings.push("MEDIA_DATA_INTEGRITY".into());
        }
        if let (Some(temp), Some(limit)) = (r.temperature_c, h.temp_critical_c)
            && temp >= limit
        {
            r.warnings.push("TEMPERATURE_LIMIT".into());
        }
        r.critical = s.critical_warning != 0 || !r.warnings.is_empty();
    }
    r
}

fn ata_reading(at: &str, s: &ata_smart::AtaSmart, model: &str) -> Health {
    let thresholds = s.threshold_exceeded();
    let mut r = Health {
        at: at.into(),
        source: if s.detail.contains("StoragePredictFailure=") {
            "ATA SMART / IOCTL_STORAGE_PREDICT_FAILURE"
        } else {
            "ATA SMART / SMART_READ_DATA"
        }
        .into(),
        status: if s.detail.contains("StoragePredictFailure=1") {
            "ATTENTION".into()
        } else if !s.attributes.is_empty() && s.attributes.iter().all(|a| a.threshold.is_none()) {
            "PARTIAL".into()
        } else if s.detail.ends_with("(code 5)")
            || (s.attributes.is_empty() && s.detail.contains("error 5;"))
        {
            "ACCESS_DENIED".into()
        } else {
            s.state.code().into()
        },
        detail: Some(s.detail.clone()).filter(|v| !v.is_empty()),
        temperature_c: s.temperature_c().map(f64::from),
        hours: s.power_on_hours().map(|n| n.to_string()),
        power_cycles: s.count(12).map(|v| v.to_string()),
        vendor_wear: s.wear_indicator(),
        written_bytes: ata_smart::host_writes(
            model,
            s.attributes.iter().find(|a| a.id == 241).map(|a| a.raw),
        ),
        ata_attributes: s.attributes.clone(),
        critical: !thresholds.is_empty() || s.detail.contains("StoragePredictFailure=1"),
        ..Health::default()
    };
    for (id, name) in [
        (5, "REALLOCATED"),
        (197, "PENDING"),
        (198, "UNCORRECTABLE"),
        (199, "INTERFACE_CRC"),
    ] {
        if let Some(value) = s.count(id) {
            r.errors.insert(name.into(), value.to_string());
            if value > 0 && matches!(id, 197 | 198) {
                r.warnings.push(name.into());
                r.critical = true;
            } else if value > 0 && id == 5 {
                r.warnings.push(name.into());
            }
        }
    }
    for id in thresholds {
        r.warnings.push(format!("SMART_THRESHOLD:{id}"));
    }
    r
}

fn now() -> String {
    crate::app::local_iso(crate::ui::sysinfo::local_time())
}

fn unavailable_health(detail: &str) -> Health {
    Health {
        at: now(),
        source: "Windows Storage".into(),
        status: "UNKNOWN".into(),
        detail: Some(detail.into()),
        ..Health::default()
    }
}

#[cfg(windows)]
pub(crate) fn benchmark_health(
    disk: &crate::storage_topology::PhysicalDiskInfo,
) -> Option<(bool, Option<f64>)> {
    let health = if disk.bus_type.eq_ignore_ascii_case("nvme") {
        let h = nvme_health::collect(
            &nvme_health::windows_source::WindowsNvmeReader,
            disk,
            &now(),
        );
        if h.smart.is_none() {
            return None;
        }
        nvme_reading(&h)
    } else {
        let h = ata_smart::read(disk.index);
        if h.attributes.is_empty() {
            return None;
        }
        ata_reading(&now(), &h, &disk.model)
    };
    Some((
        !health.critical && health.temperature_c.is_none_or(|v| v < 70.),
        health.temperature_c,
    ))
}

#[cfg(windows)]
fn same_device(disk: &Disk) -> bool {
    use crate::storage_topology::{TopologySource, windows_source::WindowsTopologySource};
    let devices = WindowsTopologySource.physical_disks();
    disk.fingerprint().is_some()
        && devices
            .iter()
            .filter(|d| d.serial.trim().eq_ignore_ascii_case(disk.serial.trim()))
            .count()
            == 1
        && devices.iter().any(|dev| disk.matches_native_device(dev))
}

#[cfg(not(windows))]
fn same_device(_: &Disk) -> bool {
    false
}

fn read_health(disk: &Disk) -> Health {
    #[cfg(windows)]
    {
        let target = disk.physical();
        let same_disk = || same_device(disk);
        if disk.can_read_smart() && same_disk() {
            let at = now();
            let health = if disk.bus == "NVMe" {
                let mut nvme = nvme_health::collect(
                    &nvme_health::windows_source::WindowsNvmeReader,
                    &target,
                    &at,
                );
                nvme.reliability =
                    nvme_health::read_reliability("powershell.exe", std::slice::from_ref(&target))
                        .remove(&target.index);
                nvme_reading(&nvme)
            } else {
                ata_reading(&at, &ata_smart::read(disk.index), &disk.model)
            };
            return if same_disk() {
                health
            } else {
                unavailable_health("SMART_IDENTITY_CHANGED")
            };
        }
    }
    unavailable_health("SMART_IDENTITY_OR_PROVIDER_UNVERIFIED")
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
enum Status {
    Completed,
    Blocked,
    Failed,
    Cancelled,
    StopUnverified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Outcome {
    status: Status,
    code: Option<i64>,
    detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VolumeState {
    at: String,
    volume: Volume,
    policy: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Receipt {
    id: String,
    requested_at: String,
    started_at: Option<String>,
    finished_at: String,
    elapsed_ms: u64,
    cancellation_requested: bool,
    target: Plan,
    before: Option<VolumeState>,
    after: Option<VolumeState>,
    smart_before: Option<Health>,
    smart_after: Option<Health>,
    result: Outcome,
    provider_detail: Vec<String>,
    limits: Vec<String>,
}

impl Receipt {
    pub fn files(&self) -> Vec<crate::report_package::EvidenceFile> {
        use crate::report_package::EvidenceFile;
        let mut files = Vec::new();
        if let Ok(json) = serde_json::to_vec_pretty(self) {
            files.push(EvidenceFile::new(
                format!("Storage_Optimization_{}.json", self.id),
                json,
            ));
        }
        files
    }
}

fn command(request: serde_json::Value) -> Result<Command, String> {
    let root = std::env::var_os("SystemRoot").ok_or("SYSTEM_ROOT_UNAVAILABLE")?;
    let ps = PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    if !ps.is_absolute() {
        return Err("SYSTEM_POWERSHELL_UNVERIFIED".into());
    }
    let json = request.to_string().replace('\'', "''");
    let script = format!("$wdRequest=ConvertFrom-Json -InputObject '{json}'\n{SCRIPT}");
    let mut cmd = Command::new(ps);
    cmd.env_remove("PSModulePath");
    cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]);
    cmd.arg(ps_exec::compact_command(&script)?);
    Ok(cmd)
}

fn record<T: DeserializeOwned>(out: &str, marker: &str) -> Option<T> {
    ps_exec::marked_line(out, marker).and_then(|json| serde_json::from_str(json).ok())
}

fn inventory() -> Result<Snapshot, String> {
    inventory::read()
}

#[derive(Debug)]
enum Pulse {
    Started,
    Percent(u8),
    Verifying,
}

#[derive(Debug)]
struct Run {
    done: Box<Receipt>,
    updated: Result<Snapshot, String>,
    history_error: Option<String>,
}

#[derive(Deserialize)]
struct Started {
    at: String,
}

#[derive(Deserialize)]
struct Percent {
    percent: u8,
}

fn only_percent(line: &str) -> Option<u8> {
    record::<Percent>(line, "WD_OPT_PROGRESS ")
        .map(|p| p.percent)
        .filter(|v| *v <= 100)
}

fn execute(
    plan: Plan,
    before: Option<Health>,
    id: String,
    home: &Path,
    cancel_path: &Path,
    signals: mpsc::Sender<Pulse>,
) -> Run {
    let timer = Instant::now();
    let requested_at = now();
    let progress = signals.clone();
    let response = command(serde_json::json!({
        "mode": "execute",
        "action": plan.action,
        "disk_key": plan.disk_key,
        "volume_key": plan.volume_key,
        "offset": plan.offset,
        "letter": plan.letter,
        "fs": plan.fs,
        "media": match plan.media { Media::Ssd => "SSD", Media::Hdd => "HDD", _ => "" },
        "bus": plan.bus,
        "state_dir": home,
        "cancel_path": cancel_path,
    }))
    .and_then(|cmd| {
        ps_exec::run_capture_observed_controlled(
            cmd,
            RUN_LIMIT,
            // The request goes to our own Windows job. Killing the PS host is
            // not proof that the storage service has stopped.
            &AtomicBool::new(false),
            move |line| {
                if line.starts_with("WD_OPT_STARTED ") {
                    let _ = progress.send(Pulse::Started);
                } else if let Some(percent) = only_percent(line) {
                    let _ = progress.send(Pulse::Percent(percent));
                }
            },
        )
        .map_err(|e| e.to_string())
    });
    let (out, exit, transport_error) = match response {
        Ok((out, exit)) => (out, Some(exit), None),
        Err(error) => (String::new(), None, Some(error)),
    };
    let started = record::<Started>(&out, "WD_OPT_STARTED ").map(|s| s.at);
    let result = match (&exit, record::<Outcome>(&out, "WD_OPT_RESULT ")) {
        (Some(ps_exec::CaptureExit::Exited(s)), Some(r)) if s.success() => r,
        _ => {
            let detail = transport_error.unwrap_or_else(|| match &exit {
                Some(ps_exec::CaptureExit::TimedOut) => "WINDOWS_PROVIDER_TIMEOUT".into(),
                Some(ps_exec::CaptureExit::Exited(s)) => format!("WINDOWS_EXIT: {s}"),
                _ => "WINDOWS_RESULT_UNAVAILABLE".into(),
            });
            Outcome {
                status: if started.is_some()
                    || home.join(format!("{}.pending", plan.disk_key)).exists()
                {
                    Status::StopUnverified
                } else {
                    Status::Failed
                },
                code: match &exit {
                    Some(ps_exec::CaptureExit::Exited(s)) => s.code().map(i64::from),
                    _ => None,
                },
                detail,
            }
        }
    };
    let finished_at = now();
    let elapsed_ms = timer.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    let _ = signals.send(Pulse::Verifying);
    let updated = inventory();
    let after = updated.as_ref().ok().and_then(|s| {
        let volume = s.volumes.iter().find(|v| {
            v.key.as_ref() == Some(&plan.volume_key)
                && v.disk_key.as_ref() == Some(&plan.disk_key)
                && v.offset == Some(plan.offset)
                && v.letter == plan.letter
        })?;
        Some(VolumeState {
            at: s.at.clone(),
            volume: volume.clone(),
            policy: s.policy(&volume.fs),
        })
    });
    let smart_after = (after.is_some() && started.is_some() && result.status == Status::Completed)
        .then(|| {
            let disk = updated
                .as_ref()
                .ok()?
                .disks
                .iter()
                .find(|d| d.key.as_ref() == Some(&plan.disk_key))?;
            Some(read_health(disk))
        })
        .flatten();
    let mut limits = vec!["No performance or freed-space gains were measured.".into()];
    if after.is_none() {
        limits.push("Post-operation target or provider is unavailable.".into());
    }
    if result.status == Status::StopUnverified
        || home.join(format!("{}.pending", plan.disk_key)).exists()
    {
        limits.push(
            "Windows storage-service termination was not confirmed. Revalidate after reboot."
                .into(),
        );
    }
    let done = Receipt {
        id,
        requested_at,
        started_at: started,
        finished_at,
        elapsed_ms,
        cancellation_requested: cancel_path.exists(),
        target: plan,
        before: record(&out, "WD_OPT_BEFORE "),
        after,
        smart_before: before,
        smart_after,
        result,
        provider_detail: out
            .lines()
            .filter_map(|l| record::<String>(l, "WD_OPT_DETAIL "))
            .take(80)
            .map(|s| s.chars().take(2048).collect())
            .collect(),
        limits,
    };
    let history_error = save_receipt(home, &done).err().map(|e| e.to_string());
    Run {
        done: Box::new(done),
        updated,
        history_error,
    }
}

fn save_receipt(root: &Path, receipt: &Receipt) -> std::io::Result<()> {
    let path = root.join(format!("receipt-{}.json", receipt.id));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    serde_json::to_writer_pretty(&mut file, receipt)?;
    file.sync_all()
}

fn history(root: &Path) -> Vec<Receipt> {
    let mut files: Vec<_> = fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|s| s.starts_with("receipt-") && s.ends_with(".json"))
        })
        .collect();
    files.sort_unstable_by(|a, b| b.cmp(a));
    files
        .into_iter()
        .take(HISTORY_LIMIT)
        .filter_map(|p| {
            let file = fs::File::open(p).ok()?;
            if file.metadata().ok()?.len() > 512 * 1024 {
                return None;
            }
            serde_json::from_reader(std::io::BufReader::new(file)).ok()
        })
        .collect()
}

struct Active {
    rx: mpsc::Receiver<Run>,
    progress: mpsc::Receiver<Pulse>,
    cancel_path: PathBuf,
    cancel_requested: bool,
    started: bool,
    verifying: bool,
    percent: Option<u8>,
    since: Instant,
    target: Plan,
}

struct StoredStorage {
    selection: Selection,
    history: Vec<Receipt>,
    samples: live::SampleHistory,
}

struct InventoryUpdate {
    inventory: Result<Snapshot, String>,
    stored: Option<StoredStorage>,
}

#[derive(Default)]
pub(super) struct Window {
    intel: intelli::Center,
    pub open: bool,
    home: PathBuf,
    snapshot: Option<Snapshot>,
    inventory_rx: Option<mpsc::Receiver<InventoryUpdate>>,
    inventory_started: Option<Instant>,
    inventory_elapsed_ms: u128,
    inventory_revision: u64,
    stored_loaded: bool,
    inventory_error: Option<String>,
    select: Selection,
    health_rx: Option<mpsc::Receiver<(String, Health)>>,
    health: BTreeMap<String, Health>,
    force_health: bool,
    staged: Option<Plan>,
    active: Option<Active>,
    history: Vec<Receipt>,
    notice: Option<String>,
    light: bool,
    tab: view::Tab,
    return_focus: Option<egui::Id>,
    monitor: live::Monitor,
    samples: live::SampleHistory,
    export_requested: bool,
}

impl Window {
    pub fn open(&mut self, path: &Path) {
        self.open = true;
        self.ensure_inventory(path);
    }

    pub fn ensure_inventory(&mut self, path: &Path) {
        if self.home.as_os_str().is_empty() {
            self.home = path.join("StorageOptimization");
            self.refresh(false);
        } else if self.snapshot.is_none()
            && self.inventory_rx.is_none()
            && self.inventory_error.is_none()
            && !self.running()
        {
            self.refresh(false);
        }
    }

    pub fn refresh(&mut self, reset_health: bool) {
        if self.inventory_rx.is_some() || self.running() || self.monitor.running() {
            return;
        }
        self.staged = None;
        self.inventory_error = None;
        if reset_health {
            self.force_health = true;
            self.intel.previous.extend(std::mem::take(&mut self.health));
        }
        let (tx, rx) = mpsc::channel();
        self.inventory_rx = Some(rx);
        self.inventory_started = Some(Instant::now());
        let home =
            (!self.stored_loaded && !self.home.as_os_str().is_empty()).then(|| self.home.clone());
        std::thread::spawn(move || {
            use crate::lifecycle::{self, Log};
            let stored = home.map(|home| {
                lifecycle::measure(Log::Startup, "drive-history-load", || StoredStorage {
                    selection: fs::read(home.join("selection.json"))
                        .ok()
                        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                        .unwrap_or_default(),
                    history: history(&home),
                    samples: live::SampleHistory::read(&home),
                })
            });
            let inventory = lifecycle::measure(Log::Startup, "drive-topology", inventory);
            let _ = tx.send(InventoryUpdate { inventory, stored });
        });
    }

    pub fn running(&self) -> bool {
        self.active.is_some()
    }

    pub fn observing(&self) -> bool {
        self.monitor.running()
    }
    pub fn stop_observation(&self) {
        self.monitor.stop();
    }

    pub fn open_device(&mut self, path: &Path, index: u32) {
        self.open(path);
        if let Some(disk) = self
            .snapshot
            .as_ref()
            .and_then(|s| s.disks.iter().find(|d| d.index == index))
            .cloned()
        {
            self.choose(&disk);
        }
        self.return_focus = Some(egui::Id::new(("b4-disk", index)));
    }

    fn choose(&mut self, disk: &Disk) {
        if self.active.is_some()
            || self.monitor.running()
            || self.selected_disk().is_some_and(|d| d.index == disk.index)
        {
            return;
        }
        self.select.choose_disk(disk);
        self.intel.selected = None;
        self.monitor.clear_target();
        if let Some(s) = &self.snapshot
            && let Some(v) = s.volumes.iter().find(|v| {
                v.disk_index == Some(disk.index)
                    && v.disk_key == disk.key
                    && v.key.is_some()
                    && !v.letter.is_empty()
            })
        {
            self.select.volume_key = v.key.clone();
        }
        self.staged = None;
        self.save_selection();
    }

    pub fn inventory_revision(&self) -> u64 {
        self.inventory_revision
    }

    pub fn test_targets(&self) -> Vec<(u32, String, bool)> {
        let Some(s) = &self.snapshot else {
            return Vec::new();
        };
        s.disks
            .iter()
            .map(|d| {
                let letters = s
                    .volumes
                    .iter()
                    .filter(|v| v.disk_index == Some(d.index) && inventory::valid_letter(&v.letter))
                    .map(|v| format!("{}:", v.letter))
                    .collect::<Vec<_>>()
                    .join(" ");
                let sample = d.key.as_ref().and_then(|id| self.health.get(id));
                let smart = sample
                    .map(|h| {
                        format!(
                            " · SMART {}{}",
                            h.status,
                            h.temperature_c
                                .map(|c| format!(" · {c:.0} °C"))
                                .unwrap_or_default()
                        )
                    })
                    .unwrap_or_default();
                let eligible = matches!(d.health_state.as_str(), "Healthy" | "Unknown" | "")
                    && !sample
                        .is_some_and(|h| h.critical || h.temperature_c.is_some_and(|v| v >= 70.));
                (
                    d.index,
                    format!(
                        "#{}  {} · {} · {:.1} GB · {} · {}{smart}",
                        d.index,
                        d.model,
                        d.bus,
                        d.size as f64 / 1e9,
                        letters,
                        d.health_state
                    ),
                    d.can_read_smart() && d.media == Media::Ssd && eligible,
                )
            })
            .collect()
    }

    pub fn benchmark_candidates(&self) -> Option<Vec<crate::storage_topology::DiskCandidate>> {
        use crate::storage_topology::{DiskCandidate, VolumeInfo};
        let s = self.snapshot.as_ref()?;
        let system = std::env::var("SystemDrive").unwrap_or_default();
        let mut result = s
            .disks
            .iter()
            .filter(|d| d.media == Media::Ssd)
            .map(|disk| {
                let v = s
                    .volumes
                    .iter()
                    .filter(|v| {
                        v.disk_index == Some(disk.index)
                            && inventory::valid_letter(&v.letter)
                            && matches!(
                                v.mapping.as_str(),
                                "PARTITION_GUID" | "NATIVE_SINGLE_EXTENT"
                            )
                    })
                    .min_by_key(|v| {
                        (
                            !v.ready,
                            system != format!("{}:", v.letter),
                            v.letter.clone(),
                        )
                    });
                DiskCandidate {
                    disk: disk.physical(),
                    is_system: v.is_some_and(|v| system == format!("{}:", v.letter)),
                    label: disk.model.clone(),
                    volume: v.map(|v| VolumeInfo {
                        mount_point: format!("{}:\\", v.letter),
                        physical_disk_index: disk.index,
                        writable: v.ready
                            && !disk.serial.trim().is_empty()
                            && s.disks
                                .iter()
                                .filter(|other| {
                                    other.serial.trim().eq_ignore_ascii_case(disk.serial.trim())
                                })
                                .count()
                                == 1
                            && !s.warnings.iter().any(|note| {
                                note == &format!("DISK_{}:IDENTITY_CONFLICT", disk.index)
                            }),
                        label: v.fs.clone(),
                    }),
                }
            })
            .collect::<Vec<_>>();
        result.sort_by_key(|candidate| (!candidate.is_system, candidate.disk.index));
        Some(result)
    }

    pub fn benchmark_free_bytes(&self, disk_index: u32, letter: &str) -> Option<u64> {
        let letter = letter.trim_end_matches([':', '\\']);
        self.snapshot
            .as_ref()?
            .volumes
            .iter()
            .find(|v| v.disk_index == Some(disk_index) && v.letter.eq_ignore_ascii_case(letter))?
            .free
    }

    pub fn selected_disk(&self) -> Option<&Disk> {
        self.snapshot.as_ref().and_then(|s| self.select.disk(s))
    }

    fn selected_volume(&self) -> Option<&Volume> {
        self.snapshot
            .as_ref()?
            .volume_for(self.selected_disk()?, &self.select)
    }

    fn selected_receipt(&self) -> Option<&Receipt> {
        let volume = self.selected_volume()?;
        self.history.iter().find(|r| {
            volume.key.as_deref() == Some(&r.target.volume_key)
                && volume.disk_key.as_deref() == Some(&r.target.disk_key)
                && volume.offset == Some(r.target.offset)
                && volume.letter == r.target.letter
        })
    }

    pub fn seed_nvme(&mut self, nvme: &nvme_health::NvmeHealth) {
        if !self.force_health
            && let Some(d) = self
                .snapshot
                .as_ref()
                .and_then(|s| s.disks.iter().find(|d| d.index == nvme.disk_index))
            && d.can_read_smart()
            && d.bus.eq_ignore_ascii_case(&nvme.bus_type)
            && d.cache_identity(&nvme.model)
                .eq_ignore_ascii_case(&nvme.physical_identity)
            && let Some(key) = d.key.clone()
        {
            if !self.health.contains_key(&key) {
                let snapshot = nvme_reading(nvme);
                self.remember_health(key, snapshot);
            }
        }
    }

    pub fn seed_ata(
        &mut self,
        identity: &str,
        index: u32,
        model: &str,
        at: &str,
        smart: &ata_smart::AtaSmart,
    ) {
        if !self.force_health
            && let Some(d) = self
                .snapshot
                .as_ref()
                .and_then(|s| s.disks.iter().find(|d| d.index == index))
            && d.can_read_smart()
            && d.cache_identity(model).eq_ignore_ascii_case(identity)
            && let Some(key) = d.key.clone()
        {
            if !self.health.contains_key(&key) {
                self.remember_health(key, ata_reading(at, smart, model));
            }
        }
    }

    pub fn refresh_health(&mut self) {
        if self.intel.job.is_some()
            || self.health_rx.is_some()
            || self.inventory_rx.is_some()
            || self.running()
        {
            return;
        }
        let Some(disk) = self
            .snapshot
            .as_ref()
            .and_then(|s| {
                let missing =
                    |d: &&Disk| d.key.as_ref().is_some_and(|k| !self.health.contains_key(k));
                self.selected_disk()
                    .filter(missing)
                    .or_else(|| s.disks.iter().find(missing))
            })
            .cloned()
        else {
            self.force_health = false;
            return;
        };
        let Some(key) = disk.key.clone() else { return };
        if !disk.can_read_smart() {
            self.health
                .insert(key, unavailable_health("SMART_PROVIDER_UNSUPPORTED"));
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.health_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send((key, read_health(&disk)));
        });
    }

    fn remember_health(&mut self, key: String, value: Health) {
        if value.usable() {
            self.intel.previous.insert(key.clone(), value.clone());
        }
        let started = Instant::now();
        if let Err(error) = self.samples.add(&self.home, &key, &value) {
            self.notice = Some(format!("SMART_HISTORY: {error}"));
        }
        crate::lifecycle::slow("drive-history-write", started);
        self.health.insert(key, value);
    }

    fn accept_inventory(&mut self, result: Result<Snapshot, String>) {
        self.inventory_revision += 1;
        if let Some(start) = self.inventory_started.take() {
            self.inventory_elapsed_ms = start.elapsed().as_millis();
        }
        match result {
            Ok(s) => {
                // If a previously selected device disappeared, require a fresh
                // selection; never substitute the disk or volume at its index.
                if self.select.volume_key.is_none()
                    && let Some(d) = self.select.disk(&s)
                    && let Some(v) = s.volumes.iter().find(|v| {
                        v.disk_index == Some(d.index) && v.key.is_some() && !v.letter.is_empty()
                    })
                {
                    self.select.volume_key = v.key.clone();
                }
                self.snapshot = Some(s);
                self.inventory_error = None;
            }
            Err(error) => self.inventory_error = Some(error),
        }
    }

    pub fn pump(&mut self) -> Option<Box<Receipt>> {
        self.monitor.pump();
        if self
            .inventory_started
            .is_some_and(|start| start.elapsed() >= Duration::from_secs(45))
        {
            self.inventory_rx = None;
            self.accept_inventory(Err("INVENTORY_TIMEOUT".into()));
        }
        if let Some(rx) = &self.inventory_rx {
            match rx.try_recv() {
                Ok(update) => {
                    self.inventory_rx = None;
                    if let Some(stored) = update.stored {
                        self.select = stored.selection;
                        self.history = stored.history;
                        self.samples = stored.samples;
                        self.stored_loaded = true;
                    }
                    self.accept_inventory(update.inventory);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.inventory_rx = None;
                    self.accept_inventory(Err("INVENTORY_WORKER_EXITED".into()));
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &self.health_rx {
            match rx.try_recv() {
                Ok((key, value)) => {
                    self.health_rx = None;
                    if self
                        .snapshot
                        .as_ref()
                        .is_some_and(|s| s.disks.iter().any(|d| d.key.as_ref() == Some(&key)))
                    {
                        self.remember_health(key, value);
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => self.health_rx = None,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        let active = self.active.as_mut()?;
        for signal in active.progress.try_iter() {
            match signal {
                Pulse::Started => active.started = true,
                Pulse::Percent(value) => active.percent = Some(value),
                Pulse::Verifying => {
                    active.verifying = true;
                    active.percent = None;
                }
            }
        }
        match active.rx.try_recv() {
            Ok(Run {
                done,
                updated,
                history_error,
            }) => {
                let active = self.active.take().unwrap();
                let _ = fs::remove_file(active.cancel_path);
                self.accept_inventory(updated);
                if let Some(health) = &done.smart_after {
                    self.health
                        .insert(done.target.disk_key.clone(), health.clone());
                }
                self.notice = history_error.map(|e| format!("HISTORY_WRITE: {e}"));
                self.history.insert(0, (*done).clone());
                self.history.truncate(HISTORY_LIMIT);
                Some(done)
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.active = None;
                self.notice = Some("WINDOWS_RESULT_UNAVAILABLE".into());
                None
            }
            Err(mpsc::TryRecvError::Empty) => None,
        }
    }

    fn is_pending_on_disk(&self, key: &str) -> bool {
        let Some(s) = &self.snapshot else {
            return false;
        };
        let record = self.home.join(format!("{key}.pending"));
        fs::read_to_string(record).ok().is_some_and(|marker| {
            s.boot.as_ref().is_none_or(|boot| &marker == boot) || !marker.ends_with('Z')
        })
    }

    fn current_plan(&self, action: Action, elevated: bool) -> Result<Plan, Block> {
        let disk = self.selected_disk().ok_or(Block::NoVolume)?;
        let volume = self.selected_volume();
        let policy = volume.and_then(|v| self.snapshot.as_ref()?.policy(&v.fs));
        let health = disk.key.as_ref().and_then(|k| self.health.get(k));
        plan(disk, volume, policy, health, elevated, action)
    }

    pub fn dispatch(&mut self, elevated: bool, other_disk_work: bool) -> bool {
        let Some(staged) = self.staged.take() else {
            return false;
        };
        if self.running()
            || self.monitor.running()
            || other_disk_work
            || self.inventory_rx.is_some()
            || self.inventory_error.is_some()
            || self.is_pending_on_disk(&staged.disk_key)
            || self.current_plan(staged.action, elevated).as_ref() != Ok(&staged)
        {
            self.notice = Some("PLAN_NO_LONGER_VALID".into());
            return false;
        }
        if let Err(e) = fs::create_dir_all(&self.home) {
            self.notice = Some(format!("HISTORY_WRITE: {e}"));
            return false;
        }
        let ticks = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let id = format!("{ticks:020}-{}", std::process::id());
        let home = self.home.clone();
        let cancel_path = home.join(format!("request-{id}.cancel"));
        let worker_cancel_path = cancel_path.clone();
        let (tx, rx) = mpsc::channel();
        let (progress_tx, progress) = mpsc::channel();
        let worker_plan = staged.clone();
        let before = self.health.get(&staged.disk_key).cloned();
        self.notice = None;
        self.active = Some(Active {
            rx,
            progress,
            cancel_path,
            cancel_requested: false,
            started: false,
            verifying: false,
            percent: None,
            since: Instant::now(),
            target: staged,
        });
        std::thread::spawn(move || {
            let run = execute(
                worker_plan,
                before,
                id,
                &home,
                &worker_cancel_path,
                progress_tx,
            );
            let _ = tx.send(run);
        });
        true
    }

    fn cancel(&mut self) {
        if let Some(active) = &mut self.active
            && !active.cancel_requested
        {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&active.cancel_path)
            {
                Ok(_) => active.cancel_requested = true,
                Err(e) => self.notice = Some(format!("CANCEL_SIGNAL: {e}")),
            }
        }
    }

    fn save_selection(&mut self) {
        let path = self.home.join("selection.json");
        if let Err(error) = fs::create_dir_all(&self.home).and_then(|_| {
            let mut file = fs::File::create(path)?;
            let bytes = serde_json::to_vec(&self.select)?;
            file.write_all(&bytes)
        }) {
            self.notice = Some(format!("SELECTION_WRITE: {error}"));
        }
    }
}
