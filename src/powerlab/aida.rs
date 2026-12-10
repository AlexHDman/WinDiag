//! Optional AIDA64 channel source for the existing WinDiag PowerLab sampler.
#[cfg(windows)]
#[path = "aida_windows.rs"]
mod windows;

use powerlab_core::ipc::{Confidence, Group, Metric, MetricState, Sample};
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

pub(super) const SOURCE: &str = "AIDA64";
pub(super) const STATUS_ID: &str = "provider.aida64";
const MAX_BYTES: usize = 512 * 1024;
const MAX_CHANNELS: usize = 2048;
const STARTUP: Duration = Duration::from_secs(9);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Idle,
    Starting,
    Reading,
    Missing,
    LaunchFailed,
    Exited,
    NoMapping,
    NoSensors,
    ReadFailed,
}

impl Status {
    fn code(self) -> &'static str {
        match self {
            Self::Idle => "NOT_REQUESTED",
            Self::Starting => "STARTING",
            Self::Reading => "READING",
            Self::Missing => "EXE_MISSING",
            Self::LaunchFailed => "LAUNCH_FAILED",
            Self::Exited => "PROCESS_EXITED",
            Self::NoMapping => "EXPORT_UNAVAILABLE",
            Self::NoSensors => "NO_PUBLISHED_SENSORS",
            Self::ReadFailed => "READ_ERROR",
        }
    }

    pub(super) fn from_metric(metric: &Metric) -> Self {
        [
            Self::Starting,
            Self::Reading,
            Self::Missing,
            Self::LaunchFailed,
            Self::Exited,
            Self::NoMapping,
            Self::NoSensors,
            Self::ReadFailed,
        ]
        .into_iter()
        .find(|status| {
            metric
                .notes
                .first()
                .is_some_and(|code| code == status.code())
        })
        .unwrap_or(Self::Idle)
    }

    pub(super) fn caption(self, ru: bool) -> &'static str {
        match (self, ru) {
            (Self::Idle | Self::Starting, true) => "AIDA64 · Подключение…",
            (Self::Reading, true) => "AIDA64 · Датчики подключены",
            (Self::Missing, true) => "AIDA64 · Укажи файл программы",
            (Self::LaunchFailed, true) => "AIDA64 · Не удалось запустить",
            (Self::Exited, true) => "AIDA64 · Программа закрыта",
            (Self::NoMapping, true) => "AIDA64 · Совместная память недоступна",
            (Self::NoSensors, true) => "AIDA64 · Датчики не выбраны для экспорта",
            (Self::ReadFailed, true) => "AIDA64 · Ошибка чтения совместной памяти",
            (Self::Idle | Self::Starting, false) => "AIDA64 · Connecting…",
            (Self::Reading, false) => "AIDA64 · Sensors connected",
            (Self::Missing, false) => "AIDA64 · Choose the executable",
            (Self::LaunchFailed, false) => "AIDA64 · Could not start",
            (Self::Exited, false) => "AIDA64 · Application closed",
            (Self::NoMapping, false) => "AIDA64 · Shared memory unavailable",
            (Self::NoSensors, false) => "AIDA64 · No sensors selected for export",
            (Self::ReadFailed, false) => "AIDA64 · Shared memory read error",
        }
    }

    fn metric(self, count: usize, detail: &str) -> Metric {
        let mut metric = if self == Self::Reading {
            Metric::measured(STATUS_ID, SOURCE, Group::System, "", count as f64, SOURCE)
        } else {
            let state = match self {
                Self::LaunchFailed | Self::ReadFailed => MetricState::Error,
                _ => MetricState::NoData,
            };
            Metric::unavailable(
                STATUS_ID,
                SOURCE,
                Group::System,
                "",
                state,
                format!("{}: {detail}", self.code()),
                SOURCE,
            )
        };
        metric.notes.push(self.code().into());
        metric
    }
}

trait Platform: Default {
    type Child;
    fn running(&self, configured_path: &Path) -> io::Result<bool>;
    fn launch(&self, path: &Path) -> io::Result<Self::Child>;
    fn alive(&self, child: &Self::Child) -> bool;
    fn minimize_new(&self, child: &mut Self::Child);
    fn read(&self) -> io::Result<Option<String>>;
    fn close(&self, child: Self::Child) -> bool;
}

#[cfg(windows)]
use windows::Local;

#[cfg(not(windows))]
#[derive(Default)]
struct Local;

#[cfg(not(windows))]
impl Platform for Local {
    type Child = ();
    fn running(&self, _: &Path) -> io::Result<bool> {
        Ok(false)
    }
    fn launch(&self, _: &Path) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "AIDA64 requires Windows",
        ))
    }
    fn alive(&self, _: &()) -> bool {
        false
    }
    fn minimize_new(&self, _: &mut ()) {}
    fn read(&self) -> io::Result<Option<String>> {
        Ok(None)
    }
    fn close(&self, _: ()) -> bool {
        true
    }
}

struct Reader<P: Platform> {
    platform: P,
    owned: Option<P::Child>,
    path: Option<PathBuf>,
    starting: Option<Instant>,
    status: Status,
    detail: String,
}

impl<P: Platform> Default for Reader<P> {
    fn default() -> Self {
        Self {
            platform: P::default(),
            owned: None,
            path: None,
            starting: None,
            status: Status::Idle,
            detail: String::new(),
        }
    }
}

impl<P: Platform> Reader<P> {
    fn poll(&mut self, request: Option<Request>) -> Vec<Metric> {
        let mut launch = false;
        if let Some(request) = request {
            self.path = Some(request.path);
            launch = request.launch;
        }
        let Some(path) = self.path.as_deref() else {
            return Vec::new();
        };
        if self
            .owned
            .as_ref()
            .is_some_and(|child| !self.platform.alive(child))
        {
            self.owned = None;
        }
        let running = if self.owned.is_some() {
            Ok(true)
        } else {
            self.platform.running(path)
        };
        let result = match running {
            Err(error) => Err((Status::ReadFailed, format!("Process query: {error}"))),
            Ok(true) => self.read_sensors(),
            Ok(false) if launch => match self.platform.launch(path) {
                Ok(child) => {
                    self.owned = Some(child);
                    self.starting = Some(Instant::now());
                    self.read_sensors()
                }
                Err(error) => {
                    let status = if error.kind() == io::ErrorKind::NotFound {
                        Status::Missing
                    } else {
                        Status::LaunchFailed
                    };
                    Err((status, error.to_string()))
                }
            },
            Ok(false) => {
                self.starting = None;
                if matches!(self.status, Status::Missing | Status::LaunchFailed) {
                    Err((self.status, std::mem::take(&mut self.detail)))
                } else {
                    Err((
                        Status::Exited,
                        "AIDA64 is not running in this Windows session".into(),
                    ))
                }
            }
        };
        let mut metrics = match result {
            Ok(sensors) => {
                if sensors.iter().any(|sensor| sensor.usable_value().is_some()) {
                    self.status = Status::Reading;
                    self.detail.clear();
                } else {
                    self.status = Status::NoSensors;
                    self.detail = "AIDA64 did not publish a valid hardware value".into();
                }
                sensors
            }
            Err((status, detail)) => {
                self.status = status;
                self.detail = detail;
                Vec::new()
            }
        };
        let readings = metrics
            .iter()
            .filter(|metric| metric.usable_value().is_some())
            .count();
        metrics.push(self.status.metric(readings, &self.detail));
        metrics
    }

    fn read_sensors(&mut self) -> Result<Vec<Metric>, (Status, String)> {
        if let Some(child) = &mut self.owned {
            self.platform.minimize_new(child);
        }
        let missing = || {
            if self
                .starting
                .is_some_and(|started| started.elapsed() < STARTUP)
            {
                (
                    Status::Starting,
                    "Waiting for AIDA64 to publish its first sample".into(),
                )
            } else {
                (
                    Status::NoMapping,
                    "AIDA64_SensorValues is absent; check External Applications in AIDA64".into(),
                )
            }
        };
        let text = self
            .platform
            .read()
            .map_err(|e| (Status::ReadFailed, format!("AIDA64_SensorValues: {e}")))?
            .ok_or_else(missing)?;
        if self
            .owned
            .as_ref()
            .is_some_and(|child| !self.platform.alive(child))
        {
            return Err((Status::Exited, "AIDA64 exited during the read".into()));
        }
        let sensors = parse(&text).map_err(|why| (Status::ReadFailed, why.into()))?;
        if sensors.is_empty() {
            return Err((
                Status::NoSensors,
                "No temperature, voltage, current, power or fan records are published".into(),
            ));
        }
        self.starting = None;
        Ok(sensors)
    }

    fn close(&mut self) -> bool {
        self.owned
            .take()
            .is_none_or(|child| self.platform.close(child))
    }
}

struct Request {
    path: PathBuf,
    launch: bool,
}

#[derive(Default)]
pub(super) struct Link {
    request: Mutex<Option<Request>>,
    reader: Mutex<Reader<Local>>,
}

impl Link {
    pub(super) fn request(&self, path: PathBuf, launch: bool) {
        let mut pending = self
            .request
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let launch = launch
            || pending
                .as_ref()
                .is_some_and(|prior| prior.launch && prior.path == path);
        *pending = Some(Request { path, launch });
    }

    pub(super) fn augment(&self, sample: &mut Sample) {
        let request = self
            .request
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        let mut reader = self
            .reader
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let readings = reader.poll(request);
        if !readings.is_empty() {
            append_readings(sample, readings, super::channels::now_ms());
        }
    }

    pub(super) fn try_close(&self) -> bool {
        match self.reader.try_lock() {
            Ok(mut reader) => reader.close(),
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner().close(),
            Err(std::sync::TryLockError::WouldBlock) => false,
        }
    }
}

fn append_readings(sample: &mut Sample, readings: Vec<Metric>, observed_at: u64) {
    // The external block does not carry per-channel acquisition timestamps.
    // Timestamp this read and extend the original frame without moving its start.
    let end = sample.timestamp_ms.max(observed_at);
    sample.window_ms += (end - sample.timestamp_ms) as f64;
    sample.timestamp_ms = end;
    sample
        .metrics
        .extend(readings.into_iter().map(|mut metric| {
            metric.timestamp_ms = observed_at;
            metric
        }));
}

impl Drop for Link {
    fn drop(&mut self) {
        self.reader
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .close();
    }
}

// FinalWire publishes a sequence of small XML fragments. The payload is
// not necessarily well-formed XML as a document, and labels can contain '&'.
fn fragment(text: &str) -> Result<(&str, &str, &str), &'static str> {
    let (tag, after) = text
        .trim_start()
        .strip_prefix('<')
        .and_then(|rest| rest.split_once('>'))
        .ok_or("Malformed AIDA64 fragment")?;
    if tag.is_empty() || tag.len() > 20 || !tag.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("Invalid AIDA64 fragment tag");
    }
    let (body, remaining) = after
        .split_once(&format!("</{tag}>"))
        .ok_or("Unterminated AIDA64 fragment")?;
    Ok((tag, body, remaining))
}

fn parse(text: &str) -> Result<Vec<Metric>, &'static str> {
    if text.len() > MAX_BYTES {
        return Err("AIDA64 sensor data exceeds 512 KiB");
    }
    let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let mut remaining = if let Some(body) = text.strip_prefix("<AIDA>") {
        body.strip_suffix("</AIDA>")
            .ok_or("Unterminated AIDA64 root")?
    } else {
        text
    };
    let mut metrics = Vec::new();
    let mut identities = BTreeSet::new();
    while !remaining.trim().is_empty() {
        let (tag, mut body, rest) = fragment(remaining)?;
        remaining = rest;
        let unit = match tag {
            "temp" => "°C",
            "volt" => "V",
            "curr" => "A",
            "pwr" => "W",
            "fan" => "RPM",
            _ => continue,
        };
        let (mut id, mut label, mut value, mut device) = (None, None, None, None);
        while !body.trim().is_empty() {
            let (field, text, rest) = fragment(body)?;
            body = rest;
            let target = match field {
                "id" => &mut id,
                "label" => &mut label,
                "value" => &mut value,
                "device" => &mut device,
                _ => continue,
            };
            if text.contains('<') || text.len() > 512 || target.replace(text.trim()).is_some() {
                return Err("Invalid AIDA64 sensor field");
            }
        }
        let id = id
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            })
            .ok_or("AIDA64 sensor ID is missing or invalid")?;
        let label = label.filter(|label| !label.is_empty()).unwrap_or(id);
        let label = quick_xml::escape::unescape(label).unwrap_or_else(|_| label.into());
        let key = format!("aida64.{tag}.{id}");
        if !identities.insert(key.clone()) {
            return Err("AIDA64 published a duplicate sensor ID in one quantity");
        }
        if metrics.len() >= MAX_CHANNELS {
            return Err("AIDA64 sensor count exceeds the channel limit");
        }
        let (group, hardware) = device_identity(id, tag);
        let hardware = device
            .filter(|s| !s.is_empty())
            .map(|s| format!("aida64/device/{s}"))
            .unwrap_or_else(|| format!("aida64/{hardware}"));
        // A GPU TDP percentage is not power even if a publisher places it in
        // the power section. All actual pwr measurements remain in watts.
        let unit = if tag == "pwr" && id.starts_with("PGPU") && id.ends_with("TDPP") {
            "%"
        } else {
            unit
        };
        let number = value
            .and_then(|value| value.replace(',', ".").parse::<f64>().ok())
            .filter(|v| v.is_finite());
        let mut metric = if let Some(number) = number {
            Metric::measured(&key, &label, group, unit, number, SOURCE)
        } else {
            Metric::unavailable(
                &key,
                &label,
                group,
                unit,
                MetricState::NoData,
                "AIDA64 did not publish a finite numeric reading",
                SOURCE,
            )
        };
        metric.sensor = Some(id.into());
        metric.hardware = Some(hardware);
        metric.confidence = Confidence::Medium;
        metrics.push(metric);
    }
    Ok(metrics)
}

// Indexes and identities from FinalWire's sensor list are scoped to AIDA64.
// They cannot identify the corresponding LHM/NVML device across providers.
fn device_identity(id: &str, tag: &str) -> (Group, String) {
    let suffix = &id[1..];
    if let Some(gpu) = suffix.strip_prefix("GPU") {
        let index = gpu
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap_or_default();
        // The connector name can start with a digit (GPU1 + 12VHPWR, 8P, 6P).
        let index = ["12VHPWR", "8P", "6P"]
            .into_iter()
            .find_map(|name| gpu.split_once(name).map(|(prefix, _)| prefix))
            .unwrap_or(index);
        if let Ok(index) = index.parse::<u8>()
            && (1..=12).contains(&index)
        {
            return (Group::Gpu, format!("gpu/{index}"));
        }
    }
    if suffix.starts_with("IGPU") || matches!(id, "PCPUGTC" | "TCPUGTC") {
        return (Group::Gpu, "cpu/integrated-graphics".into());
    }
    let hardware = if suffix.starts_with("PSU") {
        let device = suffix.trim_start_matches("PSU").trim_start_matches('-');
        return (
            Group::System,
            format!("psu/{}", if device.is_empty() { "default" } else { device }),
        );
    } else if suffix.starts_with("UPS") {
        (Group::System, "ups")
    } else if suffix.starts_with("BATT") {
        (Group::Battery, "battery")
    } else if tag == "fan" {
        (Group::Cooling, "cooling")
    } else if let Some(core) = suffix.strip_prefix("CC-").and_then(|s| s.split_once('-')) {
        return (Group::Cpu, format!("cpu/{}", core.0));
    } else if let Some(cpu) = suffix.strip_prefix("CPU") {
        let index: String = cpu.chars().take_while(char::is_ascii_digit).collect();
        if !index.is_empty() {
            return (Group::Cpu, format!("cpu/{index}"));
        }
        (Group::Cpu, "cpu")
    } else if let Some(slot) = suffix
        .strip_prefix("DIMMTS")
        .and_then(|s| s.parse::<u16>().ok())
    {
        return (Group::Memory, format!("memory/dimm/{slot}"));
    } else if suffix.starts_with("DIMM") {
        (Group::Memory, "memory")
    } else if suffix.starts_with("HDD") || suffix.starts_with("SSD") {
        let (kind, tail) = suffix.split_at(3);
        let index: String = tail.chars().take_while(char::is_ascii_digit).collect();
        return (Group::Storage, format!("drive/{kind}{index}"));
    } else if matches!(
        id,
        "TMOBO"
            | "TCHIP"
            | "TPCH"
            | "V33V"
            | "VP5V"
            | "VP12V"
            | "V5VSB"
            | "V3VSB"
            | "VBAT"
            | "VVDD2"
            | "VVNNAON"
            | "VVCCIO"
            | "VVCCSA"
    ) || matches!(id, "TPCHDIO" | "TMOS")
        || suffix.starts_with("VRM")
        || suffix.starts_with("MOBO")
    {
        (Group::Motherboard, "board")
    } else {
        return (Group::System, format!("unidentified/{id}"));
    };
    (hardware.0, hardware.1.into())
}

#[cfg(test)]
pub(crate) fn add_fixture_readings(sample: &mut Sample, elapsed_ms: u64) {
    let mut readings = parse(concat!(
        "<volt><id>VP12V</id><label>+12 V</label><value>12.01</value></volt>",
        "<fan><id>FCHA4</id><label>Chassis #4</label><value>956</value></fan>",
        "<fan><id>FWPUMP</id><label>Water Pump</label><value>1062</value></fan>",
        "<volt><id>VVDD2</id><label>VDD2</label><value>1.436</value></volt>",
        "<temp><id>TDIMMTS2</id><label>DIMM2</label><value>41</value></temp>",
        "<temp><id>TDIMMTS4</id><label>DIMM4</label><value>42</value></temp>",
        "<curr><id>CGPU1PCIE</id><label>GPU1 PCIe</label><value>0.24</value></curr>",
        "<pwr><id>PCPUPKG</id><label>CPU Package</label><value>44.91</value></pwr>",
        "<pwr><id>PGPU1TDPP</id><label>GPU1 TDP%</label><value>16</value></pwr>"
    ))
    .unwrap();

    readings.push(Status::Reading.metric(readings.len(), ""));
    let ts = sample.timestamp_ms + elapsed_ms;
    append_readings(sample, readings, ts);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        path::PathBuf,
    };

    const PAYLOAD: &str = concat!(
        "<sys><id>SPRIIPADDR</id><label>Address</label><value>192.0.2.1</value></sys>",
        "<temp><id>TMOBO</id><label>Board &amp; PWM</label><value>41</value></temp>",
        "<temp><id>TCC-1-1</id><label>CPU Core #1</label><value>43</value></temp>",
        "<temp><id>THDD1TS2</id><label>SSD #2</label><value>31</value></temp>",
        "<volt><id>VP12V</id><label>+12 V</label><value>12,01</value></volt>",
        "<fan><id>FCHA4</id><label>Chassis #4</label><value>956</value></fan>",
        "<fan><id>FGPU1</id><label>GPU1</label><value>0</value></fan>",
        "<curr><id>CGPU112VHPWR</id><label>GPU1 12VHPWR</label><value>1.61</value></curr>",
        "<pwr><id>PCPUPKG</id><label>CPU Package</label><value>44.91</value></pwr>",
        "<pwr><id>PCPUGTC</id><label>CPU GT Cores</label><value>0</value></pwr>",
        "<pwr><id>PGPU1</id><label>GPU1</label><value>26.06</value></pwr>",
        "<pwr><id>PGPU1TDPP</id><label>GPU1 TDP%</label><value>16</value></pwr>",
        "<pwr><id>PPWR1</id><label>Power #1</label><value>10</value></pwr>",
        "<pwr><id>PPSU</id><label>Power Supply</label><value>113.84</value></pwr>",
        "<volt><id>UNMAPPED1</id><label>Aux & Other</label><value>N/A</value></volt>"
    );

    #[test]
    fn aida_imports_five_quantities_without_conflating_device_or_power_scope() {
        let readings = parse(PAYLOAD).unwrap();
        assert_eq!(readings.len(), 14);
        let get = |id| {
            readings
                .iter()
                .find(|m| m.sensor.as_deref() == Some(id))
                .unwrap()
        };
        assert_eq!(get("TMOBO").label, "Board & PWM");
        assert_eq!(get("TCC-1-1").hardware.as_deref(), Some("aida64/cpu/1"));
        assert_eq!(
            get("THDD1TS2").hardware.as_deref(),
            Some("aida64/drive/HDD1")
        );
        assert_eq!(get("VP12V").value, Some(12.01));
        assert_eq!(get("VP12V").unit, "V");
        assert_eq!(get("FCHA4").unit, "RPM");
        assert_eq!(get("FGPU1").state, MetricState::Zero);
        assert_eq!(get("CGPU112VHPWR").unit, "A");
        assert_eq!(get("CGPU112VHPWR").hardware, get("PGPU1").hardware);
        assert_eq!(get("PGPU1TDPP").unit, "%");
        for (id, device) in [
            ("PCPUPKG", "aida64/cpu"),
            ("PCPUGTC", "aida64/cpu/integrated-graphics"),
            ("PGPU1", "aida64/gpu/1"),
            ("PPSU", "aida64/psu/default"),
            ("PPWR1", "aida64/unidentified/PPWR1"),
        ] {
            assert_eq!(get(id).unit, "W");
            assert_eq!(get(id).hardware.as_deref(), Some(device));
        }
        assert_eq!(get("UNMAPPED1").label, "Aux & Other");
        assert_eq!(get("UNMAPPED1").state, MetricState::NoData);
        assert!(
            readings
                .iter()
                .all(|m| m.source == SOURCE && m.is_consistent())
        );
    }

    #[test]
    fn aida_bounds_and_validates_fragment_payload() {
        let wrapped = format!("<AIDA>{PAYLOAD}</AIDA>");
        assert_eq!(parse(&wrapped).unwrap(), parse(PAYLOAD).unwrap());
        assert!(parse("<volt><id>VP12V</id>").is_err());
        assert!(parse("<temp><id>TMOBO</id><value>12</temp>").is_err());
        assert!(parse(&PAYLOAD.repeat(2)).is_err());
        assert!(parse(&" ".repeat(MAX_BYTES + 1)).is_err());
        assert!(
            parse("<sys><id>STIME</id><value>13:00</value></sys>")
                .unwrap()
                .is_empty()
        );
    }

    #[derive(Default)]
    struct Fake {
        external_running: Cell<bool>,
        own_running: Cell<bool>,
        launches: Cell<usize>,
        closes: Cell<usize>,
        missing: Cell<bool>,
        block: RefCell<Option<String>>,
    }

    impl Platform for Fake {
        type Child = u32;
        fn running(&self, _: &Path) -> io::Result<bool> {
            Ok(self.external_running.get())
        }
        fn launch(&self, _: &Path) -> io::Result<Self::Child> {
            self.launches.set(self.launches.get() + 1);
            if self.missing.get() {
                return Err(io::ErrorKind::NotFound.into());
            }
            self.own_running.set(true);
            Ok(123)
        }
        fn alive(&self, _: &Self::Child) -> bool {
            self.own_running.get()
        }
        fn minimize_new(&self, _: &mut Self::Child) {}
        fn read(&self) -> io::Result<Option<String>> {
            Ok(self.block.borrow().clone())
        }
        fn close(&self, child: Self::Child) -> bool {
            assert_eq!(child, 123);
            self.own_running.set(false);
            self.closes.set(self.closes.get() + 1);
            true
        }
    }

    #[test]
    fn b3_passive_attach_does_not_launch_and_waits_for_a_valid_reading() {
        let mut reader = Reader::<Fake>::default();
        let path = PathBuf::from("portable/aida64.exe");
        let detached = reader.poll(Some(Request {
            path,
            launch: false,
        }));
        assert_eq!(
            Status::from_metric(detached.last().unwrap()),
            Status::Exited
        );
        assert_eq!(reader.platform.launches.get(), 0);
        reader.platform.external_running.set(true);
        let disabled = reader.poll(None);
        assert_eq!(
            Status::from_metric(disabled.last().unwrap()),
            Status::NoMapping
        );
        reader
            .platform
            .block
            .replace(Some("<fan><id>FCHA4</id><value>N/A</value></fan>".into()));
        let invalid = reader.poll(None);
        assert_eq!(
            Status::from_metric(invalid.last().unwrap()),
            Status::NoSensors
        );
        assert_eq!(invalid[0].sensor.as_deref(), Some("FCHA4"));
        reader.platform.block.replace(Some(PAYLOAD.into()));
        let connected = reader.poll(None);
        assert_eq!(
            Status::from_metric(connected.last().unwrap()),
            Status::Reading
        );
        assert_eq!(reader.platform.launches.get(), 0);
    }

    #[test]
    fn aida_owns_only_a_child_it_started_and_reopening_does_not_duplicate_it() {
        let mut reader = Reader::<Fake>::default();
        let path = || {
            Some(Request {
                path: PathBuf::from("WinDiag/=CLEAN=/AIDA64/aida64.exe"),
                launch: true,
            })
        };
        assert!(reader.poll(None).is_empty());
        reader.platform.external_running.set(true);
        reader.platform.block.replace(Some(PAYLOAD.into()));
        assert_eq!(reader.poll(path()).len(), 15);
        assert_eq!(reader.platform.launches.get(), 0);
        reader.close();
        assert!(reader.platform.external_running.get());
        assert_eq!(reader.platform.closes.get(), 0);

        reader.platform.external_running.set(false);
        let ended = reader.poll(None);
        assert_eq!(ended.len(), 1);
        assert_eq!(Status::from_metric(&ended[0]), Status::Exited);
        assert_eq!(
            reader.platform.launches.get(),
            0,
            "polling must not restart AIDA64"
        );
        assert_eq!(reader.poll(path()).len(), 15);
        assert_eq!(reader.poll(path()).len(), 15);
        assert_eq!(reader.platform.launches.get(), 1);
        reader.close();
        reader.close();
        assert_eq!(reader.platform.closes.get(), 1);
    }

    #[test]
    fn aida_reports_missing_kit_and_disabled_export_without_replacing_native_data() {
        let mut reader = Reader::<Fake>::default();
        reader.platform.missing.set(true);
        let metrics = reader.poll(Some(Request {
            path: PathBuf::from("missing.exe"),
            launch: true,
        }));
        assert_eq!(Status::from_metric(&metrics[0]), Status::Missing);
        assert_eq!(metrics.len(), 1);
        assert_eq!(Status::from_metric(&reader.poll(None)[0]), Status::Missing);
        assert_eq!(reader.platform.launches.get(), 1);
        reader.platform.external_running.set(true);
        assert_eq!(
            Status::from_metric(&reader.poll(None)[0]),
            Status::NoMapping
        );
        reader.platform.block.replace(Some("<sys></sys>".into()));
        assert_eq!(
            Status::from_metric(&reader.poll(None)[0]),
            Status::NoSensors
        );
        reader.platform.block.replace(Some("<broken".into()));
        assert_eq!(
            Status::from_metric(&reader.poll(None)[0]),
            Status::ReadFailed
        );
    }
}
