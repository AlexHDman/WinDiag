//! Hardware providers, running **inside the sampler process**.
//!
//! Every provider here is read-only. Nothing in this module performs port I/O,
//! writes an MSR, talks to an SMBus, installs a driver or disables a Windows
//! protection. The providers are:
//!
//! * `emi` — Windows Energy Meter / Power Meter through PDH: CPU package, IA cores
//!   and GT/iGPU power, plus the raw counter deltas as corroborating evidence;
//! * `cpu` — processor busy time, utility and dynamic interval clock through PDH;
//! * `nvml` — the NVIDIA GPU through the vendor's own `nvml.dll`;
//! * `battery` — the Windows battery/power status, with its own unknown sentinels;
//! * `smbios` — board identity, so a rail is never labelled `+12V` on a board whose
//!   mapping is unknown.
//!
//! A provider that is absent is reported as `UNSUPPORTED`, and a provider that reads
//! but finds nothing usable is `NO_DATA`. Neither is presented as a healthy result,
//! and neither is invented.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use powerlab_core::ipc::{
    Confidence, Group, Metric, MetricState, ProviderStatus, Sample, ValueKind,
};

use crate::pdh::{self, Session};

/// The concrete status name to quote for a per-channel failure, and the status to quote.
///
/// A raw failure with a name keeps the counter's own status; an unnamed entry has no
/// channel to attribute, so it is reported as the malformed result it is.
fn raw_failure_status(failure: &pdh::ChannelFailure) -> pdh::PdhError {
    match failure.channel {
        Some(_) => pdh::PdhError::new("raw", failure.status),
        None => pdh::PdhError::malformed("raw"),
    }
}

/// Counter sets that publish CPU package power, best first.
///
/// `Energy Meter` reports real energy on current builds; `Power Meter` is the older
/// alias. The first set that reads wins; a set that is merely absent is skipped, but
/// a set that **fails** is reported rather than hidden.
const EMI_SETS: [&str; 2] = ["Energy Meter", "Power Meter"];
/// The counter inside those sets that carries power.
const EMI_COUNTER: &str = "Power";

/// What one provider contributes and whether it is usable.
pub struct Sources {
    pub providers: Vec<ProviderStatus>,
    pub source_lines: Vec<String>,
}

/// Wall-clock milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// A deliberate provider failure, for acceptance runs.
///
/// This exists so the fault-injection gate can drive the sampler into every error
/// path **without touching hardware**: it changes what the sampler reports, never
/// what the machine does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The primary energy-meter set failed to register with a concrete PDH status.
    EmiRegistration(String),
    /// No energy-meter set publishes the counter at all.
    EmiAbsent(String),
    /// The CPU load counter could not be registered.
    Cpu(()),
    /// Stall forever on the first sample, to exercise the supervisor's heartbeat.
    Stall,
    /// An unrecognised fault name, reported as itself.
    Unknown(String),
}

impl Fault {
    /// Parse the `--fault` value.
    pub fn parse(value: &str) -> Fault {
        match value {
            "emi-registration" => Fault::EmiRegistration(
                "Energy Meter: PdhAddEnglishCounter не выполнена \
                 (PDH 0xC0000BBC: недействительный дескриптор)"
                    .to_string(),
            ),
            "emi-absent" => Fault::EmiAbsent(
                "ни Energy Meter, ни Power Meter не публикуют счётчик Power".to_string(),
            ),
            "no-cpu" => Fault::Cpu(()),
            "stall" => Fault::Stall,
            "none" => Fault::Unknown("none".to_string()),
            other => Fault::Unknown(other.to_string()),
        }
    }
}

/// The sampler's whole state: open handles plus the previous raw deltas.
pub struct HardwareSampler {
    selection: String,
    facts: Option<crate::windows_facts::Facts>,
    /// The PDH query. Kept alive for the whole run so counters stay registered.
    session: Option<Session>,
    /// EMI formatted counter, if the primary set registered.
    emi_counter: Option<pdh::Counter>,
    /// EMI **raw** counter. Registered once, next to the formatted one: PDH keeps every
    /// registered counter until the query closes, so registering it per sample grew the
    /// query without bound.
    emi_raw_counter: Option<pdh::Counter>,
    /// Which set supplied `emi_counter`.
    emi_set: Option<&'static str>,
    /// A real registration failure of the primary set, kept verbatim.
    emi_failure: Option<String>,
    /// The best absent-source explanation, used only when nothing failed.
    emi_absent: Option<String>,
    /// CPU load counter.
    cpu_counter: Option<pdh::Counter>,
    /// The counter path that was actually registered, so the report names the counter it
    /// really read instead of the one it hoped to read.
    cpu_counter_path: Option<String>,
    cpu_error: Option<String>,
    cpu_utility: Option<pdh::Counter>,
    cpu_performance: Option<pdh::Counter>,
    cpu_frequency: Option<pdh::Counter>,
    cpu_extra_errors: Vec<String>,
    /// NVML session, if the vendor library loaded.
    nvml: Option<crate::nvml::NvmlSession>,
    nvml_error: Option<String>,
    /// Previous raw EMI readings, for the liveness check and the delta evidence.
    previous_raw: Vec<(String, pdh::RawValue)>,
    /// Metrics captured once at startup.
    identity: Vec<Metric>,
    /// Set by the `stall` fault: block inside the first sample for ever.
    stall_on_sample: bool,
    providers: Vec<ProviderStatus>,
    source_lines: Vec<String>,
    /// Instant of the previous collection, used for the window when PDH's own stamps are
    /// unusable.
    last_collect: Option<std::time::Instant>,
    /// The real averaging window of the last sample, in milliseconds.
    window_ms: f64,
    /// Set when the collection for this window failed. Every PDH value is then invalid:
    /// a failed collect must never leave a stale `OK` behind.
    collect_error: Option<String>,
}

// `HardwareSampler` deliberately does **not** implement `Send`.
//
// An earlier version asserted `unsafe impl Send` to justify boxing a sample across a
// worker channel. That worker is gone: the sampler now lives inside the sampler
// process and hands out serialised samples over IPC, so nothing moves the handles
// across a thread. Asserting thread safety that nothing needs is an unverifiable
// promise, and the independent review flagged it.

impl HardwareSampler {
    /// Open every provider. Never fails as a whole: a provider that cannot open is
    /// recorded as a status and its metrics become `UNSUPPORTED`/`ERROR`.
    #[cfg(test)]
    pub fn open(settle: Duration) -> HardwareSampler {
        Self::open_selected(settle, "all")
    }
    pub fn open_selected(settle: Duration, selection: &str) -> HardwareSampler {
        let mut sampler = HardwareSampler {
            selection: selection.into(),
            facts: None,
            session: None,
            emi_counter: None,
            emi_raw_counter: None,
            emi_set: None,
            emi_failure: None,
            emi_absent: None,
            cpu_counter: None,
            cpu_counter_path: None,
            cpu_error: None,
            cpu_utility: None,
            cpu_performance: None,
            cpu_frequency: None,
            cpu_extra_errors: Vec::new(),
            nvml: None,
            nvml_error: None,
            previous_raw: Vec::new(),
            identity: Vec::new(),
            stall_on_sample: false,
            providers: Vec::new(),
            source_lines: Vec::new(),
            last_collect: None,
            window_ms: 0.0,
            collect_error: None,
        };
        if ["all", "pdh"].contains(&selection) {
            sampler.open_pdh(settle);
        }
        if ["all", "nvml"].contains(&selection) {
            sampler.open_nvml();
        }
        if selection == "all" {
            sampler.collect_identity();
        }
        if ["facts", "battery-detail", "storage"].contains(&selection) {
            sampler.facts = Some(crate::windows_facts::Facts::new(selection));
        }
        if let Some(base) = crate::hostinfo::nominal_max_mhz() {
            sampler.source_lines.push(format!(
                "Registry nominal reference only: {base} MHz; not used as current frequency"
            ));
        }
        if selection == "all" {
            sampler.build_provider_status();
        } else {
            sampler.providers.push(ProviderStatus {
                id: selection.into(),
                label: selection.into(),
                status: "partial".into(),
                detail: "isolated query-only source; availability is per measurement".into(),
                reason: None,
            });
        }
        sampler
    }

    fn open_pdh(&mut self, settle: Duration) {
        let session = match Session::open() {
            Ok(session) => session,
            Err(err) => {
                self.emi_failure = Some(err.message());
                self.cpu_error = Some(err.message());
                return;
            }
        };
        self.source_lines.push(
            "PDH: один запрос на все счётчики; значения читаются как PDH_FMT_DOUBLE без масштабирования"
                .to_string(),
        );

        // Every counter is registered **before** any collection.
        //
        // A PDH rate counter needs a previous sample before it can produce a value:
        // the first collect establishes the baseline and only the second yields a
        // number. Registering the CPU counter after the collections had already run
        // therefore left it permanently without a baseline, and its very first read
        // failed with `PDH_INVALID_DATA` — a real failure the LIVE run exposed. The
        // order below is what makes the warm-up cover every counter.
        // Busy time and utility are different quantities. Never substitute one for
        // the other or divide by core count: _Total already aggregates processors.
        const CPU_TIME: &str = r"\Processor Information(_Total)\% Processor Time";
        const CPU_TIME_ALIAS: &str = r"\Processor(_Total)\% Processor Time";
        let registered = match session.add_single(CPU_TIME) {
            Ok(counter) => Some((counter, CPU_TIME)),
            Err(err) if err.is_absent_source() => match session.add_single(CPU_TIME_ALIAS) {
                Ok(counter) => Some((counter, CPU_TIME_ALIAS)),
                Err(other) => {
                    self.cpu_error = Some(format!("{}; {}", err.message(), other.message()));
                    None
                }
            },
            Err(err) => {
                self.cpu_error = Some(err.message());
                None
            }
        };
        if let Some((counter, path)) = registered {
            self.cpu_counter = Some(counter);
            self.cpu_counter_path = Some(path.to_string());
            self.source_lines.push(format!(
                "CPU busy time: PDH {path}; _Total, no core-count normalization"
            ));
        }
        for (slot, suffix) in [
            (&mut self.cpu_utility, "% Processor Utility"),
            (&mut self.cpu_performance, "% Processor Performance"),
            (&mut self.cpu_frequency, "Processor Frequency"),
        ] {
            let array = suffix != "% Processor Utility";
            let instance = if array { "*" } else { "_Total" };
            let path = format!("\\Processor Information({instance})\\{suffix}");
            let registered = if array {
                session.add_array(&path)
            } else {
                session.add_single(&path)
            };
            match registered {
                Ok(counter) => *slot = Some(counter),
                Err(err) => self
                    .cpu_extra_errors
                    .push(format!("{path}: {}", err.message())),
            }
        }
        self.source_lines.push("CPU dynamic clock: mean per logical CPU of PDH Processor Frequency × % Processor Performance / 100; uncapped performance, derived interval aggregate, not an instantaneous per-core clock".into());

        // EMI: try each set, but stop at the first real failure. A healthy alias must
        // not hide a primary failure, and a successful primary set is never followed
        // by a probe of the alias.
        for set in EMI_SETS {
            let path = format!("\\{set}(*)\\{EMI_COUNTER}");
            match session.add_array(&path) {
                Ok(counter) => {
                    self.emi_counter = Some(counter);
                    self.emi_set = Some(set);
                    // The raw side of the same wildcard is registered here, once. PDH
                    // keeps every counter registered in the query until it closes, so a
                    // per-sample registration would grow the query for the whole run.
                    match session.add_array(&path) {
                        Ok(raw) => self.emi_raw_counter = Some(raw),
                        Err(err) => {
                            self.emi_failure = Some(format!(
                                "{set}: не удалось зарегистрировать сырой счётчик: {}",
                                err.message()
                            ));
                        }
                    }
                    self.source_lines.push(format!(
                        "PKG / IA / GT: Windows \"{set}(*)\\{EMI_COUNTER}\" через PDH; EMI публикует милливатты, поэтому значение делится на 1000"
                    ));
                    break;
                }
                Err(err) => {
                    if err.is_absent_source() {
                        if self.emi_absent.is_none() {
                            self.emi_absent = Some(format!("{set}: {}", err.message()));
                        }
                    } else {
                        // A genuine failure: stop and keep it verbatim.
                        self.emi_failure = Some(format!("{set}: {}", err.message()));
                        break;
                    }
                }
            }
        }

        // Now warm every registered counter up: one collect establishes the baseline
        // for all of them, and after a real interval the second yields values.
        if let Err(err) = session.collect() {
            if self.emi_failure.is_none() {
                self.emi_failure = Some(err.message());
            }
        }
        std::thread::sleep(settle);
        if let Err(err) = session.collect() {
            if self.emi_failure.is_none() {
                self.emi_failure = Some(err.message());
            }
        }
        // The warm-up ends here, so the first counted window starts now.
        self.last_collect = Some(std::time::Instant::now());

        self.session = Some(session);
    }

    fn open_nvml(&mut self) {
        match crate::nvml::NvmlSession::open() {
            Ok(session) => {
                self.source_lines.push(
                    "GPU: NVIDIA NVML (nvml.dll) — температура, мощность, загрузка, частота, вентилятор"
                        .to_string(),
                );
                self.nvml = Some(session);
            }
            Err(err) => self.nvml_error = Some(err),
        }
    }

    /// Read the machine identity once, so the report can name what it measured.
    ///
    /// These are descriptive entries, not quantities: they carry a unit-less value of
    /// 1 and put the text in `notes`. The contract forbids a value-carrying state from
    /// having no value, and it is right to: a "present" flag that is present must have
    /// something to show. The GUI renders the note, not the number.
    fn collect_identity(&mut self) {
        if let Some(name) = crate::hostinfo::computer_name() {
            let mut metric = Metric::measured(
                "system.name",
                "Компьютер",
                Group::System,
                "",
                1.0,
                "windows.hostinfo",
            );
            metric.confidence = Confidence::High;
            metric.notes.push(name);
            self.identity.push(metric);
        }
        if let Some((vendor, board)) = crate::hostinfo::baseboard() {
            let mut metric = Metric::measured(
                "motherboard.board",
                "Системная плата",
                Group::Motherboard,
                "",
                1.0,
                "windows.smbios",
            );
            metric.confidence = Confidence::Medium;
            metric.notes.push(format!("{vendor} {board}"));
            // The board identity decides whether a rail may ever be labelled
            // +12V/+5V/+3.3V; without it those labels are never used.
            metric.notes.push(
                "маркировка +12V/+5V/+3.3V не применяется без подтверждённого профиля платы"
                    .to_string(),
            );
            self.identity.push(metric);
        } else {
            self.identity.push(Metric::unavailable(
                "motherboard.board",
                "Системная плата",
                Group::Motherboard,
                "",
                MetricState::Unsupported,
                "SMBIOS не сообщил модель платы; напряжения платы не будут помечены как +12V/+5V/+3.3V",
                "windows.smbios",
            ));
        }
    }

    fn build_provider_status(&mut self) {
        // CPU load: a provider in its own right, so a machine where EMI works but the
        // processor counters do not shows exactly that instead of an unexplained gap.
        self.providers
            .push(match (&self.cpu_counter, &self.cpu_error) {
                (Some(_), _) => ProviderStatus {
                    id: "cpu".into(),
                    label: "Загрузка CPU (PDH)".into(),
                    status: "available".into(),
                    detail: self
                        .cpu_counter_path
                        .clone()
                        .unwrap_or_else(|| "счётчик PDH".to_string()),
                    reason: None,
                },
                (None, Some(reason)) => ProviderStatus {
                    id: "cpu".into(),
                    label: "Загрузка CPU (PDH)".into(),
                    status: "error".into(),
                    detail: "загрузка CPU недоступна".into(),
                    reason: Some(reason.clone()),
                },
                (None, None) => ProviderStatus {
                    id: "cpu".into(),
                    label: "Загрузка CPU (PDH)".into(),
                    status: "absent".into(),
                    detail: "Windows не публикует счётчики загрузки процессора".into(),
                    reason: None,
                },
            });

        self.providers
            .push(match (&self.emi_counter, &self.emi_failure) {
                (Some(_), _) => ProviderStatus {
                    id: "emi".into(),
                    label: "Windows Energy Meter (PDH)".into(),
                    status: "available".into(),
                    detail: format!("набор {}", self.emi_set.unwrap_or("?")),
                    reason: None,
                },
                (None, Some(reason)) => ProviderStatus {
                    id: "emi".into(),
                    label: "Windows Energy Meter (PDH)".into(),
                    status: "error".into(),
                    detail: "мощность CPU недоступна".into(),
                    reason: Some(reason.clone()),
                },
                (None, None) => ProviderStatus {
                    id: "emi".into(),
                    label: "Windows Energy Meter (PDH)".into(),
                    status: "absent".into(),
                    detail: "ни Energy Meter, ни Power Meter не публикуют счётчик Power".into(),
                    reason: self.emi_absent.clone(),
                },
            });

        self.providers.push(match &self.nvml {
            Some(session) => ProviderStatus {
                id: "nvml".into(),
                label: "NVIDIA NVML".into(),
                status: "available".into(),
                detail: format!("{} GPU", session.device_count()),
                reason: None,
            },
            None => ProviderStatus {
                id: "nvml".into(),
                label: "NVIDIA NVML".into(),
                status: "absent".into(),
                detail: "видеокарта NVIDIA или nvml.dll недоступны".into(),
                reason: self.nvml_error.clone(),
            },
        });

        // Battery: a desktop legitimately has none, which is UNSUPPORTED and not a
        // failure. A laptop that refuses to answer is a different matter.
        let battery = crate::battery::read();
        self.providers.push(match battery {
            crate::battery::BatteryRead::Present { .. } => ProviderStatus {
                id: "battery".into(),
                label: "Батарея и питание".into(),
                status: "available".into(),
                detail: "GetSystemPowerStatus".into(),
                reason: None,
            },
            crate::battery::BatteryRead::NoBattery => ProviderStatus {
                id: "battery".into(),
                label: "Батарея и питание".into(),
                status: "absent".into(),
                detail: "батарея не обнаружена (для настольной системы это норма)".into(),
                reason: None,
            },
            crate::battery::BatteryRead::Failed(reason) => ProviderStatus {
                id: "battery".into(),
                label: "Батарея и питание".into(),
                status: "error".into(),
                detail: "GetSystemPowerStatus не ответил".into(),
                reason: Some(reason),
            },
        });

        // Report, honestly, that board rails have no provider at all.
        self.providers.push(ProviderStatus {
            id: "superio".into(),
            label: "Напряжения платы и вентиляторы (Super I/O)".into(),
            status: "absent".into(),
            detail: "для +12V / +5V / +3.3V / 3VSB / VBAT и оборотов вентиляторов нужен доступ к Super I/O, \
                     который требует отдельного разрешённого низкоуровневого драйвера"
                .into(),
            reason: Some(
                "PowerLab не устанавливает драйверы и не выполняет запись в порты ввода-вывода; канал помечен как недоступный, а не измеренный"
                    .into(),
            ),
        });
        self.providers.push(ProviderStatus {
            id: "lhm".into(),
            label: "LibreHardwareMonitor".into(),
            status: "absent".into(),
            detail: "Protected sensor access disabled in baseline".into(),
            reason: Some(
                "Driver/blob provenance and read-only hardware policy are not cleared".into(),
            ),
        });
    }

    pub fn sources(&self) -> Sources {
        Sources {
            providers: self.providers.clone(),
            source_lines: self.source_lines.clone(),
        }
    }

    /// Drive this sampler into a specific failure, for the fault-injection gate.
    ///
    /// The provider status list is rebuilt so the `providers` message the host
    /// receives describes the injected state rather than the real one.
    pub fn force_fault(&mut self, fault: Fault) {
        match fault {
            Fault::EmiRegistration(reason) => {
                self.emi_failure = Some(reason);
                self.emi_counter = None;
            }
            Fault::EmiAbsent(reason) => {
                self.emi_absent = Some(reason);
                self.emi_counter = None;
                self.emi_failure = None;
            }
            Fault::Cpu(()) => {
                self.cpu_counter = None;
                self.cpu_error =
                    Some("внедрённый отказ: счётчик загрузки CPU не зарегистрирован".to_string());
            }
            Fault::Stall => {
                // The stall is implemented where the sample is taken, not here, so the
                // provider list still describes a healthy machine: the point of this
                // fault is to test the supervisor's heartbeat, not provider health.
                self.stall_on_sample = true;
            }
            Fault::Unknown(name) => {
                self.emi_failure = Some(format!(
                    "внедрённый неизвестный отказ '{name}': провайдер сообщает ошибку с сохранением причины"
                ));
                self.emi_counter = None;
            }
        }
        self.providers.clear();
        self.build_provider_status();
    }

    /// Collect one sample.
    pub fn sample(&mut self, index: u32) -> Sample {
        // The `stall` fault blocks here for ever, with no timeout of its own. It exists
        // solely so the acceptance run can prove that a sampler which never returns is
        // ended by the supervisor rather than waited on: no safe-Rust mechanism can
        // interrupt a blocking Windows call, so terminating the process is the only
        // answer, and this is the fixture that demonstrates it.
        if self.stall_on_sample {
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        let started = std::time::Instant::now();
        let timestamp_ms = now_ms();

        // Exactly one collection per sampling window. A single `PdhCollectQueryData`
        // updates every counter registered in the query, so the EMI domains and the CPU
        // counter describe the *same* interval. Collecting again just before the CPU read
        // (what the reviewed version did) shrank the CPU window to the microseconds
        // between two calls while the report still claimed a full configured interval.
        self.collect_error = match self.session.as_ref() {
            Some(session) => session.collect().err().map(|err| err.message()),
            None => None,
        };
        if self.collect_error.is_none() {
            if let Some(previous) = self.last_collect {
                self.window_ms = previous.elapsed().as_secs_f64() * 1000.0;
            }
            self.last_collect = Some(std::time::Instant::now());
        }

        let mut metrics = self.identity.clone();
        if ["all", "pdh"].contains(&self.selection.as_str()) {
            metrics.extend(self.emi_metrics());
            metrics.extend(self.cpu_metrics());
            // RAM usage: one query-only kernel32 call, no privileges, same window.
            metrics.extend(crate::memory::metrics());
        }
        if ["all", "nvml"].contains(&self.selection.as_str()) {
            metrics.extend(self.nvml_metrics());
        }
        if ["all", "battery"].contains(&self.selection.as_str()) {
            metrics.extend(crate::battery::metrics());
        }
        if let Some(facts) = self.facts.as_mut() {
            metrics.extend(facts.metrics(timestamp_ms));
        }

        // Every reading is stamped with the window it belongs to. A zero timestamp made a
        // reading impossible to place in time once it reached the report or the charts.
        for metric in &mut metrics {
            if self.facts.is_none() {
                metric.timestamp_ms = timestamp_ms;
            }
            if metric.sensor.is_none() {
                metric.sensor = Some(format!("{}:{}", metric.source, metric.id));
            }
            if metric.hardware.is_none() {
                metric.hardware = Some(if metric.id.starts_with("gpu.") {
                    format!(
                        "nvml/index/{}",
                        metric.id.split('.').nth(1).unwrap_or("unknown")
                    )
                } else if metric.group == Group::Cpu {
                    "windows/cpu/all".into()
                } else {
                    format!("windows/{}", metric.group.as_str())
                });
            }
        }

        Sample {
            index,
            timestamp_ms,
            window_ms: self.window_ms,
            elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            warmup: false,
            metrics,
        }
    }

    /// CPU package / IA / GT power from the Energy Meter.
    fn emi_metrics(&mut self) -> Vec<Metric> {
        let (id, label, unit) = ("cpu.package_power", "Мощность CPU (пакет)", "W");
        let source = "windows.emi/pdh";
        // The three RAPL domains this provider reports, each with the instance-name
        // fragment that identifies it inside the counter array.
        let domains: [(&str, &str, &str); 3] = [
            ("cpu.package_power", "Мощность CPU (пакет)", "pkg"),
            ("cpu.cores_power", "Мощность ядер CPU (IA)", "pp0"),
            ("cpu.igpu_power", "Мощность iGPU (GT)", "pp1"),
        ];

        // A real registration failure outranks any later success: reporting the
        // alias's values here would hide it.
        if let Some(failure) = self.emi_failure.clone() {
            let reason = format!("ошибка регистрации набора энергометра: {failure}");
            return vec![
                Metric::unavailable(
                    id,
                    label,
                    Group::Cpu,
                    unit,
                    MetricState::Error,
                    reason.clone(),
                    "windows.emi/pdh",
                ),
                Metric::unavailable(
                    "cpu.cores_power",
                    "Мощность ядер CPU (IA)",
                    Group::Cpu,
                    unit,
                    MetricState::Error,
                    reason.clone(),
                    "windows.emi/pdh",
                ),
                Metric::unavailable(
                    "cpu.igpu_power",
                    "Мощность iGPU (GT)",
                    Group::Cpu,
                    unit,
                    MetricState::Error,
                    reason,
                    "windows.emi/pdh",
                ),
            ];
        }
        let Some(counter) = self.emi_counter else {
            let reason = self
                .emi_absent
                .clone()
                .unwrap_or_else(|| "набор энергометра недоступен".to_string());
            return vec![
                Metric::unavailable(
                    id,
                    label,
                    Group::Cpu,
                    unit,
                    MetricState::NoData,
                    reason.clone(),
                    "windows.emi/pdh",
                ),
                Metric::unavailable(
                    "cpu.cores_power",
                    "Мощность ядер CPU (IA)",
                    Group::Cpu,
                    unit,
                    MetricState::NoData,
                    reason.clone(),
                    "windows.emi/pdh",
                ),
                Metric::unavailable(
                    "cpu.igpu_power",
                    "Мощность iGPU (GT)",
                    Group::Cpu,
                    unit,
                    MetricState::NoData,
                    reason,
                    "windows.emi/pdh",
                ),
            ];
        };

        // The formatted read carries the value; the raw read is the *evidence*. Both come
        // from the single collection above, so they describe one interval.
        let read = match pdh::formatted_array(counter) {
            Ok(read) => read,
            Err(err) => {
                return domains
                    .iter()
                    .map(|(id, label, _)| {
                        Metric::unavailable(
                            id,
                            label,
                            Group::Cpu,
                            unit,
                            MetricState::Error,
                            format!("ошибка чтения EMI: {}", err.message()),
                            source,
                        )
                    })
                    .collect();
            }
        };

        // A raw read that fails at the API level is not "no data": without raw evidence a
        // zero can never be confirmed, so the failure is reported as a failure of the zero
        // rather than as a healthy zero or as an absent source.
        let raw_outcome: Result<pdh::ArrayRead<pdh::RawValue>, String> =
            match (self.emi_raw_counter, self.session.as_ref()) {
                (Some(raw), Some(session)) if session.owns(&raw) => {
                    pdh::raw_array(raw).map_err(|err| err.message())
                }
                (Some(_), _) => {
                    Err("сырой счётчик EMI принадлежит другому запросу PDH".to_string())
                }
                (None, _) => Err(
                    "сырой счётчик EMI не зарегистрирован; подтвердить ноль невозможно".to_string(),
                ),
            };
        let (raw_values, raw_failures, raw_error): (
            Vec<(String, pdh::RawValue)>,
            Vec<pdh::ChannelFailure>,
            Option<String>,
        ) = match raw_outcome {
            Ok(read) => (
                read.items
                    .iter()
                    .map(|item| (item.channel.clone(), item.value))
                    .collect(),
                read.failures,
                None,
            ),
            Err(message) => (Vec::new(), Vec::new(), Some(message)),
        };

        // The real averaging window comes from PDH's own raw stamps: that is the interval
        // the counters actually averaged over, not the interval we asked for.
        if let Some((channel, value)) = raw_values
            .iter()
            .find(|(channel, _)| channel.to_ascii_lowercase().contains("pkg"))
            .map(|(channel, value)| (channel.clone(), *value))
        {
            let previous = self
                .previous_raw
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(&channel))
                .map(|(_, value)| *value);
            if let Some(window) = value.window_ms_from(previous) {
                if window > 0.0 {
                    self.window_ms = window;
                }
            }
        }

        let mut notes: Vec<String> = Vec::new();
        for failure in &raw_failures {
            notes.push(match &failure.channel {
                Some(channel) => format!(
                    "канал '{channel}' сообщил статус ошибки (PDH 0x{:08X}: {})",
                    failure.status,
                    pdh::PdhError::new("raw", failure.status).status_name()
                ),
                None => format!(
                    "элемент PDH #{} сообщил статус ошибки, но его имя недопустимо (PDH 0x{:08X})",
                    failure.index, failure.status
                ),
            });
        }
        if let Some(message) = &raw_error {
            notes.push(message.clone());
        }

        // A channel that is reported as missing and as failed at the same time must be
        // reported as failed. `formatted_array` publishes an entry only when its
        // `CStatus` is valid, so "no entry" by itself means either "the counter set does
        // not publish this instance" or "it published it with a bad status"; only the
        // failure list distinguishes those, and the raw array is the second, independent
        // witness. Reporting the absence as `NO_DATA` threw away a status PDH had
        // already returned, which is exactly what the mixed-domain case exposed.
        let error_metric = |id: &str, label: &str, reason: String| {
            Metric::unavailable(
                id,
                label,
                Group::Cpu,
                unit,
                MetricState::Error,
                reason,
                source,
            )
        };

        let mut out = Vec::new();
        for (id, label, needle) in domains {
            let matches = read
                .items
                .iter()
                .filter(|item| item.channel.to_ascii_lowercase().contains(needle))
                .count();
            if matches > 1 {
                out.push(error_metric(id, label, format!("multiple EMI {needle} instances ({matches}); per-socket attribution is not validated; no first-instance or sum guess")));
                continue;
            }
            let formatted = read
                .items
                .iter()
                .find(|item| item.channel.to_ascii_lowercase().contains(needle));
            let formatted_failure = read.failures.iter().find(|failure| {
                failure
                    .channel
                    .as_deref()
                    .map(|channel| channel.to_ascii_lowercase().contains(needle))
                    .unwrap_or(false)
            });
            let raw = raw_values
                .iter()
                .find(|(channel, _)| channel.to_ascii_lowercase().contains(needle))
                .map(|(_, value)| *value);
            let raw_failure = raw_failures.iter().find(|failure| {
                failure
                    .channel
                    .as_deref()
                    .map(|channel| channel.to_ascii_lowercase().contains(needle))
                    .unwrap_or(false)
            });
            let previous = self
                .previous_raw
                .iter()
                .find(|(channel, _)| channel.to_ascii_lowercase().contains(needle))
                .map(|(_, value)| *value);

            let mut metric = match formatted {
                Some(item) if item.value > 0.0 => {
                    // EMI publishes milliwatts for this counter, so the conversion is a
                    // single unconditional division — never a magnitude heuristic.
                    let mut metric =
                        Metric::measured(id, label, Group::Cpu, unit, item.value / 1000.0, source);
                    metric.raw_value = Some(item.value);
                    metric.raw_unit = Some("mW".into());
                    metric.hardware = Some(format!("windows/emi/{}", item.channel));
                    metric.sensor = Some(item.channel.clone());
                    metric.confidence = Confidence::High;
                    if let Some(value) = raw {
                        metric.notes.push(format!(
                            "сырой счётчик {}: first={} second={} multiCount={}",
                            item.channel, value.first, value.second, value.multi_count
                        ));
                    }
                    metric
                }
                Some(item) if item.value == 0.0 => {
                    // The formatted value is exactly zero. A zero is a measurement only
                    // when the raw counter proves the channel is alive; otherwise it is
                    // either an unaccounted domain or an unverifiable reading, and it is
                    // never silently presented as 0 W.
                    let alive =
                        raw.map(|value| value.ever_accumulated() || value.advanced_from(previous));
                    match (raw_error.as_ref(), raw_failure, raw, alive) {
                        (Some(message), _, _, _) => Metric::unavailable(
                            id,
                            label,
                            Group::Cpu,
                            unit,
                            MetricState::Error,
                            format!("ноль не подтверждён: {message}"),
                            source,
                        ),
                        (None, Some(failure), _, _) => Metric::unavailable(
                            id,
                            label,
                            Group::Cpu,
                            unit,
                            MetricState::Error,
                            format!(
                                "ноль не подтверждён: канал '{}' вернул статус ошибки (PDH 0x{:08X}: {})",
                                failure.channel.clone().unwrap_or_else(|| item.channel.clone()),
                                failure.status,
                                pdh::PdhError::new("raw", failure.status).status_name()
                            ),
                            source,
                        ),
                        (None, None, Some(_), Some(false)) => Metric::unavailable(
                            id,
                            label,
                            Group::Cpu,
                            unit,
                            MetricState::NoData,
                            format!(
                                "домен не учитывается на этой платформе: сырой счётчик {} ни разу не накапливал энергию",
                                item.channel
                            ),
                            source,
                        ),
                        (None, None, Some(_), _) => {
                            let mut metric = Metric::measured(
                                id,
                                label,
                                Group::Cpu,
                                unit,
                                item.value / 1000.0,
                                source,
                            );
                            metric.sensor = Some(item.channel.clone());
                            metric.confidence = Confidence::Medium;
                            metric.notes.push(format!(
                                "подтверждённый ноль: сырой счётчик {} живой, а накопленная за интервал дельта равна нулю",
                                item.channel
                            ));
                            metric
                        }
                        (None, None, None, _) => Metric::unavailable(
                            id,
                            label,
                            Group::Cpu,
                            unit,
                            MetricState::Error,
                            format!("ноль не подтверждён: сырых данных канала {needle} нет"),
                            source,
                        ),
                    }
                }
                Some(item) => {
                    // A negative power is not a small power. The counter either
                    // underflowed or reported an inverse sign, so the number carries no
                    // usable magnitude: taking its absolute value would turn a broken
                    // reading into a plausible one, and clamping it to zero would present
                    // a failure as a measured zero. Neither is evidence, so the channel
                    // fails carrying the reading it actually gave.
                    error_metric(
                        id,
                        label,
                        format!(
                            "мощность не может быть отрицательной: канал {} вернул {} мВт; показание не подтверждено",
                            item.channel, item.value
                        ),
                    )
                }
                None => {
                    // No formatted entry. Which of the remaining sources has something to
                    // say about *this* channel decides the report: an API-level raw
                    // failure outranks a per-channel status, and any raw evidence outranks
                    // the bare "not published" wording below.
                    if let Some(message) = raw_error.as_ref() {
                        error_metric(
                            id,
                            label,
                            format!("сырое подтверждение канала {needle} недоступно: {message}"),
                        )
                    } else if let Some(failure) = raw_failure {
                        // A known raw status for this channel is evidence, and evidence
                        // outranks the absence of a formatted value: the counter set did
                        // publish the instance, it just refused to give a usable number.
                        // Reporting the absence here would discard the status PDH
                        // returned — the mixed PKG/PP0/PP1 case that exposed this.
                        error_metric(
                            id,
                            label,
                            format!(
                                "канал '{}' вернул статус ошибки (PDH 0x{:08X}: {})",
                                failure
                                    .channel
                                    .clone()
                                    .unwrap_or_else(|| needle.to_string()),
                                failure.status,
                                raw_failure_status(failure).status_name()
                            ),
                        )
                    } else if let Some(failure) = formatted_failure {
                        error_metric(
                            id,
                            label,
                            format!(
                                "канал '{}' вернул статус ошибки (PDH 0x{:08X}: {})",
                                failure
                                    .channel
                                    .clone()
                                    .unwrap_or_else(|| needle.to_string()),
                                failure.status,
                                pdh::PdhError::new("formatted", failure.status).status_name()
                            ),
                        )
                    } else {
                        // Neither array published this instance and neither reported a
                        // status for it: the counter set genuinely does not carry it.
                        Metric::unavailable(
                            id,
                            label,
                            Group::Cpu,
                            unit,
                            MetricState::NoData,
                            format!("канал {needle} не опубликован набором энергометра"),
                            source,
                        )
                    }
                }
            };
            metric.notes.extend(notes.iter().cloned());
            out.push(metric);
        }

        self.previous_raw = raw_values;
        out
    }

    fn read_cpu_counter(&self, counter: Option<pdh::Counter>) -> Result<f64, String> {
        if let Some(error) = &self.collect_error {
            return Err(format!("ошибка сбора PDH: {error}"));
        }
        let counter = counter
            .ok_or_else(|| format!("счётчик недоступен: {}", self.cpu_extra_errors.join("; ")))?;
        if !self
            .session
            .as_ref()
            .is_some_and(|session| session.owns(&counter))
        {
            return Err("счётчик принадлежит другому запросу PDH".into());
        }
        pdh::formatted_single_uncapped(counter).map_err(|err| err.message())
    }

    fn read_cpu_array(&self, counter: Option<pdh::Counter>) -> Result<pdh::ArrayRead<f64>, String> {
        if let Some(error) = &self.collect_error {
            return Err(format!("ошибка сбора PDH: {error}"));
        }
        let counter = counter.ok_or_else(|| {
            format!(
                "частотный счётчик недоступен: {}",
                self.cpu_extra_errors.join("; ")
            )
        })?;
        if !self
            .session
            .as_ref()
            .is_some_and(|session| session.owns(&counter))
        {
            return Err("чужой запрос PDH".into());
        }
        pdh::formatted_array_uncapped(counter).map_err(|error| error.message())
    }

    fn cpu_metrics(&mut self) -> Vec<Metric> {
        let mut out = Vec::new();
        // The source names the counter that was actually registered, so a fallback to the
        // classic Time counter is visible in the report instead of being mislabelled as
        // Utility.
        let source = self
            .cpu_counter_path
            .clone()
            .unwrap_or_else(|| "windows.pdh (счётчик не зарегистрирован)".to_string());
        out.push(match self.cpu_counter {
            Some(counter) => {
                let owned = self
                    .session
                    .as_ref()
                    .map(|session| session.owns(&counter))
                    .unwrap_or(false);
                if !owned {
                    Metric::unavailable(
                        "cpu.load",
                        "Загрузка CPU (занятость)",
                        Group::Cpu,
                        "%",
                        MetricState::Error,
                        "счётчик загрузки CPU принадлежит другому запросу PDH",
                        &source,
                    )
                } else if let Some(error) = self.collect_error.clone() {
                    // A failed collection invalidates every counter of the query: the
                    // previous number is stale, and reporting it as OK is the defect the
                    // independent review reproduced.
                    Metric::unavailable(
                        "cpu.load",
                        "Загрузка CPU (занятость)",
                        Group::Cpu,
                        "%",
                        MetricState::Error,
                        format!("ошибка сбора PDH: {error}"),
                        &source,
                    )
                } else {
                    match pdh::formatted_single(counter) {
                        Ok(percent) if percent.is_finite() => {
                            let clamped = percent.clamp(0.0, 100.0);
                            let mut metric = Metric::measured(
                                "cpu.load",
                                "Загрузка CPU (занятость)",
                                Group::Cpu,
                                "%",
                                clamped,
                                &source,
                            );
                            metric.confidence = Confidence::High;
                            metric.notes.push(format!("Доля занятого процессорного времени за {:.0} мс; _Total уже нормирован. Utility показан отдельно. Совпадение с диспетчером задач зависит от версии Windows и окна обновления.", self.window_ms));
                            if (clamped - percent).abs() > f64::EPSILON {
                                metric.state = MetricState::Suspect;
                                metric.reason =
                                    Some(format!("значение {percent:.1}% вне диапазона 0..100"));
                            }
                            metric
                        }
                        Ok(_) => Metric::unavailable(
                            "cpu.load",
                            "Загрузка CPU (занятость)",
                            Group::Cpu,
                            "%",
                            MetricState::Suspect,
                            "счётчик вернул не числовое значение",
                            &source,
                        ),
                        Err(err) => pdh::metric_from_error(
                            "cpu.load",
                            "Загрузка CPU (занятость)",
                            Group::Cpu,
                            "%",
                            &source,
                            &err,
                        ),
                    }
                }
            }

            None => Metric::unavailable(
                "cpu.load",
                "Загрузка CPU (занятость)",
                Group::Cpu,
                "%",
                MetricState::Error,
                self.cpu_error
                    .clone()
                    .unwrap_or_else(|| "счётчик загрузки CPU не зарегистрирован".to_string()),
                &source,
            ),
        });

        let utility = self.read_cpu_counter(self.cpu_utility);
        out.push(cpu_quantity(
            "cpu.utility",
            "CPU Utility (работа / номинал)",
            "%",
            utility,
            false,
        ));
        let mut inputs = Vec::new();
        let clock = self.read_cpu_array(self.cpu_frequency).and_then(|base| {
            self.read_cpu_array(self.cpu_performance)
                .and_then(|performance| {
                    inputs.extend(
                        base.items
                            .iter()
                            .map(|v| format!("raw reference {} = {} MHz", v.channel, v.value)),
                    );
                    inputs.extend(
                        performance
                            .items
                            .iter()
                            .map(|v| format!("raw performance {} = {} %", v.channel, v.value)),
                    );
                    mean_dynamic_clock(base, performance)
                })
        });
        let mut clock_metric = cpu_quantity(
            "cpu.clock.current",
            "Частота CPU (динамическая, средняя)",
            "MHz",
            clock,
            true,
        );
        clock_metric.raw_value = None;
        clock_metric.raw_unit = None;
        clock_metric.notes.extend(inputs);
        out.push(clock_metric);

        // No trusted temperature/throttle provider is integrated in this build. They are
        // UNSUPPORTED with the reason, never a zero and never an estimate.
        out.push(Metric::unavailable(
            "cpu.temperature",
            "Температура CPU",
            Group::Cpu,
            "°C",
            MetricState::Unsupported,
            "чтение температуры CPU требует доступа к MSR (отдельный разрешённый драйвер); \
             без него значение не измеряется, а не подставляется",
            "none",
        ));
        out.push(Metric::unavailable(
            "cpu.throttle.thermal",
            "Термотроттлинг CPU",
            Group::Cpu,
            "",
            MetricState::Unsupported,
            "признак термотроттлинга требует MSR-доступа; без него канал не проверен",
            "none",
        ));
        out.push(Metric::unavailable(
            "cpu.throttle.power",
            "Ограничение по мощности (PL/PPT)",
            Group::Cpu,
            "",
            MetricState::Unsupported,
            "лимиты PL/PPT/TDC/EDC не публикуются Windows без вендорского доступа к MSR",
            "none",
        ));
        out
    }

    fn nvml_metrics(&mut self) -> Vec<Metric> {
        match self.nvml.as_ref() {
            Some(session) => session.metrics(),
            None => vec![Metric::unavailable(
                "gpu.0.temperature",
                "Температура GPU",
                Group::Gpu,
                "°C",
                MetricState::Unsupported,
                self.nvml_error
                    .clone()
                    .unwrap_or_else(|| "NVML недоступен".to_string()),
                "vendor.nvidia/nvml",
            )],
        }
    }
}

fn mean_dynamic_clock(
    base: pdh::ArrayRead<f64>,
    performance: pdh::ArrayRead<f64>,
) -> Result<f64, String> {
    // Fail closed rather than silently average only the surviving cores.
    if !base.failures.is_empty() || !performance.failures.is_empty() {
        return Err(format!(
            "ошибка частотного канала PDH: {:?}; {:?}",
            base.failures, performance.failures
        ));
    }
    fn cores(read: pdh::ArrayRead<f64>) -> Result<std::collections::BTreeMap<String, f64>, String> {
        let mut map = std::collections::BTreeMap::new();
        for item in read.items {
            if item.channel == "_Total" || item.channel.ends_with(",_Total") {
                continue;
            }
            let valid_name = item
                .channel
                .split_once(',')
                .is_some_and(|(g, n)| g.parse::<u16>().is_ok() && n.parse::<u16>().is_ok());
            if !valid_name || map.insert(item.channel, item.value).is_some() {
                return Err("неверный/повторный идентификатор логического CPU".into());
            }
        }
        Ok(map)
    }
    let base = cores(base)?;
    let performance = cores(performance)?;
    if base.is_empty() || base.keys().ne(performance.keys()) {
        return Err("неполный набор частотных каналов CPU".into());
    }
    let sum = base.iter().try_fold(0.0, |sum, (id, b)| {
        dynamic_clock(*b, performance[id]).map(|v| sum + v)
    })?;
    Ok(sum / base.len() as f64)
}

fn dynamic_clock(base: f64, performance: f64) -> Result<f64, String> {
    if !base.is_finite() || base <= 0.0 || !performance.is_finite() || performance <= 0.0 {
        return Err("PDH не сообщил положительную базовую частоту и производительность".into());
    }
    let mhz = base * performance / 100.0;
    if !mhz.is_finite() || mhz > 20_000.0 {
        return Err("недостоверная динамическая частота PDH".into());
    }
    Ok(mhz)
}

fn cpu_quantity(
    id: &str,
    label: &str,
    unit: &str,
    result: Result<f64, String>,
    clock: bool,
) -> Metric {
    let source = if clock {
        "PDH: mean per logical CPU (Processor Information(*)/Processor Frequency * % Processor Performance / 100)"
    } else {
        "PDH: Processor Information(_Total)/% Processor Utility (NOCAP100)"
    };
    match result {
        Ok(value) if value.is_finite() && value >= 0.0 => {
            let mut metric = Metric::measured(id, label, Group::Cpu, unit, value, source);
            metric.confidence = Confidence::Medium;
            if clock {
                metric.kind = ValueKind::Derived;
                metric.notes.push("Расчётная средняя за окно PDH, учитывает Turbo; не мгновенная частота каждого ядра. Каждый логический CPU рассчитывается отдельно, затем берётся арифметическое среднее; это не частота самого быстрого ядра. Номинальная частота реестра не используется.".into());
            } else {
                metric.notes.push("Объём работы относительно номинальной производительности; может превышать 100%. Не доля занятого времени и не замена CPU Load.".into());
            }
            metric
        }
        Ok(_) => Metric::unavailable(
            id,
            label,
            Group::Cpu,
            unit,
            MetricState::Suspect,
            "недостоверное значение PDH",
            source,
        ),
        Err(reason) => Metric::unavailable(
            id,
            label,
            Group::Cpu,
            unit,
            MetricState::Error,
            reason,
            source,
        ),
    }
}

impl Drop for HardwareSampler {
    fn drop(&mut self) {
        // Drop the counters before the session so the native query is still valid
        // when the handles go away, and so a failure to release is visible here.
        self.emi_counter = None;
        self.cpu_counter = None;
        self.previous_raw.clear();
        if let Some(session) = self.session.take() {
            drop(session);
        }
        if let Some(nvml) = self.nvml.take() {
            drop(nvml);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_every_provider_never_panics_and_reports_status() {
        // This runs on a real machine, so it asserts invariants rather than values:
        // the sampler must open without panicking, must describe every provider, and
        // must never report a value for a metric it marked as having none.
        let sampler = HardwareSampler::open(Duration::from_millis(1));
        let sources = sampler.sources();
        assert!(
            sources.providers.iter().any(|p| p.id == "emi"),
            "the EMI provider must always be described"
        );
        assert!(
            sources.providers.iter().any(|p| p.id == "superio"),
            "the Super I/O provider must be described, even when absent"
        );
        for provider in &sources.providers {
            assert!(
                ["available", "partial", "absent", "error"].contains(&provider.status.as_str()),
                "unknown provider status {}",
                provider.status
            );
            // Every provider must say what it contributes. A provider that is simply
            // not applicable to this machine (a desktop with no battery, a GPU that is
            // not NVIDIA) still says so in `detail` and need not carry a failure
            // reason; an actual problem must.
            assert!(
                !provider.detail.is_empty(),
                "provider {} must describe itself",
                provider.id
            );
            if provider.status == "error" {
                assert!(
                    provider.reason.is_some(),
                    "a provider in error must explain itself: {}",
                    provider.id
                );
            }
            if matches!(provider.status.as_str(), "absent" | "partial") {
                assert!(
                    provider.reason.is_some() || !provider.detail.is_empty(),
                    "an unavailable provider must say why: {}",
                    provider.id
                );
            }
        }
    }

    #[test]
    fn a_sample_never_has_a_value_without_a_value_state() {
        let mut sampler = HardwareSampler::open(Duration::from_millis(1));
        let sample = sampler.sample(1);
        assert!(!sample.metrics.is_empty());
        for metric in &sample.metrics {
            assert!(!metric.id.is_empty(), "every metric is identified");
            assert!(!metric.label.is_empty(), "every metric has a label");
            assert!(!metric.source.is_empty(), "every metric names its provider");
            if metric.state.has_value() {
                assert!(
                    metric.value.is_some(),
                    "{} claims a value but carries none",
                    metric.id
                );
            } else {
                assert!(
                    metric.value.is_none(),
                    "{} has no value but carries one",
                    metric.id
                );
            }
            // The same rule the wire decoder enforces, asserted at the source.
            if !metric.state.has_value()
                && metric.value.is_none()
                && metric.state != MetricState::Unsupported
            {
                assert!(
                    metric.reason.is_some(),
                    "{} is not OK/UNSUPPORTED and must explain itself",
                    metric.id
                );
            }
        }
    }

    #[test]
    fn every_other_provider_status_round_trips() {
        let sampler = HardwareSampler::open(Duration::from_millis(1));
        let sources = sampler.sources();
        assert!(!sources.source_lines.is_empty());
        for line in &sources.source_lines {
            assert!(!line.contains('\n'), "a source line must be one line");
        }
    }
}

#[cfg(test)]
mod cpu_telemetry_tests {
    use super::*;
    #[test]
    fn turbo_is_not_capped() {
        assert_eq!(dynamic_clock(3600.0, 150.0).unwrap(), 5400.0);
    }
    #[test]
    fn power_saving_is_dynamic() {
        assert_eq!(dynamic_clock(3600.0, 25.0).unwrap(), 900.0);
    }
    #[test]
    fn no_nominal_fallback() {
        for (b, p) in [
            (0.0, 100.0),
            (3600.0, 0.0),
            (f64::NAN, 100.0),
            (3600.0, f64::INFINITY),
            (-1.0, 100.0),
        ] {
            assert!(dynamic_clock(b, p).is_err());
        }
    }
    #[test]
    fn utility_above_100_is_valid() {
        let m = cpu_quantity("cpu.utility", "utility", "%", Ok(150.0), false);
        assert_eq!(m.value, Some(150.0));
        assert_eq!(m.state, MetricState::Ok);
    }
    #[test]
    fn failed_clock_is_not_nominal_or_zero() {
        let m = cpu_quantity(
            "cpu.clock.current",
            "clock",
            "MHz",
            Err("PDH failed".into()),
            true,
        );
        assert_eq!(m.state, MetricState::Error);
        assert_eq!(m.value, None);
    }
    #[test]
    fn clock_is_derived() {
        assert_eq!(
            cpu_quantity("clock", "clock", "MHz", Ok(4500.0), true).kind,
            ValueKind::Derived
        );
    }
}

#[cfg(test)]
mod hybrid_clock_tests {
    use super::*;
    fn data(items: &[(&str, f64)]) -> pdh::ArrayRead<f64> {
        pdh::ArrayRead {
            items: items
                .iter()
                .map(|(id, v)| pdh::Item {
                    channel: id.to_string(),
                    value: *v,
                })
                .collect(),
            failures: vec![],
        }
    }
    #[test]
    fn hybrid_mean_is_mean_of_products() {
        assert_eq!(
            mean_dynamic_clock(
                data(&[("0,0", 4000.0), ("0,1", 2000.0), ("_Total", 3000.0)]),
                data(&[("0,0", 150.0), ("0,1", 50.0), ("_Total", 100.0)])
            )
            .unwrap(),
            3500.0
        );
    }
    #[test]
    fn mismatched_core_sets_fail() {
        assert!(mean_dynamic_clock(data(&[("0,0", 4000.0)]), data(&[("0,1", 100.0)])).is_err());
    }
    #[test]
    fn duplicate_or_empty_cores_fail() {
        assert!(mean_dynamic_clock(data(&[]), data(&[])).is_err());
        assert!(mean_dynamic_clock(
            data(&[("0,0", 4000.0), ("0,0", 4000.0)]),
            data(&[("0,0", 100.0)])
        )
        .is_err());
    }
    #[test]
    fn channel_error_is_not_partial_mean() {
        let mut perf = data(&[("0,0", 100.0)]);
        perf.failures.push(pdh::ChannelFailure {
            channel: Some("0,1".into()),
            status: 0xC0000BBA,
            index: 1,
        });
        assert!(mean_dynamic_clock(data(&[("0,0", 4000.0)]), perf).is_err());
    }
}
