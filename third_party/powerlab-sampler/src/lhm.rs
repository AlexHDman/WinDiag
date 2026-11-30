//! Own one optional LHM helper independently of the other provider processes.
use powerlab_core::ipc::{self, Group, Metric, MetricState, Sample, SamplerMessage};
use std::{
    collections::VecDeque,
    io::{BufRead, BufReader, Read, Write},
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const RECOVERY_DELAYS: [Duration; 2] = [Duration::from_secs(6), Duration::from_secs(15)];
const STDERR_LIMIT: usize = 4096;

#[derive(Default)]
struct Inbox {
    sample: Option<Sample>,
    stage: Option<String>,
    fault: Option<String>,
}

impl Inbox {
    fn accept(&mut self, result: Result<Sample, String>) {
        match result {
            Ok(sample) if sample.index == 0 => {
                for metric in sample.metrics.iter().filter(|m| m.id == "lhm.discovery") {
                    if let Some(detail) = &metric.reason {
                        if metric.state == MetricState::Error {
                            self.fault = Some(detail.clone());
                        } else {
                            self.stage = Some(detail.clone());
                        }
                    }
                }
            }
            Ok(sample) => self.sample = Some(sample),
            Err(error) => {
                if let Some(previous) = &mut self.fault {
                    previous.push_str("; ");
                    previous.push_str(&error);
                } else {
                    self.fault = Some(error);
                }
            }
        }
    }
}

pub struct Helper {
    child: Option<Child>,
    inbox: Arc<Mutex<Inbox>>,
    stderr: Arc<Mutex<VecDeque<u8>>>,
    readers: Vec<thread::JoinHandle<()>>,
    interval: Duration,
    latest: Vec<Metric>,
    launched: Instant,
    received: Instant,
    stage: String,
    ready: bool,
    failed: Option<String>,
    last_incident: Option<String>,
    retry: usize,
    next_launch: Option<Instant>,
    stopped_for_refresh: bool,
    closing: bool,
}

impl Helper {
    pub fn start(interval: Duration) -> Self {
        let mut helper = Self {
            child: None,
            inbox: Arc::default(),
            stderr: Arc::default(),
            readers: Vec::new(),
            interval,
            latest: Vec::new(),
            launched: Instant::now(),
            received: Instant::now(),
            stage: String::new(),
            ready: false,
            failed: None,
            last_incident: None,
            retry: 0,
            next_launch: None,
            stopped_for_refresh: false,
            closing: false,
        };
        helper.launch_or_report();
        helper
    }

    fn launch_or_report(&mut self) {
        debug_assert!(self.child.is_none());
        self.inbox = Arc::default();
        self.stderr = Arc::default();
        self.launched = Instant::now();
        self.received = self.launched;
        self.ready = false;
        self.stage = "spawn".into();
        self.failed = None;
        self.next_launch = None;
        self.stopped_for_refresh = false;
        if let Err(error) = self.launch() {
            self.fail(format!("STARTUP_FAILED: {error}"));
        }
    }

    fn launch(&mut self) -> Result<(), String> {
        let exe = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .with_file_name("hardware-helper")
            .join("powerlab-hardware-helper.exe");
        if !exe.is_file() {
            return Err("Optional hardware helper is missing".into());
        }

        let mut command = Command::new(exe);
        command
            .env(
                "POWERLAB_HELPER_INTERVAL_MS",
                self.interval.as_millis().to_string(),
            )
            .creation_flags(0x01000008)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let spawned = command.spawn();
        let child = match spawned {
            Err(e) if e.raw_os_error() == Some(5) => {
                // A job that forbids breakaway can safely run only the limited helper.
                command
                    .env("POWERLAB_HARDWARE_MODE", "restricted")
                    .creation_flags(0x00000008)
                    .spawn()
            }
            other => other,
        }
        .map_err(|e| e.to_string())?;
        self.child = Some(child);
        let child = self.child.as_mut().unwrap();
        let stdout = child.stdout.take().ok_or("Helper stdout missing")?;
        let mut stderr = child.stderr.take().ok_or("Helper stderr missing")?;
        let inbox = Arc::clone(&self.inbox);
        let stdout_reader = thread::Builder::new()
            .name("lhm-ipc".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let result = read_frame(&mut reader);
                    let failed = result.is_err();
                    if let Ok(mut state) = inbox.lock() {
                        state.accept(result);
                    }
                    if failed {
                        break;
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        self.readers.push(stdout_reader);
        let tail = Arc::clone(&self.stderr);
        let stderr_reader = thread::Builder::new()
            .name("lhm-stderr".into())
            .spawn(move || {
                let mut buffer = [0; 512];
                while let Ok(read) = stderr.read(&mut buffer) {
                    if read == 0 {
                        break;
                    }
                    if let Ok(mut tail) = tail.lock() {
                        tail.extend(&buffer[..read]);
                        while tail.len() > STDERR_LIMIT {
                            tail.pop_front();
                        }
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        self.readers.push(stderr_reader);
        child
            .stdin
            .as_mut()
            .ok_or("Helper stdin missing")?
            .write_all(b"start\n")
            .map_err(|e| e.to_string())
    }

    fn close_stdin(&mut self) {
        if let Some(child) = &mut self.child {
            child.stdin.take();
        }
    }

    pub fn refresh(&mut self) {
        if self.closing {
            return;
        }
        self.retry = 0;
        self.stopped_for_refresh = true;
        self.next_launch = Some(Instant::now());
        self.close_stdin();
    }

    fn schedule_retry(&mut self) {
        if !self.closing && self.next_launch.is_none() {
            if let Some(delay) = RECOVERY_DELAYS.get(self.retry) {
                self.retry += 1;
                self.next_launch = Some(Instant::now() + *delay);
            }
        }
    }

    fn fail(&mut self, reason: String) {
        if self.failed.is_none() {
            self.failed = Some(reason);
            self.schedule_retry();
        }
        self.close_stdin();
    }

    fn drain(&mut self) {
        let Ok(mut state) = self.inbox.try_lock() else {
            return;
        };
        let inbox = std::mem::take(&mut *state);
        drop(state);
        if let Some(stage) = inbox.stage {
            self.stage = stage;
        }
        if let Some(sample) = inbox.sample {
            self.stage = "sampling".into();
            self.ready = true;
            self.latest = sample.metrics;
            self.received = Instant::now();
        }
        if let Some(error) = inbox.fault {
            if !self.closing && !self.stopped_for_refresh {
                let kind = if self.ready {
                    "BROKEN_IPC"
                } else {
                    "STARTUP_FAILED"
                };
                self.fail(format!("{kind}: {error}"));
            }
        }
    }

    fn stderr_tail(&self) -> String {
        let mut tail = self.stderr.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8_lossy(tail.make_contiguous())
            .trim()
            .to_owned()
    }

    fn reap(&mut self) -> bool {
        let Some(child) = &mut self.child else {
            return true;
        };
        let status = match child.try_wait() {
            Ok(Some(status)) => status,
            Ok(None) => return false,
            Err(error) => {
                self.failed
                    .get_or_insert_with(|| format!("EXIT_UNCONFIRMED: {error}"));
                return false;
            }
        };
        self.child.take();
        let deadline = Instant::now() + Duration::from_millis(100);
        for reader in self.readers.drain(..) {
            while !reader.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
            if reader.is_finished() {
                let _ = reader.join();
            }
        }
        self.drain();
        let stderr = self.stderr_tail();
        if !self.closing && !self.stopped_for_refresh {
            let kind = if self.ready {
                "HELPER_EXITED"
            } else {
                "STARTUP_FAILED"
            };
            let old = self.failed.take().unwrap_or_default();
            self.failed = Some(format!(
                "{kind}: {}; exit=0x{:08X}; previous={}; stderr={}",
                status,
                status.code().unwrap_or_default() as u32,
                if old.is_empty() { "none" } else { &old },
                if stderr.is_empty() {
                    "none captured"
                } else {
                    &stderr
                },
            ));
            self.last_incident = self
                .failed
                .as_ref()
                .map(|reason| format!("{reason}; last_stage={}", self.stage));
            self.schedule_retry();
        }
        !self.closing
            || (status.success()
                && !stderr.contains("cleanup:")
                && !stderr.contains("lease retained"))
    }

    pub fn metrics(&mut self, now: u64) -> Vec<Metric> {
        self.drain();
        self.reap();
        if self.child.is_none()
            && self
                .next_launch
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.launch_or_report();
        }
        let recovering = self.stopped_for_refresh || self.next_launch.is_some();
        if !recovering && self.failed.is_none() {
            if self.ready && self.latest.iter().any(transient_dependency) {
                self.fail(
                    "DEPENDENCY_UNKNOWN: PawnIO device not open and service query unverified"
                        .into(),
                );
            } else if self.child.is_some()
                && ((!self.ready && self.launched.elapsed() > Duration::from_secs(45))
                    || (self.ready && self.received.elapsed() > self.interval.saturating_mul(3)))
            {
                self.fail("HELPER_TIMEOUT: no hardware frame within its response budget; cooperative stop requested".into());
            }
        }

        let status_error = self.failed.as_deref();
        let restarting = self.stopped_for_refresh || self.next_launch.is_some();
        let initializing = !self.ready || restarting;
        let need_status = status_error.is_some() || initializing;
        let mut rows = self.latest.clone();
        let stale_after_ms = self.interval.as_millis().saturating_mul(3) as u64;
        for row in &mut rows {
            let stale = row.unit != ""
                && (row.timestamp_ms == 0
                    || now < row.timestamp_ms
                    || now.saturating_sub(row.timestamp_ms) > stale_after_ms);
            if status_error.is_some() || initializing || stale {
                row.value = None;
                row.state = if status_error.is_some() {
                    MetricState::Error
                } else {
                    MetricState::NoData
                };
                row.reason = Some(
                    status_error
                        .unwrap_or(if stale {
                            "STALE: source timestamp retained"
                        } else {
                            "INITIALIZING: hardware rediscovery pending"
                        })
                        .to_owned(),
                );
            }
        }
        if need_status {
            let mut status = Metric::unavailable(
                "lhm.discovery",
                "Hardware monitor",
                Group::System,
                "",
                if status_error.is_some() {
                    MetricState::Error
                } else {
                    MetricState::NoData
                },
                &format!(
                    "{}; last_stage={}; retry={}/{}; waiting_for_previous_exit={}",
                    status_error.unwrap_or("INITIALIZING: waiting for hardware helper"),
                    self.stage,
                    self.retry,
                    RECOVERY_DELAYS.len(),
                    restarting && self.child.is_some()
                ),
                "EXPC helper IPC",
            );
            status.timestamp_ms = now;
            rows.push(status);
        }
        if let Some(reason) = &self.last_incident {
            let mut history = Metric::unavailable(
                "lhm.previous_exit",
                "Previous hardware helper exit",
                Group::System,
                "",
                MetricState::NoData,
                reason,
                "EXPC helper IPC",
            );
            history.timestamp_ms = now;
            rows.push(history);
        }
        rows
    }

    pub fn begin_close(&mut self) {
        self.closing = true;
        self.close_stdin();
    }

    pub fn finish_close(&mut self, grace: Duration) -> Result<(), String> {
        self.begin_close();
        let until = Instant::now() + grace;
        loop {
            if self.reap() {
                return Ok(());
            }
            if self.child.is_none() || Instant::now() >= until {
                return Err(format!(
                    "LHM cleanup unconfirmed; last_stage={}; stderr={}",
                    self.stage,
                    self.stderr_tail()
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn transient_dependency(metric: &Metric) -> bool {
    if metric.id != "lhm.access" {
        return false;
    }
    let Some(json) = metric
        .notes
        .iter()
        .find_map(|n| n.strip_prefix("pawnio="))
        .and_then(|text| powerlab_core::json::Json::parse(text).ok())
    else {
        return false;
    };
    json.get("state").and_then(|state| state.as_str()) == Some("INITIALIZATION_ERROR")
        && json.get("service_state").and_then(|state| state.as_str()) == Some("UNKNOWN")
        && matches!(
            json.get("open_win32").and_then(|code| code.as_int()),
            Some(2 | 3)
        )
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.close_stdin();
        // Do not kill a protected register transaction. The helper keeps its
        // global mutex and boot lease until cooperative cleanup has completed.
    }
}

fn read_frame(reader: &mut impl BufRead) -> Result<Sample, String> {
    let mut bytes = Vec::new();
    let n = reader
        .take(ipc::MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("helper stdout reached EOF".into());
    }
    if n > ipc::MAX_LINE_BYTES || bytes.last() != Some(&b'\n') {
        return Err("LHM frame exceeds bound or is truncated".into());
    }
    let line = std::str::from_utf8(&bytes).map_err(|_| "LHM invalid UTF-8")?;
    let SamplerMessage::Sample { sample, .. } =
        ipc::decode_sampler(line).map_err(|e| e.to_string())?
    else {
        return Err("Unexpected helper message".into());
    };
    validate(&sample)?;
    Ok(sample)
}

fn validate(sample: &Sample) -> Result<(), String> {
    if sample.metrics.len() > 512 {
        return Err("Too many LHM metrics".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    for m in &sample.metrics {
        if !m.id.starts_with("lhm")
            || !ids.insert(&m.id)
            || m.timestamp_ms == 0
            || !m.is_consistent()
        {
            return Err("Invalid LHM metric identity/timestamp/state".into());
        }
        if m.value.is_some()
            && (m.hardware.as_deref().is_none_or(str::is_empty)
                || m.sensor.as_deref().is_none_or(str::is_empty))
        {
            return Err("LHM measured value has no hardware/sensor provenance".into());
        }
        if m.id.len() > 1024 || m.label.len() > 512 || m.source.len() > 2048 || m.notes.len() > 128
        {
            return Err("LHM field exceeds bound".into());
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_frame_is_error() {
        assert!(read_frame(&mut &b"not json\n"[..]).is_err());
    }
    #[test]
    fn oversized_frame_is_error() {
        assert!(read_frame(&mut &vec![b'a'; ipc::MAX_LINE_BYTES + 1][..]).is_err());
    }
    #[test]
    fn truncated_frame_is_error() {
        assert!(read_frame(&mut &b"{}"[..]).is_err());
    }
    #[test]
    fn duplicate_metrics_are_rejected() {
        let mut m = Metric::measured("lhm.test", "test", Group::Cpu, "W", 0., "fixture");
        m.timestamp_ms = 1;
        let s = Sample {
            index: 1,
            timestamp_ms: 1,
            window_ms: 1000.,
            elapsed_ms: 0.,
            warmup: false,
            metrics: vec![m.clone(), m],
        };
        assert!(validate(&s).is_err());
    }
    #[test]
    fn value_without_hardware_provenance_is_rejected() {
        let mut m = Metric::measured("lhm.test", "GPU fan", Group::Cooling, "RPM", 0., "LHM");
        m.timestamp_ms = 123;
        m.sensor = Some("/gpu-nvidia/0/fan/1".into());
        let mut sample = Sample {
            index: 1,
            timestamp_ms: 123,
            window_ms: 1000.,
            elapsed_ms: 0.,
            warmup: false,
            metrics: vec![m],
        };
        assert!(validate(&sample).unwrap_err().contains("provenance"));
        sample.metrics[0].hardware = Some("/gpu-nvidia/0".into());
        assert!(validate(&sample).is_ok());
        sample.metrics[0].sensor = None;
        assert!(validate(&sample).is_err());
    }
    #[test]
    fn failure_invalidates_stale_values() {
        let mut h = Helper {
            child: None,
            inbox: Arc::default(),
            stderr: Arc::default(),
            readers: Vec::new(),
            interval: Duration::from_secs(3),
            latest: vec![Metric::measured(
                "lhm.test",
                "test",
                Group::Cpu,
                "W",
                30.,
                "fixture",
            )],
            received: Instant::now(),
            launched: Instant::now(),
            stage: "sampling".into(),
            ready: true,
            failed: Some("fixture failure".into()),
            last_incident: None,
            retry: 0,
            next_launch: None,
            stopped_for_refresh: false,
            closing: false,
        };
        assert!(h
            .metrics(1)
            .iter()
            .all(|m| m.value.is_none() && m.state == MetricState::Error));
    }

    #[test]
    fn stdout_eof_keeps_last_discovery_stage_and_the_actual_helper_error() {
        let make_stage = |state, reason| Sample {
            index: 0,
            timestamp_ms: 10,
            window_ms: 0.0,
            elapsed_ms: 0.0,
            warmup: false,
            metrics: vec![Metric::unavailable(
                "lhm.discovery",
                "Hardware discovery",
                Group::System,
                "",
                state,
                reason,
                "helper",
            )],
        };
        let mut inbox = Inbox::default();
        inbox.accept(Ok(make_stage(
            MetricState::NoData,
            "initialize_motherboard",
        )));
        inbox.accept(Ok(make_stage(MetricState::Error, "fixture vendor error")));
        inbox.accept(read_frame(&mut &b""[..]));
        assert_eq!(inbox.stage.as_deref(), Some("initialize_motherboard"));
        assert_eq!(
            inbox.fault.as_deref(),
            Some("fixture vendor error; helper stdout reached EOF")
        );
    }

    #[test]
    fn only_unproven_open_failure_requests_dependency_recovery() {
        let mut access = Metric::unavailable(
            "lhm.access",
            "Access",
            Group::System,
            "",
            MetricState::NoData,
            "helper",
            "fixture",
        );
        access.notes = vec![
            r#"pawnio={"state":"INITIALIZATION_ERROR","service_state":"UNKNOWN","open_win32":2}"#
                .into(),
        ];
        assert!(transient_dependency(&access));
        access.notes[0] =
            r#"pawnio={"state":"ABSENT","service_state":"ABSENT","open_win32":2}"#.into();
        assert!(!transient_dependency(&access));
        access.notes[0] =
            r#"pawnio={"state":"ACCESS_DENIED","service_state":"UNKNOWN","open_win32":5}"#.into();
        assert!(!transient_dependency(&access));
    }
}
