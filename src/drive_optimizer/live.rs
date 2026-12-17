use super::{Disk, Health, Volume, command, record};
use crate::engine::{ProcessGuard, WaitEnd};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read},
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    time::{Duration, Instant},
};

const PER_SECOND: u64 = 1_000;
const DAY_SECONDS: f64 = 86_400.;
const HISTORY_SAMPLES: usize = 48;
const HISTORY_DEVICES: usize = 48;

#[derive(Clone, Deserialize, Default)]
pub(super) struct Frame {
    millis: u64,
    disk: Option<u64>,
    volume: Option<u64>,
    #[serde(default)]
    processes: Vec<Process>,
}

#[derive(Clone, Deserialize)]
struct Process {
    pid: u32,
    created: u64,
    name: String,
    bytes: u64,
}

#[derive(Default)]
pub(super) struct Totals {
    pub disk_rate: Option<f64>,
    pub disk_total: u64,
    pub disk_average: Option<f64>,
    pub volume_rate: Option<f64>,
    pub volume_total: Option<u64>,
    pub process_rates: Vec<(String, u32, f64)>,
    pub gaps: usize,
    pub disk_series: std::collections::VecDeque<Option<f64>>,
    measured_ms: u64,
    last: Option<Frame>,
}

impl Totals {
    fn add(&mut self, frame: Frame) {
        let Some(old) = self.last.replace(frame) else {
            return;
        };
        let new = self.last.as_ref().unwrap();
        let Some(ms) = new.millis.checked_sub(old.millis).filter(|x| *x > 0) else {
            self.gaps += 1;
            self.disk_rate = None;
            self.volume_rate = None;
            self.process_rates.clear();
            return;
        };
        let rate = |bytes: u64| bytes as f64 * PER_SECOND as f64 / ms as f64;
        let delta = |value: Option<u64>, prev: Option<u64>| value?.checked_sub(prev?);
        self.disk_rate = delta(new.disk, old.disk).map(|bytes| {
            self.disk_total = self.disk_total.saturating_add(bytes);
            self.measured_ms = self.measured_ms.saturating_add(ms);
            bytes as f64 * PER_SECOND as f64 / ms as f64
        });
        self.disk_series
            .push_back(if ms <= 10_000 { self.disk_rate } else { None });
        if self.disk_series.len() > 120 {
            self.disk_series.pop_front();
        }
        if self.disk_rate.is_none() || ms > 10_000 {
            self.gaps += 1;
        }
        self.disk_average = (self.measured_ms > 0)
            .then(|| self.disk_total as f64 * PER_SECOND as f64 / self.measured_ms as f64);
        self.volume_rate = delta(new.volume, old.volume).map(|bytes| {
            self.volume_total = Some(self.volume_total.unwrap_or(0).saturating_add(bytes));
            rate(bytes)
        });
        let previous: BTreeMap<_, _> = old
            .processes
            .iter()
            .filter(|p| p.pid > 0 && p.created > 0)
            .map(|p| ((p.pid, p.created), p.bytes))
            .collect();
        self.process_rates = new
            .processes
            .iter()
            .filter_map(|p| {
                let written = p.bytes.checked_sub(*previous.get(&(p.pid, p.created))?)?;
                (written > 0).then(|| (p.name.clone(), p.pid, rate(written)))
            })
            .collect();
        self.process_rates
            .sort_unstable_by(|a, b| b.2.total_cmp(&a.2));
        self.process_rates.truncate(20);
    }
}

enum Signal {
    Sample(Frame),
    Done(String),
}

fn stream(
    mut cmd: Command,
    timeout: Duration,
    stop: &AtomicBool,
    tx: &SyncSender<Signal>,
) -> Result<String, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = ProcessGuard::spawn(cmd).map_err(|e| e.to_string())?;
    let pipe = child
        .child_mut()
        .stdout
        .take()
        .ok_or("WINDOWS_RESULT_UNAVAILABLE")?;
    let tx = tx.clone();
    let reader = std::thread::spawn(move || {
        const MAX_FRAME: u64 = 1024 * 1024;
        let mut pipe = BufReader::new(pipe);
        let mut line = Vec::new();
        loop {
            line.clear();
            let bytes = (&mut pipe)
                .take(MAX_FRAME)
                .read_until(b'\n', &mut line)
                .unwrap_or(0);
            if bytes == 0 {
                return None;
            }
            if bytes as u64 == MAX_FRAME && line.last() != Some(&b'\n') {
                return Some("FRAME_TOO_LARGE".into());
            }
            let Ok(line) = std::str::from_utf8(&line) else {
                continue;
            };
            if let Some(frame) = record::<Frame>(line, "WD_LIVE_FRAME ") {
                let _ = tx.try_send(Signal::Sample(frame));
            } else if let Some(last) = record::<String>(line, "WD_LIVE_END ")
                .or_else(|| record::<String>(line, "WD_OPT_ERROR "))
            {
                return Some(last);
            }
        }
    });
    let status = child.wait_or_cancel(stop, Some(timeout));
    let result = reader.join().unwrap_or_default();
    match status {
        Ok(exit) => {
            Ok(result.unwrap_or_else(|| format!("WINDOWS_EXIT {}", exit.code().unwrap_or(-1))))
        }
        Err(WaitEnd::Cancelled) => Ok("STOPPED".into()),
        Err(WaitEnd::TimedOut) => Ok("TIMEOUT".into()),
        Err(WaitEnd::Io(e)) => Err(e.to_string()),
    }
}

struct Run {
    rx: Receiver<Signal>,
    stop: Arc<AtomicBool>,
    since: Instant,
}

#[derive(Default)]
pub(super) struct Monitor {
    run: Option<Run>,
    pub totals: Totals,
    pub minutes: u32,
    pub result: Option<String>,
    pub target: Option<String>,
    pub elapsed: Duration,
}

impl Monitor {
    pub fn clear_target(&mut self) {
        let minutes = self.minutes;
        *self = Self::default();
        self.minutes = minutes;
    }

    pub fn running(&self) -> bool {
        self.run.is_some()
    }

    pub fn stopping(&self) -> bool {
        self.run
            .as_ref()
            .is_some_and(|r| r.stop.load(Ordering::Relaxed))
    }

    pub fn stop(&self) {
        if let Some(run) = &self.run {
            run.stop.store(true, Ordering::Relaxed);
        }
    }

    pub fn start(&mut self, disk: &Disk, volume: Option<&Volume>, minutes: u32) {
        if self.running() || !matches!(minutes, 1 | 5 | 15 | 30) || disk.key.is_none() {
            return;
        }
        let Some(disk_key) = disk.key.as_ref() else {
            return;
        };
        let request = serde_json::json!({
            "mode":"observe",
            "disk_key":disk_key,
            "disk_index": disk.index,
            "volume_key": volume.and_then(|v|v.key.as_deref()),
            "letter":volume.map(|v| v.letter.as_str()),
            "offset":volume.and_then(|v| v.offset),
            "seconds":minutes * 60,
        });
        let limit = Duration::from_secs(u64::from(minutes) * 60 + 20);
        let (tx, rx) = mpsc::sync_channel(12);
        let stop = Arc::new(AtomicBool::new(false));
        self.run = Some(Run {
            rx,
            stop: stop.clone(),
            since: Instant::now(),
        });
        self.target = Some(disk.model.clone());
        self.result = None;
        self.minutes = minutes;
        self.totals = Totals::default();
        self.elapsed = Duration::ZERO;
        std::thread::spawn(move || {
            let status = command(request)
                .and_then(|cmd| stream(cmd, limit, &stop, &tx))
                .unwrap_or_else(|e| e);
            let _ = tx.send(Signal::Done(status));
        });
    }

    pub fn pump(&mut self) {
        let Some(run) = &self.run else { return };
        self.elapsed = run.since.elapsed();
        loop {
            match run.rx.try_recv() {
                Ok(Signal::Sample(frame)) => self.totals.add(frame),
                Ok(Signal::Done(result)) => {
                    self.result = Some(result);
                    self.run = None;
                    break;
                }
                Err(TryRecvError::Disconnected) => {
                    self.run = None;
                    self.result = Some("WORKER_EXITED".into());
                    break;
                }
                Err(TryRecvError::Empty) => break,
            }
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Point {
    pub at: String,
    pub epoch: i64,
    #[serde(default)]
    pub evidence: serde_json::Value,
    pub temperature_c: Option<f64>,
    pub used_percent: Option<u8>,
    pub written_bytes: Option<u64>,
}

pub(super) fn per_day(previous: &Point, current: &Point) -> Option<f64> {
    let secs = current.epoch.checked_sub(previous.epoch)?.max(0);
    if secs == 0 {
        return None;
    }
    let bytes = current
        .written_bytes?
        .checked_sub(previous.written_bytes?)?;
    Some(bytes as f64 * DAY_SECONDS / secs as f64)
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct SampleHistory(pub(super) BTreeMap<String, Vec<Point>>);
impl SampleHistory {
    pub fn read(home: &Path) -> Self {
        let path = home.join("smart-samples.json");
        let mut data = std::fs::metadata(&path)
            .ok()
            .filter(|m| m.len() < 2 * 1024 * 1024)
            .and_then(|_| std::fs::read(&path).ok())
            .and_then(|bytes| serde_json::from_slice::<Self>(&bytes).ok())
            .unwrap_or_default();
        for points in data.0.values_mut() {
            points.sort_by_key(|point| std::cmp::Reverse(point.epoch));
            points.dedup_by_key(|point| point.epoch);
            points.truncate(HISTORY_SAMPLES);
        }
        data
    }

    pub fn points(&self, key: &str) -> &[Point] {
        self.0.get(key).map_or(&[], Vec::as_slice)
    }

    pub fn add(&mut self, home: &Path, key: &str, h: &Health) -> std::io::Result<()> {
        let Some(epoch) = crate::dump_manager::epoch_of_evidence(&h.at) else {
            return Ok(());
        };
        if !cfg!(test)
            && h.usable()
            && key.len() == 64
            && key.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let records = self.0.entry(key.to_string()).or_default();
            if records.iter().any(|r| r.epoch == epoch) {
                return Ok(());
            }
            records.push(Point {
                at: h.at.clone(),evidence:serde_json::json!({"source":h.source,"errors":h.errors,"hours":h.hours,"cycles":h.power_cycles,"unsafe":h.unsafe_shutdowns,"spare":h.available_spare,"critical":h.critical,"read":h.read_bytes}),
                epoch,
                temperature_c: h.temperature_c,
                used_percent: h.used_percent,
                written_bytes: h.written_bytes,
            });
            records.sort_unstable_by_key(|r| std::cmp::Reverse(r.epoch));
            records.truncate(HISTORY_SAMPLES);
            if self.0.len() > HISTORY_DEVICES
                && let Some(oldest) = self
                    .0
                    .iter()
                    .min_by_key(|(_, v)| v.first().map(|r| r.epoch))
                    .map(|(k, _)| k.clone())
            {
                self.0.remove(&oldest);
            }
            std::fs::create_dir_all(home)?;
            let tmp = home.join(format!("smart-samples-{}.tmp", std::process::id()));
            std::fs::write(&tmp, serde_json::to_vec(&self)?)?;
            std::fs::rename(tmp, home.join("smart-samples.json"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_and_reused_process_id_do_not_supply_deltas() {
        let process = |created, bytes| Process {
            pid: 555,
            created,
            name: "fixture.exe".into(),
            bytes,
        };
        let mut t = Totals::default();
        t.add(Frame {
            millis: 1000,
            disk: Some(100),
            volume: Some(44),
            processes: vec![process(7, 32)],
        });
        t.add(Frame {
            millis: 2500,
            disk: Some(400),
            volume: Some(74),
            processes: vec![process(8, 1000)],
        });
        assert_eq!(t.disk_rate, Some(200.));
        assert_eq!(t.volume_rate, Some(20.));
        assert_eq!(t.volume_total, Some(30));
        assert!(t.process_rates.is_empty());
        t.add(Frame {
            millis: 6000,
            disk: Some(38),
            volume: None,
            processes: vec![process(8, 1200)],
        });
        assert_eq!(t.disk_rate, None);
        assert_eq!(t.disk_total, 300);
        assert_eq!(t.gaps, 1);
        assert!(t.process_rates[0].2 > 0.);
    }

    #[test]
    fn repeated_storage_frames_keep_one_record_per_sample_time() {
        let home = std::env::temp_dir().join(crate::repair::operation_id());
        std::fs::create_dir_all(&home).unwrap();
        let mut data = SampleHistory::default();
        let point = |epoch| Point {
            evidence: serde_json::Value::Null,
            at: format!("unix:{epoch}"),
            epoch,
            temperature_c: Some(33.0),
            used_percent: Some(9),
            written_bytes: Some(512_000),
        };
        data.0
            .insert("fixture".into(), vec![point(100), point(200), point(100)]);
        std::fs::write(
            home.join("smart-samples.json"),
            serde_json::to_vec(&data).unwrap(),
        )
        .unwrap();
        let read = SampleHistory::read(&home);
        let times: Vec<_> = read.points("fixture").iter().map(|row| row.epoch).collect();
        assert_eq!(
            times,
            vec![200, 100],
            "equal counters at different times still prove separate observations"
        );
    }

    #[test]
    fn daily_figure_is_an_estimate_from_exact_elapsed_time_and_compatible_counter() {
        let a = Point {
            evidence: serde_json::Value::Null,
            at: String::new(),
            epoch: 100,
            temperature_c: None,
            used_percent: None,
            written_bytes: Some(10),
        };
        let mut b = Point {
            epoch: 3700,
            written_bytes: Some(1010),
            ..a.clone()
        };
        assert_eq!(per_day(&a, &b), Some(24000.));
        b.written_bytes = Some(8);
        assert_eq!(per_day(&a, &b), None);
        assert_eq!(per_day(&a, &a), None);
    }
}

#[cfg(test)]
impl Monitor {
    pub fn seed_qa(&mut self) {
        self.minutes = 5;
        self.elapsed = Duration::from_secs(33);
        self.totals = Totals {
            disk_rate: Some(2_300_000.),
            disk_average: Some(1_280_000.),
            disk_total: 42_240_000,
            volume_rate: Some(721_000.),
            process_rates: vec![
                ("FixtureEditor.exe".into(), 210, 1_110_000.),
                ("FixtureBackup.exe".into(), 510, 651_000.),
            ],
            ..Default::default()
        };
        let (_sender, rx) = mpsc::sync_channel(1);
        self.run = Some(Run {
            rx,
            stop: Arc::new(AtomicBool::new(false)),
            since: Instant::now() - self.elapsed,
        });
    }
}

#[cfg(test)]
impl SampleHistory {
    pub fn seed_qa(&mut self, key: &str) {
        self.0.insert(
            key.into(),
            vec![
                Point {
                    evidence: serde_json::Value::Null,
                    at: "2026-12-06T16:00:00+03:00".into(),
                    epoch: 1796562000,
                    temperature_c: Some(37.),
                    used_percent: Some(11),
                    written_bytes: Some(11_675_400_000_000),
                },
                Point {
                    evidence: serde_json::Value::Null,
                    at: "2026-12-05T10:00:00+03:00".into(),
                    epoch: 1796454000,
                    temperature_c: Some(34.),
                    used_percent: Some(10),
                    written_bytes: Some(11_611_200_000_000),
                },
            ],
        );
    }
}
