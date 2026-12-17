//! WinDiag-owned PowerLab viewport. Only the background supervisor owns a sampler.
#![allow(dead_code)]
mod aida;
pub(crate) use aida::Status as AidaStatus;
#[cfg(test)]
pub(crate) use aida::add_fixture_readings;
mod channels;
mod elevation;
mod job;
pub fn elevated_worker(args: &[String]) -> i32 {
    elevation::broker(args)
}
mod placement;
mod report;
mod storage_identity;
mod supervisor;
mod timed_refresh;
mod trace;
mod view;
use crate::ui::tokens::color as c;
use powerlab_core::{
    ipc::{Group, Metric, MetricState, ProviderStatus, Sample, Series},
    present,
};
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SendError, SyncSender},
    },
    time::{Duration, Instant},
};
use supervisor::{SamplerEvent, Supervisor, SupervisorConfig};

type MonitorEvent = Result<SamplerEvent, String>;

#[derive(Clone)]
struct EventSink {
    tx: SyncSender<MonitorEvent>,
    ui: Option<egui::Context>,
    aida: Option<Arc<aida::Link>>,
}

impl EventSink {
    fn send(&self, mut event: MonitorEvent) -> Result<(), SendError<MonitorEvent>> {
        if let (Some(aida), Ok(SamplerEvent::Sample(sample))) = (&self.aida, &mut event) {
            aida.augment(sample);
        }
        self.tx.send(event)?;
        if let Some(ctx) = &self.ui {
            ctx.request_repaint_of(egui::ViewportId::ROOT);
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn collector_event_requests_the_root_repaint_without_input() {
    use std::sync::atomic::AtomicUsize;
    let ctx = egui::Context::default();
    for _ in 0..3 {
        ctx.run_ui(egui::RawInput::default(), |_| {})
            .textures_delta
            .clear();
    }
    let wakeups = Arc::new(AtomicUsize::new(0));
    let observed = wakeups.clone();
    ctx.set_request_repaint_callback(move |info| {
        if info.viewport_id == egui::ViewportId::ROOT && info.delay == Duration::ZERO {
            observed.fetch_add(1, Ordering::Relaxed);
        }
    });
    let (tx, rx) = mpsc::sync_channel(1);
    let sink = EventSink {
        tx,
        ui: Some(ctx),
        aida: None,
    };
    std::thread::spawn(move || assert!(sink.send(Ok(test_event())).is_ok()))
        .join()
        .unwrap();
    assert!(matches!(rx.try_recv(), Ok(Ok(SamplerEvent::Sample(_)))));
    assert_eq!(wakeups.load(Ordering::Relaxed), 1);
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    None,
    Install,
    Rights,
    Detect,
    Refresh,
    AidaChoose,
    AidaRetry,
}
pub struct Monitor {
    pub passport_batteries: Vec<String>,
    pub open: bool,
    pub english: bool,
    pub pending: bool,
    rx: Option<Receiver<MonitorEvent>>,
    worker: Option<std::thread::JoinHandle<bool>>,
    ui: Option<egui::Context>,
    refresh_hardware: Arc<AtomicBool>,
    sample_now: Arc<AtomicBool>,
    aida: Arc<aida::Link>,
    aida_requested: bool,
    aida_refresh: timed_refresh::Sequence,
    restart: bool,
    generation: u64,
    failed: Option<String>,
    stop: Arc<AtomicBool>,
    latest: BTreeMap<String, Metric>,
    series: BTreeMap<String, Series>,
    last_ts: BTreeMap<String, u64>,
    history: VecDeque<Arc<Sample>>,
    timing: SamplingTiming,
    captures: VecDeque<CaptureFrame>,
    channels: channels::Channels,
    completed: u32,
    run_started: Option<Instant>,
    bytes: usize,
    providers: Vec<ProviderStatus>,
    notices: Vec<String>,
    pub message: String,
    started: Option<Instant>,
    duration: Duration,
    version: String,
    clean: bool,
    export: Option<Receiver<Result<String, String>>>,
    pub report_dir: PathBuf,
    pub dirty_b3: bool,
    focus: bool,
    geometry: Option<placement::Geometry>,
    geometry_loaded: bool,
    viewport_created: bool,
    view: view::ViewState,
    storage_map: BTreeMap<String, storage_identity::Identity>,
    storage_rx: Option<Receiver<Result<BTreeMap<String, storage_identity::Identity>, String>>>,
    details: bool,
    pub runtime: Option<PathBuf>,
    pub fault: Option<String>,
    pub elevated: bool,
    trace: trace::Trace,
}

#[derive(Default)]
struct SamplingTiming {
    first: Option<u64>,
    last: Option<u64>,
    min_interval: Option<u64>,
    max_interval: Option<u64>,
    valid: u32,
    invalid: u32,
    gaps: u32,
}

impl SamplingTiming {
    fn observe(&mut self, sample: &Sample) {
        let valid = !sample.warmup
            && sample.metrics.iter().any(|metric| {
                channels::quantity(metric).is_some() && metric.usable_value().is_some()
            });
        if sample.warmup {
            return;
        }
        if !valid || self.last.is_some_and(|last| last >= sample.timestamp_ms) {
            self.invalid = self.invalid.saturating_add(1);
            return;
        }
        if let Some(last) = self.last {
            let delta = sample.timestamp_ms - last;
            self.min_interval = Some(self.min_interval.map_or(delta, |min| min.min(delta)));
            self.max_interval = Some(self.max_interval.map_or(delta, |max| max.max(delta)));
            if delta as u128 > MONITOR_INTERVAL.as_millis() * 3 / 2 {
                self.gaps = self.gaps.saturating_add(1);
            }
        } else {
            self.first = Some(sample.timestamp_ms);
        }
        self.last = Some(sample.timestamp_ms);
        self.valid = self.valid.saturating_add(1);
    }

    fn evidence(&self) -> powerlab_core::json::Json {
        use powerlab_core::json::Json as J;
        let count = |value: Option<u64>| value.map_or(J::Null, |v| J::Float(v as f64));
        let duration = self.first.zip(self.last).map(|(first, last)| last - first);
        let mean = duration.filter(|_| self.valid > 1).map_or(J::Null, |ms| {
            J::Float(ms as f64 / f64::from(self.valid - 1))
        });
        J::Object(vec![
            ("valid_frames".into(), J::Float(f64::from(self.valid))),
            ("invalid_frames".into(), J::Float(f64::from(self.invalid))),
            ("first_valid_unix_ms".into(), count(self.first)),
            ("last_valid_unix_ms".into(), count(self.last)),
            ("elapsed_ms".into(), count(duration)),
            ("mean_interval_ms".into(), mean),
            ("min_interval_ms".into(), count(self.min_interval)),
            ("max_interval_ms".into(), count(self.max_interval)),
            ("gaps".into(), J::Float(f64::from(self.gaps))),
            (
                "nominal_interval_ms".into(),
                J::Float(MONITOR_INTERVAL.as_millis() as f64),
            ),
        ])
    }
}

#[derive(Clone)]
struct CaptureFrame {
    generation: u64,
    start_ms: u64,
    end_ms: u64,
    snapshot: crate::sensors::Snapshot,
}
impl Default for Monitor {
    fn default() -> Self {
        Self {
            passport_batteries: Vec::new(),
            open: false,
            english: false,
            pending: false,
            rx: None,
            worker: None,
            ui: None,
            refresh_hardware: Arc::default(),
            sample_now: Arc::default(),
            aida: Arc::default(),
            aida_requested: false,
            aida_refresh: Default::default(),
            restart: false,
            generation: 0,
            failed: None,
            stop: Arc::new(AtomicBool::new(false)),
            latest: BTreeMap::new(),
            series: BTreeMap::new(),
            last_ts: BTreeMap::new(),
            history: VecDeque::new(),
            timing: SamplingTiming::default(),
            captures: VecDeque::new(),
            channels: channels::Channels::default(),
            completed: 0,
            run_started: None,
            bytes: 0,
            providers: vec![],
            notices: vec![],
            message: "Опрос…".into(),
            started: None,
            duration: Duration::ZERO,
            version: String::new(),
            clean: false,
            export: None,
            report_dir: std::env::current_exe()
                .unwrap_or_default()
                .with_file_name("Reports"),
            dirty_b3: false,
            focus: false,
            geometry: None,
            geometry_loaded: false,
            viewport_created: false,
            view: Default::default(),
            storage_map: BTreeMap::new(),
            storage_rx: None,
            details: false,
            runtime: None,
            fault: None,
            elevated: false,
            trace: trace::Trace::default(),
        }
    }
}
pub(super) const MONITOR_INTERVAL: Duration = Duration::from_secs(3);

fn monitoring_config(program: impl AsRef<std::path::Path>) -> SupervisorConfig {
    let mut config = SupervisorConfig::new(program);
    config.interval = MONITOR_INTERVAL;
    config.stop_grace = Duration::from_secs(6);
    config.heartbeat_for_interval()
}

impl Drop for Monitor {
    fn drop(&mut self) {
        if self.worker.is_some() {
            self.shutdown();
        }
        if let Some(g) = self.geometry {
            crate::lifecycle::measure(
                crate::lifecycle::Log::Shutdown,
                "save-powerlab-placement",
                || placement::save(g),
            );
        }
    }
}
impl Monitor {
    #[cfg(feature = "development")]
    pub(crate) fn retained(&self) -> (usize, usize) {
        (self.history.len(), self.bytes)
    }

    pub fn owns_reader(&self) -> bool {
        self.pending || self.rx.is_some()
    }
    pub fn running(&self) -> bool {
        self.rx.is_some()
    }
    pub fn saving(&self) -> bool {
        self.export.is_some()
    }
    pub fn last_sample_caption(&self, ru: bool) -> Option<String> {
        let ms = self.history.back()?.timestamp_ms;
        let t = crate::ui::sysinfo::local_time_of_unix(ms / 1000)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_millis() as u64;
        Some(format!(
            "{} {:02}:{:02}:{:02}.{:03}{}",
            if ru { "Выборка" } else { "Sample" },
            t.hour,
            t.minute,
            t.second,
            ms % 1000,
            if now.saturating_sub(ms) > 10000 {
                if ru {
                    " · устарело"
                } else {
                    " · stale"
                }
            } else {
                ""
            }
        ))
    }
    pub(crate) fn trace_view(&mut self, surface: &'static str, ru: bool) {
        if let (Some(frame), Some(caption)) = (self.history.back(), self.last_sample_caption(ru)) {
            self.trace
                .visible_window(surface, frame, self.generation, &caption);
        }
    }

    pub fn samples(&self) -> usize {
        self.completed as usize
    }
    pub(crate) fn request_aida(&mut self, path: PathBuf, launch: bool) {
        self.aida_requested = true;
        self.aida.request(path, launch);
        self.sample_now.store(true, Ordering::Release);
    }

    pub(crate) fn aida_status(&self) -> Option<(AidaStatus, &str)> {
        if !self.aida_requested {
            return None;
        }
        Some(
            self.latest
                .get(aida::STATUS_ID)
                .map_or((AidaStatus::Idle, ""), |metric| {
                    (
                        AidaStatus::from_metric(metric),
                        metric.reason.as_deref().unwrap_or(""),
                    )
                }),
        )
    }

    pub(crate) fn begin_aida_refresh(&mut self) {
        self.aida_refresh.arm(self.completed, Instant::now());
        self.sample_immediately();
    }

    pub(crate) fn poll_aida_refresh(&mut self, ctx: &egui::Context, visible: bool) {
        let now = Instant::now();
        let aida_connected = self
            .aida_status()
            .is_some_and(|(status, _)| status == AidaStatus::Reading);
        let complete = self.history.back().is_some_and(|frame| {
            !frame.warmup
                && frame
                    .metrics
                    .iter()
                    .any(|m| m.id != aida::STATUS_ID && m.usable_value().is_some())
        });
        if self
            .aida_refresh
            .advance(self.completed, aida_connected, complete, now)
        {
            self.refresh();
            self.sample_immediately();
        }
        if visible && self.aida_refresh.animating(now) {
            ctx.request_repaint_after(Duration::from_millis(35));
        }
    }

    pub(crate) fn b3_highlights(&self) -> (f32, f32) {
        self.aida_refresh.highlights(Instant::now())
    }

    pub(crate) fn sample_immediately(&mut self) {
        self.sample_now.store(true, Ordering::Release);
        if !self.owns_reader() {
            self.restart_sampler();
        }
    }

    pub fn open_window(&mut self) {
        self.open = true;
        self.focus = true;
    }
    pub fn stop(&mut self) {
        self.pending = false;
        self.restart = false;
        self.stop.store(true, Ordering::Release);
        if self.running() {
            self.message = "Завершение чтения…".into();
        }
    }
    fn notice(&mut self, text: String) {
        if self.notices.contains(&text) {
            return;
        }
        if self.notices.len() >= 240 {
            if let Some(i) = self.notices.iter().position(|s| !s.starts_with("error:")) {
                self.notices.remove(i);
            } else if !text.starts_with("error:") {
                return;
            } else {
                self.notices.remove(0);
            }
        }
        self.notices.push(text);
    }
    pub fn reader_state(&self) -> Option<String> {
        self.reader_observation().map(|(state, _)| state)
    }

    pub(crate) fn reader_observation(&self) -> Option<(String, u64)> {
        let metric = self.latest.get("lhm.access")?;
        if metric.state == MetricState::Error || self.helper_is_starting() {
            return None;
        }
        let notes = metric
            .notes
            .iter()
            .find_map(|note| note.strip_prefix("pawnio="))?;
        let value = powerlab_core::json::Json::parse(notes).ok()?;
        let state = value.get("state")?.as_str()?;
        Some((state.into(), metric.timestamp_ms))
    }

    fn helper_failure(&self) -> Option<&str> {
        self.history
            .back()?
            .metrics
            .iter()
            .find(|m| m.id == "lhm.discovery" && m.state == MetricState::Error)?
            .reason
            .as_deref()
    }
    pub fn attach_ui(&mut self, ctx: &egui::Context) {
        self.ui.get_or_insert_with(|| ctx.clone());
    }

    pub fn start(&mut self) {
        if self.running() || self.worker.is_some() {
            return;
        }
        if !elevation::available() {
            self.pending = false;
            self.message = "Расширенный сборщик ещё завершает работу".into();
            self.failed = Some(self.message.clone());
            return;
        }
        self.pending = false;
        if self.storage_rx.is_none() {
            self.storage_rx = Some(storage_identity::start());
        }
        self.stop = Arc::new(AtomicBool::new(false));
        self.refresh_hardware = Arc::default();
        // Close/Open/Start preserve the full WinDiag-owned monitoring session.

        self.generation = self.generation.saturating_add(1);
        self.run_started = Some(Instant::now());
        self.failed = None;
        self.providers.clear();
        self.clean = false;
        let runtime_override = self.runtime.clone();
        let fault = self.fault.clone();
        let (tx, rx) = mpsc::sync_channel(32);
        let tx = EventSink {
            tx,
            ui: self.ui.clone(),
            aida: Some(self.aida.clone()),
        };
        self.rx = Some(rx);
        if self.started.is_none() {
            self.started = Some(Instant::now());
            self.duration = Duration::ZERO;
        }
        self.message = "Обнаружение оборудования…".into();
        let stop = self.stop.clone();
        let refresh = self.refresh_hardware.clone();
        let sample_now = self.sample_now.clone();
        let elevated = self.elevated;
        self.worker = Some(std::thread::spawn(move || {
            let result = (|| -> Result<(), String> {
                if elevated {
                    return elevation::run(tx.clone(), stop.clone(), refresh, sample_now);
                }
                let prepared = if runtime_override.is_none() {
                    Some(crate::lifecycle::measure(
                        crate::lifecycle::Log::Startup,
                        "portable-powerlab-runtime",
                        crate::portable::prepare,
                    )?)
                } else {
                    None
                };
                let program = runtime_override.unwrap_or_else(|| {
                    prepared
                        .as_ref()
                        .unwrap()
                        .root
                        .join("PowerLab/powerlab-sampler.exe")
                });
                let mut config = monitoring_config(program);
                config.fault = fault;
                if stop.load(Ordering::Acquire) {
                    return Ok(());
                }
                use crate::lifecycle::{self, Log};
                let _runtime = lifecycle::measure(Log::Startup, "verify-powerlab-runtime", || {
                    verify_runtime(&config.program, prepared.as_ref())
                })?;
                let mut s = lifecycle::measure(Log::Startup, "powerlab-provider-start", || {
                    Supervisor::start_cancellable(config, &stop)
                })?;
                if let Some(v) = s.sampler_version() {
                    tx.send(Ok(SamplerEvent::Hello {
                        sampler_version: v,
                        kind: "native".into(),
                    }))
                    .map_err(|_| "Окно закрыто")?;
                }
                loop {
                    if stop.load(Ordering::Acquire) {
                        let verdict = s.stop();
                        let _ = tx.send(Ok(SamplerEvent::Stopped(verdict)));
                        return lifecycle::measure(
                            Log::Shutdown,
                            "confirm-sampler-job-empty",
                            || s.confirm_owned_exit(),
                        );
                    }
                    if refresh.swap(false, Ordering::AcqRel) {
                        s.refresh_hardware()?;
                    }
                    if sample_now.swap(false, Ordering::AcqRel) {
                        s.sample_now()?;
                    }
                    if let Some(event) = s.poll(Duration::from_millis(20)) {
                        let ended = matches!(event, SamplerEvent::Stopped(_));
                        if tx.send(Ok(event)).is_err() {
                            let _ = s.stop();
                            return lifecycle::measure(
                                Log::Shutdown,
                                "confirm-sampler-job-empty",
                                || s.confirm_owned_exit(),
                            );
                        }
                        if ended {
                            break;
                        }
                    }
                }
                Ok(())
            })();
            if let Err(e) = result {
                let _ = tx.send(Err(e));
                false
            } else {
                true
            }
        }));
    }
    pub fn request_rights(&mut self) {
        if self.elevated && self.owns_reader() {
            return;
        }
        self.elevated = true;
        self.restart_sampler();
        self.message = "Ожидание штатного UAC reader; сессия WinDiag сохранена".into();
    }
    pub fn reset(&mut self) {
        if !self.owns_reader() && self.export.is_none() {
            self.latest.clear();
            self.history.clear();
            self.timing = SamplingTiming::default();
            self.captures.clear();
            self.series.clear();
            self.channels = channels::Channels::default();
            self.completed = 0;
            self.last_ts.clear();
            self.bytes = 0;
            self.started = None;
            self.duration = Duration::ZERO;
            self.message = "Новый сеанс готов к запуску".into();
        }
    }
    pub fn pump(&mut self) {
        if let Some(rx) = &self.storage_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.storage_rx = None;
                    match result {
                        Ok(map) => {
                            self.storage_map = map;
                            self.dirty_b3 = true;
                        }
                        Err(reason) => self.notice(format!(
                            "Идентификация накопителей: {reason}; недоказанные дубли не объединены"
                        )),
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.storage_rx = None;
                }
                _ => {}
            }
        }

        for _ in 0..64 {
            let next = self.rx.as_ref().map(|rx| rx.try_recv());
            match next {
                Some(Ok(Ok(event))) => self.apply(event),
                Some(Ok(Err(e))) => {
                    self.message = e.clone();
                    self.failed = Some(e.clone());
                    self.notice(e);
                    self.rx = None;
                    break;
                }
                Some(Err(mpsc::TryRecvError::Disconnected)) => {
                    self.rx = None;
                    break;
                }
                _ => break,
            }
        }
        if self
            .worker
            .as_ref()
            .is_some_and(|worker| worker.is_finished())
            && !self.running()
        {
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
            if std::mem::take(&mut self.restart) {
                self.pending = true;
            }
            self.dirty_b3 = self.completed != 0;
        }
        if let Some(rx) = &self.export {
            match rx.try_recv() {
                Ok(result) => {
                    self.message = result.unwrap_or_else(|e| format!("Не удалось сохранить: {e}"));
                    self.export = None
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.message = "Потерян ответ сохранения".into();
                    self.export = None
                }
                _ => {}
            }
        }
    }
    #[cfg(test)]
    pub(crate) fn replay_sample(&mut self, sample: powerlab_core::ipc::Sample) {
        self.apply(SamplerEvent::Sample(Box::new(sample)));
    }
    #[cfg(test)]
    pub(crate) fn replay_sample_in_generation(
        &mut self,
        generation: u64,
        sample: powerlab_core::ipc::Sample,
    ) {
        self.generation = generation;
        self.apply(SamplerEvent::Sample(Box::new(sample)));
    }
    pub(crate) fn apply(&mut self, event: SamplerEvent) {
        match event {
            SamplerEvent::Hello {
                sampler_version, ..
            } => self.version = sampler_version,
            SamplerEvent::Providers(p) => self.providers = p,
            SamplerEvent::Notice { level, text } => self.notice(format!("{level}: {text}")),
            SamplerEvent::Stopped(reason) => {
                self.clean = reason.is_clean();
                self.message = reason.describe();
                if !self.clean && !self.restart {
                    self.failed = Some(self.message.clone());
                }
                self.duration = self.started.map(|t| t.elapsed()).unwrap_or_default();
            }
            SamplerEvent::Sample(sample) => {
                let mut sample = *sample;
                self.completed = self.completed.saturating_add(1);
                sample.index = self.completed;
                self.timing.observe(&sample);
                self.channels.update(&sample);
                if self.aida_requested {
                    let retained: std::collections::BTreeSet<_> = sample
                        .metrics
                        .iter()
                        .filter(|metric| metric.source == aida::SOURCE)
                        .map(|metric| metric.id.as_str())
                        .collect();
                    self.latest.retain(|id, metric| {
                        metric.source != aida::SOURCE || retained.contains(id.as_str())
                    });
                }
                self.trace.sample(&sample, self.generation);
                let cost = sample_memory(&sample);
                while self.history.len() >= 20_000
                    || self.bytes.saturating_add(cost) > 64 * 1024 * 1024
                {
                    let Some(old) = self.history.pop_front() else {
                        break;
                    };
                    self.bytes = self.bytes.saturating_sub(sample_memory(&old));
                    self.view.oldest_sample_removed();
                }
                for m in &sample.metrics {
                    if !sample.warmup && self.last_ts.get(&m.id) != Some(&m.timestamp_ms) {
                        self.series.entry(m.id.clone()).or_default().push(m);
                        self.last_ts.insert(m.id.clone(), m.timestamp_ms);
                    }
                    if self.latest.len() < 4096 || self.latest.contains_key(&m.id) {
                        self.latest.insert(m.id.clone(), m.clone());
                    }
                }
                self.bytes += cost;
                self.history.push_back(Arc::new(sample));
                if !self.history.back().is_some_and(|frame| frame.warmup) {
                    if let Some(frame) = self.history.back() {
                        let end_ms = frame.timestamp_ms;
                        let start_ms =
                            end_ms.saturating_sub(frame.window_ms.max(0.0).round() as u64);
                        let snapshot = self.project_snapshot(channels::now_ms());
                        self.captures.push_back(CaptureFrame {
                            generation: self.generation,
                            start_ms,
                            end_ms,
                            snapshot,
                        });
                        while self.captures.len() > 4 {
                            self.captures.pop_front();
                        }
                    }
                }
                self.dirty_b3 = true;
                self.message = format!("Мониторинг · измерений: {}", self.completed);
            }
        }
    }
    pub fn export(&mut self, format: &str, client: &str) {
        if self.export.is_some() || self.history.is_empty() {
            return;
        }
        let samples = self.history.clone();
        let series = self.series.clone();
        let completed = self.completed;

        let providers = self.providers.clone();
        let notices = self.notices.clone();
        let version = self.version.clone();
        let duration = if self.running() {
            self.started.map(|t| t.elapsed()).unwrap_or_default()
        } else {
            self.duration
        };
        let clean = self.clean && !self.running();
        let dir = self.report_dir.clone();
        let format = format.to_owned();
        let machine = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "UNKNOWN".into());
        let client = client.to_owned();
        let (tx, rx) = mpsc::channel();
        self.export = Some(rx);
        std::thread::spawn(move || {
            let result = (|| {
                let samples: Vec<Sample> = samples.into_iter().map(|s| (*s).clone()).collect();
                std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                let ts = samples.first().map(|s| s.timestamp_ms).unwrap_or(0);
                let sources = vec![
                    format!("WinDiag {}; client={client}", crate::APP_VERSION),
                    format!(
                        "Retained frames: {}/{}; summary statistics span the session",
                        samples.len(),
                        completed
                    ),
                ];
                let report = report::RunReport {
                    started_local: format!("unix_ms:{ts}"),
                    started_utc: format!("unix_ms:{ts}"),
                    duration,
                    interval: MONITOR_INTERVAL,
                    providers: &providers,
                    source_lines: &sources,
                    notices: &notices,
                    samples: &samples,
                    series: &series,
                    stop: if clean {
                        "Остановлен штатно"
                    } else {
                        "Промежуточный снимок / неполное завершение"
                    }
                    .into(),
                    clean,
                    sampler_version: &version,
                    machine,
                };
                let path = match format.as_str() {
                    "json" => report::write_json(&report, &dir),
                    "csv" => report::write_csv(&report, &dir),
                    _ => report::write_txt(&report, &dir),
                }?;
                Ok(format!("Сохранено: {}", path.display()))
            })();
            let _ = tx.send(result);
        });
    }
    pub fn refresh(&mut self) {
        if self.running() && !self.stop.load(Ordering::Acquire) {
            self.refresh_hardware.store(true, Ordering::Release);
        } else {
            self.restart_sampler();
        }
        self.failed = None;
        self.message = "Обнаружение оборудования…".into();
    }

    fn restart_sampler(&mut self) {
        if self.running() || self.worker.is_some() {
            self.restart = true;
            self.stop.store(true, Ordering::Release);
        } else {
            self.pending = true;
        }
        self.failed = None;
        self.message = "Опрос…".into();
    }

    pub fn shutdown(&mut self) -> bool {
        use crate::lifecycle::{self, Log};
        self.stop();
        self.rx.take();
        let stopped = lifecycle::measure(Log::Shutdown, "powerlab-reader-join", || {
            let Some(worker) = self.worker.take() else {
                return true;
            };
            let deadline = Instant::now() + Duration::from_secs(8);
            while !worker.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            worker.is_finished() && worker.join().unwrap_or(false)
        });
        let aida = lifecycle::measure(Log::Shutdown, "aida64-owned-close", || {
            self.aida.try_close()
        });
        stopped && aida
    }

    pub fn next_generation(&self) -> u64 {
        self.generation.saturating_add(1)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn startup_elapsed(&self) -> u64 {
        self.run_started
            .map_or(0, |started| started.elapsed().as_secs())
    }

    pub fn error(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    pub fn waiting(&self) -> bool {
        if self.pending || self.restart || self.history.is_empty() {
            return self.failed.is_none();
        }
        if self.failed.is_some() {
            return false;
        }
        self.helper_is_starting()
    }

    fn helper_is_starting(&self) -> bool {
        !self.discovery_complete()
            && self.history.back().is_some_and(|sample| {
                sample
                    .metrics
                    .iter()
                    .any(|m| m.id == "lhm.discovery" && m.state == MetricState::NoData)
            })
    }

    fn discovery_complete(&self) -> bool {
        self.history.back().is_some_and(|sample| {
            sample.metrics.iter().any(|metric| {
                metric.id == "lhm.ready"
                    && matches!(metric.state, MetricState::Ok | MetricState::Zero)
                    && metric.usable_value().is_some()
            })
        })
    }

    pub fn last_sample_ms(&self) -> Option<u64> {
        self.history.back().map(|frame| frame.timestamp_ms)
    }

    pub fn completed_capture(&self, generation: u64) -> Option<crate::sensors::Snapshot> {
        self.captures
            .iter()
            .rev()
            .find(|frame| frame.generation == generation)
            .map(|frame| frame.snapshot.clone())
    }

    /// Return a completed, non-warmup sample whose collection window belongs to
    /// this request. If a session was sealed, only frames that began before the
    /// seal are eligible for that session.
    pub fn completed_capture_for_session(
        &self,
        generation: u64,
        requested_at_ms: u64,
        sealed_at_ms: Option<u64>,
    ) -> Option<crate::sensors::Snapshot> {
        self.captures
            .iter()
            .rev()
            .find(|frame| {
                frame.generation == generation
                    && frame.start_ms >= requested_at_ms
                    && sealed_at_ms.is_none_or(|sealed| frame.start_ms <= sealed)
                    && frame.end_ms >= requested_at_ms
            })
            .map(|frame| frame.snapshot.clone())
    }

    pub fn append_stale_b3(&self, rows: &mut Vec<crate::ui::vm::SensorMatrixRow>, ru: bool) {
        use crate::{
            power::Rail,
            ui::vm::{SensorCell, SensorMatrixRow, Tone},
        };
        use channels::Quantity;
        let now = channels::now_ms();
        for c in self
            .channels
            .iter()
            .filter(|c| !c.fresh(now) && c.metric.source != aida::SOURCE)
        {
            let Some((ts, value)) = c.last else {
                continue;
            };
            let age = format!(
                "{} {}",
                now.saturating_sub(ts) / 1000,
                if ru { "с" } else { "s" }
            );
            let missing = SensorCell::NotApplicable;
            match channels::quantity(&c.metric) {
                Some(Quantity::Voltage) if c.metric.group == Group::Motherboard => {
                    let Some(rail) = Rail::from_sensor_name(c.original_name()) else {
                        continue;
                    };
                    let (name, volts) = (rail.label(), format!("{value:.2} V"));
                    if let Some(row) = rows.iter_mut().find(|r| r.label == name) {
                        if matches!(row.volt, SensorCell::NoData) {
                            row.label = format!("{name} · {age}");
                            row.volt = SensorCell::value(volts, Tone::Idle);
                        }
                    } else {
                        rows.push(SensorMatrixRow {
                            label: format!("{name} · {age}"),
                            temp: missing.clone(),
                            volt: SensorCell::value(volts, Tone::Idle),
                            watt: missing,
                        });
                    }
                }
                Some(Quantity::Fan) => {
                    rows.push(SensorMatrixRow {
                        label: format!("{} · {value:.0} RPM · {age}", c.metric.label),
                        temp: missing.clone(),
                        volt: missing.clone(),
                        watt: missing,
                    });
                }
                _ => {}
            }
        }
    }

    pub fn source_details(&self, ui: &mut egui::Ui, ru: bool) {
        use crate::locale::structured;
        let local = |a, b| if ru { a } else { b };
        egui::CollapsingHeader::new(local("Источники датчиков", "Sensor sources"))
            .id_salt("powerlab-sources")
            .show(ui, |ui| {
                let at = channels::now_ms();
                for (device, rows) in self.devices() {
                    let good = rows.iter().filter(|row| row.fresh(at)).count();
                    let last = rows
                        .iter()
                        .filter_map(|row| row.last.map(|(ts, _)| ts))
                        .max();
                    let age = last
                        .map(|ts| {
                            format!(
                                " · {} {}",
                                at.saturating_sub(ts) / 1000,
                                local("с назад", "s ago")
                            )
                        })
                        .unwrap_or_default();
                    ui.push_id(&device, |ui| {
                        ui.collapsing(format!("{device} · {good}/{}{age}", rows.len()), |ui| {
                            for row in rows {
                                let name = row.original_name();
                                let value = row
                                    .metric
                                    .value
                                    .or(row.metric.raw_value)
                                    .map(|v| powerlab_core::ipc::format_value(v, &row.metric.unit))
                                    .unwrap_or_else(|| "—".into());
                                ui.label(format!("{name} · {value}"))
                                    .on_hover_text(row.detail(at, ru));
                            }
                        });
                    });
                }
                for p in &self.providers {
                    ui.label(format!("{} · {}", p.label, p.status))
                        .on_hover_text(p.reason.as_deref().unwrap_or(&p.detail));
                }
                for text in &self.notices {
                    ui.label(structured(ru, text));
                }
                if self.channels.limited {
                    ui.label(local(
                        "Достигнут предел хранения каналов",
                        "Channel retention limit reached",
                    ));
                }
            });
    }

    fn devices(&self) -> BTreeMap<String, Vec<&channels::Channel>> {
        let mut devices: BTreeMap<String, Vec<_>> = BTreeMap::new();
        for row in self.channels.iter() {
            let m = &row.metric;
            let hardware = m
                .label
                .split_once(" · ")
                .map(|(name, _)| name)
                .or(m.hardware.as_deref())
                .unwrap_or(&m.source);
            let device_id = m.hardware.as_deref().unwrap_or(hardware);
            let source = provider_name(m);
            devices
                .entry(format!("{hardware} [{device_id}] · {source}"))
                .or_default()
                .push(row);
        }
        devices
    }

    pub fn b3_snapshot(&self) -> crate::sensors::Snapshot {
        self.project_snapshot(channels::now_ms())
    }

    fn project_snapshot(&self, now: u64) -> crate::sensors::Snapshot {
        use crate::sensors::*;
        use channels::Quantity;
        use powerlab_core::json::Json as J;

        let timestamp = self.last_sample_ms();
        let mut snap = Snapshot {
            captured_at: timestamp
                .and_then(|ts| crate::ui::sysinfo::local_time_of_unix(ts / 1000))
                .map(crate::app::local_iso)
                .unwrap_or_default(),
            samples: self.completed,
            interval_ms: MONITOR_INTERVAL.as_millis() as u32,
            ..Default::default()
        };
        let pending: Vec<_> = self
            .channels
            .iter()
            .filter(|row| {
                row.metric.id == "lhm.discovery"
                    && row.metric.state == MetricState::NoData
                    && !self.discovery_complete()
                    || row.metric.id.starts_with("provider.")
                        && row
                            .metric
                            .reason
                            .as_deref()
                            .is_some_and(|r| r.starts_with("PROBING:"))
            })
            .map(|row| &row.metric)
            .collect();
        let phase = if self.waiting() {
            "INITIALIZING"
        } else if self.failed.is_some() {
            "ERROR"
        } else if !pending.is_empty() || self.helper_failure().is_some() {
            "PARTIAL"
        } else {
            "COMPLETE"
        };
        let pending_names: Vec<_> = if pending.is_empty() && self.waiting() {
            vec!["PowerLab supervisor/LHM"]
        } else {
            pending.iter().map(|m| m.id.as_str()).collect()
        };
        snap.providers.push(ProviderReport {
            provider: Provider::CollectorRuntime,
            state: if self.failed.is_some() {
                ProviderState::ProviderError
            } else {
                ProviderState::Partial
            },
            detail: if self.waiting() {
                format!("INITIALIZING: {}", pending_names.join(", "))
            } else {
                self.failed
                    .clone()
                    .unwrap_or_else(|| "PowerLab shared stream".into())
            },
        });
        if let Some(reason) = self.helper_failure() {
            snap.providers.push(ProviderReport {
                provider: Provider::LhmInternal,
                state: ProviderState::ProviderError,
                detail: reason.to_owned(),
            });
        }
        if let Some(metric) = self.latest.get(aida::STATUS_ID) {
            let status = aida::Status::from_metric(metric);
            snap.providers.push(ProviderReport {
                provider: Provider::Aida64,
                state: match status {
                    aida::Status::Reading => ProviderState::Available,
                    aida::Status::Starting => ProviderState::Partial,
                    aida::Status::ReadFailed | aida::Status::LaunchFailed => {
                        ProviderState::ProviderError
                    }
                    _ => ProviderState::Unavailable,
                },
                detail: metric.reason.clone().unwrap_or_else(|| {
                    format!(
                        "READING: {} channels; timestamp is the WinDiag shared-memory read time",
                        metric.value.unwrap_or_default()
                    )
                }),
            });
        }
        let frame = self.history.back();
        let device_summary: Vec<_> = self
            .devices()
            .into_iter()
            .map(|(device, rows)| {
                let last = rows
                    .iter()
                    .filter_map(|row| row.last.map(|(ts, _)| ts))
                    .max();
                let skipped: Vec<_> = rows
                    .iter()
                    .filter(|row| !row.fresh(now))
                    .map(|row| {
                        J::Object(vec![
                            ("sensor".into(), J::str(row.original_name())),
                            (
                                "reason".into(),
                                J::str(
                                    row.metric
                                        .reason
                                        .as_deref()
                                        .unwrap_or("Unconfirmed or stale"),
                                ),
                            ),
                        ])
                    })
                    .collect();
                J::Object(vec![
                    ("device".into(), J::str(&device)),
                    (
                        "read_channels".into(),
                        J::Float(rows.iter().filter(|row| row.fresh(now)).count() as f64),
                    ),
                    ("known_channels".into(), J::Float(rows.len() as f64)),
                    (
                        "last_success_unix_ms".into(),
                        last.map_or(J::Null, |ts| J::Float(ts as f64)),
                    ),
                    ("skipped_channels".into(), J::Array(skipped)),
                ])
            })
            .collect();
        snap.hardware_metadata = Some(J::Object(vec![
            ("owner".into(), J::str("WinDiag PowerLab shared stream")),
            ("collection_phase".into(), J::str(phase)),
            ("pending_providers".into(), J::Array(pending_names.into_iter().map(J::str).collect())),
            ("sample_timestamp_ms".into(), timestamp.map_or(J::Null, |ts| J::Float(ts as f64))),
            ("sample_index".into(), frame.map_or(J::Null, |s| J::Float(f64::from(s.index)))),
            ("sample_window_ms".into(), frame.map_or(J::Null, |s| J::Float(s.window_ms))),
            ("sample_generation".into(), J::Float(self.generation as f64)),
            ("series_timing".into(), self.timing.evidence()),
            ("sample_window_start_ms".into(), frame.map_or(J::Null, |s| J::Float(
                s.timestamp_ms.saturating_sub(s.window_ms.max(0.0).round() as u64) as f64
            ))),
            ("snapshot_timestamp_ms".into(), J::Float(now as f64)),
            ("retention_limit_reached".into(), J::Bool(self.channels.limited)),
            ("devices".into(), J::Array(device_summary)),
            ("channels".into(), J::Array(self.channels.iter().map(|c| c.json(now)).collect())),
            ("metrics".into(), J::Array(frame.map(|s|
                s.metrics.iter().map(powerlab_core::ipc::metric_to_json).collect()
            ).unwrap_or_default())),
            ("storage_identity".into(), J::Array(self.storage_map.iter().map(|(id, v)| J::Object(vec![
                ("provider_id".into(), J::str(id)),
                ("hardware".into(), J::str(&v.hardware)),
                ("model".into(), J::str(&v.model)),
                ("proof".into(), J::str("Exact unique SerialNumber join: MSFT_PhysicalDisk to Win32_DiskDrive; serial omitted")),
            ])).collect())),
        ]).render());

        for channel in self.channels.iter().filter(|row| row.fresh(now)) {
            let m = &channel.metric;
            let Some((ts, value)) = channel.last else {
                continue;
            };
            let kind = match channels::quantity(m) {
                Some(Quantity::Temperature) => SensorKind::Temperature,
                Some(Quantity::Voltage) => SensorKind::Voltage,
                Some(Quantity::Power) => SensorKind::Power,
                Some(Quantity::Fan) => SensorKind::Fan,
                Some(Quantity::Current) => SensorKind::Current,
                None => continue,
            };
            if !crate::sensors::plausible(kind, value) {
                continue;
            }
            let category = match m.group {
                Group::Cpu => HwCategory::Cpu,
                Group::Gpu => HwCategory::Gpu,
                Group::Memory => HwCategory::Memory,
                Group::Cooling if m.hardware.as_deref().is_some_and(|id| id.contains("/gpu")) => {
                    HwCategory::Gpu
                }
                Group::Motherboard | Group::Cooling => HwCategory::Motherboard,
                Group::Storage => HwCategory::Storage,
                _ => HwCategory::Other,
            };
            let device_id = view::device_id(m);
            let storage = self.storage_map.get(&device_id);
            snap.sensors.push(Sensor {
                provider: match provider_name(m) {
                    "LibreHardwareMonitor" => Provider::LhmInternal,
                    aida::SOURCE => Provider::Aida64,
                    _ => Provider::CollectorRuntime,
                },
                hw_name: storage.map(|v| v.model.clone()).unwrap_or_else(|| {
                    if m.source == aida::SOURCE {
                        format!("AIDA64 / {}", device_id.trim_start_matches("aida64/"))
                    } else {
                        view::device_name(m)
                    }
                }),
                hw_id: storage.map(|v| v.hardware.clone()).unwrap_or(device_id),
                category,
                sensor_id: m.sensor.clone().unwrap_or_else(|| m.id.clone()),
                name: b3_sensor_name(m),
                kind,
                value,
                min: channel.min.unwrap_or(value),
                max: channel.max.unwrap_or(value),
                samples: channel.count,
                critical_consecutive: 0,
                confidence: if kind == SensorKind::Voltage && category == HwCategory::Motherboard {
                    Confidence::Low
                } else {
                    Confidence::Medium
                },
                timestamp: format!("unix_ms:{ts}"),
            });
        }
        snap
    }

    pub fn draw(
        &mut self,
        ui: &mut egui::Ui,
        dependency: &str,
        busy: bool,
        client: &str,
    ) -> Action {
        self.dashboard(ui, dependency, busy, client)
    }
    pub fn window(
        &mut self,
        ctx: &egui::Context,
        dependency: &str,
        busy: bool,
        client: &str,
    ) -> Action {
        if !self.open {
            return Action::None;
        }
        let id = egui::ViewportId::from_hash_of("windiag-powerlab");
        if self.focus {
            ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Focus);
            self.focus = false;
        }
        if !self.geometry_loaded {
            self.geometry_loaded = true;
            #[cfg(not(test))]
            {
                self.geometry = placement::load().filter(|g| placement::visible(*g));
            }
        }
        let mut builder = egui::ViewportBuilder::default()
            .with_title("WinDiag — PowerLab")
            .with_min_inner_size([640.0, 480.0])
            .with_clamp_size_to_monitor_size(true)
            .with_resizable(true);
        if !self.viewport_created {
            self.viewport_created = true;
            if let Some(g) = self.geometry {
                builder = builder
                    .with_position(egui::pos2(g.x, g.y))
                    .with_inner_size([g.w, g.h])
                    .with_maximized(g.maximized);
            } else {
                let pos = ctx
                    .input(|i| i.viewport().outer_rect.map(|r| r.min))
                    .unwrap_or(egui::pos2(40., 40.));
                builder = builder
                    .with_position(pos)
                    .with_inner_size([1180.0, 880.0])
                    .with_maximized(true);
            }
        }
        let (result, close) = ctx.show_viewport_immediate(id, builder, |ui, class| {
            crate::app::details_text_scale(ui.style_mut());
            let info = ui.ctx().input(|i| i.viewport().clone());
            if class != egui::ViewportClass::EmbeddedWindow {
                let zoomed = info.maximized.unwrap_or(false);
                if !zoomed
                    && info.minimized != Some(true)
                    && let (Some(outer), Some(inner)) = (info.outer_rect, info.inner_rect)
                {
                    let g = placement::Geometry {
                        x: outer.min.x,
                        y: outer.min.y,
                        w: inner.width(),
                        h: inner.height(),
                        scale: ui.ctx().pixels_per_point(),
                        maximized: false,
                    };
                    if placement::Geometry::parse(&format!(
                        "{} {} {} {} {} 0",
                        g.x, g.y, g.w, g.h, g.scale
                    ))
                    .is_some()
                    {
                        self.geometry = Some(g);
                    }
                } else if let Some(g) = &mut self.geometry {
                    g.maximized = zoomed;
                }
            }
            if class == egui::ViewportClass::EmbeddedWindow {
                return (self.draw(ui, dependency, busy, client), false);
            }
            let close = info.close_requested();
            let action = crate::ui::paint::child_window_panel(ui, |ui| {
                self.draw(ui, dependency, busy, client)
            });
            (action, close)
        });
        if close {
            self.open = false;
            self.viewport_created = false;
            if let Some(g) = self.geometry {
                placement::save(g);
            }
        }
        result
    }
}
fn provider_name(metric: &Metric) -> &str {
    if metric.source.starts_with("LibreHardwareMonitor") {
        "LibreHardwareMonitor"
    } else {
        &metric.source
    }
}

fn b3_sensor_name(m: &Metric) -> String {
    match m.id.as_str() {
        "cpu.package_power" => "CPU Package".into(),
        "cpu.cores_power" => "CPU Cores".into(),
        id if id.starts_with("gpu.") && id.ends_with(".temperature") => "GPU Temperature".into(),
        id if id.starts_with("gpu.") && id.ends_with(".power") => "GPU Power".into(),
        id if id.starts_with("gpu.") && id.ends_with(".hotspot") => "GPU Hot Spot".into(),
        id if id.starts_with("gpu.") && id.ends_with(".voltage") => "GPU Core Voltage".into(),
        id if id.starts_with("storage.") && id.ends_with(".temperature") => "Temperature".into(),
        _ => m.label.split(" · ").last().unwrap_or(&m.label).into(),
    }
}

fn display_value(m: &Metric) -> String {
    let value = present::value_with_unit(m);
    if m.state == MetricState::Suspect {
        format!("Проверить: {value}")
    } else {
        value
    }
}
fn hidden_core(m: &Metric) -> bool {
    m.id.starts_with("lhm")
        && [" · Core #", " · P-Core #", " · E-Core #"]
            .iter()
            .any(|part| m.label.contains(part))
}
fn reason_ru(m: &Metric) -> String {
    let reason = m
        .reason
        .as_deref()
        .unwrap_or("Источник не предоставил значение");
    if reason.contains("ACCESS_DENIED") || reason.contains("Win32 5") {
        "Нет доступа к защищённому датчику. Требуются разрешённые права чтения.".into()
    } else if reason.contains("SMART") {
        "Источник LHM отключён: его чтение может менять настройки SMART. Используется Windows Storage.".into()
    } else if m.state == MetricState::Unsupported {
        "Датчик не поддерживается этим источником; это не признак неисправности.".into()
    } else {
        reason.into()
    }
}
fn sample_memory(sample: &Sample) -> usize {
    std::mem::size_of::<Sample>()
        + sample.metrics.capacity() * std::mem::size_of::<Metric>()
        + sample
            .metrics
            .iter()
            .map(|m| {
                m.id.capacity()
                    + m.label.capacity()
                    + m.unit.capacity()
                    + m.source.capacity()
                    + m.reason.as_ref().map_or(0, String::capacity)
                    + m.sensor.as_ref().map_or(0, String::capacity)
                    + m.hardware.as_ref().map_or(0, String::capacity)
                    + m.raw_unit.as_ref().map_or(0, String::capacity)
                    + m.notes.capacity() * std::mem::size_of::<String>()
                    + m.notes.iter().map(String::capacity).sum::<usize>()
            })
            .sum::<usize>()
}

const PINNED_RUNTIME: &str = include_str!("../../third_party/powerlab-runtime/SHA256SUMS.json");
fn verify_runtime(
    program: &std::path::Path,
    prepared: Option<&crate::portable::Prepared>,
) -> Result<Vec<std::fs::File>, String> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    };
    if program.file_name().and_then(|name| name.to_str()) != Some("powerlab-sampler.exe") {
        return Err("Не подтверждён файл запуска PowerLab".into());
    }
    let root = program.parent().ok_or("Каталог sampler недоступен")?;
    let manifest = powerlab_core::json::Json::parse(PINNED_RUNTIME).map_err(|e| e.to_string())?;
    let items = manifest.as_object().ok_or("Invalid pinned manifest")?;
    let mut locks = Vec::new();
    for (name, value) in items {
        let expected = value.as_str().ok_or("Invalid pinned SHA256")?;
        let path = root.join(name);
        if let Some(prepared) = prepared {
            // The prepared payload already holds read handles on these exact
            // bytes. Require agreement between both independently pinned manifests.
            if !prepared.has_verified_hash(&path, expected) {
                return Err(format!("Манифесты PowerLab не совпадают: {name}"));
            }
            continue;
        }
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|e| format!("Компонент PowerLab {name}: {e}"))?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file()
            || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || !crate::content_hash::sha256(&mut file)
                .map_err(|e| e.to_string())?
                .eq_ignore_ascii_case(expected)
        {
            return Err(format!("Не подтверждена целостность PowerLab: {name}"));
        }
        locks.push(file);
    }
    Ok(locks)
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    #[test]
    fn engineering_timing_uses_valid_frames_and_exposes_sampling_gaps() {
        let mut timing = SamplingTiming::default();
        let mut sample = fixture_sample();
        let start = sample.timestamp_ms;
        for ordinal in 0..288 {
            sample.timestamp_ms = start + ordinal * 3_000;
            timing.observe(&sample);
        }
        let data: serde_json::Value = serde_json::from_str(&timing.evidence().render()).unwrap();
        assert_eq!(data["elapsed_ms"].as_f64(), Some(861_000.0));
        assert_eq!(data["mean_interval_ms"].as_f64(), Some(3_000.0));
        let last = sample.timestamp_ms;
        sample.metrics.clear();
        sample.timestamp_ms = last + 3_000;
        timing.observe(&sample);
        sample = fixture_sample();
        sample.timestamp_ms = last + 6_400;
        timing.observe(&sample);
        let data: serde_json::Value = serde_json::from_str(&timing.evidence().render()).unwrap();
        assert_eq!(data["gaps"].as_f64(), Some(1.0));
        assert_eq!(data["invalid_frames"].as_f64(), Some(1.0));
        assert_eq!(data["max_interval_ms"].as_f64(), Some(6_400.0));
    }

    #[test]
    #[ignore = "Read-only actual Windows sampler; explicit opt-in"]
    fn actual_embedded_reader_spike() {
        let mut m = Monitor::default();
        m.runtime = Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("third_party/powerlab-runtime/powerlab-sampler.exe"),
        );
        m.start();
        let deadline = Instant::now() + Duration::from_secs(20);
        while m.samples() < 4 && m.running() && Instant::now() < deadline {
            m.pump();
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(m.samples() >= 4, "{}", m.message);
        assert!(m.latest.values().any(|x| x.usable_value().is_some()));
        let t = Instant::now();
        m.stop();
        assert!(t.elapsed() < Duration::from_millis(20));
        while m.running() && Instant::now() < deadline {
            m.pump();
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!m.running(), "reader did not finish");
        assert!(m.clean, "{}", m.message);
    }
}

#[cfg(test)]
mod acceptance_tests;

fn hidden_duplicate(m: &Metric, all: &BTreeMap<String, Metric>) -> bool {
    if (m.id.starts_with("lhm/ram/") || m.id.starts_with("lhm/vram/"))
        && all
            .keys()
            .any(|id| id.starts_with("ram.") && !id.starts_with("ram.module."))
    {
        return true;
    }
    if m.id.starts_with("lhm/") && (m.label.contains("D3D ") || m.label.contains("D3D·")) {
        return true;
    }
    false
}
#[cfg(test)]
mod offscreen;

#[cfg(test)]
pub(crate) fn fixture_sample() -> Sample {
    let mut m = Metric::measured(
        "cpu.package_power",
        "CPU Package",
        Group::Cpu,
        "W",
        20.,
        "fixture",
    );
    m.timestamp_ms = channels::now_ms();
    m.sensor = Some("PKG".into());
    m.hardware = Some("cpu/0".into());
    Sample {
        index: 1,
        timestamp_ms: m.timestamp_ms,
        window_ms: MONITOR_INTERVAL.as_millis() as f64,
        elapsed_ms: 0.,
        warmup: false,
        metrics: vec![m],
    }
}

#[cfg(test)]
pub(crate) fn test_event() -> supervisor::SamplerEvent {
    supervisor::SamplerEvent::Sample(Box::new(fixture_sample()))
}

pub fn portable_probe(evidence: &std::path::Path) -> Result<(), String> {
    std::fs::create_dir_all(evidence).map_err(|e| e.to_string())?;
    let mut m = Monitor::default();
    m.report_dir = evidence.join("Reports");
    let run = |m: &mut Monitor, wanted: usize| -> Result<(), String> {
        m.start();
        let end = Instant::now() + Duration::from_secs(55);
        while m.samples() < wanted && m.running() && Instant::now() < end {
            m.pump();
            std::thread::sleep(Duration::from_millis(10));
        }
        m.stop();
        let end = Instant::now() + Duration::from_secs(15);
        while m.running() && Instant::now() < end {
            m.pump();
            std::thread::sleep(Duration::from_millis(10));
        }
        if m.running() || !m.clean || m.samples() < wanted {
            return Err(format!("Monitor: {} samples; {}", m.samples(), m.message));
        }
        Ok(())
    };
    run(&mut m, 4)?;
    let original = m.samples();
    m.open_window();
    m.open = false;
    m.open_window();
    if m.samples() != original {
        return Err("Session lost on reopening".into());
    }
    for _ in 0..2 {
        for format in ["txt", "json", "csv"] {
            m.export(format, "Проверка одиночного EXE");
            let until = Instant::now() + Duration::from_secs(15);
            while m.saving() && Instant::now() < until {
                m.pump();
                std::thread::sleep(Duration::from_millis(10));
            }
            if m.saving() || !m.message.starts_with("Сохранено:") {
                return Err(m.message.clone());
            }
        }
    }
    run(&mut m, original + 3)?;
    let mut capture =
        std::fs::File::create(evidence.join("samples.jsonl")).map_err(|e| e.to_string())?;
    use std::io::Write;
    for sample in &m.history {
        writeln!(capture, "{}", ipc_sample_json(sample)).map_err(|e| e.to_string())?;
    }
    std::fs::write(
        evidence.join("portable-live.txt"),
        format!(
            "version={}\nsamples={}\nclean={}\nexports=6\nsession_preserved=true\n",
            crate::APP_VERSION,
            m.samples(),
            m.clean
        ),
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}
fn ipc_sample_json(sample: &Sample) -> String {
    powerlab_core::ipc::sample_to_json(sample).render()
}

#[cfg(test)]
#[test]
fn history150_discards_oldest_without_resetting_session() {
    let mut monitor = Monitor::default();
    let mut frame = fixture_sample();
    frame.metrics[0].notes.push("a".repeat(60 * 1024));
    for _ in 0..2400 {
        frame.timestamp_ms += 3000;
        frame.metrics[0].timestamp_ms = frame.timestamp_ms;
        monitor.replay_sample(frame.clone());
        assert!(monitor.bytes <= 64 * 1024 * 1024);
    }
    assert_eq!(monitor.completed, 2400);
    assert!(monitor.history.front().unwrap().index > 1000);
    assert_eq!(monitor.history.back().unwrap().index, 2400);
    assert_eq!(
        monitor.bytes,
        monitor
            .history
            .iter()
            .map(|s| sample_memory(s))
            .sum::<usize>()
    );
}
