//! Existing worker IPC, with independent bounded query-only source processes.
//! Query workers and the separately supervised monitor-only LHM helper.
use super::*;
use crate::supervisor::{SamplerEvent, Supervisor, SupervisorConfig};
use powerlab_core::ipc::{Group, Metric, MetricState, ProviderStatus, Sample};
const SOURCES: [&str; 6] = [
    "pdh",
    "nvml",
    "battery",
    "facts",
    "battery-detail",
    "storage",
];
struct Source {
    id: &'static str,
    supervisor: Option<Supervisor>,
    latest: Option<Box<Sample>>,
    failure: Option<String>,
    last_index: u32,
    released: bool,
}
fn ttl(id: &str, interval: Duration) -> u64 {
    match id {
        "facts" => 3_700_000,
        "storage" | "battery-detail" => 65_000,
        _ => interval.as_millis().saturating_mul(3).max(5_000) as u64,
    }
}
fn retained(source: &Source, now: u64, interval: Duration) -> Vec<Metric> {
    let Some(sample) = source.latest.as_ref() else {
        let mut m = Metric::unavailable(
            &format!("provider.{}", source.id),
            source.id,
            Group::System,
            "",
            if source.failure.is_some() {
                MetricState::Error
            } else {
                MetricState::NoData
            },
            source
                .failure
                .as_deref()
                .unwrap_or("PROBING: first query has not completed"),
            source.id,
        );
        m.timestamp_ms = now;
        m.sensor = Some(format!("provider/{}", source.id));
        m.hardware = Some("windows/system".into());
        return vec![m];
    };
    sample.metrics.iter().cloned().map(|mut m| {
        let stale = m.timestamp_ms == 0 || now < m.timestamp_ms || now - m.timestamp_ms > ttl(source.id, interval);
        if sample.warmup && m.state.has_value() {
            m.state = MetricState::NoData;
            m.value = None;
            m.raw_value = None;
            m.reason = Some("WARMUP: source has not completed its first full measurement window".into());
        }
        if source.failure.is_some() || stale {
            m.state = MetricState::Error;
            m.value = None;
            m.raw_value = None;
            m.reason = Some(source.failure.clone().unwrap_or_else(|| format!(
                "STALE: source timestamp {} exceeds freshness budget {} ms (or clock changed)", m.timestamp_ms, ttl(source.id, interval))));
        }
        m
    }).collect()
}
fn statuses(sources: &[Source]) -> Vec<ProviderStatus> {
    let mut rows: Vec<_> = sources.iter().map(|s| ProviderStatus {
        id: s.id.into(), label: s.id.into(),
        status: if s.failure.is_some() { "error" } else { "partial" }.into(),
        detail: "Independent query-only worker; per-metric status and source timestamp are authoritative".into(),
        reason: s.failure.clone(),
    }).collect();
    rows.push(ProviderStatus{id:"lhm".into(),label:"LibreHardwareMonitor / PawnIO".into(),status:"partial".into(),
        detail:"Independent monitor-only helper; per-channel access/errors are authoritative".into(),
        reason:Some("Protected channels require actual elevated reader and compatible existing PawnIO; no automatic install".into())});
    rows
}
pub(super) fn run(
    options: &Options,
    writer: &mut Box<dyn Write>,
    reader: &mut dyn BufRead,
    commands: &mut CommandChannel,
) -> Result<ExitCode, String> {
    let program = std::env::current_exe().map_err(|e| e.to_string())?;
    let started = Instant::now();
    let mut sources = Vec::new();
    let mut stop_requested = false;
    let mut hardware_helper = options
        .fault
        .is_none()
        .then(|| crate::lhm::Helper::start(options.interval));
    for id in SOURCES {
        if commands.poll(reader)?.is_some() {
            stop_requested = true;
            break;
        }
        // Every child sends hello before provider startup. Startup does not run on the GUI thread.
        let mut config = SupervisorConfig::new(&program);
        config.provider = Some(id.into());
        config.interval = options.interval;
        config.handshake_timeout = Duration::from_secs(2);
        config.heartbeat_timeout =
            Duration::from_millis(ttl(id, options.interval).clamp(5_000, 35_000))
                .max(options.interval.saturating_mul(3));
        config.stop_grace = Duration::from_millis(600);
        if let Some(fault) = options
            .fault
            .as_deref()
            .and_then(|s| s.strip_prefix("mux:"))
        {
            if let Some((target, fault)) = fault.split_once(':') {
                if target == id {
                    if fault == "never-hello" {
                        config.hang = Some(fault.into());
                    } else {
                        config.fault = Some(fault.into());
                    }
                }
            }
        }
        let (supervisor, failure) = match Supervisor::start(config) {
            Ok(s) => (Some(s), None),
            Err(e) => (None, Some(format!("ERROR: source startup: {e}"))),
        };
        sources.push(Source {
            id,
            supervisor,
            latest: None,
            failure,
            last_index: 0,
            released: false,
        });
    }
    send(
        writer,
        &SamplerMessage::Providers {
            version: PROTOCOL_VERSION,
            providers: statuses(&sources),
        },
    )?;
    send(writer, &SamplerMessage::Notice { version: PROTOCOL_VERSION, notice: Notice { level: "info".into(), text:
        "Source isolation enabled: PDH, NVML, battery, CIM facts, battery details, Windows Storage. No automatic retries after a failed worker; Stop/Start explicitly starts a new session. Slow facts retain their source timestamps.".into() } })?;
    let mut index = 0u32;
    let mut deadline = Instant::now() + options.interval;
    let mut previous_frame_ms = provider::now_ms();
    loop {
        if stop_requested
            || commands.poll(reader)?.is_some()
            || (!options.duration.is_zero() && started.elapsed() >= options.duration)
        {
            break;
        }
        if std::mem::take(&mut commands.refresh_hardware) {
            if let Some(helper) = &mut hardware_helper {
                helper.refresh();
            }
        }
        for source in &mut sources {
            let mut failure = None;
            for _ in 0..8 {
                let event = source
                    .supervisor
                    .as_mut()
                    .and_then(|s| s.poll(Duration::ZERO));
                match event {
                    Some(SamplerEvent::Sample(sample)) => {
                        if sample.index != source.last_index.saturating_add(1) {
                            failure = Some("ERROR: non-monotonic source sample sequence".into());
                            break;
                        }
                        source.last_index = sample.index;
                        source.latest = Some(sample);
                    }
                    Some(SamplerEvent::Stopped(reason)) => {
                        failure = Some(reason.describe());
                        break;
                    }
                    Some(SamplerEvent::Notice { level, text }) => {
                        send(
                            writer,
                            &SamplerMessage::Notice {
                                version: PROTOCOL_VERSION,
                                notice: Notice {
                                    level,
                                    text: format!("{}: {text}", source.id),
                                },
                            },
                        )?;
                    }
                    Some(_) => {}
                    None => break,
                }
            }
            if let Some(failure) = failure {
                source.failure = Some(failure.clone());
                // All enabled workers use query-only OS/vendor APIs, with no owned EC/SMBus transaction.
                source.released = source
                    .supervisor
                    .as_ref()
                    .is_some_and(|s| !s.is_running() && s.active_processes() == Ok(0));
                source.supervisor.take();
                send(
                    writer,
                    &SamplerMessage::Notice {
                        version: PROTOCOL_VERSION,
                        notice: Notice {
                            level: "error".into(),
                            text: format!("{} stopped; no automatic restart: {failure}", source.id),
                        },
                    },
                )?;
            }
        }
        let scheduled = Instant::now() >= deadline;
        let requested = std::mem::take(&mut commands.sample_now);
        if scheduled || requested {
            index = index.checked_add(1).ok_or("sample index exhausted")?;
            let cycle = Instant::now();
            let now = provider::now_ms();
            let mut metrics = Vec::new();
            let mut ids = std::collections::BTreeSet::new();
            for source in &sources {
                for metric in retained(source, now, options.interval) {
                    if !ids.insert(metric.id.clone()) {
                        return Err(format!("duplicate metric identity: {}", metric.id));
                    }
                    metrics.push(metric);
                }
            }
            if let Some(helper) = hardware_helper.as_mut() {
                for metric in helper.metrics(now) {
                    if !ids.insert(metric.id.clone()) {
                        return Err(format!("duplicate hardware metric: {}", metric.id));
                    }
                    metrics.push(metric);
                }
            }
            // The aggregate frame has its own window. Child timestamps and
            // their independent windows must not be relabelled as aggregate time.
            // An extra frame is an instantaneous view. It must not shift the
            // cadence or window of the regular three-second stream.
            let window_ms = if requested {
                0.0
            } else {
                now.saturating_sub(previous_frame_ms) as f64
            };
            if scheduled {
                previous_frame_ms = now;
            }
            let sample = Sample {
                index,
                timestamp_ms: now,
                window_ms,
                // Container frames have no shared hardware window. Each source's warm-up is invalidated in retained().
                warmup: false,
                elapsed_ms: cycle.elapsed().as_secs_f64() * 1000.0,
                metrics,
            };
            send(
                writer,
                &SamplerMessage::Sample {
                    version: PROTOCOL_VERSION,
                    sample,
                },
            )?;
            if scheduled {
                deadline = Instant::now() + options.interval; // no catch-up burst or overlapping polls
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    if let Some(helper) = &mut hardware_helper {
        helper.begin_close();
    }
    for source in &mut sources {
        if let Some(s) = source.supervisor.as_mut() {
            s.begin_stop();
        }
    }
    let mut stop_details = Vec::new();
    // Bounded by each supervisor; no new measurements or restarts during shutdown.
    for source in &mut sources {
        if let Some(mut s) = source.supervisor.take() {
            loop {
                if let Some(reason) = s.poll_stop(Duration::from_millis(10)) {
                    // Bye.clean describes resource release, not whether a cancelled read finished normally.
                    // Only query-only children can take this path. No EC/SMBus transaction is enabled.
                    let deadline = Instant::now() + Duration::from_millis(200);
                    let mut active = s.active_processes();
                    while active != Ok(0) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(10));
                        active = s.active_processes();
                    }
                    source.released =
                        resources_released(!s.is_running(), active.as_ref().ok().copied());
                    if !reason.is_clean() || !source.released {
                        let detail = format!(
                            "{}: {}; resource release confirmed={}",
                            source.id,
                            reason.describe(),
                            source.released
                        );
                        send(
                            writer,
                            &SamplerMessage::Notice {
                                version: PROTOCOL_VERSION,
                                notice: Notice {
                                    level: if source.released { "warning" } else { "error" }.into(),
                                    text: detail.clone(),
                                },
                            },
                        )?;
                        stop_details.push(detail);
                    }
                    break;
                }
            }
        }
    }
    let helper_closed = hardware_helper.as_mut().map_or(true, |helper| {
        match helper.finish_close(Duration::from_secs(3)) {
            Ok(()) => true,
            Err(detail) => {
                stop_details.push(detail);
                false
            }
        }
    });
    send(
        writer,
        &SamplerMessage::Bye {
            version: PROTOCOL_VERSION,
            reason: if stop_details.is_empty() {
                "source workers stopped normally".into()
            } else {
                format!("source workers stopped; {}", stop_details.join("; "))
            },
            samples: index,
            clean: helper_closed && sources.iter().all(|s| s.released),
        },
    )?;
    Ok(ExitCode::SUCCESS)
}
fn resources_released(process_exit_confirmed: bool, job_active: Option<u32>) -> bool {
    process_exit_confirmed && job_active == Some(0)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn source() -> Source {
        let mut m = Metric::measured("cpu.load", "CPU", Group::Cpu, "%", 8.0, "pdh");
        m.timestamp_ms = 10000;
        Source {
            id: "pdh",
            supervisor: None,
            failure: None,
            last_index: 1,
            released: false,
            latest: Some(Box::new(Sample {
                index: 1,
                timestamp_ms: 10000,
                window_ms: 1000.0,
                elapsed_ms: 1.0,
                warmup: false,
                metrics: vec![m],
            })),
        }
    }
    #[test]
    fn stale_never_republishes_value_or_raw() {
        let s = source();
        let m = retained(&s, 16000, Duration::from_secs(1)).remove(0);
        assert_eq!(m.state, MetricState::Error);
        assert_eq!(m.value, None);
        assert_eq!(m.raw_value, None);
        assert_eq!(m.timestamp_ms, 10000);
        assert!(m.reason.unwrap().contains("STALE"));
    }
    #[test]
    fn failed_source_isolated_from_healthy_source() {
        let mut bad = source();
        bad.failure = Some("TIMEOUT: test".into());
        assert_eq!(
            retained(&bad, 10001, Duration::from_secs(1))[0].state,
            MetricState::Error
        );
        assert_eq!(
            retained(&source(), 10001, Duration::from_secs(1))[0].value,
            Some(8.0)
        );
    }
    #[test]
    fn backward_clock_invalidates_current_value() {
        assert_eq!(
            retained(&source(), 9999, Duration::from_secs(1))[0].value,
            None
        );
    }
    #[test]
    fn startup_is_not_zero_or_success() {
        let mut s = source();
        s.latest = None;
        let m = retained(&s, 10001, Duration::from_secs(1)).remove(0);
        assert_eq!(m.state, MetricState::NoData);
        assert_eq!(m.value, None);
    }
    #[test]
    fn warmup_is_per_source_and_cannot_hide_healthy_gpu() {
        let mut a = source();
        a.latest.as_mut().unwrap().warmup = true;
        assert_eq!(retained(&a, 10001, Duration::from_secs(1))[0].value, None);
        let mut gpu = source();
        gpu.id = "nvml";
        assert_eq!(
            retained(&gpu, 10001, Duration::from_secs(1))[0].value,
            Some(8.0)
        );
    }
    #[test]
    fn clean_resource_flag_requires_confirmed_exit_and_empty_job() {
        assert!(resources_released(true, Some(0)));
        assert!(!resources_released(false, Some(0)));
        assert!(!resources_released(true, Some(1)));
        assert!(!resources_released(true, None));
    }
}
