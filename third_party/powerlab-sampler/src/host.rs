//! Temporary headless LIVE acceptance entrypoint. Reuses the existing supervisor.
mod contract;
#[allow(dead_code)]
#[path = "../../gui/src/job.rs"]
mod job;
#[allow(dead_code)]
#[path = "../../gui/src/selftest.rs"]
mod selftest;
#[allow(dead_code)]
#[path = "../../gui/src/supervisor.rs"]
mod supervisor;
use contract::{num, obj, text, Request};
use powerlab_core::{ipc::Metric, json::Json};
use std::{
    io::{Seek, Write},
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use supervisor::{SamplerEvent, StopReason, Supervisor, SupervisorConfig};
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("PowerLab: {e}");
            std::process::ExitCode::from(2)
        }
    }
}
fn emit(out: &mut std::fs::File, v: Json) -> Result<(), String> {
    let line = v.render();
    if out.stream_position().map_err(|e| e.to_string())? + line.len() as u64 > 268435456 {
        return Err("diagnostic output exceeds 256 MiB safety budget".into());
    }
    writeln!(out, "{}", line)
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}
struct Source {
    id: String,
    supervisor: Option<Supervisor>,
    count: u32,
    last_index: u32,
    stopping: bool,
    done: bool,
    latest: Vec<Metric>,
    result: String,
    clean: bool,
    protocol_errors: u64,
}
fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let worker = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("powerlab-sampler.exe");
    if args == ["--selftest"] {
        return if selftest::run(&worker) {
            Ok(())
        } else {
            Err("lifecycle selftest failed".into())
        };
    }
    if args.len() != 4 || args[0] != "--request" || args[2] != "--output" {
        return Err(
            "Usage: powerlab-acceptance --request absolute.json --output new.jsonl | --selftest"
                .into(),
        );
    }
    let input = PathBuf::from(&args[1]);
    let output = PathBuf::from(&args[3]);
    if !input.is_absolute() || !output.is_absolute() {
        return Err("request/output paths must be absolute".into());
    }
    if std::fs::metadata(&input).map_err(|e| e.to_string())?.len() > 65536 {
        return Err("request too large".into());
    }
    let req = Request::parse(&std::fs::read_to_string(input).map_err(|e| e.to_string())?)?;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output)
        .map_err(|e| e.to_string())?;
    let started = Instant::now();
    let session = format!("{}-{}", now(), std::process::id());
    emit(
        &mut out,
        obj([
            ("schema_version", num(1)),
            ("event", text("request_accepted")),
            ("session_id", text(&session)),
            ("samples_per_provider", num(req.count as u64)),
            ("interval_ms", num(req.interval)),
            (
                "safety_mode",
                text("query-only; no driver install, elevation or stress workload"),
            ),
        ]),
    )?;
    emit(
        &mut out,
        obj([
            ("schema_version", num(1)),
            ("event", text("capability_detection")),
            ("unavailable_channels", contract::missing_catalog()),
        ]),
    )?;
    let mut sources = vec![];
    for id in &req.providers {
        let mut c = SupervisorConfig::new(&worker);
        c.provider = Some(id.clone());
        c.interval = Duration::from_millis(req.interval);
        c.handshake_timeout = Duration::from_secs(2);
        c.heartbeat_timeout = Duration::from_secs(
            if ["facts", "battery-detail", "storage"].contains(&id.as_str()) {
                30
            } else {
                4
            },
        );
        c.stop_grace = Duration::from_millis(600);
        if let Some((_, f)) = req.faults.iter().find(|(p, _)| p == id) {
            if f == "never-hello" {
                c.hang = Some(f.clone())
            } else {
                c.fault = Some(f.clone())
            }
        }
        let (supervisor, result) = match Supervisor::start(c) {
            Ok(s) => (Some(s), String::new()),
            Err(e) => (None, e),
        };
        let done = supervisor.is_none();
        emit(
            &mut out,
            obj([
                ("event", text("source_start")),
                ("source", text(id)),
                ("state", text(if done { "ERROR" } else { "PROBING" })),
                ("reason", text(&result)),
            ]),
        )?;
        sources.push(Source {
            id: id.clone(),
            supervisor,
            count: 0,
            last_index: 0,
            stopping: false,
            done,
            latest: vec![],
            result,
            clean: false,
            protocol_errors: 0,
        });
    }
    let mut cancelled = false;
    let mut timed_out = false;
    while sources.iter().any(|s| !s.done) {
        cancelled |= req.cancel.as_ref().is_some_and(|p| p.exists());
        timed_out |= started.elapsed().as_millis() >= req.timeout as u128;
        for s in sources.iter_mut().filter(|s| !s.done) {
            let sup = s.supervisor.as_mut().ok_or("missing supervisor")?;
            if (cancelled || timed_out || s.count >= req.count) && !s.stopping {
                sup.begin_stop();
                s.stopping = true;
            }
            if s.stopping {
                if let Some(reason) = sup.poll_stop(Duration::ZERO) {
                    finish(s, reason, &mut out)?;
                }
                continue;
            }
            for _ in 0..16 {
                let Some(event) = s.supervisor.as_mut().unwrap().poll(Duration::ZERO) else {
                    break;
                };
                match event {
                    SamplerEvent::Sample(sample) => {
                        if sample.index != s.last_index + 1 {
                            let r = s.supervisor.as_mut().unwrap().terminate_with(
                                StopReason::Protocol(format!(
                                    "sample sequence {} after {}",
                                    sample.index, s.last_index
                                )),
                            );
                            finish(s, r, &mut out)?;
                            break;
                        }
                        s.last_index = sample.index;
                        s.count += 1;
                        s.latest = sample.metrics.clone();
                        emit(
                            &mut out,
                            obj([
                                ("schema_version", num(1)),
                                ("event", text("measurement")),
                                ("session_id", text(&session)),
                                ("source", text(&s.id)),
                                ("index", num(s.count as u64)),
                                ("window_ms", Json::Float(sample.window_ms)),
                                ("warmup", Json::Bool(sample.warmup)),
                                (
                                    "measurements",
                                    Json::Array(
                                        sample
                                            .metrics
                                            .iter()
                                            .map(|m| contract::measurement(m, now()))
                                            .collect(),
                                    ),
                                ),
                            ]),
                        )?;
                        if s.count >= req.count {
                            s.supervisor.as_mut().unwrap().begin_stop();
                            s.stopping = true;
                            break;
                        }
                    }
                    SamplerEvent::Stopped(reason) => {
                        finish(s, reason, &mut out)?;
                        break;
                    }
                    SamplerEvent::Notice {
                        level,
                        text: message,
                    } => emit(
                        &mut out,
                        obj([
                            ("event", text("diagnostic")),
                            ("source", text(&s.id)),
                            ("level", text(&level)),
                            ("message", text(&message)),
                        ]),
                    )?,
                    SamplerEvent::Providers(p) => emit(
                        &mut out,
                        obj([
                            ("event", text("provider_discovery")),
                            ("source", text(&s.id)),
                            (
                                "providers",
                                Json::Array(
                                    p.iter()
                                        .map(|p| {
                                            obj([
                                                ("id", text(&p.id)),
                                                ("state", text(&p.status)),
                                                ("detail", text(&p.detail)),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                        ]),
                    )?,
                    SamplerEvent::Hello { .. } => {}
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let all_clean = sources.iter().all(|s| s.clean);
    let all_samples = sources.iter().all(|s| s.count == req.count);
    let protocol_errors: u64 = sources.iter().map(|s| s.protocol_errors).sum();
    let profile = sources
        .iter()
        .flat_map(|s| &s.latest)
        .find(|m| m.id == "system.profile")
        .and_then(|m| m.notes.first())
        .cloned()
        .unwrap_or("UNKNOWN".into());
    emit(
        &mut out,
        obj([
            ("schema_version", num(1)),
            ("event", text("session_result")),
            ("session_id", text(&session)),
            (
                "execution",
                text(if timed_out {
                    "TIMEOUT"
                } else if cancelled {
                    "CANCELLED"
                } else if all_clean && all_samples && protocol_errors > 0 {
                    "COMPLETED_WITH_WARNINGS"
                } else if all_clean && all_samples {
                    "COMPLETED"
                } else {
                    "PARTIAL"
                }),
            ),
            ("coverage", text("PARTIAL")),
            ("device_profile", text(&profile)),
            ("elapsed_ms", num(started.elapsed().as_millis() as u64)),
            (
                "providers",
                Json::Array(
                    sources
                        .iter()
                        .map(|s| {
                            obj([
                                ("id", text(&s.id)),
                                ("samples", num(s.count as u64)),
                                ("protocol_errors", num(s.protocol_errors)),
                                ("clean_exit", Json::Bool(s.clean)),
                                ("reason", text(&s.result)),
                                (
                                    "latest_measurements",
                                    Json::Array(
                                        s.latest
                                            .iter()
                                            .map(|m| contract::measurement(m, now()))
                                            .collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]),
    )?;
    println!(
        "{}",
        obj([
            ("output", text(&output.to_string_lossy())),
            ("all_workers_clean", Json::Bool(all_clean)),
            ("all_samples", Json::Bool(all_samples)),
            ("cancelled", Json::Bool(cancelled)),
            ("timeout", Json::Bool(timed_out))
        ])
        .render()
    );
    if (!all_clean || timed_out) && req.faults.is_empty() {
        Err("session incomplete; see retained JSONL evidence".into())
    } else {
        Ok(())
    }
}
fn finish(s: &mut Source, reason: StopReason, out: &mut std::fs::File) -> Result<(), String> {
    let sup = s.supervisor.as_ref().ok_or("supervisor absent")?;
    let active = sup.active_processes();
    s.protocol_errors = sup.protocol_errors();
    s.clean = reason.is_clean() && active == Ok(0);
    s.result = format!("{}; active_processes={active:?}", reason.describe());
    s.done = true;
    for line in sup.diagnostics() {
        emit(
            out,
            obj([
                ("event", text("diagnostic")),
                ("source", text(&s.id)),
                ("message", text(&line)),
            ]),
        )?;
    }
    // No stale valid values remain in the latest result when a worker fails.
    if !s.clean {
        for m in &mut s.latest {
            m.state = powerlab_core::ipc::MetricState::Error;
            m.value = None;
            m.reason = Some(s.result.clone());
        }
    }
    emit(
        out,
        obj([
            ("event", text("source_exit")),
            ("source", text(&s.id)),
            ("samples", num(s.count as u64)),
            ("clean_exit", Json::Bool(s.clean)),
            ("reason", text(&s.result)),
        ]),
    )
}
