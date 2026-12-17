use super::*;
fn sample(i: u32, value: f64) -> Sample {
    let now = channels::now_ms();
    let timestamp_ms = now.saturating_sub(3u64.saturating_sub(i as u64));
    let mut m = Metric::measured(
        "cpu.package_power",
        "CPU Package",
        Group::Cpu,
        "W",
        value,
        "fixture",
    );
    m.timestamp_ms = timestamp_ms;
    m.sensor = Some("PKG".into());
    m.hardware = Some("cpu/0".into());
    Sample {
        index: i,
        timestamp_ms,
        window_ms: 3000.,
        elapsed_ms: 3000.,
        warmup: false,
        metrics: vec![m],
    }
}
#[test]
fn close_reopen_preserves_measurements_and_client_export() {
    let mut m = Monitor::default();
    m.apply(SamplerEvent::Sample(Box::new(sample(1, 20.))));
    m.open_window();
    m.stop();
    m.open = false;
    m.open_window();
    assert!(m.open);
    assert_eq!(m.samples(), 1);
    assert!(m.focus);
}
#[test]
fn rights_preserves_session_and_never_automatically_installs() {
    let mut m = Monitor::default();
    m.apply(SamplerEvent::Sample(Box::new(sample(1, 20.))));
    m.request_rights();
    assert!(m.pending && m.elevated);
    assert_eq!(m.samples(), 1);
    let code = include_str!("elevation.rs");
    assert!(!code.contains("PawnIO_setup"));
    assert!(!code.contains("TerminateProcess"));
}
#[test]
fn b3_consumes_same_stream_with_raw_provenance() {
    let mut m = Monitor::default();
    m.apply(SamplerEvent::Sample(Box::new(sample(1, 20.))));
    let b = m.b3_snapshot();
    assert_eq!(b.sensors.len(), 1);
    assert_eq!(b.sensors[0].value, 20.);
    assert!(b.hardware_metadata.unwrap().contains("cpu.package_power"));
}
#[test]
fn duplicate_timestamps_do_not_bias_statistics() {
    let mut m = Monitor::default();
    let s = sample(1, 20.);
    m.apply(SamplerEvent::Sample(Box::new(s.clone())));
    m.apply(SamplerEvent::Sample(Box::new(s)));
    assert_eq!(m.series["cpu.package_power"].count, 1);
    assert_eq!(m.samples(), 2);
}
#[test]
fn error_cannot_become_zero_in_b3_or_display() {
    let mut s = sample(1, 0.);
    s.metrics[0].state = MetricState::Error;
    s.metrics[0].value = None;
    s.metrics[0].reason = Some("mock PDH malformed".into());
    let mut m = Monitor::default();
    m.apply(SamplerEvent::Sample(Box::new(s)));
    assert!(m.b3_snapshot().sensors.is_empty());
    assert!(!display_value(&m.latest["cpu.package_power"]).contains("0 W"));
}
#[test]
fn bounded_notices_retain_errors_over_info() {
    let mut m = Monitor::default();
    m.notice("error: keep".into());
    for i in 0..1000 {
        m.notice(format!("info: {i}"))
    }
    assert_eq!(m.notices.len(), 240);
    assert!(m.notices.iter().any(|x| x == "error: keep"));
}
#[test]
fn resume_monotonic_sequence_and_full_history() {
    let mut m = Monitor::default();
    for i in 1..=3 {
        m.apply(SamplerEvent::Sample(Box::new(sample(i, i as f64))));
    }
    m.apply(SamplerEvent::Stopped(supervisor::StopReason::OperatorStop));
    m.apply(SamplerEvent::Sample(Box::new(sample(1, 9.))));
    assert_eq!(m.history.back().unwrap().index, 4);
    assert_eq!(m.series["cpu.package_power"].max, Some(9.));
}
#[test]
fn layout_dpi_no_identity_cards_or_duplicate_units() {
    for dpi in [1., 1.25, 1.5] {
        let ctx = egui::Context::default();
        crate::app::apply_theme(&ctx);
        crate::ui::fonts::install(&ctx);
        ctx.set_pixels_per_point(dpi);
        let mut m = Monitor::default();
        m.apply(SamplerEvent::Sample(Box::new(sample(1, 20.))));
        for _ in 0..3 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(850., 800.),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                assert_eq!(m.draw(ui, "ACCESS_DENIED", false, "Клиент"), Action::None);
            });
            assert!(!output.shapes.is_empty());
            output.textures_delta.clear();
        }
        assert_eq!(display_value(&m.latest["cpu.package_power"]), "20.00 W");
    }
}
#[test]
#[ignore = "Explicit packaged Windows integration LIVE, no GUI/UAC"]
fn packaged_monitor_live_export_restart() {
    let evidence = PathBuf::from(std::env::var("WSD_POWERLAB_EVIDENCE").expect("evidence"));
    let runtime = PathBuf::from(std::env::var("WSD_POWERLAB_SAMPLER").expect("packaged sampler"));
    let seconds: u64 = std::env::var("WSD_POWERLAB_SECONDS")
        .unwrap_or("32".into())
        .parse()
        .unwrap();
    let mut m = Monitor::default();
    m.runtime = Some(runtime);
    m.report_dir = evidence.join("exports");
    m.start();
    let deadline = Instant::now() + Duration::from_secs(seconds + 40);
    let begin = Instant::now();
    let mut max_pump = Duration::ZERO;
    while begin.elapsed() < Duration::from_secs(seconds) && m.running() {
        let t = Instant::now();
        m.pump();
        max_pump = max_pump.max(t.elapsed());
        std::thread::sleep(Duration::from_millis(10));
    }
    let t = Instant::now();
    m.stop();
    let stop_request = t.elapsed();
    while m.running() && Instant::now() < deadline {
        m.pump();
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!m.running(), "{}", m.message);
    assert!(m.clean, "{}", m.message);
    // The shared sampler runs every three seconds. Keep the original 8 s startup
    // allowance, but require actual provider timestamps as well as frame count.
    let ticks: Vec<_> = m
        .history
        .iter()
        .filter(|s| !s.warmup)
        .map(|s| s.timestamp_ms)
        .collect();
    let required = seconds
        .saturating_sub(8)
        .div_ceil(MONITOR_INTERVAL.as_secs());
    assert!(ticks.len() >= required.max(3) as usize, "{ticks:?}");
    let nominal = MONITOR_INTERVAL.as_millis() as u64;
    let deltas: Vec<_> = ticks
        .windows(2)
        .map(|w| w[1].saturating_sub(w[0]))
        .collect();
    println!("provider intervals (ms) = {deltas:?}");
    assert!(deltas.iter().all(|&ms| ms > 0 && ms <= nominal * 3 / 2));
    let mean = deltas.iter().sum::<u64>() / deltas.len() as u64;
    assert!(mean.abs_diff(nominal) <= nominal / 10, "mean {mean} ms");
    assert!(
        m.latest
            .values()
            .any(|x| x.id.starts_with("lhm/") && x.usable_value().is_some()),
        "LHM was not connected"
    );
    let before = m.samples();
    for _ in 0..2 {
        for format in ["txt", "json", "csv"] {
            m.export(format, "Клиент сеанса");
            while m.saving() && Instant::now() < deadline {
                m.pump();
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(m.message.starts_with("Сохранено:"), "{}", m.message);
        }
    }
    let files = std::fs::read_dir(&m.report_dir)
        .unwrap()
        .map(|p| p.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(files.len(), 6);
    for p in &files {
        if p.extension().unwrap() == "json" {
            let text = std::fs::read_to_string(p).unwrap();
            let j = powerlab_core::json::Json::parse(&text).unwrap();
            assert_eq!(
                j.get("sample_count").and_then(|v| v.as_int()),
                Some(before as i64)
            );
            assert!(text.contains("Клиент сеанса"));
        }
    }
    let capture = m
        .history
        .iter()
        .map(|s| powerlab_core::ipc::sample_to_json(s).render() + "\n")
        .collect::<String>();
    std::fs::write(evidence.join("samples.jsonl"), capture).unwrap();
    m.open_window();
    m.stop();
    m.open = false;
    m.open_window();
    assert_eq!(m.samples(), before);
    m.start();
    let restart = Instant::now() + MONITOR_INTERVAL * 3 + Duration::from_secs(8);
    while m.samples() < before + 3 && m.running() && Instant::now() < restart {
        m.pump();
        std::thread::sleep(Duration::from_millis(10));
    }
    m.stop();
    while m.running() && Instant::now() < deadline {
        m.pump();
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(m.clean && !m.running());
    assert!(m.samples() >= before + 3, "{}", m.message);
    let text = format!(
        "samples_before_restart={before}\nsamples_after_restart={}\nstop_request_ms={:.3}\nmax_pump_ms={:.3}\nclean={}\n",
        m.samples(),
        stop_request.as_secs_f64() * 1000.,
        max_pump.as_secs_f64() * 1000.,
        m.clean
    );
    std::fs::write(evidence.join("live-result.txt"), &text).unwrap();
    println!("{text}");
    assert!(stop_request < Duration::from_millis(30));
    assert!(max_pump < Duration::from_millis(250));
}

#[test]
fn runtime_hashes_are_anchored_in_windiag_not_editable_sidecar() {
    let source = include_str!("mod.rs");
    assert!(
        source.contains("include_str!(\"../../third_party/powerlab-runtime/SHA256SUMS.json\")")
    );
    assert!(!source.contains("read_to_string(root.join(\"SHA256SUMS.json\"))"));
    assert!(crate::ps_exec::compact_command(&format!("{}{}", PINNED_RUNTIME, "test")).is_ok());
}
#[test]
fn suspect_reading_never_becomes_confirmed_b3_value() {
    let mut m = Monitor::default();
    let mut s = sample(1, -10.);
    s.metrics[0].state = MetricState::Suspect;
    s.metrics[0].reason = Some("negative power".into());
    m.apply(SamplerEvent::Sample(Box::new(s)));
    assert!(m.b3_snapshot().sensors.is_empty());
    assert!(display_value(&m.latest["cpu.package_power"]).starts_with("Проверить:"));
}

#[test]
fn localized_native_labels_retain_b3_canonical_power_and_temperature() {
    let mut m = Monitor::default();
    let mut s = sample(1, 20.);
    s.metrics[0].label = "Мощность CPU (пакет)".into();
    let mut gpu = Metric::measured(
        "gpu.0.temperature",
        "Температура GPU",
        Group::Gpu,
        "°C",
        40.,
        "NVML",
    );
    gpu.timestamp_ms = s.timestamp_ms;
    gpu.hardware = Some("nvml/index/0".into());
    gpu.sensor = Some("nvml:temperature".into());
    s.metrics.push(gpu);
    m.apply(SamplerEvent::Sample(Box::new(s)));
    let snapshot = m.b3_snapshot();
    let summary = crate::sensors::summarize(&snapshot.sensors);
    assert!(
        summary
            .power
            .iter()
            .any(|x| x.role == crate::sensors::Role::CpuPackagePower)
    );
    assert!(
        summary
            .temps
            .iter()
            .any(|x| x.role == crate::sensors::Role::GpuTemp)
    );
}

#[test]
fn ready_sensor_cannot_leave_stale_discovery_progress() {
    let mut monitor = Monitor::default();
    let mut sample = sample(1, 20.);
    let mut ready = Metric::measured(
        "lhm.ready",
        "Hardware discovery complete",
        Group::System,
        "",
        1.,
        "helper",
    );
    ready.timestamp_ms = sample.timestamp_ms;
    let mut discovery = Metric::measured(
        "lhm.discovery",
        "Hardware discovery",
        Group::System,
        "",
        0.,
        "helper",
    );
    discovery.timestamp_ms = sample.timestamp_ms;
    discovery.state = MetricState::NoData;
    discovery.value = None;
    sample.metrics.push(discovery);
    ready.sensor = Some("discovery".into());
    sample.metrics.push(ready);
    monitor.apply(SamplerEvent::Sample(Box::new(sample)));
    assert!(monitor.latest["lhm.ready"].usable_value().is_some());
    assert!(
        !monitor.waiting(),
        "ready evidence supersedes stale NoData discovery"
    );
}

#[test]
fn probing_provider_cannot_be_reported_as_complete_collection() {
    let mut sample = sample(1, 20.);
    let mut probing = Metric::measured(
        "provider.nct6687d",
        "Nuvoton NCT6687D",
        Group::Motherboard,
        "",
        1.,
        "PowerLab sampler",
    );
    probing.timestamp_ms = sample.timestamp_ms;
    probing.reason = Some("PROBING: enumerating channels".into());
    sample.metrics.push(probing);

    let mut monitor = Monitor::default();
    monitor.apply(SamplerEvent::Sample(Box::new(sample)));
    let snapshot = monitor.b3_snapshot();
    let metadata =
        powerlab_core::json::Json::parse(snapshot.hardware_metadata.as_deref().expect("metadata"))
            .expect("valid metadata");
    assert_eq!(
        metadata.get("collection_phase").and_then(|v| v.as_str()),
        Some("PARTIAL")
    );
    assert!(
        metadata
            .get("pending_providers")
            .is_some_and(|v| v.render().contains("provider.nct6687d"))
    );
}

#[test]
fn three_second_sampler_retains_all_sensor_quantities_and_nine_nuvoton_voltages() {
    assert_eq!(
        SupervisorConfig::new("sampler.exe").interval,
        MONITOR_INTERVAL
    );
    assert_eq!(MONITOR_INTERVAL, std::time::Duration::from_secs(3));

    let now = channels::now_ms();
    let mut metrics = Vec::new();
    for (index, label, value) in [
        (0, "+12 V", 12.1),
        (1, "+5 V", 5.0),
        (2, "Vcore", 1.1),
        (3, "DIMM", 1.2),
        (4, "AVCC3", 3.3),
        (5, "+3V Standby", 3.3),
        (6, "AVSB", 3.2),
        (7, "VIN8", 1.0),
        (8, "VIN9", 1.0),
    ] {
        let id = format!("/lpc/nct6687d/0/voltage/{index}");
        let mut metric = Metric::measured(
            &id,
            label,
            Group::Motherboard,
            "V",
            value,
            "LibreHardwareMonitor",
        );
        metric.timestamp_ms = now;
        metric.hardware = Some("Nuvoton NCT6687D".into());
        metric.sensor = Some(format!("voltage/{index}"));
        metrics.push(metric);
    }
    for (id, label, group, unit, value) in [
        ("cpu.temp", "CPU Package", Group::Cpu, "°C", 55.0),
        ("board.fan", "CPU Fan", Group::Motherboard, "RPM", 900.0),
        ("board.current", "VRM Current", Group::Motherboard, "A", 4.0),
        ("board.power", "Board Power", Group::Motherboard, "W", 80.0),
    ] {
        let mut metric = Metric::measured(id, label, group, unit, value, "Fixture provider");
        metric.timestamp_ms = now;
        metric.hardware = Some("Fixture board".into());
        metric.sensor = Some(id.into());
        metrics.push(metric);
    }
    let sample = Sample {
        index: 1,
        timestamp_ms: now,
        window_ms: 3000.0,
        elapsed_ms: 3000.0,
        warmup: false,
        metrics,
    };
    let mut monitor = Monitor::default();
    monitor.replay_sample_in_generation(7, sample);

    let counts =
        monitor
            .channels
            .iter()
            .fold(std::collections::BTreeMap::new(), |mut counts, channel| {
                *counts
                    .entry(channels::quantity(&channel.metric).unwrap())
                    .or_insert(0usize) += 1;
                counts
            });
    assert_eq!(counts[&channels::Quantity::Voltage], 9);
    for quantity in [
        channels::Quantity::Temperature,
        channels::Quantity::Fan,
        channels::Quantity::Current,
        channels::Quantity::Power,
    ] {
        assert_eq!(counts[&quantity], 1);
    }
    let snapshot = monitor.completed_capture(7).expect("completed sample");
    let metadata = snapshot.hardware_metadata.unwrap();
    for index in 0..9 {
        assert!(metadata.contains(&format!("/lpc/nct6687d/0/voltage/{index}")));
    }
    assert!(metadata.contains("AVCC3"));
    assert!(metadata.contains("sample_generation"));
    assert!(metadata.contains("3000"));
}

#[test]
fn warmup_and_other_generation_cannot_satisfy_session_capture() {
    let now = channels::now_ms();
    let mut warmup = super::fixture_sample();
    warmup.timestamp_ms = now;
    warmup.window_ms = 3000.0;
    warmup.warmup = true;
    warmup.metrics[0].timestamp_ms = now;
    let mut monitor = Monitor::default();
    monitor.replay_sample_in_generation(2, warmup);
    assert!(monitor.completed_capture(2).is_none());

    let mut complete = super::fixture_sample();
    complete.timestamp_ms = now;
    complete.window_ms = 3000.0;
    complete.metrics[0].timestamp_ms = now;
    monitor.replay_sample_in_generation(2, complete);
    assert!(monitor.completed_capture(3).is_none());
    assert!(
        monitor
            .completed_capture_for_session(2, now.saturating_sub(2000), None)
            .is_none(),
        "a frame that started before dispatch is not session evidence"
    );
    assert!(
        monitor
            .completed_capture_for_session(2, now.saturating_sub(4000), None)
            .is_some()
    );
}
