//! Genuine egui pixels rendered offscreen on Microsoft WARP. No host window/input.
use super::*;
use eframe::{egui_wgpu, wgpu};
use std::sync::mpsc;
use std::{
    future::Future,
    io::Write,
    task::{Context, Poll, Wake, Waker},
};
fn wait<F: Future>(future: F) -> F::Output {
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark()
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark()
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut ctx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut ctx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::park_timeout(Duration::from_millis(100)),
        }
    }
}
fn png(path: &std::path::Path, width: u32, height: u32, pixels: &[u8]) {
    fn crc(bytes: &[u8]) -> u32 {
        let mut c = !0u32;
        for b in bytes {
            c ^= *b as u32;
            for _ in 0..8 {
                c = (c >> 1) ^ if c & 1 != 0 { 0xedb88320 } else { 0 }
            }
        }
        !c
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(bytes);
        let mut both = kind.to_vec();
        both.extend_from_slice(bytes);
        out.extend_from_slice(&crc(&both).to_be_bytes());
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = width.to_be_bytes().to_vec();
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &header);
    let mut z = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::default());
    for row in pixels.chunks_exact(width as usize * 4) {
        z.write_all(&[0]).unwrap();
        z.write_all(row).unwrap();
    }
    chunk(&mut out, b"IDAT", &z.finish().unwrap());
    chunk(&mut out, b"IEND", &[]);
    std::fs::write(path, out).unwrap();
}
include!("repair_offscreen_135.rs");

#[test]
#[ignore = "Offscreen DX12 WARP render; captured Windows sensor data required"]
fn repair_page_dpi_screenshots() {
    let evidence = PathBuf::from(std::env::var("WSD_POWERLAB_EVIDENCE").unwrap());
    let mut app = WinStateDiagApp {
        page: Page::Repair,
        ..Default::default()
    };
    let scene = std::env::var("WSD_REPAIR_QA_STATE").unwrap_or("idle".into());
    if std::env::var("WSD_REPAIR_QA_LANG").as_deref() == Ok("en") {
        app.language = Language::En;
    }
    let (_keep_tx, repair_rx) = std::sync::mpsc::channel();
    if scene.starts_with("a9-150") {
        app.page = Page::Diagnostics;
        let plan = crate::repair::manual_plan(DeepCheck::Sfc, "C:").unwrap();
        app.repair_ui.active = Some(("fixture".into(), plan));
        app.repair_ui.rx = Some(repair_rx);
        app.repair_ui.started = Some(Instant::now() - Duration::from_secs(315));
        app.repair_ui.detail = scene == "a9-150-details";
        *app.repair_ui.progress.lock().unwrap() = crate::repair::Progress {
            check: Some(DeepCheck::Sfc),
            verifying: scene.ends_with("verify"),
            phase: "RUNNING".into(),
            percent: (!scene.ends_with("waiting")).then_some(37.),
            latest: "Windows Resource Protection · 37 %".into(),
        };
    }
    match scene.as_str() {
        "storage-142-single-nvme"
        | "storage-142-smart"
        | "storage-142-cdb-setup"
        | "storage-142-cdb-ready" => {
            use crate::dump_manager::analyzer::AnalyzerCheck;

            app.page = Page::Hardware;
            app.drive_optimizer.seed_single_nvme_fixture_142();
            app.apply_disk_candidates(app.drive_optimizer.benchmark_candidates().unwrap());
            app.crash.inventory = Some(Ok(qa_scenes::qa_inventory()));
            app.dump_manager
                .apply_analyzer_check(if scene == "storage-142-cdb-ready" {
                    AnalyzerCheck::Ready {
                        path: r"C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe".into(),
                        version: "10.0.29708.1000".into(),
                    }
                } else {
                    AnalyzerCheck::Missing
                });
            app.drive_optimizer.open = scene == "storage-142-smart";
            if scene.starts_with("storage-142-cdb-") {
                app.dump_manager.open_center_analyzer();
            }
        }
        "b6-running" | "b6-running-en" => {
            app.seed_qa_scene("bsod-running");
            app.page = Page::Hardware;
        }
        "b6-driver" => {
            app.seed_qa_scene("hardware");
            app.page = Page::Hardware;
        }
        "b6-package-only" | "b6-awaiting" | "b6-no-dumps" => {
            app.page = Page::Hardware;
            let mut inv = qa_scenes::qa_inventory();
            if scene == "b6-package-only" {
                inv.debugger = crash_dump::DebuggerStatus::PackageOnly {
                    package: "Microsoft.WinDbg synthetic".into(),
                };
            }
            if scene == "b6-awaiting" {
                inv.debugger = crash_dump::DebuggerStatus::NotInstalled;
            }
            if scene == "b6-no-dumps" {
                inv.dumps.clear();
                inv.bugchecks.clear();
                inv.unexpected_shutdowns = 0;
            }
            app.crash.inventory = Some(Ok(inv));
        }
        "b6-analyzer-missing"
        | "b6-analyzer-ready"
        | "b6-analyzer-damaged"
        | "b6-analyzer-progress"
        | "b6-analyzer-error" => {
            use crate::dump_manager::analyzer::AnalyzerCheck;

            app.page = Page::Hardware;
            let mut inv = qa_scenes::qa_inventory();
            let outcome = match scene.as_str() {
                "b6-analyzer-ready" => {
                    crate::dump_manager::analyzer::sample_package(true);
                    inv.dumps.clear();
                    inv.bugchecks.clear();
                    inv.unexpected_shutdowns = 0;
                    AnalyzerCheck::Ready {
                        path: r"C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe".into(),
                        version: "10.0.29708.1000".into(),
                    }
                }
                "b6-analyzer-damaged" => AnalyzerCheck::Damaged {
                    reason: "Synthetic test: cdb.exe failed with exit code 1".into(),
                    registered_package: true,
                },
                "b6-analyzer-progress" => {
                    app.crash.install = InstallState::Running {
                        stage: crash_dump::InstallStage::Downloading,
                        percent: Some(42),
                    };
                    AnalyzerCheck::Missing
                }
                "b6-analyzer-error" => {
                    app.crash.install =
                        InstallState::Failed("Synthetic WinGet error 0x8a150014".into());
                    AnalyzerCheck::Missing
                }
                _ => {
                    inv.debugger = crash_dump::DebuggerStatus::NotInstalled;
                    AnalyzerCheck::Missing
                }
            };
            app.dump_manager.apply_analyzer_check(outcome);
            app.crash.inventory = Some(Ok(inv));
        }
        "b6-watchdog" | "b6-details" => {
            app.page = Page::Hardware;
            let mut inv = qa_scenes::qa_inventory();
            inv.bugchecks[0].code = 0x133;
            inv.bugchecks[0].time = "2026-11-23T23:36:00".into();
            inv.bugchecks[0].params.clear();
            inv.dumps[0].name = "synthetic-watchdog.dmp".into();
            let output = "DPC_WATCHDOG_VIOLATION (133)\nBUGCHECK_CODE: 133\nPROCESS_NAME: System\nIMAGE_NAME: ntoskrnl.exe\n*** ERROR: Module load completed but symbols could not be loaded\nSTACK_TEXT:\n00000001 : nt!KeBugCheckEx\n";
            app.crash.analyses = vec![crash_dump::DumpAnalysis::build(
                inv.dumps[0].clone(),
                Some(inv.bugchecks[0].clone()),
                crash_dump::AnalysisStatus::Completed,
                output.into(),
                None,
            )];
            app.crash.inventory = Some(Ok(inv));
            app.crash_details_open = scene == "b6-details";
        }
        "b3-available" => {
            app.hardware_support.state = "ACCESSIBLE".into();
        }
        "b3-absent" => {
            app.hardware_support.state = "ABSENT".into();
        }
        _ => {}
    }
    if scene.ends_with("-en") {
        app.language = Language::En;
    }

    if scene == "clean" || scene == "finding" || scene == "comparison" {
        for check in [DeepCheck::Sfc, DeepCheck::Dism] {
            app.deep_check_results.push(DeepCheckOutcome {
                check,
                result: if scene == "finding" {
                    deep_checks::CheckResult::Attention
                } else {
                    deep_checks::CheckResult::Ok
                },
                detail: if check == DeepCheck::Dism {
                    "REPAIRABLE"
                } else {
                    "INTEGRITY_VIOLATIONS"
                }
                .into(),
                source: deep_checks::ResultSource::ExpcJson,
            });
        }
        app.repair_center.analyzed = deep_checks::json::parse(
            r#"{"Status":"ANALYZED","Programs":[{"Name":"Synthetic MSI","Version":"1.0","Publisher":"Fixture","ProductCode":"{12345678-1234-1234-1234-123456789ABC}"}],"UpdateErrors":[],"Services":[{"Name":"wuauserv","State":"Stopped"}],"Volumes":[{"Drive":"C:","Label":"Windows","FileSystem":"NTFS"}],"Cleanup":[],"CacheFiles":[]}"#,
        );
        app.repair_center.volume = "C:".into();
    }
    if scene == "comparison" {
        app.repair_center.focus_history = true;
        app.repair_center.current = "Сравнение диагностических отчётов".into();
        app.repair_center.history_titles.push(
            "17.11.2026 12:00 · Сравнение отчётов · Тестовый компьютер · Сравнение завершено"
                .into(),
        );
        app.repair_center.history.push(crate::repair_center::ResultRecord{directory:"synthetic-record".into(),raw:r#"WSD_REPAIR_CENTER {"Status":"COMPARISON","Detail":"system: ATTENTION → OK\nhardware: OK → OK\nexecution_status: COMPLETED → COMPLETED\ncoverage_status: недостаточно данных"}"#.into(),error:None});
    }
    if scene == "running" || scene == "running-bottom" {
        let (tx, rx) = mpsc::channel();
        app.repair_center.rx = Some(rx);
        app.repair_center.current = "Проверка тома".into();
        app.repair_center.target = "C:".into();
        app.repair_center.volume = "C:".into();
        app.repair_center.active_op = Some(CenterOp::CheckVolume("C:".into()));
        *app.repair_center.progress.lock().unwrap() = crate::repair_center::OperationProgress {
            phase: "TOOL".into(),
            percent: Some(37.5),
            ..Default::default()
        };
        app.repair_center.started = Some(Instant::now());
        std::mem::forget(tx);
    }
    if scene.starts_with("b3") {
        app.page = Page::Hardware;
    }
    if matches!(scene.as_str(), "b3-aida" | "b3-aida-en") {
        app.apply(Action::SetPage(Page::Diagnostics));
        app.apply(Action::SetPage(Page::Hardware));
        let mut sample = crate::powerlab::fixture_sample();
        sample.timestamp_ms = sensor_stream_now_ms();
        sample.metrics[0].timestamp_ms = sample.timestamp_ms;
        crate::powerlab::add_fixture_readings(&mut sample, 0);
        app.powerlab.replay_sample_in_generation(1, sample);
        app.accept_sensors(app.powerlab.b3_snapshot());
    }
    if scene.starts_with("maintenance") {
        app.page = Page::Maintenance;
        app.maintenance.seed_fixture();
        app.maintenance.seed_render_state(&scene);
    }
    if matches!(
        scene.as_str(),
        "diagnostics-satin" | "diagnostics-report-ready" | "diagnostics-markdown" | "header-satin"
    ) {
        app.page = Page::Diagnostics;
    }
    if scene == "b6-comparison" {
        app.dump_manager.seed_comparison_screen();
    }
    let intellibsod_qa = scene.strip_prefix("intellibsod-");
    if let Some(state) = intellibsod_qa {
        app.page = Page::Hardware;
        app.dump_manager.seed_intellibsod_qa(state);
        app.crash.inventory = Some(Ok(qa_scenes::qa_inventory()));
    }
    let optimization = scene
        .strip_prefix("opt-")
        .map(|s| s.strip_suffix("-en").unwrap_or(s));
    if let Some(state) = optimization {
        app.page = Page::Hardware;
        app.drive_optimizer.seed_qa(state);
        if state != "149-progress" {
            app.poll_drive_optimizer(&egui::Context::default());
        }
    }
    if scene == "opt-main" {
        app.dump_manager.seed_card_138();
    }
    if scene == "privacy-before" || scene == "privacy-after" {
        app.page = Page::Repair;
        app.privacy_ui.seed_qa(scene == "privacy-after");
    } else if scene == "privacy-preview" {
        app.page = Page::Repair;
        app.privacy_ui.seed_preview_qa();
    }
    let w138_scene = scene
        .strip_prefix("w138-")
        .map(|s| s.strip_suffix("-en").unwrap_or(s));
    match w138_scene {
        Some("b6" | "manager" | "summary") => {
            app.page = Page::Hardware;
            app.dump_manager.seed_card_138();
            if w138_scene == Some("summary") {
                app.dump_manager.seed_intellibsod_qa("summary");
            } else if w138_scene == Some("manager") {
                app.dump_manager.open = true;
            }
        }
        Some("memory") => {
            app.page = Page::Diagnostics;
            let rows = deep_checks::json::parse(r#"[{"cap":25769803776,"manufacturer":"Kingston","slot":"DIMM A2","part":"KF560C30BBE-24","type":34,"speed":6000,"rated":5600,"form":8,"width":64,"total_width":64},{"cap":25769803776,"manufacturer":"Kingston","slot":"DIMM B2","part":"KF560C30BBE-24","type":34,"speed":6000,"rated":5600,"form":8,"width":64,"total_width":64}]"#).unwrap();
            app.passport = Some(Ok(passport::Passport {
                ram: "48 GB DDR5-6000".into(),
                ram_visible_bytes: Some(48 << 30),
                dimms: crate::ram_details::from_cim(Some(&rows)),
                ram_slots: Some(crate::ram_details::Slots {
                    occupied: 2,
                    free: 2,
                }),
                ..Default::default()
            }));
            app.ram_details_open = true;
        }
        Some("shell") => {
            app.page = Page::Diagnostics;
            app.shell_options_open = true;
            app.shell_catalog = Some(Ok(crate::shell_ps::fixture_catalog()));
        }
        Some(state) if state.starts_with("smart-") => {
            app.page = Page::Repair;
            app.smart_clean.seed_smart_138(&state[6..]);
        }
        _ => {}
    }
    let a5_test = scene.starts_with("a5-");
    if a5_test {
        driver_v2_window::seed_artifact(&mut app, &scene);
    }
    if scene.starts_with("about-") {
        app.page = Page::Diagnostics;
        app.about.open = true;
        if scene == "about-licenses" {
            app.about.preview_licenses();
        }
        if scene.starts_with("about-update") {
            app.about.preview_release(scene.ends_with("-live"));
        }
    }
    let storage_142 = scene.starts_with("storage-142-");
    let b6_test = scene.starts_with("b6-analyzer-");
    let a6_test = scene.starts_with("a6-");
    if a6_test {
        app.page = Page::Diagnostics;
    }
    let timeline = match scene.as_str() {
        "147-sfc" => Some(10),
        "147-dism" => Some(11),
        "147-chkdsk" => Some(12),
        _ => None,
    };
    let (mut terminal147, _event147, _command147) = terminal::Terminal::fixture();
    if scene.starts_with("147-") {
        app.page = Page::Diagnostics;
        app.mode = DiagnosticMode::Full;
        if scene == "147-terminal" {
            terminal147.sample();
        }
        if matches!(scene.as_str(), "147-selection" | "147-benchmark") {
            app.drive_optimizer.seed_single_nvme_fixture_142();
            app.apply_disk_candidates(app.drive_optimizer.benchmark_candidates().unwrap());
            if scene == "147-selection" {
                app.disk_plan.open = true
            } else {
                app.disk_plan.seed_qa(&app.ssd_candidates[0]);
                app.launch_benchmark();
                if let BenchmarkUiState::Running { progress, .. } = &mut app.benchmark_state {
                    *progress = DiagnosticProgress::PassRead { pass: 2, total: 4 }
                }
            }
        }
        if let Some(i) = timeline {
            app.expc_tracker.update(74, EXPC_STEP_LABELS[i]);
            app.live_check.track(&app.expc_tracker);
            let label = ["SFC /verifyonly", "DISM /ScanHealth", "CHKDSK C: /scan"][i - 10];
            app.live_check.feed(&serde_json::json!({"label":label,"pct":37.5,"phase":if i==12{Some(2)}else{None},"out":"37.5%"}).to_string(),&app.expc_tracker);
        }
    }
    let _a6_events =
        if timeline.is_some() || matches!(scene.as_str(), "a6-running" | "a6-driver-audit") {
            let (sender, rx) = mpsc::channel();
            app.state = RunState::Running {
                stage: Stage::SystemDiagnostics,
                step_done: 7,
                step_total: 14,
                stage_message: "Fixture diagnosis".into(),
                rx,
            };
            if scene == "a6-driver-audit" {
                app.expc_tracker.session_drivers = Some(SessionDriverStage::Queued);
                for title in EXPC_STEP_LABELS {
                    sender
                        .send(EngineEvent::ExpcProgress {
                            percent: 98,
                            message: title.into(),
                        })
                        .unwrap();
                    sender
                        .send(EngineEvent::ExpcProgress {
                            percent: 100,
                            message: format!("{title} — завершено"),
                        })
                        .unwrap();
                }
                sender.send(EngineEvent::Stage(Stage::DriverAudit)).unwrap();
                sender
                    .send(EngineEvent::Log(
                        "A5_PROGRESS|Native date fallback: 48/53".into(),
                    ))
                    .unwrap();
                app.poll_engine();
            }
            Some(sender)
        } else {
            None
        };
    if scene == "diagnostics-report-ready"
        || matches!(
            scene.as_str(),
            "a6-complete" | "a6-md" | "a6-zip" | "a6-hover" | "a6-pressed" | "a6-click"
        )
    {
        let folder = evidence.join("fixture-reports");
        app.reports_root = folder.clone();
        let mut package = report_package::SessionPackage::new(folder, None);
        package.bind_session(report_package::SessionIdentity::new(
            "synthetic-132",
            "Вымышленный клиент",
            "FIXTURE-PC",
        ));
        package.start_markdown("03.12.26").unwrap();
        package
            .contribute(
                "",
                "",
                "03.12.26",
                vec![EvidenceFile::new(
                    "State_Summary_fixture.txt",
                    b"Fixture diagnostic: checks completed".to_vec(),
                )],
            )
            .unwrap();
        package.finalize().unwrap();
        let zip_path = if scene == "a6-zip" {
            package.export_zip().unwrap()
        } else {
            PathBuf::new()
        };
        if matches!(scene.as_str(), "a6-complete" | "a6-zip") {
            app.state = RunState::Done { zip_path };
        }
        app.package = Arc::new(Mutex::new(package));
        app.computer_name = "FIXTURE-PC".into();
        push_journal(
            &mut app.journal,
            if app.language == Language::Ru {
                "Фикстура: результаты сохранены в AI.md".into()
            } else {
                "Fixture: results saved in AI.md".into()
            },
        );
    }
    if scene == "diagnostics-markdown" {
        let dir = evidence.join("fixture-markdown");
        let manifest =
            crate::report_package::SessionIdentity::new("synthetic-131", "Тест", "Fixture-PC");
        let mut report = crate::diagnostic_markdown::Report::new(
            &dir,
            "Тест-Fixture-PC-03.12.26-19.41",
            &manifest,
        )
        .unwrap();
        report
            .record(&[crate::report_package::EvidenceFile::new(
                "Hardware_Sensors_demo.json",
                br#"{"source":"Synthetic fixture","voltage":12.01,"rpm":1162,"status":"RECORDED"}"#
                    .to_vec(),
            )])
            .unwrap();
        report.finish(false).unwrap();
        app.markdown_view = Some((
            report.path().to_path_buf(),
            WinStateDiagApp::read_markdown_view(report.path()).unwrap(),
        ));
    }
    let mut auth = crate::access::ui::Gate::fixture(app.language == Language::Ru);
    let repair_135 = scene.starts_with("measured-135");
    let analyzer_135 = scene.starts_with("analyzer-");
    let matrix_135 = std::env::var_os("WSD_135_MATRIX").is_some();
    if repair_135 {
        seed_repair_135(&mut app, &scene, &evidence);
    }
    if scene.starts_with("measured-135-hosts") {
        app.maintenance.hosts.seed_sample(&scene);
    }
    if scene == "measured-135-thumbnails" {
        let files=(0..15).map(|i|serde_json::json!({"Path":format!(r"C:\Fixture\thumbcache_{i}.db"),"Bytes":102400+i,"AllocatedBytes":106496,"Hash":"FIXTURE","Identity":format!("ID-{i}")})).collect::<Vec<_>>();
        app.repair_center.analyzed =
            deep_checks::json::parse(&serde_json::json!({"CacheFiles":files}).to_string());
        app.repair_center
            .caches
            .insert(r"C:\Fixture\thumbcache_1.db".into());
    }
    if scene == "measured-135-space" {
        app.repair_center.space = SpaceAnalysisUi::render_fixture("folders");
        app.repair_center.space.open = true;
    }
    let mut analyzer = analyzer_135.then(|| SpaceAnalysisUi::render_fixture(&scene));
    let repair_134 = scene.starts_with("measured-134");
    let poster_134 = scene.starts_with("poster-134");
    let matrix = std::env::var_os("WSD_134_MATRIX").is_some();
    if repair_134 {
        app.repair_center.tool = Some(DeepCheck::Chkdsk);
        app.repair_center.volume_inventory=deep_checks::json::parse(
            &serde_json::json!({"SystemDrive":"C:","Volumes":[
                {"Drive":"C:","Label":"Windows","FileSystem":"NTFS","VolumeSerialNumber":"SYSTEM","BusType":"NVMe"},
                {"Drive":"D:","Label":if app.language==Language::Ru{"Данные"}else{"Data"},"FileSystem":"NTFS","VolumeSerialNumber":"DATA","MediaType":"HDD"},
                {"Drive":"E:","Label":"INSTALL","FileSystem":"NTFS","VolumeSerialNumber":"INSTALL","MediaType":"SSD"}
            ]}).to_string());
        app.repair_center.volume = "E:".into();
        app.repair_center.volume_serial = "INSTALL".into();
    }
    if poster_134 {
        let input = PathBuf::from(std::env::var_os("WSD_134_POSTER_ZIP").unwrap());
        let copy = evidence.join("Synthetic context.zip");
        std::fs::copy(input, &copy).unwrap();
        app.client_report.poster =
            Some(crate::poster::from_zip(&copy, None, app.language == Language::Ru).unwrap());
        app.client_report.light = scene.ends_with("light");
    }
    let golden = !repair_135 && scene.starts_with("measured") && !scene.ends_with("idle");
    let _golden_sender = if golden {
        let (sender, receiver) = mpsc::channel();
        let center = &mut app.repair_center;
        center.rx = Some(receiver);
        center.tool = Some(DeepCheck::Chkdsk);
        center.trace_fixture = true;
        if !repair_134 {
            center.volume_inventory = deep_checks::json::parse(
                r#"{"Status":"VOLUMES_READY","SystemDrive":"C:","Volumes":[{"Drive":"C:","Label":"Win11","FileSystem":"NTFS","VolumeSerialNumber":"OFFSCREEN-SYSTEM"},{"Drive":"E:","Label":"INSTALL","FileSystem":"NTFS","VolumeSerialNumber":"OFFSCREEN-INSTALL"}]}"#,
            );
            center.volume = "E:".into();
            center.volume_serial = "OFFSCREEN-INSTALL".into();
        }
        center.active_volume_serial = center.volume_serial.clone();
        if scene.ends_with("stopping") {
            center.cancel.store(true, Ordering::SeqCst);
        }
        center.active_op = Some(CenterOp::CheckVolume(center.volume.clone()));
        center.target = center.volume.clone();
        center.started = Some(Instant::now());
        *center.progress.lock().unwrap() = crate::repair_center::OperationProgress {
            phase: "TOOL".into(),
            percent: Some(42.),
            ..Default::default()
        };
        app.os_label = "Windows 11 Pro".into();
        Some(sender)
    } else {
        None
    };
    if (repair_134 || repair_135)
        && let Some(path) = std::env::var_os("WSD_C8_KIT")
    {
        app.repair_center.tools.fixture_root = Some(PathBuf::from(path));
    } else if scene.starts_with("measured") {
        let root = evidence.join("synthetic-kit");
        for tile in c8::TOOLS {
            let target = root.join(tile.relative);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            if !target.exists() {
                std::fs::write(&target, b"render fixture, never execute").unwrap();
            }
        }
        app.repair_center.tools.fixture_root = Some(root);
    }
    let mut descriptor = wgpu::InstanceDescriptor::new_without_display_handle();
    descriptor.backends = wgpu::Backends::DX12;
    let instance = wgpu::Instance::new(descriptor);
    let adapters = wait(instance.enumerate_adapters(wgpu::Backends::DX12));
    let adapter = adapters
        .into_iter()
        .find(|a| a.get_info().device_type == wgpu::DeviceType::Cpu)
        .expect("Microsoft WARP is required; never silently choose a vendor adapter");
    println!("OFFSCREEN adapter={:?}", adapter.get_info());
    let (device, queue) = wait(adapter.request_device(&wgpu::DeviceDescriptor::default())).unwrap();
    let frames = if scene.starts_with("about-") {
        [
            (1., "100", 1378., 1228.),
            (1., "1366x768-100", 1366., 768.),
            (1.25, "1366x768-125", 1366. / 1.25, 768. / 1.25),
            (1.5, "1366x768-150", 1366. / 1.5, 768. / 1.5),
        ]
    } else if scene == "opt-main" {
        [
            (1., "100", 1378., 1228.),
            (1.25, "125", 1378. / 1.25, 1228. / 1.25),
            (1.5, "150", 1378. / 1.5, 1228. / 1.5),
            (1., "small", 1366., 768.),
        ]
    } else if optimization.is_some() {
        [
            (1., "100", 1378., 940.),
            (1.25, "125", 1120., 752.),
            (1.5, "150", 920., 625.),
            (1., "short", 680., 492.),
        ]
    } else if w138_scene.is_some() {
        [
            (1., "100", 1536., 1190.),
            (1.25, "125", 1536. / 1.25, 1190. / 1.25),
            (1.5, "150", 1536. / 1.5, 1190. / 1.5),
            (1., "narrow", 945., 840.),
        ]
    } else if intellibsod_qa.is_some() {
        [
            (1., "100", 1536., 1024.),
            (1.25, "125", 1228.8, 819.2),
            (1.5, "150", 1024., 682.667),
            (1., "narrow", 665., 744.),
        ]
    } else if a5_test {
        [
            (1., "100", 1378., 1172.),
            (1.25, "125", 1378., 1172.),
            (1.5, "150", 1378., 1172.),
            (1., "narrow", 980., 720.),
        ]
    } else if a6_test {
        [
            (1., "1378x1228-100", 1378., 1228.),
            (1.25, "1920x1080-125", 1536., 864.),
            (1.5, "1920x1080-150", 1280., 720.),
            (1., "1280x720-100", 1280., 720.),
        ]
    } else if scene == "maintenance-reference" {
        [
            (1., "reference", 1359., 1125.),
            (1.25, "125", 1536., 864.),
            (1.5, "150", 1706.6667, 960.),
            (1., "compact", 1366., 768.),
        ]
    } else if scene == "maintenance-1600" {
        [
            (1., "1600x900-100", 1600., 900.),
            (1.25, "1600x900-125", 1280., 720.),
            (1.5, "1600x900-150", 1600. / 1.5, 600.),
            (1., "narrow", 680., 768.),
        ]
    } else if scene.starts_with("maintenance") || scene == "auth-130" {
        [
            (1., "1366x768-100", 1366., 768.),
            (1.25, "1920x1080-125", 1536., 864.),
            (1.5, "2560x1440-150", 1706.6667, 960.),
            (1.5, "3840x2160-150", 2560., 1440.),
        ]
    } else if scene.starts_with("measured-129") {
        [
            (1., "100", 1378., 1172.),
            (1.25, "125", 1378., 1172.),
            (1.5, "150", 1378., 1172.),
            (1., "narrow", 500., 760.),
        ]
    } else if app.page == Page::Repair {
        [
            (1., "100", 1448., 1054.),
            (1.25, "125", 1448., 1054.),
            (1.5, "150", 1448., 1054.),
            (1., "narrow", 1024., 820.),
        ]
    } else {
        [
            (1., "100", 1378., 1172.),
            (1.25, "125", 1378., 1172.),
            (1.5, "150", 1378., 1172.),
            (1., "narrow", 1000., 820.),
        ]
    };
    let mut cases: Vec<_> = if (repair_135 || analyzer_135) && matrix_135 {
        [
            (1366., 768.),
            (1920., 1080.),
            (2560., 1440.),
            (1378., 1228.),
        ]
        .into_iter()
        .flat_map(|(w, h)| {
            [(1., 100), (1.25, 125), (1.5, 150)]
                .into_iter()
                .map(move |(scale, dpi)| (scale, format!("{w}x{h}-{dpi}"), w / scale, h / scale))
        })
        .collect()
    } else if repair_135 || analyzer_135 {
        if scene.ends_with("small") {
            vec![(1.5, "1366x768-150".into(), 1366. / 1.5, 768. / 1.5)]
        } else {
            vec![(1., "1378x1228-100".into(), 1378., 1228.)]
        }
    } else if intellibsod_qa.is_some() && std::env::var_os("WSD_143_MATRIX").is_some() {
        [
            (1366., 768.),
            (1378., 1228.),
            (1920., 1080.),
            (2560., 1440.),
        ]
        .into_iter()
        .flat_map(|(w, h)| {
            [(1., 100), (1.25, 125), (1.5, 150)]
                .into_iter()
                .map(move |(scale, dpi)| (scale, format!("{w}x{h}-{dpi}"), w / scale, h / scale))
        })
        .collect()
    } else if matrix || storage_142 {
        [
            (1366., 768.),
            (1920., 1080.),
            (2560., 1440.),
            (3840., 2160.),
        ]
        .into_iter()
        .flat_map(|(w, h)| {
            [(1., 100), (1.25, 125), (1.5, 150)]
                .into_iter()
                .map(move |(scale, dpi)| (scale, format!("{w}x{h}-{dpi}"), w / scale, h / scale))
        })
        .chain(std::iter::once((1., "1378x1228-100".into(), 1378., 1228.)))
        .collect()
    } else {
        frames
            .into_iter()
            .chain(a6_test.then_some((1., "1366x768-100", 1366., 768.)))
            .map(|(dpi, name, w, h)| (dpi, name.to_owned(), w, h))
            .collect()
    };
    if std::env::var_os("WSD_141_COMPACT").is_some() {
        for (dpi, factor) in [(100, 1.), (125, 1.25), (150, 1.5)] {
            let label = format!("1366x768-{dpi}");
            if !cases.iter().any(|case| case.1 == label) {
                cases.push((factor, label, 1366. / factor, 768. / factor));
            }
        }
    }
    if std::env::var_os("WSD_145_MATRIX").is_some() {
        cases = [
            (1366., 768.),
            (1600., 900.),
            (1920., 1080.),
            (2560., 1440.),
            (3840., 2160.),
        ]
        .into_iter()
        .flat_map(|(w, h)| {
            [(1., 100), (1.25, 125), (1.5, 150), (1.75, 175), (2., 200)]
                .into_iter()
                .map(move |(scale, dpi)| (scale, format!("{w}x{h}-{dpi}"), w / scale, h / scale))
        })
        .collect();
    }
    let only = std::env::var("WSD_143_SNAPSHOT").ok();
    for (dpi, name, logical_w, logical_h) in cases {
        if only.as_ref().is_some_and(|requested| requested != &name) {
            continue;
        }
        // Each offscreen case owns a new egui texture manager and renderer.
        app.client_report.poster_texture = None;
        let context = egui::Context::default();
        crate::app::apply_theme(&context);
        if std::env::var("WSD_REPAIR_QA_THEME").as_deref() == Ok("light") {
            context.set_theme(egui::Theme::Light);
        }
        crate::ui::fonts::install(&context);
        // Match production root fitting; rendering an unscaled 1376-point header
        // into a 1000-point test canvas would invent clipping absent from fit_scale.
        let b6_fitted = b6_test && name != "100";
        let fit = if w138_scene.is_some()
            || optimization.is_some()
            || b6_fitted
            || storage_142
            || scene.starts_with("a9-150")
        {
            crate::ui::fit_pixels_per_point(logical_w * dpi, logical_h * dpi)
                .max(crate::ui::MIN_PIXELS_PER_POINT)
                / dpi
        } else if a6_test {
            context.data_mut(|d| d.insert_temp(egui::Id::new("a6-trace-enabled"), true));
            crate::ui::fit_pixels_per_point(logical_w * dpi, logical_h * dpi)
                .max(crate::ui::MIN_PIXELS_PER_POINT)
                / dpi
        } else if name == "narrow" && app.page != Page::Repair {
            crate::ui::fit_pixels_per_point(logical_w, logical_h)
                .max(crate::ui::MIN_PIXELS_PER_POINT)
        } else {
            1.
        };
        context.set_pixels_per_point(dpi * fit);
        if scene.starts_with("measured") {
            context.data_mut(|d| d.insert_temp(egui::Id::new("repair-trace-enabled"), true));
        }
        context.all_styles_mut(|style| style.animation_time = 0.);
        let mut renderer = egui_wgpu::Renderer::new(
            &device,
            wgpu::TextureFormat::Rgba8Unorm,
            egui_wgpu::RendererOptions::PREDICTABLE,
        );
        let width = (logical_w * dpi).round() as u32;
        let height = (logical_h * dpi).round() as u32;
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("PowerLab offscreen"),
            size: wgpu::Extent3d {
                width,
                height,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        for frame_index in 0..8 {
            let mut input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(logical_w / fit, logical_h / fit),
                )),
                ..Default::default()
            };
            if frame_index == 3 && scene == "measured-135-scroll-c8" {
                input.events.push(egui::Event::PointerMoved(egui::pos2(
                    logical_w * 0.8,
                    logical_h * 0.56,
                )));
                input.events.push(egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    phase: egui::TouchPhase::Move,
                    delta: egui::vec2(0., -1000.),
                    modifiers: Default::default(),
                });
            }
            if frame_index == 3
                && matches!(
                    scene.as_str(),
                    "measured-135-dism-compat"
                        | "measured-135-dism-mismatch"
                        | "measured-135-dism-auto-index"
                        | "measured-135-programs-options"
                )
            {
                input.events.push(egui::Event::PointerMoved(egui::pos2(
                    logical_w * 0.5,
                    logical_h * 0.57,
                )));
                input.events.push(egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    phase: egui::TouchPhase::Move,
                    delta: egui::vec2(
                        0.,
                        if scene.ends_with("auto-index") {
                            -172.
                        } else {
                            -505.
                        },
                    ),
                    modifiers: Default::default(),
                });
            }
            if (frame_index == 1
                && matches!(
                    scene.as_str(),
                    "b3-bottom" | "running-bottom" | "measured-scroll"
                ))
                || (scene == "measured-129-scroll" && matches!(frame_index, 1 | 3))
            {
                input
                    .events
                    .push(egui::Event::PointerMoved(egui::pos2(200., 500.)));
                input.events.push(egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    phase: egui::TouchPhase::Move,
                    delta: egui::vec2(
                        0.,
                        if scene == "measured-129-scroll" {
                            -400.
                        } else {
                            -3000.
                        },
                    ),
                    modifiers: Default::default(),
                });
            }
            if matches!(scene.as_str(), "a6-hover" | "a6-pressed" | "a6-click") && frame_index >= 2
            {
                let (slot, _, _) = context
                    .data(|d| {
                        d.get_temp::<(egui::Rect, bool, &'static str)>(egui::Id::new((
                            "a6-trace", 3usize,
                        )))
                    })
                    .unwrap();
                let pos = slot.center();
                input.events.push(egui::Event::PointerMoved(pos));
                if (scene == "a6-pressed" && frame_index == 7)
                    || (scene == "a6-click" && matches!(frame_index, 3 | 4))
                {
                    input.events.push(egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: frame_index != 4,
                        modifiers: Default::default(),
                    });
                }
            }
            if b6_test && (2..=5).contains(&frame_index) {
                let index = if frame_index <= 3 { 3usize } else { 2usize };
                let (rect, _, _, _) = context
                    .data(|d| {
                        d.get_temp::<(egui::Rect, String, bool, f32)>(egui::Id::new((
                            "b6-footer",
                            index,
                        )))
                    })
                    .unwrap();
                let pos = rect.center();
                input.events.push(egui::Event::PointerMoved(pos));
                input.events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: frame_index % 2 == 0,
                    modifiers: Default::default(),
                });
            }
            input.time = Some(frame_index as f64 * 0.25);
            let mut output = context.run_ui(input, |ui| {
                if let Some(analyzer) = analyzer.as_mut() {
                    repair_surface(ui);
                    draw_space_analyzer(ui, analyzer, app.language == Language::Ru, false);
                    return;
                }
                if scene == "auth-130" {
                    auth.show(ui);
                    return;
                }
                if poster_134 {
                    let work = crate::window_placement::Area {
                        left: 0,
                        top: 0,
                        width: width as i32,
                        height: height as i32 - 36,
                    };
                    let placement =
                        poster_placement(Some(work), dpi, context.content_rect().size());
                    let bounds =
                        egui::Rect::from_min_size(placement.position.unwrap(), placement.size);
                    repair_fixed_area(&context, "offscreen-poster-window", bounds, |ui| {
                        ui.painter().rect_filled(bounds, 7, ui::satin::ROOT);
                        ui.painter().rect_stroke(
                            bounds,
                            7,
                            egui::Stroke::new(1.2, ui::satin::VIOLET.border),
                            egui::StrokeKind::Inside,
                        );
                        let inside = bounds.shrink(13.);
                        ui.scope_builder(egui::UiBuilder::new().max_rect(inside), |ui| {
                            ui.set_clip_rect(inside);
                            let ru = app.language == Language::Ru;
                            ui.label(
                                egui::RichText::new(rpt(
                                    ru,
                                    "Постер — EXPC WinDiag",
                                    "Poster — EXPC WinDiag",
                                ))
                                .size(16.)
                                .strong(),
                            );
                            ui.add_space(4.);
                            poster_view(ui, &mut app.client_report, ru);
                        });
                    });
                    return;
                }
                let mut vm = app.build_vm(0., 0.);
                if let Some(pct) = scene
                    .strip_prefix("147-ring-")
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    vm.overall.fraction = pct as f32 / 100.;
                    vm.overall.percent_text = format!("{pct}%");
                    vm.overall.tone = match pct {
                        0 => Tone::Idle,
                        100 => Tone::Success,
                        _ => Tone::Running,
                    };
                    vm.overall.status_text = match (app.language == Language::Ru, pct) {
                        (true, 100) => "Завершено",
                        (false, 100) => "Completed",
                        (true, 0) => "Ожидание",
                        (false, 0) => "Idle",
                        (true, _) => "Выполняется…",
                        (false, _) => "Running…",
                    }
                    .to_owned();
                }
                if storage_142 {
                    use crate::ui::vm::{SensorCell, SensorMatrixRow};
                    assert_eq!(vm.drives.rows.len(), 1, "{name}");
                    assert_eq!(vm.ssd_disks.len(), 1, "{name}");
                    assert_eq!(vm.ssd_selected, 0);
                    assert_eq!(vm.ssd_disks[0].drive_letter, "C:");
                    assert!(vm.ssd_disks[0].has_target, "{name}");
                    vm.sensors.has_data = true;
                    vm.sensors.power_state = if vm.lang == Language::Ru {
                        "Синтетические данные NVMe".into()
                    } else {
                        "Synthetic NVMe readings".into()
                    };
                    vm.sensors.matrix = vec![SensorMatrixRow {
                        label: "Netac NVMe #0".into(),
                        temp: SensorCell::value("47 °C", Tone::Idle),
                        volt: SensorCell::NotApplicable,
                        watt: SensorCell::NotApplicable,
                    }];
                }
                if scene == "b3-filled" || scene == "b3-bottom" {
                    vm.sensors.has_data = true;
                    vm.sensors.power_state = "Требует проверки".into();
                    vm.sensors.hardware.message =
                        "Общий поток PowerLab · контролируемый набор".into();
                    vm.sensors.matrix = (0..30)
                        .map(|i| crate::ui::vm::SensorMatrixRow {
                            label: format!("Накопитель с длинным именем #{i}"),
                            temp: if i % 4 == 0 {
                                crate::ui::vm::SensorCell::NoData
                            } else {
                                crate::ui::vm::SensorCell::value(
                                    format!("{}°C", 30 + i),
                                    Tone::Idle,
                                )
                            },
                            volt: crate::ui::vm::SensorCell::NotApplicable,
                            watt: crate::ui::vm::SensorCell::NotApplicable,
                        })
                        .collect();
                }
                if scene == "b3-empty" {
                    vm.sensors.matrix.clear();
                }

                let mut actions = vec![];
                let mut controls = Controls {
                    client_name: &mut app.client_name,
                    mode: &mut app.mode,
                    deep_checks: &mut app.deep_checks,
                    include_hardware: &mut app.include_hardware,
                    benchmark_path: &mut app.benchmark_path,
                };
                if a6_test || b6_fitted || storage_142 {
                    let full = context.content_rect();
                    let head = ui::satin::HEADER_HEIGHT;
                    let body = egui::Rect::from_min_max(full.min + egui::vec2(0., head), full.max);
                    let content = egui::vec2(ui::tokens::CANVAS_W, ui::tokens::CANVAS_H - head);
                    ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
                        ui.set_clip_rect(body);
                        egui::ScrollArea::both()
                            .id_salt("dashboard_body")
                            .max_height(body.height())
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let origin = ui.cursor().min
                                    + egui::vec2(((body.width() - content.x) / 2.).max(0.), -head);
                                let _ = ui.allocate_exact_size(content, egui::Sense::hover());
                                dashboard::draw_content(
                                    ui,
                                    origin,
                                    &vm,
                                    &mut controls,
                                    &mut actions,
                                );
                            });
                    });
                    dashboard::draw_satin_header(ui, full, &vm, &mut actions);
                    if scene == "a6-click" && frame_index == 4 {
                        assert!(
                            actions.iter().any(|a| matches!(a, Action::ExportReportZip)),
                            "{name}"
                        );
                    }
                } else {
                    dashboard::draw(ui, egui::Pos2::ZERO, &vm, &mut controls, &mut actions);
                }
                if scene.starts_with("a9-150") {
                    app.repair_window(&context);
                }
                if b6_test && frame_index == 3 {
                    let action = actions.first();
                    assert!(
                        match scene.as_str() {
                            "b6-analyzer-missing" =>
                                matches!(action, Some(Action::ShowAnalyzerLog)),
                            "b6-analyzer-ready" | "b6-analyzer-error" =>
                                matches!(action, Some(Action::ShowAnalyzerLog)),
                            "b6-analyzer-damaged" =>
                                matches!(action, Some(Action::ShowAnalyzerLog)),
                            "b6-analyzer-progress" => action.is_none(),
                            _ => unreachable!(),
                        },
                        "{scene}/{name}: {actions:?}"
                    );
                }
                if b6_test && frame_index == 5 {
                    assert!(
                        matches!(actions.as_slice(), [Action::ShowCrashDetails]),
                        "{scene}/{name}: {actions:?}"
                    );
                }
                if vm.page == Page::Maintenance {
                    app.maintenance_page(ui, context.content_rect());
                } else {
                    app.repair_center_page(&context);
                }
                if a5_test && app.drivers_open {
                    ui.painter().rect_filled(
                        ui.max_rect(),
                        0.0,
                        egui::Color32::from_black_alpha(42),
                    );
                    app.drivers_window(&context);
                }
                if storage_142 {
                    app.drive_optimizer
                        .show(&context, app.language == Language::Ru, true, false);
                    app.dump_manager.show(
                        &context,
                        app.language == Language::Ru,
                        None,
                        &app.language_pref_dir,
                        true,
                        None,
                    );
                }
                if timeline.is_some() {
                    app.live_check.draw(
                        &context,
                        &app.expc_tracker,
                        true,
                        app.language == Language::Ru,
                    )
                }
                if scene == "147-terminal" {
                    terminal147.show(&context, app.language == Language::Ru);
                }
                if matches!(scene.as_str(), "147-selection" | "147-benchmark") {
                    app.disk_plan_window(&context);
                }
                if scene == "b6-details" {
                    app.crash_details_window(&context);
                }
                if scene == "b6-comparison" || intellibsod_qa.is_some() {
                    app.dump_manager.show(
                        &context,
                        app.language == Language::Ru,
                        None,
                        &evidence,
                        false,
                        None,
                    );
                }
                match w138_scene {
                    Some("b6" | "manager" | "summary") => app.dump_manager.show(
                        &context,
                        app.language == Language::Ru,
                        None,
                        &evidence,
                        false,
                        None,
                    ),
                    Some("memory") => crate::ram_details::show(
                        &context,
                        &mut app.ram_details_open,
                        app.passport.as_ref().and_then(|p| p.as_ref().ok()),
                        app.language == Language::Ru,
                    ),
                    Some("shell") => app.shell_options(&context),
                    Some(state) if state.starts_with("smart-") => {
                        app.smart_clean.smart_view(
                            &context,
                            &evidence,
                            app.language == Language::Ru,
                            false,
                        );
                    }
                    _ => {}
                }
                if optimization.is_some() {
                    app.drive_optimizer
                        .show(&context, app.language == Language::Ru, true, false);
                }
                if scene.starts_with("privacy-") {
                    app.privacy_ui
                        .show(&context, app.language == Language::Ru, false);
                }
                if scene.starts_with("about-") {
                    app.about.show(&context, app.language == Language::Ru);
                }
                if scene == "diagnostics-markdown" {
                    app.draw_markdown_view(&context);
                }
            });
            for (id, delta) in &output.textures_delta.set {
                for image in delta {
                    renderer.update_texture(&device, &queue, *id, image);
                }
            }
            let jobs = context.tessellate(output.shapes, output.pixels_per_point);
            let screen = egui_wgpu::ScreenDescriptor {
                size_in_pixels: [width, height],
                pixels_per_point: output.pixels_per_point,
            };
            let mut encoder = device.create_command_encoder(&Default::default());
            let commands = renderer.update_buffers(&device, &queue, &mut encoder, &jobs, &screen);
            let view = texture.create_view(&Default::default());
            {
                let pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("PowerLab pixels"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Clear(wgpu::Color {
                                r: 0.02,
                                g: 0.04,
                                b: 0.08,
                                a: 1.,
                            }),
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    depth_stencil_attachment: None,
                    timestamp_writes: None,
                    occlusion_query_set: None,
                    multiview_mask: None,
                });
                renderer.render(&mut pass.forget_lifetime(), &jobs, &screen);
            }
            queue.submit(commands.into_iter().chain(Some(encoder.finish())));
            for id in &output.textures_delta.free {
                renderer.free_texture(id);
            }
            output.textures_delta.clear();
        }
        let stride = (width * 4).div_ceil(256) * 256;
        let buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: (stride * height) as u64,
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        let mut encoder = device.create_command_encoder(&Default::default());
        encoder.copy_texture_to_buffer(
            texture.as_image_copy(),
            wgpu::TexelCopyBufferInfo {
                buffer: &buffer,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(stride),
                    rows_per_image: None,
                },
            },
            texture.size(),
        );
        queue.submit(Some(encoder.finish()));
        let (tx, rx) = mpsc::channel();
        buffer.slice(..).map_async(wgpu::MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
        device
            .poll(wgpu::PollType::Wait {
                submission_index: None,
                // WARP renders 8.3M pixels in software. Keep the normal budget for smaller captures.
                timeout: Some(Duration::from_secs(if width >= 3840 { 75 } else { 10 })),
            })
            .unwrap();
        rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        let bytes = buffer.slice(..).get_mapped_range().unwrap();
        let mut rgba = vec![];
        for row in bytes.chunks_exact(stride as usize) {
            rgba.extend_from_slice(&row[..width as usize * 4]);
        }
        png(
            &evidence.join(format!("{scene}-{name}.png")),
            width,
            height,
            &rgba,
        );
        drop(bytes);
        buffer.unmap();
        if a6_test {
            let scale = context.pixels_per_point();
            let rows: Vec<_> = (0..4usize).map(|i| {
                let (r, enabled, label) = context.data(|d| {
                    d.get_temp::<(egui::Rect, bool, &'static str)>(egui::Id::new(("a6-trace", i)))
                }).unwrap();
                assert!(r.left() >= 0. && r.right() * scale <= width as f32 + 1.);
                assert!(r.top() >= 0. && r.bottom() * scale <= height as f32 + 1.);
                serde_json::json!({"label": label, "enabled": enabled,
                    "rect": [r.left() * scale, r.top() * scale, r.right() * scale, r.bottom() * scale]})
            }).collect();
            std::fs::write(
                evidence.join(format!("{scene}-{name}.json")),
                serde_json::to_vec_pretty(&rows).unwrap(),
            )
            .unwrap();
        }
        if b6_test {
            let scale = context.pixels_per_point();
            let mut previous: Option<egui::Rect> = None;
            let row: Vec<_> = (0..4usize).map(|index| {
                let (rect, label, enabled, natural) = context.data(|d| {
                    d.get_temp::<(egui::Rect, String, bool, f32)>(egui::Id::new(("b6-footer", index)))
                }).unwrap();
                assert!(rect.width() >= natural && rect.height() == 32., "{name}: {label}: {rect:?}");
                assert!(rect.left() >= 0. && rect.right() * scale <= width as f32 + 1., "{name}: {rect:?}");
                assert!(rect.top() >= 0. && rect.bottom() * scale <= height as f32 + 1., "{name}: {rect:?}");
                if let Some(left) = previous {
                    assert_eq!(left.top(), rect.top());
                    assert!((rect.left() - left.right() - 8.).abs() < 0.01);
                }
                previous = Some(rect);
                serde_json::json!({"label": label, "enabled": enabled, "rect_px": [
                    rect.left() * scale, rect.top() * scale, rect.right() * scale, rect.bottom() * scale
                ]})
            }).collect();
            std::fs::write(
                evidence.join(format!("{scene}-{name}.json")),
                serde_json::to_vec_pretty(&row).unwrap(),
            )
            .unwrap();
        }
        if poster_134 {
            let (image, frame, original_w, original_h) = context
                .data(|d| {
                    d.get_temp::<(egui::Rect, egui::Rect, u32, u32)>(egui::Id::new(
                        "poster-fit-trace",
                    ))
                })
                .unwrap();
            assert!(frame.expand(0.05).contains_rect(image));
            let to_px = |r: egui::Rect| {
                [
                    r.left() * dpi,
                    r.top() * dpi,
                    r.right() * dpi,
                    r.bottom() * dpi,
                ]
            };
            let evidence_data = serde_json::json!({"image_px":to_px(image),"body_px":to_px(frame),
                "screen":[width,height],"original_px":[original_w,original_h],"dpi":dpi});
            std::fs::write(
                evidence.join(format!("{scene}-{name}.json")),
                evidence_data.to_string(),
            )
            .unwrap();
        }
        if scene.starts_with("measured") {
            use crate::deep_checks::json::string as q;
            let center = &app.repair_center;
            let dock = app.repair_dock(app.language == Language::Ru);
            let volumes = center
                .volumes()
                .iter()
                .map(|v| {
                    format!(
                        "{{\"letter\":{},\"label\":{},\"system\":{}}}",
                        q(&v.drive),
                        q(&v.label),
                        v.system
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            let state = format!(
                "{{\"language\":{},\"tab\":{},\"tool\":{},\"selected\":{},\"phase\":{},\
                 \"percent\":{},\"active\":{},\"cancelable\":{},\"expanded_log\":{},\"volumes\":[{}],\"portable_order\":[{}]}}",
                q(if app.language == Language::Ru {
                    "ru"
                } else {
                    "en"
                }),
                q("C"),
                q(&center
                    .tool
                    .unwrap_or(DeepCheck::Dism)
                    .key()
                    .to_ascii_lowercase()),
                q(&center.volume),
                q(&dock.phase),
                dock.percent
                    .map_or_else(|| "null".into(), |p| p.to_string()),
                dock.active,
                dock.cancelable,
                center.expanded_log,
                volumes,
                PORTABLE_TILES
                    .iter()
                    .map(|tile| q(tile.node.trim_start_matches("c8.")))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            std::fs::write(
                evidence.join(format!("{scene}-{name}.json")),
                rl::trace_json(&context, &state, [width, height]),
            )
            .unwrap();
        }
    }
}
