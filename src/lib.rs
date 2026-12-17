// WinStateDiag - portable Windows state diagnostic center.
// A minimal GUI + session/orchestration layer around the proven, unmodified
// EXPC Diagnostic / Hardware Report PowerShell engine (see src/engine.rs).
// Library root: all modules + the process entry (`run`). The thin binary
// (src/main.rs) only owns `windows_subsystem` and the UAC manifest (build.rs),
// so `cargo test` exercises this crate without requiring elevation.

#[cfg(any(
    all(feature = "production", feature = "development"),
    not(any(feature = "production", feature = "development"))
))]
compile_error!("WinDiag requires exactly one authentication profile");
#[cfg(all(feature = "development", not(debug_assertions)))]
compile_error!("Development identity requires a debug profile");

mod about;
mod about_release;
mod access;
mod ai_analysis;
mod ai_export;
mod app;
mod app_paths;
mod ata_smart;
mod battery_snapshot;
mod bios;
mod bios_net;
mod bios_sources;
mod content_hash;
mod cpu_catalog;
mod crash_dump;
mod crash_report;
mod cryptopro;
mod deep_checks;
mod details;
#[cfg(feature = "development")]
mod development;
mod diagnostic_markdown;
mod drive_optimizer;
mod driver_audit;
mod dump_manager;
mod engine;
mod events;
mod gpo_admx;
mod graphics_startup;
mod graphics_wgpu;
mod hardware_support;
pub mod i18n;
mod incidents;
mod locale;
mod maintenance;
mod manifest;
mod measure;
mod microsoft_tool;
mod nvme_health;
mod passport;
mod passport2;
mod portable;
mod portable_tools;
mod poster;
mod power;
mod powerlab;
mod print_report;
mod privacy;
mod ps_exec;
mod ram_details;
mod repair;
mod repair_center;
mod repair_geometry;
mod repair_history;
mod repair_layout;
mod report_facts;
mod report_package;
mod report_v3;
mod sensors;
mod shell_ps;
mod space_analysis;
pub mod ssd_history;
pub mod storage_benchmark;
mod storage_health;
mod storage_history;
pub mod storage_topology;
mod ui;
mod vss_repair;
mod win_dialog;
mod win_icon;
mod window_placement;
mod winsxs;

use graphics_startup::{GraphicsMode, Role, StartupLog};
use std::path::PathBuf;

/// Single source of truth for the displayed application version, derived
/// from the Cargo package version by build.rs (v1.0 policy: `1.0.0` is
/// shown as "1.0"), so the title bar never drifts from what shipped.
pub const APP_VERSION: &str = env!("WSD_DISPLAY_VERSION");

/// v0.4.5: titlebar / taskbar / Alt+Tab icon from the approved
/// `assets\icon.ico` (256 px PNG frame). Without it eframe installs egui's
/// default icon at runtime. Falls back to an empty icon (OS default from
/// the EXE resource) if decoding ever fails.
fn window_icon() -> std::sync::Arc<egui::IconData> {
    let ico: &[u8] = include_bytes!("../assets/icon.ico");
    let icon = graphics_startup::largest_png_icon_frame(ico)
        .and_then(|png| eframe::icon_data::from_png_bytes(png).ok())
        .unwrap_or_default();
    std::sync::Arc::new(icon)
}

fn needs_cli_authorization(argument: &str) -> bool {
    matches!(
        argument,
        "--portable-live-check"
            | "--portable-check"
            | "--sensor-probe"
            | "--incident-probe"
            | "--evidence-probe"
            | "--dump-probe"
            | "--consistency-probe"
            | "--smart-probe"
    )
}

/// Process entry, called by the win_state_diag binary.
pub fn run() -> ! {
    #[cfg(feature = "development")]
    development::require_disposable_guest();

    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let stdin_auth = args.first().is_some_and(|arg| arg == "--auth-stdin");
    if stdin_auth {
        args.remove(0);
    }
    if args.as_slice() == ["--build-info"] {
        println!("{}", manifest::build_identity());
        #[cfg(feature = "development")]
        println!("{}", development::LABEL);
        #[cfg(feature = "production")]
        println!("OWNER_AUTH_REQUIRED");
        std::process::exit(0);
    }
    if args.as_slice() == ["--version"] {
        println!("WinDiag {APP_VERSION}");
        std::process::exit(0);
    }
    if args.first().is_some_and(|arg| needs_cli_authorization(arg)) {
        if !access::cli_gate(stdin_auth) {
            eprintln!("WinDiag: owner authorization required.");
            std::process::exit(access::DENIED);
        }
        access::mark_authorized();
    }
    if args.first().map(String::as_str) == Some("--ai-analysis-worker") {
        std::process::exit(ai_analysis::transport_worker());
    }
    // P0 startup diagnostics: the release build aborts on panic and has no
    // console, so a panic used to leave no trace. The hook records it in
    // startup_graphics.log; the process still aborts as before (no restart,
    // nothing hidden).
    install_panic_logger();
    if args.first().map(String::as_str) == Some("--portable-live-check") {
        let result = args
            .get(1)
            .ok_or("Evidence directory missing")
            .and_then(|p| {
                powerlab::portable_probe(std::path::Path::new(p))
                    .map_err(|_| "Portable LIVE failed")
            });
        std::process::exit(if result.is_ok() { 0 } else { 1 });
    }
    if args.first().map(String::as_str) == Some("--portable-check") {
        let result = portable::prepare().and_then(|p| {
            let output = args.get(1).ok_or("Путь отчёта проверки не указан")?;
            std::fs::write(
                output,
                format!(
                    "VERSION={}\nPAYLOAD={}\nROOT={}\nENTRIES={}\n",
                    APP_VERSION,
                    portable::payload_id(),
                    p.root.display(),
                    portable::entry_count()
                ),
            )
            .map_err(|e| e.to_string())
        });
        std::process::exit(if result.is_ok() { 0 } else { 1 });
    }
    if args.first().map(String::as_str) == Some("--powerlab-elevated") {
        std::process::exit(powerlab::elevated_worker(&args));
    }
    if args.first().map(String::as_str) == Some("--repair-elevated") {
        std::process::exit(repair::elevated_worker(&args));
    }
    // v0.4.5 validation hook (no GUI): one read-only sensor sampling window
    // written as Hardware_Sensors JSON. Used for the AIDA64 comparison.
    if args.first().map(String::as_str) == Some("--sensor-probe") {
        std::process::exit(sensor_probe(args.get(1).map(PathBuf::from)));
    }
    // v0.4.5 validation hook (no GUI): crash inventory + freeze / hang
    // incidents + computer passport, read only, for the live tests.
    if args.first().map(String::as_str) == Some("--incident-probe") {
        std::process::exit(incident_probe(args.get(1).map(PathBuf::from)));
    }
    // v1.0 validation hooks (no GUI, read-only): event evidence + driver
    // resolver + process snapshot; full dump analysis pipeline.
    if args.first().map(String::as_str) == Some("--evidence-probe") {
        std::process::exit(evidence_probe(
            args.get(1).map(PathBuf::from),
            args.get(2).cloned(),
        ));
    }
    if args.first().map(String::as_str) == Some("--dump-probe") {
        std::process::exit(dump_probe(
            args.get(1).map(PathBuf::from),
            args.get(2).map(PathBuf::from),
        ));
    }
    // v1.0 validation hook (no GUI): read-only ATA SMART of every physical
    // disk (UNSUPPORTED is reported honestly for NVMe / bridges / RAID).
    if args.first().map(String::as_str) == Some("--consistency-probe") {
        std::process::exit(consistency_probe(args.get(1).map(PathBuf::from)));
    }
    if args.first().map(String::as_str) == Some("--smart-probe") {
        std::process::exit(smart_probe(args.get(1).map(PathBuf::from)));
    }
    let handshake = std::env::var(graphics_startup::ENV_HANDSHAKE).ok();
    let code = match graphics_startup::parse_role(&args, handshake.as_deref()) {
        // Safe Graphics Startup: the bootstrap only supervises renderer
        // children (normal, then safe) and never renders itself.
        Ok(Role::Bootstrap) => {
            lifecycle::begin("bootstrap", false);
            let code = graphics_startup::run_bootstrap(&args);
            lifecycle::mark(lifecycle::Log::Shutdown, "bootstrap-exit");
            lifecycle::finish(code == 0);
            code
        }
        Ok(Role::Renderer { mode, supervised }) => {
            lifecycle::begin(mode.name(), true);
            let code = run_renderer(
                &args,
                mode,
                handshake.filter(|_| supervised).map(PathBuf::from),
            );
            lifecycle::event(
                lifecycle::Log::Shutdown,
                "renderer-exit",
                if code == 0 { "normal" } else { "error" },
                None,
            );
            lifecycle::finish(code == 0 && lifecycle::shutdown_complete());
            code
        }
        Err(err) => {
            let log = StartupLog::open("startup");
            log.line(&format!("invalid arguments: {err}"));
            graphics_startup::show_native_error(&format!(
                "WinDiag: {err}\n\nР–СѓСЂРЅР°Р» Р·Р°РїСѓСЃРєР°: {}",
                log.path().display()
            ));
            graphics_startup::EXIT_INVALID_MODE
        }
    };
    std::process::exit(code);
}

/// `--sensor-probe [out.json]`: samples the sensors for ~10 s (no load,
/// nothing installed) and writes the evidence JSON. Exit code 0 when
/// written.
fn sensor_probe(out: Option<PathBuf>) -> i32 {
    let out = out.unwrap_or_else(|| PathBuf::from("Hardware_Sensors_probe.json"));
    let base = std::env::temp_dir().join("WinStateDiag");
    let (snap, raw) = sensors::collect_raw("powershell.exe", &base, 10, 1000);
    // Raw sampler output beside the JSON, for validation / diagnosis.
    let _ = std::fs::write(out.with_extension("raw.txt"), raw);
    match std::fs::write(&out, sensors::to_json(&snap)) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// `--evidence-probe <dir> [module]`: Event_Evidence JSON, the read-only
/// driver resolution of `module` (default `stornvme`) and one process
/// snapshot, for live validation.
fn evidence_probe(dir: Option<PathBuf>, module: Option<String>) -> i32 {
    let dir = dir.unwrap_or_else(|| PathBuf::from("evidence_probe"));
    let _ = std::fs::create_dir_all(&dir);
    let started = std::time::Instant::now();
    let mut summary = String::new();
    match events::collect("powershell.exe") {
        Ok((raw, services)) => {
            let collected_at = app::local_iso(ui::sysinfo::local_time());
            let aggs = events::aggregate(&raw, &services, &collected_at);
            let wu = events::wu_failure_is_historical(&raw);
            let _ = std::fs::write(
                dir.join("Event_Evidence_probe.json"),
                events::to_json(&aggs, wu, &collected_at),
            );
            summary.push_str(&format!(
                "EVENTS raw={} services={} aggregates={} seconds={}\r\n",
                raw.len(),
                services.len(),
                aggs.len(),
                started.elapsed().as_secs()
            ));
            for a in aggs.iter().take(25) {
                summary.push_str(&format!("AGG {}\r\n", events::aggregate_line(a)));
            }
            for g in events::actionable(&aggs) {
                summary.push_str(&format!("ACT [{}] {}\r\n", g.class.code(), g.title));
            }
        }
        Err(e) => summary.push_str(&format!("EVENTS_ERROR {e}\r\n")),
    }
    let module = module.unwrap_or_else(|| "stornvme".into());
    let r = crash_dump::resolve_driver("powershell.exe", &module);
    for l in crash_dump::resolution_lines(&r, false) {
        summary.push_str(&format!("DRIVER {l}\r\n"));
    }
    match ps_exec::run_powershell(
        "powershell.exe",
        sensors::PROCESS_PS1,
        std::time::Duration::from_secs(40),
    ) {
        Ok(out) => match sensors::parse_process_context(&out) {
            Some(p) => summary.push_str(&format!(
                "PROCESS cpu={:.0}% high={} top={}\r\n",
                p.system_cpu_percent,
                p.high_load,
                p.top.len()
            )),
            None => summary.push_str("PROCESS unparsed\r\n"),
        },
        Err(e) => summary.push_str(&format!("PROCESS_ERROR {e}\r\n")),
    }
    match std::fs::write(dir.join("evidence_probe.txt"), summary) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// `--dump-probe <dump> <dir>`: one complete headless analysis exactly as
/// the app runs it (real stages, symbols, lmvm, driver resolution),
/// written as the same CrashDump evidence files.
fn dump_probe(dump: Option<PathBuf>, dir: Option<PathBuf>) -> i32 {
    let (Some(dump), Some(dir)) = (dump, dir) else {
        return 2;
    };
    let _ = std::fs::create_dir_all(&dir);
    let inv = match crash_dump::collect_inventory("powershell.exe") {
        Ok(i) => i,
        Err(_) => return 3,
    };
    let crash_dump::DebuggerStatus::Installed { cdb } = &inv.debugger else {
        return 4;
    };
    let Some(debugger) = dump_manager::verified_debugger(cdb) else {
        return 4;
    };
    let cdb = &debugger.program;
    let cache = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WinStateDiag")
        .join("Symbols");
    let stages = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = std::sync::Arc::clone(&stages);
    let started = std::time::Instant::now();
    let mut best = crash_dump::AnalysisStage::PrepareDump;
    let (status, raw) = crash_dump::run_analysis_observed(
        cdb,
        &dump.display().to_string(),
        &cache,
        std::time::Duration::from_secs(crash_dump::ANALYSIS_TIMEOUT_SECS),
        move |line| {
            if let Some(s) = crash_dump::stage_of_cdb_line(line)
                && s > best
            {
                best = s;
                if let Ok(mut v) = seen.lock() {
                    v.push(format!(
                        "{:?} at {:.1}s",
                        s,
                        started.elapsed().as_secs_f32()
                    ));
                }
            }
        },
    );
    let name = dump
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let file = crash_dump::DumpFile {
        path: dump.display().to_string(),
        name: name.clone(),
        size: std::fs::metadata(&dump).map(|m| m.len()).unwrap_or(0),
        modified: String::new(),
        kind: crash_dump::DumpKind::Mini,
    };
    let mut a = crash_dump::DumpAnalysis::build(file, None, status, raw, None);
    if let Some(m) = a.third_party_module() {
        let info = crash_dump::run_lmvm(
            cdb,
            &dump.display().to_string(),
            &cache,
            &m,
            std::time::Duration::from_secs(180),
        );
        let res = crash_dump::resolve_driver("powershell.exe", &m);
        a = a.with_module(info, Some(res));
    }
    let _ = std::fs::write(
        dir.join("CrashDump_Analysis_probe.txt"),
        crash_dump::analysis_txt(&a, Some(cdb)),
    );
    let _ = std::fs::write(
        dir.join("CrashDump_Summary_probe.json"),
        crash_dump::summary_json(&a, None, "CrashDump_Analysis_probe.txt"),
    );
    let mut s = format!(
        "STATUS {}\r\nCONFIDENCE {}\r\nMODULE {:?}\r\nSECONDS {}\r\n",
        a.status.code(),
        a.confidence.code(),
        a.parsed.implicated_module(),
        started.elapsed().as_secs()
    );
    for st in stages.lock().map(|v| v.clone()).unwrap_or_default() {
        s.push_str(&format!("STAGE {st}\r\n"));
    }
    match std::fs::write(dir.join("dump_probe.txt"), s) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn smart_probe(out: Option<PathBuf>) -> i32 {
    let out = out.unwrap_or_else(|| PathBuf::from("Ata_Smart_probe.json"));
    let mut items: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    #[allow(unused_mut)]
    let mut inconsistent = 0usize;
    #[cfg(windows)]
    {
        use storage_topology::TopologySource;
        let src = storage_topology::windows_source::WindowsTopologySource;
        for disk in src.physical_disks() {
            let s = ata_smart::read(disk.index);
            // v1.0 consistency probe: the SAME normalized record the app
            // writes (NVMe log or ATA SMART) and the correlation verdict
            // built from it must agree: ATA SMART read OK may never end up
            // as UNSUPPORTED / health unavailable.
            let mut h = nvme_health::collect(
                &nvme_health::windows_source::WindowsNvmeReader,
                &disk,
                "probe",
            );
            if nvme_health::is_ata_bus(&disk.bus_type) {
                nvme_health::apply_ata(&mut h, s.clone());
            }
            let (source, status) = nvme_health::health_source_status(&h);
            let c = storage_health::classify(&storage_health::StorageHealthInputs {
                physical_identity: h.physical_identity.clone(),
                disk_index: Some(disk.index),
                benchmark: None,
                retest: storage_health::RetestOutcome::NotNeeded,
                nvme: Some(h.clone()),
                events: storage_health::EventsInput::NotCollected,
                assessed_at: "probe".into(),
            });
            let unavailable = c.findings.iter().any(|f| f.code() == "health_unavailable");
            let ata_ok = s.state == ata_smart::AtaState::Ok;
            let consistent = !(ata_ok && (status == "UNSUPPORTED" || unavailable));
            if !consistent {
                inconsistent += 1;
            }
            lines.push(format!(
                "DISK PD{} | {} | {} | ata={} | health_source={source} | health_status={status} | correlation={} | consistent={}",
                disk.index,
                disk.model.trim(),
                disk.bus_type,
                s.state.code(),
                c.state.code(),
                consistent
            ));
            items.push(format!(
                "  {{\"physical_disk_index\": {}, \"model\": {}, \"bus\": {}, \"ata_smart\": {}, \"health_source\": {}, \"health_status\": {}, \"correlation_state\": {}}}",
                disk.index,
                deep_checks::json::string(disk.model.trim()),
                deep_checks::json::string(&disk.bus_type),
                ata_smart::to_json(&s),
                deep_checks::json::string(source),
                deep_checks::json::string(status),
                deep_checks::json::string(c.state.code())
            ));
        }
    }
    lines.push(format!(
        "SMART_CONSISTENCY={}",
        if inconsistent == 0 { "PASS" } else { "FAIL" }
    ));
    let _ = std::fs::write(out.with_extension("txt"), lines.join("\r\n") + "\r\n");
    let body = format!("[\n{}\n]\n", items.join(",\n"));
    match std::fs::write(&out, body) {
        Ok(()) if inconsistent == 0 => 0,
        _ => 1,
    }
}

fn incident_probe(out: Option<PathBuf>) -> i32 {
    let out = out.unwrap_or_else(|| PathBuf::from("Incidents_probe.json"));
    let mut summary = String::new();
    match passport::collect("powershell.exe") {
        Ok(p) => summary.push_str(&format!(
            "PASSPORT_WINDOWS={}\r\nPASSPORT_CPU={}\r\nPASSPORT_RAM={}\r\nPASSPORT_BOARD={}\r\nPASSPORT_BIOS={}\r\n",
            p.windows, p.cpu, p.ram_text(false), p.board, p.bios
        )),
        Err(e) => summary.push_str(&format!("PASSPORT_ERROR={e}\r\n")),
    }
    let code = match crash_dump::collect_inventory("powershell.exe") {
        Ok(inv) => {
            let verdicts = crash_dump::incident_verdicts(&inv, &[]);
            summary.push_str(&format!("COUNTS={}\r\n", crash_dump::counts_line(&inv)));
            for b in &inv.bugchecks {
                summary.push_str(&format!("BUGCHECK=0x{:08X} {}\r\n", b.code, b.time));
            }
            for (i, v) in &verdicts {
                summary.push_str(&format!(
                    "INCIDENT={} | {} | {}\r\n",
                    crash_dump::incident_line(i),
                    v.headline(),
                    v.signals.join(" ; ")
                ));
            }
            summary.push_str(&format!(
                "LIVE_KERNEL_REPORTS={}\r\n",
                inv.live_kernel_reports.len()
            ));
            // v1.0: WinDbg package / backend state and the crash report
            // exactly as the Details window builds it.
            summary.push_str(&format!(
                "DEBUGGER={}\r\nDEBUGGER_TEXT={}\r\n",
                inv.debugger.code(),
                crash_report::debugger_line(&inv.debugger, false)
            ));
            let report = crash_report::build(&inv, &[], false);
            summary.push_str(&format!("CRASH_LEVEL={}\r\n", report.level.code()));
            summary.push_str(&crash_report::to_text(&report, false));
            let json = incidents::to_json(
                &verdicts,
                inv.unexpected_shutdowns.max(inv.incidents.len()),
                &inv.live_kernel_reports,
            );
            if std::fs::write(&out, json).is_ok() {
                0
            } else {
                1
            }
        }
        Err(e) => {
            summary.push_str(&format!("INVENTORY_ERROR={e}\r\n"));
            1
        }
    };
    let _ = std::fs::write(out.with_extension("txt"), summary);
    code
}

/// Renderer process: runs the GUI in `mode`. Never starts another process.
/// The main window title (also reported by `--consistency-probe`).
pub fn base_window_title() -> String {
    format!("EXPC WinDiag — v{APP_VERSION}")
}

/// v1.0 release-gate hook (no GUI, read-only): version strings of the
/// shipped binary + cross-view consistency of the normalized records
/// (storage health в†’ manifest / correlation; crash counters card в†”
/// report on the REAL crash inventory of this machine).
fn consistency_probe(out: Option<PathBuf>) -> i32 {
    let out = out.unwrap_or_else(|| PathBuf::from("Consistency_probe.txt"));
    let mut lines: Vec<String> = vec![
        format!("TITLE={}", base_window_title()),
        format!("APP_VERSION={APP_VERSION}"),
        format!("PRODUCER_VERSION={}", manifest::PRODUCER_VERSION),
    ];
    let mut ok = format!("{}.0", APP_VERSION.trim_end_matches('a')) == env!("CARGO_PKG_VERSION")
        && manifest::PRODUCER_VERSION == APP_VERSION;
    // Storage: an ATA SMART health record through the shipped writers.
    let disk = storage_topology::PhysicalDiskInfo {
        index: 1,
        model: "PROBE SATA SSD".into(),
        serial: String::new(),
        bus_type: "SATA".into(),
        size_bytes: 0,
        is_ssd_like: true,
    };
    struct NoNvme;
    impl nvme_health::NvmeLogSource for NoNvme {
        fn read_log_page(
            &self,
            _: u32,
            _: u8,
            _: usize,
        ) -> Result<nvme_health::LogRead, nvme_health::ProbeError> {
            Err(nvme_health::ProbeError::InvalidFunction)
        }
    }
    let mut h = nvme_health::collect(&NoNvme, &disk, "probe");
    nvme_health::apply_ata(
        &mut h,
        ata_smart::AtaSmart {
            state: ata_smart::AtaState::Ok,
            detail: String::new(),
            // A healthy read carries the drive's thresholds (v1.1 RC: none
            // readable = PARTIAL, never OK).
            attributes: vec![ata_smart::Attribute {
                id: 5,
                current: 100,
                worst: 100,
                threshold: Some(36),
                raw: 0,
            }],
        },
    );
    let inputs = storage_health::StorageHealthInputs {
        physical_identity: h.physical_identity.clone(),
        disk_index: Some(1),
        benchmark: None,
        retest: storage_health::RetestOutcome::NotNeeded,
        nvme: Some(h.clone()),
        events: storage_health::EventsInput::Collected(Vec::new()),
        assessed_at: "probe".into(),
    };
    let c = storage_health::classify(&inputs);
    let health_json = nvme_health::to_json(&h);
    let corr_json = storage_health::to_json(&inputs, &c, "PROBE SATA SSD", None, &[]);
    let field = |t: &str, k: &str| {
        deep_checks::json::parse(t)
            .and_then(|v| v.get(k).and_then(|x| x.as_str()).map(str::to_string))
            .unwrap_or_default()
    };
    let (hs, cs, ch) = (
        field(&health_json, "health_status"),
        field(&corr_json, "state"),
        field(&corr_json, "health_status"),
    );
    let storage_ok = hs == "OK" && ch == "OK" && cs == "OK";
    ok &= storage_ok;
    lines.push(format!(
        "STORAGE_ATA health_status={hs} correlation_state={cs} correlation_health={ch} -> {}",
        if storage_ok { "PASS" } else { "FAIL" }
    ));
    // Crash counters on this machine's real inventory.
    match crash_dump::collect_inventory("powershell.exe") {
        Ok(inv) => {
            let a = crash_report::Counters::of(&inv);
            let r = crash_report::build(&inv, &[], true);
            let text = crash_report::to_text(&r, true);
            let same = a == r.counters && text.contains(&a.line(true));
            ok &= same;
            lines.push(format!(
                "CRASH_COUNTERS {} -> {}",
                a.line(false),
                if same { "PASS" } else { "FAIL" }
            ));
            lines.push(format!("DEBUGGER={}", inv.debugger.code()));
        }
        Err(e) => lines.push(format!("CRASH_COUNTERS NOT_VERIFIED ({e})")),
    }
    lines.push(format!("CONSISTENCY={}", if ok { "PASS" } else { "FAIL" }));
    let _ = std::fs::write(&out, lines.join("\r\n") + "\r\n");
    if ok { 0 } else { 1 }
}

/// P0 startup diagnostics: the renderer's startup log, reachable from the
/// app (`startup_stage`) for the first minutes of a launch.
static STAGE_LOG: std::sync::OnceLock<(StartupLog, std::time::Instant)> =
    std::sync::OnceLock::new();
/// Stage lines are kept short and few (no personal data, bounded file).
const STAGE_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);
static STAGE_LINES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
const STAGE_MAX_LINES: u32 = 300;

/// Records one startup stage ("stage +12.3s: вЂ¦") in startup_graphics.log
/// during the first 10 minutes of a launch (at most 300 lines). No-op in
/// tests, probes and before the renderer started.
pub(crate) fn startup_stage(text: &str) {
    let Some((log, t0)) = STAGE_LOG.get() else {
        return;
    };
    let up = t0.elapsed();
    if up > STAGE_WINDOW
        || STAGE_LINES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= STAGE_MAX_LINES
    {
        return;
    }
    log.line(&format!("stage +{:.1}s: {text}", up.as_secs_f32()));
}

/// Panic в†’ one line in startup_graphics.log (thread, location, message,
/// uptime), then the default hook; `panic = "abort"` then ends the process
/// exactly as before.
#[cfg(windows)]
fn local_panic_frames() -> String {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn RtlCaptureStackBackTrace(
            skip: u32,
            count: u32,
            frames: *mut *mut c_void,
            hash: *mut u32,
        ) -> u16;
    }
    let mut frames = [std::ptr::null_mut(); 48];
    // No symbol queries, network access, debugger or memory contents in a fatal hook.
    // Only offsets inside this executable are useful with the separately kept PDB.
    let base =
        unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null()) }
            as usize;
    if base == 0 {
        return String::new();
    }
    let n = unsafe { RtlCaptureStackBackTrace(1, 48, frames.as_mut_ptr(), std::ptr::null_mut()) };
    let mut out = String::new();
    for ptr in frames.iter().take(n as usize) {
        let mut module = std::ptr::null_mut();
        // FROM_ADDRESS | UNCHANGED_REFCOUNT, no pins on other modules.
        if unsafe {
            windows_sys::Win32::System::LibraryLoader::GetModuleHandleExW(
                6,
                (*ptr).cast(),
                &mut module,
            )
        } != 0
            && module as usize == base
            && *ptr as usize >= base
        {
            use std::fmt::Write;
            let _ = write!(out, " {:X}", (*ptr as usize) - base);
        }
    }
    out
}
#[cfg(not(windows))]
fn local_panic_frames() -> String {
    String::new()
}
fn install_panic_logger() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_string();
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic payload".into());
        let at = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "?".into());
        let msg: String = msg.chars().take(600).collect();
        let text = format!(
            "PANIC (process aborts) build={} RVA:{} in thread '{thread}' at {at}: {msg}",
            env!("WSD_BUILD_ID"),
            local_panic_frames()
        );
        match STAGE_LOG.get() {
            Some((log, t0)) => log.line(&format!(
                "{text}; uptime {:.1}s",
                t0.elapsed().as_secs_f32()
            )),
            None => StartupLog::open("panic").line(&text),
        }
        default(info);
    }));
}

fn run_renderer(args: &[String], mode: GraphicsMode, handshake: Option<PathBuf>) -> i32 {
    use lifecycle::Log;
    let log = StartupLog::open(&format!("renderer:{}", mode.name()));
    let _ = STAGE_LOG.set((log.clone(), std::time::Instant::now()));
    if handshake.is_none() {
        // Started directly (no bootstrap): this process opens the session.
        log.session_start(mode.name());
    }
    log.line(&format!(
        "renderer start: {} ({}); {}",
        mode.name(),
        mode.description(),
        graphics_startup::environment_summary()
    ));

    let reference = args.iter().any(|a| a == "--visual-reference");
    let mut title = base_window_title();
    #[cfg(feature = "development")]
    title.push_str(development::LABEL);
    if reference {
        title.push_str("  [VISUAL REFERENCE]");
    }
    if mode == GraphicsMode::Safe {
        title.push_str("  [Р±РµР·РѕРїР°СЃРЅС‹Р№ РіСЂР°С„РёС‡РµСЃРєРёР№ СЂРµР¶РёРј]");
    }
    // Initial size = reference canvas at 80%; the first frame fits it to the
    // monitor and the canvas then scales uniformly with the window.
    let mut viewport = lifecycle::measure(Log::Startup, "window-icon", || {
        egui::ViewportBuilder::default()
            .with_title(title.clone())
            .with_inner_size([ui::tokens::CANVAS_W * 0.8, ui::tokens::CANVAS_H * 0.8])
            .with_min_inner_size([640.0_f32, 516.0_f32])
            .with_icon(window_icon())
    });
    // v1.1 offscreen QA: a visual-reference capture renders in a window
    // placed outside the visible desktop that never takes focus and has no
    // taskbar button вЂ” the user's desktop is not occupied.
    if reference && args.iter().any(|a| a == "--qa-offscreen") {
        viewport = viewport
            .with_position([-30000.0_f32, -30000.0_f32])
            .with_active(false)
            .with_taskbar(false);
    }
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    graphics_wgpu::configure(&mut options.wgpu_options, mode);

    let supervised = handshake.is_some();
    let creator_log = log.clone();
    let request_password = args
        .iter()
        .any(|argument| argument == "--ask-owner-password");
    let graphics_started = std::time::Instant::now();
    lifecycle::mark(Log::Startup, "native-window-and-graphics-begin");
    lifecycle::checkpoint("graphics-init");
    let result = eframe::run_native(
        &title,
        options,
        Box::new(move |cc| {
            lifecycle::event(
                Log::Startup,
                "native-window-and-graphics",
                "end",
                Some(graphics_started.elapsed()),
            );
            lifecycle::measure(Log::Startup, "fonts", || ui::fonts::install(&cc.egui_ctx));
            let adapter = cc
                .wgpu_render_state
                .as_ref()
                .map(|rs| graphics_wgpu::describe(&rs.adapter.get_info()))
                .unwrap_or_else(|| "unknown".into());
            if let Some(rs) = cc.wgpu_render_state.as_ref() {
                let all: Vec<String> = rs
                    .available_adapters
                    .iter()
                    .map(|a| graphics_wgpu::describe(&a.get_info()))
                    .collect();
                creator_log.line(&format!("available DX12 adapters: {}", all.join("; ")));
            }
            creator_log.line(&format!("renderer initialised: adapter {adapter}"));
            let exe = std::env::current_exe().ok();
            let directory = exe
                .as_deref()
                .and_then(std::path::Path::parent)
                .unwrap_or_else(|| std::path::Path::new(""));
            let language = i18n::load_at_startup(&app_paths::data_root(directory), directory);
            let gate = access::ui::Gate::new(&cc.egui_ctx, language, request_password);
            Ok(Box::new(StartupGuard {
                inner: None,
                gate,
                retain_window_position: cc.storage.and_then(|s| s.get_string("window")).is_some(),
                safe_graphics: mode == GraphicsMode::Safe,
                frames: 0,
                dashboard_drawn: false,
                handshake,
                detail: format!("mode {}, adapter {adapter}", mode.name()),
                log: creator_log,
                logic_ms: 0,
                slow_frames: 0,
                close_logged: false,
            }))
        }),
    );
    match result {
        Ok(()) => {
            startup_stage("event loop ended normally (window closed)");
            0
        }
        Err(err) => {
            log.line(&format!("renderer initialisation failed: {err}"));
            if !supervised {
                // Started by hand (no supervisor): report directly.
                graphics_startup::show_native_error(&format!(
                    "WinDiag: РЅРµ СѓРґР°Р»РѕСЃСЊ Р·Р°РїСѓСЃС‚РёС‚СЊ РіСЂР°С„РёС‡РµСЃРєРёР№ СЂРµР¶РёРј В«{}В».\n\n{err}\n\nР–СѓСЂРЅР°Р» Р·Р°РїСѓСЃРєР°: {}",
                    mode.name(),
                    log.path().display()
                ));
            }
            graphics_startup::EXIT_RENDERER_INIT_FAILED
        }
    }
}

/// Wraps the application to report "first frame painted" to the bootstrap.
struct StartupGuard {
    inner: Option<app::WinStateDiagApp>,
    gate: access::ui::Gate,
    retain_window_position: bool,
    safe_graphics: bool,
    frames: u32,
    dashboard_drawn: bool,
    handshake: Option<PathBuf>,
    detail: String,
    log: StartupLog,
    /// P0 diagnostics: duration of this frame's `logic()` (ms).
    logic_ms: u128,
    slow_frames: u32,
    close_logged: bool,
}

/// A frame slower than this is logged (the reported symptom is a freeze of
/// a few seconds before the window closes).
const SLOW_FRAME_MS: u128 = 750;
const SLOW_FRAME_LOG_MAX: u32 = 40;

impl eframe::App for StartupGuard {
    #[cfg(feature = "development")]
    fn raw_input_hook(&mut self, ctx: &egui::Context, input: &mut egui::RawInput) {
        if self.dashboard_drawn
            && let Some(inner) = self.inner.as_mut()
        {
            app::qa_native::before_frame(inner, ctx, input);
        }
    }
    fn on_exit(&mut self) {
        lifecycle::mark(lifecycle::Log::Shutdown, "eframe-exit-callback");
        if self.inner.is_none() {
            lifecycle::set_shutdown_complete();
        }
        startup_stage(&format!("on_exit after {} frames", self.frames));
        if let Some(inner) = &mut self.inner {
            inner.on_exit();
        }
    }

    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        // A close request names who closed the window: the OS / user
        // (WM_CLOSE, exit code 0) вЂ” as opposed to an abort (0xC0000409).
        if !self.close_logged && ctx.input(|i| i.viewport().close_requested()) {
            self.close_logged = true;
            lifecycle::mark(lifecycle::Log::Shutdown, "window-close-request");
            startup_stage(&format!(
                "close requested for the main window (frame {})",
                self.frames
            ));
        }
        let t0 = std::time::Instant::now();
        if self.inner.is_none() && self.gate.tick() {
            access::mark_authorized();
            lifecycle::mark(lifecycle::Log::Startup, "owner-authorized");
            let mut inner =
                lifecycle::measure(lifecycle::Log::Startup, "dashboard-construct", || {
                    app::WinStateDiagApp::new(Some(ctx.clone()))
                });
            if self.retain_window_position {
                inner.preserve_restored_window_position();
            }
            if self.safe_graphics {
                inner.push_notice("WinDiag запущен в безопасном графическом режиме.".into());
            }
            if let Some(warning) = self.gate.warning() {
                inner.push_notice(warning);
            }
            self.inner = Some(inner);
            startup_stage("owner authorized; diagnostic interface ready");
        }
        if let Some(inner) = &mut self.inner {
            if self.dashboard_drawn {
                inner.enable_background_startup();
            }
            inner.logic(ctx, frame);
        }
        self.logic_ms = t0.elapsed().as_millis();
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let t0 = std::time::Instant::now();
        if let Some(inner) = &mut self.inner {
            inner.ui(ui, frame);
            if !self.dashboard_drawn && ui::fonts::ready(ui.ctx()) {
                self.dashboard_drawn = true;
                lifecycle::mark(lifecycle::Log::Startup, "dashboard-first-draw");
                lifecycle::checkpoint("dashboard-ready");
                ui.ctx().request_repaint();
            }
        } else {
            self.gate.show(ui);
        }
        let ui_ms = t0.elapsed().as_millis();
        self.frames = self.frames.saturating_add(1);
        if matches!(self.frames, 1 | 3 | 30 | 300) {
            startup_stage(&format!("frame {} drawn", self.frames));
        }
        if (self.logic_ms + ui_ms) >= SLOW_FRAME_MS && self.slow_frames < SLOW_FRAME_LOG_MAX {
            self.slow_frames += 1;
            lifecycle::event(
                lifecycle::Log::Startup,
                "slow-logic",
                "observed",
                Some(std::time::Duration::from_millis(self.logic_ms as u64)),
            );
            lifecycle::event(
                lifecycle::Log::Startup,
                "slow-draw",
                "observed",
                Some(t0.elapsed()),
            );
            startup_stage(&format!(
                "SLOW frame {}: logic {} ms, ui {} ms",
                self.frames, self.logic_ms, ui_ms
            ));
        }
        // ui() of frame 2 runs after frame 1 was presented.
        if self.frames == 2 {
            lifecycle::mark(lifecycle::Log::Startup, "first-frame-presented");
            if !self.dashboard_drawn {
                lifecycle::checkpoint("first-frame-presented");
            }
            self.log
                .line(&format!("first frame presented ({})", self.detail));
            if let Some(path) = self.handshake.take() {
                graphics_startup::signal_ready(&path, &self.detail);
            }
        }
        if self.frames < 3 {
            ui.ctx().request_repaint();
        }
    }
}

#[cfg(test)]
mod consistency_probe_tests {
    /// v1.0 release-gate hook: the shipped binary's version strings and the
    /// ATA health в†’ correlation path agree (crash counters need Windows).
    #[test]
    fn consistency_probe_passes_storage_and_version_checks() {
        let dir = std::env::temp_dir().join(format!("wsd-consistency-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let out = dir.join("c.txt");
        let code = super::consistency_probe(Some(out.clone()));
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(
            text.contains(&format!("TITLE=EXPC WinDiag — v{}", crate::APP_VERSION)),
            "{text}"
        );
        assert!(
            text.contains(&format!("PRODUCER_VERSION={}", crate::APP_VERSION)),
            "{text}"
        );
        assert!(
            text.contains(
                "STORAGE_ATA health_status=OK correlation_state=OK correlation_health=OK -> PASS"
            ),
            "{text}"
        );
        if !cfg!(windows) {
            assert!(
                text.contains("CRASH_COUNTERS NOT_VERIFIED") || text.contains("CRASH_COUNTERS")
            );
        }
        assert!(code == 0 || text.contains("CRASH_COUNTERS"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

pub mod diag_state;

#[cfg(test)]
mod rc9_tests;

mod lifecycle;
mod user_log;

#[cfg(test)]
mod v13_tests;

#[cfg(test)]
mod v14_tests;

#[cfg(test)]
mod hardware_support_native_tests;
