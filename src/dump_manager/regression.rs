use super::*;
use crate::incidents::Incident;

fn fixture_row(name: &str, category: &str, kind: Kind, index: usize) -> Row {
    Row {
        dump: DumpFile {
            path: format!(r"C:\Synthetic\{index}\{name}"),
            name: name.into(),
            size: 64000,
            modified: format!("unix:{}", 1_796_394_600_i64 - index as i64),
            kind: DumpKind::Mini,
        },
        kind,
        local: true,
        group: Group::Unassigned,
        event: None,
        category: category.into(),
    }
}
fn inventory() -> Inventory {
    Inventory {
        bugchecks: vec![],
        dumps: vec![],
        debugger: DebuggerStatus::NotInstalled,
        notes: vec![],
        unexpected_shutdowns: 0,
        incidents: vec![],
        live_kernel_reports: vec![],
    }
}
fn boot(stamp: &str, code: u64) -> Incident {
    Incident {
        logged: stamp.into(),
        boot: stamp.into(),
        last_activity: String::new(),
        sources: vec!["KP41".into(), "EL6008".into()],
        bugcheck_code: code,
        events: vec![],
    }
}
fn system_bug(stamp: &str, path: &str) -> BugcheckEvent {
    BugcheckEvent {
        time: stamp.into(),
        boot: stamp.into(),
        source: crash::BugcheckSource::Wer1001,
        code: 0x116,
        params: vec![1, 2, 3, 4],
        dump_path: Some(path.into()),
    }
}

fn msi_rows() -> Vec<Row> {
    let mut rows = Vec::new();
    for (name, count) in [
        ("StartMenuExperienceHost.exe", 6),
        ("LEDKeeper2.exe", 2),
        ("python.exe", 1),
        ("xray.exe", 1),
    ] {
        for i in 0..count {
            rows.push(fixture_row(
                &format!("{name}.{}.dmp", 1000 + i),
                "",
                Kind::ApplicationCrash,
                rows.len(),
            ));
        }
    }
    for (group, n) in [("WATCHDOG", 3), ("ResourceTimeout", 2)] {
        for i in 0..n {
            rows.push(fixture_row(
                &format!("{group}-{i}.dmp"),
                group,
                Kind::LiveKernel,
                rows.len(),
            ));
        }
    }
    rows
}

impl Manager {
    pub(crate) fn seed_intellibsod_qa(&mut self, scene: &str) {
        self.open = true;
        self.completed = true;
        self.debugger = Some(DebuggerStatus::Installed {
            cdb: r"C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe".into(),
        });
        self.rows = if scene == "empty" { vec![] } else { msi_rows() };
        self.apps.observed_from = "2026-11-04T12:00:00Z".into();
        self.apps.observed_to = "2026-12-04T15:00:00Z".into();
        self.apps.state = "COLLECTED".into();
        self.apps.system_state = "COLLECTED".into();
        self.apps.wer_coverage = "ABSENT".into();
        for source in [
            "Shutdown and BugCheck",
            "Live kernel reports",
            "Application Error, Hang and WER",
            "WHEA / CPER",
        ] {
            self.apps
                .auxiliary_state
                .insert(source.into(), "COLLECTED".into());
        }
        if scene == "basic" || scene == "empty" {
            self.debugger = Some(DebuggerStatus::NotInstalled);
        }
        if matches!(
            scene,
            "summary" | "compare" | "repair" | "single" | "details" | "journal"
        ) {
            let clock = "2026-12-04T14:26:00Z";
            let mut row = fixture_row("Synthetic-Stop.dmp", "", Kind::Kernel, self.rows.len());
            let e = system_bug(clock, &row.dump.path);
            row.event = Some(e.clone());
            let mut inv = inventory();
            inv.incidents.push(boot(clock, 0x116));
            inv.bugchecks.push(e);
            self.selected = Some((Kind::Kernel, String::new()));
            self.rows.push(row);
            self.inventory = Some(inv);
            let i = self.rows.len() - 1;
            self.facts.insert(
                i,
                Facts {
                    status: "COMPLETED",
                    bugcheck: Some("0x00000116".into()),
                    module: Some("fixturegpu".into()),
                    symbols: Some("PARTIAL"),
                    date: Some(clock.into()),
                    linked: vec![],
                    ..Default::default()
                },
            );
            self.comparison = vec![i];
            self.selected_file = Some(i);
        }
        if let Some(state) = scene.strip_prefix("148-") {
            self.open_center_analyzer();
            analyzer::sample_package(state != "missing" && state != "install");
            self.apply_analyzer_check(if state == "missing" || state == "install" {
                analyzer::AnalyzerCheck::Missing
            } else {
                analyzer::AnalyzerCheck::Ready {
                    path:
                        r"C:\Program Files\WindowsApps\Microsoft.WinDbg_8wekyb3d8bbwe\amd64\cdb.exe"
                            .into(),
                    version: "10.0.29708.1000".into(),
                }
            });
            if state == "install" {
                self.sync_installer(
                    true,
                    false,
                    Some(42),
                    Some("Microsoft MSIX · 42 / 100 MiB".into()),
                );
            }
            if state == "update" {
                self.tools.latest = Some("1.2612.1002.0".into());
                self.tools.checked = "2026-12-15 23:30".into();
            }
            if state == "symbols" {
                self.tools.sample_symbols();
            }
            if matches!(state, "record" | "config") {
                self.tools.config = state == "config";
                self.tools.proposal = 7;
                self.tools.readiness = Some(
                    serde_json::json!({"type":3,"filter":0,"auto":1,"overwrite":1,"keep":0,"accessible":true,"managed":true,"pending":false,"free_mib":102400,"ram_mib":32768,"mini":r"C:\Windows\Minidump","file":r"C:\Windows\MEMORY.DMP","pagefiles":[{"volume":"C:","size":8192,"system":true}],"assessment":"READY","failures":[],"verified_at":"2026-12-15 23:30"}),
                );
            }
        }
        match scene {
            "summary" => self.page = Page::Summary,
            "watchdog" | "pair" => {
                self.selected = Some((Kind::LiveKernel, "WATCHDOG".into()));
                self.facts.insert(
                    10,
                    Facts {
                        status: "COMPLETED",
                        bugcheck: Some("0x000001B8".into()),
                        module: Some("nt_wrong_symbols".into()),
                        symbols: Some("FAILED"),
                        ..Default::default()
                    },
                );
                self.selected_file = Some(10);
                if scene == "pair" {
                    self.page = Page::Compare;
                    self.checked.extend([0, 10]);
                    self.facts.insert(
                        0,
                        Facts {
                            status: "COMPLETED",
                            exception: Some("0xC0000005".into()),
                            module: Some("synthetic_app".into()),
                            symbols: Some("PARTIAL"),
                            ..Default::default()
                        },
                    );
                }
            }
            "compare" => {
                self.page = Page::Compare;
                self.checked.extend([0, 10]);
            }
            "start-menu" | "selection" => {
                self.seed_start_menu_fixture();
            }
            "analyzer-denied" => {
                self.apply_analyzer_check(analyzer::AnalyzerCheck::Unavailable(
                    "ACCESS_DENIED\nMicrosoft.WinDbg: Access is denied (os error 5)".into(),
                ));
                self.open_center_analyzer();
            }
            "analyzer" | "analyzer-error" => {
                self.apply_analyzer_check(analyzer::AnalyzerCheck::Missing);
                self.open_center_analyzer();
                if scene == "analyzer-error" {
                    self.sync_installer(false, true, None, Some("WinGet · 0x80070057".into()));
                }
            }
            "reports" => self.page = Page::Reports,
            "journal" => self.result_journal = true,
            "repair" => {
                self.page = Page::Repair;
                self.checkpoints.push(checkpoints::Checkpoint {
                    when: "2026-11-24T10:00:00+03:00".into(),
                    description: "Synthetic repair checkpoint".into(),
                    source: "LOCAL_MARKER".into(),
                });
            }
            "running" => {
                self.batch = Some(Batch {
                    cancel: Arc::new(AtomicBool::new(false)),
                    started: Instant::now(),
                    current: Some(7),
                    done: 7,
                    total: 15,
                    stage: Some(crash::AnalysisStage::RunAnalyze),
                    file_started: Some(Instant::now()),
                    successful: 7,
                    errors: 0,
                    reused: 0,
                })
            }
            "cancelled" => self.cancelled = true,
            "error" => self.issue = Some("OPEN_FAILED".into()),
            _ => {}
        }
        if matches!(scene, "journal" | "cancelled" | "error") {
            self.journal.push(JournalRow {
                when: "2026-12-04T15:02:00Z".into(),
                file: "Synthetic-Stop.dmp".into(),
                status: if scene == "cancelled" {
                    "CANCELLED"
                } else {
                    "OPEN_FAILED"
                },
                detail: Some("Access denied (5)".into()),
                seconds: Some(2),
            });
        }
        self.rebuild_timeline();
        if matches!(scene, "start-menu" | "selection") {
            let index = self
                .incidents
                .iter()
                .position(|e| e.group.eq_ignore_ascii_case("startmenuexperiencehost.exe"))
                .unwrap();
            self.select_center_event(index, false, true);
            if scene == "selection" {
                self.plotted_cluster = self
                    .incidents
                    .iter()
                    .filter(|e| e.kind == Kind::ApplicationCrash)
                    .map(|e| e.id.clone())
                    .collect();
            }
        }
    }

    fn seed_start_menu_fixture(&mut self) {
        self.rows.clear();
        self.facts.clear();
        for (n, suffix) in [
            "winrt::terminate",
            "wil::details::FailfastWithContextCallback",
        ]
        .into_iter()
        .enumerate()
        {
            let row = fixture_row(
                &format!("StartMenuExperienceHost.exe.synthetic-{n}.dmp"),
                "",
                Kind::ApplicationCrash,
                n,
            );
            self.rows.push(row);
            self.facts.insert(
                n,
                Facts {
                    status: "COMPLETED",
                    exception: Some("0xC000027B".into()),
                    bucket: Some(format!("STOWED_EXCEPTION_c000027b_StartMenu.dll!{suffix}")),
                    image: Some("StartMenu.dll".into()),
                    module: Some("StartMenu".into()),
                    process: Some("StartMenuExperienceHost.exe".into()),
                    symbols: Some("PARTIAL"),
                    stowed: Some(stowed::Evidence {
                        state: "ORIGINAL_MEMORY_NOT_CAPTURED_OR_INVALID",
                        records: vec![],
                    }),
                    ..Default::default()
                },
            );
        }
    }
}

#[test]
fn msi_15_files_are_six_groups_without_a_confirmed_stop() {
    let rows = msi_rows();
    let events = timeline::from_catalog(
        None,
        &ApplicationEvidence::default(),
        &rows,
        &BTreeMap::new(),
    );
    let groups = timeline::groups(&rows, &events, &BTreeMap::new());
    assert!(events.is_empty());
    assert_eq!(groups.len(), 6);
    assert_eq!(
        groups
            .iter()
            .filter(|g| g.kind == Kind::ApplicationCrash)
            .map(|g| g.artifacts.len())
            .sum::<usize>(),
        10
    );
    assert_eq!(
        groups
            .iter()
            .filter(|g| g.kind == Kind::LiveKernel)
            .map(|g| g.artifacts.len())
            .sum::<usize>(),
        5
    );
    assert_eq!(
        groups
            .iter()
            .find(|g| g.name == "StartMenuExperienceHost.exe")
            .unwrap()
            .title(true),
        "Меню «Пуск»"
    );
    assert_eq!(
        timeline::assess(&[], &ApplicationEvidence::default(), &BTreeMap::new()).topic,
        timeline::Topic::Unknown
    );
}

#[test]
fn boot_duplicates_and_independent_recurrence() {
    let first = "2026-12-04T14:28:34Z";
    let second = "2026-12-04T14:34:45Z";
    let mut inv = inventory();
    inv.incidents = vec![boot(first, 0), boot(second, 0)];
    let events = timeline::from_catalog(
        Some(&inv),
        &ApplicationEvidence::default(),
        &[],
        &BTreeMap::new(),
    );
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|e| e.kind == Kind::UnexpectedShutdown && e.evidence.len() == 2)
    );
    assert_eq!(
        timeline::assess(
            &events.iter().collect::<Vec<_>>(),
            &ApplicationEvidence::default(),
            &BTreeMap::new()
        )
        .topic,
        timeline::Topic::Unknown
    );
    inv.incidents
        .iter_mut()
        .for_each(|b| b.bugcheck_code = 0x116);
    inv.bugchecks = vec![
        system_bug(first, r"C:\Synthetic\one.dmp"),
        system_bug(second, r"C:\Synthetic\two.dmp"),
    ];
    let events = timeline::from_catalog(
        Some(&inv),
        &ApplicationEvidence::default(),
        &[],
        &BTreeMap::new(),
    );
    assert_eq!(events.len(), 2);
    assert_eq!(
        timeline::repeats(&events.iter().collect::<Vec<_>>())[0]
            .incidents
            .len(),
        2
    );
}

#[test]
fn write_time_and_bugcheck_code_do_not_pair_dumps_and_identical_copies_share_one_incident() {
    let stamp = "2026-12-04T14:28:34Z";
    let mut inv = inventory();
    inv.incidents.push(boot(stamp, 0x116));
    let mut original = fixture_row("failure.dmp", "", Kind::Kernel, 0);
    original.event = Some(system_bug(stamp, &original.dump.path));
    inv.bugchecks.push(original.event.clone().unwrap());
    let mut copy = fixture_row("renamed.dmp", "", Kind::Unidentified, 1);
    copy.local = false;
    let same_name = fixture_row("failure.dmp", "", Kind::Kernel, 2);
    let rows = vec![original, copy, same_name];
    let fact = |hash: &str| Facts {
        content_hash: Some(hash.into()),
        ..Default::default()
    };
    let facts = BTreeMap::from([(0, fact("same")), (1, fact("same")), (2, fact("distinct"))]);
    let events = timeline::from_catalog(Some(&inv), &ApplicationEvidence::default(), &rows, &facts);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].artifacts, [0, 1]);
    assert!(timeline::explicit_event(&inv, &rows[2].dump.path).is_none());
    assert_eq!(
        timeline::groups(&rows, &events, &facts)
            .iter()
            .map(|g| g.artifacts.len())
            .sum::<usize>(),
        3
    );
}

#[test]
fn memory_corrected_cper_records_keep_count_and_no_unvalidated_module() {
    let raw = cper::example_memory_hex(false);
    let apps = ApplicationEvidence {
        events: (0..204)
            .map(|i| AppEvent {
                kind: "HardwareError".into(),
                event_id: 47,
                source: "Microsoft-Windows-WHEA-Logger".into(),
                record_id: (1000 + i).to_string(),
                time: format!("unix:{}", 1796394514 + i),
                raw_cper: raw.clone(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let events = timeline::from_catalog(None, &apps, &[], &BTreeMap::new());
    assert_eq!(events.len(), 204);
    assert!(events.iter().all(|e| {
        e.kind == Kind::HardwareError
            && e.evidence[0].cper.as_ref().unwrap().sections[0]
                .values
                .is_empty()
    }));
    let findings = timeline::assess(&events.iter().collect::<Vec<_>>(), &apps, &BTreeMap::new());
    assert_eq!(findings.topic, timeline::Topic::Memory);
    assert_eq!(findings.confidence, "LOW");
    assert!(
        findings
            .limitations
            .iter()
            .any(|l| l.contains("not been isolated"))
    );
}

#[test]
fn windows_event_categories_and_wer_duplicate_are_separate() {
    let mut apps = ApplicationEvidence::default();
    for (index, kind) in [
        "APPCRASH",
        "AppHangB1",
        "LiveKernelEvent",
        "SystemHangConfirmed",
        "DisplayRecovered",
    ]
    .into_iter()
    .enumerate()
    {
        apps.events.push(AppEvent {
            kind: kind.into(),
            time: format!("unix:{}", 1796394514 + index),
            source: format!("Source{index}"),
            report_id: format!("00000000-0000-4000-A000-0000000000{index:02}"),
            ..Default::default()
        });
    }
    let mut copy = apps.events[0].clone();
    copy.source = "WER duplicate".into();
    apps.events.push(copy);
    let events = timeline::from_catalog(None, &apps, &[], &BTreeMap::new());
    assert_eq!(
        events.iter().map(|e| e.kind).collect::<Vec<_>>(),
        [
            Kind::ApplicationCrash,
            Kind::ApplicationHang,
            Kind::LiveKernel,
            Kind::SystemHang,
            Kind::HardwareContext
        ]
    );
    assert_eq!(events[0].evidence.len(), 2);
}

#[test]
fn report_registry_and_partial_coverage_preserve_independent_counts() {
    let mut manager = Manager::default();
    manager.seed_intellibsod_qa("summary");
    let files = manager.report();
    let json = files.iter().find(|f| f.name == "IntelliBSOD.json").unwrap();
    let value: serde_json::Value = serde_json::from_slice(&json.bytes).unwrap();
    assert_eq!(value["confirmed_incidents"], 1);
    assert_eq!(value["files"], 16);
    assert_eq!(value["coverage"], "PARTIAL");
    assert_eq!(
        value["incident_registry"][0]["artifacts"],
        serde_json::json!([16])
    );
    assert!(!String::from_utf8_lossy(&json.bytes).contains("C:\\\\Synthetic"));
    assert!(files.iter().all(|f| !f.name.ends_with(".dmp")));
}

#[test]
fn comparison_never_uses_unknown_or_truncated_log_interval_as_zero() {
    let mut manager = Manager::default();
    manager.seed_intellibsod_qa("repair");
    let checkpoint = &manager.checkpoints[0];
    let good = checkpoints::compare(checkpoint, &manager.incidents, &manager.apps);
    assert!(good.seconds_each > 0);
    assert_eq!(good.coverage, "COMPARABLE_WINDOW");
    manager
        .apps
        .auxiliary_state
        .insert("WHEA / CPER".into(), "UNAVAILABLE".into());
    let partial = checkpoints::compare(checkpoint, &manager.incidents, &manager.apps);
    assert_eq!(partial.coverage, "PARTIAL_PER_SOURCE");
    assert!(!partial.before.unwrap().contains_key(&Kind::HardwareError));
    manager.apps.log_cleared_at = "2026-12-01T00:00:00Z".into();
    let after_clear = checkpoints::compare(checkpoint, &manager.incidents, &manager.apps);
    assert!(after_clear.before.is_none() && after_clear.after.is_none());
}

#[test]
fn all_fifteen_files_are_queued_and_completed_facts_survive_cancellation() {
    let mut manager = Manager::default();
    manager.seed_intellibsod_qa("basic");
    manager.automatic_evidence = false;
    let (tx, rx) = mpsc::channel();
    manager.rx = Some(rx);
    for i in 0..13 {
        tx.send(Msg::Facts(
            i,
            Box::new(Facts {
                status: "DEBUGGER_UNAVAILABLE",
                ..Default::default()
            }),
        ))
        .unwrap();
    }
    tx.send(Msg::End { cancelled: true }).unwrap();
    manager.pump();
    assert_eq!(manager.rows.len(), 15);
    assert_eq!(manager.facts.len(), 13);
    assert!(manager.cancelled);
    assert!(!manager.busy());
}

#[test]
fn captured_files_and_results_do_not_follow_a_successor_session() {
    let mut manager = Manager::default();
    manager.seed_intellibsod_qa("summary");
    assert!(manager.bind_session("Test", "FixturePC", Some("first")));
    let (tx, rx) = mpsc::channel();
    manager.rx = Some(rx);
    assert!(!manager.bind_session("Test", "FixturePC", Some("successor")));
    tx.send(Msg::End { cancelled: false }).unwrap();
    manager.pump();
    assert!(manager.bind_session("Test", "FixturePC", Some("successor")));
    assert!(manager.rows.is_empty() && manager.facts.is_empty());
}

#[test]
fn exported_paths_and_credentials_are_masked_without_losing_stack_fields() {
    let input = serde_json::json!({"stack":[r"fixture!Fault+0x1 [Q:\Secret-Workspace\Client\mod.cpp:11]",
        r"fixture!Other [\\server\private\secret.pdb]"],"token":"dummy-secret-never-export"});
    let f = protected_evidence("probe.json", input.to_string(), true);
    let text = String::from_utf8(f.bytes).unwrap();
    assert!(text.contains("fixture!Fault") && text.contains("fixture!Other"));
    assert!(!text.contains("Secret-Workspace") && !text.contains("dummy-secret-never-export"));
    assert!(!text.contains("server"));
    assert!(serde_json::from_str::<serde_json::Value>(&text).is_ok());
}

#[test]
fn packages_intellibsod_with_markdown_parity_and_without_dumps() {
    use crate::report_package::{SessionIdentity, SessionPackage};
    let root = std::env::temp_dir().join(format!("windiag-b6-parity-{}", std::process::id()));
    let mut manager = Manager::default();
    manager.seed_intellibsod_qa("summary");
    let mut package = SessionPackage::for_exe_dir(&root);
    let session = SessionIdentity::new("fixture-b6", "Example", "FIXTUREPC");
    package.bind_session(session);
    package.start_markdown("06.12.26-01.00").unwrap();
    package
        .contribute_named("Example", "FIXTUREPC", "06.12.26-01.00", manager.report())
        .unwrap();
    let md = package.snapshot_markdown(false, None).unwrap();
    let markup = fs::read_to_string(md).unwrap();
    assert!(markup.contains("IntelliBSOD 3.0") && markup.contains("Реестр IntelliBSOD"));
    assert!(markup.contains("EXACT_WER_DUMP_PATH"));
    let zip = package.export_zip().unwrap();
    assert!(zip.is_file());
    let entries = crate::report_package::read_zip(&zip).unwrap();
    assert!(
        !entries
            .iter()
            .any(|f| f.name.to_lowercase().ends_with(".dmp"))
    );
    let compact = entries.iter().find(|f| f.name == "AI.md").unwrap();
    let ai = String::from_utf8_lossy(&compact.bytes);
    assert!(
        ai.contains("Microsoft WinDbg · Crash dump readiness")
            && ai.contains("0x00000116")
            && ai.contains("confidence")
    );
    let facts = crate::report_facts::Facts::parse(&markup);
    assert!(
        facts
            .findings
            .iter()
            .any(|f| f.title.contains("IntelliBSOD"))
    );
}

#[test]
#[ignore = "Headless Windows test with an explicitly supplied local synthetic dump"]
fn native_local_synthetic_cdb_probe() {
    let directory =
        PathBuf::from(std::env::var_os("WSD_B6_NATIVE_FIXTURE_DIR").expect("synthetic directory"));
    let fixture = directory.join("Synthetic контрольный dump.dmp");
    let baseline = crate::content_hash::sha256(File::open(&fixture).unwrap()).unwrap();
    let mut row = fixture_row("Synthetic контрольный dump.dmp", "", Kind::Unidentified, 0);
    row.dump.path = fixture.to_string_lossy().into_owned();
    row.local = false;
    let now = Instant::now();
    let inv = crash::collect_inventory(PS).expect("Windows inventory");
    let inventory_ms = now.elapsed().as_millis();
    let DebuggerStatus::Installed { cdb } = inv.debugger else {
        panic!("CDB unavailable");
    };
    let debugger = cache::verified_debugger(&cdb).expect("Microsoft Authenticode");
    let cancel = AtomicBool::new(false);
    let symbols = directory.join("Symbols");
    let input = AnalysisInput {
        debugger: Some(&debugger),
        symbols: &symbols,
        cancel: &cancel,
        online: false,
        force: true,
        audit: None,
    };
    let now = Instant::now();
    let result = input.read(&row, |_| {});
    let cold_ms = now.elapsed().as_millis();
    let reuse = AnalysisInput {
        force: false,
        ..input
    };
    let warm = Instant::now();
    let reused = reuse.read(&row, |_| {});
    let warm_ms = warm.elapsed().as_millis();
    assert!(reused.cache_hit, "successful analysis was not reused");
    let marker = symbols.join(format!("fixture-symbol-change-{}.txt", std::process::id()));
    fs::write(marker, b"symbol metadata changed in owned test cache").unwrap();
    let refreshed = reuse.read(&row, |_| {});
    assert!(!refreshed.cache_hit);
    assert_eq!(refreshed.status, "COMPLETED");
    println!(
        "B6_NATIVE_CACHE cold_ms={cold_ms}; reuse_ms={warm_ms}; CDB_runs=2 of 3; invalidation=symbol change"
    );
    println!(
        "B6_NATIVE inventory_ms={inventory_ms}; analyze_ms={}; status={}; header={:?}; symbols={:?}; raw={}",
        now.elapsed().as_millis(),
        result.status,
        result.header,
        result.symbols,
        result.raw_log.is_some()
    );
    assert_eq!(result.header, Some("USER_MINIDUMP"));
    assert_eq!(result.status, "COMPLETED", "{:?}", result.failure);
    assert!(result.raw_log.is_some());
    assert_eq!(
        baseline,
        crate::content_hash::sha256(File::open(fixture).unwrap()).unwrap()
    );
}

impl Manager {
    pub(crate) fn seed_card_138(&mut self) {
        self.seed_intellibsod_qa("overview");
        self.open = false;
        self.period = 30;
        let mut inv = inventory();
        for day in [5, 12, 26] {
            inv.incidents
                .push(boot(&format!("2026-11-{day:02}T21:00:00+03:00"), 0));
        }
        self.inventory = Some(inv);
        self.apps
            .auxiliary_state
            .insert("Local CrashDumps".into(), "COLLECTED".into());
        self.apps.events.clear();
        for (event_id, count, kind, source) in [
            (1000, 146, "ApplicationCrash", "Application Error"),
            (1002, 15, "ApplicationHang", "Application Hang"),
        ] {
            for i in 0..count {
                self.apps.events.push(AppEvent {
                    event_id,
                    kind: kind.into(),
                    source: source.into(),
                    record_id: i.to_string(),
                    application: "SyntheticApp.exe".into(),
                    time: format!("2026-11-25T12:{:02}:00+03:00", i % 60),
                    ..Default::default()
                });
            }
        }
        let duplicate = self.apps.events[0].clone();
        self.apps.events.push(duplicate);
        self.apps.events.push(AppEvent {
            event_id: 1001,
            kind: "APPCRASH".into(),
            time: "2026-11-25T12:00:00+03:00".into(),
            source: "Windows Error Reporting".into(),
            ..Default::default()
        });
        self.inventory.as_mut().unwrap().incidents[0] = boot("2026-11-05T00:00:00+03:00", 0);
        self.rebuild_timeline();
    }
}

#[test]
fn b6_card_separates_source_records_boots_and_dump_files() {
    let mut manager = Manager::default();
    manager.seed_card_138();
    let counters = manager.counters();
    assert_eq!(counters.dump_files, Some(15));
    assert_eq!(counters.confirmed_bsods, Some(0));
    assert_eq!(counters.application_crashes, Some(146));
    assert_eq!(counters.application_hangs, Some(15));
    assert_eq!(counters.unexpected_shutdowns, Some(3));
    assert_eq!(counters.summary_records, Some(164));
    assert!(!counters.partial);
    assert_eq!(
        manager
            .groups
            .iter()
            .filter(|g| !g.artifacts.is_empty())
            .count(),
        6
    );

    let report = manager.report();
    let json = report
        .iter()
        .find(|file| file.name == "IntelliBSOD.json")
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&json.bytes).unwrap();
    assert_eq!(
        payload["overview_counters"],
        serde_json::to_value(counters).unwrap()
    );
    let summary = report
        .iter()
        .find(|file| file.name == "BSOD_Analysis.txt")
        .unwrap();
    let text = String::from_utf8_lossy(&summary.bytes);
    assert!(text.contains("Записи сводки 164"));

    manager.period = 7;
    let recent = manager.counters();
    assert_eq!(recent.application_crashes, Some(0));
    assert_eq!(recent.unexpected_shutdowns, Some(0));
    manager.apps.system_state = "UNAVAILABLE".into();
    assert_eq!(manager.counters().confirmed_bsods, None);
    assert_eq!(manager.counters().unexpected_shutdowns, None);
    assert_eq!(manager.counters().summary_records, None);
    assert!(manager.counters().partial);
    manager.apps.system_state = "COLLECTED".into();
    manager.apps.log_cleared_at = "2026-12-03T07:12:04+03:00".into();
    assert!(manager.counters().partial);
}

#[test]
fn recent_incident_open_targets_real_group_and_preserves_existing_filter() {
    let mut manager = Manager::default();
    manager.seed_card_138();
    manager.category_hidden = 0x7e;
    let recent = manager.recent_incidents(true);
    assert!(recent.len() >= 4);
    let first = &recent[0];
    let incident = manager.incidents.iter().find(|i| i.id == first.id).unwrap();
    let expected = (incident.kind, incident.group.clone());
    manager.open_incident(&first.id);
    assert!(manager.open);
    assert_eq!(manager.selected, Some(expected));
    assert_eq!(manager.journal_target.as_deref(), Some(first.id.as_str()));
    assert_eq!(manager.category_hidden, 0x7e);
    assert!(manager.reveal_selection);
}

#[test]
fn seventy_error_records_remain_observations_until_linked() {
    let mut evidence = ApplicationEvidence::default();
    for n in 1..=70 {
        evidence.events.push(AppEvent {
            time: format!("unix:{}", 1796394514 + n),
            source: "Application Error".into(),
            channel: "Application".into(),
            computer: "FIXTURE".into(),
            record_id: n.to_string(),
            application: "LEDKeeper2.exe".into(),
            event_id: 1000,
            kind: "ApplicationCrash".into(),
            ..Default::default()
        });
    }
    let duplicate = evidence.events[0].clone();
    evidence.events.extend([duplicate.clone(), duplicate]);
    let observed = timeline::from_catalog(None, &evidence, &[], &BTreeMap::new());
    assert_eq!(observed.len(), 70);
    assert!(observed.iter().all(|item| !item.independently_identified()));
    for (n, event) in evidence.events.iter_mut().take(70).enumerate() {
        event.report_id = format!("00000000-0000-4000-A000-{n:012}");
    }
    let identified = timeline::from_catalog(None, &evidence, &[], &BTreeMap::new());
    assert_eq!(
        identified
            .iter()
            .filter(|r| r.independently_identified())
            .count(),
        70
    );
}

#[test]
fn center_start_menu_evidence_uses_the_same_selection_in_report_and_history() {
    let mut manager = Manager::default();
    manager.seed_intellibsod_qa("start-menu");
    let focused = manager.focused_incident.clone().unwrap();
    let incident = manager
        .incidents
        .iter()
        .find(|item| item.id == focused)
        .unwrap();
    let found = rules::matched(incident, &manager.facts);
    assert!(found.iter().any(|rule| rule.id == "APP.START_MENU_STOWED"));
    assert!(found.iter().all(|rule| !rule.id.starts_with("HR.")));
    let assessment = timeline::assess(&[incident], &manager.apps, &manager.facts);
    assert_eq!(assessment.topic, timeline::Topic::Unknown);
    manager.query = "startmenu".into();
    manager.period = 30;
    manager.goto_center(Page::Reports);
    manager.goto_center(Page::Analyzer);
    manager.back_from_center();
    assert_eq!(manager.page, Page::Reports);
    manager.back_from_center();
    assert_eq!(manager.page, Page::Overview);
    assert_eq!(manager.focused_incident.as_deref(), Some(focused.as_str()));
    assert_eq!(manager.query, "startmenu");
    assert_eq!(manager.period, 30);
    let files = manager.report();
    let report = files.iter().find(|f| f.name == "IntelliBSOD.json").unwrap();
    let value: serde_json::Value = serde_json::from_slice(&report.bytes).unwrap();
    assert_eq!(value["schema"], REPORT_SCHEMA);
    assert!(
        value["event_rules"][focused]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == "APP.START_MENU_STOWED")
    );
}

#[test]
fn center_comparison_rejects_three_and_keeps_the_selected_record_on_back() {
    let mut manager = Manager::default();
    manager.seed_intellibsod_qa("overview");
    manager.select_center_event(0, false, true);
    manager.select_center_event(1, true, true);
    assert_eq!(manager.comparison_events.len(), 2);
    manager.select_center_event(2, true, true);
    assert_eq!(manager.comparison_events.len(), 3);
    assert!(manager.selected_pair().is_empty());
    let current = manager.focused_incident.clone();
    manager.goto_center(Page::Details);
    manager.back_from_center();
    assert_eq!(manager.focused_incident, current);
    assert!(manager.reveal_selection);
}

#[test]
fn center_retains_previous_analysis_when_original_is_missing() {
    let mut manager = Manager::default();
    manager.seed_intellibsod_qa("start-menu");
    let name = timeline::normalized_path(&manager.rows[0].dump.path);
    manager.availability.insert(name, FileState::Missing);
    let remaining = vec![manager.rows[1].clone()];
    manager.replace_catalog(remaining);
    let old = manager
        .rows
        .iter()
        .position(|r| r.dump.name.ends_with("-0.dmp"))
        .unwrap();
    assert_eq!(manager.facts[&old].status, "COMPLETED");
    assert_eq!(manager.row_state(old), FileState::Missing);
    assert!(!manager.queueable(old));
}

#[test]
#[ignore = "Optional local evidence export using only synthetic Start menu observations"]
fn portable_intellibsod_example() {
    use crate::report_package::{SessionIdentity, SessionPackage};
    let root = PathBuf::from(std::env::var_os("WSD_143_EXAMPLE_DIR").expect("example directory"));
    let mut manager = Manager::default();
    manager.seed_intellibsod_qa("start-menu");
    let mut package = SessionPackage::new(root, None);
    package.bind_session(SessionIdentity::new(
        "windiag-143-synthetic-example",
        "Synthetic",
        "FIXTUREPC",
    ));
    package.start_markdown("08.12.26-00.00").unwrap();
    let date = "08.12.26-00.00";
    package.begin_markdown_run("intellibsod");
    let first_op = package.markdown_operation_id();
    assert!(first_op.is_some());
    package
        .contribute_with_markdown_scope(
            "Synthetic",
            "FIXTUREPC",
            date,
            manager.report(),
            first_op.clone(),
        )
        .unwrap();
    let first = package.snapshot_markdown(false, None).unwrap();
    package.begin_markdown_run("intellibsod-repeat");
    let second_op = package.markdown_operation_id();
    assert!(second_op.is_some() && second_op != first_op);
    package
        .contribute_with_markdown_scope("Synthetic", "FIXTUREPC", date, manager.report(), second_op)
        .unwrap();
    let (second, receipt) = package
        .snapshot_markdown_with_receipt(false, None, Arc::default())
        .unwrap();
    assert_eq!(
        receipt.hash,
        crate::content_hash::sha256(File::open(&second).unwrap()).unwrap()
    );
    let archive = package.export_zip().unwrap();
    package.finish_markdown(false);
    let md = fs::read_to_string(&second).unwrap();
    assert!(md.contains("APP.START_MENU_STOWED") && md.contains("0xC000027B"));
    println!(
        "SYNTHETIC_MD_FIRST={}\nSYNTHETIC_MD={}\nSYNTHETIC_ZIP={}",
        first.display(),
        second.display(),
        archive.display()
    );
}

#[test]
#[ignore = "Read-only check of existing Microsoft-signed CDB on Windows"]
fn native_143_manual_analyzer_probe() {
    let analyzer::AnalyzerCheck::Ready { path, version } = analyzer::probe() else {
        panic!("Microsoft CDB is unavailable")
    };
    assert_eq!(
        analyzer::explicit(Path::new(&path)),
        analyzer::AnalyzerCheck::Ready {
            path,
            version: version.clone()
        }
    );
    println!("NATIVE CDB MANUAL {version} Microsoft signature and actual -version confirmed");
}

#[test]
#[ignore = "controlled local application sample, no external symbols"]
fn local_148_intellibsod_real_dump() {
    let analyzer::AnalyzerCheck::Ready { path, version } = analyzer::probe() else {
        panic!("no verified CDB")
    };
    let file = PathBuf::from(std::env::var_os("WD148_SAMPLE").unwrap());
    assert_eq!(file.file_name().unwrap(), "sample.dmp");
    let (status, text) = crash::run_analysis_controlled(
        &path,
        file.to_str().unwrap(),
        &file.with_extension("cache"),
        std::time::Duration::from_secs(90),
        &AtomicBool::new(false),
        false,
        |_| {},
    );
    eprintln!(
        "engine={version} {:?} response={} bytes; exception={} process={}",
        status,
        text.len(),
        text.contains("EXCEPTION_CODE"),
        text.contains("LocalSample")
    );
    assert!(matches!(status, crash::AnalysisStatus::Completed) && text.contains("LocalSample"));
}

#[cfg(feature = "development")]
#[test]
#[ignore = "per-user deployment only in an isolated, disposable Windows Sandbox"]
fn guest_148_official_package() {
    assert!(crate::development::isolated_test_process());
    let before = analyzer::reprobe();
    eprintln!("BEFORE {:?}", before.summary());
    assert!(!matches!(before, analyzer::AnalyzerCheck::Ready { .. }));
    analyzer::install_package(Path::new(r"C:\WinDiagQA\windbg.msixbundle")).unwrap();
    let after = analyzer::reprobe();
    eprintln!("AFTER {:?}", after.summary());
    assert!(matches!(after, analyzer::AnalyzerCheck::Ready { .. }));
}
