use super::*;
use crate::driver_audit::{RawAudit, RawDevice};
use crate::report_package::{SessionPackage, read_zip};
use serde_json::json;
use std::sync::{Arc, Mutex};

#[path = "engineering_tests.rs"]
mod engineering;

struct TestDirectory(PathBuf);
impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "windiag-md-{}-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(name: &str, value: Value) -> EvidenceFile {
    EvidenceFile::new(name, serde_json::to_vec_pretty(&value).unwrap())
}

fn identity(name: &str) -> SessionIdentity {
    SessionIdentity::new(name, "Тестовая сессия", "EXPC-FIXTURE")
}

fn document(root: &Path, name: &str) -> Report {
    Report::new(root, name, &identity(name)).unwrap()
}

/// Reuse the normal writer with a verified archive supplied by the operator.
/// The archive and the outputs stay in a private temporary directory.
#[test]
#[ignore = "confidential archive supplied through WSD_MD_PRIVATE_REPLAY"]
fn private_engineering_replay() {
    let input = PathBuf::from(std::env::var_os("WSD_MD_PRIVATE_REPLAY").unwrap());
    let output = PathBuf::from(std::env::var_os("WSD_MD_PRIVATE_OUTPUT").unwrap());
    let files = read_zip(&input).expect("reference archive could not be read");
    let facts = files
        .iter()
        .find(|file| file.name.starts_with("EXPC_") && file.name.ends_with(".json"))
        .and_then(|f| {
            serde_json::from_slice::<Value>(
                f.bytes
                    .strip_prefix(&[0xEF, 0xBB, 0xBF])
                    .unwrap_or(&f.bytes),
            )
            .ok()
        })
        .unwrap_or_default();
    let session = SessionIdentity::new(
        "PRIVATE-ENGINEERING-REPLAY",
        facts
            .get("Company")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        facts
            .get("Computer")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    );
    let mut report = Report::new(&output, "FIELD_REPLAY", &session).unwrap();
    let started = Instant::now();
    report.record_archive(&files).expect("record archive");
    report.set_output(true, false, true).expect("output");
    for (label, phase) in [
        ("opened", Some(true)),
        ("repeat", Some(false)),
        ("closed", None),
    ] {
        match phase {
            Some(pending) => {
                report.snapshot(pending, None).expect("snapshot");
            }
            None => report.finish(false).expect("close"),
        }
        let body = fs::read(report.path()).unwrap();
        let t = std::str::from_utf8(&body).unwrap();
        let tail = t.split_once("### Export Integrity").expect("coverage").1;
        let rows = tail
            .lines()
            .filter(|line| line.starts_with("| ") && line.ends_with(" |"))
            .count()
            .saturating_sub(2);
        assert_eq!(rows, files.len());
        assert!(body.ends_with(format!("{}\n", integrity::END).as_bytes()));
        let snapshot = output.join(format!("{label}.AI.md"));
        fs::copy(report.path(), &snapshot).unwrap();
        let receipt = report.publication().unwrap();
        fs::write(
            output.join(format!("{label}.receipt.json")),
            serde_json::to_vec_pretty(&receipt).unwrap(),
        )
        .unwrap();
        println!(
            "REPLAY phase={label} bytes={} sources={rows} status={} sha256={}",
            body.len(),
            receipt.status,
            receipt.hash
        );
    }
    println!(
        "REPLAY elapsed_ms={} zip_entries={} peak_working_set_bytes={}",
        started.elapsed().as_millis(),
        files.len(),
        engineering::peak_working_set()
    );
}

fn read(report: &Report) -> String {
    fs::read_to_string(report.path()).unwrap()
}

fn contents(p: &Projection, section: usize) -> String {
    p.blocks[&section].join("\n")
}

fn driver_fixture(n: usize) -> EvidenceFile {
    let devices = (0..n)
        .map(|i| RawDevice {
            name: format!("Synthetic device #{i:05}"),
            class: "system".into(),
            pnp_id: format!("PCI\\VEN_0001&DEV_0100\\PrivatePnP-{i:05}"),
            version: "2.4.0".into(),
            pnp_source: "CIM".into(),
            error_code: Some(if i + 1 == n { 28 } else { 0 }),
            ..Default::default()
        })
        .collect();
    let raw = RawAudit {
        complete: true,
        devices,
        ..Default::default()
    };
    let report = crate::driver_audit::classify(&raw);
    EvidenceFile::new(
        "DriverAudit_Fixture.json",
        crate::driver_audit::to_json(&report).into_bytes(),
    )
}

fn sensor_fixture(n: usize) -> EvidenceFile {
    let channels: Vec<_> = (0..n)
        .map(|i| json!({
            "sensor_id": format!("synthetic-channel-{i:05}"),
            "sensor_name": "Общий ярлык",
            "provider": if i % 2 == 0 {"LHM"} else {"AIDA64"},
            "hardware": format!("Controller-{i:05}"),
            "unit": (["°C","V","A","W","RPM"][i % 5]),
            "value": if i % 3 == 0 { None } else if i % 3 == 1 { Some(0.0) } else { Some(12.125) },
            "min": 0.0, "max": 42.25,
            "timestamp":"2026-12-03T20:21:14+03:00",
            "stale": i % 11 == 0
        }))
        .collect();
    fixture(
        "Hardware_Sensors_Fixture.json",
        json!({
            "sensors":channels, "status":"PARTIAL",
            "metadata":{"frame_id":"synthetic-sample-01","session_id":"md-qa","channels":n}
        }),
    )
}

fn event_fixture(n: usize) -> EvidenceFile {
    let events: Vec<_> = (0..n)
        .map(|i| json!({
            "provider": if i + 1 == n {"Microsoft-Windows-WHEA-Logger"} else {"FixtureProvider"},
            "event_id": 18,
            "time":"2026-12-03T22:11:00+03:00",
            "level": if i + 1 == n {"Error"} else {"Information"},
            "message": format!("Evidence record {i:05}"),
            "data":[{"name":"Parameter","value":i}]
        }))
        .collect();
    fixture("Event_Evidence_Fixture.json", json!({"events": events}))
}

#[test]
fn event_count_boundaries_keep_last_record_and_scope_event_ids_to_provider() {
    for n in [0, 1, 159, 160, 161, 176, 196, 236, 500, 1000, 10000] {
        let source = event_fixture(n);
        let p = source::project(&source, &[], "md-qa");
        assert_eq!(p.accounted(), Some((n, n, 0, 0)), "{n}");
        if n != 0 {
            assert!(contents(&p, 14).contains(&format!("Evidence record {:05}", n - 1)));
        }
        if n > 1 {
            assert!(contents(&p, 17).contains("Evidence record 00000"));
        }
    }
    let event = fixture(
        "Raw_Events.json",
        json!({"events":[
            {"provider":"Microsoft-Windows-Kernel-Power","event_id":41,"data":[{"name":"BugcheckCode","value":"30"}]},
            {"provider":"FixtureProvider","event_id":41,"message":"provider-specific-event"},
            {"provider":"FixtureProvider","event_id":1001,"message":"non-bugcheck-1001"},
            {"provider":"Microsoft-Windows-WER-SystemErrorReporting","event_id":1001,"message":"actual-bugcheck"},
        ]}),
    );
    let p = source::project(&event, &[], "md-qa");
    assert!(contents(&p, 16).contains("0x0000001E"));
    assert!(!contents(&p, 16).contains("provider-specific-event"));
    assert!(contents(&p, 15).contains("actual-bugcheck"));
    assert!(contents(&p, 17).contains("non-bugcheck-1001"));
}

#[test]
fn raw_a5_inventories_survive_classification_and_keep_last_pnp_result() {
    for n in [0, 176, 196] {
        let file = driver_fixture(n);
        let p = source::project(&file, &[], "md-qa");
        let body = contents(&p, 13);
        assert_eq!(p.accounted(), Some((n, n, 0, 0)));
        assert!(body.contains(&format!("DevicesChecked: {n}")));
        assert!(body.contains(&format!("DevicesExported: {n}")));
        assert!(!body.contains("PrivatePnP-"));
        if n != 0 {
            assert!(body.contains("DevicesWithoutDriver: 1"));
            assert!(body.contains(&format!("Synthetic device #{:05}", n - 1)));
            assert_eq!(body.matches("| Synthetic device #").count(), n);
        }
    }
    let incomplete = fixture(
        "DriverAudit_legacy.json",
        json!({"devices_scanned":196, "items":[{"label":"first only"}]}),
    );
    let p = source::project(&incomplete, &[], "md-qa");
    assert_eq!(p.accounted(), Some((196, 1, 0, 195)));
    assert_eq!(p.export(), "PARTIAL");
}

#[test]
fn sensor_channels_keep_identity_zero_missing_staleness_and_sample_id() {
    let p = source::project(&sensor_fixture(236), &[], "md-qa");
    let body = contents(&p, 12);
    assert_eq!(p.accounted(), Some((236, 236, 0, 0)));
    assert_eq!(body.matches("| synthetic-channel-").count(), 236);
    for marker in [
        "synthetic-channel-00235",
        "LHM",
        "AIDA64",
        "42.25",
        "synthetic-sample-01",
        "Общий ярлык",
        "| 0.0 |",
        "| — |",
        "\"stale\":true",
        "Controller-00000",
    ] {
        assert!(body.contains(marker), "{marker}");
    }
}

#[test]
fn passport_sections_are_canonical_for_one_two_four_and_eight_dimms() {
    for n in [1, 2, 4, 8] {
        let root = TestDirectory::new();
        let mut report = document(root.path(), "паспорт");
        let modules = (0..n).map(|i| json!({
            "slot":format!("DIMM-{i}"),"module_manufacturer":if i%2 == 0 {"Fixture RAM"} else {"Other RAM"},
            "size_bytes":4_294_967_296_u64, "spd":if i%2 == 0 {"XMP"} else {"UNAVAILABLE"}
        })).collect::<Vec<_>>();
        let p = json!({"cpu":"Fixture CPU","bios":"Fixture BIOS","ram":"Fixture configuration"});
        let files = [
            fixture("Computer_Passport.json", p.clone()),
            fixture("Hardware_Passport.json", p),
            fixture("RAM_SPD_Fixture.json", json!({"modules":modules})),
        ];
        report.record(&files).unwrap();
        let out = read(&report);
        assert_eq!(out.lines().filter(|v| v.starts_with("## ")).count(), 31);
        for marker in ["Fixture CPU", "Fixture BIOS", "Fixture configuration"] {
            assert!(
                out.split("\n## 29.").next().unwrap().contains(marker),
                "{marker}"
            );
        }
        assert_eq!(out.matches("| DIMM-").count(), n);
        assert!(out.contains(&format!("DIMM-{}", n - 1)));
    }
}

#[test]
fn repair_results_sfc_reverification_and_native_codes_are_preserved() {
    let root = TestDirectory::new();
    let mut report = document(root.path(), "repair");
    let files = [
        EvidenceFile::new(
            "Repair__SFC__01.txt",
            b"Windows Resource Protection found corrupt files but was unable to fix some of them."
                .to_vec(),
        ),
        EvidenceFile::new(
            "Repair__SFC__02.txt",
            b"Windows Resource Protection found corrupt files and successfully repaired them."
                .to_vec(),
        ),
        EvidenceFile::new(
            "Repair__SFC__03.txt",
            b"Windows Resource Protection did not find any integrity violations.".to_vec(),
        ),
        fixture(
            "Repair__DISM__01.json",
            json!({"status":"FAILED","code":"0x800f0915","phase":"RestoreHealth"}),
        ),
        fixture(
            "Repair__DISM__02.json",
            json!({"status":"CANCELLED","phase":"ScanHealth"}),
        ),
        fixture(
            "Repair__DISM__03.json",
            json!({"status":"COMPLETED","exit_code":0,"phase":"RestoreHealth"}),
        ),
        fixture(
            "Repair__CHKDSK__01.json",
            json!({"status":"REBOOT_PENDING","volume":"D:","scheduled":true}),
        ),
        fixture(
            "Repair__CHKDSK__02.json",
            json!({"status":"COMPLETED","volume":"D:","scheduled":false}),
        ),
        fixture(
            "RepairHistory.json",
            json!({"verification":"CLEAN","missing_original":"NOT_RUN"}),
        ),
    ];
    report.record(&files).unwrap();
    let out = read(&report);
    for marker in [
        "unable to fix some of them",
        "successfully repaired them",
        "did not find any integrity violations",
        "0x800f0915",
        "CANCELLED",
        "REBOOT_PENDING",
        "scheduled",
        "missing_original",
    ] {
        assert!(out.contains(marker), "{marker}");
    }
    assert!(out.contains("Заключение SFC из исходного вывода"));
}

#[test]
fn log_accounting_and_protected_markdown_preserve_last_error_and_original_file() {
    let root = TestDirectory::new();
    let mut report = document(root.path(), "Доказательство [UTF-8]");
    let log = "CBS fixture same\n".repeat(10000) + "CBS FINAL_ERROR 0x80073712\n";
    let p = source::project(
        &EvidenceFile::new("CBS_Fixture.log", log.into_bytes()),
        &[],
        "md-qa",
    );
    assert_eq!(p.accounted(), Some((10001, 10001, 0, 0)));
    assert!(p.primary.as_ref().unwrap().text.contains("0x80073712"));
    let text = "Событие\n## 00. подмена\n```sh\nXXXX\n```\n";
    let utf16 = [0xff, 0xfe]
        .into_iter()
        .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    let long = "Диагностика".repeat(16384);
    let files = [
        EvidenceFile::new("Event_Fixture.log",utf16),
        fixture("Hardware_Sensors_Fixture.json", json!({"sensors":[{"sensor_id":"safe|id","sensor_name":"a`b\n<script>📊","value":0,"note":long}]})),
        fixture("State_Summary.json", json!({"status":"OK","password":"SENSITIVE_PASSWORD_FIXTURE","backupRecoveryKey":"OWNER_KEY_FIXTURE","activation_key":"ACTIVATION_VALUE_FIXTURE"})),
        EvidenceFile::new("Memory_Fixture.txt", b"Authorization: Bearer SENSITIVE_AUTH_FIXTURE\n-----BEGIN PRIVATE KEY-----\nSENSITIVE_PEM_FIXTURE\n-----END PRIVATE KEY-----\n".to_vec()),
        EvidenceFile::new("Memory_Fixture.dmp", b"SENSITIVE_DUMP_BYTES".to_vec()),
    ];
    report.record(&files).unwrap();
    let out = read(&report);
    assert_eq!(
        out.split("### Полные первичные текстовые доказательства")
            .next()
            .unwrap()
            .lines()
            .filter(|s| s.starts_with("## "))
            .count(),
        30
    );
    assert!(out.contains("\n## 00. подмена"));
    assert!(out.contains("safe\\|id") && out.contains("&lt;script&gt;") && out.contains(&long));
    assert!(out.contains("BINARY_REFERENCE"));
    for secret in [
        "SENSITIVE_",
        "OWNER_KEY_FIXTURE",
        "ACTIVATION_VALUE_FIXTURE",
    ] {
        assert!(!out.contains(secret), "{secret}");
    }
    assert_eq!(files[4].bytes, b"SENSITIVE_DUMP_BYTES");
}

#[test]
fn deep_unicode_json_has_the_last_leaf_and_invalid_input_is_partial() {
    let mut value = json!({"tail":"LAST_DEEP_LEAF"});
    for _ in 0..70 {
        value = json!({"additional":value});
    }
    let p = source::project(&fixture("test.json", value), &[], "qa");
    assert!(p.primary.as_ref().unwrap().text.contains("LAST_DEEP_LEAF"));
    let p = source::project(
        &EvidenceFile::new("broken.json", b"{ invalid but text is preserved }".to_vec()),
        &[],
        "qa",
    );
    assert_eq!(p.export(), "PARTIAL");
    assert!(
        p.primary
            .as_ref()
            .unwrap()
            .text
            .contains("text is preserved")
    );
}

#[test]
fn snapshots_are_stable_and_owner_recovery_leaves_previous_content() {
    let root = TestDirectory::new();
    let mut report = document(root.path(), "active");
    let evidence = fixture(
        "Evidence.json",
        json!({"status":"WARNING","summary":"previous result"}),
    );
    report.record(std::slice::from_ref(&evidence)).unwrap();
    let previous = read(&report);
    report.record(&[evidence]).unwrap();
    assert_eq!(read(&report), previous);
    let clone = root.path().join("copy.AI.md");
    report.snapshot(true, Some(&clone)).unwrap();
    let frozen = fs::read(&clone).unwrap();
    assert_eq!(frozen, fs::read(report.path()).unwrap());
    assert_eq!(lifecycle::recover(root.path()), 0);
    report
        .record(&[fixture("Later.json", json!({"result":"subsequent result"}))])
        .unwrap();
    assert_eq!(fs::read(&clone).unwrap(), frozen);
    let interrupted = report.path().to_path_buf();
    let before = fs::read(&interrupted).unwrap();
    drop(report);
    assert_eq!(lifecycle::recover(root.path()), 1);
    let output = fs::read_to_string(interrupted).unwrap();
    assert_eq!(output.as_bytes(), before);
    assert!(
        fs::read_dir(root.path().join(".md-sessions"))
            .unwrap()
            .filter_map(Result::ok)
            .any(
                |entry| entry.path().extension().is_some_and(|ext| ext == "json")
                    && fs::read_to_string(entry.path())
                        .is_ok_and(|text| text.contains("\"interrupted\":true"))
            )
    );
    assert!(output.contains("previous result") && output.contains("subsequent result"));
    assert_eq!(lifecycle::recover(root.path()), 0);
}

#[test]
fn failed_atomic_write_and_external_file_change_preserve_the_prior_file() {
    let root = TestDirectory::new();
    let mut report = document(root.path(), "locked");
    let original = fs::read(report.path()).unwrap();
    let result = write_atomic(report.path(), true, |writer| {
        writer.write_all(b"partial contents")?;
        Err(io::Error::from_raw_os_error(112))
    });
    assert!(result.is_err());
    assert_eq!(fs::read(report.path()).unwrap(), original);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let locked = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(report.path())
            .unwrap();
        assert!(report.snapshot(false, None).is_err());
        drop(locked);
        assert_eq!(fs::read(report.path()).unwrap(), original);
        report.snapshot(false, None).unwrap();
    }
    fs::write(report.path(), b"external edit").unwrap();
    let result = report.record(&[fixture("Post.json", json!({"expected":"not overwrite"}))]);
    assert!(result.is_err());
    assert_eq!(fs::read(report.path()).unwrap(), b"external edit");
}

#[test]
fn concurrent_modules_repeat_cancel_and_same_minute_rollover() {
    let root = TestDirectory::new();
    let report = Arc::new(Mutex::new(document(root.path(), "same-minute")));
    std::thread::scope(|s| {
        for i in 0..8 {
            let report = Arc::clone(&report);
            s.spawn(move || {
                report
                    .lock()
                    .unwrap()
                    .record(&[fixture(
                        &format!("Module_{i}.json"),
                        json!({"result":format!("module-result-{i}")}),
                    )])
                    .unwrap();
            });
        }
    });
    let mut report = report.lock().unwrap();
    report.set_run_started().unwrap();
    report
        .record(&[fixture(
            "State_Summary.json",
            json!({"execution_status":"CANCELLED","coverage_status":"LIMITED"}),
        )])
        .unwrap();
    report.set_output(true, true, true).unwrap();
    report.finish(true).unwrap();
    let out = read(&report);
    assert!(out.contains("Execution: **CANCELLED**"));
    assert!(out.contains("| Session State | FINALIZED |"));
    for i in 0..8 {
        assert!(out.contains(&format!("module-result-{i}")));
    }
    let other = Report::new(
        root.path(),
        "same-minute",
        &SessionIdentity::new("other-session", "Другой клиент", "OTHER-PC"),
    )
    .unwrap();
    assert_ne!(other.path(), report.path());
    assert!(!read(&other).contains("module-result-"));
    assert!(!out.contains("OTHER-PC"));
}

fn control_report(root: &Path) -> (PathBuf, PathBuf, Value) {
    let reports = root.join("Reports");
    let mut package = SessionPackage::new(reports, Some(b"# Portable diagnostic report".to_vec()));
    package.bind_session(identity("md-qa"));
    package.start_markdown("03.12.26").unwrap();
    package.set_states("ATTENTION_INTEGRITY", "PARTIAL");
    package.set_execution_override(Some("COMPLETED"));
    let inputs = [
        driver_fixture(196),
        sensor_fixture(236),
        event_fixture(10_000),
        fixture(
            "Sensor_Snapshot.json",
            json!({"format":"windiag.sensor_snapshot_index/1","channels":236,"frame_id":"synthetic-sample-01"}),
        ),
        fixture(
            "Computer_Passport.json",
            json!({"cpu":{"name":"Fixture CPU","cores":8},"bios":{"version":"fixture BIOS"},"windows":{"edition":"Windows 11 Pro"}}),
        ),
        fixture(
            "RAM_SPD_Fixture.json",
            json!({"modules":[{"slot":"DIMM-A","size_bytes":8_589_934_592_u64},{"slot":"DIMM-B","size_bytes":8_589_934_592_u64}]}),
        ),
        fixture(
            "EXPC_Diagnostic_Fixture.json",
            json!({"Checks":[
                {"Check":"SFC verifyonly","Status":"WARNING","Details":"INTEGRITY_VIOLATIONS"},
                {"Check":"DISM ScanHealth","Status":"OK","Details":"CLEAN"},
                {"Check":"VSS","Status":"UNAVAILABLE","Details":"Fixture journal access denied"},
                {"Check":"Windows Update","Status":"INFO","Details":"Action available"},
            ]}),
        ),
        EvidenceFile::new(
            "CBS_Fixture.log",
            "CBS unchanged\n".repeat(100).into_bytes(),
        ),
        EvidenceFile::new("WinDbg_Fixture.dmp", b"SYNTHETIC DUMP CONTENT".to_vec()),
    ];
    let start = Instant::now();
    package
        .contribute("ignored", "ignored", "03.12.26", inputs.to_vec())
        .unwrap();
    package.finalize().unwrap();
    let markdown_time = start.elapsed();
    assert!(package.final_zip().is_none());
    assert!(package.has_unpacked_report());
    let md = package.markdown_path().unwrap().to_owned();
    let start = Instant::now();
    let zip = package.export_zip().unwrap();
    let zip_time = start.elapsed();
    package.finish_markdown(false);
    let output = fs::read_to_string(&md).unwrap();
    let archived = read_zip(&zip).unwrap();
    let mut sources = vec![];
    let mut binary = vec![];
    for entry in &archived {
        let hash = content_hash::sha256(entry.bytes.as_slice()).unwrap();
        assert!(
            output.contains(&hash),
            "source digest missing for {}",
            entry.name
        );
        let view = source::project(entry, &[], "md-qa");
        assert!(!view.coverage.is_loss(), "{}", entry.name);
        if view.coverage == Coverage::Binary {
            binary.push(entry.name.clone());
        }
        let count = view.accounted().map(|(collected, direct, grouped, lost)| {
            json!({
                "collected":collected,"direct":direct,"grouped":grouped,"omitted":lost
            })
        });
        sources.push(json!({
            "source":entry.name,"sha256":hash,"bytes":entry.bytes.len(),
            "coverage":view.parity(),"encoding":view.encoding,"records":count
        }));
    }
    for input in &inputs {
        let entry = archived
            .iter()
            .find(|v| v.name == input.name)
            .unwrap_or_else(|| panic!("missing {}", input.name));
        assert_eq!(entry.bytes, input.bytes, "{}", input.name);
    }
    for value in [
        "DevicesExported: 196",
        "Synthetic device #00195",
        "synthetic-channel-00235",
        "Evidence record 09999",
        "synthetic-sample-01",
        "Fixture journal access denied",
        "INTEGRITY_VIOLATIONS",
        "Export: **COMPLETE**",
        "| Session State | FINALIZED |",
    ] {
        assert!(output.contains(value), "{value}");
    }
    assert!(!output.contains("SYNTHETIC DUMP CONTENT"));
    let manifest = json!({
        "scope":"synthetic fixture, produced and verified by report pipeline",
        "sources":sources,"binary_only":binary,"driver_records":196,"sensor_channels":236,"events":10000,
        "unexplained_source_losses":0,"markdown_bytes":fs::metadata(&md).unwrap().len(),
        "zip_bytes":fs::metadata(&zip).unwrap().len(),"md_and_finalize_ms":markdown_time.as_millis(),
        "explicit_zip_ms":zip_time.as_millis(),"markdown_sha256":content_hash::sha256(File::open(&md).unwrap()).unwrap(),
        "zip_sha256":content_hash::sha256(File::open(&zip).unwrap()).unwrap(),
    });
    (md, zip, manifest)
}

#[test]
fn canonical_md_and_explicit_zip_have_source_and_payload_parity() {
    let root = TestDirectory::new();
    let (_, _, matrix) = control_report(root.path());
    assert_eq!(matrix["unexplained_source_losses"], 0);
}

#[test]
fn append_only_session_journal_keeps_one_current_source_and_preserves_rewrites() {
    let root = TestDirectory::new();
    let mut report = Report::new(root.path(), "journal", &identity("journal-fixture")).unwrap();
    report.begin_run("FULL").unwrap();
    let name = "Logs/Session_Journal.txt";
    let mut journal = String::from("First unique observation");
    for next in 0..10 {
        journal.push_str(&format!("\nAdditional observation {next}"));
        report
            .record(&[EvidenceFile::new(name, journal.as_bytes().to_vec())])
            .unwrap();
    }
    assert_eq!(report.records.len(), 1);
    assert!(report.previous.is_empty());
    assert_eq!(report.records[name].bytes, journal.len());
    report.set_output(true, false, true).unwrap();
    report.begin_run("STANDARD").unwrap();
    journal.push_str("\nNext operation observation");
    report
        .record(&[EvidenceFile::new(name, journal.as_bytes().to_vec())])
        .unwrap();
    assert!(
        report.previous.is_empty(),
        "session-scoped appends remain one source"
    );
    report
        .record(&[EvidenceFile::new(name, b"Unrelated change".to_vec())])
        .unwrap();
    assert_eq!(report.previous.len(), 1);
    assert_eq!(report.previous[0].bytes, journal.len());
    let out = read(&report);
    assert!(out.contains("First unique observation"));
    assert!(out.contains("Next operation observation"));
    assert!(out.contains("Unrelated change"));
}

#[test]
#[ignore = "writes anonymized release examples to WSD_MD_EVIDENCE"]
fn generate_release_examples() {
    let root = PathBuf::from(std::env::var_os("WSD_MD_EVIDENCE").unwrap());
    fs::create_dir_all(&root).unwrap();
    let work = TestDirectory::new();
    let (md, zip, matrix) = control_report(work.path());
    let receipt = fs::read_dir(md.parent().unwrap().join(".md-sessions"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|item| item.extension().is_some_and(|ext| ext == "json"))
        .unwrap();
    fs::copy(receipt, root.join("FULL_DIAGNOSTIC.receipt.json")).unwrap();
    fs::copy(md, root.join("FULL_DIAGNOSTIC.AI.md")).unwrap();
    fs::copy(zip, root.join("CONTROL_DIAGNOSTIC.zip")).unwrap();
    fs::write(
        root.join("CONTROL_PARITY.json"),
        serde_json::to_vec_pretty(&matrix).unwrap(),
    )
    .unwrap();
    let work = TestDirectory::new();
    for (name, files) in [
        (
            "PARTIAL_DIAGNOSTIC",
            vec![fixture(
                "DriverAudit.json",
                json!({"devices_scanned":196,"items":[{"label":"fixture-only-device"}]}),
            )],
        ),
        (
            "REPAIR_HISTORY",
            vec![
                fixture(
                    "RepairHistory.json",
                    json!({"tool":"SFC","return_code":0,"repair":"REPAIRED","verification":"CLEAN","timestamp":"2026-12-03T19:10:00+03:00"}),
                ),
                EvidenceFile::new(
                    "Repair__SFC__check.txt",
                    b"Windows Resource Protection did not find any integrity violations.".to_vec(),
                ),
            ],
        ),
        (
            "HARDWARE_ERRORS",
            vec![event_fixture(12), sensor_fixture(12), driver_fixture(12)],
        ),
        ("INTERRUPTED_SESSION", vec![event_fixture(5)]),
    ] {
        let mut report = document(work.path(), name);
        report.record(&files).unwrap();
        let source = report.path().to_owned();
        if name == "INTERRUPTED_SESSION" {
            drop(report);
            assert_eq!(lifecycle::recover(work.path()), 1);
        } else {
            report.set_output(true, false, true).unwrap();
            report.finish(false).unwrap();
        }
        fs::copy(source, root.join(format!("{name}.AI.md"))).unwrap();
    }
}

#[test]
fn primary_text_keeps_unknown_json_members_and_native_console_bytes() {
    let json = r#"{"literal":12345678901234567890123,"same":1,"same":2,"metadata":{"password":"PrivateFixtureOnly","driver_version":"1.2.3.4","pnp_device_id":"ROOT\\NET\\0001","detail":"a | b"}}"#;
    let unknown = EvidenceFile::new("FutureSchema.json", json.as_bytes().to_vec());
    let p = source::project(&unknown, &[], "expected");
    let safe = p.primary.as_ref().unwrap();
    assert_eq!(safe.language, "json");
    for value in [
        "12345678901234567890123",
        "\"same\":1,\"same\":2",
        "1.2.3.4",
        r"ROOT\\NET\\0001",
        "a | b",
    ] {
        assert!(safe.text.contains(value), "{value}");
    }
    assert!(!safe.text.contains("PrivateFixtureOnly"));
    assert_eq!(p.integrity(false), "REDACTED");
    assert!(serde_json::from_str::<Value>(&safe.text).is_ok());

    let native: Vec<u8> = [0xff, 0xfe]
        .into_iter()
        .chain(
            "Строка CHKDSK BITMAP\r\nEnd"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    let p = source::project(
        &EvidenceFile::new("EXPC_Native_abc_stdout.bin", native),
        &[],
        "expected",
    );
    assert_eq!(p.primary.unwrap().text, "Строка CHKDSK BITMAP\r\nEnd");
    assert!(p.encoding.starts_with("UTF-16LE"));
    let p = source::project(
        &EvidenceFile::new("EXPC_Native_abc_stderr.bin", Vec::new()),
        &[],
        "expected",
    );
    assert_eq!(p.integrity(false), "FULL");
    assert_eq!(p.accounted(), Some((0, 0, 0, 0)));
    let p = source::project(
        &EvidenceFile::new("EXPC_Native_abc_stdout.bin", vec![0, 2, 3, 4, 0, 5]),
        &[],
        "expected",
    );
    assert_eq!(p.integrity(false), "BINARY_REFERENCE");
    assert!(p.primary.is_none());
}

#[test]
fn comparable_archive_sources_deduplicate_but_preserve_every_name_and_revision() {
    let root = TestDirectory::new();
    let mut report = document(root.path(), "same source identity");
    report
        .record(&[
            EvidenceFile::new("Module.txt", b"measurement alpha\n".to_vec()),
            EvidenceFile::new("Alias.log", b"measurement alpha\n".to_vec()),
        ])
        .unwrap();
    report
        .record(&[EvidenceFile::new(
            "Module.txt",
            b"measurement beta\n".to_vec(),
        )])
        .unwrap();
    report.set_run_started().unwrap();
    report
        .record(&[
            EvidenceFile::new("Module.txt", b"measurement gamma\n".to_vec()),
            EvidenceFile::new("Module copy.txt", b"measurement gamma\n".to_vec()),
        ])
        .unwrap();
    report.set_output(true, false, false).unwrap();
    report.finish(false).unwrap();
    let rendered = read(&report);
    for key in ["measurement alpha", "measurement beta", "measurement gamma"] {
        assert_eq!(rendered.matches(key).count(), 1, "{key}");
    }
    assert_eq!(rendered.matches("| DEDUPLICATED |").count(), 2);
    assert!(rendered.contains("Export Integrity: **FULL**"));
}

fn source_body<'a>(report: &'a str, name: &str) -> &'a str {
    let head = format!("#### {name} · наблюдение ");
    let (_, rest) = report
        .split_once(&head)
        .unwrap_or_else(|| panic!("Missing primary evidence {name}"));
    let mut lines = rest.splitn(6, '\n');
    for _ in 0..4 {
        lines.next().unwrap();
    }
    let fence = lines.next().unwrap();
    let boundary = &fence[..fence.bytes().take_while(|b| *b == 96).count()];
    assert!(boundary.len() >= 3, "{name}");
    let payload = lines.next().unwrap();
    payload
        .split_once(&format!("\n{boundary}\n"))
        .unwrap_or_else(|| panic!("Missing close fence {name}"))
        .0
}

#[test]
#[ignore = "private field archive supplied via WSD_MD_FIELD_ZIP; never add the data to Git"]
fn private_field_zip_integrity() {
    let zip = PathBuf::from(std::env::var_os("WSD_MD_FIELD_ZIP").expect("WSD_MD_FIELD_ZIP"));
    let out = PathBuf::from(std::env::var_os("WSD_MD_FIELD_OUT").expect("WSD_MD_FIELD_OUT"));
    let inputs = read_zip(&zip).unwrap();
    assert_eq!(inputs.len(), 47);
    assert_eq!(
        inputs.iter().map(|f| f.bytes.len()).sum::<usize>(),
        8_634_856
    );
    let find = |prefix: &str, suffix: &str| {
        inputs
            .iter()
            .find(|file| file.name.starts_with(prefix) && file.name.ends_with(suffix))
            .unwrap()
    };
    let exc = find("EXPC_", "21-35.json");
    let original_json = |file: &EvidenceFile| {
        let (text, _) = crate::ai_export::analysis_decode(&file.bytes, &file.name).unwrap();
        serde_json::from_str::<Value>(&text).unwrap()
    };
    let input_json = original_json(exc);
    let computer = input_json.get("Computer").and_then(Value::as_str).unwrap();
    let client = input_json
        .get("Company")
        .and_then(Value::as_str)
        .unwrap_or("");
    let session = SessionIdentity::new("FIELD-REPLAY-132", client, computer);
    let mut report = Report::new(&out, "FIELD_REPLAY", &session).unwrap();
    report.record(&inputs).unwrap();
    report.set_output(true, false, true).unwrap();
    report.finish(false).unwrap();
    let result = read(&report);
    assert!(
        result.contains("Export Integrity: **FULL**"),
        "Integrity table did not pass"
    );
    assert!(!result.contains("No recognized text fields. See original evidence."));
    assert_eq!(result.matches("\n## ").count(), 31);
    let table = result.split_once("### Export Integrity").unwrap().1;
    for file in &inputs {
        let sha = content_hash::sha256(file.bytes.as_slice()).unwrap();
        let prefix = format!("| {} | {} | {} |", Cell(&file.name), file.bytes.len(), sha);
        assert_eq!(
            table
                .lines()
                .filter(|line| line.starts_with(&prefix))
                .count(),
            1,
            "{}",
            file.name
        );
    }
    let parse = |file: &EvidenceFile| {
        serde_json::from_str::<Value>(source_body(&result, &file.name)).unwrap()
    };
    let event = parse(find("Event_Evidence", ".json"));
    assert_eq!(
        event["raw_evidence"]["events"].as_array().unwrap().len(),
        2577
    );
    assert!(
        event["raw_evidence"]["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["event_id"] == 3033)
    );
    let driver = parse(find("DriverAudit", ".json"));
    assert_eq!(driver["items"].as_array().unwrap().len(), 197);
    assert_eq!(driver["devices_scanned"], 196);
    let security = &driver["software_security_findings"][0];
    assert_eq!(security["event_id"], 3033);
    assert_eq!(security["count"], 400);
    assert_eq!(
        security["module"].as_str().unwrap().to_lowercase(),
        "itccng.dll"
    );
    assert_eq!(
        security["process"].as_str().unwrap().to_lowercase(),
        "lsass.exe"
    );
    assert_eq!(security["first_seen"], "2026-12-03T21:00:03");
    assert_eq!(security["last_seen"], "2026-12-03T21:02:19");
    assert!(
        driver["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["pnp_device_id"] == r"ROOT\NET\0001" && row["pnp_error_code"] == 28)
    );
    assert!(driver["items"].as_array().unwrap().iter().any(|row| {
        row["status"]
            .as_str()
            .unwrap_or("")
            .eq_ignore_ascii_case("warning")
            && row.to_string().to_lowercase().contains("itcspe")
    }));
    let exc = parse(exc);
    for name in [
        "Writers",
        "Events",
        "Storage",
        "Platform",
        "CollectionErrors",
    ] {
        assert_eq!(
            exc["VssEvidence"][name].as_array().map(Vec::len),
            input_json["VssEvidence"][name].as_array().map(Vec::len),
            "{name}"
        );
        assert!(exc["VssEvidence"].get(name).is_some(), "{name}");
    }
    let report_txt = source_body(&result, &find("EXPC_", "21-35.txt").name);
    assert!(report_txt.contains("BITMAP"));
    assert!(report_txt.contains("RealTimeProtection"));
    let native: Vec<_> = inputs
        .iter()
        .filter(|f| f.name.contains("_Native_") && f.name.ends_with(".json"))
        .collect();
    assert_eq!(native.len(), 3);
    let mut commands = BTreeSet::new();
    for file in native {
        let content = parse(file);
        let label = content["Label"].as_str().unwrap();
        commands.insert(label.to_owned());
        assert_eq!(content["ExitCode"], 0);
        assert_eq!(content["ExitCodeKnown"], true);
        let name = format!("{}_stdout.bin", file.name.strip_suffix(".json").unwrap());
        let text = source_body(&result, &name);
        assert!(!text.is_empty());
        if label.contains("CHKDSK") {
            assert!(text.contains("BITMAP") && text.contains("Тип"));
        }
        if label.contains("SFC") {
            assert!(text.contains("Проверка") || text.contains("проверка"));
        }
        if label.contains("DISM") {
            assert!(text.contains("Deployment Image Servicing and Management"));
        }
    }
    assert!(commands.iter().any(|c| c.contains("CHKDSK")));
    assert!(commands.iter().any(|c| c.contains("SFC")));
    assert!(commands.iter().any(|c| c.contains("DISM")));
    for (prefix, suffix) in [
        ("SSD_Benchmark", "22-38.json"),
        ("SSD_Benchmark", "_retest.json"),
        ("Ata_Smart", ".json"),
        ("NVMe_Health", ".json"),
        ("Storage_Correlation", ".json"),
        ("WinStateDiagStorageHistory", ".json"),
        ("Incidents", ".json"),
        ("BIOS_Identity", ".json"),
        ("GroupPolicy_ADMX_Health", ".json"),
    ] {
        let file = find(prefix, suffix);
        let original = original_json(file);
        let evidence = parse(file);
        assert_eq!(
            original.as_object().unwrap().len(),
            evidence.as_object().unwrap().len(),
            "{}",
            file.name
        );
    }
    println!(
        "PASS 47 sources, 2577 raw events, 197 items and 196 scanned, CI 3033/400, PnP ROOT/NET 28, SFC/DISM/CHKDSK, two BITMAP source occurrences, VSS, SMART, two benchmarks and correlation"
    );
    println!("{} bytes", result.len());
}

#[test]
fn ntfs_scan_status_raw_streams_and_repeats_use_the_same_report_registry() {
    let root = TestDirectory::new();
    let mut package = SessionPackage::new(root.path().join("Reports"), None);
    package.bind_session(identity("ntfs-parity-fixture"));
    package.start_markdown("04.12.26").unwrap();
    let mut originals = Vec::new();
    for (n, status, end) in [
        (1, "REPAIR_REQUIRED", "The volume Bitmap is incorrect."),
        (
            2,
            "CLEAN",
            "Windows has scanned the file system and found no problems.",
        ),
    ] {
        let native = format!("{end}\r\n0 KB in bad sectors.\r\n");
        let raw = native.as_bytes().to_vec();
        let result = fixture(
            &format!("EXPC_scan_{n}.json"),
            json!({
                "Checks": [{"Check": "CHKDSK", "Status": if n == 1 { "ATTENTION" } else { "OK" },
                    "Detail": format!("Fixture [FindingClass={status}; Execution=COMPLETED; Mode=NTFS_ONLINE; Volume=E:]")}],
                "NtfsEvidence": {"Status": status, "Execution": "COMPLETED", "Mode":"NTFS_ONLINE",
                    "Arguments": ["E:", "/scan"], "Volume":{"VolumeId":"FIXTURE-VOLUME","FileSystem":"NTFS"},
                    "EndedAt":format!("2026-12-04T12:00:0{n}+03:00"),
                    "ExitCode": if n == 1 { 3 } else { 0 },
                    "Counters":{"BadSectorKiB":0},"Output":native}
            }),
        );
        let finding = crate::deep_checks::from_expc_json(&result.bytes);
        assert_eq!(finding[0].finding_class().unwrap().code(), status);
        let inputs = [
            result,
            EvidenceFile::new(format!("EXPC_scan_{n}_Native_capture_stdout.bin"), raw),
            EvidenceFile::new(format!("EXPC_scan_{n}_Native_capture_stderr.bin"), vec![]),
        ];
        package
            .contribute("", "", "04.12.26", inputs.to_vec())
            .unwrap();
        originals.extend(inputs);
    }
    package.finalize().unwrap();
    let archive = read_zip(&package.export_zip().unwrap()).unwrap();
    let md = fs::read_to_string(package.markdown_path().unwrap()).unwrap();
    for source in originals {
        let entry = archive.iter().find(|e| e.name == source.name).unwrap();
        assert_eq!(entry.bytes, source.bytes);
        assert!(md.contains(&content_hash::sha256(source.bytes.as_slice()).unwrap()));
    }
    for needle in [
        "REPAIR_REQUIRED",
        "The volume Bitmap is incorrect.",
        "CLEAN",
        "Windows has scanned the file system",
        "FIXTURE-VOLUME",
        "/scan",
    ] {
        assert!(md.contains(needle), "{needle}");
    }
}

#[test]
#[ignore = "private WinDiag ZIP replay; inputs and outputs are supplied outside the source tree"]
fn private_current_ntfs_archive_replay() {
    let input = PathBuf::from(std::env::var_os("WSD_MD_FIELD_ZIP").expect("WSD_MD_FIELD_ZIP"));
    let output = PathBuf::from(std::env::var_os("WSD_MD_FIELD_OUT").expect("WSD_MD_FIELD_OUT"));
    let inputs = read_zip(&input).unwrap();
    assert!(!inputs.is_empty());
    let mut report = Report::new(
        &output,
        "NTFS_FIELD_REPLAY",
        &identity("private-ntfs-replay"),
    )
    .unwrap();
    report.record(&inputs).unwrap();
    report.set_output(true, false, true).unwrap();
    report.finish(false).unwrap();
    let md = read(&report);
    let mut native = 0;
    for entry in &inputs {
        let hash = content_hash::sha256(entry.bytes.as_slice()).unwrap();
        assert!(md.contains(&hash), "Missing source digest: {}", entry.name);
        if entry.name.contains("_Native_") && entry.name.ends_with("_stdout.bin") {
            let projection = source::project(entry, &[], "private-ntfs-replay");
            assert!(projection.primary.is_some());
            native += 1;
        }
    }
    assert!(md.contains("Export Integrity: **FULL**"));
    assert!(native > 0);
    println!(
        "Replayed {} private sources, {} native stdout streams, {} MD bytes",
        inputs.len(),
        native,
        md.len()
    );
}

#[test]
fn driver_audit_136_md_and_zip_keep_all_fields_and_last_record() {
    use crate::driver_audit::{classify, inventory, to_json, to_text};
    let root = TestDirectory::new();
    let device = RawDevice {
        name: "Fixture PCI network card".into(),
        pnp_id: r"PCI\VEN_1234&DEV_0001\PRIVATE-UNIT".into(),
        pnp_source: "Win32_PnPEntity".into(),
        error_code: Some(28),
        properties: inventory::DeviceProperties {
            hardware_ids: vec![r"PCI\VEN_1234&DEV_0001".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let mut raw = RawAudit {
        generated: "2026-12-06T14:00:00".into(),
        window_days: 30,
        complete: true,
        devices: vec![device],
        ..Default::default()
    };
    for i in 1..=505 {
        raw.observations.events.push(inventory::EventRecord {
            log: "Microsoft-Windows-CodeIntegrity/Operational".into(),
            provider: "Microsoft-Windows-CodeIntegrity".into(),
            time: "2026-12-06T13:10:00".into(),
            tag: "CI".into(),
            id: 3033,
            record_id: Some(i),
            data: vec![("FileName".into(), r"C:\Windows\System32\Itccng.Dll".into())],
            props: vec![r"PCI\VEN_1234&DEV_0001\PRIVATE-UNIT".into()],
            message: format!("CI simulated evidence exact suffix {i:05}"),
            ..Default::default()
        });
    }
    let result = classify(&raw);
    let bytes = to_json(&result).into_bytes();
    let mut package = SessionPackage::new(root.path().to_path_buf(), None);
    package.bind_session(identity("a5-136-parity"));
    package.start_markdown("06.12.26").unwrap();
    package
        .contribute(
            "",
            "",
            "06.12.26",
            vec![
                EvidenceFile::new("DriverAudit_1.json", bytes.clone()),
                EvidenceFile::new("DriverAudit_1.txt", to_text(&result).into_bytes()),
            ],
        )
        .unwrap();
    package.finalize().unwrap();
    let path = package.export_zip().unwrap();
    let files = read_zip(&path).unwrap();
    let zipped = files
        .iter()
        .find(|f| f.name.ends_with("DriverAudit_1.json"))
        .unwrap();
    assert_eq!(zipped.bytes, bytes);
    let mut report = document(root.path(), "a5-projection-replay");
    report.record(&files).unwrap();
    let text = read(&report);
    for section in 1..=10 {
        assert!(
            text.contains(&format!("### 13.{section}.")),
            "missing section {section}"
        );
    }
    for value in [
        "A5-CI-BLOCK",
        "MISSING_DRIVER",
        "CI simulated evidence exact suffix 00505",
        "PCI\\\\VEN_1234&DEV_0001",
    ] {
        assert!(text.contains(value), "missing {value}");
    }
    assert!(!text.contains("PRIVATE-UNIT"));
    let parsed: Value = serde_json::from_slice(&zipped.bytes).unwrap();
    assert_eq!(
        parsed["analysis"]["observations"]["events"]
            .as_array()
            .unwrap()
            .len(),
        505
    );
}

#[test]
fn repair_scope_is_bound_to_submission_not_the_reused_history_path() {
    let temp = TestDirectory::new();
    let mut report = document(temp.path(), "RepairScope");
    let path = "RepairHistory/fixture/result-1.json";
    let history = fixture(path, json!({"status": "DONE"}));
    report.remember_contribution(vec![path.into()], Some(HISTORICAL_REPAIR.into()));
    report.record(&[history]).unwrap();
    assert_eq!(report.records[path].operation, HISTORICAL_REPAIR);

    let current = fixture(path, json!({"status": "DONE"}));
    report.remember_contribution(vec![path.into()], Some(CURRENT_OPERATION.into()));
    report.record(&[current]).unwrap();
    assert_eq!(report.records[path].operation, CURRENT_OPERATION);
    assert_eq!(report.previous[0].operation, HISTORICAL_REPAIR);
}

#[test]
fn repair150_ru_state_and_timing() {
    let s = crate::diag_state::aggregate(
        "OK",
        &[crate::deep_checks::ExpcCheck {
            key: "Ремонт SFC".into(),
            status: "REPAIR_SUCCESS".into(),
            detail: "verified".into(),
        }],
    );
    assert_eq!(
        crate::diag_state::repair_status(&s.reasons),
        "REPAIR_SUCCESS"
    );
    assert_eq!(
        super::span_text("2026-12-17T09:38:52+03:00", "2026-12-17T09:46:00+03:00"),
        "7 мин 8 с"
    );
}

#[test]
fn field150_after_repair_only_verified_and_current() {
    let tmp = TestDirectory::new();
    for (finish, success, expected) in [
        ("09:50:34", true, true),
        ("09:50:34", false, false),
        ("09:35:00", true, false),
    ] {
        let mut report = document(tmp.path(), &format!("test-{success}-{expected}"));
        report.begin_run("FULL").unwrap();
        let id = report.operations[0].id.clone();
        report.operations[0].started = "2026-12-17T09:38:52+03:00".into();
        let file = fixture(
            "EXPC_17.12.26_09-39.json",
            json!({"Checks":[{"Check":"SFC","Status":"WARNING","Detail":"integrity issue"},{"Check":"DISM","Status":"OK"},{"Check":"CHKDSK","Status":"OK"},{"Check":"VSS","Status":"WARNING","Detail":"other warning"}]}),
        );
        report.record(&[file]).unwrap();
        report.set_output(true, false, true).unwrap();
        report.operations[0].finished = Some("2026-12-17T09:46:00+03:00".into());
        let r = fixture(
            "Repair_WSD-1.json",
            json!({"repair_id":"WSD-1","status":"SUCCESS_VERIFIED","check":"SFC","verification":{"exit_code":if success{0}else{1}},"verified_result":"OK","reboot_required":false,"completed_at":format!("2026-12-17T{finish}")}),
        );
        report.record(&[r]).unwrap();
        report.snapshot(false, None).unwrap();
        let result = read(&report);
        assert!(result.contains(&id) && result.contains("7 мин 8 с"));
        assert_eq!(result.contains("RESOLVED · SUCCESS_VERIFIED"), expected);
        assert_eq!(
            result.contains("| Целостность Windows | COMPLETED | OK |"),
            expected
        );
        assert_eq!(result.contains("· SFC. integrity issue"), !expected);
        assert!(
            result.contains("· VSS. other warning") && result.contains("Исходная проверка **SFC**")
        );
    }
}
