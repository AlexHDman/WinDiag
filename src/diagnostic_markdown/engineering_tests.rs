use super::*;

pub(super) fn peak_working_set() -> usize {
    use windows_sys::Win32::System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    let mut info = PROCESS_MEMORY_COUNTERS::default();
    let size = std::mem::size_of_val(&info) as u32;
    if unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut info, size) } != 0 {
        info.PeakWorkingSetSize
    } else {
        0
    }
}

#[test]
#[ignore = "explicit volume acceptance with WSD_MD_VOLUME_SIZE_MB"]
fn engineering_export_volume() {
    let mb: usize = std::env::var("WSD_MD_VOLUME_SIZE_MB")
        .unwrap()
        .parse()
        .unwrap();
    assert!([25, 50, 100].contains(&mb));
    let root = TestDirectory::new();
    let mut report = document(root.path(), "large");
    let prefix = "Длительное диагностическое сообщение │ °C \u{60}code\u{60} 東京 📊\n";
    let mut data = prefix.repeat(mb * 1024 * 1024 / prefix.len());
    data.push_str("LAST-ENGINEERING-RECORD\n");
    let input_bytes = data.len();
    report.set_output(true, false, true).unwrap();
    let started = Instant::now();
    report
        .record(&[EvidenceFile::new("Long_Console.txt", data.into_bytes())])
        .unwrap();
    let receipt = report.publication().unwrap();
    assert_eq!(receipt.status, "FULL");
    assert!(read(&report).contains("LAST-ENGINEERING-RECORD"));
    println!(
        "VOLUME input_bytes={input_bytes} md_bytes={} elapsed_ms={} peak_working_set_bytes={}",
        receipt.bytes,
        started.elapsed().as_millis(),
        peak_working_set()
    );
}

#[test]
fn masks_private_names_but_preserves_public_sensor_and_driver_labels() {
    let input = r#"{"owner":"WinDiag PowerLab shared stream","driver_owner":"\\Windows\\System32\\drivers\\fixture.sys","computer":"PRIVATE-DEVICE","null_owner":null}"#;
    let (protected, _) = crate::ai_export::report_mask(input, &[], true, "fixture").unwrap();
    let data: Value = serde_json::from_str(&protected).unwrap();
    assert_eq!(data["owner"], "WinDiag PowerLab shared stream");
    assert_eq!(
        data["driver_owner"],
        r"\Windows\System32\drivers\fixture.sys"
    );
    assert!(data["null_owner"].is_null());
    assert!(!protected.contains("PRIVATE-DEVICE"));
    let text = format!("Runtime details {input}");
    let (protected, _) = crate::ai_export::report_mask(&text, &[], false, "fixture").unwrap();
    assert!(protected.contains("WinDiag PowerLab shared stream"));
    assert!(!protected.contains("PRIVATE-DEVICE"));
}

#[test]
fn durability_rejects_truncation_false_footer_and_mutated_payload() {
    let root = TestDirectory::new();
    let mut report = document(root.path(), "integrity");
    report
        .record(&[
            EvidenceFile::new(
                "Large.log",
                "Журнал\n<!-- EXPC_WINDIAG_REPORT_END -->\nметка ΩΩΩ\n"
                    .as_bytes()
                    .to_vec(),
            ),
            fixture(
                "Records.json",
                json!({"rows":[{"temperature":37, "unit":"°C"}, {"temperature":0}]}),
            ),
        ])
        .unwrap();
    let plan = integrity::Plan::new(&report, "integrity-test".to_owned(), stamp()).unwrap();
    let mut rendered = Vec::new();
    report.render(&mut rendered, &plan, "FULL").unwrap();
    let data = String::from_utf8(rendered.clone()).unwrap();
    let table = data.find("Включён · UTF").unwrap() + "Включён · UTF".len();
    let split = data.find("ΩΩΩ").unwrap() + 1;
    let tail = data.rfind(integrity::END).unwrap();
    let variants = [
        rendered[..table].to_vec(),
        rendered[..split].to_vec(),
        rendered[..tail].to_vec(),
        data.replace("REPORT_END -->\n", "REPORT_FAKE -->\n")
            .into_bytes(),
        data.replace("37,", "38,").into_bytes(),
    ];
    let path = root.path().join("unpublished.md");
    for data in variants {
        fs::write(&path, data).unwrap();
        assert!(plan.verify(&File::open(&path).unwrap(), "FULL").is_err());
    }
    fs::write(&path, &rendered).unwrap();
    assert!(plan.verify(&File::open(&path).unwrap(), "FULL").is_ok());
}

#[test]
fn receipt_failure_and_cancellation_leave_the_published_bytes_intact() {
    let root = TestDirectory::new();
    let mut report = document(root.path(), "receipt");
    report
        .record(&[fixture("Evidence.json", json!({"temperature":37}))])
        .unwrap();
    let old = fs::read(report.path()).unwrap();
    let receipt = fs::read_dir(root.path().join(".md-sessions"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|e| e == "json"))
        .unwrap();
    let lock = {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&receipt)
            .unwrap()
    };
    let failure = report
        .record(&[fixture("Evidence.json", json!({"temperature":41}))])
        .unwrap_err();
    assert!(failure.to_string().contains("квитанции"));
    assert_eq!(old, fs::read(report.path()).unwrap());
    drop(lock);
    assert_eq!(
        report
            .snapshot_cancellable(false, None, &AtomicBool::new(true))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(old, fs::read(report.path()).unwrap());
    report.snapshot(false, None).unwrap();
    assert_ne!(old, fs::read(report.path()).unwrap());
}

#[test]
fn repeat_keeps_only_the_contributed_occurrences_and_prior_completed_summary() {
    let root = TestDirectory::new();
    let mut report = document(root.path(), "operations");
    report.begin_run("STANDARD").unwrap();
    let system = fixture(
        "State_Summary.json",
        json!({"execution_status":"COMPLETED","system":"OK"}),
    );
    let first = fixture(
        "EXPC_first.json",
        json!({"Checks":[{"Check":"SFC","Status":"WARNING","Detail":"first exact result"}]}),
    );
    let repeated = fixture("Known.json", json!({"location":"same source"}));
    report
        .record(&[system.clone(), first.clone(), repeated.clone()])
        .unwrap();
    report.set_output(true, false, false).unwrap();
    report.begin_run("FULL").unwrap();
    report.remember_contribution(vec![repeated.name.clone()], None);
    report.record(&[first, repeated]).unwrap();
    report.snapshot(true, None).unwrap();
    let open = read(&report);
    assert!(open.contains("STANDARD") && open.contains("FULL") && open.contains("RUNNING"));
    assert!(open.contains("Export Integrity: **PARTIAL**"));
    assert_eq!(open.matches("#### EXPC_first.json · наблюдение").count(), 1);
    assert_eq!(open.matches("#### Known.json · наблюдение").count(), 2);
    let result = fixture(
        "EXPC_second.json",
        json!({"Checks":[{"Check":"DISM","Status":"OK"}]}),
    );
    report.record(&[system, result]).unwrap();
    report.set_output(true, false, false).unwrap();
    report.snapshot(false, None).unwrap();
    let closed = read(&report);
    assert!(closed.contains("Заключение по операции **operations:op-2**"));
    assert!(closed.contains("first exact result"));
}

#[test]
fn engineering_classifications_preserve_canon_defender_and_event_proof() {
    let p = source::project(
        &fixture(
            "DriverAudit.json",
            json!({"device_inventory":[
        {"name":"Canon MF3010","pnp_id":"ROOT\\IMAGE\\0000","error_code":10,"present":false,"container_id":"FIXTURE-CONTAINER"},
        {"name":"Canon MF3010","pnp_id":"USB\\VID_04A9&PID_2759&MI_00\\SERIAL-STUB","error_code":0,"present":true,"container_id":"FIXTURE-CONTAINER"}
    ],"devices_scanned":2}),
        ),
        &[],
        "qa",
    );
    let driver = contents(&p, 13);
    assert!(driver.contains("код PnP 10") && driver.contains("код PnP 0"));
    assert!(driver.contains("совпал Container ID"));
    assert!(!driver.contains("SERIAL-STUB"));

    let p = source::project(
        &fixture(
            "EXPC_Defender.json",
            json!({"DefenderEvidence":{
                "Threats":[{"ThreatID":1,"ThreatName":"Test AmmyyAdmin","IsActive":false,"DidThreatExecute":false,"Resources":null}],
                "Detections":[{"ThreatID":1,"ActionSuccess":true,"CleaningActionID":3,"Resources":[]}]
            }}),
        ),
        &[],
        "qa",
    );
    assert!(contents(&p, 25).contains("false | false | null | 1 | 1 | Не подтверждено"));

    let root = TestDirectory::new();
    let mut report = document(root.path(), "events");
    for (n, count, mode) in [(1, 12, "STANDARD"), (2, 16, "FULL")] {
        report.begin_run(mode).unwrap();
        let mut raw: Vec<_> = (1..=count)
            .map(|record| {
                json!({
                    "event_id":3033,"log":"Microsoft-Windows-CodeIntegrity/Operational",
                    "provider":"Microsoft-Windows-CodeIntegrity","record_id":record,
                    "computer":"FIXTURE-STATION","utc":format!("2026-12-03T20:22:{record:02}Z")
                })
            })
            .collect();
        raw.extend((1..=if n == 1 { 6 } else { 8 }).map(|record| json!({
            "event_id":2042,"log":"Fixture-Firewall",
            "provider":"Microsoft-Windows-Windows Firewall With Advanced Security","record_id":record,
            "computer":"FIXTURE-STATION","utc":format!("2026-12-03T20:23:{record:02}Z")
        })));
        report.record(&[fixture(&format!("Event_Evidence_{n}.json"), json!({
            "history_coverage":[{"Log":"Microsoft-Windows-CodeIntegrity/Operational","Provider":"Microsoft-Windows-CodeIntegrity",
            "RequestedFrom":"2026-11-03T20:22:00","RequestedTo":format!("2026-12-03T21:0{n}:00"),
            "Complete":true},{"Log":"Fixture-Firewall",
            "Provider":"Microsoft-Windows-Windows Firewall With Advanced Security",
            "RequestedFrom":"2026-11-03T20:22:00","RequestedTo":format!("2026-12-03T21:0{n}:00"),
            "Complete":true}], "raw_evidence":{"events":raw}
        }))]).unwrap();
        report.set_output(true, false, false).unwrap();
    }
    let text = read(&report);
    assert!(text.contains("| 3033 | 12 | 4 | 0 | 0 | 12 → 16 |"));
    assert!(text.contains("| 2042 | 6 | 2 | 0 | 0 | 6 → 8 |"));
}
