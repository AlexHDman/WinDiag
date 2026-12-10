use super::*;
use conflicts::{Category as FindingCategory, Confidence, DeviceCondition as D, Timing};
use inventory::{CryptoProvider, EventRecord, FileState, Protection, Reference, Service};

fn raw() -> RawAudit {
    RawAudit {
        generated: "2026-12-06T16:00:00".into(),
        window_days: 30,
        complete: true,
        ..Default::default()
    }
}

fn device(code: Option<u32>, name: &str) -> RawDevice {
    RawDevice {
        name: name.into(),
        error_code: code,
        pnp_id: format!("ROOT\\TEST\\{name}"),
        properties: inventory::DeviceProperties {
            present: Some(true),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn service(name: &str, state: FileState, start: &str, run: &str) -> Service {
    Service {
        name: name.into(),
        kind: "driver".into(),
        display_name: format!("{name} Driver"),
        path: format!("C:\\Windows\\System32\\drivers\\{name}.sys"),
        path_state: state,
        state: run.into(),
        start_mode: start.into(),
        source: "test / SCM".into(),
        ..Default::default()
    }
}

fn record(tag: &str, id: u32, rec: u64, time: &str, fields: &[(&str, &str)]) -> EventRecord {
    EventRecord {
        tag: tag.into(),
        id,
        record_id: Some(rec),
        log: if tag == "CI" {
            "Microsoft-Windows-CodeIntegrity/Operational"
        } else {
            "System"
        }
        .into(),
        provider: match tag {
            "CI" => "Microsoft-Windows-CodeIntegrity",
            "SCHANNEL" => "Schannel",
            _ => "Service Control Manager",
        }
        .into(),
        time: time.into(),
        level: 2,
        data: fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        props: fields.iter().map(|(_, v)| v.to_string()).collect(),
        ..Default::default()
    }
}

#[test]
fn healthy_codes_and_defective_usb_are_distinct_from_absence_and_disabled() {
    let mut data = raw();
    data.devices = vec![
        device(Some(0), "Clean"),
        device(Some(28), "Missing"),
        device(Some(10), "Start"),
        device(Some(43), "USB Device Descriptor Request Failed"),
        device(Some(22), "Inactive"),
        device(Some(45), "Unplugged"),
        device(None, "Unknown"),
    ];
    let mut ps2 = device(Some(24), "PS/2");
    ps2.properties.present = Some(false);
    ps2.properties.hardware_ids = vec!["ACPI\\PNP0303".into()];
    data.devices.push(ps2);
    let r = classify(&data);
    let actual = r
        .analysis
        .devices
        .iter()
        .map(|d| d.states[0])
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            D::Ok,
            D::MissingDriver,
            D::DeviceError,
            D::DeviceError,
            D::Disabled,
            D::NotPresent,
            D::Unknown,
            D::NotPresent
        ]
    );
    assert_eq!(r.devices_scanned, 8);
    assert!(r.analysis.findings.is_empty());
    assert!(
        r.items
            .iter()
            .find(|it| it.device == "PS/2")
            .is_some_and(|it| it.status_code() == "NOT_PRESENT")
    );
}

#[test]
fn old_microsoft_driver_compare_packages_and_reliable_signature() {
    let mut data = raw();
    let mut old = device(Some(0), "Microsoft device");
    old.provider = "Microsoft".into();
    old.date = "2006-06-21".into();
    old.inf = "oem3.inf".into();
    old.signed = Some(false);
    let mut generic = device(Some(0), "Microsoft Basic Display Adapter");
    generic.class = "Display".into();
    generic.provider = "Microsoft".into();
    generic.inf = "display.inf".into();
    let mut bad = device(Some(0), "Bad image");
    bad.signed = Some(false);
    data.sig_checks.push(RawSigCheck {
        pnp_id: bad.pnp_id.clone(),
        image_status: "HashMismatch".into(),
        inf_status: "UnknownError".into(),
        ..Default::default()
    });
    data.devices = vec![old, generic, bad];
    data.packages = vec![
        DriverPackage {
            published: "oem3.inf".into(),
            original: "native.inf".into(),
            version: "2.1".into(),
            ..Default::default()
        },
        DriverPackage {
            published: "oem4.inf".into(),
            original: "native.inf".into(),
            version: "2.2".into(),
            ..Default::default()
        },
    ];
    let got = classify(&data);
    assert_eq!(got.analysis.devices[0].states, [D::Ok]);
    assert_eq!(got.analysis.devices[0].origin, "MICROSOFT");
    assert_eq!(
        got.device_inventory[0].properties.original_inf,
        "native.inf"
    );
    assert_eq!(got.analysis.devices[1].states, [D::GenericDriver]);
    assert_eq!(got.analysis.devices[2].states, [D::SignatureProblem]);
}

#[test]
fn working_vpn_and_inactive_hyperv_have_no_conflict() {
    let mut data = raw();
    data.devices = vec![device(Some(0), "VPN"), device(Some(22), "Hyper-V")];
    data.observations
        .services
        .push(service("tun-test", FileState::Present, "Manual", "Stopped"));
    data.observations.references = vec![Reference {
        service: "tun-test".into(),
        kind: "NDIS".into(),
        enabled: Some(true),
        service_registered: Some(true),
        ..Default::default()
    }];
    assert!(classify(&data).analysis.findings.is_empty());
    data.observations.services[0].path_state = FileState::Missing;
    let r = classify(&data);
    assert!(
        r.analysis
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::Network
                && f.rule_id == "A5-FILTER-REFERENCE"
                && f.confidence == Confidence::Confirmed)
    );
    data.observations.services[0].path_state = FileState::Denied;
    assert!(classify(&data).analysis.findings.is_empty());
}

#[test]
fn root_network_code_28_stays_unattributed() {
    let mut data = raw();
    let mut dev = device(Some(28), "Unknown network adapter");
    dev.pnp_id = r"ROOT\NET\0001".into();
    dev.class = "Net".into();
    data.devices.push(dev);
    data.observations.references.push(Reference {
        component_id: "vpn_filter_test".into(),
        kind: "NDIS".into(),
        service: "vpn".into(),
        enabled: Some(false),
        service_registered: Some(true),
        ..Default::default()
    });
    let r = classify(&data);
    assert_eq!(r.analysis.devices[0].states, [D::MissingDriver]);
    assert!(r.analysis.findings.is_empty());
    assert_eq!(r.device_inventory[0].manufacturer, "");
    assert!(r.device_inventory[0].properties.hardware_ids.is_empty());
}

#[test]
fn active_defender_passive_defender_and_stale_registration() {
    let mut data = raw();
    data.observations.protection = vec![
        Protection {
            name: "Microsoft Defender".into(),
            source: "Get-MpComputerStatus".into(),
            mode: "Normal".into(),
            realtime: Some(true),
            ..Default::default()
        },
        Protection {
            name: "ESET Antivirus (fixture)".into(),
            source: "Windows Security Center".into(),
            state: "ON".into(),
            ..Default::default()
        },
    ];
    assert_eq!(classify(&data).analysis.software_count(), 1);
    assert_eq!(
        classify(&data).analysis.findings[0].rule_id,
        "A5-AV-OVERLAP"
    );
    data.observations.protection[0].mode = "SxS Passive Mode".into();
    assert!(classify(&data).analysis.findings.is_empty());
    data.observations.protection.push(Protection {
        name: "Avast Antivirus (fixture)".into(),
        source: "SecurityCenter2".into(),
        state: "REGISTERED".into(),
        component_state: FileState::Missing,
        ..Default::default()
    });
    let r = classify(&data);
    assert_eq!(r.analysis.findings[0].rule_id, "A5-AV-REGISTRATION-IMAGE");
    assert_eq!(r.analysis.findings.len(), 1);
}

#[test]
fn cryptopro_vipnet_presence_ci_failure_and_schannel_remain_distinct() {
    let mut data = raw();
    for name in ["CryptoPro CSP", "ViPNet CSP", "Rutoken KSP", "JaCarta CSP"] {
        data.observations.crypto.push(CryptoProvider {
            name: name.into(),
            kind: "CSP".into(),
            ..Default::default()
        });
    }
    assert!(classify(&data).analysis.findings.is_empty());
    let when = "2026-12-06T12:00:00";
    data.observations.events = vec![
        record(
            "CI",
            3033,
            11,
            when,
            &[
                ("FileName", r"C:\Windows\System32\Itccng.Dll"),
                ("ProcessName", r"C:\Windows\System32\lsass.exe"),
            ],
        ),
        record(
            "SCM7000",
            7000,
            12,
            when,
            &[("param1", "itcspe"), ("param2", "%%2")],
        ),
        record(
            "SCHANNEL",
            36888,
            13,
            when,
            &[("ErrorCode", "SEC_E_ILLEGAL_MESSAGE")],
        ),
    ];
    data.observations
        .services
        .push(service("itcspe", FileState::Missing, "System", "Stopped"));
    let r = classify(&data);
    assert!(
        r.analysis
            .findings
            .iter()
            .any(|f| f.rule_id == "A5-CI-BLOCK"
                && f.category == FindingCategory::Crypto
                && f.confidence == Confidence::Confirmed
                && f.timing == Timing::Observed)
    );
    assert!(r.analysis.findings.iter().any(|f| f.component == "itcspe"
        && f.category == FindingCategory::Crypto
        && f.event_ids == [7000]));
    assert!(
        r.analysis
            .findings
            .iter()
            .any(|f| f.rule_id == "A5-TLS-EVENT" && f.codes == ["SEC_E_ILLEGAL_MESSAGE"])
    );
}

#[test]
fn missing_pri_driver_first_last_and_rerun_after_recovery() {
    let mut data = raw();
    data.observations.services.push(service(
        "PRI-Driver",
        FileState::Missing,
        "System",
        "Stopped",
    ));
    data.observations.events = vec![
        record(
            "SCM7000",
            7000,
            101,
            "2026-12-05T10:32:00",
            &[("param1", "PRI-Driver Driver"), ("param2", "%%2")],
        ),
        record(
            "SCM7000",
            7000,
            102,
            "2026-12-02T11:32:00",
            &[("param1", "PRI-Driver"), ("param2", "%%2")],
        ),
    ];
    let r = classify(&data);
    let f = &r.analysis.findings[0];
    assert_eq!(f.rule_id, "A5-SERVICE-IMAGE");
    assert_eq!(f.codes, ["WIN32_FILE_NOT_FOUND", "%%2"]);
    assert_eq!(f.count, 2);
    assert_eq!(f.first_seen, "2026-12-02T11:32:00");
    assert_eq!(f.last_seen, "2026-12-05T10:32:00");
    data.observations.services[0].path_state = FileState::Present;
    data.observations.services[0].state = "Running".into();
    let r = classify(&data);
    assert!(
        r.analysis
            .findings
            .iter()
            .all(|f| f.timing == Timing::Historical)
    );
    assert_eq!(r.analysis.software_count(), 0);
}

#[test]
fn denied_file_and_intact_demand_driver_are_not_current_failures() {
    let mut data = raw();
    data.observations.services = vec![
        service("test-denied", FileState::Denied, "Boot", "Stopped"),
        service("test-demand", FileState::Present, "Demand", "Stopped"),
    ];
    for (i, name) in ["test-denied", "test-demand"].into_iter().enumerate() {
        data.observations.events.push(record(
            "SCM7026",
            7026,
            200 + i as u64,
            "2026-12-05T10:00:00",
            &[("param1", name)],
        ));
    }
    let r = classify(&data);
    assert_eq!(r.analysis.software_count(), 0);
    assert!(
        r.analysis
            .findings
            .iter()
            .all(|f| f.rule_id != "A5-SERVICE-IMAGE")
    );
}

#[test]
fn all_event_records_and_error_boundaries_survive_stream_and_json() {
    let mut src = String::from("META\tgenerated\t2026-12-06T16:00:00\n");
    for i in 1..=641 {
        let when = if i == 1 {
            "2026-11-22T01:00:00"
        } else {
            "2026-12-06T12:00:00"
        };
        let mut e = record(
            "CI",
            3033,
            i,
            when,
            &[
                ("FileName", r"C:\Windows\System32\Itccng.Dll"),
                ("ProcessName", r"C:\Windows\System32\lsass.exe"),
            ],
        );
        e.message = format!("{}\nEND {i}", "source evidence ".repeat(80));
        src.push_str(&format!("EVT2\t{}\n", serde_json::to_string(&e).unwrap()));
    }
    src.push_str("META\tdone\t1\n");
    let parsed = parse_collector_output(&src);
    assert!(parsed.complete && parsed.errors.is_empty());
    let got = classify(&parsed);
    assert_eq!(got.analysis.findings.len(), 1);
    let f = &got.analysis.findings[0];
    assert_eq!(f.timing, Timing::Observed);
    assert_eq!(f.first_seen, "2026-11-22T01:00:00");
    assert_eq!(f.evidence.len(), 641);
    let json: serde_json::Value = serde_json::from_str(&to_json(&got)).unwrap();
    let events = json["analysis"]["observations"]["events"]
        .as_array()
        .unwrap();
    assert_eq!(events.len(), 641);
    assert_eq!(events.last().unwrap()["record_id"], 641);
    assert!(
        events.last().unwrap()["message"]
            .as_str()
            .unwrap()
            .ends_with("END 641")
    );
}

#[test]
fn partial_collection_keeps_collected_records_and_coverage_is_visible() {
    let mut input = raw();
    input.complete = false;
    input.observations.interrupted = true;
    input.devices = vec![device(Some(0), "Already read")];
    input.errors.push("A5 cancelled".into());
    let r = classify(&input);
    assert_eq!(r.verdict_code(), "INCOMPLETE");
    assert_eq!(r.devices_scanned, 1);
    assert!(r.analysis.observations.interrupted);
    assert!(to_text(&r).contains("A5 cancelled"));
    assert!(to_json(&r).contains("\"interrupted\":true"));
}

#[test]
fn hardware_id_bits_require_a_hardware_id_and_inventory_is_additive() {
    let mut input = raw();
    let mut dev = device(Some(0), "Adapter");
    dev.pnp_id = r"PCI\VEN_8086&DEV_9999\TEST-INSTANCE".into();
    input.devices = vec![dev];
    assert_eq!(
        classify(&input).device_inventory[0].properties.vendor_id,
        ""
    );
    input.devices[0].properties.hardware_ids =
        vec![r"PCI\VEN_8086&DEV_9999&SUBSYS_01234567&REV_01".into()];
    let r = classify(&input);
    let props = &r.device_inventory[0].properties;
    assert_eq!(
        (
            &props.vendor_id[..],
            &props.device_id[..],
            &props.subsystem_id[..],
            &props.revision[..]
        ),
        ("8086", "9999", "01234567", "01")
    );
}

#[cfg(windows)]
#[test]
#[ignore = "read-only native A5 run, writes to the evidence directory supplied by the operator"]
fn native_driver_audit_136_probe() {
    let dir = std::path::PathBuf::from(
        std::env::var_os("WSD_A5_NATIVE_PROBE").expect("evidence directory"),
    );
    let start = std::time::Instant::now();
    let report = run_audit_with_cancel(&dir, &std::sync::atomic::AtomicBool::new(false)).unwrap();
    let elapsed = start.elapsed().as_millis();
    assert!(report.complete && report.devices_scanned > 0);
    println!(
        "A5 elapsed_ms={} devices={} events={} findings={} coverage_gaps={} software_conflicts={}",
        elapsed,
        report.devices_scanned,
        report.analysis.observations.events.len(),
        report.analysis.findings.len(),
        report.coverage_gaps().len(),
        report.analysis.software_count()
    );
    write_report(&report, &dir, "native-136").unwrap();
}

#[test]
fn overall_includes_current_software_findings_and_pnp_keeps_its_own_status() {
    let mut data = raw();
    data.devices.push(device(Some(0), "Healthy PnP"));
    data.observations
        .services
        .push(service("test-image", FileState::Missing, "Boot", "Stopped"));
    let r = classify(&data);
    assert_eq!(r.pnp_status(), "OK");
    assert_eq!(r.verdict_code(), "PROBLEM");
    assert_eq!(r.analysis.software_count(), 1);
}

#[test]
fn scm_timeout_and_recovery_count_are_not_win32_error_codes() {
    let time = "2026-12-06T15:00:00";
    let mut data = raw();
    data.observations.events = vec![
        record(
            "SCMERR",
            7009,
            1,
            time,
            &[("param1", "0x00007530"), ("param2", "Service A")],
        ),
        record(
            "SCMERR",
            7031,
            2,
            time,
            &[
                ("param1", "Service A"),
                ("param2", "0x00000001"),
                ("param3", "0x000003E8"),
            ],
        ),
        record(
            "SCMERR",
            7031,
            3,
            time,
            &[
                ("param1", "Service A"),
                ("param2", "0x00000002"),
                ("param3", "0x000003E8"),
            ],
        ),
    ];
    let r = classify(&data);
    assert!(r.analysis.findings.iter().all(|f| f.codes.is_empty()));
    assert!(
        r.analysis
            .findings
            .iter()
            .any(|f| f.event_ids == [7031] && f.count == 2)
    );
}

#[test]
fn a5_masking_preserves_model_values_and_correlates_instance_aliases() {
    use serde_json::json;
    let exact = r"USB\VID_9999&PID_1234\PrivateSERIAL42";
    let json = json!({
        "pnp_id": exact,
        "hardware_ids": [r"USB\VID_9999&PID_1234"],
        "dev_pid": "1234",
        "props": [exact.to_lowercase(),r"\\?\USB#VID_9999&PID_1234#PrivateSERIAL42#{12345678-1234-1234-1234-123456789ABC}",
            r"BTHENUM\DEV_001122334455\7&ABC&0&BLUETOOTHDEVICE_001122334455"],
    });
    let (masked, _) =
        crate::ai_export::report_mask(&json.to_string(), &[], true, "test-session").unwrap();
    let doc: serde_json::Value = serde_json::from_str(&masked).unwrap();
    assert_eq!(doc["props"][0], doc["pnp_id"]);
    assert_eq!(doc["props"][1], doc["pnp_id"]);
    assert_eq!(doc["dev_pid"], "1234");
    assert_eq!(doc["hardware_ids"][0], r"USB\VID_9999&PID_1234");
    assert!(!masked.contains("001122334455"));
    assert!(!masked.to_lowercase().contains("privateserial42"));
}

#[test]
#[ignore = "local de-identified field replay supplied via WSD_A5_FIELD_REPLAY"]
fn driver_audit_136_field_replay() {
    let path = std::env::var_os("WSD_A5_FIELD_REPLAY").expect("field evidence file");
    let source: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut data = raw();
    let mut net = device(
        Some(source["pnp_code"].as_u64().unwrap() as u32),
        "Unidentified network adapter",
    );
    net.pnp_id = r"ROOT\NET\0001".into();
    data.devices.push(net);
    data.observations.events = serde_json::from_value(source["events"].clone()).unwrap();
    let got = classify(&data);
    assert_eq!(got.analysis.observations.events.len(), 439);
    let blocked: Vec<_> = got
        .analysis
        .findings
        .iter()
        .filter(|f| {
            f.rule_id == "A5-CI-BLOCK"
                && f.component.eq_ignore_ascii_case("itccng.dll")
                && f.process.eq_ignore_ascii_case("lsass.exe")
        })
        .collect();
    assert_eq!(blocked.iter().map(|f| f.count).sum::<usize>(), 439);
    assert_eq!(
        blocked.iter().map(|f| f.first_seen.as_str()).min(),
        source["first"].as_str()
    );
    assert_eq!(
        blocked.iter().map(|f| f.last_seen.as_str()).max(),
        source["last"].as_str()
    );
    assert_eq!(got.analysis.devices[0].states, [D::MissingDriver]);
    assert!(got.device_inventory[0].manufacturer.is_empty());
    println!(
        "FIELD_REPLAY CI_3033=439 PNP_CODE_28=1 ORIGINAL_SOURCE_SHA256={}",
        source["source_sha256"]
    );
}

#[test]
fn disconnected_device_previous_load_event_is_retained_without_current_error() {
    let mut data = raw();
    let device = RawDevice {
        pnp_id: r"USB\VID_0001&PID_0002\TEST01".into(),
        class: "USB".into(),
        error_code: Some(45),
        ..Default::default()
    };
    data.events.push(RawEvent {
        tag: "KPNP219".into(),
        id: 219,
        time: "2026-12-05T10:00:00".into(),
        props: vec![r"\Driver\WUDFRd".into(), device.pnp_id.clone()],
        ..Default::default()
    });
    data.devices.push(device);
    let r = classify(&data);
    assert_eq!(r.items[0].status_code(), "NOT_PRESENT");
    assert!(
        r.items[0]
            .evidence
            .iter()
            .any(|e| e.event_id == Some(219) && e.severity == Severity::Ok)
    );
}

#[test]
fn automatic_service_stopped_after_event_requires_current_exit_evidence() {
    let mut data = raw();
    let mut svc = service("ServiceTest", FileState::Present, "Auto", "Stopped");
    svc.kind = "service".into();
    svc.win32_exit_code = Some(0);
    data.observations.services.push(svc);
    data.observations.events.push(record(
        "SCMERR",
        7023,
        233,
        "2026-12-05T10:00:00",
        &[("param1", "ServiceTest"), ("param2", "%%87")],
    ));
    assert_eq!(
        classify(&data).analysis.findings[0].timing,
        Timing::Observed
    );
    data.observations.services[0].win32_exit_code = Some(87);
    assert_eq!(classify(&data).analysis.findings[0].timing, Timing::Current);
}

#[cfg(windows)]
#[test]
#[ignore = "native A5 cancellation with an owned Windows collector"]
fn native_driver_audit_136_cancel_preserves_devices() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let dir = std::path::PathBuf::from(
        std::env::var_os("WSD_A5_NATIVE_PROBE").expect("evidence directory"),
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&cancel);
    let progress = Arc::new(move |phase: String| {
        // Emitted and flushed only after the collector wrote all DEV rows.
        if phase.starts_with("System drivers / signatures") {
            signal.store(true, Ordering::SeqCst);
        }
    });
    let report = run_audit_with_progress(&dir, &cancel, Some(progress)).unwrap();
    assert!(report.devices_scanned > 0);
    assert!(!report.complete && report.analysis.observations.interrupted);
    println!(
        "CANCELLED preserved_devices={} completeness={}",
        report.devices_scanned, report.complete
    );
    write_report(&report, &dir, "native-cancel-136").unwrap();
}
