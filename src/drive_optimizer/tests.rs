use super::*;

fn disk(index: u32, media: Media, bus: &str) -> Disk {
    Disk {
        key: Some(format!("{index:064x}")),
        index,
        model: format!("Fixture disk {index}"),
        bus: bus.into(),
        media,
        direct: true,
        size: 1_000_204_886_016,
        health_state: "Healthy".into(),
        serial: "SYNTHETIC-SERIAL".into(),
    }
}

fn volume(d: &Disk, letter: char, offset: u64) -> Volume {
    Volume {
        key: Some(format!("{:064x}", u32::from(letter))),
        disk_key: d.key.clone(),
        disk_index: Some(d.index),
        offset: Some(offset),
        letter: letter.to_string(),
        partition_number: Some(1),
        purpose: String::new(),
        fs: "NTFS".into(),
        size: Some(500 << 30),
        free: Some(206 << 30),
        ready: true,
        mapping: "PARTITION_GUID".into(),
        trim: Trim {
            supported: Some(true),
            reason: None,
        },
    }
}

#[test]
fn supports_verified_sata_and_nvme_ssd_and_never_defrags_either() {
    for bus in ["SATA", "NVMe"] {
        let disk = disk(1, Media::Ssd, bus);
        let v = volume(&disk, 'D', 1024 * 1024);
        assert!(plan(&disk, Some(&v), Some(true), None, true, Action::ReTrim).is_ok());
        assert_eq!(
            plan(&disk, Some(&v), Some(true), None, true, Action::Defrag),
            Err(Block::Unsupported)
        );
        assert_eq!(
            plan(&disk, Some(&v), Some(false), None, true, Action::ReTrim),
            Err(Block::TrimPolicy)
        );
        let mut unproven = v;
        unproven.trim.supported = None;
        assert_eq!(
            plan(
                &disk,
                Some(&unproven),
                Some(true),
                None,
                true,
                Action::ReTrim
            ),
            Err(Block::TrimUnverified)
        );
    }
}

#[test]
fn hdd_actions_are_separate_and_gated_by_elevation_and_media() {
    let disk = disk(2, Media::Hdd, "SATA");
    let v = volume(&disk, 'E', 256 * 1024);
    for action in [Action::Analyze, Action::Defrag] {
        let request = plan(&disk, Some(&v), None, None, true, action).unwrap();
        assert_eq!(request.action, action);
        assert_eq!(
            plan(&disk, Some(&v), Some(true), None, false, action),
            Err(Block::Elevation)
        );
    }
    assert_eq!(
        plan(&disk, Some(&v), Some(true), None, true, Action::ReTrim),
        Err(Block::Unsupported)
    );
    let mut exfat = v;
    exfat.fs = "exFAT".into();
    assert_eq!(
        plan(&disk, Some(&exfat), None, None, true, Action::Defrag),
        Err(Block::Unsupported)
    );
}

#[test]
fn unsafe_routes_and_multidisk_or_unmounted_volumes_are_rejected() {
    for bus in ["USB", "RAID", "Virtual", "Spaces", "Unknown"] {
        let disk = disk(3, Media::Ssd, bus);
        let v = volume(&disk, 'F', 1024 * 1024);
        assert_eq!(
            plan(&disk, Some(&v), Some(true), None, true, Action::ReTrim),
            Err(Block::Unsupported)
        );
    }
    let mut disk = disk(4, Media::Unknown, "SATA");
    let mut v = volume(&disk, 'G', 1024 * 1024);
    assert_eq!(
        plan(&disk, Some(&v), Some(true), None, true, Action::ReTrim),
        Err(Block::Unsupported)
    );
    disk.media = Media::Ssd;
    v.mapping = "EXTENTS_MULTIPLE_OR_CHANGED".into();
    assert_eq!(
        plan(&disk, Some(&v), Some(true), None, true, Action::ReTrim),
        Err(Block::LinkUnverified)
    );
    v.mapping = "PARTITION_GUID".into();
    v.letter.clear();
    assert_eq!(
        plan(&disk, Some(&v), Some(true), None, true, Action::ReTrim),
        Err(Block::AccessUnverified)
    );
}

#[test]
fn selection_pins_guid_and_partition_even_with_two_volumes_or_reassigned_letter() {
    let d = disk(1, Media::Ssd, "NVMe");
    let v1 = volume(&d, 'F', 512);
    let v2 = volume(&d, 'G', 2048);
    let mut w = Window {
        home: std::env::temp_dir(),
        ..Window::default()
    };
    w.select.choose_disk(&d);
    w.accept_inventory(Ok(Snapshot {
        disks: vec![d.clone()],
        volumes: vec![v1.clone(), v2.clone()],
        trim_policy: BTreeMap::from([("NTFS".into(), true)]),
        ..Snapshot::default()
    }));
    w.staged = w.current_plan(Action::ReTrim, true).ok();
    assert!(w.staged.is_some());
    w.select.volume_key = v2.key;
    assert!(!w.dispatch(true, false));
    assert_eq!(w.notice.as_deref(), Some("PLAN_NO_LONGER_VALID"));

    w.select.volume_key = v1.key.clone();
    w.staged = w.current_plan(Action::ReTrim, true).ok();
    let mut reassigned = v1.clone();
    reassigned.letter = "H".into();
    w.snapshot.as_mut().unwrap().volumes[0] = reassigned;
    assert!(!w.dispatch(true, false));
    let s = w.snapshot.as_mut().unwrap();
    s.disks[0].index = 7;
    s.volumes[0].disk_index = Some(7);
    assert_eq!(w.selected_disk().unwrap().index, 7);
    assert_eq!(w.selected_volume().unwrap().key, v1.key);
}

#[test]
fn unavailable_smart_is_distinct_from_critical_and_wear_is_not_health() {
    let d = disk(1, Media::Ssd, "NVMe");
    let v = volume(&d, 'F', 512);
    let absent = unavailable_health("SMART_PROVIDER_UNSUPPORTED");
    assert!(absent.hours.is_none() && absent.temperature_c.is_none() && !absent.critical);
    let critical = Health {
        critical: true,
        ..Health::default()
    };
    assert_eq!(
        plan(
            &d,
            Some(&v),
            Some(true),
            Some(&critical),
            true,
            Action::ReTrim
        ),
        Err(Block::Critical)
    );

    let mut raw = [0; 512];
    raw[5] = 112;
    let health = nvme_health::NvmeHealth {
        physical_identity: String::new(),
        disk_index: d.index,
        model: d.model,
        bus_type: d.bus,
        captured_at: "fixture".into(),
        source: String::new(),
        status: nvme_health::ProbeStatus::Ok,
        status_detail: None,
        smart: Some(nvme_health::parse_smart_log(&raw).unwrap()),
        error_log_status: nvme_health::ProbeStatus::Unsupported,
        error_log_detail: None,
        error_log: None,
        reliability: None,
        ata_smart: None,
        temp_warning_c: None,
        temp_critical_c: None,
    };
    let sample = nvme_reading(&health);
    assert_eq!(sample.used_percent, Some(112));
    assert_eq!(sample.remaining_percent, Some(0));
}

#[test]
fn matches_a_storage_identity_when_ioctl_names_and_access_differ() {
    let d = disk(3, Media::Ssd, "NVMe");
    let mut native = d.physical();
    native.model = format!("NVMe {}", d.model);
    native.size_bytes = 0;
    assert!(d.matches_native_device(&native));
    assert_eq!(
        d.cache_identity(&native.model),
        physical_disk_identity(&native)
    );
    native.size_bytes = d.size * 2;
    assert!(!d.matches_native_device(&native));
    native.size_bytes = d.size;
    native.serial = "different-serial".into();
    assert!(!d.matches_native_device(&native));
}

#[test]
fn accepts_only_structured_real_provider_progress() {
    assert_eq!(only_percent(r#"WD_OPT_PROGRESS {"percent":37}"#), Some(37));
    assert_eq!(
        only_percent(r#"WD_OPT_PROGRESS {"percent":100}"#),
        Some(100)
    );
    assert_eq!(only_percent(r#"WD_OPT_PROGRESS {"percent":101}"#), None);
    assert_eq!(only_percent(r#"WD_OPT_PROGRESS {"percent":-1}"#), None);
    assert_eq!(only_percent("37% of 5 stages (diagnostic text)"), None);
}

fn sample_receipt(s: &Snapshot, action: Action) -> Receipt {
    let v = &s.volumes[0];
    let target = plan(&s.disks[0], Some(v), s.policy("NTFS"), None, true, action).unwrap();
    let before = VolumeState {
        at: "2026-12-06T10:03:00+03:00".into(),
        volume: v.clone(),
        policy: s.policy("NTFS"),
    };
    let after = VolumeState {
        at: "2026-12-06T10:04:10+03:00".into(),
        ..before.clone()
    };
    Receipt {
        id: "fixture-opt-390".into(),
        requested_at: before.at.clone(),
        started_at: Some(before.at.clone()),
        finished_at: after.at.clone(),
        elapsed_ms: 70000,
        cancellation_requested: false,
        target,
        before: Some(before),
        after: Some(after),
        smart_before: None,
        smart_after: None,
        result: Outcome {
            status: Status::Completed,
            code: Some(0),
            detail: "WINDOWS_JOB_COMPLETED".into(),
        },
        provider_detail: vec!["fragmentation fixture: 3 %".into()],
        limits: vec!["Fixture; no actual Windows write".into()],
    }
}

fn sample_snapshot(d: Disk) -> Snapshot {
    Snapshot {
        at: "2026-12-06T10:03:00+03:00".into(),
        volumes: vec![
            volume(&d, 'E', 1024 * 1024),
            volume(&d, 'F', 128 * 1024 * 1024),
        ],
        disks: vec![d],
        trim_policy: BTreeMap::from([("NTFS".into(), true)]),
        settings: Settings {
            schedule_enabled: Some(true),
            schedule_state: Some("Ready".into()),
            schedule_triggers: Some(1),
            schedule_last: Some("2026-12-03T04:18:45+03:00".into()),
            schedule_code: Some(0),
            search: Some(Service {
                state: "Running".into(),
                start: "Auto".into(),
            }),
            sysmain: Some(Service {
                state: "Stopped".into(),
                start: "Disabled".into(),
            }),
            hibernate: Some(false),
            pagefile_auto: Some(true),
            pagefiles: vec!["C:\\pagefile.sys (8192 MiB)".into()],
            restore_points: Some(3),
            ..Settings::default()
        },
        warnings: vec![],
        boot: Some("2026-12-06T07:00:00.0000000Z".into()),
    }
}

#[test]
fn maintenance_receipt_follows_verified_disk_and_volume() {
    let hdd = disk(0, Media::Hdd, "SATA");
    let ssd = disk(1, Media::Ssd, "NVMe");
    let mut setup = sample_snapshot(hdd.clone());
    setup.volumes[0] = volume(&hdd, 'U', 1 << 20);
    let receipt = sample_receipt(&setup, Action::Analyze);
    setup.volumes.push(volume(&ssd, 'C', 1 << 20));
    setup.disks.push(ssd.clone());
    let mut window = Window::default();
    window.accept_inventory(Ok(setup));
    window.history.push(receipt);
    window.choose(&hdd);
    assert_eq!(window.selected_receipt().unwrap().target.letter, "U");
    window.choose(&ssd);
    assert!(
        window.selected_receipt().is_none(),
        "Samsung C: cannot reuse U:'s outcome"
    );
    window.select.choose_disk(&hdd);
    window.select.volume_key = Some(format!("{:064x}", u32::from('F')));
    assert!(
        window.selected_receipt().is_none(),
        "another partition on the same disk cannot reuse the outcome"
    );
}

#[test]
fn receipt_persists_and_is_exported_once_in_same_md_and_zip() {
    use crate::report_package::{SessionIdentity, SessionPackage};
    let root = std::env::temp_dir().join(format!(
        "windiag-optimization-test-{}",
        crate::repair::operation_id()
    ));
    fs::create_dir_all(&root).unwrap();
    let s = sample_snapshot(disk(3, Media::Hdd, "SATA"));
    let r = sample_receipt(&s, Action::Analyze);
    save_receipt(&root, &r).unwrap();
    assert_eq!(history(&root)[0].result.status, Status::Completed);
    let mut package = SessionPackage::new(root, None);
    package.bind_session(SessionIdentity::new(
        "fixture-storage",
        "Example",
        "FIXTUREPC",
    ));
    package.start_markdown("06.12.26-10.03").unwrap();
    for _ in 0..2 {
        package
            .contribute_named("Example", "FIXTUREPC", "06.12.26-10.03", r.files())
            .unwrap();
    }
    let path = package.snapshot_markdown(false, None).unwrap();
    let md = fs::read_to_string(path).unwrap();
    let zip = package.export_zip().unwrap();
    assert!(zip.is_file());
    let payload = crate::report_package::read_zip(&zip).unwrap();
    let matches: Vec<_> = payload
        .iter()
        .filter(|file| file.name.starts_with("Storage_Optimization_"))
        .collect();
    assert_eq!(matches.len(), 1);
    let stored = serde_json::from_slice::<Receipt>(&matches[0].bytes).unwrap();
    assert_eq!(stored.target, r.target);
    assert!(stored.before.is_some() && stored.after.is_some());
    assert_eq!(md.matches("WINDOWS_JOB_COMPLETED").count(), 1, "{md}");
    assert!(md.contains("fragmentation fixture: 3 %") && md.contains("70000"));
    assert!(!md.contains("SYNTHETIC-SERIAL"));
}

#[test]
#[cfg(windows)]
#[ignore = "Native Windows read-only inventory and selected SMART provider"]
fn native_read_only_inventory() {
    let timer = Instant::now();
    let s = inventory().expect("Windows Storage inventory");
    eprintln!(
        "Windows Storage {} ms; disks={} volumes={} mapped={} trim_proven={}",
        timer.elapsed().as_millis(),
        s.disks.len(),
        s.volumes.len(),
        s.volumes.iter().filter(|v| v.disk_key.is_some()).count(),
        s.volumes
            .iter()
            .filter(|v| v.trim.supported == Some(true))
            .count()
    );
    assert!(!s.disks.is_empty());
    assert!(s.volumes.iter().any(|v| v.disk_key.is_some()));
    for d in s.disks.iter().filter(|d| d.can_read_smart()) {
        let sample = read_health(d);
        eprintln!(
            "Windows SMART {} {} status={} temperature={} hours={} health_detail={}",
            d.index,
            d.bus,
            sample.status,
            sample.temperature_c.is_some(),
            sample.hours.is_some(),
            sample.detail.unwrap_or_default()
        );
    }
}

impl Window {
    pub(crate) fn seed_qa(&mut self, stage: &str) {
        let hdd = matches!(stage, "hdd" | "running" | "result");
        let d = if hdd {
            disk(2, Media::Hdd, "SATA")
        } else {
            disk(3, Media::Ssd, "NVMe")
        };
        let mut d = d;
        let mut snapshot = sample_snapshot(d.clone());
        if stage == "hdd" {
            d.model = "TOSHIBA DT02ABA400".into();
            d.size = 4_000_787_030_016;
            snapshot.disks[0] = d.clone();
            snapshot.volumes[0].letter = "U".into();
            snapshot.volumes[0].free = Some(2_697_328_006_758);
            snapshot.volumes[0].size = None;
        }
        self.open = true;
        self.light = stage == "light";
        self.home = std::env::temp_dir().join("windiag-optimization-offscreen");
        self.select.choose_disk(&d);
        self.accept_inventory(Ok(snapshot.clone()));
        self.health.insert(
            d.key.clone().unwrap(),
            Health {
                at: snapshot.at,
                status: "OK".into(),
                source: if hdd {
                    "ATA SMART".into()
                } else {
                    "NVMe SMART".into()
                },
                temperature_c: Some(if stage == "hdd" { 34. } else { 37. }),
                hours: Some(if stage == "hdd" { "37020" } else { "3127" }.into()),
                used_percent: (!hdd).then_some(11),
                remaining_percent: (!hdd).then_some(89),
                errors: if hdd {
                    ["REALLOCATED", "PENDING", "UNCORRECTABLE", "INTERFACE_CRC"]
                        .into_iter()
                        .map(|k| (k.into(), "0".into()))
                        .collect()
                } else {
                    BTreeMap::from([("MEDIA_DATA_INTEGRITY".into(), "0".into())])
                },
                ..Health::default()
            },
        );
        if stage == "main" {
            self.open = false;
            let mut s = self.snapshot.take().unwrap();
            for (index, media, bus) in [
                (0, Media::Hdd, "SATA"),
                (1, Media::Ssd, "SATA"),
                (2, Media::Hdd, "SATA"),
                (4, Media::Ssd, "NVMe"),
            ] {
                let d = disk(index, media, bus);
                let mut volumes = sample_snapshot(d.clone()).volumes;
                volumes.truncate(1);
                for (i, v) in volumes.iter_mut().enumerate() {
                    v.letter = format!("{}", char::from(b"G"[0] + (index as u8) + i as u8));
                }
                s.volumes.extend(volumes);
                s.disks.push(d);
            }
            s.disks.sort_by_key(|d| d.index);
            self.snapshot = Some(s);
        } else if stage == "smart" {
            self.tab = view::Tab::Smart;
            let h = self.health.get_mut(d.key.as_ref().unwrap()).unwrap();
            h.available_spare = Some((100, 10));
            h.critical_warning = Some(0);
            h.nvme_temperature_k = Some(310);
            h.nvme_critical_c = Some(82.0);
            h.nvme_written_units = Some("48359768".into());
            h.written_bytes = Some(48359768 * 512000);
        } else if stage == "maintenance" {
            self.tab = view::Tab::Maintenance;
        } else if stage == "writes" {
            self.tab = view::Tab::Writes;
            self.monitor.seed_qa();
        } else if stage == "history" {
            self.tab = view::Tab::History;
            self.samples.seed_qa(d.key.as_ref().unwrap());
        } else if stage == "access" {
            self.tab = view::Tab::Smart;
            let h = self.health.get_mut(d.key.as_ref().unwrap()).unwrap();
            h.status = "ACCESS_DENIED".into();
            h.detail = Some("Windows error 5".into());
        } else if stage == "plan" {
            self.staged = self.current_plan(Action::ReTrim, true).ok();
        } else if stage == "running" {
            let (_, rx) = mpsc::channel();
            let (_, progress) = mpsc::channel();
            self.active = Some(Active {
                rx,
                progress,
                cancel_path: self.home.join("fixture.cancel"),
                cancel_requested: false,
                started: true,
                verifying: false,
                percent: Some(37),
                since: Instant::now() - Duration::from_secs(18),
                target: self.current_plan(Action::Analyze, true).unwrap(),
            });
        } else if stage == "result" {
            let r = sample_receipt(self.snapshot.as_ref().unwrap(), Action::Analyze);
            self.history.push(r);
        }
    }
}

fn single_nvme_fixture_device() -> PhysicalDiskInfo {
    PhysicalDiskInfo {
        index: 0,
        model: "Netac NVMe SSD 256GB".into(),
        serial: "TEST-NETAC-PD0".into(),
        bus_type: "NVMe".into(),
        size_bytes: 256_060_514_304,
        is_ssd_like: true,
    }
}

fn single_nvme_fixture_health(disk: &PhysicalDiskInfo) -> nvme_health::NvmeHealth {
    let mut page = [0; 512];
    page[1..3].copy_from_slice(&322_u16.to_le_bytes());
    page[3] = 100;
    page[4] = 10;
    page[5] = 5;
    for (offset, count) in [
        (32, 10_000_000_u128),
        (48, 40_000_000),
        (112, 50),
        (128, 15_000),
        (144, 30),
    ] {
        page[offset..offset + 16].copy_from_slice(&count.to_le_bytes());
    }
    nvme_health::NvmeHealth {
        physical_identity: physical_disk_identity(disk),
        disk_index: disk.index,
        model: disk.model.clone(),
        bus_type: disk.bus_type.clone(),
        captured_at: "2026-01-01T12:00:00+00:00".into(),
        source: nvme_health::WINDOWS_API_SOURCE.into(),
        status: nvme_health::ProbeStatus::Ok,
        status_detail: None,
        smart: Some(nvme_health::parse_smart_log(&page).unwrap()),
        error_log_status: nvme_health::ProbeStatus::Ok,
        error_log_detail: None,
        error_log: Some(vec![]),
        reliability: nvme_health::parse_reliability(r#"WSD_REL {"Wear":0,"Temperature":47}"#),
        ata_smart: None,
        temp_warning_c: None,
        temp_critical_c: None,
    }
}

impl Window {
    pub(crate) fn seed_single_nvme_fixture_142(&mut self) {
        let device = single_nvme_fixture_device();
        let mount = crate::storage_topology::VolumeInfo {
            mount_point: r"C:\".into(),
            physical_disk_index: 0,
            writable: true,
            label: "System".into(),
        };
        let mut s = inventory::merge(
            Err("SOURCE:GET_DISK:ACCESS_DENIED".into()),
            std::slice::from_ref(&device),
            &[mount],
        )
        .unwrap();
        s.volumes[0].free = Some(53 << 30);
        self.select.choose_disk(&s.disks[0]);
        self.accept_inventory(Ok(s));
        let disk = self.selected_disk().unwrap();
        self.health.insert(
            disk.key.clone().unwrap(),
            nvme_reading(&single_nvme_fixture_health(&device)),
        );
    }
}

#[test]
fn single_nvme_fixture_provider_failure_still_shows_one_nvme_in_b4_and_b5() {
    let mut window = Window::default();
    window.seed_single_nvme_fixture_142();
    let panel = window.panel(true);
    assert_eq!(panel.rows.len(), 1);
    assert_eq!(panel.rows[0].model, single_nvme_fixture_device().model);
    assert_eq!(
        (
            &*panel.rows[0].volumes,
            &*panel.rows[0].temperature,
            panel.rows[0].status
        ),
        ("C:", "49 °C", "SMART")
    );
    assert!(panel.detail.as_deref().unwrap().contains("GET_DISK"));
    let candidates = window.benchmark_candidates().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        crate::storage_topology::default_candidate_index(&candidates),
        Some(0)
    );
    assert_eq!(
        crate::storage_topology::drive_letter_text(&candidates[0]),
        "C:"
    );
    assert!(candidates[0].volume.as_ref().unwrap().writable);
    assert!(
        !window.selected_disk().unwrap().direct,
        "do not authorize TRIM from fallback"
    );
    let h = window.health.values().next().unwrap();
    assert_eq!(
        (h.used_percent, h.remaining_percent, h.windows_wear_reported),
        (Some(5), Some(95), Some(0.))
    );
    assert_eq!(
        (h.read_bytes, h.written_bytes),
        (Some(5_120_000_000_000), Some(20_480_000_000_000))
    );
    assert_eq!(
        (
            h.hours.as_deref(),
            h.power_cycles.as_deref(),
            h.unsafe_shutdowns.as_deref()
        ),
        (Some("15000"), Some("50"), Some("30"))
    );
    assert_eq!(
        nvme_health::wear_disagreement(&single_nvme_fixture_health(&single_nvme_fixture_device())),
        Some((0., 5))
    );
    let export = window.inventory_evidence();
    let text = String::from_utf8(export.bytes).unwrap();
    assert!(text.contains("Netac NVMe SSD 256GB") && text.contains("NATIVE_SINGLE_EXTENT"));
    assert!(!text.contains("TEST-NETAC-PD0"));
}

#[test]
fn inventory_accepts_singleton_null_empty_and_reports_invalid_json() {
    let with_one = serde_json::json!({
        "at": "2026-12-07", "disks": disk(0, Media::Ssd, "NVMe"), "volumes": null,
        "trim_policy": {}, "settings": {}, "warnings": []
    });
    let mut with_one = with_one;
    with_one["disks"]["serial"] = serde_json::json!("test-one-device");
    let payload = format!("WD_OPT_INVENTORY {with_one}");
    let parsed = inventory::parse(&payload).unwrap();
    assert_eq!(parsed.disks[0].index, 0);
    assert!(parsed.volumes.is_empty());
    for input in [serde_json::Value::Null, serde_json::json!([])] {
        with_one["disks"] = input;
        assert!(
            inventory::parse(&format!("WD_OPT_INVENTORY {with_one}"))
                .unwrap()
                .disks
                .is_empty()
        );
    }
    assert!(
        inventory::parse("WD_OPT_INVENTORY {")
            .unwrap_err()
            .contains("FORMAT_INVALID")
    );
}

#[test]
fn all_media_remain_visible_with_absent_smart_or_mount() {
    let mut window = Window::default();
    let groups = [
        (Media::Hdd, "SATA"),
        (Media::Ssd, "SATA"),
        (Media::Ssd, "NVMe"),
        (Media::Ssd, "NVMe"),
        (Media::Ssd, "USB"),
        (Media::Unknown, "RAID"),
    ];
    for count in 1..=groups.len() {
        let mut disks = groups
            .iter()
            .take(count)
            .enumerate()
            .map(|(i, (media, bus))| {
                let mut d = disk(i as u32, *media, bus);
                d.serial = format!("TEST-{i}");
                d
            })
            .collect::<Vec<_>>();
        if count > 3 {
            disks[3].model = disks[2].model.clone();
        }
        let volumes = if count >= 2 {
            vec![
                volume(&disks[1], 'D', 1 << 20),
                volume(&disks[1], 'F', 2 << 20),
            ]
        } else {
            vec![]
        };
        window.accept_inventory(Ok(Snapshot {
            disks,
            volumes,
            ..Snapshot::default()
        }));
        assert_eq!(window.panel(false).rows.len(), count);
        let candidates = window.benchmark_candidates().unwrap();
        assert_eq!(
            candidates.len(),
            groups[..count]
                .iter()
                .filter(|(m, _)| *m == Media::Ssd)
                .count()
        );
        if count >= 3 {
            assert!(
                candidates
                    .iter()
                    .any(|c| c.disk.index == 2 && c.volume.is_none())
            );
        }
    }
}

#[test]
fn inventory_timeout_and_replacement_never_authorize_stale_volume() {
    let mut window = Window::default();
    let (_send, rx) = mpsc::channel();
    window.inventory_rx = Some(rx);
    window.inventory_started = Some(Instant::now() - Duration::from_secs(46));
    assert!(window.pump().is_none());
    assert_eq!(window.inventory_error.as_deref(), Some("INVENTORY_TIMEOUT"));
    assert!(!window.panel(true).loading);
    let device = single_nvme_fixture_device();
    let mut previous = disk(0, Media::Ssd, "NVMe");
    previous.size = device.size_bytes;
    let v = volume(&previous, 'C', 1 << 20);
    let s = inventory::merge(
        Ok(Snapshot {
            disks: vec![previous],
            volumes: vec![v],
            ..Snapshot::default()
        }),
        &[device],
        &[],
    )
    .unwrap();
    assert!(s.warnings.contains(&"DISK_0:IDENTITY_CONFLICT".into()));
    window.accept_inventory(Ok(s));
    assert!(
        !window.benchmark_candidates().unwrap()[0]
            .volume
            .as_ref()
            .unwrap()
            .writable
    );
    assert!(window.inventory_error.is_none());
}

#[test]
#[ignore = "Native read-only Windows storage smoke; no benchmark or optimization"]
fn native_inventory_142_read_only() {
    let now = Instant::now();
    let snapshot = inventory().expect("native Windows inventory");
    let disks = snapshot.disks.len();
    let volumes = snapshot.volumes.len();
    assert!(
        disks > 0,
        "this Windows host is expected to expose at least the system drive"
    );
    let mut window = Window::default();
    window.accept_inventory(Ok(snapshot));
    let candidates = window.benchmark_candidates().unwrap();
    println!(
        "STORAGE_NATIVE disks={disks} volumes={volumes} SSD={} eligible={} ms={}",
        candidates.len(),
        candidates
            .iter()
            .filter(|c| c.volume.as_ref().is_some_and(|v| v.writable))
            .count(),
        now.elapsed().as_millis()
    );
}
