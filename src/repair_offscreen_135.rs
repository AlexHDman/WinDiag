fn seed_repair_135(app: &mut WinStateDiagApp, scene: &str, evidence: &Path) {
    use crate::repair_center::{DismSource, DismSourceKind};
    use serde_json::json;
    let ru = app.language == Language::Ru;
    let tr = |a, b| repair_extra_text(ru, a, b);
    let center = &mut app.repair_center;
    let fixture_record = |payload: serde_json::Value| CenterRecord {
        directory: evidence.to_path_buf(),
        raw: format!("WSD_REPAIR_CENTER {payload}"),
        error: None,
    };
    app.os_label = "Windows 11 Pro".into();
    app.computer_name = "EXPC-FIXTURE".into();
    let data = json!({"SystemDrive":"C:","Volumes":[
        {"Drive":"C:","Label":"Windows","FileSystem":"NTFS","VolumeSerialNumber":"SYSTEM","BusType":"NVMe",
            "PhysicalModel":"NVMe · Fixture SSD","Size":"536870912000","Free":"200000000000","DirtyBit":"False","BitLocker":"On"},
        {"Drive":"D:","Label":tr("Данные","Data"),"FileSystem":"NTFS","VolumeSerialNumber":"DATA","MediaType":"HDD",
            "PhysicalModel":"SATA · Fixture HDD","Size":"2147483648000","Free":"1500000000000","DirtyBit":"False"},
        {"Drive":"E:","Label":"INSTALL","FileSystem":"NTFS","VolumeSerialNumber":"INSTALL","MediaType":"SSD",
            "Size":"268435456000","Free":"169789658000"},
        {"Drive":"U:","Label":"BACKUP","FileSystem":"NTFS","VolumeSerialNumber":"BACKUP","DriveType":2,"BusType":"USB",
            "Size":"536870912000","Free":"300000000000"}
    ]});
    center.volume_inventory = deep_checks::json::parse(&data.to_string());
    if let Some(volume) = center.volumes().into_iter().find(|v| v.drive == "E:") {
        center.select_volume(&volume);
    }
    center.tool = Some(match scene {
        "measured-135-c1-dism" | "measured-135-dism-operations" => DeepCheck::Dism,
        "measured-135-c1-sfc" => DeepCheck::Sfc,
        _ => DeepCheck::Chkdsk,
    });
    if scene == "measured-135-c1-chkdsk" {
        let root = json!({"SystemDrive":"C:","Volumes":[data["Volumes"][0].clone()]});
        center.volume_inventory = deep_checks::json::parse(&root.to_string());
        if let Some(volume) = center.volumes().into_iter().next() {
            center.select_volume(&volume);
        }
    }
    if matches!(
        scene,
        "measured-135-dism-operations"
            | "measured-135-dism-iso"
            | "measured-135-dism-auto-index"
            | "measured-135-dism-compat"
            | "measured-135-dism-mismatch"
            | "measured-135-dism-log"
    ) {
        center.detail = Some(RepairDetail::Windows(DeepCheck::Dism));
        if scene != "measured-135-dism-operations" && scene != "measured-135-dism-log" {
            center.settings.dism_mode = DismMode::Restore;
            center.settings.automatic = false;
            center.settings.source = DismSource {
                kind: DismSourceKind::Iso,
                path: "E:\\ISO\\Windows 11.iso".into(),
                candidate: None,
                index: None,
            };
            if scene != "measured-135-dism-iso" {
                let compatible = scene != "measured-135-dism-mismatch";
                let architecture = if compatible { "x64" } else { "arm64" };
                let img = json!({"Candidate":"sources/install.wim","Index":4,"Edition":"Professional","Version":"10.0.26100.5518","Architecture":architecture,
                    "Languages":["ru-RU","en-US"],"Status":if compatible { "COMPATIBLE" } else { "INCOMPATIBLE" },
                    "Comparison":[{"Parameter":"Edition","Current":"Professional","Source":"Professional","Status":"MATCH"},
                                  {"Parameter":"Architecture","Current":"x64","Source":architecture,"Status": if compatible { "MATCH" } else { "MISMATCH" }},
                                  {"Parameter":"Version","Current":"10.0.26100.5518","Source":"10.0.26100.5518","Status":"MATCH"}]});
                let selected = compatible.then(|| img.clone());
                center.card_results.push((CenterOp::DismSourceProbe(center.settings.source.clone()),fixture_record(json!({
                    "Status":if compatible { "SOURCE_READY" } else { "SOURCE_UNVERIFIED" },
                    "Source":{"Reason":if compatible { "METADATA_MATCH" } else { "NO_COMPATIBLE_INDEX" },
                              "Candidates":[{"Path":"sources/install.wim","Kind":"WIM","Status":"OBSERVED"}],"Selected":selected,"Images":[img]}
                }))));
            }
        }
    }
    if scene == "measured-135-dism-log" {
        let output = format!(
            "11:10:21 · ScanHealth · {}\n11:10:33 · DISM 37.5 %\n",
            tr(
                "Начата проверка хранилища компонентов",
                "Component store scan started"
            )
        );
        std::fs::write(evidence.join("dism-stdout.log"), &output).unwrap();
        center.log = Some((evidence.to_path_buf(), output));
        center.active_op = Some(CenterOp::CheckSystem(DeepCheck::Dism));
        center.active_title = "DISM · ScanHealth".into();
        center.active_directory = Some(evidence.to_path_buf());
        center.started = Some(Instant::now());
        *center.progress.lock().unwrap() = crate::repair_center::OperationProgress {
            phase: "TOOL".into(),
            percent: Some(37.5),
            ..Default::default()
        };
    }
    match scene {
        "measured-135-sfc-settings" => center.detail = Some(RepairDetail::Windows(DeepCheck::Sfc)),
        "measured-135-chkdsk-settings" => {
            center.detail = Some(RepairDetail::Windows(DeepCheck::Chkdsk))
        }
        "measured-135-update-confirm" | "measured-135-modal" => {
            center.plan = Some(crate::repair_center::Plan {
                operation: CenterOp::UpdateDeepCleanup,
                snapshot: String::new(),
                identity: "EXPC-FIXTURE".into(),
                created: Instant::now(),
            });
        }
        "measured-135-stabilization-blocked" => {
            center.detail = Some(RepairDetail::Stabilization);
            center.card_results.push((CenterOp::StabilizationCheck,fixture_record(json!({
                "Status":"STABILIZATION_BLOCKED",
                "Readiness":{"Ready":false,"Reason":"PENDING_REBOOT","WindowsUpdateRebootPending":true,"PendingRenameItems":4},
                "NativeStarted":false,"Checks":{}
            }))));
        }
        "measured-135-stabilization" | "measured-135-resetbase" => {
            center.detail = Some(RepairDetail::Stabilization);
            center.card_results.push((CenterOp::StabilizationCheck,fixture_record(json!({
                "Status":"STABILIZATION_READY","Detail":tr("Проверки DISM и SFC завершены","DISM and SFC checks completed"),
                "Readiness":{"PendingReboot":false,"Administrator":true},"Checks":{"Dism":"CLEAN","Sfc":"CLEAN"}
            }))));
            if scene.ends_with("resetbase") {
                center.detail = None;
                center.settings.stabilization_reset = true;
                center.settings.stabilization_backup = true;
                center.plan = Some(crate::repair_center::Plan {
                    operation: CenterOp::ComponentResetBase,
                    snapshot: String::new(),
                    identity: "EXPC-FIXTURE".into(),
                    created: Instant::now(),
                });
                center.confirm_irreversible = true;
            }
        }
        "measured-135-thumbnails" => {
            center.detail = Some(RepairDetail::Thumbnails);
            center.analyzed=deep_checks::json::parse(&json!({"CacheFiles":[
                {"Path":"C:\\Fixture\\thumbcache_256.db","Bytes":"1048576","Allocated":"1064960","Hash":"SYNTHETIC","Identity":"A"},
                {"Path":"C:\\Fixture\\thumbcache_48.db","Bytes":"24","Allocated":"24","HeaderOnly":true,"Hash":"SYNTHETIC","Identity":"B"},
                {"Path":"C:\\Fixture\\thumbcache_768.db","Bytes":"524288","Allocated":"524288","Hash":"SYNTHETIC","Identity":"C"}
            ]}).to_string());
        }
        "measured-135-winsxs" => {
            center.detail = Some(RepairDetail::ComponentStore);
            center.card_results.push((CenterOp::ComponentAnalysis,fixture_record(json!({
                "Status":"COMPONENT_ANALYZED","Execution":{"ExitCode":0,"Output":"Component store actual size: 7.34 GB\nShared with Windows: 6.79 GB\nBackups and Disabled Features: 0.55 GB\nComponent Store Cleanup Recommended: No"}
            }))));
        }
        "measured-135-windows-old" => {
            center.detail = Some(RepairDetail::PreviousWindows);
            center.card_results.push((CenterOp::PreviousAnalysis,fixture_record(json!({
                "Status":"PREVIOUS_ANALYZED","Previous":{"Path":"C:\\Windows.old","Bytes":"3233857536","Status":"OBSERVED"}
            }))));
        }
        "measured-135-programs" | "measured-135-programs-options" => {
            center.detail = None;
            let apps=(1..=14).map(|i|json!({"Name":format!("EXPC Fixture Product {i:02}"),"Version":"1.0","Publisher":"Fixture publisher",
                "ProductCode":format!("{{00000000-0000-0000-0000-{i:012}}}"),"WindowsInstaller":true})).collect::<Vec<_>>();
            center.analyzed = deep_checks::json::parse(&json!({"Programs":apps}).to_string());
        }
        "measured-135-c6-running" => {
            center.active_op = Some(CenterOp::CheckVolume("E:".into()));
            center.active_volume_serial = "INSTALL".into();
            center.active_title = "CHKDSK · E: · INSTALL · NTFS".into();
            center.started = Some(Instant::now());
            center.active_directory = Some(evidence.to_path_buf());
            *center.progress.lock().unwrap() = crate::repair_center::OperationProgress {
                phase: "TOOL".into(),
                percent: Some(42.),
            ..Default::default()
            };
        }
        "measured-135-c6-clean"
        | "measured-135-c6-warning"
        | "measured-135-c6-failed"
        | "measured-135-history" => {
            let status = match scene {
                "measured-135-c6-warning" => "PROBLEMS_FOUND",
                "measured-135-c6-failed" => "FAILED",
                _ => "DISK_CLEAN",
            };
            let item = fixture_record(
                json!({"Status":status,"Execution":{"ExitCode":if status=="FAILED"{1}else{0},
                "Output":tr("Тестовый вывод CHKDSK","Fixture CHKDSK output")}}),
            );
            center.active_title = "CHKDSK · U: · BACKUP · NTFS".into();
            center.message = format!("{} · OFFSCREEN FIXTURE", center_status(status, ru));
            center.completion =
                Some(center.completion_from_center(&CenterOp::CheckVolume("U:".into()), &item, ru));
            center.history.push(item.clone());
            center
                .history_titles
                .push(format!("04.12.2026 11:10 · CHKDSK · U: · {status}"));
            center.history_open = scene.ends_with("history");
        }
        _ => {}
    }
}
