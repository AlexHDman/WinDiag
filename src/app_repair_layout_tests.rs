//! Fixture input into the production page. Never launches a Windows operation.
use super::*;
use egui::{Event, Modifiers, PointerButton};

fn captured(
    app: &mut WinStateDiagApp,
    ctx: &egui::Context,
    time: &mut f64,
    events: Vec<Event>,
) -> CenterJson {
    *time += 0.2;
    let mut output = ctx.run_ui(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1024., 820.),
            )),
            time: Some(*time),
            events,
            ..Default::default()
        },
        |_| app.repair_center_page(ctx),
    );
    output.textures_delta.clear();
    deep_checks::json::parse(&rl::trace_json(ctx, "{}", [1024, 820])).unwrap()
}

fn bounds(frame: &CenterJson, node: &str) -> [f32; 4] {
    let CenterJson::Arr(parts) = frame
        .get("nodes")
        .unwrap()
        .get(node)
        .unwrap()
        .get("client_rect_px")
        .unwrap()
    else {
        panic!("Invalid rectangle for {node}");
    };
    std::array::from_fn(|i| match parts[i] {
        CenterJson::Num(n) => n as f32,
        _ => panic!("Invalid coordinate"),
    })
}

fn click_node(app: &mut WinStateDiagApp, ctx: &egui::Context, time: &mut f64, rect: [f32; 4]) {
    use egui::{Pos2, pos2};
    let at: Pos2 = pos2((rect[0] + rect[2]) * 0.5, (rect[1] + rect[3]) * 0.5);
    captured(app, ctx, time, vec![Event::PointerMoved(at)]);
    for pressed in [true, false] {
        captured(
            app,
            ctx,
            time,
            vec![Event::PointerButton {
                pos: at,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            }],
        );
    }
}

#[test]
fn compact_body_scroll_leaves_dock_stop_fixed_and_cancellation_pending_until_result() {
    let mut app = WinStateDiagApp {
        page: Page::Repair,
        ..Default::default()
    };
    let (tx, rx) = std::sync::mpsc::channel();
    app.repair_center.rx = Some(rx);
    app.repair_center.active_op = Some(CenterOp::CheckVolume("F:".into()));
    app.repair_center.target = "F:".into();
    *app.repair_center.progress.lock().unwrap() = crate::repair_center::OperationProgress {
        phase: "TOOL".into(),
        percent: Some(42.),
        ..Default::default()
    };
    let ctx = egui::Context::default();
    fonts::install(&ctx);
    ctx.all_styles_mut(|style| style.animation_time = 0.);
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("repair-trace-enabled"), true));
    let mut clock = 0.;
    captured(&mut app, &ctx, &mut clock, vec![]);
    let start = captured(&mut app, &ctx, &mut clock, vec![]);
    let scroll = Event::MouseWheel {
        unit: egui::MouseWheelUnit::Point,
        phase: egui::TouchPhase::Move,
        delta: egui::vec2(0., -740.),
        modifiers: Modifiers::NONE,
    };
    captured(
        &mut app,
        &ctx,
        &mut clock,
        vec![Event::PointerMoved(egui::pos2(789., 419.)), scroll],
    );
    let scrolled = captured(&mut app, &ctx, &mut clock, vec![]);
    assert!(bounds(&scrolled, "c8")[1] < bounds(&start, "c8")[1]);
    assert_eq!(bounds(&start, "c6"), bounds(&scrolled, "c6"));
    let stop = bounds(&scrolled, "c6.stop");
    assert_eq!(bounds(&start, "c6.stop"), stop);

    app.repair_center.mutating = true;
    click_node(&mut app, &ctx, &mut clock, stop);
    assert!(!app.repair_center.cancel.load(Ordering::SeqCst));
    app.repair_center.mutating = false;
    click_node(&mut app, &ctx, &mut clock, stop);
    assert!(app.repair_center.cancel.load(Ordering::SeqCst));
    assert!(app.repair_dock(true).stopping);
    assert_eq!(
        app.repair_center.active_op,
        Some(CenterOp::CheckVolume("F:".into()))
    );
    tx.send(CenterRecord {
        directory: PathBuf::new(),
        raw: r#"WSD_REPAIR_CENTER {"Status":"CANCELLED","Detail":"fixture stop acknowledged"}"#
            .into(),
        error: None,
    })
    .unwrap();
    app.poll_repair_center();
    assert!(!app.repair_dock(true).stopping);
    assert!(
        app.repair_center.history[0]
            .raw
            .contains("fixture stop acknowledged")
    );
    let idle = captured(&mut app, &ctx, &mut clock, vec![]);
    click_node(&mut app, &ctx, &mut clock, bounds(&idle, "c6.history"));
    assert!(app.repair_center.history_open);
}

#[test]
fn selected_volume_follows_unique_serial_and_snapshot_preserves_identity() {
    let mut state = RepairCenterState {
        volume: "E:".into(),
        volume_serial: "ORIGINAL".into(),
        ..Default::default()
    };
    state.volume_inventory = deep_checks::json::parse(
        r#"{"SystemDrive":"C:","Volumes":[{"Drive":"C:","FileSystem":"NTFS","VolumeSerialNumber":"SYS"},{"Drive":"E:","FileSystem":"NTFS","VolumeSerialNumber":"REPLACED"},{"Drive":"G:","FileSystem":"NTFS","VolumeSerialNumber":"ORIGINAL"}]}"#,
    );
    let valid = state.volumes();
    state.reconcile_volumes(&valid);
    assert_eq!(state.volume, "G:");
    let snapshot = state.snapshot_for(&CenterOp::CheckVolume("G:".into()));
    let value = deep_checks::json::parse(&snapshot).unwrap();
    assert!(
        crate::repair_center::rows(&value, "Volumes")
            .iter()
            .any(|v| crate::repair_center::field(v, "Drive") == "G:"
                && crate::repair_center::field(v, "VolumeSerialNumber") == "ORIGINAL")
    );
    state.reconcile_volumes(&valid[..1]);
    assert!(state.volume.is_empty() && state.volume_selection_lost);
    state.reconcile_volumes(&valid);
    assert!(state.volume.is_empty());
    state.select_volume(&valid[0]);
    assert_eq!(state.volume, "C:");
    assert_eq!(state.volume_serial, "SYS");
    assert!(!state.volume_selection_lost);
}

fn layout_for_volumes(count: usize) -> CenterJson {
    use serde_json::{json, to_string};
    let labels = ["Windows", "Данные", "INSTALL", "Архив", "Backup", "USB"];
    let slots: Vec<_> = (0..count)
        .map(|i| {
            json!({"Drive":format!("{}:",(b'C'+i as u8) as char),"Label":labels[i],
        "FileSystem":if i==5 {"exFAT"} else {"NTFS"},"VolumeSerialNumber":format!("VOL-{i}"),
        "DriveType": if i==5 {2} else {3},"BusType":match i {0=>"NVMe",5=>"USB",_=>"SATA"},
        "MediaType":match i {0|1=>"SSD",_=>"HDD"}})
        })
        .collect();
    let mut app = WinStateDiagApp {
        page: Page::Repair,
        ..Default::default()
    };
    app.repair_center.volume_inventory =
        deep_checks::json::parse(&to_string(&json!({"SystemDrive":"C:","Volumes":slots})).unwrap());
    app.repair_center.tool = Some(DeepCheck::Chkdsk);
    let ctx = egui::Context::default();
    fonts::install(&ctx);
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("repair-trace-enabled"), true));
    for _ in 0..3 {
        let mut frame = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1378., 1228.),
                )),
                ..Default::default()
            },
            |_| {
                app.repair_center_page(&ctx);
            },
        );
        frame.textures_delta.clear();
    }
    assert_eq!(app.repair_center.volume, "C:");
    deep_checks::json::parse(&rl::trace_json(&ctx, "{}", [1378, 1228])).unwrap()
}

#[test]
fn c1_uses_four_equal_tiles_above_one_to_six_volumes() {
    for count in [1, 2, 3, 4, 6] {
        let tree = layout_for_volumes(count);
        let dism = bounds(&tree, "c1.dism");
        let sfc = bounds(&tree, "c1.sfc");
        let chk = bounds(&tree, "c1.chkdsk");
        let run = bounds(&tree, "c1.run");
        let c1 = bounds(&tree, "c1");
        let c8 = bounds(&tree, "c8");
        assert!(c1[2] < c8[0]);
        assert_eq!((dism[0], dism[2]), (chk[0], chk[2]));
        assert_eq!((sfc[0], sfc[2]), (run[0], run[2]));
        assert_eq!(dism[1], sfc[1]);
        assert_eq!(chk[1], run[1]);
        for tool in ["dism", "sfc", "chkdsk"] {
            let main = bounds(&tree, &format!("c1.{tool}.select"));
            let settings = bounds(&tree, &format!("c1.{tool}.options"));
            assert!(main[2] < settings[0]);
        }
        for n in 0..count {
            let rect = bounds(&tree, &format!("c1.vol{n}"));
            assert_eq!(rect[0], if n % 2 == 0 { dism[0] } else { sfc[0] });
            assert!(rect[1] > run[3]);
        }
        let c6 = bounds(&tree, "c6");
        assert!(run[3] < c6[1]);
    }
}

#[test]
fn poster_work_area_fit_and_original_pixels_are_independent() {
    for scale in [1., 1.25, 1.5] {
        for area in [
            crate::window_placement::Area {
                left: 0,
                top: 0,
                width: 1366,
                height: 728,
            },
            crate::window_placement::Area {
                left: -1920,
                top: 44,
                width: 1920,
                height: 1036,
            },
            crate::window_placement::Area {
                left: 1920,
                top: -1080,
                width: 2496,
                height: 1440,
            },
        ] {
            let p = poster_placement(Some(area), scale, egui::vec2(1., 1.));
            let start = p.position.unwrap() * scale;
            let end = start + p.size * scale;
            assert!(start.x >= area.left as f32 && start.y >= area.top as f32);
            assert!(
                end.x <= (area.left + area.width) as f32
                    && end.y <= (area.top + area.height) as f32
            );
            let native = egui::vec2(1600., 3820.) / scale;
            let available = p.size - egui::vec2(28., 90.);
            let fit = native * PosterZoom::Fit.ratio(native, available);
            assert!(fit.x <= available.x + 0.01 && fit.y <= available.y + 0.01);
            assert!((fit.x / fit.y - native.x / native.y).abs() < 0.001);
            assert_eq!(
                native * PosterZoom::Pixels(1.).ratio(native, available),
                native
            );
        }
    }
}

#[test]
fn terminal_result_survives_navigation_inventory_and_closing_the_log() {
    let mut app = WinStateDiagApp {
        page: Page::Repair,
        ..Default::default()
    };
    app.repair_center.active_title = "CHKDSK · U: · BACKUP · NTFS".into();
    app.repair_center.started = Some(Instant::now());
    app.accept_center_result(
        Some(CenterOp::CheckVolume("U:".into())),
        CenterRecord {
            directory: PathBuf::new(),
            raw: r#"WSD_REPAIR_CENTER {"Status":"DISK_CLEAN"}"#.into(),
            error: None,
        },
    );
    for page in [Page::Diagnostics, Page::Hardware, Page::Repair] {
        app.page = page;
        let result = app.repair_center.completion.as_ref().unwrap();
        assert_eq!(result.title, "CHKDSK · U: · BACKUP · NTFS");
        assert_eq!(
            TerminalTone::from_status(&result.status),
            TerminalTone::Verified
        );
    }
    app.repair_center.log = Some((PathBuf::new(), String::from("verified fixture")));
    app.repair_center.log = None;
    app.accept_center_result(
        Some(CenterOp::VolumeInventory),
        CenterRecord {
            directory: PathBuf::new(),
            raw: r#"WSD_REPAIR_CENTER {"Status":"VOLUMES_READY","SystemDrive":"C:","Volumes":[]}"#
                .into(),
            error: None,
        },
    );
    assert_eq!(
        app.repair_center.completion.as_ref().unwrap().status,
        "DISK_CLEAN"
    );
    assert_eq!(
        TerminalTone::from_status("SYSTEM_UNKNOWN"),
        TerminalTone::Notice
    );
    assert_eq!(
        TerminalTone::from_status("COMPLETED_UNVERIFIED"),
        TerminalTone::Notice
    );
}

#[test]
fn source_requires_proven_index_and_keeps_distinct_architectures_and_paths() {
    let source = DismSource {
        kind: DismSourceKind::Iso,
        path: r"D:\Images\Windows 11.iso".into(),
        candidate: None,
        index: None,
    };
    let mut settings = CenterSettings {
        automatic: false,
        source,
        ..Default::default()
    };
    let value = deep_checks::json::parse(
        r#"{
       "Selected":null,
       "Images":[
          {"Index":1,"Candidate":"sources/install.wim","Status":"COMPATIBLE"},
          {"Index":2,"Candidate":"sources/install.wim","Status":"INCOMPATIBLE"},
          {"Index":1,"Candidate":"sources/install.esd","Status":"COMPATIBLE"}
       ]
    }"#,
    )
    .unwrap();
    assert!(verified_source_index(&settings, Some(&value)).is_none());
    settings.source.index = Some(1);
    assert!(verified_source_index(&settings, Some(&value)).is_none());
    settings.source.candidate = Some("sources/install.esd".into());
    let source = verified_source_index(&settings, Some(&value)).unwrap();
    assert_eq!(source.index, Some(1));
    assert_eq!(source.candidate.as_deref(), Some("sources/install.esd"));
    settings.source.candidate = Some("sources/install.wim".into());
    settings.source.index = Some(2);
    let image = inspected_source_image(&settings, &value).unwrap();
    assert_eq!(crate::repair_center::field(image, "Status"), "INCOMPATIBLE");
    assert!(verified_source_index(&settings, Some(&value)).is_none());
    assert_eq!(dism_source_status("MISMATCH", true), "Различается");
    assert_eq!(dism_source_status("MISMATCH", false), "Differs");
    assert!(verified_source_index(&settings, None).is_none());
}

#[test]
fn repair_escape_returns_to_parent_and_never_authorizes() {
    let ctx = egui::Context::default();
    fonts::install(&ctx);
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("repair-trace-enabled"), true));
    let mut app = WinStateDiagApp {
        page: Page::Repair,
        ..Default::default()
    };
    let mut time = 0.;
    let esc = || Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    };
    for detail in [
        RepairDetail::Stabilization,
        RepairDetail::Thumbnails,
        RepairDetail::Update,
        RepairDetail::Windows(DeepCheck::Chkdsk),
        RepairDetail::Windows(DeepCheck::Dism),
        RepairDetail::Windows(DeepCheck::Sfc),
        RepairDetail::PreviousWindows,
    ] {
        for _ in 0..16 {
            app.repair_center.detail = Some(detail);
            captured(&mut app, &ctx, &mut time, vec![]);
            app.stage_center_plan(CenterOp::UpdateDeepCleanup);
            captured(&mut app, &ctx, &mut time, vec![]);
            captured(&mut app, &ctx, &mut time, vec![esc()]);
            assert!(
                app.repair_center.plan.is_none()
                    && app.repair_center.active_op.is_none()
                    && !app.repair_center.confirmed
            );
            assert!(app.repair_center.detail == Some(detail));
            captured(&mut app, &ctx, &mut time, vec![esc()]);
            assert!(app.repair_center.detail.is_none());
        }
    }
}

#[test]
fn window_close_request_rejects_nested_repair_without_exiting() {
    let ctx = egui::Context::default();
    fonts::install(&ctx);
    let mut app = WinStateDiagApp {
        page: Page::Repair,
        ..Default::default()
    };
    for _ in 0..12 {
        app.repair_center.detail = Some(RepairDetail::Stabilization);
        let mut input = egui::RawInput::default();
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .events
            .push(egui::ViewportEvent::Close);
        let mut frame = ctx.run_ui(input, |_| {
            assert!(!app.advance_exit(&ctx));
        });
        frame.textures_delta.clear();
        assert!(
            frame.viewport_output[&egui::ViewportId::ROOT]
                .commands
                .iter()
                .any(|cmd| matches!(cmd, egui::ViewportCommand::CancelClose))
        );
        assert!(
            app.repair_center.detail.is_none()
                && app.exit_request.is_none()
                && !app.repair_center.confirmed
        );
    }
}
