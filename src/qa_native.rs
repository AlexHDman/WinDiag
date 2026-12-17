//! Test events run only in a disposable development renderer, never as OS input.
//! There is deliberately no command dispatcher or accept action.
use super::*;
use std::io::Write;
const RUN: &str = r"C:\WinDiagQA\cycles.enable";
const RESULT: &str = r"C:\WinDiagQA\cycles.txt";
pub(crate) fn before_frame(
    app: &mut WinStateDiagApp,
    ctx: &egui::Context,
    input: &mut egui::RawInput,
) {
    static MEMORY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *MEMORY.get_or_init(|| std::path::Path::new(r"C:\WinDiagQA\memory.enable").is_file()) {
        let id = egui::Id::new("qa-memory-sample");
        let now = std::time::Instant::now();
        if ctx
            .data(|d| d.get_temp::<std::time::Instant>(id))
            .is_none_or(|last| last.elapsed().as_secs() >= 10)
        {
            ctx.data_mut(|d| d.insert_temp(id, now));
            let (frames, bytes) = app.powerlab.retained();
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(r"C:\WinDiagQA\memory.csv")
            {
                let _ = writeln!(
                    f,
                    "{},{frames},{bytes},{},{}",
                    std::process::id(),
                    app.journal.entries.len(),
                    app.journal
                        .entries
                        .iter()
                        .map(|e| e.message.capacity())
                        .sum::<usize>()
                );
            }
        }
    }
    static WORKSPACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *WORKSPACE.get_or_init(|| std::path::Path::new(r"C:\WinDiagQA\placement.enable").is_file()) {
        let id = egui::Id::new("qa-placement");
        let n = ctx.data(|d| d.get_temp::<usize>(id).unwrap_or_default());
        if n == 0 {
            app.apply(Action::SetPage(Page::Hardware));
        }
        if n == 1 {
            app.drive_optimizer.open(&app.language_pref_dir);
        }
        if n > 5 && app.drive_optimizer.qa_workspace() {
            return;
        }
        ctx.data_mut(|d| d.insert_temp(id, n + 1));
        ctx.request_repaint_after(std::time::Duration::from_millis(150));
        return;
    }
    static STORAGE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *STORAGE.get_or_init(|| std::path::Path::new(r"C:\WinDiagQA\storage.enable").is_file()) {
        let id = egui::Id::new("qa-storage-cycles");
        let n = ctx.data(|d| d.get_temp::<usize>(id).unwrap_or_default());
        if n >= 308 || app.exit_request.is_some() {
            return;
        }
        if n == 0 {
            app.apply(Action::SetPage(Page::Hardware));
        }
        if n >= 8 {
            let cycle = (n - 8) / 10;
            let step = (n - 8) % 10;
            if step == 0 {
                app.drive_optimizer.open(&app.language_pref_dir);
                app.drive_optimizer.qa_smart();
            }
            if step == 6 || step == 7 {
                input.events.push(egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: step == 6,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                });
            }
            if matches!(step, 4 | 9)
                && let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(r"C:\WinDiagQA\storage.txt")
            {
                let _ = writeln!(
                    f,
                    "{} cycle={} step={} open={} disks={}",
                    if (step == 4) == app.drive_optimizer.open {
                        "OK"
                    } else {
                        "FAIL"
                    },
                    cycle + 1,
                    step,
                    app.drive_optimizer.open,
                    app.drive_optimizer.panel(true).rows.len()
                );
            }
        }
        ctx.data_mut(|d| d.insert_temp(id, n + 1));
        ctx.request_repaint_after(std::time::Duration::from_millis(50));
        return;
    }
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    static DIAGNOSTICS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *DIAGNOSTICS.get_or_init(|| std::path::Path::new(r"C:\WinDiagQA\diagnose.enable").is_file())
    {
        diagnostic_ui(app, ctx, input);
        return;
    }
    if !*ENABLED.get_or_init(|| std::path::Path::new(RUN).is_file()) {
        return;
    }
    let id = egui::Id::new("qa-lifecycle");
    let frame = ctx.data(|d| d.get_temp::<usize>(id).unwrap_or(0));
    if frame == usize::MAX {
        return;
    }
    let mut next = frame + 1;
    let mut log = String::new();
    if frame < 24 {
        if frame % 6 == 0 {
            app.apply(Action::SetPage(
                [
                    Page::Diagnostics,
                    Page::Hardware,
                    Page::Maintenance,
                    Page::Repair,
                ][frame / 6],
            ));
        }
        if frame % 6 == 5 {
            log = format!("page {} rendered", frame / 6);
        }
    } else {
        let cycle = (frame - 24) / 10;
        let step = (frame - 24) % 10;
        if app.repair_center.active_op.is_some()
            || app.repair_center.confirmed
            || app.exit_request.is_some()
            || app.page != Page::Repair
        {
            log = format!("FAIL {cycle} unexpected active state");
            next = usize::MAX;
        } else if cycle == 210 {
            app.apply(Action::SetPage(Page::Diagnostics));
            log = "COMPLETE 210".into();
            next = usize::MAX;
        } else {
            match step {
                0 => {
                    app.repair_center.detail = Some(match cycle % 7 {
                        0 => RepairDetail::Stabilization,
                        1 => RepairDetail::Thumbnails,
                        2 => RepairDetail::Update,
                        3 => RepairDetail::Windows(DeepCheck::Chkdsk),
                        4 => RepairDetail::Windows(DeepCheck::Dism),
                        5 => RepairDetail::Windows(DeepCheck::Sfc),
                        _ => RepairDetail::PreviousWindows,
                    })
                }
                2 => app.stage_center_plan(CenterOp::UpdateDeepCleanup),
                4 | 7 => {
                    if app.repair_center.plan_origin.is_some() != (step == 4)
                        || app.repair_center.detail.is_some() != (step == 7)
                        || app.repair_center.plan.is_some() != (step == 4)
                    {
                        log = format!("FAIL {cycle} layer {step}");
                        next = usize::MAX;
                    } else if cycle % 3 == 0 && step == 4 {
                        app.repair_center.cancel_plan = true;
                    } else if cycle % 3 == 1 {
                        input
                            .viewports
                            .entry(egui::ViewportId::ROOT)
                            .or_default()
                            .events
                            .push(egui::ViewportEvent::Close);
                    } else {
                        input.events.push(egui::Event::Key {
                            key: egui::Key::Escape,
                            physical_key: None,
                            pressed: true,
                            repeat: false,
                            modifiers: egui::Modifiers::NONE,
                        });
                    }
                }
                5 | 8 => input.events.push(egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: false,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }),
                9 => {
                    if app.repair_center.detail.is_some() || app.repair_center.plan.is_some() {
                        log = format!("FAIL {cycle} stale modal");
                        next = usize::MAX;
                    } else {
                        log = format!("closed {}", cycle + 1);
                    }
                }
                _ => {}
            }
        }
    }
    if !log.is_empty()
        && let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(RESULT)
    {
        let _ = writeln!(f, "{log}");
    }
    ctx.data_mut(|d| d.insert_temp(id, next));
    ctx.request_repaint();
}

// Exercise button hit testing in the real Windows renderer, with no global mouse input.
fn diagnostic_ui(app: &mut WinStateDiagApp, ctx: &egui::Context, input: &mut egui::RawInput) {
    const PATH: &str = r"C:\WinDiagQA\diagnose.txt";
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let elapsed = START.get_or_init(std::time::Instant::now).elapsed();
    let id = egui::Id::new("qa-diagnostic-cycle");
    let n = ctx.data(|d| d.get_temp::<u32>(id).unwrap_or_default());
    if n >= 9 || elapsed.as_secs() > 900 || app.exit_request.is_some() {
        return;
    }
    let mut next = n;
    let mut log = String::new();
    if n == 0 && elapsed.as_secs() >= 4 {
        app.mode = DiagnosticMode::Full;
        app.apply(Action::SetPage(Page::Diagnostics));
        next = 1;
    } else if matches!(n,1..=3|5..=7) {
        let key = if n < 4 { "qa-start" } else { "qa-zip" };
        if let Some(pos) = ctx.data_mut(|d| d.remove_temp::<egui::Pos2>(egui::Id::new(key))) {
            input.events.push(egui::Event::PointerMoved(pos));
            if !matches!(n, 1 | 5) {
                input.events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: matches!(n, 2 | 6),
                    modifiers: egui::Modifiers::NONE,
                });
            }
            next += 1;
            log = format!("{n} {key} {pos:?}");
        }
    } else if n == 4
        && !app.is_running()
        && !app.report_busy()
        && elapsed.as_secs() >= 12
        && app.session_identity().is_some()
    {
        next = 5;
        log = "diagnostic session completed".into();
    } else if n == 8 && !app.report_busy() && app.session_zip_job.is_none() {
        next = 9;
        log = "export handler returned".into();
    }
    if !log.is_empty()
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(PATH)
    {
        let _ = writeln!(file, "{}ms {log}", elapsed.as_millis());
    }
    ctx.data_mut(|d| d.insert_temp(id, next));
    ctx.request_repaint_after(std::time::Duration::from_millis(125));
}
