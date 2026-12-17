#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalTone {
    Verified,
    Notice,
    Failed,
    Cancelled,
    Restart,
}

impl TerminalTone {
    fn from_status(status: &str) -> Self {
        match status {
            "SYSTEM_CLEAN"
            | "DISK_CLEAN"
            | "SUCCESS_VERIFIED"
            | "REPAIR_VERIFIED"
            | "DISK_REPAIRED_ONLINE"
            | "CLEANUP_VERIFIED"
            | "UPDATE_REPAIR_VERIFIED"
            | "REMOVAL_VERIFIED" => Self::Verified,
            "FAILED" | "BLOCKED" | "SCAN_FAILED" | "ERROR" => Self::Failed,
            "CANCELLED" => Self::Cancelled,
            "REBOOT_REQUIRED" | "SCHEDULED" => Self::Restart,
            _ => Self::Notice,
        }
    }

    fn color(self) -> egui::Color32 {
        let (r, g, b) = match self {
            Self::Verified => (32, 215, 123),
            Self::Notice | Self::Restart => (242, 167, 70),
            Self::Failed => (217, 75, 93),
            Self::Cancelled => (141, 160, 176),
        };
        egui::Color32::from_rgb(r, g, b)
    }

    fn icon(self) -> ui::satin::Icon {
        use ui::satin::Icon;
        match self {
            Self::Verified => Icon::Check,
            Self::Notice => Icon::Info,
            Self::Failed | Self::Cancelled => Icon::Stop,
            Self::Restart => Icon::Refresh,
        }
    }
}

#[derive(Clone)]
struct CenterCompletion {
    operation: Option<CenterOp>,
    detail: Option<RepairDetail>,
    title: String,
    status: String,
    message: String,
    finished: String,
    elapsed: Duration,
    directory: PathBuf,
    raw: String,
}

impl RepairCenterState {
    fn volume_title(&self, drive: &str, serial: &str) -> String {
        if let Some(v) = self
            .volumes()
            .iter()
            .find(|v| v.drive == drive && v.serial == serial)
        {
            let suffix = [v.label.as_str(), v.filesystem.as_str()]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            if !suffix.is_empty() {
                return format!("CHKDSK · {drive} · {suffix}");
            }
        }
        format!("CHKDSK · {drive}")
    }

    fn completion_from_center(
        &self,
        op: &CenterOp,
        record: &CenterRecord,
        ru: bool,
    ) -> CenterCompletion {
        use crate::repair_center::{field, parse};
        let payload = parse(&record.raw);
        let status = if record.error.is_some() {
            "FAILED"
        } else {
            payload
                .as_ref()
                .map(|v| field(v, "Status"))
                .filter(|s| !s.is_empty())
                .unwrap_or("UNKNOWN")
        };
        let detail = match op {
            CenterOp::CheckVolume(_) | CenterOp::RepairVolume(_) | CenterOp::ScheduleVolume(_) => {
                Some(RepairDetail::Windows(DeepCheck::Chkdsk))
            }
            CenterOp::CheckSystem(check) => Some(RepairDetail::Windows(*check)),
            CenterOp::UpdateCheck
            | CenterOp::UpdateSearch
            | CenterOp::UpdateCache
            | CenterOp::UpdateDeepCleanup
            | CenterOp::UpdateRepair => Some(RepairDetail::Update),
            CenterOp::ComponentAnalysis | CenterOp::ComponentCleanup => {
                Some(RepairDetail::Stabilization)
            }
            CenterOp::ComponentResetBase | CenterOp::StabilizationCheck => {
                Some(RepairDetail::Stabilization)
            }
            CenterOp::DismCheckHealth | CenterOp::DismRestore(_) | CenterOp::DismSourceProbe(_) => {
                Some(RepairDetail::Windows(DeepCheck::Dism))
            }
            CenterOp::SfcRestore | CenterOp::SfcFile { .. } => {
                Some(RepairDetail::Windows(DeepCheck::Sfc))
            }
            CenterOp::ThumbnailCleanup(_) => Some(RepairDetail::Thumbnails),
            CenterOp::PreviousAnalysis
            | CenterOp::PreviousWindowsCleanup
            | CenterOp::VerifyPreviousWindows => Some(RepairDetail::PreviousWindows),
            _ => None,
        };
        CenterCompletion {
            operation: Some(op.clone()),
            detail,
            title: if self.active_title.is_empty() {
                center_label(op, ru).into()
            } else {
                self.active_title.clone()
            },
            status: status.into(),
            message: self.message.clone(),
            finished: local_iso(crate::ui::sysinfo::local_time()),
            elapsed: self.started.map_or(Duration::ZERO, |s| s.elapsed()),
            directory: record.directory.clone(),
            raw: record.raw.clone(),
        }
    }
}

fn repair_duration(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

#[allow(clippy::too_many_arguments)]
fn dock_button(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    id: &str,
    intent: &str,
    label: &str,
    icon: Option<ui::satin::Icon>,
    enabled: bool,
    style: ui::satin::Surface,
) -> egui::Response {
    rl::record(ui, id, rect, Some(intent), Some(label), Some(enabled), None);
    ui::satin::button(
        ui,
        rect,
        egui::Id::new(id),
        label,
        icon,
        enabled,
        style,
        14.,
    )
}

struct RepairDock {
    title: String,
    phase: String,
    percent: Option<f32>,
    active: bool,
    cancelable: bool,
    stopping: bool,
}

impl WinStateDiagApp {
    fn repair_dock(&self, ru: bool) -> RepairDock {
        let tr = |a, b| repair_extra_text(ru, a, b);
        let mut dock = RepairDock {
            title: String::new(),
            phase: String::new(),
            percent: None,
            active: false,
            cancelable: false,
            stopping: false,
        };
        if let Some(op) = self
            .repair_center
            .active_op
            .as_ref()
            .filter(|op| **op != CenterOp::VolumeInventory)
        {
            use crate::repair_center::OperationProgress;
            let OperationProgress { ref phase, percent, idle, ref watch, stage_seconds } = self
                .repair_center
                .progress
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            dock.active = true;
            dock.cancelable =
                !self.repair_center.mutating || matches!(op, CenterOp::DismRestore(_));
            dock.stopping = self.repair_center.cancel.load(Ordering::SeqCst);
            dock.percent = percent.filter(|value| (0.0..=100.0).contains(value));
            let label = center_label(op, ru);
            dock.title = if !self.repair_center.active_title.is_empty() {
                self.repair_center.active_title.clone()
            } else if let CenterOp::CheckVolume(drive) = op {
                self.repair_center
                    .volume_title(drive, &self.repair_center.active_volume_serial)
            } else if self.repair_center.target.is_empty() || self.repair_center.target == label {
                label.into()
            } else {
                format!("{label} · {}", self.repair_center.target)
            };
            dock.phase = match (op, phase.as_str()) {
                (_, "SCAN_HEALTH")=>"DISM · ScanHealth",(_, "VERIFY_SFC")=>"SFC · VerifyOnly",(_, "ANALYZE_STORE")=>"WinSxS · AnalyzeComponentStore",
                (_, "VERIFY") => tr("Проверка результата", "Verifying result"),
                (_, "SEARCH") => tr("Поиск обновлений", "Searching for updates"),
                (CenterOp::CheckVolume(_), "TOOL") => {
                    tr("Проверка файловой системы", "Checking the file system")
                }
                (CenterOp::CheckSystem(DeepCheck::Dism), "TOOL") => {
                    tr("Проверка хранилища компонентов", "Checking component store")
                }
                (_, "TOOL") => tr("Выполняется…", "Running…"),
                _ => tr(
                    "Подготовка и проверка условий",
                    "Preparing and checking prerequisites",
                ),
            }
            .into();
            if !watch.is_empty(){
                dock.phase.push_str(&format!(" · {stage_seconds}s · {} {idle}s",tr("активность","last activity")));
                if matches!(watch.as_str(),"TIMEOUT"|"EXTENDED_WAIT"|"SILENT"){dock.phase.push_str(tr(" · ожидание процесса"," · waiting for process"));}
            }
        } else if let Some((_, plan)) = self.repair_ui.active.as_ref() {
            let progress = self
                .repair_ui
                .progress
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            dock.active = self.repair_busy();
            dock.title = format!(
                "{} · {}",
                progress.check.unwrap_or(plan.check).key(),
                plan.drive
            );
            dock.percent = progress.percent;
            dock.phase = if progress.verifying {
                tr("Повторная проверка", "Verifying the result")
            } else if progress.phase.contains("UAC") {
                tr(
                    "Ожидание разрешения Windows",
                    "Waiting for Windows permission",
                )
            } else {
                tr("Восстановление Windows", "Restoring Windows")
            }
            .into();
        } else if self.repair_center.space.rx.is_some() {
            let p = self.repair_center.space.progress();
            dock.active = true;
            dock.cancelable = true;
            dock.stopping = self.repair_center.stop_space_requested;
            dock.title = tr("Анализ места", "Space analysis").into();
            dock.phase = format!("{} · {}", p.folder.display(), p.files);
        } else {
            dock.title = if self.repair_center.message.is_empty() {
                tr("Операция не запущена", "No operation running").into()
            } else {
                crate::locale::text(ru, &self.repair_center.message).into_owned()
            };
        }
        if dock.stopping {
            dock.phase = tr("Запрошена остановка…", "Stop requested…").into();
        }
        dock
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_measured_dock(
        &mut self,
        ui: &mut egui::Ui,
        a: &mut CenterActions,
        mut panel: rg::Rect,
        origin: egui::Pos2,
        expanded: i32,
        ru: bool,
        busy: bool,
    ) {
        use ui::satin::{self, Icon};
        let tr = |a, b| repair_extra_text(ru, a, b);
        panel.top += expanded;
        let outer = rl::rect(panel, origin);
        let dock = self.repair_dock(ru);
        rl::record_panel(ui, "c6", outer, rl::DOCK);
        rl::heading(ui, outer, "C6", 24.);
        let y = outer.top() + 10.;
        let mut right = outer.right() - 12.;
        let mut slot = |width: f32| {
            let r = egui::Rect::from_min_size(egui::pos2(right - width, y), egui::vec2(width, 35.));
            right -= width + 7.;
            r
        };
        let history_rect = slot(if outer.width() > 610. { 126. } else { 36. });
        let history_label = tr("История", "History");
        if dock_button(
            ui,
            history_rect,
            "c6.history",
            "history.open",
            if outer.width() > 610. {
                history_label
            } else {
                ""
            },
            Some(Icon::Report),
            true,
            satin::TOOL,
        )
        .on_hover_text(history_label)
        .clicked()
        {
            self.repair_center.history_open = true;
            if !self.repair_center.history_requested {
                self.request_center_history();
            }
        }
        let expand_rect = slot(36.);
        let expand_name = if expanded > 0 {
            tr("Свернуть журнал", "Collapse log")
        } else {
            tr("Развернуть журнал", "Expand log")
        };
        if dock_button(
            ui,
            expand_rect,
            "c6.expand",
            "log.toggle",
            "",
            Some(Icon::Down),
            true,
            satin::TOOL,
        )
        .on_hover_text(expand_name)
        .clicked()
        {
            self.repair_center.expanded_log = !self.repair_center.expanded_log;
        }

        if dock.active {
            let stop = slot(138.);
            let allowed = dock.cancelable && !dock.stopping;
            let caption = if dock.stopping {
                tr("Остановка…", "Stopping…")
            } else {
                tr("Стоп", "Stop")
            };
            if dock_button(
                ui,
                stop,
                "c6.stop",
                "repair.request_stop",
                caption,
                Some(Icon::Stop),
                allowed,
                satin::RED,
            )
            .on_disabled_hover_text(tr(
                "Этот этап завершится штатно",
                "This stage must finish normally",
            ))
            .clicked()
                && allowed
            {
                if self.repair_center.active_op.is_some() {
                    self.repair_center.cancel.store(true, Ordering::SeqCst);
                } else if self.repair_center.space.rx.is_some() {
                    self.repair_center.stop_space_requested = true;
                    self.repair_center.space.cancel();
                }
            }
            let log = slot(36.);
            if dock_button(
                ui,
                log,
                "c6.live_log",
                "log.open",
                "",
                Some(Icon::Report),
                self.repair_center.active_directory.is_some(),
                satin::TOOL,
            )
            .on_hover_text(tr("Журнал", "Log"))
            .clicked()
                && let Some(path) = self.repair_center.active_directory.clone()
            {
                self.repair_center.log = Some((path, String::new()));
            }
            let left = outer.left() + 18.;
            ui::paint::text_clipped(
                ui.painter(),
                left,
                y + 23.,
                (log.left() - left - 8.).max(1.),
                &dock.title,
                rl::style(18., Weight::Semibold),
                satin::TEXT,
            );
            let elapsed = self
                .repair_center
                .started
                .map_or(Duration::ZERO, |t| t.elapsed());
            let summary = format!("{} · {}", dock.phase, repair_duration(elapsed));
            ui::paint::text_clipped(
                ui.painter(),
                left,
                y + 47.,
                (outer.width() - 36.).max(1.),
                &summary,
                rl::style(14., Weight::Regular),
                satin::MUTED,
            );
            let bar = egui::Rect::from_min_max(
                egui::pos2(left, y + 56.),
                outer.max - egui::vec2(18., 10.),
            );
            crate::ui::spectrum::paint(ui, bar, dock.percent.map(|v| v / 100.), satin::CYAN);
            if let Some(value) = dock.percent {
                let label = format!("{value:.1} %");
                let label = if ru { label.replace('.', ",") } else { label };
                let width = rl::width(ui, &label, 14.) + 10;
                let position = rg::progress(
                    bar.left().round() as i32,
                    bar.right().round() as i32,
                    bar.top().round() as i32,
                    Some(f64::from(value)),
                    width,
                    15,
                );
                if let Some(bounds) = position.label {
                    let tag = egui::Rect::from_min_size(
                        egui::pos2(bounds.left as f32, bar.top() - 3.),
                        egui::vec2(width as f32, 17.),
                    );
                    ui.painter().rect_filled(tag, 5, ui::satin::CARD.bottom);
                    ui.painter().text(
                        tag.center(),
                        egui::Align2::CENTER_CENTER,
                        label,
                        egui::FontId::proportional(14.),
                        satin::TEXT,
                    );
                }
            }
            ui.ctx().request_repaint_after(Duration::from_millis(125));
        } else if let Some(result) = self.repair_center.completion.clone() {
            let tone = TerminalTone::from_status(&result.status);
            let icon = egui::Rect::from_center_size(
                egui::pos2(outer.left() + 33., y + 18.),
                egui::Vec2::splat(23.),
            );
            tone.icon().draw(ui.painter(), icon, tone.color());
            let left = outer.left() + 53.;
            ui::paint::text_clipped(
                ui.painter(),
                left,
                y + 24.,
                (expand_rect.left() - left - 9.).max(1.),
                &result.title,
                rl::style(18., Weight::Semibold),
                satin::TEXT,
            );
            let compressed = outer.width() < 680.;
            let options = [
                (
                    "c6.dismiss",
                    "repair.dismiss",
                    tr("Закрыть", "Close"),
                    Icon::Clear,
                    true,
                ),
                (
                    "c6.repeat",
                    "repair.repeat",
                    tr("Повторить", "Repeat"),
                    Icon::Refresh,
                    !busy,
                ),
                (
                    "c6.details",
                    "repair.details",
                    tr("Подробнее", "Details"),
                    Icon::Info,
                    result.detail.is_some(),
                ),
                (
                    "c6.result_log",
                    "log.open",
                    tr("Журнал", "Log"),
                    Icon::Report,
                    !result.directory.as_os_str().is_empty(),
                ),
            ];
            let mut right = outer.right() - 12.;
            for (id, intent, label, icon, enabled) in options {
                let width = if compressed {
                    36.
                } else {
                    (rl::width(ui, label, 14.) + 49) as f32
                };
                let btn = egui::Rect::from_min_size(
                    egui::pos2(right - width, y + 38.),
                    egui::vec2(width, 33.),
                );
                right -= width + 6.;
                if dock_button(
                    ui,
                    btn,
                    id,
                    intent,
                    if compressed { "" } else { label },
                    Some(icon),
                    enabled,
                    satin::TOOL,
                )
                .on_hover_text(label)
                .clicked()
                    && enabled
                {
                    match id {
                        "c6.dismiss" => self.repair_center.completion = None,
                        "c6.details" => self.repair_center.detail = result.detail,
                        "c6.result_log" => {
                            self.repair_center.log =
                                Some((result.directory.clone(), result.raw.clone()))
                        }
                        _ if result.operation.as_ref().is_some_and(CenterOp::mutating) => {
                            a.stage = result.operation.clone()
                        }
                        _ if result.operation.is_some() => a.run = result.operation.clone(),
                        _ => self.repair_center.detail = result.detail,
                    }
                }
            }
            ui::paint::text_clipped(
                ui.painter(),
                outer.left() + 18.,
                y + 58.,
                (right - outer.left() - 24.).max(1.),
                center_status(&result.status, ru),
                rl::style(15., Weight::Semibold),
                tone.color(),
            );
            let timing = format!(
                "{} · {} · {}",
                result.status,
                repair_duration(result.elapsed),
                result.finished
            );
            ui::paint::text_clipped(
                ui.painter(),
                outer.left() + 18.,
                y + 85.,
                (outer.width() - 36.).max(1.),
                &timing,
                rl::style(13., Weight::Regular),
                satin::MUTED,
            );
            let bar = egui::Rect::from_min_size(
                egui::pos2(outer.left() + 18., y + 94.),
                egui::vec2(outer.width() - 36., 14.),
            );
            let full = if tone == TerminalTone::Verified {
                1.
            } else {
                0.
            };
            crate::ui::spectrum::paint(ui, bar, Some(full), tone.color());
            if tone == TerminalTone::Verified {
                let tag = egui::Rect::from_min_max(
                    bar.right_top() - egui::vec2(61., 2.),
                    bar.right_bottom() + egui::vec2(0., 2.),
                );
                ui.painter().rect_filled(tag, 4, satin::CARD.bottom);
                ui.painter().text(
                    tag.center(),
                    egui::Align2::CENTER_CENTER,
                    "100 %",
                    egui::FontId::proportional(14.),
                    tone.color(),
                );
            }
            if !result.message.is_empty() {
                let area = ui.interact(
                    outer,
                    egui::Id::new("repair-result-note"),
                    egui::Sense::hover(),
                );
                area.on_hover_text(crate::locale::text(ru, &result.message));
            }
        } else {
            ui::paint::text_clipped(
                ui.painter(),
                outer.left() + 18.,
                y + 23.,
                (expand_rect.left() - outer.left() - 26.).max(1.),
                &dock.title,
                rl::style(16., Weight::Regular),
                satin::MUTED,
            );
        }
        if expanded > 0 {
            let log = egui::Rect::from_min_max(
                outer.min - egui::vec2(0., expanded as f32),
                egui::pos2(outer.right(), outer.top() - 4.),
            );
            self.draw_dock_log(ui, log, &dock, ru);
        }
    }

    fn draw_dock_log(&mut self, ui: &mut egui::Ui, log: egui::Rect, dock: &RepairDock, ru: bool) {
        let tr = |a, b| repair_extra_text(ru, a, b);
        rl::frame(ui, log, rl::DOCK, rl::PANEL_LINE, 1.);
        let divider = ui.interact(
            egui::Rect::from_min_max(log.min, log.min + egui::vec2(log.width(), 8.)),
            ui.id().with("repair-log-divider"),
            egui::Sense::drag(),
        );
        if divider.dragged() {
            self.repair_center.log_points =
                (log.height() + 4. - divider.drag_delta().y).clamp(116., 360.);
        }
        divider
            .on_hover_cursor(egui::CursorIcon::ResizeVertical)
            .on_hover_text(tr("Высота журнала", "Log height"));
        let start = log.min + egui::vec2(12., 8.);
        ui.painter().hline(
            egui::Rangef::new(log.center().x - 30., log.center().x + 30.),
            log.top() + 4.,
            egui::Stroke::new(1., rl::CARD_LINE),
        );
        let dir = self
            .repair_center
            .active_directory
            .as_deref()
            .or_else(|| {
                self.repair_ui
                    .directory
                    .as_deref()
                    .filter(|_| self.repair_busy())
            })
            .or_else(|| {
                self.repair_center
                    .history
                    .last()
                    .map(|r| r.directory.as_path())
            });
        if self
            .repair_center
            .log_tick
            .is_none_or(|tick| tick.elapsed() >= Duration::from_millis(500))
        {
            let lines = dir.map(read_dock_log).unwrap_or_default();
            self.repair_center.log_tick = Some(Instant::now());
            self.repair_center.log_lines = lines;
        }
        let details = egui::Rect::from_min_max(start, log.max - egui::vec2(12., 7.));
        ui.scope_builder(egui::UiBuilder::new().max_rect(details), |ui| {
            egui::ScrollArea::vertical()
                .id_salt("repair-live-log")
                .max_height(details.height())
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    if self.repair_center.log_lines.is_empty() {
                        let note = if dock.active {
                            dock.phase.as_str()
                        } else {
                            tr(
                                "Журнал появится после запуска операции.",
                                "The log will appear when an operation starts.",
                            )
                        };
                        ui.label(note);
                    } else {
                        for line in &self.repair_center.log_lines {
                            ui.monospace(line);
                        }
                    }
                });
        });
    }

    fn draw_repair_footer(&self, ui: &egui::Ui, bounds: egui::Rect, ru: bool) {
        let tr = |a, b| repair_extra_text(ru, a, b);
        ui.painter().rect_filled(bounds, 0, rl::FOOTER);
        rl::record(ui, "footer", bounds, None, None, None, None);
        ui.painter().hline(
            bounds.x_range(),
            bounds.top() + 0.5,
            egui::Stroke::new(1., rl::PANEL_LINE),
        );
        let dock = self.repair_dock(ru);
        let label = if let Some(CenterOp::CheckVolume(v)) = &self.repair_center.active_op {
            format!("{} {v}", tr("Выполняется проверка диска", "Checking disk"))
        } else if dock.active {
            dock.phase
        } else {
            dock.title
        };
        let right = &self.os_label;
        let style = rl::style(15.5, Weight::Regular);
        let rw = ui::paint::text_width(ui.painter(), right, style);
        let b = bounds.top() + 26.;
        ui::paint::text_clipped(
            ui.painter(),
            bounds.left() + 19.,
            b,
            bounds.width() - rw - 59.,
            &label,
            style,
            rl::WHITE,
        );
        ui::paint::text(
            ui.painter(),
            bounds.right() - 21.,
            b,
            egui::Align::Max,
            right,
            style,
            rl::WHITE,
        );
    }
}

fn read_dock_log(dir: &Path) -> Vec<String> {
    if let Ok(data)=std::fs::read_to_string(dir.join("stages.jsonl")) {
        let mut lines=Vec::new();
        for v in data.lines().filter_map(|line|serde_json::from_str::<serde_json::Value>(line).ok()){
            let status=v["State"].as_str().unwrap_or("");
            if matches!(status,"ACTIVE"|"SILENT"){continue;}
            let line=format!("{} · {} · {}",v["Stage"].as_str().unwrap_or(""),status,v["ExitCode"].as_i64().map(|x|format!("exit {x}")).unwrap_or_default());
            if lines.last()!=Some(&line){lines.push(line)}
        }
        return lines
    }
    use std::io::{Read, Seek, SeekFrom};
    let newest = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_type()
                .is_ok_and(|t| t.is_file() && !t.is_symlink())
                && entry.file_name().to_str().is_some_and(|name| {
                    name.ends_with("-stdout.log")
                        || name.ends_with("-stdout.bin")
                        || name == "failure.txt"
                        || name == "msi.log"
                })
        })
        .max_by_key(|entry| entry.metadata().ok().and_then(|m| m.modified().ok()));
    let Some(entry) = newest else {
        return Vec::new();
    };
    let Ok(mut file) = std::fs::File::open(entry.path()) else {
        return Vec::new();
    };
    let length = file.metadata().map_or(0, |m| m.len());
    if file
        .seek(SeekFrom::Start(length.saturating_sub(4096)))
        .is_err()
    {
        return Vec::new();
    }
    let mut data = Vec::new();
    if file.take(4096).read_to_end(&mut data).is_err() {
        return Vec::new();
    }
    let output = crate::repair::decode(&data);
    let mut lines: Vec<_> = output
        .split(['\r','\n'])
        .rev()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.contains('%') && !l.starts_with("WSD_REPAIR_PROGRESS"))
        .take(18)
        .map(|l| l.chars().take(350).collect())
        .collect();
    lines.reverse();
    lines
}
