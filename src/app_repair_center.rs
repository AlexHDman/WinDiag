#[cfg(test)]
type RepairFixture = (PathBuf, fn(&CenterOp) -> &'static str);

#[derive(Default)]
struct RepairCenterState {
    rx: Option<Receiver<crate::repair_center::ResultRecord>>,
    cancel: Arc<AtomicBool>,
    progress: crate::repair_center::LiveProgress,
    active_op: Option<CenterOp>,
    last_dism_was_check: bool,
    active_directory: Option<PathBuf>,
    card_results: Vec<(CenterOp, CenterRecord)>,
    volume_inventory: Option<CenterJson>,
    history_requested: bool,
    history_rx: Option<Receiver<CenterRecord>>,
    previous_snapshot: String,
    log: Option<(PathBuf, String)>,
    wim_path: String,
    wim_index: u32,
    cancel_plan: bool,
    #[cfg(test)]
    test_worker: Option<RepairFixture>,
    analyzed: Option<deep_checks::json::Value>,
    snapshot: String,
    saved_history: Option<deep_checks::json::Value>,
    plan: Option<crate::repair_center::Plan>,
    confirmed: bool,
    caches: std::collections::BTreeSet<String>,
    started: Option<Instant>,
    mutating: bool,
    current: String,
    target: String,
    focus_history: bool,
    history_titles: Vec<String>,
    message: String,
    volume: String,
    filter: String,
    installer_path: String,
    installer: Option<deep_checks::json::Value>,
    product: Option<deep_checks::json::Value>,
    history: Vec<crate::repair_center::ResultRecord>,
    space: SpaceAnalysisUi,
    tools: PortableToolsUi,
}
impl WinStateDiagApp {
    fn stage_center_plan(&mut self, operation: crate::repair_center::Operation) {
        self.repair_center.plan = Some(crate::repair_center::Plan {
            snapshot: self.repair_center.snapshot_for(&operation),
            operation,
            identity: self.computer_name.clone(),
            created: Instant::now(),
        });
        self.repair_center.confirmed = false;
    }
    fn request_center_history(&mut self) {
        if self.reference.is_some() || self.repair_center.history_rx.is_some() {
            return;
        }
        #[cfg(not(test))]
        let root = crate::app_paths::data_root(&exe_dir()).join("Logs/Repair");
        #[cfg(test)]
        let Some((root, _)) = self.repair_center.test_worker.as_ref() else {
            return;
        };
        #[cfg(test)]
        let root = root.clone();
        let identity = self.computer_name.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.repair_center.history_requested = true;
        self.repair_center.history_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(crate::repair_center::load_history(
                &root,
                &identity,
                &AtomicBool::new(false),
            ));
        });
    }

    fn start_repair_center(&mut self, op: crate::repair_center::Operation) {
        if op == CenterOp::History {
            self.request_center_history();
            return;
        }
        if self.report_busy() || self.crypto_rx.is_some() || self.reference.is_some() {
            self.repair_center.message = "Дождись завершения другой операции".into();
            return;
        }
        if op.mutating() {
            let Some(p) = &self.repair_center.plan else {
                return;
            };
            if p.operation != op || !self.repair_center.volume_plan_applicable(&op) {
                return;
            }
            if let Err(e) = p.authorize(
                self.repair_center.confirmed,
                &self.computer_name,
                &self.repair_center.snapshot_for(&op),
                false,
            ) {
                self.repair_center.message = e;
                return;
            }
        }
        #[cfg(test)]
        if self.repair_center.test_worker.is_none() {
            self.repair_center.message = "Native operations disabled in unit tests".into();
            return;
        }
        let root = crate::app_paths::data_root(&exe_dir()).join("Logs/Repair");
        #[cfg(test)]
        let root = self
            .repair_center
            .test_worker
            .as_ref()
            .map_or(root, |(p, _)| p.clone());
        let id = self.computer_name.clone();
        let snapshot = self.repair_center.snapshot_for(&op);
        let dir = root.join(crate::repair::operation_id());
        self.repair_center.active_directory = (!matches!(
            op,
            CenterOp::VolumeInventory | CenterOp::History | CenterOp::Compare(..)
        ))
        .then(|| dir.clone());
        self.repair_center.active_op = Some(op.clone());
        if op == CenterOp::CheckSystem(DeepCheck::Dism) {
            self.repair_center.last_dism_was_check = true;
        }
        self.repair_center.progress = Default::default();
        let progress = self.repair_center.progress.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let token = cancel.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.repair_center.rx = Some(rx);
        self.repair_center.cancel = cancel;
        self.repair_center.started = Some(Instant::now());
        self.repair_center.mutating = op.mutating();
        self.repair_center.current = op.label().into();
        self.repair_center.target = if matches!(
            op,
            crate::repair_center::Operation::MsiRepair(_)
                | crate::repair_center::Operation::MsiRemove(_)
                | crate::repair_center::Operation::AnalyzeProduct(_)
        ) {
            self.repair_center
                .product
                .as_ref()
                .map(|p| {
                    format!(
                        "{} · {}",
                        crate::repair_center::field(p, "Name"),
                        crate::repair_center::field(p, "Version")
                    )
                })
                .unwrap_or("Выбранная программа".into())
        } else {
            crate::repair_center::plan_target(&op)
        };
        self.repair_center.message.clear();
        self.repair_center.message = if op.mutating() {
            "Выполняется обслуживание; безопасная отмена текущего этапа не поддерживается."
        } else {
            "Выполняется анализ; доступна безопасная отмена."
        }
        .into();
        self.repair_center.plan = None;
        self.repair_center.confirmed = false;
        #[cfg(test)]
        if let Some((root, fixture)) = &self.repair_center.test_worker {
            let fake = format!("WSD_REPAIR_CENTER {}", fixture(&op));
            let data = crate::repair_center::parse(&fake).unwrap();
            if op == CenterOp::VolumeInventory {
                let _ = tx.send(CenterRecord {
                    directory: root.clone(),
                    raw: fake,
                    error: None,
                });
                return;
            }
            let r = crate::repair_center::extra_record(
                root,
                &id,
                op.label(),
                &self.repair_center.target,
                crate::repair_center::field(&data, "Status"),
                "",
                (None, None),
            );
            std::fs::write(r.directory.join("result.txt"), &fake).unwrap();
            let _ = tx.send(CenterRecord { raw: fake, ..r });
            return;
        }
        std::thread::spawn(move || {
            let _ = tx.send(crate::repair_center::run(
                op, id, root, dir, snapshot, token, progress,
            ));
        });
    }
    fn poll_repair_center(&mut self) {
        use crate::repair_center::{field, parse};
        match self
            .repair_center
            .history_rx
            .as_ref()
            .map(Receiver::try_recv)
        {
            Some(Ok(record)) => {
                self.repair_center.history_rx = None;
                if let Some(history) = parse(&record.raw) {
                    self.repair_center.previous_snapshot =
                        field(&history, "PreviousSnapshot").into();
                    self.repair_center.saved_history = Some(history);
                }
            }
            Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => {
                self.repair_center.history_rx = None;
                push_journal(
                    &mut self.journal,
                    "Не удалось прочитать историю ремонта".into(),
                );
            }
            _ => {}
        }
        let Some(rx) = &self.repair_center.rx else {
            return;
        };
        let r = match rx.try_recv() {
            Ok(record) => record,
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            Err(_) => CenterRecord {
                directory: self.repair_center.active_directory.clone().unwrap_or_default(),
                raw: r#"WSD_REPAIR_CENTER {"Status":"FAILED","Error":"Результат исполнителя не получен"}"#.into(),
                error: Some("Результат исполнителя не получен".into()),
            }
        };
        self.repair_center.rx = None;
        self.repair_center.mutating = false;
        self.repair_center.active_directory = None;
        let op = self.repair_center.active_op.take();
        self.accept_center_result(op, r);
    }

    fn accept_center_result(&mut self, operation: Option<CenterOp>, r: CenterRecord) {
        use crate::repair_center::{field, parse, system_outcome};
        let ru = self.language == Language::Ru;
        if let Some(v) = parse(&r.raw) {
            let status = field(&v, "Status");
            self.repair_center.message = [
                center_status(status, ru),
                field(&v, "Error"),
                field(&v, "Detail"),
                field(&v, "EventReadError"),
            ]
            .iter()
            .filter(|v| !v.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" · ");
            if status == "VOLUMES_READY" {
                self.repair_center.volume_inventory = Some(v);
                return;
            }
            if status == "COMPARISON" {
                self.repair_center.focus_history = true;
            }
            if status == "HISTORY_LOADED" {
                self.repair_center.previous_snapshot = field(&v, "PreviousSnapshot").into();
                self.repair_center.saved_history = Some(v);
                return;
            }
            if status == "AWAITING_WINDOWS_CLEANUP" {
                self.repair_center.previous_snapshot =
                    crate::repair_center::previous_window_snapshot(&v).unwrap_or_default();
                if !cfg!(test)
                    && let Err(e) =
                        crate::engine::shell_open_in(Path::new("ms-settings:storagesense"), None)
                {
                    self.repair_center.message =
                        format!("Не удалось открыть параметры хранилища: {e}");
                }
            } else if operation == Some(CenterOp::VerifyPreviousWindows)
                && status == "CLEANUP_VERIFIED"
            {
                self.repair_center.previous_snapshot.clear();
            }
            if let Some(installer) = v.get("Installer")
                && field(installer, "Path") == self.repair_center.installer_path
            {
                self.repair_center.installer = Some(installer.clone());
            }
            if let Some(CenterOp::CheckSystem(check)) = operation.as_ref()
                && let Some(result) = system_outcome(*check, &v)
            {
                self.repair_ui.verified.retain(|old| old.check != *check);
                self.deep_check_results.retain(|old| old.check != *check);
                self.deep_check_results.push(result);
            }
            if v.get("Programs").is_some() {
                self.repair_center.snapshot = r.raw.clone();
                self.repair_center.analyzed = Some(v);
                self.repair_center.plan = None;
                self.repair_center.product = None;
                self.repair_center.caches.clear();
            }
        } else {
            self.repair_center.message = r
                .error
                .clone()
                .unwrap_or_else(|| "Результат не подтверждён".into());
        }
        if matches!(
            operation,
            Some(CenterOp::History | CenterOp::VolumeInventory)
        ) {
            push_journal(&mut self.journal, self.repair_center.message.clone());
            return;
        }
        if let Some(op) = operation {
            self.repair_center.card_results.push((op, r.clone()));
        }
        push_journal(
            &mut self.journal,
            format!("Ремонт: {}", self.repair_center.message),
        );
        if r.directory.file_name().is_some_and(|n| n != "Repair") {
            let files = crate::repair_center::history_files(&r.directory);
            if !files.is_empty() {
                self.contribute_evidence_to(Arc::clone(&self.package), "Repair", files);
            }
        }
        self.repair_center.history_titles.push(format!(
            "{} · {} · {} · {}",
            local_iso(crate::ui::sysinfo::local_time()),
            self.repair_center.current,
            self.repair_center.target,
            record_outcome(&r)
        ));
        self.repair_center.history.push(r);
    }

    fn repair_center_page(&mut self, ctx: &egui::Context) {
        let is_ru = self.language == Language::Ru;
        let l = |s| crate::locale::literal(is_ru, s);

        if self.page != Page::Repair {
            return;
        }
        use crate::repair_center::{field, rows};
        let busy = self.report_busy();
        let mut a = CenterActions::default();
        let old_selection = (
            self.repair_center.volume.clone(),
            self.repair_center.product.clone(),
        );
        let screen = ctx.content_rect();
        let width = (screen.width().min(CANVAS_W) - 36.).max(300.);
        let canvas_top = screen.top() + ((screen.height() - CANVAS_H) * 0.5).max(0.);
        let top = canvas_top + 120.;
        let bottom = (canvas_top + CANVAS_H - 40.).min(screen.bottom() - 10.);
        egui::Window::new(l("Ремонт"))
            .id(egui::Id::new("repair_page"))
            .fixed_pos(egui::pos2((screen.center().x - width / 2.).max(8.), top))
            .fixed_size(egui::vec2(width, (bottom - top).max(185.)))
            .frame(
                egui::Frame::new()
                    .fill(c::BG_ROOT)
                    .inner_margin(egui::Margin::symmetric(2, 6)),
            )
            .movable(false)
            .resizable(false)
            .collapsible(false)
            .title_bar(false)
            .show(ctx, |ui| {
                ui.style_mut()
                    .text_styles
                    .insert(egui::TextStyle::Body, egui::FontId::proportional(16.));
                ui.style_mut()
                    .text_styles
                    .insert(egui::TextStyle::Button, egui::FontId::proportional(16.));
                ui.style_mut()
                    .text_styles
                    .insert(egui::TextStyle::Small, egui::FontId::proportional(14.));
                ui.style_mut().spacing.item_spacing = egui::vec2(8., 8.);
                ui::paint::panel_action_style(ui.style_mut(), ui::paint::ButtonKind::Secondary);
                egui::ScrollArea::vertical()
                    .id_salt("repair-page-scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if ui::paint::panel_primary(
                                ui,
                                l("Анализировать систему и программы"),
                                !busy,
                            )
                            .clicked()
                            {
                                a.run = Some(CenterOp::Analyze);
                            }
                        });
                        self.draw_c1(ui, &mut a, is_ru, busy);
                        let active = self
                            .repair_center
                            .plan
                            .as_ref()
                            .map(|p| p.operation.clone())
                            .or_else(|| self.repair_center.active_op.clone());
                        let slot = match active {
                            Some(
                                CenterOp::CheckSystem(_)
                                | CenterOp::VolumeInventory
                                | CenterOp::CheckVolume(_)
                                | CenterOp::RepairVolume(_)
                                | CenterOp::ScheduleVolume(_),
                            ) => 1,
                            Some(
                                CenterOp::UpdateCheck
                                | CenterOp::UpdateSearch
                                | CenterOp::UpdateCache,
                            ) => 2,
                            Some(_) => 4,
                            None if self.repair_busy() => 1,
                            None => 4,
                        };
                        if slot == 1 {
                            self.draw_c6(ui, &mut a, is_ru, busy);
                        }
                        self.draw_c2(ui, &mut a, is_ru, busy);
                        if slot == 2 {
                            self.draw_c6(ui, &mut a, is_ru, busy);
                        }
                        if width >= 1000. {
                            ui.columns(2, |columns| {
                                self.draw_c4(&mut columns[0], &mut a, is_ru, busy);
                                self.draw_c5(&mut columns[1], &mut a, is_ru, busy);
                            });
                        } else {
                            self.draw_c4(ui, &mut a, is_ru, busy);
                            self.draw_c5(ui, &mut a, is_ru, busy);
                        }
                        if slot == 4 {
                            self.draw_c6(ui, &mut a, is_ru, busy);
                        }
                        let history_response = repair_card(
                            ui,
                            "C7",
                            l("История и результаты"),
                            |ui| {
                                let saved = self.repair_center.saved_history.as_ref();
                                let empty = self.repair_center.history.is_empty()
                                    && self.repair_ui.reports.is_empty()
                                    && saved.is_none_or(|v| rows(v, "Entries").is_empty());
                                ui.horizontal_wrapped(|ui| {
                                    if empty {
                                        ui.label(l("Сохранённых операций ещё нет"));
                                    }
                                    if ui
                                        .add_enabled(
                                            self.reference.is_none()
                                                && self.repair_center.history_rx.is_none(),
                                            egui::Button::new(l("Прочитать историю")),
                                        )
                                        .clicked()
                                    {
                                        a.run = Some(CenterOp::History);
                                    }
                                    if ui
                                        .add_enabled(
                                            !busy
                                                && report_package::lock(&self.package)
                                                    .final_zip()
                                                    .is_some(),
                                            egui::Button::new(l("Сравнить с предыдущим ZIP")),
                                        )
                                        .clicked()
                                    {
                                        a.compare = true;
                                    }
                                });
                                if let Some(v) = self
                                    .repair_center
                                    .history
                                    .iter()
                                    .rev()
                                    .filter_map(|r| crate::repair_center::parse(&r.raw))
                                    .find(|v| field(v, "Status") == "COMPARISON")
                                {
                                    ui.label(crate::locale::structured(
                                        is_ru,
                                        &comparison_view(field(&v, "Detail")),
                                    ));
                                }
                                if empty {
                                    return;
                                }
                                let mut log = None;
                                let history_text = |ru, a, b| repair_extra_text(ru, a, b);
                                egui::ScrollArea::vertical()
                                    .id_salt("repair-history-readable")
                                    .max_height(220.)
                                    .show(ui, |ui| {
                                        for report in self.repair_ui.reports.iter().rev() {
                                            let title = format!(
                                                "{} · {} · {} · {}",
                                                report.completed_at,
                                                report.plan.check.key(),
                                                report.plan.drive,
                                                center_status(&report.status, is_ru)
                                            );
                                            ui.collapsing(title, |ui| {
                                                ui.label(crate::locale::text(
                                                    is_ru,
                                                    &report.message,
                                                ));
                                                if report.reboot {
                                                    ui.label(history_text(
                                                        is_ru,
                                                        "Ожидается перезагрузка",
                                                        "Waiting for restart",
                                                    ));
                                                }
                                                if ui
                                                    .button(history_text(is_ru, "Журнал", "Log"))
                                                    .clicked()
                                                {
                                                    let id = report.operation_id();
                                                    if let Some(dir) = self
                                                        .repair_ui
                                                        .directory
                                                        .as_ref()
                                                        .and_then(|p| p.parent())
                                                        .map(|p| p.join(id))
                                                    {
                                                        log = Some((dir, report.text()));
                                                    }
                                                }
                                            });
                                        }
                                        for (i, r) in
                                            self.repair_center.history.iter().enumerate().rev()
                                        {
                                            if saved.is_some_and(|v| {
                                                rows(v, "Entries").iter().any(|v| {
                                                    field(v, "directory")
                                                        == r.directory.to_string_lossy()
                                                        && !field(v, "boot_detail").is_empty()
                                                })
                                            }) {
                                                continue;
                                            }
                                            let title = self
                                                .repair_center
                                                .history_titles
                                                .get(i)
                                                .cloned()
                                                .unwrap_or_else(|| record_outcome(r));
                                            ui.collapsing(
                                                crate::locale::structured(is_ru, &title),
                                                |ui| {
                                                    if let Some(detail) =
                                                        space_history_detail(&r.raw, is_ru)
                                                    {
                                                        ui.label(detail);
                                                    }
                                                    if ui
                                                        .button(history_text(
                                                            is_ru,
                                                            "Журнал",
                                                            "Log",
                                                        ))
                                                        .clicked()
                                                    {
                                                        log = Some((
                                                            r.directory.clone(),
                                                            r.raw.clone(),
                                                        ));
                                                    }
                                                },
                                            );
                                        }
                                        if let Some(v) = saved {
                                            for r in rows(v, "Entries") {
                                                let Some(m) = r.get("metadata") else { continue };
                                                let raw = field(r, "detail");
                                                let boot = field(r, "boot_detail");
                                                let detail =
                                                    if boot.is_empty() { raw } else { boot };
                                                let dir = field(r, "directory");
                                                if boot.is_empty()
                                                    && (self
                                                        .repair_center
                                                        .history
                                                        .iter()
                                                        .any(|h| h.directory == Path::new(dir))
                                                        || self.repair_ui.reports.iter().any(
                                                            |rr| {
                                                                Path::new(dir)
                                                                    .file_name()
                                                                    .is_some_and(|n| {
                                                                        n == rr.operation_id()
                                                                    })
                                                            },
                                                        ))
                                                {
                                                    continue;
                                                }
                                                ui.collapsing(
                                                    crate::locale::structured(
                                                        is_ru,
                                                        &history_entry_title(m, detail),
                                                    ),
                                                    |ui| {
                                                        if let Some(d) =
                                                            space_history_detail(raw, is_ru)
                                                        {
                                                            ui.label(d);
                                                        }
                                                        if let Some(v) =
                                                            crate::repair_center::parse(detail)
                                                        {
                                                            let note = field(&v, "Detail");
                                                            if !note.is_empty() {
                                                                ui.label(note);
                                                            }
                                                        }
                                                        if ui
                                                            .button(history_text(
                                                                is_ru,
                                                                "Журнал",
                                                                "Log",
                                                            ))
                                                            .clicked()
                                                        {
                                                            log = Some((
                                                                PathBuf::from(dir),
                                                                if boot.is_empty() {
                                                                    raw.into()
                                                                } else {
                                                                    format!("{raw}\n\n{boot}")
                                                                },
                                                            ));
                                                        }
                                                    },
                                                );
                                            }
                                        }
                                    });
                                if log.is_some() {
                                    self.repair_center.log = log;
                                }
                            },
                        );
                        if self.repair_center.focus_history {
                            history_response.scroll_to_me(Some(egui::Align::BOTTOM));
                            self.repair_center.focus_history = false;
                        }
                        a.tool = draw_c8(ui, &mut self.repair_center.tools, is_ru);
                    });
            });
        if a.open_space {
            self.repair_center.space.show();
        }
        if let Some(action) = a.tool {
            self.act_c8(action, is_ru);
        }
        self.space_analysis_window(ctx, is_ru);
        self.center_log_window(ctx, is_ru);
        if old_selection
            != (
                self.repair_center.volume.clone(),
                self.repair_center.product.clone(),
            )
        {
            self.repair_center.plan = None;
            self.repair_center.confirmed = false;
        }
        if self.repair_center.cancel_plan {
            self.repair_center.cancel_plan = false;
            if let Some(plan) = self.repair_center.plan.take() {
                self.add_repair_extra(
                    plan.operation.label(),
                    &crate::repair_center::plan_target(&plan.operation),
                    "CANCELLED",
                    "Отменено до запуска",
                    None,
                    None,
                );
            }
            self.repair_center.confirmed = false;
        }
        if let Some(path) = a.shell
            && let Err(e) = crate::engine::shell_open_in(&path, None)
        {
            self.repair_center.message = e;
        }
        if a.compare
            && let Some(current) = report_package::lock(&self.package).final_zip()
        {
            match crate::win_dialog::open_zip(&self.reports_root) {
                crate::win_dialog::SavePick::Path(old) => {
                    a.run = Some(CenterOp::Compare(current, old))
                }
                crate::win_dialog::SavePick::Cancelled => {}
                crate::win_dialog::SavePick::Unavailable => {
                    self.repair_center.message = l("Диалог выбора отчёта недоступен").into()
                }
            }
        }
        if a.select_source {
            let title = repair_extra_text(
                is_ru,
                "Выбери совместимый install.wim",
                "Choose a compatible install.wim",
            );
            match crate::win_dialog::open_wim(&exe_dir(), title) {
                crate::win_dialog::SavePick::Path(path) => {
                    self.repair_center.wim_path = path.to_string_lossy().into();
                    self.repair_center.wim_index = self.repair_center.wim_index.max(1);
                }
                crate::win_dialog::SavePick::Cancelled => {}
                crate::win_dialog::SavePick::Unavailable => {
                    self.repair_center.message = repair_extra_text(
                        is_ru,
                        "Диалог выбора WIM недоступен",
                        "The WIM picker is unavailable",
                    )
                    .into()
                }
            }
        }
        if let Some(op) = a.stage {
            self.stage_center_plan(op);
        } else if let Some(op) = a.run {
            self.start_repair_center(op);
        } else if let Some((check, combined, source)) = a.repair {
            self.request_center_windows_repair(check, combined, source);
        }
        if !cfg!(test) && self.reference.is_none() && !self.repair_center.history_requested {
            self.request_center_history();
        }
    }
}

#[cfg(test)]
mod repair_center_flow_tests {
    use super::*;
    #[test]
    fn opening_repair_does_not_collect_or_execute() {
        let mut app = WinStateDiagApp {
            page: Page::Repair,
            ..Default::default()
        };
        let ctx = egui::Context::default();
        crate::ui::fonts::install(&ctx);
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1400.0, 1200.0),
                )),
                ..Default::default()
            },
            |_| app.repair_center_page(&ctx),
        );
        out.textures_delta.clear();
        assert!(app.repair_center.rx.is_none());
        assert!(app.repair_center.history.is_empty());
        assert!(app.collector_requests.is_empty());
    }
    #[test]
    fn executor_requires_exact_explicit_plan_and_blocks_conflicts() {
        let mut app = WinStateDiagApp {
            computer_name: "SYNTHETIC-PC".into(),
            ..Default::default()
        };
        let op = crate::repair_center::Operation::MsiRemove(
            "{12345678-1234-1234-1234-123456789ABC}".into(),
        );
        app.start_repair_center(op.clone());
        assert!(app.repair_center.rx.is_none());
        app.stage_center_plan(op.clone());
        app.start_repair_center(op.clone());
        assert!(app.repair_center.message.contains("подтверждён"));
        app.repair_center.confirmed = true;
        app.start_repair_center(op);
        assert!(app.repair_center.message.contains("disabled in unit tests"));
        assert!(app.repair_center.rx.is_none());
        let (_tx, rx) = std::sync::mpsc::channel();
        app.repair_center.rx = Some(rx);
        assert!(app.report_busy());
        let before = app.collector_requests.len();
        app.apply(Action::Start);
        assert_eq!(before, app.collector_requests.len());
    }
    #[test]
    fn three_header_tabs_are_bounded_and_nonoverlapping() {
        for lang in [&i18n::RU, &i18n::EN] {
            let tabs = crate::ui::pages::page_tab_rects(egui::Pos2::ZERO, lang);
            assert_eq!(tabs.len(), 3);
            assert!(tabs[0].left() > 530.0);
            assert!(tabs[2].right() < 1033.0);
            assert!(tabs.windows(2).all(|p| p[0].right() < p[1].left()));
        }
    }
}

fn repair_panel(ui: &mut egui::Ui, contents: impl FnOnce(&mut egui::Ui)) -> egui::Response {
    let response = egui::Frame::new()
        .fill(c::BG_CARD)
        .stroke(egui::Stroke::new(
            ui::tokens::layout::CARD_BORDER_WIDTH,
            c::BORDER_NORMAL,
        ))
        .corner_radius(ui::tokens::layout::CARD_RADIUS)
        .inner_margin(14)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            contents(ui);
        });
    ui.add_space(8.);
    response.response
}

fn repair_card(
    ui: &mut egui::Ui,
    code: &str,
    title: &str,
    body: impl FnOnce(&mut egui::Ui),
) -> egui::Response {
    repair_panel(ui, |ui| {
        ui::paint::repair_section_title(ui, code, title);
        ui.add_space(3.);
        body(ui);
    })
}
fn space_history_detail(raw: &str, ru: bool) -> Option<String> {
    let record = crate::repair_center::parse(raw)?;
    if !crate::repair_center::field(&record, "Status").starts_with("SPACE_") {
        return None;
    }
    let number = |key| match record.get(key) {
        Some(crate::deep_checks::json::Value::Num(n)) => Some(*n as u64),
        _ => None,
    };
    let l = |a, b| repair_extra_text(ru, a, b);
    let size = number("CandidateBytes").map_or_else(
        || l("нет данных", "no data").to_owned(),
        |bytes| c4::bytes(bytes, ru),
    );
    let skipped =
        number("Skipped").map_or_else(|| l("нет данных", "no data").to_owned(), |n| n.to_string());
    Some(format!(
        "{} {size} · {} {skipped}",
        l("Уникальный объём кандидатов", "Unique candidate size"),
        l("Пропуски", "Skipped")
    ))
}

fn record_outcome(r: &crate::repair_center::ResultRecord) -> String {
    if let Some(e) = &r.error {
        return format!("Ошибка: {e}");
    }
    crate::repair_center::parse(&r.raw)
        .map(|v| {
            crate::repair_center::status_label(crate::repair_center::field(&v, "Status")).into()
        })
        .unwrap_or("Результат не подтверждён".into())
}
fn operation_display(s: &str) -> &str {
    match s {
        "Analyze" => "Анализ системы",
        "UpdateCache" => "Обслуживание Windows Update",
        "CheckVolume" => "Проверка тома",
        "RepairVolume" => "Исправление тома",
        "MsiInstall" => "Установка программы",
        "MsiRemove" => "Удаление программы",
        "MsiRepair" => "Восстановление программы",
        "ThumbnailCleanup" => "Очистка эскизов",
        "ComponentCleanup" => "Обслуживание компонентов",
        "History" => "Просмотр истории",
        "SpaceAnalysis" => "Анализ места",
        "PortableTool" => "Запуск утилиты",
        _ => s,
    }
}
fn comparison_view(detail: &str) -> String {
    let mut changed = vec![];
    let mut missing = false;
    let mut matched = 0;
    for line in detail.lines() {
        for (key, label) in [
            ("system:", "Система"),
            ("hardware:", "Оборудование"),
            ("execution_status:", "Выполнение"),
            ("coverage_status:", "Полнота"),
            ("repair_status:", "Восстановление"),
        ] {
            if let Some(values) = line.strip_prefix(key) {
                if let Some((a, b)) = values.split_once('→') {
                    matched += 1;
                    if a.trim() != b.trim() {
                        changed.push(format!(
                            "{label}: {} → {}",
                            state_display(a.trim()),
                            state_display(b.trim())
                        ));
                    }
                } else {
                    missing = true;
                }
            }
        }
    }
    if matched == 0 {
        return "Недостаточно данных для сравнения. Подробности сохранены в журнале.".into();
    }
    let mut result = if changed.is_empty() {
        "Изменений по сопоставимым показателям нет".into()
    } else {
        format!("Что изменилось:\n{}", changed.join("\n"))
    };
    if missing {
        result.push_str("\nЧасть данных отсутствует — сравнение неполное.");
    }
    result
}
fn state_display(s: &str) -> &str {
    match s {
        "OK" | "CLEAN" => "без замечаний",
        "PARTIAL" | "INCOMPLETE" => "неполные данные",
        "UNKNOWN" | "NO_DATA" => "нет достоверных данных",
        "CRITICAL" => "критическое замечание",
        "COMPLETED" => "завершено",
        "FAILED" | "ERROR" => "ошибка",
        _ if s.starts_with("ATTENTION") => "требует внимания",
        _ => s,
    }
}

#[cfg(test)]
mod ux19_tests {
    use super::*;
    #[test]
    fn comparison_stays_readable_and_missing_is_not_improvement() {
        assert_eq!(
            comparison_view("system: OK → OK\nhardware: OK → OK"),
            "Изменений по сопоставимым показателям нет"
        );
        assert!(
            comparison_view("system: OK → ATTENTION\nexecution_status: недостаточно данных")
                .contains("Что изменилось")
        );
        assert!(
            comparison_view("system: OK → ATTENTION\nexecution_status: недостаточно данных")
                .contains("неполное")
        );
        assert!(comparison_view("Report belongs to other machine").contains("Недостаточно данных"));
    }
}

fn history_entry_title(meta: &deep_checks::json::Value, detail: &str) -> String {
    use crate::repair_center::field;
    let parsed = crate::repair_center::parse(detail);
    let object = if field(meta, "object_label").is_empty() && !field(meta, "command").is_empty() {
        field(meta, "command")
    } else if field(meta, "object_label").is_empty() {
        "Объект не указан в старой записи"
    } else {
        field(meta, "object_label")
    };
    let outcome = parsed
        .as_ref()
        .map(|v| crate::repair_center::status_label(field(v, "Status")))
        .unwrap_or("Результат не подтверждён");
    format!(
        "{} · {} · {} · {}",
        field(meta, "started_at"),
        operation_display(if field(meta, "operation").is_empty() {
            field(meta, "check")
        } else {
            field(meta, "operation")
        }),
        object,
        outcome
    )
}

#[cfg(test)]
mod ux19_state_tests {
    use super::*;
    #[test]
    fn history_title_has_date_object_outcome_and_never_uses_internal_record_id() {
        let meta=deep_checks::json::parse(r#"{"started_at":"2026-11-17T12:00:00","operation":"Проверка тома","object_label":"C:"}"#).unwrap();
        let text = history_entry_title(&meta, r#"WSD_REPAIR_CENTER {"Status":"FAILED"}"#);
        assert!(
            text.contains("2026-11-17")
                && text.contains("Проверка тома")
                && text.contains("C:")
                && text.contains("Ошибка")
        );
        let old = deep_checks::json::parse(r#"{"operation":"Проверка тома"}"#).unwrap();
        assert!(history_entry_title(&old, "").contains("Объект не указан"));
        assert!(history_entry_title(&old, "").contains("Результат не подтверждён"));
    }
    fn texts(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(t) => out.push(t.galley.text().into()),
            egui::Shape::Vec(v) => {
                for s in v {
                    texts(s, out)
                }
            }
            _ => {}
        }
    }
    #[test]
    fn c1_dism_marks_success_only_after_the_current_operation_is_verified() {
        let mut app = WinStateDiagApp::default();
        let ctx = egui::Context::default();
        let screen = Rect::from_min_size(egui::Pos2::ZERO, vec2(480.0, 460.0));
        let render = |app: &mut WinStateDiagApp, busy| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ui| {
                    app.draw_c1_windows(
                        ui,
                        &mut CenterActions::default(),
                        true,
                        busy,
                        DeepCheck::Dism,
                    )
                },
            );
            output.textures_delta.clear();
            let mut labels = Vec::new();
            for shape in &output.shapes {
                texts(&shape.shape, &mut labels);
            }
            labels.join("\n")
        };
        let op = CenterOp::CheckSystem(DeepCheck::Dism);
        app.repair_center.active_op = Some(op.clone());
        app.repair_center.last_dism_was_check = true;
        app.repair_center.progress.lock().unwrap().percent = Some(100.0);
        let active = render(&mut app, true);
        assert!(active.contains("Проверка хранилища") && active.contains("100 %"));
        assert!(!active.contains('✓'));

        app.repair_center.active_op = None;
        for (status, marked) in [("FAILED", false), ("SYSTEM_CLEAN", true)] {
            app.repair_center.card_results.push((
                op.clone(),
                CenterRecord {
                    raw: format!(r#"WSD_REPAIR_CENTER {{"Status":"{status}"}}"#),
                    directory: PathBuf::from("synthetic-dism"),
                    error: None,
                },
            ));
            assert_eq!(render(&mut app, false).contains('✓'), marked);
        }
        let (_tx, rx) = std::sync::mpsc::channel();
        app.repair_ui.rx = Some(rx);
        for (verifying, percent, phase, caption) in [
            (false, Some(37.5), "Восстановление хранилища", "37,5 %"),
            (true, None, "Повторная проверка хранилища", "Выполняется…"),
        ] {
            *app.repair_ui.progress.lock().unwrap() = crate::repair::Progress {
                check: Some(DeepCheck::Dism),
                verifying,
                percent,
                ..Default::default()
            };
            let active = render(&mut app, true);
            assert!(active.contains(phase) && active.contains(caption));
            assert!(!active.contains('✓'));
        }
    }

    #[test]
    fn clean_and_partial_update_states_are_rendered_without_executing_anything() {
        let mut app = WinStateDiagApp {
            page: Page::Repair,
            ..Default::default()
        };
        for check in [DeepCheck::Dism, DeepCheck::Sfc] {
            app.deep_check_results.push(DeepCheckOutcome {
                check,
                result: deep_checks::CheckResult::Ok,
                detail: "CLEAN".into(),
                source: deep_checks::ResultSource::ExpcJson,
            });
        }
        app.repair_center.analyzed = deep_checks::json::parse(
            r#"{"Programs":[],"Errors":["Windows Update: synthetic denied"],"UpdateErrors":[],"Volumes":[],"Services":[]}"#,
        );
        let ctx = egui::Context::default();
        crate::ui::fonts::install(&ctx);
        let mut labels = vec![];
        for _ in 0..3 {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1378., 1172.),
                    )),
                    ..Default::default()
                },
                |_| app.repair_center_page(&ctx),
            );
            labels.clear();
            for s in &output.shapes {
                texts(&s.shape, &mut labels);
            }
            output.textures_delta.clear();
        }
        assert_eq!(
            labels
                .iter()
                .filter(|s| s.as_str() == "Нарушений не найдено")
                .count(),
            2
        );
        assert!(
            labels
                .iter()
                .any(|s| s.contains("Проверка Windows Update неполная"))
        );
        assert!(
            !labels
                .iter()
                .any(|s| s.contains("Оснований для обслуживания"))
        );
        assert!(app.repair_center.rx.is_none() && app.repair_ui.rx.is_none());
    }
}

#[cfg(test)]
mod v119_center_e2e {
    use super::*;
    use crate::repair_center::{field, parse};
    use egui::{Event, Modifiers, PointerButton};

    fn fake_center_result(op: &CenterOp) -> &'static str {
        match op {
            CenterOp::CheckVolume(_) => {
                r#"{"Status":"PROBLEMS_FOUND","Before":{"VolumeSerialNumber":"FIXTURE-123","DeviceID":"C:"}}"#
            }
            CenterOp::RepairVolume(_) => {
                r#"{"Status":"REPAIR_VERIFIED","Before":{"VolumeSerialNumber":"FIXTURE-123","DeviceID":"C:"}}"#
            }
            CenterOp::CheckSystem(_) => r#"{"Status":"SYSTEM_CLEAN"}"#,
            CenterOp::VolumeInventory => {
                r#"{"Status":"VOLUMES_READY","Volumes":[{"Drive":"C:","FileSystem":"NTFS","Label":"System"}]}"#
            }
            CenterOp::UpdateCheck => {
                r#"{"Status":"LOCAL_CHECKED","Cache":{"Bytes":"12288"},"SearchStatus":"NOT_RUN","Services":[{"Name":"bits","State":"Running"}]}"#
            }
            CenterOp::UpdateCache => {
                r#"{"Status":"CACHE_PRESERVED","PreservedCache":"test-only","ReclaimedBytes":"0"}"#
            }
            CenterOp::UpdateSearch => {
                r#"{"Status":"UPDATE_SEARCHED","AvailableCount":3,"SearchStatus":"SUCCEEDED"}"#
            }
            CenterOp::ComponentAnalysis => r#"{"Status":"COMPONENT_ANALYZED"}"#,
            CenterOp::ComponentCleanup => {
                r#"{"Status":"CLEANUP_COMPLETED","FreeSpaceDelta":"23456"}"#
            }
            CenterOp::AnalyzeProduct(_) => {
                r#"{"Status":"PRODUCT_ANALYZED","Package":{"Status":"IDENTITY_VERIFIED"}}"#
            }
            CenterOp::MsiRemove(_) => r#"{"Status":"REMOVAL_VERIFIED","After":[]}"#,
            _ => panic!("Unexpected fixture operation: {op:?}"),
        }
    }

    fn frame(
        app: &mut WinStateDiagApp,
        ctx: &egui::Context,
        index: &mut u32,
        events: Vec<Event>,
    ) -> egui::FullOutput {
        *index += 1;
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1378., 1500.),
                )),
                time: Some(f64::from(*index) * 0.2),
                events,
                ..Default::default()
            },
            |_| app.repair_center_page(ctx),
        );
        output.textures_delta.clear();
        output
    }

    fn click_text(app: &mut WinStateDiagApp, ctx: &egui::Context, index: &mut u32, label: &str) {
        let pos = (0..3)
            .find_map(|_| {
                let out = frame(app, ctx, index, vec![]);
                super::v11_tests::visible_benchmark_text(&out, label)
            })
            .unwrap_or_else(|| panic!("Missing control {label}"))
            .center();
        frame(
            app,
            ctx,
            index,
            vec![
                Event::PointerMoved(pos),
                Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                },
            ],
        );
        frame(
            app,
            ctx,
            index,
            vec![Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
        );
    }

    #[test]
    fn v127_standalone_c1_and_restarted_c2_controls_dispatch_without_a_diagnostic() {
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let root = target
            .join("repair-fixtures")
            .join(crate::repair::operation_id());
        let new_app = || {
            let mut app = WinStateDiagApp {
                page: Page::Repair,
                computer_name: "SYNTHETIC-127".into(),
                ..Default::default()
            };
            app.repair_center.test_worker = Some((root.clone(), fake_center_result));
            let ctx = egui::Context::default();
            apply_theme(&ctx);
            crate::ui::fonts::install(&ctx);
            (app, ctx, 0)
        };
        let assert_waiting = |app: &mut WinStateDiagApp| {
            assert!(app.collector_requests.is_empty());
            assert!(report_package::lock(&app.package).final_zip().is_none());
            assert!(app.build_vm(0.016, 0.).stages.iter().all(|row| {
                row.state == RowState::Pending && !row.started && row.result.is_none()
            }));
        };
        for (check, label) in [
            (DeepCheck::Dism, "Проверить DISM"),
            (DeepCheck::Sfc, "Проверить SFC"),
        ] {
            let (mut app, ctx, mut index) = new_app();
            let (_tx, rx) = std::sync::mpsc::channel();
            app.repair_center.history_rx = Some(rx);
            click_text(&mut app, &ctx, &mut index, label);
            assert_eq!(
                app.repair_center.active_op,
                Some(CenterOp::CheckSystem(check))
            );
            assert_waiting(&mut app);
            app.poll_repair_center();
            assert_eq!(app.repair_center.history.len(), 1);
            assert!(
                app.repair_center.history[0]
                    .directory
                    .join("result.txt")
                    .is_file()
            );
        }

        let (mut app, ctx, mut index) = new_app();
        assert!(app.repair_center.volume_inventory.is_none());
        click_text(&mut app, &ctx, &mut index, "Проверка диска…");
        assert_eq!(app.repair_center.active_op, Some(CenterOp::VolumeInventory));
        app.poll_repair_center();
        assert!(app.repair_center.volume.is_empty());
        click_text(&mut app, &ctx, &mut index, "Выбери том");
        click_text(&mut app, &ctx, &mut index, "C: · System · NTFS");
        click_text(&mut app, &ctx, &mut index, "Проверить без исправлений");
        assert_eq!(
            app.repair_center.active_op,
            Some(CenterOp::CheckVolume("C:".into()))
        );
        assert_waiting(&mut app);
        app.poll_repair_center();
        assert_eq!(app.repair_center.history.len(), 1);

        let (mut app, ctx, mut index) = new_app();
        click_text(&mut app, &ctx, &mut index, "Ремонт Windows Update…");
        let plan = app.repair_center.plan.as_ref().unwrap();
        assert_eq!(plan.operation, CenterOp::UpdateCache);
        assert!(plan.snapshot.is_empty());
        assert!(!app.repair_center.confirmed);
        click_text(&mut app, &ctx, &mut index, "Выполнить");
        assert!(
            app.repair_center.rx.is_none(),
            "mutation needs confirmation"
        );
        click_text(
            &mut app,
            &ctx,
            &mut index,
            "Объект проверен. Разрешаю выбранный план.",
        );
        click_text(&mut app, &ctx, &mut index, "Выполнить");
        assert_eq!(app.repair_center.active_op, Some(CenterOp::UpdateCache));
        assert_waiting(&mut app);
        app.poll_repair_center();
        let r = app.repair_center.history.last().unwrap();
        assert_eq!(field(&parse(&r.raw).unwrap(), "Status"), "CACHE_PRESERVED");
        assert!(r.directory.join("result.txt").is_file());

        let (mut restarted, _, _) = new_app();
        restarted.request_center_history();
        assert!(!restarted.report_work_busy());
        let deadline = Instant::now() + Duration::from_secs(5);
        while restarted.repair_center.history_rx.is_some() {
            restarted.poll_repair_center();
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let saved = restarted.repair_center.saved_history.as_ref().unwrap();
        assert_eq!(crate::repair_center::rows(saved, "Entries").len(), 4);

        let (mut app, ctx, mut index) = new_app();
        app.repair_center.analyzed = deep_checks::json::parse(r#"{"Errors":[]}"#);
        frame(&mut app, &ctx, &mut index, vec![]);
        let output = frame(&mut app, &ctx, &mut index, vec![]);
        assert!(
            super::v11_tests::visible_benchmark_text(
                &output,
                "Локальная проверка ещё не выполнена"
            )
            .is_some()
        );
        assert!(
            super::v11_tests::visible_benchmark_text(&output, "C3  Проверка диска (CHKDSK)")
                .is_some()
        );
    }

    #[test]
    fn synthetic_c1_c2_c4_c5_actions_have_distinct_persistent_c7_results() {
        let mut app = WinStateDiagApp {
            page: Page::Repair,
            computer_name: "FIXTURE-119".into(),
            ..Default::default()
        };
        let root = std::env::temp_dir().join(format!(
            "windiag-119-center-{}",
            crate::repair::operation_id()
        ));
        app.repair_center.test_worker = Some((root.clone(), fake_center_result));
        let ctx = egui::Context::default();
        apply_theme(&ctx);
        crate::ui::fonts::install(&ctx);
        let mut frame_index = 0;
        let synthetic=deep_checks::json::parse(r#"{"Volumes":[{"Drive":"C:","FileSystem":"NTFS","VolumeSerialNumber":"FIXTURE-123"}],"Programs":[{"Name":"Intel Chipset Device Software","Publisher":"Intel Corporation","Version":"10.1","Context":"Machine64","ProductCode":"{12345678-1234-1234-1234-123456789ABC}"}]}"#).unwrap();
        app.repair_center.snapshot = format!(
            "WSD_REPAIR_CENTER {}",
            r#"{"Programs":[{"Name":"Intel Chipset Device Software","Publisher":"Intel Corporation","Version":"10.1","Context":"Machine64","ProductCode":"{12345678-1234-1234-1234-123456789ABC}"}]}"#
        );
        app.repair_center.analyzed = Some(synthetic.clone());
        app.repair_center.product = crate::repair_center::rows(&synthetic, "Programs")
            .first()
            .cloned();
        app.repair_center.volume = "C:".into();
        frame(&mut app, &ctx, &mut frame_index, Vec::new());
        click_text(
            &mut app,
            &ctx,
            &mut frame_index,
            "Проверить без исправлений",
        );
        app.poll_repair_center();
        assert_eq!(app.repair_center.history.len(), 1);
        assert_eq!(
            field(&parse(&app.repair_center.history[0].raw).unwrap(), "Status"),
            "PROBLEMS_FOUND"
        );
        click_text(&mut app, &ctx, &mut frame_index, "Исправить…");
        let plan = app.repair_center.plan.as_ref().unwrap().operation.clone();
        app.start_repair_center(plan.clone());
        assert!(app.repair_center.rx.is_none());
        app.repair_center.confirmed = true;
        app.start_repair_center(plan);
        app.poll_repair_center();

        for op in [
            CenterOp::UpdateCheck,
            CenterOp::UpdateCache,
            CenterOp::UpdateSearch,
            CenterOp::ComponentAnalysis,
            CenterOp::ComponentCleanup,
            CenterOp::AnalyzeProduct("{12345678-1234-1234-1234-123456789ABC}".into()),
            CenterOp::MsiRemove("{12345678-1234-1234-1234-123456789ABC}".into()),
        ] {
            if op.mutating() {
                app.stage_center_plan(op.clone());
                assert!(app.repair_center.rx.is_none());
                app.repair_center.confirmed = true;
            }
            app.start_repair_center(op);
            app.poll_repair_center();
        }
        let statuses = app
            .repair_center
            .history
            .iter()
            .map(|r| {
                assert!(r.directory.join("operation.json").is_file());
                assert!(r.directory.join("result.txt").is_file());
                field(&parse(&r.raw).unwrap(), "Status").to_owned()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            statuses,
            [
                "PROBLEMS_FOUND",
                "REPAIR_VERIFIED",
                "LOCAL_CHECKED",
                "CACHE_PRESERVED",
                "UPDATE_SEARCHED",
                "COMPONENT_ANALYZED",
                "CLEANUP_COMPLETED",
                "PRODUCT_ANALYZED",
                "REMOVAL_VERIFIED"
            ]
        );
        let titles = &app.repair_center.history_titles;
        assert!(titles[1].contains("C:") && titles[1].contains("Исправлено и проверено"));
        assert!(
            titles
                .last()
                .unwrap()
                .contains("Intel Chipset Device Software")
        );
        let restored = crate::repair_center::run(
            CenterOp::History,
            app.computer_name.clone(),
            root.clone(),
            root.join("unused"),
            String::new(),
            Default::default(),
            Default::default(),
        );
        assert_eq!(
            crate::repair_center::rows(&parse(&restored.raw).unwrap(), "Entries").len(),
            9
        );
        assert!(
            crate::repair_history::collect(&[root], &app.computer_name)
                .iter()
                .any(|f| f.name.ends_with("result.txt"))
        );
    }
}
