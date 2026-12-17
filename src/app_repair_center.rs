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
    log_view: RepairCenterLogView,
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
    confirm_irreversible: bool,
    plan_focus: Option<egui::Id>,
    plan_origin: Option<RepairDetail>,
    completion: Option<CenterCompletion>,
    active_title: String,
    settings: CenterSettings,
    caches: std::collections::BTreeSet<String>,
    started: Option<Instant>,
    mutating: bool,
    current: String,
    target: String,
    focus_history: bool,
    history_titles: Vec<String>,
    message: String,
    volume: String,
    volume_filter: VolumeFilter,
    volume_serial: String,
    volume_selection_lost: bool,
    active_volume_serial: String,
    tool: Option<DeepCheck>,
    detail: Option<RepairDetail>,
    old_quick: bool,
    history_open: bool,
    history_ui: RepairHistoryUi,
    expanded_log: bool,
    log_points: f32,
    log_lines: Vec<String>,
    journal_events: Vec<String>,
    log_tick: Option<Instant>,
    stop_space_requested: bool,
    #[cfg(test)]
    trace_fixture: bool,
    #[cfg(test)]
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
        if self.repair_center.plan.is_some() || self.repair_center.active_op.is_some() {
            return;
        }
        self.repair_center.plan = Some(crate::repair_center::Plan {
            snapshot: self.repair_center.snapshot_for(&operation),
            operation,
            identity: self.computer_name.clone(),
            created: Instant::now(),
        });
        self.repair_center.confirmed = false;
        self.repair_center.confirm_irreversible = false;
        self.repair_center.plan_origin = self.repair_center.detail.take();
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
        if self.report_busy()
            || self.cleanup_mutating()
            || self.crypto_rx.is_some()
            || self.reference.is_some()
            || self.repair_center.space.rx.is_some()
        {
            self.repair_center.message = "Дождись завершения другой операции".into();
            return;
        }
        if let CenterOp::CheckVolume(drive) = &op
            && (self.repair_center.volume_selection_lost
                || self.repair_center.volume != *drive
                || self.repair_center.volume_serial.is_empty())
        {
            self.repair_center.message = "Выбери доступный том для проверки".into();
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
            if matches!(
                op,
                CenterOp::ComponentResetBase
                    | CenterOp::PreviousWindowsCleanup
                    | CenterOp::MsiRemove(_)
            ) && !self.repair_center.confirm_irreversible
            {
                self.repair_center.message =
                    "Отдельное подтверждение необратимости не получено".into();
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
        let snapshot = if op == CenterOp::ComponentResetBase {
            if !self.repair_center.settings.stabilization_backup
                || !self.repair_center.confirm_irreversible
            {
                return;
            }
            serde_json::json!({"BackupConfirmed":self.repair_center.settings.stabilization_backup,
                "IrreversibleConfirmed":self.repair_center.confirm_irreversible,
                "CreatePoint":self.repair_center.settings.create_point,"VerifyAfter":self.repair_center.settings.stabilization_verify})
            .to_string()
        } else {
            if op == CenterOp::ComponentCleanup {
                serde_json::json!({"CreatePoint":self.repair_center.settings.create_point,"VerifyAfter":self.repair_center.settings.stabilization_verify}).to_string()
            } else {
                self.repair_center.snapshot_for(&op)
            }
        };
        let dir = root.join(crate::repair::operation_id());
        self.repair_center.active_directory = (!matches!(
            op,
            CenterOp::VolumeInventory | CenterOp::History | CenterOp::Compare(..)
        ))
        .then(|| dir.clone());
        self.repair_center.active_op = Some(op.clone());
        self.repair_center.log_tick = None;
        self.repair_center.log_lines.clear();
        self.repair_center.active_volume_serial = if matches!(op, CenterOp::CheckVolume(_)) {
            self.repair_center.volume_serial.clone()
        } else {
            String::new()
        };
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
        self.repair_center.journal_events.push(format!(
            "{} · {} · START",
            crate::repair::timestamp(),
            center_label(&op, self.language == Language::Ru)
        ));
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
        let is_confirmation_context =
            !matches!(op, CenterOp::VolumeInventory | CenterOp::Compare(..));
        if is_confirmation_context {
            self.repair_center.completion = None;
        }
        self.repair_center.active_title = if let CenterOp::CheckVolume(drive)
        | CenterOp::RepairVolume(drive)
        | CenterOp::ScheduleVolume(drive) = &op
        {
            self.repair_center
                .volume_title(drive, &self.repair_center.volume_serial)
        } else if self.repair_center.target == op.label() || self.repair_center.target.is_empty() {
            center_label(&op, self.language == Language::Ru).into()
        } else {
            format!(
                "{} · {}",
                center_label(&op, self.language == Language::Ru),
                self.repair_center.target
            )
        };
        self.repair_center.message = if op.mutating() {
            "Выполняется обслуживание; безопасная отмена текущего этапа не поддерживается."
        } else {
            "Выполняется анализ; доступна безопасная отмена."
        }
        .into();
        if self.repair_center.plan.take().is_some() {
            self.repair_center.detail = self.repair_center.plan_origin.take();
        }
        self.repair_center.confirmed = false;
        self.repair_center.confirm_irreversible = false;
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
        let refresh = matches!(op, Some(CenterOp::ThumbnailCleanup(_)));
        self.accept_center_result(op, r);
        if refresh {
            self.start_repair_center(CenterOp::Analyze);
        }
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
                let volumes = self.repair_center.volumes();
                self.repair_center.reconcile_volumes(&volumes);
                return;
            }
            if operation == Some(CenterOp::PreviousAnalysis)
                && std::mem::take(&mut self.repair_center.old_quick)
            {
                if v.get("Previous")
                    .is_some_and(|old| matches!(field(old, "Status"), "OBSERVED" | "PARTIAL"))
                {
                    self.stage_center_plan(CenterOp::PreviousWindowsCleanup);
                } else {
                    self.repair_center
                        .open_detail(RepairDetail::PreviousWindows);
                }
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
                // Retain the legacy receipt for explicit verification from C4.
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
            if !matches!(op, CenterOp::Compare(..)) {
                self.repair_center.completion =
                    Some(self.repair_center.completion_from_center(&op, &r, ru));
            }
            let mut summary = format!(
                "{} · {} · {} · {} s",
                crate::repair::timestamp(),
                center_label(&op, ru),
                record_outcome(&r),
                self.repair_center
                    .started
                    .map_or(0, |t| t.elapsed().as_secs())
            );
            if let Some(v) = parse(&r.raw) {
                for key in ["Execution", "Verification", "VerificationScanHealth"] {
                    if let Some(exit) = v
                        .get(key)
                        .and_then(|item| crate::repair_center::number(item, "ExitCode"))
                    {
                        summary.push_str(&format!(" · {key} {exit}"));
                    }
                }
                for key in ["Detail", "Reason", "Error"] {
                    let value = field(&v, key);
                    if !value.is_empty() {
                        summary.push_str(&format!(" · {value}"));
                    }
                }
            }
            self.repair_center.journal_events.push(summary);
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

    fn smart_clean_window(&mut self, ctx: &egui::Context) {
        if !self.smart_clean.smart_open() {
            return;
        }
        let root = self.language_pref_dir.clone();
        if self.reference.is_none() && !cfg!(test) {
            self.smart_clean
                .launch(root.clone(), self.reports_root.clone(), ctx);
        }
        let blocked = self.report_busy()
            || self.is_running()
            || self.repair_busy()
            || self.maintenance.mutating()
            || self.repair_center.rx.is_some()
            || self.repair_center.space.rx.is_some()
            || self.repair_center.plan.is_some()
            || self.dump_manager.busy();
        if self
            .smart_clean
            .smart_view(ctx, &root, self.language == Language::Ru, blocked)
        {
            self.repair_center.open_detail(RepairDetail::Thumbnails);
            if self.repair_center.analyzed.is_none() {
                self.start_repair_center(CenterOp::Analyze);
            }
        }
        if self.smart_clean.take_operation_started() {
            self.begin_operation(false);
            self.claim_package("smart_clean");
        }
    }

    fn repair_center_page(&mut self, ctx: &egui::Context) {
        let is_ru = self.language == Language::Ru;
        let l = |s| crate::locale::literal(is_ru, s);

        if self.page != Page::Repair {
            return;
        }
        let busy =
            self.report_busy() || self.crypto_rx.is_some() || self.repair_center.space.rx.is_some();
        let mut a = CenterActions::default();
        let old_selection = (
            self.repair_center.volume.clone(),
            self.repair_center.volume_serial.clone(),
            self.repair_center.product.clone(),
        );
        self.draw_measured_repair(ctx, &mut a, is_ru, busy);
        if self.repair_center.focus_history {
            self.repair_center.history_open = true;
            self.repair_center.focus_history = false;
        }

        if a.open_smart_clean {
            self.smart_clean.open_smart();
        }
        if a.open_space {
            self.repair_center.stop_space_requested = false;
            self.repair_center.space.show();
        }
        if let Some(action) = a.tool.take() {
            self.act_c8(action, is_ru);
        }
        if self.repair_center.plan.is_some() {
            self.confirm_center_operation(ctx, &mut a, is_ru, busy);
        } else {
            if let Some(id) = self.repair_center.plan_focus.take() {
                ctx.memory_mut(|m| m.request_focus(id));
            }
            if self.maintenance.hosts.open {
                let mut open = true;
                repair_dialog(
                    ctx,
                    "repair-hosts",
                    repair_extra_text(is_ru, "Файл hosts", "Hosts file"),
                    ui::satin::Icon::Report,
                    [970., 780.],
                    &mut open,
                    |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("repair-hosts-scroll")
                            .show(ui, |ui| {
                                self.maintenance
                                    .hosts
                                    .body(ui, is_ru, &self.reports_root, busy)
                            });
                    },
                );
                self.maintenance.hosts.open = open;
                if let Some(entry) = self.maintenance.take_hosts_journal() {
                    push_journal(&mut self.journal, entry);
                }
            } else if self.repair_center.log.is_some() {
                self.center_log_window(ctx, is_ru);
            } else if self.repair_center.space.open {
                self.space_analysis_window(ctx, is_ru);
            } else if self.repair_center.detail.is_some() {
                self.repair_detail_window(ctx, &mut a, is_ru, busy);
            } else {
                self.repair_history_window(ctx, &mut a, is_ru, busy);
            }
        }
        if old_selection
            != (
                self.repair_center.volume.clone(),
                self.repair_center.volume_serial.clone(),
                self.repair_center.product.clone(),
            )
        {
            self.repair_center.plan = None;
            self.repair_center.confirmed = false;
        }
        if self.repair_center.cancel_plan {
            self.repair_center.cancel_plan = false;
            a.run = None;
            a.stage = None;
            a.repair = None;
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
            self.repair_center.confirm_irreversible = false;
            self.repair_center.detail = self.repair_center.plan_origin.take();
        }
        if let Some(path) = a.shell
            && let Err(e) = crate::engine::shell_open_in(&path, None)
        {
            self.repair_center.message = e;
        }
        if a.compare {
            match crate::win_dialog::open_zip(&self.reports_root) {
                crate::win_dialog::SavePick::Path(old) => {
                    let current = self.package.try_lock().ok().and_then(|p| p.final_zip());
                    if let Some(current) = current {
                        a.run = Some(CenterOp::Compare(current, old));
                    } else {
                        self.prepare_session_zip(SessionZipAction::Compare(old));
                    }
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
    fn confirm_center_operation(
        &mut self,
        ctx: &egui::Context,
        a: &mut CenterActions,
        ru: bool,
        busy: bool,
    ) {
        use ui::satin::{self, Icon};
        let tr = |a, b| repair_extra_text(ru, a, b);
        let Some(plan) = self.repair_center.plan.as_ref() else {
            if let Some(id) = self.repair_center.plan_focus.take() {
                ctx.memory_mut(|m| m.request_focus(id));
            }
            return;
        };
        let op = plan.operation.clone();
        let irreversible = matches!(
            op,
            CenterOp::ComponentResetBase
                | CenterOp::PreviousWindowsCleanup
                | CenterOp::MsiRemove(_)
        );
        if self.repair_center.plan_focus.is_none() {
            self.repair_center.plan_focus = ctx.memory(|m| m.focused());
        }
        let title = center_label(&op, ru);
        let dialog = egui::Modal::new(egui::Id::new("repair-confirm-operation"))
            .backdrop_color(egui::Color32::from_black_alpha(153))
            .frame(repair_modal_frame(ctx))
            .show(ctx, |ui| {
                repair_surface(ui);
                ui.set_width((ctx.content_rect().width() - 90.).clamp(280., 590.));
                ui.horizontal(|ui|{
                    if ui.button("×").clicked(){self.repair_center.cancel_plan=true;}
                    repair_window_heading(ui,title,Icon::Shield);
                });
                egui::ScrollArea::vertical().max_height((ctx.content_rect().height()-220.).max(70.)).show(ui,|ui|{
                let destination = crate::repair_center::plan_target(&op);
                if !destination.is_empty() {
                    ui.label(egui::RichText::new(destination).size(16.).strong());
                }
                ui.label(center_consequences(&op, ru));
                if matches!(op,CenterOp::ComponentResetBase|CenterOp::ComponentCleanup)&&self.repair_center.settings.create_point{
                    ui.label(tr("Сначала создать и проверить точку EXPC WinDiag. Откат не гарантирован.","Create and verify an EXPC WinDiag point first. Rollback is not guaranteed."));
                }
                ui.collapsing(
                    tr("Что будет выполнено", "What will run"),
                    |ui| {
                        ui.label(
                            egui::RichText::new(op.command_preview())
                                .monospace()
                                .size(14.),
                        );
                    },
                );
                ui.add_space(5.);
                if irreversible {
                    let label = tr(
                        "Понимаю, что действие необратимо",
                        "I understand this action is irreversible",
                    );
                    repair_toggle(
                        ui,
                        "irreversible",
                        label,
                        &mut self.repair_center.confirm_irreversible,
                        true,
                    );
                }
                });
                let label = tr("Разрешаю выбранный план", "Authorize selected plan");
                let toggle = repair_toggle(
                    ui,
                    "authorize",
                    label,
                    &mut self.repair_center.confirmed,
                    true,
                );
                rl::record(
                    ui,
                    "c6.confirm",
                    toggle.rect,
                    Some("repair.confirm_plan"),
                    Some(label),
                    Some(true),
                    Some(self.repair_center.confirmed),
                );
                ui.add_space(9.);
                ui.horizontal_wrapped(|ui| {
                    let label = tr("Отмена", "Cancel");
                    if repair_button(ui, label, Some(Icon::Clear), satin::TOOL, true).clicked() {
                        self.repair_center.cancel_plan = true;
                    }
                    let label = tr("Выполнить", "Run");
                    let enabled = !busy
                        && self.repair_center.confirmed
                        && (!irreversible || self.repair_center.confirm_irreversible);
                    let response =
                        repair_button(ui, label, Some(Icon::Play), satin::GREEN, enabled);
                    rl::record(
                        ui,
                        "c6.execute",
                        response.rect,
                        Some("repair.start_plan"),
                        Some(label),
                        Some(enabled),
                        None,
                    );
                    if response.clicked() && enabled {
                        a.run = Some(op.clone());
                    }
                });
            });
        if dialog.should_close() {
            self.repair_center.cancel_plan = true;
        }
    }

    fn repair_detail_window(
        &mut self,
        ctx: &egui::Context,
        a: &mut CenterActions,
        ru: bool,
        busy: bool,
    ) {
        let Some(detail) = self.repair_center.detail else {
            return;
        };
        let tr = |x, y| repair_extra_text(ru, x, y);
        use ui::satin::Icon;
        let (title, key, icon, size) = match detail {
            RepairDetail::Windows(DeepCheck::Dism) => (
                tr(
                    "DISM — диагностика и восстановление Windows",
                    "DISM — diagnose and repair Windows",
                ),
                "repair_windows_details",
                Icon::Windows,
                [900., 700.],
            ),
            RepairDetail::Windows(DeepCheck::Sfc) => (
                tr(
                    "SFC — системные файлы Windows",
                    "SFC — Windows system files",
                ),
                "repair_sfc_details",
                Icon::Report,
                [900., 700.],
            ),
            RepairDetail::Windows(DeepCheck::Chkdsk) => (
                tr(
                    "CHKDSK — проверка и восстановление диска",
                    "CHKDSK — check and repair a disk",
                ),
                "repair_chkdsk_details",
                Icon::Drive,
                [900., 700.],
            ),
            RepairDetail::Update => (
                "Windows Update",
                "repair_update_details",
                Icon::Refresh,
                [830., 660.],
            ),
            RepairDetail::Stabilization => (
                tr("Стабилизация Windows", "Windows stabilization"),
                "repair_stabilization",
                Icon::Shield,
                [720., 730.],
            ),
            RepairDetail::Thumbnails => (
                tr("Очистка эскизов", "Thumbnail Cache Cleanup"),
                "repair_thumbnails",
                Icon::Broom,
                [900., 700.],
            ),
            RepairDetail::ComponentStore => (
                "WinSxS",
                "repair_component_store",
                Icon::Layers,
                [860., 670.],
            ),
            RepairDetail::PreviousWindows => (
                "Windows.old",
                "repair_previous_windows",
                Icon::Folder,
                [840., 650.],
            ),
        };
        let mut open = true;
        repair_dialog(ctx, key, title, icon, size, &mut open, |ui| {
            let dock = self.repair_dock(ru);
            if dock.active {
                ui.horizontal_wrapped(|ui| {
                    if dock.cancelable {
                        if ui
                            .add_enabled(
                                !dock.stopping,
                                egui::Button::new(tr("Остановить", "Stop")),
                            )
                            .clicked()
                        {
                            self.repair_center.cancel.store(true, Ordering::SeqCst);
                        }
                    } else {
                        ui.label(tr(
                            "Безопасная остановка недоступна. Операция продолжится в C6.",
                            "Cannot stop safely. Monitor the operation in C6.",
                        ));
                    }
                    ui.label(&dock.phase);
                });
                let p = dock.percent.map(|v| (v / 100.).clamp(0., 1.));
                ui.add(
                    egui::ProgressBar::new(p.unwrap_or(0.))
                        .animate(p.is_none())
                        .text(&dock.title),
                );
            }
            if detail == RepairDetail::Stabilization {
                if matches!(self.repair_center.active_op,Some(CenterOp::StabilizationCheck)){
                    let pr=self.repair_center.progress.lock().unwrap_or_else(|e|e.into_inner()).clone();
                    if let Some(f)=pr.workflow(){
                        ui.add(egui::ProgressBar::new(f).text(format!("{} · {} · {} s",tr("Ход проверки","Workflow"),pr.purpose(ru).unwrap_or("Windows"),self.repair_center.started.map_or(0,|t|t.elapsed().as_secs()))));
                    }
                }
                let height = ui.available_height();
                egui::ScrollArea::vertical()
                    .id_salt("stabilization-controls")
                    .max_height((height * 0.66).max(80.))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.draw_stabilization(ui, a, ru, busy);
                        self.draw_c4(ui, a, ru, busy, RepairDetail::ComponentStore);
                    });
                self.stabilization_journal(ui, ru);
            } else if matches!(
                detail,
                RepairDetail::Thumbnails | RepairDetail::Windows(DeepCheck::Dism | DeepCheck::Sfc)
            ) {
                match detail {
                    RepairDetail::Thumbnails => self.draw_c4(ui, a, ru, busy, detail),
                    RepairDetail::Windows(check) => {
                        self.draw_windows_options(ui, a, ru, busy, check)
                    }
                    _ => {}
                }
            } else {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match detail {
                        RepairDetail::Windows(DeepCheck::Chkdsk) => {
                            self.draw_c1_disk_details(ui, a, ru, busy)
                        }
                        RepairDetail::Windows(_) => {}
                        RepairDetail::Update => self.draw_c2(ui, a, ru, busy),
                        RepairDetail::Stabilization => self.draw_stabilization(ui, a, ru, busy),
                        _ => self.draw_c4(ui, a, ru, busy, detail),
                    });
            }
        });
        if !open {
            self.repair_center.detail = None;
        }
    }

    fn stabilization_journal(&mut self, ui: &mut egui::Ui, ru: bool) {
        let tr = |a, b| repair_extra_text(ru, a, b);
        let center = &mut self.repair_center;
        let mut log = center.journal_events.join("\n");
        let header=format!("WinDiag {} · {}\n",crate::APP_VERSION,env!("WSD_BUILD_ID"));
        log.push_str(&format!("\n{}\n", center.message));
        if let Some(dir) = center
            .active_directory
            .as_deref()
            .or_else(|| center.history.last().map(|r| r.directory.as_path()))
            && center
                .log_tick
                .is_none_or(|t| t.elapsed() >= Duration::from_millis(500))
        {
            center.log_lines = read_dock_log(dir);
            center.log_tick = Some(Instant::now());
        }
        if center.active_op.is_some()
            && let Some(start) = center.started
        {
            log.push_str(&format!(
                "{} s · {}\n",
                start.elapsed().as_secs(),
                center.current
            ));
        }
        log.push_str(&center.log_lines.join("\n"));
        let mut end = false;
        ui.separator();
        ui.horizontal_wrapped(|ui|{
            ui.strong(tr("Журнал","Log"));
            end=ui.button(tr("В конец","Latest")).clicked();
            if ui.button(tr("Копировать","Copy")).clicked(){ui.ctx().copy_text(log.clone());}
            if ui.button(tr("Сохранить журнал","Save log")).clicked(){
                for (op,item) in &center.card_results{
                    if matches!(op,CenterOp::StabilizationCheck|CenterOp::ComponentAnalysis|CenterOp::ComponentCleanup|CenterOp::ComponentResetBase){
                        log.push_str(&stabilization_timeline(&item.directory));
                        log.push_str(&format!("{} · {}\n",center_label(op,ru),record_outcome(item)));
                    }
                }
                save_history_text(&self.reports_root,"Stabilization.log",&format!("{header}{log}"),false,&mut center.message,ru);}
            if ui.button(tr("Сохранить анализ","Save analysis")).clicked(){
                let mut text=String::from("# Windows Stabilization\n\n");
                text.push_str(&format!("{header}{}\n\n",crate::repair::timestamp()));
                if center.card_results.iter().all(|(op,_)| !matches!(op,CenterOp::StabilizationCheck|CenterOp::ComponentAnalysis|CenterOp::ComponentCleanup|CenterOp::ComponentResetBase)){
                    text.push_str(if center.active_op.is_some(){"PARTIAL · operation in progress\n"}else{"NOT_RUN · no completed checks in this session\n"});
                }
                if let Some(dir)=&center.active_directory {text.push_str(&stabilization_timeline(dir));}
                for (op,item) in &center.card_results{
                    if !matches!(op,CenterOp::StabilizationCheck|CenterOp::ComponentAnalysis|CenterOp::ComponentCleanup|CenterOp::ComponentResetBase){continue;}
                    text.push_str(&format!("## {} · {}\n\n{}\n\n",center_label(op,ru),record_outcome(item),item.directory.display()));
                    text.push_str(&stabilization_timeline(&item.directory));
                    if let Some(v)=crate::repair_center::parse(&item.raw){
                        for key in ["Readiness","Protection","FreeSpaceDelta","Detail","Error"]{if let Some(value)=v.get(key){text.push_str(&format!("- {key} · {}\n",crate::repair_center::render_json(value)));}}
                        for measurement in [v.get("Execution"),v.get("Verification"),v.get("Checks").and_then(|c|c.get("ComponentStore"))].into_iter().flatten(){
                            if let Some(fields)=component_store_fields(crate::repair_center::field(measurement,"Output")){
                                for (((r,e),_),value) in COMPONENT_STORE_FIELDS.iter().zip(fields){text.push_str(&format!("- {} · {}\n",tr(r,e),value.unwrap_or("—")));}
                            }
                        }
                    }
                }
                text.push_str(tr("\nОбъём освобождения заранее неизвестен. Обычная очистка и необратимый ResetBase требуют подтверждения.\n","\nReclaimable bytes are unknown. Standard cleanup and irreversible ResetBase require confirmation.\n"));
                text.push_str(&log);
                save_history_text(&self.reports_root,"Stabilization.md",&text,true,&mut center.message,ru);
            }
        });
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt("stabilization-live")
            .stick_to_bottom(true)
            .auto_shrink([false, false]);
        if end {
            scroll = scroll.vertical_scroll_offset(f32::MAX);
        }
        scroll.show(ui, |ui| {
            if log.trim().is_empty(){ui.label(tr("Ожидание операции","Waiting for an operation"));}
            for line in log
                .lines()
                .rev()
                .take(180)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                let upper = line.to_uppercase();
                let c = if upper.contains("FAIL") || upper.contains("ERROR") {
                    egui::Color32::LIGHT_RED
                } else if upper.contains("PARTIAL") || upper.contains("WARN") {
                    ui::satin::GOLD
                } else if upper.contains("VERIFIED") {
                    egui::Color32::LIGHT_GREEN
                } else if center.active_op.is_some() {
                    egui::Color32::LIGHT_BLUE
                } else {
                    egui::Color32::LIGHT_GRAY
                };
                ui.add(egui::Label::new(egui::RichText::new(line).color(c)).selectable(true));
            }
        });
    }
    fn repair_history_window(
        &mut self,
        ctx: &egui::Context,
        a: &mut CenterActions,
        ru: bool,
        busy: bool,
    ) {
        use crate::repair_center::{field, parse, rows};
        use ui::satin::{self, Icon};
        if !self.repair_center.history_open {
            return;
        }
        let tr = |r, e| repair_extra_text(ru, r, e);
        let saved = self
            .repair_center
            .saved_history
            .as_ref()
            .map_or(&[][..], |value| rows(value, "Entries"));
        let signature = (
            self.repair_center.history.len(),
            self.repair_ui.reports.len(),
            saved.as_ptr() as usize,
        );
        if self.repair_center.history_ui.signature != Some(signature) {
            let records = collect_repair_history(self, saved);
            let state = &mut self.repair_center.history_ui;
            state.signature = Some(signature);
            state
                .selected
                .retain(|key| records.iter().any(|record| &record.key == key));
            state.rows = records;
        }
        let mut open = true;
        let state = &mut self.repair_center.history_ui;
        repair_dialog(
            ctx,
            "repair-history-window",
            tr("История ремонта", "Repair history"),
            Icon::Report,
            [1120., 790.],
            &mut open,
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    for group in RepairHistoryFilter::ALL {
                        let tone = if group == state.filter {
                            satin::VIOLET
                        } else {
                            satin::TOOL
                        };
                        if repair_button(ui, group.label(ru), None, tone, true).clicked() {
                            state.filter = group;
                        }
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.query)
                            .desired_width(210.)
                            .hint_text(tr("Поиск в истории…", "Search repair history…")),
                    );
                    ui.label(tr("Период с", "Date from"));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.from)
                            .desired_width(102.)
                            .hint_text("YYYY-MM-DD"),
                    );
                    ui.label(tr("по", "to"));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.to)
                            .desired_width(102.)
                            .hint_text("YYYY-MM-DD"),
                    );
                    let sort = if state.oldest_first {
                        tr("Сначала старые", "Oldest first")
                    } else {
                        tr("Сначала новые", "Newest first")
                    };
                    if repair_button(ui, sort, Some(Icon::Down), satin::TOOL, true).clicked() {
                        state.oldest_first = !state.oldest_first;
                    }
                    if repair_button(
                        ui,
                        tr("Обновить", "Refresh"),
                        Some(Icon::Refresh),
                        satin::CONTROL,
                        !busy,
                    )
                    .clicked()
                    {
                        a.run = Some(CenterOp::History);
                    }
                    let compare_zip = !busy
                        && self.package.try_lock().is_ok_and(|package| {
                            package.final_zip().is_some() || package.has_unpacked_report()
                        });
                    if repair_button(
                        ui,
                        tr("Сравнить с ZIP…", "Compare with ZIP…"),
                        Some(Icon::Folder),
                        satin::BRONZE,
                        compare_zip,
                    )
                    .clicked()
                    {
                        a.compare = true;
                    }
                });
                let from = state.from.trim();
                let to = state.to.trim();
                let valid = repair_history_date(from)
                    && repair_history_date(to)
                    && (from.is_empty() || to.is_empty() || from <= to);
                if !valid {
                    ui.colored_label(
                        satin::GOLD,
                        tr("Проверь даты периода.", "Check the date range."),
                    );
                }
                let query = state.query.trim().to_lowercase();
                let mut visible = state
                    .rows
                    .iter()
                    .filter(|row| valid && row.matches(state.filter, &query, from, to))
                    .collect::<Vec<_>>();
                visible.sort_by(|x, y| {
                    if state.oldest_first {
                        x.date.cmp(&y.date)
                    } else {
                        y.date.cmp(&x.date)
                    }
                });
                let table = |w: f32| {
                    let date = (w * 0.23).clamp(95., 158.);
                    let status = (w * 0.26).clamp(80., 204.);
                    [date, (w - date - status).max(45.), status]
                };
                ui.horizontal(|ui| {
                    for (name, width) in [
                        tr("Дата и время", "Date and time"),
                        tr("Операция и объект", "Operation and target"),
                        tr("Результат", "Outcome"),
                    ]
                    .into_iter()
                    .zip(table(ui.available_width() - 16.))
                    {
                        ui.add_sized(
                            [width - 8., 25.],
                            egui::Label::new(egui::RichText::new(name).strong().color(satin::CYAN))
                                .truncate(),
                        );
                    }
                });
                if visible.is_empty() {
                    ui.label(tr(
                        "Записей по текущему фильтру нет.",
                        "No history entries match the current filter.",
                    ));
                }
                let has_detail = state.details || state.comparison.is_some();
                let height =
                    (ui.available_height() - if has_detail { 230. } else { 110. }).clamp(87., 455.);
                egui::ScrollArea::vertical()
                    .id_salt("repair-history-table")
                    .auto_shrink([false, false])
                    .max_height(height)
                    .show_rows(ui, 33., visible.len(), |ui, range| {
                        for row in &visible[range] {
                            let selected = state.selected.contains(&row.key);
                            let label = format!(
                                "{} · {}",
                                crate::locale::structured(ru, &row.operation),
                                row.target
                            );
                            let (rect, response) = ui.allocate_exact_size(
                                egui::vec2(ui.available_width(), 32.),
                                egui::Sense::click(),
                            );
                            response.widget_info(|| {
                                egui::WidgetInfo::selected(
                                    egui::WidgetType::SelectableLabel,
                                    true,
                                    selected,
                                    &label,
                                )
                            });
                            satin::surface(
                                ui.painter(),
                                rect,
                                7,
                                if selected {
                                    satin::CONTROL
                                } else {
                                    satin::CARD
                                },
                            );
                            let status = center_status(&row.status, ru);
                            let mut left = rect.left();
                            for (text, width) in [row.date.as_str(), &label, status]
                                .into_iter()
                                .zip(table(rect.width()))
                            {
                                let cell = egui::Rect::from_min_size(
                                    egui::pos2(left + 4., rect.top()),
                                    egui::vec2((width - 8.).max(2.), rect.height()),
                                );
                                satin::label(
                                    ui.painter(),
                                    text,
                                    cell,
                                    14.,
                                    Weight::Regular,
                                    satin::TEXT,
                                    egui::Align::Min,
                                );
                                left += width;
                            }
                            ui::paint::action_focus(ui.painter(), rect, &response, 7);
                            if response
                                .on_hover_text(format!("{label}\n{status}"))
                                .clicked()
                            {
                                if let Some(index) =
                                    state.selected.iter().position(|key| key == &row.key)
                                {
                                    state.selected.remove(index);
                                } else {
                                    if state.selected.len() == 2 {
                                        state.selected.remove(0);
                                    }
                                    state.selected.push(row.key.clone());
                                }
                                state.comparison = None;
                            }
                        }
                    });
                let selected = state
                    .selected
                    .iter()
                    .filter_map(|key| state.rows.iter().find(|row| &row.key == key))
                    .collect::<Vec<_>>();
                let current = selected.last().copied();
                let same = matches!(selected.as_slice(), [one, two] if one.comparable(two));
                ui.horizontal_wrapped(|ui| {
                    if repair_button(
                        ui,
                        tr("Открыть", "Open"),
                        Some(Icon::Info),
                        satin::VIOLET,
                        current.is_some(),
                    )
                    .clicked()
                    {
                        state.details = !state.details;
                    }
                    if repair_button(
                        ui,
                        tr("Копировать", "Copy"),
                        Some(Icon::Copy),
                        satin::TOOL,
                        current.is_some(),
                    )
                    .clicked()
                        && let Some(row) = current
                    {
                        ctx.copy_text(row.text(ru));
                    }
                    if repair_button(
                        ui,
                        tr("Сохранить", "Save"),
                        Some(Icon::Save),
                        satin::TOOL,
                        current.is_some(),
                    )
                    .clicked()
                        && let Some(row) = current
                    {
                        save_history_text(
                            &self.reports_root,
                            "Repair-result.txt",
                            &row.text(ru),
                            false,
                            &mut state.notice,
                            ru,
                        );
                    }
                    if repair_button(
                        ui,
                        tr("Экспорт MD", "Export MD"),
                        Some(Icon::Save),
                        satin::BLUE,
                        !visible.is_empty(),
                    )
                    .clicked()
                    {
                        let text = visible
                            .iter()
                            .map(|row| {
                                format!("## {} · {}\n\n{}", row.date, row.operation, row.text(ru))
                            })
                            .collect::<Vec<_>>()
                            .join("\n\n");
                        save_history_text(
                            &self.reports_root,
                            "Repair-history.md",
                            &text,
                            true,
                            &mut state.notice,
                            ru,
                        );
                    }
                    if repair_button(
                        ui,
                        tr("Сравнить", "Compare"),
                        Some(Icon::Layers),
                        satin::CONTROL,
                        same,
                    )
                    .clicked()
                        && let [one, two] = selected.as_slice()
                    {
                        state.comparison = Some(format!(
                            "{}\n\n{}\n\n{}",
                            tr(
                                "Сравнение сопоставимых результатов",
                                "Comparable repair results"
                            ),
                            one.text(ru),
                            two.text(ru)
                        ));
                    }
                    if repair_button(
                        ui,
                        tr("Журнал", "Log"),
                        Some(Icon::Terminal),
                        satin::TOOL,
                        current.is_some(),
                    )
                    .clicked()
                        && let Some(row) = current
                    {
                        self.repair_center.log = Some((row.directory.clone(), row.receipt.clone()));
                    }
                    if repair_button(
                        ui,
                        tr("Открыть папку", "Open folder"),
                        Some(Icon::Folder),
                        satin::BRONZE,
                        current.is_some_and(|row| row.directory.is_dir()),
                    )
                    .clicked()
                        && let Some(row) = current
                        && let Err(error) = crate::engine::shell_open_in(&row.directory, None)
                    {
                        state.notice = error;
                    }
                });
                if let Some(text) = &state.comparison {
                    egui::ScrollArea::vertical()
                        .id_salt("repair-history-comparison")
                        .max_height(130.)
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(text).selectable(true).wrap());
                        });
                } else if state.details
                    && let Some(row) = current
                {
                    egui::ScrollArea::vertical()
                        .id_salt("repair-history-details")
                        .max_height(130.)
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(row.text(ru)).selectable(true).wrap());
                        });
                }
                if let Some(comparison) = self
                    .repair_center
                    .history
                    .iter()
                    .rev()
                    .filter_map(|row| parse(&row.raw))
                    .find(|value| field(value, "Status") == "COMPARISON")
                {
                    ui.label(crate::locale::structured(
                        ru,
                        &comparison_view(field(&comparison, "Detail")),
                    ));
                }
                if !state.notice.is_empty() {
                    ui.label(&state.notice);
                }
            },
        );
        self.repair_center.history_open = open;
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
        app.start_repair_center(op.clone());
        assert!(app.repair_center.message.contains("необратимости"));
        assert!(app.repair_center.rx.is_none());
        app.repair_center.confirm_irreversible = true;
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
    fn four_header_tabs_are_bounded_and_nonoverlapping() {
        for lang in [&i18n::RU, &i18n::EN] {
            let tabs = crate::ui::pages::page_tab_rects(egui::Pos2::ZERO, lang);
            assert_eq!(tabs.len(), 4);
            let width = crate::ui::tokens::CANVAS_W;
            assert!((tabs[0].left() - 14.).abs() < 0.1);
            assert!((width - tabs[3].right() - 14.).abs() < 0.1);
            assert!(
                tabs.iter()
                    .all(|tab| (tab.width() - tabs[0].width()).abs() < 0.1
                        && tab.top() == tabs[0].top()
                        && tab.height() == tabs[0].height())
            );
            assert!(
                tabs.windows(2)
                    .all(|p| (p[1].left() - p[0].right() - 10.).abs() < 0.1)
            );
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RepairHistoryFilter {
    #[default]
    All,
    Dism,
    Sfc,
    Chkdsk,
    Update,
    Cleanup,
    Programs,
    Stabilization,
}

impl RepairHistoryFilter {
    const ALL: [Self; 8] = [
        Self::All,
        Self::Dism,
        Self::Sfc,
        Self::Chkdsk,
        Self::Update,
        Self::Cleanup,
        Self::Programs,
        Self::Stabilization,
    ];

    fn label(self, ru: bool) -> &'static str {
        let tr = |a, b| repair_extra_text(ru, a, b);
        match self {
            Self::All => tr("Все", "All"),
            Self::Dism => "DISM",
            Self::Sfc => "SFC",
            Self::Chkdsk => "CHKDSK",
            Self::Update => "Windows Update",
            Self::Cleanup => tr("Очистка", "Cleanup"),
            Self::Programs => tr("Программы", "Programs"),
            Self::Stabilization => tr("Стабилизация", "Stabilization"),
        }
    }

    fn for_operation(kind: &str, description: &str) -> Self {
        let input = format!("{kind} {description}").to_lowercase();
        let names: [(Self, &[&str]); 7] = [
            (Self::Stabilization, &["stabili", "стабилиз", "resetbase"]),
            (
                Self::Chkdsk,
                &["chkdsk", "checkvolume", "repairvolume", "schedulevolume"],
            ),
            (Self::Sfc, &["sfc"]),
            (Self::Dism, &["dism"]),
            (Self::Update, &["update"]),
            (
                Self::Programs,
                &["msi", "program", "installer", "product", "программ"],
            ),
            (
                Self::Cleanup,
                &[
                    "cleanup",
                    "очистк",
                    "windows.old",
                    "space",
                    "component",
                    "эскиз",
                ],
            ),
        ];
        names
            .into_iter()
            .find_map(|(group, terms)| {
                terms
                    .iter()
                    .any(|term| input.contains(term))
                    .then_some(group)
            })
            .unwrap_or_default()
    }
}

#[derive(Default)]
struct RepairHistoryUi {
    filter: RepairHistoryFilter,
    query: String,
    from: String,
    to: String,
    oldest_first: bool,
    selected: Vec<String>,
    rows: Vec<RepairHistoryRow>,
    signature: Option<(usize, usize, usize)>,
    details: bool,
    comparison: Option<String>,
    notice: String,
}

#[derive(Default)]
struct RepairHistoryRow {
    key: String,
    date: String,
    kind: String,
    operation: String,
    target: String,
    serial: String,
    command: String,
    duration: String,
    exit_code: String,
    status: String,
    conclusion: String,
    reboot: bool,
    directory: PathBuf,
    receipt: String,
}

impl RepairHistoryRow {
    fn group(&self) -> RepairHistoryFilter {
        RepairHistoryFilter::for_operation(&self.kind, &self.operation)
    }

    fn comparable(&self, other: &Self) -> bool {
        self.key != other.key
            && self.group() != RepairHistoryFilter::All
            && self.group() == other.group()
            && self.kind == other.kind
            && !self.kind.is_empty()
            && !self.target.is_empty()
            && self.target.eq_ignore_ascii_case(&other.target)
            && self.serial.eq_ignore_ascii_case(&other.serial)
            && (self.group() != RepairHistoryFilter::Chkdsk || !self.serial.is_empty())
    }

    fn matches(&self, filter: RepairHistoryFilter, query: &str, from: &str, to: &str) -> bool {
        let date = self.date.get(..10).unwrap_or_default();
        (filter == RepairHistoryFilter::All || self.group() == filter)
            && (from.is_empty() || date >= from)
            && (to.is_empty() || !date.is_empty() && date <= to)
            && (query.is_empty()
                || [
                    &self.operation,
                    &self.target,
                    &self.status,
                    &self.conclusion,
                    &self.command,
                ]
                .iter()
                .any(|value| value.to_lowercase().contains(query)))
    }

    fn text(&self, ru: bool) -> String {
        let tr = |a, b| repair_extra_text(ru, a, b);
        let string = |value: &str| {
            if value.is_empty() {
                "—".to_owned()
            } else {
                value.to_owned()
            }
        };
        [
            (tr("Дата", "Date"), string(&self.date)),
            (
                tr("Операция", "Operation"),
                crate::locale::structured(ru, &self.operation),
            ),
            (tr("Объект", "Target"), string(&self.target)),
            (tr("Команда", "Command"), string(&self.command)),
            (tr("Продолжительность", "Duration"), string(&self.duration)),
            (tr("Код завершения", "Exit code"), string(&self.exit_code)),
            (tr("Статус", "Status"), string(&self.status)),
            (tr("Итог", "Conclusion"), string(&self.conclusion)),
            (
                tr("Перезагрузка требуется", "Restart required"),
                if self.reboot {
                    tr("Да", "Yes")
                } else {
                    tr("Не указано", "Not reported")
                }
                .into(),
            ),
        ]
        .iter()
        .map(|(key, val)| format!("{key} · {val}"))
        .collect::<Vec<_>>()
        .join("\n")
    }
}

fn repair_history_date(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let fields = value.split('-').collect::<Vec<_>>();
    if fields.len() != 3 || [fields[0].len(), fields[1].len(), fields[2].len()] != [4, 2, 2] {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        fields[0].parse::<u32>(),
        fields[1].parse::<usize>(),
        fields[2].parse::<u32>(),
    ) else {
        return false;
    };
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = [
        31,
        28 + u32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    year > 0
        && month
            .checked_sub(1)
            .and_then(|index| days.get(index))
            .is_some_and(|max| (1..=*max).contains(&day))
}

impl RepairHistoryRow {
    fn attach_receipt(mut self, receipt: &str) -> Self {
        use crate::repair_center::{field, number, parse};
        self.receipt = receipt.into();
        let Some(data) = parse(receipt) else {
            return self;
        };
        let execution = data.get("Execution").or_else(|| data.get("Repair"));
        let actual_command = execution.map_or("", |value| field(value, "Command"));
        if !actual_command.is_empty() {
            self.command = actual_command.into();
        }
        if self.target.is_empty() {
            self.target = field(&data, "Drive").into();
        }
        let state = field(&data, "Status");
        if !state.is_empty() {
            self.status = state.into();
        }
        self.serial = data
            .get("Before")
            .map_or("", |before| field(before, "VolumeSerialNumber"))
            .into();
        let number_text = |key| {
            execution
                .and_then(|row| number(row, key))
                .map_or_else(String::new, |value| value.to_string())
        };
        let seconds = number_text("DurationSeconds");
        if !seconds.is_empty() {
            self.duration = format!("{seconds} s");
        }
        self.exit_code = number_text("ExitCode");
        self.conclusion = space_history_detail(receipt, true).unwrap_or_else(|| {
            ["Detail", "Error", "Notice"]
                .iter()
                .map(|key| field(&data, key))
                .filter(|value| !value.is_empty())
                .collect::<Vec<_>>()
                .join(" · ")
        });
        self.reboot = matches!(self.status.as_str(), "REBOOT_REQUIRED" | "SCHEDULED");
        self
    }
}

fn collect_repair_history(app: &WinStateDiagApp, saved: &[CenterJson]) -> Vec<RepairHistoryRow> {
    use crate::repair_center::field;
    let mut rows = Vec::new();
    let mut current_dirs = std::collections::BTreeSet::new();
    let mut boot_dirs = std::collections::BTreeSet::new();
    for item in saved {
        let Some(meta) = item.get("metadata") else {
            continue;
        };
        let path = PathBuf::from(field(item, "directory"));
        let boot = field(item, "boot_detail");
        let raw = field(item, "detail");
        let kind = field(meta, "kind");
        let target = field(meta, "target");
        let fallback_title = history_entry_title(meta, if boot.is_empty() { raw } else { boot });
        let label = if field(meta, "operation").is_empty() {
            kind
        } else {
            field(meta, "operation")
        };
        let date = ["start_time", "started_at", "created_at"]
            .iter()
            .map(|key| field(meta, key))
            .find(|value| !value.is_empty())
            .unwrap_or_default();
        let mut row = RepairHistoryRow {
            key: format!("saved:{}", path.display()),
            date: date.into(),
            kind: kind.into(),
            operation: if label.is_empty() {
                fallback_title
            } else {
                operation_display(label).into()
            },
            target: if target.is_empty() {
                field(meta, "object_label").into()
            } else {
                target.into()
            },
            command: field(meta, "command").into(),
            directory: path.clone(),
            status: field(meta, "status").into(),
            ..Default::default()
        }
        .attach_receipt(if boot.is_empty() { raw } else { boot });
        if !boot.is_empty() {
            boot_dirs.insert(path);
            row.receipt = format!("{raw}\n\n{boot}");
        }
        rows.push(row);
    }
    for (index, record) in app.repair_center.history.iter().enumerate() {
        if boot_dirs.contains(&record.directory) {
            continue;
        }
        current_dirs.insert(record.directory.clone());
        let full = app
            .repair_center
            .history_titles
            .get(index)
            .map(String::as_str)
            .unwrap_or_default();
        let mut title = full.splitn(4, " · ");
        let date = title.next().unwrap_or_default();
        let name = title.next().unwrap_or_default();
        let target = title.next().unwrap_or_default();
        let kind = app
            .repair_center
            .card_results
            .iter()
            .rev()
            .find_map(|(operation, r)| (r.directory == record.directory).then(|| operation.label()))
            .unwrap_or(name);
        rows.push(
            RepairHistoryRow {
                key: format!("current:{index}"),
                date: date.into(),
                kind: kind.into(),
                operation: name.into(),
                target: target.into(),
                status: record_outcome(record),
                directory: record.directory.clone(),
                ..Default::default()
            }
            .attach_receipt(&record.raw),
        );
    }
    for report in &app.repair_ui.reports {
        let dir = app
            .repair_ui
            .directory
            .as_ref()
            .and_then(|path| path.parent())
            .map(|root| root.join(report.operation_id()));
        let mut row = RepairHistoryRow {
            key: format!("native:{}", report.id),
            date: report.completed_at.clone(),
            kind: report.plan.check.key().into(),
            operation: report.plan.check.key().into(),
            target: report.plan.drive.clone(),
            command: report.plan.command(),
            status: report.status.clone(),
            conclusion: report.message.clone(),
            reboot: report.reboot,
            receipt: report.text(),
            ..Default::default()
        };
        if let Some(path) = dir {
            if boot_dirs.contains(&path) {
                continue;
            }
            current_dirs.insert(path.clone());
            row.directory = path;
        }
        if let Some(n) = report.repair.as_ref().and_then(|report| report.code) {
            row.exit_code = n.to_string();
        }
        rows.push(row);
    }
    rows.retain(|row| !row.key.starts_with("saved:") || !current_dirs.contains(&row.directory));
    rows
}

fn save_history_text(
    dir: &Path,
    name: &str,
    text: &str,
    markdown: bool,
    notice: &mut String,
    ru: bool,
) {
    use std::io::Write;
    let tr = |a, b| repair_extra_text(ru, a, b);
    let title = tr("Сохранить историю", "Save repair history");
    let choice = if markdown {
        crate::win_dialog::save_markdown(dir, name, title)
    } else {
        crate::win_dialog::save_as(dir, name, title)
    };
    match choice {
        crate::win_dialog::SavePick::Path(path) => {
            let result = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)
                .and_then(|mut file| file.write_all(text.as_bytes()));
            *notice = match result {
                Ok(()) => format!("{} {}", tr("Сохранено:", "Saved:"), path.display()),
                Err(error) => format!("{} {error}", tr("Ошибка записи:", "Save error:")),
            };
        }
        crate::win_dialog::SavePick::Cancelled => {}
        crate::win_dialog::SavePick::Unavailable => {
            *notice = tr(
                "Диалог сохранения недоступен.",
                "The save dialog is unavailable.",
            )
            .into()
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
        "UpdateCache" => "Очистка кэша Windows Update",
        "UpdateDeepCleanup" => "Глубокая очистка Windows Update",
        "UpdateRepair" => "Восстановление Windows Update",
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
        crate::ui::fonts::install(&ctx);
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
                |ui| {
                    let mut actions = CenterActions::default();
                    for check in [DeepCheck::Dism, DeepCheck::Sfc] {
                        app.draw_c1_windows(ui, &mut actions, true, false, check);
                    }
                    app.draw_c2(ui, &mut actions, true, false);
                    assert!(actions.run.is_none() && actions.stage.is_none());
                },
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
                r#"{"Status":"VOLUMES_READY","SystemDrive":"C:","Volumes":[{"Drive":"C:","FileSystem":"NTFS","Label":"System","VolumeSerialNumber":"FIXTURE-123"},{"Drive":"E:","FileSystem":"NTFS","Label":"Install","VolumeSerialNumber":"FIXTURE-456"}]}"#
            }
            CenterOp::UpdateCheck => {
                r#"{"Status":"LOCAL_CHECKED","Cache":{"Bytes":"12288"},"SearchStatus":"NOT_RUN","Services":[{"Name":"bits","State":"Running"}]}"#
            }
            CenterOp::UpdateCache => {
                r#"{"Status":"CACHE_PRESERVED","PreservedCache":"test-only","ReclaimedBytes":"0"}"#
            }
            CenterOp::UpdateRepair => {
                r#"{"Status":"UPDATE_REPAIR_VERIFIED","SearchStatus":"SUCCEEDED"}"#
            }
            CenterOp::UpdateDeepCleanup => {
                r#"{"Status":"UPDATE_DEEP_CLEANED","ReclaimedBytes":"0"}"#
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
    fn measured_c1_and_restarted_c2_dispatch_without_a_diagnostic() {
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
            click_text(&mut app, &ctx, &mut index, check.key());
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
        click_text(&mut app, &ctx, &mut index, "CHKDSK");
        assert_eq!(app.repair_center.active_op, Some(CenterOp::VolumeInventory));
        app.poll_repair_center();
        assert_eq!(app.repair_center.volume, "C:");
        click_text(&mut app, &ctx, &mut index, "E:");
        assert_eq!(app.repair_center.volume_serial, "FIXTURE-456");
        assert!(app.repair_center.rx.is_none());
        click_text(&mut app, &ctx, &mut index, "Проверить E:");
        assert_eq!(
            app.repair_center.active_op,
            Some(CenterOp::CheckVolume("E:".into()))
        );
        assert_eq!(app.repair_center.active_volume_serial, "FIXTURE-456");
        assert_waiting(&mut app);
        app.poll_repair_center();
        assert_eq!(app.repair_center.history.len(), 1);

        let (mut app, ctx, mut index) = new_app();
        click_text(&mut app, &ctx, &mut index, "Восстановить");
        let plan = app.repair_center.plan.as_ref().unwrap();
        assert_eq!(plan.operation, CenterOp::UpdateRepair);
        assert!(plan.snapshot.is_empty());
        assert!(!app.repair_center.confirmed);
        click_text(&mut app, &ctx, &mut index, "Выполнить");
        assert!(
            app.repair_center.rx.is_none(),
            "mutation needs confirmation"
        );
        click_text(&mut app, &ctx, &mut index, "Разрешаю выбранный план");
        click_text(&mut app, &ctx, &mut index, "Выполнить");
        assert_eq!(app.repair_center.active_op, Some(CenterOp::UpdateRepair));
        assert_waiting(&mut app);
        app.poll_repair_center();
        let r = app.repair_center.history.last().unwrap();
        assert_eq!(
            field(&parse(&r.raw).unwrap(), "Status"),
            "UPDATE_REPAIR_VERIFIED"
        );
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
        app.repair_center.detail = Some(RepairDetail::Update);
        ctx.set_embed_viewports(true);
        frame(&mut app, &ctx, &mut index, vec![]);
        let output = frame(&mut app, &ctx, &mut index, vec![]);
        assert!(
            super::v11_tests::visible_benchmark_text(
                &output,
                "Локальная проверка ещё не выполнена"
            )
            .is_some()
        );
        assert!(super::v11_tests::visible_benchmark_text(&output, "CHKDSK").is_some());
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
        app.repair_center.tool = Some(DeepCheck::Chkdsk);
        ctx.set_embed_viewports(true);
        frame(&mut app, &ctx, &mut frame_index, Vec::new());
        click_text(&mut app, &ctx, &mut frame_index, "Проверить C:");
        app.poll_repair_center();
        assert_eq!(app.repair_center.history.len(), 1);
        assert_eq!(
            field(&parse(&app.repair_center.history[0].raw).unwrap(), "Status"),
            "PROBLEMS_FOUND"
        );
        app.repair_center.detail = Some(RepairDetail::Windows(DeepCheck::Chkdsk));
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
                if matches!(op, CenterOp::MsiRemove(_)) {
                    app.repair_center.confirm_irreversible = true;
                }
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

fn stabilization_timeline(dir:&std::path::Path)->String{
    let mut text=format!("WinDiag {} · {} · {}\n",crate::APP_VERSION,env!("WSD_BUILD_ID"),dir.file_name().unwrap_or_default().to_string_lossy());
    if let Ok(data)=std::fs::read_to_string(dir.join("operation.json"))
        && let Ok(op)=serde_json::from_str::<serde_json::Value>(&data){
        text.push_str(&format!("{} · {} · {}\n",op["computer"],op["started_at"],op["kind"]));
    }
    text.push_str("\n| UTC | Stage | PID | Command | State | Exit | s | % | Evidence |\n|---|---|---|---|---|---|---|---|---|\n");
    let events=std::fs::read_to_string(dir.join("stages.jsonl")).unwrap_or_default();
    let mut prior=String::new();
    for v in events.lines().filter_map(|s|serde_json::from_str::<serde_json::Value>(s).ok()){
        let name=v["State"].as_str().unwrap_or("");
        if prior==name{continue} prior=name.to_owned();
        for k in ["At","Stage","Process","Command","State","ExitCode","Elapsed","Percent","Stdout"]{
            let x=&v[k];text.push_str("| ");text.push_str(&if x.is_null(){"—".into()}else{x.as_str().map(str::to_owned).unwrap_or_else(||x.to_string()).replace('|',"\\|")});
        }
        text.push_str("|\n");
    }
    text.push_str("\nEvidence: operation.json · stages.jsonl · result.txt · stdout/stderr. If incomplete, confirm child exit and repeat readiness checks.\n");
    text
}
