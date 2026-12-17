use crate::lifecycle::{self, Log};
use std::sync::mpsc::TryRecvError;

#[derive(Default)]
struct PackageDisplay {
    key: usize,
    error: bool,
    session_id: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExitStep {
    WaitingForRepair,
    WaitingForCleanup,
    WaitingForInstall,
    WaitingForReport,
    Readers,
    Monitoring,
    Saving,
    Closing,
}

impl ExitStep {
    fn code(self) -> &'static str {
        match self {
            Self::WaitingForRepair => "waiting-windows-repair",
            Self::WaitingForCleanup => "waiting-system-changes",
            Self::WaitingForInstall => "waiting-installer",
            Self::WaitingForReport => "waiting-report-export",
            Self::Readers => "cancel-diagnostics",
            Self::Monitoring => "close-monitoring",
            Self::Saving => "save-session",
            Self::Closing => "close-window",
        }
    }

    fn caption(self, ru: bool) -> &'static str {
        let (local, english) = match self {
            Self::WaitingForRepair => (
                "Ожидание завершения обслуживания Windows",
                "Waiting for Windows servicing to finish",
            ),
            Self::WaitingForCleanup => (
                "Ожидание завершения системных изменений",
                "Waiting for system changes to finish",
            ),
            Self::WaitingForInstall => (
                "Ожидание завершения установщика",
                "Waiting for the installer to finish",
            ),
            Self::WaitingForReport => ("Завершение экспорта отчёта", "Finishing report export"),
            Self::Readers => ("Остановка диагностики", "Stopping diagnostics"),
            Self::Monitoring => ("Завершение работы датчиков", "Stopping sensor monitoring"),
            Self::Saving => (
                "Сохранение настроек и отчёта",
                "Saving settings and the report",
            ),
            Self::Closing => ("Закрытие окна WinDiag", "Closing the WinDiag window"),
        };
        if ru { local } else { english }
    }
}

struct ExitRequest {
    since: Instant,
    step: ExitStep,
    step_since: Instant,
    jobs: Option<ExitJobs>,
    accepted: bool,
}

impl ExitRequest {
    fn new(now: Instant, step: ExitStep) -> Self {
        lifecycle::mark(Log::Shutdown, step.code());
        lifecycle::checkpoint(step.code());
        Self {
            since: now,
            step,
            step_since: now,
            jobs: None,
            accepted: false,
        }
    }

    fn update(&mut self, step: ExitStep) {
        if self.step != step {
            lifecycle::event(
                Log::Shutdown,
                self.step.code(),
                "end",
                Some(self.step_since.elapsed()),
            );
            self.step = step;
            self.step_since = Instant::now();
            lifecycle::mark(Log::Shutdown, step.code());
            lifecycle::checkpoint(step.code());
        }
    }
}

struct ExitJobs {
    since: Instant,
    monitor: ExitJob,
    save: ExitJob,
}

struct ExitJob {
    work: Receiver<bool>,
    result: Option<bool>,
}

impl ExitJob {
    fn run(ctx: &egui::Context, work: impl FnOnce() -> bool + Send + 'static) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(work());
            ctx.request_repaint_of(egui::ViewportId::ROOT);
        });
        Self {
            work: rx,
            result: None,
        }
    }

    fn poll(&mut self) -> Option<bool> {
        match self.work.try_recv() {
            Ok(done) => self.result = Some(done),
            Err(TryRecvError::Disconnected) => {
                self.result.get_or_insert(false);
            }
            Err(TryRecvError::Empty) => {}
        }
        self.result
    }
}

impl WinStateDiagApp {
    pub(crate) fn enable_background_startup(&mut self) {
        if cfg!(test)
            || self.reference.is_some()
            || self.startup_started.is_some()
            || self.exit_request.is_some()
        {
            return;
        }
        self.startup_started = Some(Instant::now());
        lifecycle::mark(Log::Startup, "dashboard-interactive");
        let (tx, rx) = std::sync::mpsc::channel();
        let directory = exe_dir();
        let reports = self.reports_root.clone();
        let repaint = self.repaint.clone();
        self.startup_files = Some(rx);
        std::thread::spawn(move || {
            let result = lifecycle::measure(Log::Startup, "legacy-settings-history", || {
                crate::app_paths::migrate_legacy(&directory)
            });
            #[cfg(not(test))]
            if !engine::SHUTDOWN.load(Ordering::Acquire) {
                lifecycle::measure(Log::Startup, "recover-interrupted-reports", || {
                    crate::diagnostic_markdown::recover(&reports)
                });
            }
            #[cfg(test)]
            let _ = reports;
            let _ = tx.send(result);
            if let Some(ctx) = repaint {
                ctx.request_repaint();
            }
        });
        self.start_preflight();
    }

    fn poll_startup_files(&mut self) {
        let Some(rx) = &self.startup_files else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.startup_files = None;
                if let Err(error) = result {
                    self.push_notice(format!("[ERROR] Settings/history migration: {error}"));
                }
            }
            Err(TryRecvError::Disconnected) => self.startup_files = None,
            Err(TryRecvError::Empty) => {}
        }
    }

    fn startup_stage_caption(&self) -> Option<&'static str> {
        if !matches!(self.state, RunState::Idle)
            || !self
                .startup_started
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(1))
        {
            return None;
        }
        let ru = self.language == Language::Ru;
        let status = if self.passport_rx.is_some() {
            (
                "Чтение конфигурации компьютера…",
                "Reading the system configuration…",
            )
        } else if self.crash_rx.is_some() && self.crash.inventory.is_none() {
            (
                "Чтение сведений об авариях Windows…",
                "Reading Windows crash information…",
            )
        } else if self.crypto_rx.is_some() && self.crypto_checked.is_none() {
            ("Проверка КриптоПро…", "Checking CryptoPro…")
        } else if self.startup_files.is_some() {
            (
                "Проверка сохранённых настроек и отчётов…",
                "Checking saved settings and reports…",
            )
        } else {
            return None;
        };
        Some(if ru { status.0 } else { status.1 })
    }

    fn refresh_package_display(&mut self) -> Option<String> {
        let key = Arc::as_ptr(&self.package) as usize;
        if self.package_status.key != key {
            self.package_status = PackageDisplay {
                key,
                ..Default::default()
            };
        }
        let mut package = report_package::try_lock(&self.package)?;
        self.package_status.error = package.packaging_error().is_some();
        if let Some(session) = package.session() {
            if self.package_status.session_id.as_deref() != Some(session.session_id.as_str()) {
                self.package_status.session_id = Some(session.session_id.clone());
            }
        } else {
            self.package_status.session_id = None;
        }
        package.take_markdown_error()
    }

    fn protected_exit_step(&self) -> Option<ExitStep> {
        if self.repair_busy()
            || self.repair_center.mutating
            || self.repair_center.active_op.as_ref().is_some_and(CenterOp::supervised)
            || self.shell_update.is_some() && self.shell_rx.is_some()
            || self.drive_optimizer.running()
            || self.reliability_ui.mutating
        {
            Some(ExitStep::WaitingForRepair)
        } else if self.cleanup_mutating()
            || self.dump_manager.cleaning()
            || self.privacy_ui.changing()
        {
            Some(ExitStep::WaitingForCleanup)
        } else if self.install_rx.is_some()
            || self
                .hardware_support
                .operation
                .is_some_and(crate::hardware_support::Operation::is_install)
        {
            Some(ExitStep::WaitingForInstall)
        } else {
            None
        }
    }

    fn stop_exit_readers(&mut self) {
        self.terminal = None;
        #[cfg(not(test))]
        self.shutdown(&engine::SHUTDOWN);
        #[cfg(test)]
        self.shutdown(&std::sync::atomic::AtomicBool::new(false));
        self.ai_analysis.cancel.store(true, Ordering::Release);
        self.repair_center.space.cancel();
        if !self.repair_center.mutating {
            self.repair_center.cancel.store(true, Ordering::Release);
        }
        if let BenchmarkUiState::Running { cancel, .. } = &self.benchmark_state {
            cancel.store(true, Ordering::Release);
        }
        self.maintenance.stop();
        self.smart_clean.stop();
        self.dump_manager.cancel_read();
        self.drive_optimizer.stop_storage();self.drive_optimizer.stop_observation();
        self.powerlab.stop();
    }

    // Only the operations already in flight are polled. Closing never dispatches
    // automatic follow-up diagnostics, starts an installer or commits a repair plan.
    fn poll_exit_operations(&mut self, ctx: &egui::Context) {
        self.poll_repair();
        self.poll_repair_center();
        if self.shell_rx.is_some(){ self.poll_admin_shell(); }
        self.poll_reliability();
        self.poll_drive_optimizer(ctx);
        self.hardware_support.queued = None;
        self.poll_hardware_support();
        self.poll_install();
        self.privacy_ui.poll();
        self.maintenance.pump();
        self.smart_clean.pump();
        self.dump_manager.pump();
        self.powerlab.pump();
        self.poll_session_zip_with_followup(false);
    }

    fn start_exit_jobs(&mut self, ctx: &egui::Context) -> ExitJobs {
        self.stop_exit_readers();
        // The monitor keeps ownership of its worker, job and any AIDA64 it
        // started. Its waits and the durable writes stay off the UI thread.
        let mut monitor = std::mem::take(&mut self.powerlab);
        let sampler = ExitJob::run(ctx, move || {
            lifecycle::measure(Log::Shutdown, "powerlab-and-aida64", || monitor.shutdown())
        });
        let pending = self.is_running()
            || self.dump_manager.busy()
            || self.sensor_reports.iter().any(|request| !request.saved)
            || !self.drive_inventory_receipts.is_empty();
        let mut packages = vec![(Arc::clone(&self.package), pending)];
        for package in self
            .op_packages
            .values()
            .chain(self.sensor_reports.iter().map(|report| &report.package))
            .chain(
                self.assessments
                    .values()
                    .filter_map(|entry| entry.package.as_ref()),
            )
        {
            if !packages
                .iter()
                .any(|(known, _)| Arc::ptr_eq(known, package))
            {
                packages.push((Arc::clone(package), false));
            }
        }
        let client = self.client_name.trim().to_owned();
        let save_client = client != self.saved_client_name;
        let root = self.language_pref_dir.clone();
        let save = ExitJob::run(ctx, move || {
            let saved = !save_client
                || lifecycle::measure(Log::Shutdown, "write-client-setting", || {
                    write_client_name(&root, &client)
                })
                .is_ok();
            lifecycle::measure(Log::Shutdown, "finish-markdown", || {
                let started = Instant::now();
                let mut complete = saved;
                for (package, pending) in packages {
                    loop {
                        if let Some(mut report) = report_package::try_lock(&package) {
                            lifecycle::event(
                                Log::Shutdown,
                                "report-lock",
                                "acquired",
                                Some(started.elapsed()),
                            );
                            let pending = pending
                                || report.needs_finalize()
                                || report.packaging_error().is_some();
                            report.finish_markdown(pending);
                            complete &= report.take_markdown_error().is_none();
                            break;
                        }
                        if started.elapsed() >= Duration::from_secs(2) {
                            lifecycle::event(
                                Log::Shutdown,
                                "report-lock",
                                "timeout",
                                Some(started.elapsed()),
                            );
                            complete = false;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    if started.elapsed() >= Duration::from_secs(5) {
                        return false;
                    }
                }
                complete
            })
        });
        ExitJobs {
            since: Instant::now(),
            monitor: sampler,
            save,
        }
    }

    // Return true while normal dispatch and input handling must be suspended.
    fn advance_exit(&mut self, ctx: &egui::Context) -> bool {
        let close = ctx.input(|i| i.viewport().close_requested());
        if self.exit_request.as_ref().is_some_and(|exit| exit.accepted) {
            return true;
        }
        if close && self.exit_request.is_none() && self.page == Page::Repair {
            let r = &mut self.repair_center;
            let handled = if r.plan.is_some() {
                r.cancel_plan = true;
                true
            } else if self.maintenance.hosts.open {
                self.maintenance.hosts.open = false;
                true
            } else if r.log.take().is_some() {
                true
            } else if r.space.open {
                r.space.open = false;
                true
            } else if r.detail.take().is_some() {
                true
            } else if r.history_open {
                r.history_open = false;
                true
            } else {
                false
            };
            if handled {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.request_repaint();
                return false;
            }
        }
        if !close && self.exit_request.is_none() {
            return false;
        }
        if close {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        let report_busy = self.session_zip_job.is_some() || self.powerlab.saving();
        let waiting = self
            .protected_exit_step()
            .or(report_busy.then_some(ExitStep::WaitingForReport));
        let mut exit = self.exit_request.take().unwrap_or_else(|| {
            ExitRequest::new(Instant::now(), waiting.unwrap_or(ExitStep::Readers))
        });
        if exit.jobs.is_none() {
            if let Some(step) = waiting
                && (step != ExitStep::WaitingForReport
                    || exit.since.elapsed() < Duration::from_secs(4))
            {
                exit.update(step);
                self.poll_exit_operations(ctx);
                self.exit_request = Some(exit);
                ctx.request_repaint_after(Duration::from_millis(33));
                return true;
            }
            if report_busy {
                lifecycle::mark(Log::Shutdown, "report-export-timeout");
                if let Some(cancel) = self
                    .session_zip_job
                    .as_ref()
                    .and_then(|job| job.cancel_markdown.as_ref())
                {
                    cancel.store(true, std::sync::atomic::Ordering::Release);
                }
            }
            exit.update(ExitStep::Readers);
            exit.jobs = Some(self.start_exit_jobs(ctx));
        }
        let jobs = exit.jobs.as_mut().unwrap();
        let monitor = jobs.monitor.poll();
        let saved = jobs.save.poll();
        let readers = if cfg!(test) {
            0
        } else {
            engine::active_background_children()
        };
        let ready = monitor.is_some() && saved.is_some() && readers == 0;
        if ready || jobs.since.elapsed() >= Duration::from_secs(11) {
            let clean = ready && monitor == Some(true) && saved == Some(true) && !report_busy;
            lifecycle::event(
                Log::Shutdown,
                "shutdown-total",
                if clean { "complete" } else { "incomplete" },
                Some(exit.since.elapsed()),
            );
            exit.update(ExitStep::Closing);
            if clean {
                lifecycle::set_shutdown_complete();
            } else {
                lifecycle::checkpoint("cleanup-incomplete");
            }
            exit.accepted = true;
            // Do not hide the window or force the process out. The renderer and
            // supervisor leave via the ordinary eframe shutdown path.
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            exit.update(if readers != 0 {
                ExitStep::Readers
            } else if monitor.is_none() {
                ExitStep::Monitoring
            } else {
                ExitStep::Saving
            });
        }
        self.exit_request = Some(exit);
        ctx.request_repaint_after(Duration::from_millis(33));
        true
    }

    fn finish_exit_callback(&mut self) {
        if !self.exit_request.as_ref().is_some_and(|exit| exit.accepted) {
            // OS session shutdown may bypass the close request. Cancel only
            // read-only workers and leave a recovery marker for open reports.
            if self.protected_exit_step().is_none() {
                self.stop_exit_readers();
            }
            lifecycle::checkpoint("exit-without-completed-cleanup");
        }
    }

    fn show_exit(&mut self, ctx: &egui::Context) {
        let Some(exit) = self.exit_request.as_ref() else {
            return;
        };
        if exit.since.elapsed() < Duration::from_secs(1) {
            return;
        }
        let ru = self.language == Language::Ru;
        let size = ui::dialog::fit(ctx.content_rect(), vec2(430., 148.));
        let id = egui::Id::new("app_shutdown");
        let cancel = ui::dialog::modal(ctx, id, size, false)
            .show(ctx, |ui| {
                let bounds = ui::dialog::surface(ui, size);
                let mut ui = ui::dialog::region(ui, "shutdown_body", bounds);
                ui.heading(
                    egui::RichText::new(if ru {
                        "Завершение работы"
                    } else {
                        "Closing WinDiag"
                    })
                    .color(ui::dialog::title_color(false)),
                );
                ui.add_space(8.);
                ui.label(exit.step.caption(ru));
                ui.add_space(8.);
                ui.horizontal(|ui| {
                    ui.spinner();
                    if exit.jobs.is_none() {
                        let (rect, _) =
                            ui.allocate_exact_size(vec2(120., 30.), egui::Sense::hover());
                        ui::satin::button(
                            ui,
                            rect,
                            id.with("return"),
                            if ru { "Вернуться" } else { "Return" },
                            None,
                            true,
                            ui::satin::TOOL,
                            15.,
                        )
                        .clicked()
                    } else {
                        false
                    }
                })
                .inner
            })
            .inner;
        if cancel {
            self.exit_request = None;
            lifecycle::mark(Log::Shutdown, "close-request-cancelled");
            lifecycle::checkpoint("dashboard-ready");
        }
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn close_request_survives_servicing_and_only_then_cancels_reads() {
        let mut app = WinStateDiagApp::default();
        let ctx = egui::Context::default();
        let (_keep_servicing_alive, servicing_result) = std::sync::mpsc::channel();
        app.repair_center.rx = Some(servicing_result);
        app.repair_center.active_op = Some(CenterOp::CheckVolume("C:".into()));
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        app.session_cancel = Some(Arc::clone(&cancel));

        app.exit_request = Some(ExitRequest::new(Instant::now(), ExitStep::WaitingForRepair));
        assert!(app.advance_exit(&ctx));
        assert!(!cancel.load(Ordering::Acquire));
        assert!(app.exit_request.as_ref().unwrap().jobs.is_none());

        app.repair_center.rx = None;
        app.repair_center.active_op = None;
        assert!(app.advance_exit(&ctx));
        assert!(cancel.load(Ordering::Acquire));
        assert!(app.exit_request.as_ref().unwrap().jobs.is_some());
    }

    #[test]
    fn twenty_idle_application_exit_cycles_finish_on_the_normal_path() {
        let ctx = egui::Context::default();
        let mut micros = Vec::new();
        for _ in 0..20 {
            let mut app = WinStateDiagApp::default();
            let started = Instant::now();
            app.exit_request = Some(ExitRequest::new(started, ExitStep::Readers));
            loop {
                assert!(app.advance_exit(&ctx));
                if app.exit_request.as_ref().unwrap().accepted {
                    break;
                }
                assert!(started.elapsed() < Duration::from_secs(3));
                std::thread::sleep(Duration::from_millis(5));
            }
            // This measures the app coordinator, not compositor/GUI or boot.
            micros.push(started.elapsed().as_micros());
        }
        println!("LIFECYCLE_COORDINATOR_IDLE_20_US={micros:?}");
    }

    #[test]
    fn busy_report_keeps_gui_alive_and_records_close_after_save() {
        let mut app = WinStateDiagApp::default();
        let ctx = egui::Context::default();
        let package = Arc::clone(&app.package);
        let held = report_package::lock(&package);
        let started = Instant::now();
        app.exit_request = Some(ExitRequest::new(started, ExitStep::Readers));
        assert!(app.advance_exit(&ctx));
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(!app.exit_request.as_ref().unwrap().accepted);
        drop(held);
        while !app.exit_request.as_ref().unwrap().accepted {
            assert!(started.elapsed() < Duration::from_secs(3));
            app.advance_exit(&ctx);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn shutdown_dialog_fits_compact_and_high_dpi_in_both_languages() {
        for dpi in [1., 1.25, 1.5] {
            for language in [Language::Ru, Language::En] {
                let mut app = WinStateDiagApp::default();
                app.language = language;
                let ctx = egui::Context::default();
                fonts::install(&ctx);
                ctx.run_ui(egui::RawInput::default(), |_| {})
                    .textures_delta
                    .clear();
                app.exit_request = Some(ExitRequest::new(
                    Instant::now() - Duration::from_secs(2),
                    ExitStep::WaitingForRepair,
                ));
                let screen = Rect::from_min_size(egui::Pos2::ZERO, vec2(1366., 768.) / dpi);
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ui| app.show_exit(ui.ctx()),
                );
                output.textures_delta.clear();
                assert!(!output.shapes.is_empty());
                let target = ui::dialog::fit(screen, vec2(430., 148.));
                assert!(screen.contains_rect(Rect::from_center_size(screen.center(), target)));
            }
        }
    }
}

fn write_client_name(root: &Path, value: &str) -> std::io::Result<()> {
    use std::io::Write;
    std::fs::create_dir_all(root)?;
    crate::diagnostic_markdown::write_atomic(&root.join("WinStateDiag.client"), true, |file| {
        file.write_all(value.as_bytes())
    })
}
