enum SessionZipAction {
    Open,
    ShareCounts,
    AiAnalysis,
    Poster,
    Compare(PathBuf),
    Snapshot,
    Copy,
    Finalize(report_package::FinalizationTicket),
    RefreshManifest,
}

struct SessionZipJob {
    package: SharedPackage,
    action: SessionZipAction,
    cancel_markdown: Option<Arc<AtomicBool>>,
    rx: Receiver<Result<(PathBuf, Option<crate::diagnostic_markdown::Published>), String>>,
}

impl WinStateDiagApp {
    fn unpacked_report_ready(&self) -> bool {
        self.package
            .try_lock()
            .is_ok_and(|p| p.has_unpacked_report())
    }

    fn prepare_session_zip(&mut self, action: SessionZipAction) -> bool {
        if self.session_zip_job.is_some() {
            return true;
        }
        if self.report_busy() || !self.unpacked_report_ready() {
            return false;
        }
        let package = Arc::clone(&self.package);
        let worker = Arc::clone(&package);
        let repaint = self.repaint.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.session_zip_job = Some(SessionZipJob {
            package,
            action,
            cancel_markdown: None,
            rx,
        });
        push_journal(
            &mut self.journal,
            "Упаковываю сохранённые материалы в ZIP…".into(),
        );
        std::thread::spawn(move || {
            let result = report_package::lock(&worker)
                .export_zip()
                .map(|path| (path, None));
            if tx.send(result).is_ok()
                && let Some(ctx) = repaint
            {
                ctx.request_repaint_of(egui::ViewportId::ROOT);
            }
        });
        true
    }

    fn poll_session_zip(&mut self) {
        self.poll_session_zip_with_followup(true);
    }

    fn poll_session_zip_with_followup(&mut self, follow_up: bool) {
        let Some(job) = &self.session_zip_job else {
            return;
        };
        let result = match job.rx.try_recv() {
            Ok(result) => result,
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                Err("Фоновая упаковка ZIP прервана.".into())
            }
        };
        let job = self.session_zip_job.take().expect("checked ZIP worker");
        if matches!(job.action, SessionZipAction::RefreshManifest) {
            if Arc::ptr_eq(&self.package, &job.package)
                && let Err(error) = result
            {
                self.push_notice(format!("[ERROR] manifest: {error}"));
            }
            return;
        }
        if let SessionZipAction::Finalize(ticket) = job.action {
            // A late result must never retire a newer operation's sensor
            // request or update its journal (including reuse of a session).
            self.sensor_reports
                .retain(|report| !report.saved || !Arc::ptr_eq(&report.package, &job.package));
            let current = Arc::ptr_eq(&self.package, &job.package)
                && report_package::try_lock(&job.package)
                    .is_some_and(|package| package.finalization_is_current(ticket));
            if current {
                let d = i18n::t(self.language);
                match result {
                    Ok((path, _)) if !path.as_os_str().is_empty() => {
                        push_journal(&mut self.journal, d.journal_report_finalized.to_string())
                    }
                    Ok(_) => {}
                    Err(error) => {
                        let message = d
                            .journal_report_finalize_failed_fmt
                            .replace("{error}", &error);
                        push_journal(&mut self.journal, format!("[ERROR] {message}"));
                    }
                }
            }
            return;
        }
        if !Arc::ptr_eq(&self.package, &job.package) {
            return;
        }
        let markdown = matches!(
            job.action,
            SessionZipAction::Snapshot | SessionZipAction::Copy
        );
        let (zip, receipt) = match result {
            Ok(saved) => saved,
            Err(error) => {
                let format = if markdown { "AI.md" } else { "ZIP" };
                self.push_notice(format!("{format}: {error}"));
                return;
            }
        };
        let ru = self.language == Language::Ru;
        let label = match (markdown, ru) {
            (true, true) => "Markdown сохранён",
            (true, false) => "Markdown saved",
            (false, true) => "ZIP сохранён",
            (false, false) => "ZIP saved",
        };
        let summary = receipt
            .map(|receipt| {
                let details = if receipt.status == "PARTIAL" {
                    if ru {
                        format!(
                            " · неполных источников: {} · «Отчёты» → AI.md, §03 и §30",
                            receipt.incomplete
                        )
                    } else {
                        format!(
                            " · incomplete sources: {} · Reports → AI.md, §03 and §30",
                            receipt.incomplete
                        )
                    }
                } else {
                    String::new()
                };
                if ru {
                    format!(
                        "{label} · {} · {} байт · источников: {}{details}",
                        receipt.status, receipt.bytes, receipt.sources
                    )
                } else {
                    format!(
                        "{label} · {} · {} bytes · {} sources{details}",
                        receipt.status, receipt.bytes, receipt.sources
                    )
                }
            })
            .unwrap_or_else(|| label.to_owned());
        push_journal(&mut self.journal, format!("{summary}: {}", zip.display()));
        if !follow_up {
            return;
        }
        match job.action {
            SessionZipAction::Snapshot | SessionZipAction::Copy => {
                self.push_notice(summary);
            }
            SessionZipAction::Open | SessionZipAction::ShareCounts => {
                #[cfg(not(test))]
                if let Err(error) = engine::open_containing_folder(&zip) {
                    self.push_notice(error);
                }
            }
            SessionZipAction::AiAnalysis => {
                self.prepare_ai_analysis(crate::ai_analysis::Source::Zip(zip))
            }
            SessionZipAction::Poster => self.launch_poster(zip, None),
            SessionZipAction::Compare(old) => self.start_repair_center(CenterOp::Compare(zip, old)),
            SessionZipAction::Finalize(_) | SessionZipAction::RefreshManifest => {
                unreachable!("background maintenance handled before routing")
            }
        }
    }

    fn queue_manifest_refresh(&mut self, system: String, hardware: String, evidence_revision: u64) {
        let package = Arc::clone(&self.package);
        let worker = Arc::clone(&package);
        let repaint = self.repaint.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.session_zip_job = Some(SessionZipJob {
            package,
            action: SessionZipAction::RefreshManifest,
            cancel_markdown: None,
            rx,
        });
        std::thread::spawn(move || {
            let result = lifecycle::measure(Log::Startup, "report-manifest-refresh", || {
                let mut package = report_package::lock(&worker);
                if package.evidence_revision() == evidence_revision {
                    package.refresh_states(&system, &hardware)
                } else {
                    Ok(false)
                }
            })
            .map(|_| (PathBuf::new(), None));
            if tx.send(result).is_ok()
                && let Some(ctx) = repaint
            {
                ctx.request_repaint_of(egui::ViewportId::ROOT);
            }
        });
    }

    fn queue_session_finalization(&mut self, package: SharedPackage, journal: Option<Vec<String>>) {
        if self.session_zip_job.is_some() {
            return;
        }
        let Some(ticket) =
            report_package::try_lock(&package).and_then(|mut report| report.reserve_finalization())
        else {
            return;
        };
        let worker = Arc::clone(&package);
        let repaint = self.repaint.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.session_zip_job = Some(SessionZipJob {
            package,
            action: SessionZipAction::Finalize(ticket),
            cancel_markdown: None,
            rx,
        });
        std::thread::spawn(move || {
            let result = {
                let mut package = report_package::lock(&worker);
                package
                    .run_finalization(ticket, journal.as_deref())
                    .map(|published| {
                        let path = if published {
                            package
                                .markdown_path()
                                .map(Path::to_path_buf)
                                .or_else(|| package.final_zip())
                                .unwrap_or_default()
                        } else {
                            PathBuf::new()
                        };
                        (path, None)
                    })
            };
            if tx.send(result).is_ok()
                && let Some(ctx) = repaint
            {
                ctx.request_repaint_of(egui::ViewportId::ROOT);
            }
        });
    }
    fn request_markdown_snapshot(&mut self, copy: Option<PathBuf>) {
        if self.session_zip_job.is_some() {
            return;
        }
        let available = self
            .package
            .try_lock()
            .is_ok_and(|p| p.markdown_path().is_some());
        if !available {
            return;
        }
        let pending = self.report_work_busy();
        let package = Arc::clone(&self.package);
        let worker = Arc::clone(&package);
        let repaint = self.repaint.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let action = if copy.is_some() {
            SessionZipAction::Copy
        } else {
            SessionZipAction::Snapshot
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.session_zip_job = Some(SessionZipJob {
            package,
            action,
            cancel_markdown: Some(Arc::clone(&cancel)),
            rx,
        });
        std::thread::spawn(move || {
            let result = report_package::lock(&worker)
                .snapshot_markdown_with_receipt(pending, copy.as_deref(), cancel)
                .map(|(path, receipt)| (path, Some(receipt)));
            if tx.send(result).is_ok()
                && let Some(ctx) = repaint
            {
                ctx.request_repaint_of(egui::ViewportId::ROOT);
            }
        });
    }

    fn share_diagnostic_counts(&mut self) {
        if self.session_zip_job.is_some() {
            return;
        }
        let Some(source) = self.package.try_lock().ok().and_then(|p| p.final_zip()) else {
            self.push_notice("ZIP unavailable".into());
            return;
        };
        let dir = self.reports_root.clone();
        let repaint = self.repaint.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.session_zip_job = Some(SessionZipJob {
            package: self.package.clone(),
            action: SessionZipAction::ShareCounts,
            rx,
            cancel_markdown: None,
        });
        std::thread::spawn(move || {
            let result = report_package::share_counts(&source, &dir).map(|p| (p, None));
            if tx.send(result).is_ok()
                && let Some(ctx) = repaint
            {
                ctx.request_repaint();
            }
        });
    }
    fn export_current_zip(&mut self) {
        if self.prepare_session_zip(SessionZipAction::Open) {
            return;
        }
        let archive = self.package.try_lock().ok().and_then(|p| p.final_zip());
        if let Some(zip) = archive {
            if !cfg!(test)
                && let Err(error) = engine::open_containing_folder(&zip)
            {
                self.push_notice(error);
            }
        } else if !self.report_busy() {
            // Retain the old verified-file path, including legacy sessions.
            self.open_final_report(&engine::open_report);
        }
    }
}
