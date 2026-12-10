use super::*;

impl WinStateDiagApp {
    pub(super) fn analyzer_log_window(&mut self, ctx: &egui::Context) {
        use crate::dump_manager::analyzer::AnalyzerCheck;

        if !self.crash.install_log_open {
            return;
        }
        let ru = self.language == Language::Ru;
        let tr = |ru_label, en_label| hardware_ui_text(ru, ru_label, en_label);
        let lines = if self.crash.install_log.is_empty() {
            Vec::new()
        } else {
            self.install_journal_lines()
        };
        let mut open = self.crash.install_log_open;
        let mut action = None;
        let busy = self.crash.busy != CrashBusy::Idle
            || self.dump_manager.busy()
            || matches!(
                self.crash.install,
                InstallState::Running { .. } | InstallState::Verifying
            );
        let ready = matches!(
            self.dump_manager.analyzer_check(),
            Some(AnalyzerCheck::Ready { .. })
        );
        let title = if ready {
            tr("Анализатор CDB", "CDB analyzer")
        } else {
            tr("Установка анализатора дампов", "Install the dump analyzer")
        };
        egui::Window::new(title)
            .id(egui::Id::new("windbg_install_log"))
            .default_width(500.)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .open(&mut open)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(360.)
                    .show(ui, |ui| {
                        if !ready {
                            ui.add(egui::Label::new(tr(
                                "Для расширенного анализа аварий Windows используется Microsoft CDB. WinDiag проверяет установленный компонент и предлагает официальный пакет WinDbg.",
                                "Advanced Windows crash analysis uses Microsoft CDB. WinDiag checks the installed component and offers the official WinDbg package."
                            )).wrap());
                        }
                        if let Some(progress) = self.install_vm().filter(|vm| vm.running) {
                            if let Some(percent) = progress.percent {
                                ui.add(egui::ProgressBar::new(f32::from(percent) / 100.).show_percentage());
                            } else {
                                ui.spinner();
                            }
                            if let Some((title, _)) = progress.lines.iter().find(|(_, stage)| *stage == StageMark::Active) {
                                ui.label(title);
                            }
                        }
                        let retry = match self.dump_manager.analyzer_check() {
                            Some(AnalyzerCheck::Ready { path, version }) => {
                                ui.label(format!("{} {version}", tr("Версия CDB", "CDB version")));
                                ui.label(tr("Путь к анализатору", "Analyzer path"));
                                ui.add(egui::Label::new(path).wrap().selectable(true));
                                ui.label(tr(
                                    "Проверка пройдена · cdb -version, код 0",
                                    "Check passed · cdb -version, exit code 0",
                                ));
                                ui.label(tr("Подпись Microsoft проверена", "Microsoft signature verified"));
                                Some((tr("Проверить повторно", "Check again"), Action::RefreshCrashOverview))
                            }
                            Some(AnalyzerCheck::Missing) => {
                                ui.label(tr("Анализатор отсутствует", "Analyzer missing"));
                                Some((
                                    tr("Установить анализатор", "Install analyzer"),
                                    Action::InstallAnalyzer,
                                ))
                            }
                            Some(AnalyzerCheck::Damaged { reason, .. }) => {
                                ui.label(tr(
                                    "Проверка анализатора завершилась ошибкой",
                                    "Analyzer check failed",
                                ));
                                ui.add(egui::Label::new(reason).wrap());
                                Some((
                                    tr("Восстановить анализатор", "Repair analyzer"),
                                    Action::RestoreAnalyzer,
                                ))
                            }
                            state => {
                                if let Some(AnalyzerCheck::Unavailable(reason)) = state {
                                    ui.add(egui::Label::new(reason).wrap());
                                } else {
                                    ui.label(tr(
                                        "Проверка CDB ещё не завершена",
                                        "CDB has not been checked yet",
                                    ));
                                }
                                Some((
                                    tr("Повторить проверку", "Retry check"),
                                    Action::RefreshCrashOverview,
                                ))
                            }
                        };
                        if let InstallState::Failed(reason) = &self.crash.install {
                            ui.add(
                                egui::Label::new(format!(
                                    "{} · {reason}",
                                    tr("Ошибка установки", "Installation failed")
                                ))
                                .wrap(),
                            );
                        }
                        if let Some((label, retry)) = retry
                            && ui.add_enabled(!busy, egui::Button::new(label)).clicked()
                        {
                            action = Some(retry);
                        }
                        if !ready {
                            ui.hyperlink_to(
                                tr("Официальные варианты установки Microsoft", "Official Microsoft installation options"),
                                "https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/debugger-download-tools",
                            );
                        }
                        for line in lines {
                            ui.label(line);
                        }
                        if !self.crash.install_log.is_empty() {
                            ui.collapsing(
                                tr("Журнал отладчика", "Debugger log"),
                                |ui| {
                                    for line in &self.crash.install_log {
                                        ui.monospace(line);
                                    }
                                },
                            );
                        }
                    });
            });
        self.crash.install_log_open = open;
        if let Some(action) = action {
            self.apply(action);
        }
    }

    pub(super) fn crash_explanation_ui(&mut self, ui: &mut egui::Ui) {
        let ru = self.language == Language::Ru;
        let d = i18n::t(self.language);
        let tr = |a, b| hardware_ui_text(ru, a, b);
        let items = &self.crash.analyses;
        let mut index = self.crash.selected_dump.min(items.len().saturating_sub(1));
        if items.len() > 1 {
            egui::ComboBox::from_id_salt("crash_explanation_dump")
                .selected_text(&items[index].dump.name)
                .show_ui(ui, |ui| {
                    for (i, item) in items.iter().enumerate() {
                        ui.selectable_value(&mut index, i, &item.dump.name);
                    }
                });
        }
        self.crash.selected_dump = index;
        let Some(a) = items.get(index) else {
            return;
        };
        let result = a.explain(ru);
        details::section_title(ui, tr("Что произошло", "What happened"));
        ui.label(&result.happened);
        for fact in &result.facts {
            ui.label(fact);
        }
        details::section_title(
            ui,
            tr("Что известно о причине", "What is known about the cause"),
        );
        ui.label(&result.cause);
        ui.label(format!(
            "{} · {}",
            tr("Уверенность в причине", "Cause confidence"),
            result.confidence
        ));
        if result.driver.is_some() {
            for evidence in a.linked.iter().take(3) {
                ui.label(format!(
                    "{} · {} ×{}",
                    evidence.device,
                    evidence.kind.code(),
                    evidence.count.max(1)
                ));
            }
        }
        if !result.limits.is_empty() {
            details::section_title(ui, tr("Ограничения", "Limitations"));
            for limit in &result.limits {
                ui.label(limit);
            }
        }
        details::section_title(ui, tr("Что проверить дальше", "What to check next"));
        ui.label(&result.next);
        egui::CollapsingHeader::new(tr("Технические данные WinDbg", "WinDbg technical data"))
            .id_salt(("crash_technical", index))
            .show(ui, |ui| {
                for (key, value) in crash_analysis_rows(a, d, ru) {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(key);
                        ui.label(value);
                    });
                }
                if !a.parsed.stack_text.is_empty() {
                    ui.strong("STACK_TEXT");
                    for line in &a.parsed.stack_text {
                        ui.monospace(line);
                    }
                }
                if let Some(driver) = &a.resolution {
                    for line in crash_dump::resolution_lines(driver, ru) {
                        ui.label(line);
                    }
                }
                if let Some(info) = &a.module_info {
                    ui.collapsing(format!("lmvm {}", info.module), |ui| {
                        ui.monospace(&info.raw);
                    });
                }
                ui.collapsing(tr("Полный вывод cdb", "Full cdb output"), |ui| {
                    ui.monospace(&a.raw_output);
                });
            });
    }
}
