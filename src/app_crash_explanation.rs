use super::*;

impl WinStateDiagApp {
    pub(super) fn analyzer_log_window(&mut self, ctx: &egui::Context) {
        if !self.crash.install_log_open {
            return;
        }
        let ru = self.language == Language::Ru;
        let lines = self.install_journal_lines();
        egui::Window::new(hardware_ui_text(
            ru,
            "Журнал установки WinDbg",
            "WinDbg installation log",
        ))
        .id(egui::Id::new("windbg_install_log"))
        .default_width(500.)
        .open(&mut self.crash.install_log_open)
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .max_height(360.)
                .show(ui, |ui| {
                    for line in lines {
                        ui.label(line);
                    }
                    if self.crash.install_log.is_empty() {
                        ui.label(hardware_ui_text(
                            ru,
                            "WinDbg обнаружен при проверке компьютера.",
                            "WinDbg was found during discovery.",
                        ));
                    } else {
                        ui.collapsing(
                            hardware_ui_text(ru, "Подробный журнал", "Full log"),
                            |ui| {
                                for line in &self.crash.install_log {
                                    ui.monospace(line);
                                }
                            },
                        );
                    }
                });
        });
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
