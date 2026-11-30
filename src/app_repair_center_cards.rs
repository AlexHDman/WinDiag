use crate::repair_center::{Operation as CenterOp, ResultRecord as CenterRecord};
type CenterJson = deep_checks::json::Value;

#[derive(Default)]
struct CenterActions {
    stage: Option<CenterOp>,
    run: Option<CenterOp>,
    repair: Option<(DeepCheck, bool, bool)>,
    select_source: bool,
    open_space: bool,
    compare: bool,
    shell: Option<PathBuf>,
    tool: Option<C8Action>,
}

impl RepairCenterState {
    fn latest(&self, filter: impl Fn(&CenterOp) -> bool) -> Option<&CenterRecord> {
        self.card_results
            .iter()
            .rev()
            .find_map(|(op, record)| filter(op).then_some(record))
    }

    fn snapshot_for(&self, op: &CenterOp) -> String {
        match op {
            CenterOp::VerifyPreviousWindows => self.previous_snapshot.clone(),
            CenterOp::UpdateCache => String::new(),
            CenterOp::RepairVolume(v) | CenterOp::ScheduleVolume(v) => {
                let prior = self.latest(|op| matches!(op, CenterOp::CheckVolume(p) if p == v));
                let serial = prior
                    .and_then(|r| crate::repair_center::parse(&r.raw))
                    .and_then(|v| {
                        v.get("Before").map(|b| {
                            crate::repair_center::field(b, "VolumeSerialNumber").to_owned()
                        })
                    });
                if let Some(serial) = serial {
                    let q = deep_checks::json::string;
                    format!(
                        "{{\"Volumes\":[{{\"Drive\":{},\"VolumeSerialNumber\":{}}}]}}",
                        q(v),
                        q(&serial)
                    )
                } else {
                    String::new()
                }
            }
            _ => self.snapshot.clone(),
        }
    }

    fn volume_plan_applicable(&self, op: &CenterOp) -> bool {
        use crate::repair_center::{field, parse};
        let (volume, expected) = match op {
            CenterOp::RepairVolume(v) => (v, "PROBLEMS_FOUND"),
            CenterOp::ScheduleVolume(v) => (v, "NEEDS_SCHEDULE"),
            _ => return true,
        };
        self.latest(|op| matches!(op,
            CenterOp::CheckVolume(v) | CenterOp::RepairVolume(v) | CenterOp::ScheduleVolume(v) if v == volume))
            .and_then(|r| parse(&r.raw))
            .is_some_and(|v| field(&v,"Status") == expected)
    }
}

impl WinStateDiagApp {
    fn draw_c1(&mut self, ui: &mut egui::Ui, a: &mut CenterActions, ru: bool, busy: bool) {
        use crate::repair_center::{field, rows};
        let tr = |a, b| repair_extra_text(ru, a, b);
        repair_card(
            ui,
            "C1",
            tr(
                "Восстановление Windows и проверка диска",
                "Windows repair and disk check",
            ),
            |ui| {
                ui.columns(3, |columns| {
                for (cell, check) in columns.iter_mut().zip([DeepCheck::Dism, DeepCheck::Sfc, DeepCheck::Chkdsk]) {
                    egui::Frame::new().stroke(egui::Stroke::new(1., c::BORDER_NORMAL))
                        .corner_radius(8).inner_margin(10).show(cell, |ui| {
                        ui.set_width(ui.available_width());
                        ui.set_min_height(179.);
                        if check != DeepCheck::Chkdsk {
                            ui.strong(check.key());
                            self.draw_c1_windows(ui, a, ru, busy, check);
                        } else {
                            ui::paint::repair_section_title(ui, "C3", tr("Проверка диска (CHKDSK)", "Disk check (CHKDSK)"));
                            let volumes=self.repair_center.volume_inventory.as_ref().or(self.repair_center.analyzed.as_ref());
                            if let Some(v)=volumes {
                                egui::ComboBox::from_id_salt("repair_volume")
                                    .selected_text(if self.repair_center.volume.is_empty(){tr("Выбери том","Choose volume")}else{&self.repair_center.volume})
                                    .show_ui(ui, |ui| {
                                        for v in rows(v,"Volumes") {
                                            let drive=field(v,"Drive");
                                            if field(v,"FileSystem").eq_ignore_ascii_case("NTFS") {
                                                ui.selectable_value(&mut self.repair_center.volume,drive.into(),format!("{drive} · {} · NTFS",field(v,"Label")));
                                            }
                                        }
                                    });
                            } else {
                                if ui::paint::panel_primary(ui,tr("Проверка диска…","Check disk…"),!busy).clicked() {
                                    a.run=Some(CenterOp::VolumeInventory);
                                }
                            }
                            let volume=self.repair_center.volume.clone();
                            let scan=CenterOp::CheckVolume(volume.clone());
                            let repair=CenterOp::RepairVolume(volume.clone());
                            let schedule=CenterOp::ScheduleVolume(volume.clone());
                            if volumes.is_some()
                                && ui::paint::panel_primary(ui,tr("Проверить без исправлений","Check without repair"),!busy && scan.valid()).clicked()
                            {
                                a.run=Some(scan.clone());
                            }
                            ui.horizontal_wrapped(|ui| {
                                if self.repair_center.volume_plan_applicable(&repair) && ui.add_enabled(!busy,egui::Button::new(tr("Исправить…","Repair…"))).clicked() {
                                    a.stage=Some(repair.clone());
                                }
                                if self.repair_center.volume_plan_applicable(&schedule) && ui.add_enabled(!busy,egui::Button::new(tr("При перезагрузке…","At restart…"))).clicked() {
                                    a.stage=Some(schedule.clone());
                                }
                            });
                            let vol_ops = |op: &CenterOp| matches!(op, CenterOp::CheckVolume(v) | CenterOp::RepairVolume(v) | CenterOp::ScheduleVolume(v) if v == &volume);
                            let live = self.repair_center.latest(vol_ops).cloned();
                            let persisted = self.repair_center.saved_history.as_ref().and_then(|h| {
                                rows(h,"Entries").iter().find(|row| {
                                    row.get("metadata").is_some_and(|m| field(m,"target")==volume
                                        && field(m,"kind")=="ScheduleVolume")
                                })
                            });
                            let mut history = None;
                            if let Some(row) = persisted {
                                let detail = field(row,"boot_detail");
                                if live.as_ref().is_none_or(|r|r.directory==Path::new(field(row,"directory"))) {
                                    history=Some(CenterRecord { directory:PathBuf::from(field(row,"directory")), raw:if detail.is_empty() {field(row,"detail")}else{detail}.into(), error:None });
                                }
                            }
                            let current=history.as_ref().or(live.as_ref());
                            if self.center_card_progress(ui,ru,vol_ops) {
                                self.center_live_log_button(ui,ru);
                            } else if let Some(r)=current {
                                self.center_show_record(ui,r,ru);
                            } else {
                                ui.label(tr("Проверка ещё не выполнена","Not checked yet"));
                            }
                        }
                    });
                }
            });
                if busy {
                    let name = self
                        .repair_center
                        .active_op
                        .as_ref()
                        .map(|op| center_label(op, ru))
                        .or_else(|| {
                            self.repair_ui
                                .active
                                .as_ref()
                                .map(|(_, plan)| plan.check.key())
                        })
                        .unwrap_or(tr(
                            "диагностика или другой модуль",
                            "diagnostics or another module",
                        ));
                    ui.label(format!("{} {name}", tr("Выполняется", "Running")));
                }
            },
        );
    }

    fn draw_c1_windows(
        &mut self,
        ui: &mut egui::Ui,
        a: &mut CenterActions,
        ru: bool,
        busy: bool,
        check: DeepCheck,
    ) {
        use crate::repair_center::{field, parse};
        let tr = |a, b| repair_extra_text(ru, a, b);
        let op = CenterOp::CheckSystem(check);
        let check_label = format!("{} {}", tr("Проверить", "Check"), check.key());
        if ui::paint::panel_primary(ui, &check_label, !busy).clicked() {
            a.run = Some(op.clone());
        }
        let result = self.deep_check_at(check.step_index());
        let eligible = result.is_some_and(crate::repair::eligible);
        let report = self
            .repair_ui
            .reports
            .iter()
            .rev()
            .find(|r| r.plan.check == check);
        let reboot = report.is_some_and(|r| r.reboot);
        let report = report
            .filter(|_| check != DeepCheck::Dism || !self.repair_center.last_dism_was_check)
            .cloned();
        if self.repair_busy() {
            let progress = self
                .repair_ui
                .progress
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if progress.check == Some(check) {
                if check == DeepCheck::Dism {
                    ui.label(if progress.verifying {
                        tr(
                            "Повторная проверка хранилища",
                            "Rechecking the component store",
                        )
                    } else {
                        tr("Восстановление хранилища", "Restoring the component store")
                    });
                } else {
                    ui.label(crate::locale::text(ru, &progress.phase));
                }
                if let Some(t) = self.repair_center.started {
                    ui.label(format!(
                        "{} {} s",
                        tr("Прошло", "Elapsed"),
                        t.elapsed().as_secs()
                    ));
                }
                if check == DeepCheck::Dism {
                    crate::app::repair_ui::dism_progress_bar(ui, progress.percent, ru);
                } else {
                    crate::app::repair_ui::repair_progress_bar(
                        ui,
                        progress.percent,
                        c::BLUE_STATUS,
                    );
                }
                if let Some(dir) = self.repair_ui.directory.clone() {
                    center_log_button(ui, &mut self.repair_center, dir, "", ru);
                }
                return;
            }
        }
        if self.center_card_progress(ui, ru, |active| *active == op) {
            self.center_live_log_button(ui, ru);
            return;
        }
        if let Some(report) = report.as_ref() {
            let status = if check == DeepCheck::Sfc {
                let text = report.repair.as_ref().map_or(String::new(), |o| {
                    o.text
                        .to_lowercase()
                        .replace('ё', "е")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                });
                if [
                    "unable to fix some of them",
                    "could not repair some",
                    "не может восстановить некоторые",
                    "не удалось восстановить некоторые",
                ]
                .iter()
                .any(|marker| text.contains(marker))
                {
                    tr(
                        "Часть файлов восстановить не удалось",
                        "Some files could not be repaired",
                    )
                } else if report.status == "SUCCESS_VERIFIED"
                    && [
                        "successfully repaired them",
                        "успешно восстановила их",
                        "успешно их восстановила",
                    ]
                    .iter()
                    .any(|marker| text.contains(marker))
                {
                    tr(
                        "Файлы восстановлены и проверены",
                        "Files repaired and verified",
                    )
                } else {
                    center_status(&report.status, ru)
                }
            } else {
                center_status(&report.status, ru)
            };
            let tone = if report.status == "SUCCESS_VERIFIED" {
                c::GREEN_SUCCESS
            } else {
                c::YELLOW_WARNING
            };
            let completed = check == DeepCheck::Dism
                && !busy
                && report.status == "SUCCESS_VERIFIED"
                && report.verified == Some(CheckResult::Ok);
            if completed {
                ui.label(egui::RichText::new(format!("✓ {status}")).color(tone));
            } else {
                ui.label(egui::RichText::new(status).color(tone));
            }
            if let Some(dir) = self.repair_ui.directory.clone().map(|dir| {
                let base = report.operation_id();
                if dir.file_name().is_some_and(|name| name == base) {
                    dir
                } else {
                    dir.parent().unwrap_or(&dir).join(base)
                }
            }) {
                center_log_button(ui, &mut self.repair_center, dir, &report.text(), ru);
            }
        } else if let Some(record) = self.repair_center.latest(|action| *action == op).cloned() {
            let completed = check == DeepCheck::Dism
                && !busy
                && record.error.is_none()
                && parse(&record.raw).is_some_and(|v| field(&v, "Status") == "SYSTEM_CLEAN");
            if completed {
                let status = center_status("SYSTEM_CLEAN", ru);
                ui.label(egui::RichText::new(format!("✓ {status}")).color(c::GREEN_SUCCESS));
                center_log_button(
                    ui,
                    &mut self.repair_center,
                    record.directory,
                    &record.raw,
                    ru,
                );
            } else {
                self.center_show_record(ui, &record, ru);
            }
        } else if let Some(outcome) = result {
            ui.label(match outcome.result {
                CheckResult::Ok => tr("Нарушений не найдено", "No integrity issues found"),
                CheckResult::Attention => tr("Обнаружены нарушения", "Issues detected"),
                CheckResult::Error => tr("Ошибка проверки", "Check failed"),
                _ => tr("Результат не подтверждён", "Unconfirmed result"),
            });
        } else {
            ui.label(tr("Проверка ещё не выполнена", "Not checked yet"));
        }
        if ui
            .add_enabled(
                !busy && !reboot,
                egui::Button::new(format!("{} {}", tr("Исправить", "Repair"), check.key())),
            )
            .on_hover_text(if check == DeepCheck::Dism {
                tr(
                    "Запустить восстановление хранилища компонентов Windows",
                    "Start Windows component store repair",
                )
            } else {
                tr(
                    "Запустить восстановление системных файлов Windows",
                    "Start Windows system file repair",
                )
            })
            .on_disabled_hover_text(if reboot {
                tr("Требуется перезагрузка", "Restart required")
            } else {
                tr(
                    "Дождись завершения текущей операции",
                    "Wait for the current operation",
                )
            })
            .clicked()
        {
            a.repair = Some((check, false, false));
        }
        if check == DeepCheck::Dism && !reboot {
            let both = eligible
                && self
                    .deep_check_at(DeepCheck::Sfc.step_index())
                    .is_some_and(crate::repair::eligible);
            if both
                && ui
                    .add_enabled(!busy, egui::Button::new("DISM → SFC"))
                    .clicked()
            {
                a.repair = Some((check, true, false));
            }
            let source_error = report
                .as_ref()
                .and_then(|r| r.repair.as_ref())
                .and_then(|o| {
                    let output = o.text.to_ascii_lowercase();
                    ["0x800f081f", "0x800f0906", "0x800f0915", "0x800f0831"]
                        .into_iter()
                        .find(|code| output.contains(code))
                        .or_else(|| match o.code.map(|n| n as u32) {
                            Some(0x800f081f) => Some("0x800F081F"),
                            Some(0x800f0906) => Some("0x800F0906"),
                            Some(0x800f0915) => Some("0x800F0915"),
                            Some(0x800f0831) => Some("0x800F0831"),
                            _ => None,
                        })
                });
            if let Some(code) = source_error {
                ui.label(format!(
                    "{} {code}",
                    tr("Не найден источник", "Repair source missing")
                ));
            }
            egui::CollapsingHeader::new(tr("Источник install.wim", "install.wim source"))
                .default_open(source_error.is_some())
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(tr("Выбрать WIM…", "Choose WIM…")),
                            )
                            .clicked()
                        {
                            a.select_source = true;
                        }
                        ui.label(tr("Индекс редакции", "Image index"));
                        ui.add_enabled(
                            !busy,
                            egui::DragValue::new(&mut self.repair_center.wim_index).range(1..=999),
                        );
                    });
                    if !self.repair_center.wim_path.is_empty() {
                        ui.label(&self.repair_center.wim_path);
                    }
                    if ui
                        .add_enabled(
                            !busy && !self.repair_center.wim_path.is_empty(),
                            egui::Button::new(tr("Исправить с WIM", "Repair with WIM")),
                        )
                        .clicked()
                    {
                        a.repair = Some((check, both, true));
                    }
                });
        }
        if let Some(r) = self.repair_center.latest(|a| *a == op)
            && let Some(v) = parse(&r.raw)
            && field(&v, "Status") == "SYSTEM_UNKNOWN"
        {
            ui.label(tr(
                "Проверка не завершена или нет итоговой строки",
                "Check incomplete or terminal finding missing",
            ));
        }
    }

    fn draw_c2(&mut self, ui: &mut egui::Ui, a: &mut CenterActions, ru: bool, busy: bool) {
        use crate::repair_center::{field, number, parse, rows};
        let tr = |a, b| repair_extra_text(ru, a, b);
        repair_card(ui, "C2", "Windows Update", |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui::paint::panel_primary(
                    ui,
                    tr("Проверить Windows Update", "Check Windows Update"),
                    !busy,
                )
                .clicked()
                {
                    a.run = Some(CenterOp::UpdateCheck);
                }
                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new(tr("Ремонт Windows Update…", "Repair Windows Update…")),
                    )
                    .clicked()
                {
                    a.stage = Some(CenterOp::UpdateCache);
                }
                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new(tr("Повторить проверку", "Check again")),
                    )
                    .on_hover_text(tr(
                        "Локальная проверка и поиск через настроенный сервер обновлений",
                        "Local check and search through the configured update server",
                    ))
                    .clicked()
                {
                    a.run = Some(CenterOp::UpdateSearch);
                }
            });
            let update = |op: &CenterOp| {
                matches!(
                    op,
                    CenterOp::UpdateCheck | CenterOp::UpdateSearch | CenterOp::UpdateCache
                )
            };
            self.center_card_progress(ui, ru, update);
            let local = self.repair_center.latest(update).cloned();
            if let Some(r) = local.as_ref() {
                if let Some(value) = parse(&r.raw) {
                    let data = value.get("Local").unwrap_or(&value);
                    let coverage = field(data, "Status");
                    if matches!(coverage, "LOCAL_CHECKED" | "LOCAL_PARTIAL") {
                        ui.label(format!(
                            "{} {}",
                            tr("Локальные компоненты ·", "Local components ·"),
                            center_status(coverage, ru)
                        ));
                    }
                    ui.horizontal_wrapped(|ui| {
                        for s in rows(data, "Services") {
                            ui.label(format!(
                                "{} · {}",
                                field(s, "Name"),
                                center_service(field(s, "State"), ru)
                            ));
                        }
                    });
                    if let Some(cache) = data.get("Cache") {
                        ui.label(format!(
                            "{} {}",
                            tr("Кэш загрузок ·", "Download cache ·"),
                            size_label(cache, "Bytes", ru)
                        ));
                    }
                    if let Some(error) = data.get("LastError").filter(|v| **v != CenterJson::Null) {
                        ui.collapsing(
                            format!(
                                "{} {} · {}",
                                tr("Последняя ошибка", "Last recorded error"),
                                number(error, "Id").map_or(String::new(), |n| n.to_string()),
                                field(error, "TimeCreated")
                            ),
                            |ui| {
                                ui.label(field(error, "Message"));
                            },
                        );
                    }
                    match field(&value, "SearchStatus") {
                        "SUCCEEDED" => {
                            ui.label(format!(
                                "{} {}",
                                tr("Обновлений найдено:", "Updates found:"),
                                number(&value, "AvailableCount")
                                    .map_or("—".into(), |n| n.to_string())
                            ));
                        }
                        "" | "NOT_RUN" => {
                            ui.label(tr(
                                "Поиск обновлений не запускался",
                                "Online search not run",
                            ));
                        }
                        _ => {
                            ui.label(format!(
                                "{} · {} {}",
                                tr("Поиск не подтверждён", "Search not confirmed"),
                                field(&value, "SearchHResult"),
                                field(&value, "SearchError")
                            ));
                        }
                    }
                }
                self.center_show_record(ui, r, ru);
            } else if self
                .repair_center
                .analyzed
                .as_ref()
                .is_some_and(|snapshot| {
                    rows(snapshot, "Errors").iter().any(|v| {
                        v.as_str().is_some_and(|t| {
                            t.starts_with("Windows Update:") || t.starts_with("Службы:")
                        })
                    })
                })
            {
                ui.colored_label(
                    c::YELLOW_WARNING,
                    tr(
                        "Проверка Windows Update неполная",
                        "Windows Update check incomplete",
                    ),
                );
            } else {
                ui.label(tr(
                    "Локальная проверка ещё не выполнена",
                    "Local check has not run",
                ));
            }
            if let Some(stored) = self
                .repair_center
                .latest(|op| *op == CenterOp::UpdateCache)
                .cloned()
                && local
                    .as_ref()
                    .is_none_or(|r| r.directory != stored.directory)
            {
                ui.label(tr("Последняя очистка кэша", "Last cache cleanup"));
                self.center_show_record(ui, &stored, ru);
            }
        });
    }

    fn draw_c4(&mut self, ui: &mut egui::Ui, a: &mut CenterActions, ru: bool, busy: bool) {
        use crate::repair_center::{CacheFile, field, parse, rows};
        let tr = |a, b| repair_extra_text(ru, a, b);
        repair_card(
            ui,
            "C4",
            tr("Очистка и обслуживание", "Cleanup and maintenance"),
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button(tr("Анализ места", "Space analysis")).clicked() {
                        a.open_space = true;
                    }
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(tr("Очистить WinSxS…", "Clean WinSxS…")),
                        )
                        .clicked()
                    {
                        a.stage = Some(CenterOp::ComponentCleanup);
                    }
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(tr("Анализ WinSxS", "Analyze WinSxS")),
                        )
                        .clicked()
                    {
                        a.run = Some(CenterOp::ComponentAnalysis);
                    }
                });
                ui.collapsing(
                    tr("Глубокая очистка WinSxS", "Advanced WinSxS cleanup"),
                    |ui| {
                        ui.label(crate::locale::text(
                            ru,
                            CenterOp::ComponentResetBase.consequences(),
                        ));
                        if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(tr("Выбрать ResetBase…", "Select ResetBase…")),
                            )
                            .clicked()
                        {
                            a.stage = Some(CenterOp::ComponentResetBase);
                        }
                    },
                );
                let previous = |op: &CenterOp| {
                    matches!(
                        op,
                        CenterOp::PreviousAnalysis
                            | CenterOp::PreviousWindowsCleanup
                            | CenterOp::VerifyPreviousWindows
                    )
                };
                ui.separator();
                ui.strong("Windows.old");
                let record = self.repair_center.latest(previous).cloned();
                let data = record.as_ref().and_then(|r| parse(&r.raw));
                let old = data.as_ref().and_then(|v| v.get("Previous"));
                let found =
                    old.is_some_and(|v| matches!(field(v, "Status"), "OBSERVED" | "PARTIAL"));
                if let Some(v) = old {
                    ui.label(format!(
                        "{} {} · {}",
                        tr("Предварительная оценка / остаток:", "Estimate / remaining:"),
                        size_label(v, "Bytes", ru),
                        center_footprint(field(v, "Status"), ru)
                    ));
                }
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(tr("Проверить Windows.old", "Check Windows.old")),
                        )
                        .clicked()
                    {
                        a.run = Some(CenterOp::PreviousAnalysis);
                    }
                    if found
                        && ui.button(tr("Открыть папку", "Open folder")).clicked()
                        && let Some(old) = old
                        && !field(old, "Path").is_empty()
                    {
                        a.shell = Some(PathBuf::from(field(old, "Path")));
                    }
                    if ui
                        .add_enabled(
                            !busy && found,
                            egui::Button::new(tr(
                                "Удалить предыдущую Windows…",
                                "Remove previous Windows…",
                            )),
                        )
                        .clicked()
                    {
                        a.stage = Some(CenterOp::PreviousWindowsCleanup);
                    }
                    if !self.repair_center.previous_snapshot.is_empty()
                        && ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(tr("Проверить результат", "Verify cleanup")),
                            )
                            .clicked()
                    {
                        a.run = Some(CenterOp::VerifyPreviousWindows);
                    }
                });
                if !self.repair_center.previous_snapshot.is_empty() {
                    ui.label(tr("В параметрах хранилища выбери «Предыдущие установки Windows». Вернись сюда для проверки.","Choose Previous Windows installation(s) in Storage settings, then return here to verify."));
                }
                if let Some(record) = record {
                    self.center_show_record(ui, &record, ru);
                }
                ui.separator();
                ui.strong(tr("Эскизы Windows", "Windows thumbnails"));
                if let Some(v) = &self.repair_center.analyzed {
                    let files = rows(v, "CacheFiles");
                    ui.collapsing(
                        tr("Выбрать эскизы Windows", "Select thumbnails"),
                        |ui| {
                            for f in files {
                                let path = field(f, "Path");
                                let mut selected = self.repair_center.caches.contains(path);
                                if ui.checkbox(&mut selected, path).changed() {
                                    if selected {
                                        self.repair_center.caches.insert(path.into());
                                    } else {
                                        self.repair_center.caches.remove(path);
                                    }
                                    self.repair_center.plan = None;
                                    self.repair_center.confirmed = false;
                                }
                            }
                        },
                    );
                    let chosen = files
                        .iter()
                        .filter(|f| self.repair_center.caches.contains(field(f, "Path")))
                        .collect::<Vec<_>>();
                    if !chosen.is_empty() {
                        let sizes = chosen
                            .iter()
                            .filter_map(|f| crate::repair_center::number(f, "Bytes"))
                            .collect::<Vec<_>>();
                        if sizes.len() == chosen.len() {
                            ui.label(format!(
                                "{} {}",
                                tr("Оценка выбранного:", "Selected estimate:"),
                                c4::bytes(sizes.iter().sum::<f64>() as u64, ru)
                            ));
                        }
                    }
                    if ui
                        .add_enabled(
                            !busy && !chosen.is_empty(),
                            egui::Button::new(tr(
                                "Очистить выбранные эскизы…",
                                "Clear selected thumbnails…",
                            )),
                        )
                        .clicked()
                    {
                        a.stage = Some(CenterOp::ThumbnailCleanup(
                            chosen
                                .iter()
                                .map(|f| CacheFile {
                                    path: field(f, "Path").into(),
                                    hash: field(f, "Hash").into(),
                                    identity: field(f, "Identity").into(),
                                })
                                .collect(),
                        ));
                    }
                } else {
                    ui.label(tr(
                        "Файлы эскизов появятся после общего анализа.",
                        "Thumbnail candidates appear after the system inventory.",
                    ));
                }
                if let Some(record) = self
                    .repair_center
                    .latest(|op| {
                        matches!(
                            op,
                            CenterOp::ComponentAnalysis
                                | CenterOp::ComponentCleanup
                                | CenterOp::ComponentResetBase
                        )
                    })
                    .cloned()
                {
                    self.center_show_record(ui, &record, ru);
                }
                if let Some(record) = self
                    .repair_center
                    .latest(|op| matches!(op, CenterOp::ThumbnailCleanup(_)))
                    .cloned()
                {
                    self.center_show_record(ui, &record, ru);
                }
            },
        );
    }

    fn draw_c5(&mut self, ui: &mut egui::Ui, a: &mut CenterActions, ru: bool, busy: bool) {
        use crate::repair_center::{Installer, field, parse, rows};
        let tr = |a, b| repair_extra_text(ru, a, b);
        repair_card(
            ui,
            "C5",
            tr(
                "Установка и удаление программ",
                "Install and uninstall programs",
            ),
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr("Найти программу", "Find a program"));
                    ui.text_edit_singleline(&mut self.repair_center.filter);
                    if ui.button("Intel Chipset Device Software").clicked() {
                        self.repair_center.filter = "Intel Chipset Device Software".into();
                        self.repair_center.product = None;
                    }
                });
                if let Some(v) = &self.repair_center.analyzed {
                    let filter = self.repair_center.filter.to_lowercase();
                    egui::ScrollArea::vertical()
                        .id_salt("repair-programs")
                        .max_height(108.)
                        .show(ui, |ui| {
                            for program in rows(v, "Programs")
                                .iter()
                                .filter(|p| field(p, "Name").to_lowercase().contains(&filter))
                            {
                                if ui
                                    .selectable_label(
                                        self.repair_center.product.as_ref() == Some(program),
                                        format!(
                                            "{} · {}",
                                            field(program, "Name"),
                                            field(program, "Version")
                                        ),
                                    )
                                    .clicked()
                                {
                                    self.repair_center.product = Some(program.clone());
                                }
                            }
                        });
                } else {
                    ui.label(tr(
                        "Список программ появится после общего анализа.",
                        "The program list appears after the system inventory.",
                    ));
                }
                if let Some(p) = &self.repair_center.product {
                    let id = field(p, "ProductCode").to_owned();
                    ui.label(format!(
                        "{} · {} · {}",
                        field(p, "Name"),
                        field(p, "Publisher"),
                        field(p, "Version")
                    ));
                    if id.is_empty() {
                        ui.label(tr(
                            "Подтверждённого MSI ProductCode нет",
                            "No verified MSI ProductCode",
                        ));
                    } else {
                        ui.monospace(format!("MSI ProductCode {id}"));
                    }
                    let latest=self.repair_center.latest(|op|matches!(op,CenterOp::AnalyzeProduct(code)|CenterOp::MsiRepair(code)|CenterOp::MsiRemove(code) if code==&id)).cloned();
                    let removed = latest
                        .as_ref()
                        .and_then(|r| parse(&r.raw))
                        .is_some_and(|v| field(&v, "Status") == "REMOVAL_VERIFIED");
                    ui.horizontal_wrapped(|ui| {
                        for (op, label) in [
                            (
                                CenterOp::AnalyzeProduct(id.clone()),
                                tr("Проверить пакет", "Inspect package"),
                            ),
                            (
                                CenterOp::MsiRepair(id.clone()),
                                tr("Восстановить…", "Repair…"),
                            ),
                            (CenterOp::MsiRemove(id), tr("Удалить…", "Uninstall…")),
                        ] {
                            if ui
                                .add_enabled(
                                    !busy && op.valid() && !removed,
                                    egui::Button::new(label),
                                )
                                .clicked()
                            {
                                if op.mutating() {
                                    a.stage = Some(op);
                                } else {
                                    a.run = Some(op);
                                }
                            }
                        }
                    });
                    if let Some(r) = latest {
                        if let Some(v) = parse(&r.raw) {
                            if let Some(p) = v.get("Package") {
                                ui.label(if field(p, "Status") == "IDENTITY_VERIFIED" {
                                    tr(
                                        "Локальный MSI совпадает с ProductCode",
                                        "Cached MSI matches the ProductCode",
                                    )
                                } else {
                                    tr("Локальный MSI не подтверждён", "Cached MSI not confirmed")
                                });
                            }
                            if v.get("After").is_some() {
                                ui.label(format!(
                                    "{} {}",
                                    tr(
                                        "Регистраций после операции:",
                                        "Registrations after operation:"
                                    ),
                                    rows(&v, "After").len()
                                ));
                            }
                        }
                        self.center_show_record(ui, &r, ru);
                    }
                }
                ui.collapsing(
                    tr("Установка из подписанного MSI", "Install from a signed MSI"),
                    |ui| {
                        if ui
                            .text_edit_singleline(&mut self.repair_center.installer_path)
                            .changed()
                        {
                            self.repair_center.installer = None;
                            self.repair_center.plan = None;
                            self.repair_center.confirmed = false;
                        }
                        let inspect =
                            CenterOp::AnalyzeInstaller(self.repair_center.installer_path.clone());
                        if ui
                            .add_enabled(
                                !busy && inspect.valid(),
                                egui::Button::new(tr(
                                    "Проверить пакет без установки",
                                    "Inspect without installing",
                                )),
                            )
                            .clicked()
                        {
                            a.run = Some(inspect);
                        }
                        if let Some(p) = &self.repair_center.installer {
                            ui.label(format!(
                                "{} · {} · {}",
                                field(p, "Name"),
                                field(p, "Version"),
                                field(p, "Publisher")
                            ));
                            let install = CenterOp::MsiInstall(Installer {
                                path: field(p, "Path").into(),
                                hash: field(p, "Hash").into(),
                                product: field(p, "ProductCode").into(),
                                name: field(p, "Name").into(),
                                publisher: field(p, "Publisher").into(),
                                version: field(p, "Version").into(),
                            });
                            if ui
                                .add_enabled(
                                    !busy && install.valid(),
                                    egui::Button::new(tr("Установить пакет…", "Install package…")),
                                )
                                .clicked()
                            {
                                a.stage = Some(install);
                            }
                        }
                    },
                );
                ui.collapsing(tr("Средства Microsoft","Microsoft troubleshooting"),|ui|{
                let os=self.repair_center.volume_inventory.as_ref();
                let workstation=os.is_some_and(|v|v.get("Workstation")==Some(&CenterJson::Bool(true)));
                let build=os.and_then(|v|crate::repair_center::number(v,"Build"));
                if workstation&&build.is_some_and(|n|n>=22000.){
                    ui.label(tr("Windows 11: используй «Установленные приложения» и рекомендации Microsoft. Старый diagcab здесь не предлагается.","Windows 11: use Installed apps and Microsoft’s current instructions."));
                    if ui.button(tr("Установленные приложения","Installed apps")).clicked(){a.shell=Some(PathBuf::from("ms-settings:appsfeatures"));}
                } else if workstation&&build.is_some_and(|n|(10240. ..22000.).contains(&n)) {
                    ui.label(tr("Windows 10: средство установки и удаления программ доступно на странице Microsoft.","Windows 10: the Program Install and Uninstall troubleshooter is available from Microsoft."));
                } else {
                    ui.label(tr("Совместимость мастера с этой системой не подтверждена.","Troubleshooter compatibility with this system is unconfirmed."));
                }
                if ui.button(tr("Официальная инструкция Microsoft","Microsoft instructions")).clicked(){
                    a.shell=Some(PathBuf::from("https://support.microsoft.com/en-us/windows/deployment/install-upgrade/fix-problems-that-block-programs-from-being-installed-or-removed"));
                }
            });
            },
        );
    }

    fn center_card_progress(
        &self,
        ui: &mut egui::Ui,
        ru: bool,
        applies: impl FnOnce(&CenterOp) -> bool,
    ) -> bool {
        if self
            .repair_center
            .active_op
            .as_ref()
            .is_none_or(|op| !applies(op))
        {
            return false;
        }
        let tr = |a, b| repair_extra_text(ru, a, b);
        let progress = self
            .repair_center
            .progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let dism = self.repair_center.active_op == Some(CenterOp::CheckSystem(DeepCheck::Dism));
        let phase = match (dism, progress.phase.as_str()) {
            (true, _) => tr("Проверка хранилища", "Checking the component store"),
            (false, "TOOL") => tr("Выполнение команды", "Running the command"),
            (false, "VERIFY") => tr("Проверка результата", "Verifying the result"),
            (false, "SEARCH") => tr("Поиск обновлений", "Searching for updates"),
            _ => tr(
                "Сбор данных и проверка условий",
                "Collecting data and checking prerequisites",
            ),
        };
        let elapsed = self
            .repair_center
            .started
            .map_or(0, |t| t.elapsed().as_secs());
        ui.label(format!("{phase} · {elapsed} {}", tr("с", "s")));
        if dism {
            crate::app::repair_ui::dism_progress_bar(ui, progress.percent, ru);
        } else {
            crate::app::repair_ui::repair_progress_bar(ui, progress.percent, c::BLUE_STATUS);
        }
        ui.ctx().request_repaint_after(Duration::from_millis(180));
        true
    }

    fn center_show_record(&mut self, ui: &mut egui::Ui, record: &CenterRecord, ru: bool) {
        use crate::repair_center::{field, parse};
        let tr = |a, b| repair_extra_text(ru, a, b);
        if let Some(v) = parse(&record.raw) {
            let status = field(&v, "Status");
            let color = if matches!(
                status,
                "REPAIR_VERIFIED"
                    | "SYSTEM_CLEAN"
                    | "DISK_CLEAN"
                    | "CLEANUP_VERIFIED"
                    | "REMOVAL_VERIFIED"
            ) {
                c::GREEN_SUCCESS
            } else if matches!(
                status,
                "FAILED"
                    | "PARTIAL"
                    | "SYSTEM_UNKNOWN"
                    | "DISK_UNKNOWN"
                    | "PROBLEMS_FOUND"
                    | "SCHEDULE_UNVERIFIED"
            ) {
                c::YELLOW_WARNING
            } else {
                c::TEXT_BODY
            };
            ui.label(egui::RichText::new(center_status(status, ru)).color(color));
            if !field(&v, "Error").is_empty() {
                ui.label(field(&v, "Error"));
            }
            if !field(&v, "FreeSpaceDelta").is_empty() {
                let raw = field(&v, "FreeSpaceDelta");
                if let Ok(delta) = raw.parse::<i64>() {
                    ui.label(format!(
                        "{} {}{}",
                        tr("Изменение свободного места:", "Free space change:"),
                        if delta < 0 { "−" } else { "+" },
                        c4::bytes(delta.unsigned_abs(), ru)
                    ));
                }
            }
            if !field(&v, "ProcessedBytes").is_empty() {
                ui.label(format!(
                    "{} {}",
                    tr("Размер очищенных файлов:", "Cleaned file size:"),
                    size_label(&v, "ProcessedBytes", ru)
                ));
            }
            if !field(&v, "PreservedCache").is_empty() {
                ui.label(tr(
                    "Старая папка сохранена · освобождено 0 байт",
                    "Old cache retained · 0 bytes reclaimed",
                ));
            }
        } else {
            ui.label(crate::locale::text(ru, &record_outcome(record)));
        }
        center_log_button(
            ui,
            &mut self.repair_center,
            record.directory.clone(),
            &record.raw,
            ru,
        );
    }

    fn center_live_log_button(&mut self, ui: &mut egui::Ui, ru: bool) {
        let dir = self.repair_center.active_directory.clone();
        if let Some(dir) = dir {
            center_log_button(ui, &mut self.repair_center, dir, "", ru);
        }
    }

    fn draw_c6(&mut self, ui: &mut egui::Ui, a: &mut CenterActions, ru: bool, busy: bool) {
        let tr = |a, b| repair_extra_text(ru, a, b);
        repair_card(
            ui,
            "C6",
            tr("Ход выполнения", "Operation progress"),
            |ui| {
                if let Some(p) = &self.repair_center.plan {
                    ui.strong(center_label(&p.operation, ru));
                    ui.label(format!(
                        "{} {}",
                        tr("Объект:", "Target:"),
                        crate::repair_center::plan_target(&p.operation)
                    ));
                    ui.label(center_consequences(&p.operation, ru));
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(
                            &mut self.repair_center.confirmed,
                            tr(
                                "Объект проверен. Разрешаю выбранный план.",
                                "I have checked the target and authorize this plan.",
                            ),
                        );
                        if ui::paint::panel_primary(
                            ui,
                            tr("Выполнить", "Run"),
                            !busy && self.repair_center.confirmed,
                        )
                        .clicked()
                        {
                            a.run = Some(p.operation.clone());
                        }
                        if ui.button(tr("Отмена", "Cancel")).clicked() {
                            self.repair_center.cancel_plan = true;
                        }
                    });
                } else if let Some(op) = self.repair_center.active_op.clone() {
                    ui.strong(format!(
                        "{} · {}",
                        center_label(&op, ru),
                        self.repair_center.target
                    ));
                    self.center_card_progress(ui, ru, |_| true);
                    ui.horizontal_wrapped(|ui| {
                        self.center_live_log_button(ui, ru);
                        if !self.repair_center.mutating
                            && ui.button(tr("Отменить проверку", "Cancel check")).clicked()
                        {
                            self.repair_center.cancel.store(true, Ordering::SeqCst);
                        }
                    });
                } else if self.repair_busy() {
                    if let Some((_, plan)) = self.repair_ui.active.as_ref() {
                        let progress = self
                            .repair_ui
                            .progress
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        let check = progress.check.unwrap_or(plan.check);
                        ui.strong(format!("{} · {}", check.key(), plan.drive));
                        ui.label(if progress.verifying {
                            tr("Повторная проверка", "Verifying the result")
                        } else if progress.phase.contains("UAC") {
                            tr(
                                "Ожидание разрешения Windows",
                                "Waiting for Windows permission",
                            )
                        } else {
                            tr("Восстановление Windows", "Restoring Windows")
                        });
                        if check == DeepCheck::Dism {
                            repair_ui::dism_progress_bar(ui, progress.percent, ru);
                        } else {
                            repair_ui::repair_progress_bar(ui, progress.percent, c::BLUE_STATUS);
                        }
                        if let Some(dir) = self.repair_ui.directory.clone() {
                            center_log_button(ui, &mut self.repair_center, dir, "", ru);
                        }
                    }
                } else if self.repair_center.space.rx.is_some() {
                    let p = self.repair_center.space.progress();
                    ui.label(format!(
                        "{} · {} · {}",
                        tr("Анализ места", "Space analysis"),
                        p.folder.display(),
                        p.files
                    ));
                    if ui.button(tr("Отмена", "Cancel")).clicked() {
                        self.repair_center.space.cancel();
                    }
                } else if self.repair_center.message.is_empty() {
                    ui.label(tr("Операция не запущена", "No operation running"));
                } else {
                    ui.label(crate::locale::text(ru, &self.repair_center.message));
                }
            },
        );
    }

    fn center_log_window(&mut self, ctx: &egui::Context, ru: bool) {
        let tr = |a, b| repair_extra_text(ru, a, b);
        let Some((dir, raw)) = &self.repair_center.log else {
            return;
        };
        let mut open = true;
        egui::Window::new(tr("Журнал операции", "Operation log"))
            .id(egui::Id::new("center-operation-log"))
            .open(&mut open)
            .default_width(590.)
            .show(ctx, |ui| {
                ui.label(dir.to_string_lossy());
                if ui
                    .button(tr("Открыть папку журнала", "Open log folder"))
                    .clicked()
                    && let Err(error) = crate::engine::shell_open_in(dir, None)
                {
                    ui.label(error);
                }
                egui::ScrollArea::vertical()
                    .max_height(420.)
                    .show(ui, |ui| {
                        let preview = raw
                            .char_indices()
                            .nth(16000)
                            .map_or(raw.as_str(), |(i, _)| &raw[..i]);
                        if !preview.is_empty() {
                            ui.monospace(preview);
                        }
                    });
            });
        if !open {
            self.repair_center.log = None;
        }
    }
}

fn center_log_button(
    ui: &mut egui::Ui,
    state: &mut RepairCenterState,
    dir: PathBuf,
    raw: &str,
    ru: bool,
) {
    if ui.button(repair_extra_text(ru, "Журнал", "Log")).clicked() {
        state.log = Some((dir, raw.to_owned()));
    }
}
fn size_label(value: &CenterJson, key: &str, ru: bool) -> String {
    crate::repair_center::number(value, key)
        .filter(|v| v.is_finite() && *v >= 0.)
        .map_or_else(
            || repair_extra_text(ru, "нет данных", "unavailable").into(),
            |n| c4::bytes(n as u64, ru),
        )
}
fn center_footprint(status: &str, ru: bool) -> &str {
    match status {
        "NOT_PRESENT" => repair_extra_text(ru, "отсутствует", "absent"),
        "PARTIAL" => repair_extra_text(ru, "оценка неполная", "partial estimate"),
        "OBSERVED" => repair_extra_text(ru, "найдено", "present"),
        _ => repair_extra_text(ru, "не удалось проверить", "unavailable"),
    }
}
fn center_service(status: &str, ru: bool) -> &str {
    match status {
        "Running" => repair_extra_text(ru, "работает", "running"),
        "Stopped" => repair_extra_text(ru, "остановлена", "stopped"),
        "UNKNOWN" => repair_extra_text(ru, "не удалось проверить", "unavailable"),
        _ => status,
    }
}
fn center_label(op: &CenterOp, ru: bool) -> &str {
    if ru {
        return op.label();
    }
    match op {
        CenterOp::Analyze => "System and program inventory",
        CenterOp::UpdateCheck => "Check Windows Update",
        CenterOp::UpdateSearch => "Search for updates",
        CenterOp::UpdateCache => "Clear download cache",
        CenterOp::CheckSystem(DeepCheck::Dism) => "DISM check",
        CenterOp::CheckSystem(DeepCheck::Sfc) => "SFC check",
        CenterOp::CheckSystem(DeepCheck::Chkdsk) | CenterOp::CheckVolume(_) => "Check disk",
        CenterOp::RepairVolume(_) => "Repair volume",
        CenterOp::ScheduleVolume(_) => "Schedule CHKDSK at restart",
        CenterOp::PreviousAnalysis => "Inspect Windows.old",
        CenterOp::PreviousWindowsCleanup => "Remove previous Windows",
        CenterOp::VerifyPreviousWindows => "Verify Windows.old cleanup",
        CenterOp::ComponentAnalysis => "Analyze WinSxS",
        CenterOp::ComponentCleanup => "Clean WinSxS",
        CenterOp::ComponentResetBase => "Clean WinSxS with ResetBase",
        CenterOp::ThumbnailCleanup(_) => "Clear selected thumbnails",
        CenterOp::MsiRepair(_) => "Repair MSI product",
        CenterOp::MsiRemove(_) => "Uninstall MSI product",
        CenterOp::MsiInstall(_) => "Install MSI package",
        CenterOp::AnalyzeProduct(_) => "Inspect MSI product",
        CenterOp::AnalyzeInstaller(_) => "Inspect MSI package",
        CenterOp::History => "Load history",
        CenterOp::VolumeInventory => "Load volumes",
        CenterOp::Compare(_, _) => "Compare diagnostic reports",
    }
}
fn center_consequences(op: &CenterOp, ru: bool) -> &str {
    if ru {
        return op.consequences();
    }
    match op {
        CenterOp::PreviousWindowsCleanup => {
            "Removing Windows.old prevents rollback to the previous Windows. Back up needed files. Select only the previous Windows installation in Storage settings, then verify the result here."
        }
        CenterOp::ComponentResetBase => {
            "ResetBase makes installed update packages permanent. Back up your system before continuing."
        }
        CenterOp::ComponentCleanup => {
            "DISM removes superseded Windows components. This may reduce rollback options for some updates."
        }
        CenterOp::RepairVolume(_) => {
            "CHKDSK changes the selected filesystem. Back up your data. Scheduling at restart requires separate consent."
        }
        CenterOp::ScheduleVolume(_) => {
            "Windows may check and repair this volume at startup. Back up your data and restart manually when ready."
        }
        CenterOp::UpdateCache => {
            "WinDiag preserves the download cache under a new name and restores the services. This does not free space."
        }
        CenterOp::MsiRepair(_) => {
            "Windows Installer repairs the selected product and may require the original installer."
        }
        CenterOp::MsiRemove(_) => {
            "Windows Installer removes the selected product. Product settings or data may be lost."
        }
        CenterOp::MsiInstall(_) => {
            "The selected signed package will install and may make system changes."
        }
        CenterOp::ThumbnailCleanup(_) => {
            "Only the selected thumbnail databases are removed. Windows regenerates them."
        }
        _ => "The selected operation checks existing data.",
    }
}
fn center_status(status: &str, ru: bool) -> &str {
    if ru {
        return crate::repair_center::status_label(status);
    }
    match status {
        "ANALYZED" => "Inventory complete",
        "PARTIAL" => "Incomplete · see the log",
        "LOCAL_CHECKED" => "Completed",
        "LOCAL_PARTIAL" => "Coverage incomplete",
        "UPDATE_SEARCHED" => "Update search completed",
        "CACHE_PRESERVED" => "Old cache retained · 0 bytes reclaimed",
        "NO_CACHE" => "Download cache not present",
        "COMPONENT_ANALYZED" => "Component store analysis completed",
        "CLEANUP_COMPLETED" => "Cleanup completed",
        "CLEANUP_VERIFIED" => "Cleanup verified",
        "PREVIOUS_ANALYZED" => "Previous Windows installation checked",
        "AWAITING_WINDOWS_CLEANUP" => "Waiting for cleanup in Storage settings",
        "SYSTEM_CLEAN" | "DISK_CLEAN" => "No issues found",
        "SYSTEM_UNKNOWN" | "DISK_UNKNOWN" => "Check result unconfirmed",
        "PROBLEMS_FOUND" => "Issues detected",
        "REPAIR_VERIFIED" | "SUCCESS_VERIFIED" => "Repaired and verified",
        "REBOOT_REQUIRED" => "Manual restart required",
        "NEEDS_SCHEDULE" => "Volume in use · check can be scheduled",
        "SCHEDULED" => "Scheduled · waiting for manual restart",
        "SCHEDULE_UNVERIFIED" => "Startup check result unconfirmed",
        "BOOT_CHECK_OBSERVED" => "Startup check observed · outcome unknown",
        "BOOT_REPAIRED" => "Startup check reported repairs",
        "REMOVAL_VERIFIED" => "Product removal verified",
        "BLOCKED" => "Start blocked",
        "FAILED" => "Operation failed",
        "VERIFICATION_FAILED" => "Executed · verification incomplete",
        "CANCELLED" => "Cancelled",
        "PRODUCT_ANALYZED" => "Selected MSI package inspected",
        "INSTALLER_ANALYZED" => "Package inspected",
        "COMPLETED_UNVERIFIED" => "Completed · repair unverified",
        _ => "Outcome unconfirmed",
    }
}
