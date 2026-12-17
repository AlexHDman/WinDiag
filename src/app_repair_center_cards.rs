use crate::repair_center::{Operation as CenterOp, ResultRecord as CenterRecord};
type CenterJson = deep_checks::json::Value;

#[derive(Default)]
struct CenterActions {
    stage: Option<CenterOp>,
    run: Option<CenterOp>,
    repair: Option<(DeepCheck, bool, bool)>,
    select_source: bool,
    open_space: bool,
    open_smart_clean: bool,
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
            CenterOp::UpdateCache | CenterOp::UpdateDeepCleanup | CenterOp::UpdateRepair => {
                String::new()
            }
            CenterOp::CheckVolume(_) => self
                .volume_inventory
                .as_ref()
                .map_or_else(String::new, crate::repair_center::render_json),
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
            .is_some_and(|v| field(&v,"Status") == expected
                && v.get("Before").is_some_and(|b|
                    !self.volume_serial.is_empty() && field(b,"VolumeSerialNumber") == self.volume_serial
                        && (field(b,"FileSystem").is_empty() || field(b,"FileSystem").eq_ignore_ascii_case("NTFS"))
                ))
    }
}

impl WinStateDiagApp {
    fn draw_c1_disk_details(
        &mut self,
        ui: &mut egui::Ui,
        a: &mut CenterActions,
        ru: bool,
        busy: bool,
    ) {
        use crate::repair_center::{field, parse, rows};
        let tr = |a, b| repair_extra_text(ru, a, b);
        let volume = self.repair_center.volume.clone();
        let serial = self.repair_center.volume_serial.clone();
        let repair = CenterOp::RepairVolume(volume.clone());
        let schedule = CenterOp::ScheduleVolume(volume.clone());
        let ops = |op: &CenterOp| {
            matches!(
                op, CenterOp::CheckVolume(v) | CenterOp::RepairVolume(v) | CenterOp::ScheduleVolume(v) if v == &volume
            )
        };
        use ui::satin::{self, Icon};
        let volumes = self.repair_center.volumes();
        setup_text(ui, tr("Выбор тома", "Select volume"));
        ui.horizontal_wrapped(|ui| {
            for candidate in &volumes {
                let label = format!("{} · {}", candidate.drive, candidate.caption(ru));
                if repair_option(
                    ui,
                    ("disk-settings", candidate.drive.as_str()),
                    &label,
                    &candidate.filesystem,
                    candidate.drive == volume,
                    184.,
                ) {
                    self.repair_center.select_volume(candidate);
                }
            }
        });
        if repair_button(
            ui,
            tr("Обновить список томов", "Refresh volumes"),
            Some(Icon::Refresh),
            satin::CONTROL,
            !busy,
        )
        .clicked()
        {
            a.run = Some(CenterOp::VolumeInventory);
        }
        let selected = self.repair_center.volume.clone();
        if selected != volume {
            return;
        }
        if volume.is_empty() {
            ui.label(tr(
                "Выбери доступный локальный том",
                "Choose an accessible local volume",
            ));
            return;
        }
        if let Some(v) = self
            .repair_center
            .volume_inventory
            .as_ref()
            .or(self.repair_center.analyzed.as_ref())
            .and_then(|inv| {
                rows(inv, "Volumes").iter().find(|row| {
                    field(row, "Drive") == volume && field(row, "VolumeSerialNumber") == serial
                })
            })
        {
            setup_text(ui, tr("Информация о томе", "Volume information"));
            egui::Grid::new("chkdsk-current-volume")
                .num_columns(2)
                .show(ui, |ui| {
                    for (label, key) in [
                        (tr("Файловая система", "File system"), "FileSystem"),
                        (tr("Общий объём", "Capacity"), "Size"),
                        (tr("Свободно", "Free"), "Free"),
                        (tr("Модель накопителя", "Drive model"), "PhysicalModel"),
                        ("BitLocker", "BitLocker"),
                        ("Dirty Bit", "DirtyBit"),
                    ] {
                        let raw = field(v, key);
                        let value = match (key, raw) {
                            (_, "") => tr("Нет данных", "Unavailable").into(),
                            ("Size" | "Free", n) => n.parse::<u64>().map_or_else(
                                |_| raw.into(),
                                |n| crate::space_analysis::bytes(n, ru),
                            ),
                            ("DirtyBit", "True") => tr("Установлен", "Set").into(),
                            ("DirtyBit", "False") => tr("Снят", "Clear").into(),
                            _ => raw.into(),
                        };
                        ui.label(label);
                        ui.label(value);
                        ui.end_row();
                    }
                });
        }
        if self.center_card_progress(ui, ru, ops) {
            self.center_live_log_button(ui, ru);
            return;
        }
        setup_text(ui, tr("Проверка и исправление", "Check and repair"));
        let check = CenterOp::CheckVolume(volume.clone());
        ui.label(egui::RichText::new(check.command_preview()).monospace());
        if repair_button(
            ui,
            &format!("{} {volume}", tr("Проверить", "Check")),
            Some(Icon::Play),
            satin::BLUE,
            !busy && !self.repair_center.volume_selection_lost,
        )
        .clicked()
        {
            a.run = Some(check);
        }
        ui.label(tr(
            "Онлайн-проверка NTFS может исправлять обнаруженные ошибки.",
            "An online NTFS scan can repair detected errors.",
        ));
        for (op, title) in [
            (repair, tr("Исправить…", "Repair…")),
            (schedule, tr("При перезагрузке…", "At restart…")),
        ] {
            let allowed = self.repair_center.volume_plan_applicable(&op);
            if repair_button(
                ui,
                title,
                Some(Icon::Shield),
                satin::VIOLET,
                !busy && allowed,
            )
            .on_disabled_hover_text(tr(
                "Требуется подтверждённое состояние выбранного тома",
                "A verified finding for the selected volume is required",
            ))
            .clicked()
                && allowed
            {
                a.stage = Some(op);
            }
        }
        let saved = self
            .repair_center
            .saved_history
            .as_ref()
            .and_then(|h| {
                rows(h, "Entries").iter().find(|row| {
                    row.get("metadata")
                        .is_some_and(|m| field(m, "kind") == "ScheduleVolume")
                        && parse(field(row, "detail"))
                            .and_then(|v| v.get("Before").cloned())
                            .is_some_and(|v| {
                                !serial.is_empty() && field(&v, "VolumeSerialNumber") == serial
                            })
                })
            })
            .map(|row| CenterRecord {
                directory: PathBuf::from(field(row, "directory")),
                raw: if field(row, "boot_detail").is_empty() {
                    field(row, "detail")
                } else {
                    field(row, "boot_detail")
                }
                .into(),
                error: None,
            });
        let latest = self
            .repair_center
            .latest(ops)
            .filter(|r| {
                !serial.is_empty()
                    && parse(&r.raw)
                        .and_then(|v| v.get("Before").cloned())
                        .is_some_and(|before| field(&before, "VolumeSerialNumber") == serial)
            })
            .cloned();
        if let Some(record) = latest.as_ref().or(saved.as_ref()) {
            self.center_show_record(ui, record, ru);
        } else {
            ui.label(tr("Проверка ещё не выполнена", "Not checked yet"));
        }
    }

    #[cfg(test)]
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
                    a.stage = Some(CenterOp::UpdateRepair);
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
                    CenterOp::UpdateCheck
                        | CenterOp::UpdateSearch
                        | CenterOp::UpdateCache
                        | CenterOp::UpdateDeepCleanup
                        | CenterOp::UpdateRepair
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

    fn draw_c4(
        &mut self,
        ui: &mut egui::Ui,
        a: &mut CenterActions,
        ru: bool,
        busy: bool,
        detail: RepairDetail,
    ) {
        use crate::repair_center::{field, parse};
        use ui::satin::{self, Icon};
        let tr = |r, e| repair_extra_text(ru, r, e);
        if detail == RepairDetail::Thumbnails {
            self.draw_thumbnail_files(ui, a, ru, busy);
            return;
        }
        if detail == RepairDetail::ComponentStore {
            repair_card(
                ui,
                "C3",
                tr("Хранилище компонентов WinSxS", "WinSxS component store"),
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if repair_button(
                            ui,
                            tr("Анализ WinSxS", "Analyze WinSxS"),
                            Some(Icon::Search),
                            satin::BLUE,
                            !busy,
                        )
                        .clicked()
                        {
                            a.run = Some(CenterOp::ComponentAnalysis);
                        }
                    });
                    let relevant = |op: &CenterOp| {
                        matches!(
                            op,
                            CenterOp::ComponentAnalysis
                                | CenterOp::StabilizationCheck
                                | CenterOp::ComponentCleanup
                                | CenterOp::ComponentResetBase
                        )
                    };
                    if self.repair_center.active_op!=Some(CenterOp::StabilizationCheck){self.center_card_progress(ui,ru,relevant);}
                    if let Some(record) = self.repair_center.latest(relevant).cloned() {
                        if let Some(result) = parse(&record.raw) {
                            let verification = result.get("Verification");
                            let effective = verification
                                .filter(|value| {
                                    crate::repair_center::number(value, "ExitCode") == Some(0.)
                                })
                                .or_else(|| {
                                    (field(&result, "Status") == "COMPONENT_ANALYZED")
                                        .then(|| result.get("Execution"))
                                        .flatten()
                                });
                            let effective =
                                effective.or_else(|| result.get("Checks")?.get("ComponentStore"));
                            if let Some(delta) = result.get("FreeSpaceDelta") {
                                ui.label(format!(
                                    "{} {}",
                                    tr(
                                        "Изменение свободного места на всём диске (байты):",
                                        "Observed volume-wide change (bytes):"
                                    ),
                                    crate::repair_center::render_json(delta)
                                ));
                            }
                            if let Some(fields) = effective
                                .and_then(|value| component_store_fields(field(value, "Output")))
                            {
                                egui::Grid::new("winsxs-observed-fields")
                                    .spacing(egui::vec2(12., 6.))
                                    .show(ui, |ui| {
                                        for (((ru_name, en_name), _), value) in
                                            COMPONENT_STORE_FIELDS.iter().zip(fields)
                                        {
                                            ui.label(tr(ru_name, en_name));
                                            ui.strong(
                                                value.unwrap_or(tr("Нет данных", "Unavailable")),
                                            );
                                            ui.end_row();
                                        }
                                    });
                            } else {
                                ui.label(tr(
                                    "Подтверждённого замера хранилища пока нет.",
                                    "Component store measurements are unavailable.",
                                ));
                            }
                            if verification.is_some()
                                && let Some(before) = self
                                    .repair_center
                                    .card_results
                                    .iter()
                                    .rev()
                                    .skip_while(|(_, entry)| entry.directory != record.directory)
                                    .skip(1)
                                    .find(|(op, _)| *op == CenterOp::ComponentAnalysis)
                                && let Some(result) = parse(&before.1.raw)
                                && let Some(execution) = result.get("Execution")
                                && let Some(prior) =
                                    component_store_fields(field(execution, "Output"))
                                && let Some(size) = prior[0]
                            {
                                ui.label(format!(
                                    "{} {size}",
                                    tr("Предыдущий замер:", "Previous measurement:")
                                ));
                            }
                        }
                        self.center_show_record(ui, &record, ru);
                    } else {
                        ui.label(tr(
                            "Начни с анализа хранилища компонентов.",
                            "Start by analyzing the component store.",
                        ));
                    }
                },
            );
            return;
        }
        repair_card(ui, "C4", "Windows.old", |ui| {
            let previous = |op: &CenterOp| {
                matches!(
                    op,
                    CenterOp::PreviousAnalysis
                        | CenterOp::PreviousWindowsCleanup
                        | CenterOp::VerifyPreviousWindows
                )
            };
            let record = self.repair_center.latest(previous).cloned();
            let data = record.as_ref().and_then(|r| parse(&r.raw));
            let old = data.as_ref().and_then(|v| v.get("Previous"));
            let found = old.is_some_and(|v| matches!(field(v, "Status"), "OBSERVED" | "PARTIAL"));
            ui.label(tr("Удаление предыдущей установки может лишить возможности вернуться к прежней Windows.", "Removing the previous installation can prevent going back to the previous version of Windows."));
            if let Some(old) = old {
                ui.label(field(old, "Path"));
                ui.label(format!(
                    "{} {} · {}",
                    tr("Размер:", "Size:"),
                    size_label(old, "Bytes", ru),
                    center_footprint(field(old, "Status"), ru)
                ));
                if let Some(rollback) = crate::repair_center::number(old, "RollbackDays") {
                    ui.label(format!(
                        "{} {rollback}",
                        tr("Окно возврата, дни:", "Rollback window, days:")
                    ));
                } else if found {
                    ui.label(tr(
                        "Возможность возврата не подтверждена.",
                        "Rollback availability has not been verified.",
                    ));
                }
            }
            ui.horizontal_wrapped(|ui| {
                if repair_button(
                    ui,
                    tr("Проверить Windows.old", "Check Windows.old"),
                    Some(Icon::Search),
                    satin::BLUE,
                    !busy,
                )
                .clicked()
                {
                    a.run = Some(CenterOp::PreviousAnalysis);
                }
                if let Some(old) = old.filter(|value| !field(value, "Path").is_empty())
                    && repair_button(
                        ui,
                        tr("Открыть папку", "Open folder"),
                        Some(Icon::Folder),
                        satin::BRONZE,
                        found,
                    )
                    .clicked()
                {
                    a.shell = Some(PathBuf::from(field(old, "Path")));
                }
                if repair_button(
                    ui,
                    tr("Удалить предыдущую Windows…", "Remove previous Windows…"),
                    Some(Icon::Trash),
                    satin::RED,
                    !busy && found,
                )
                .clicked()
                {
                    a.stage = Some(CenterOp::PreviousWindowsCleanup);
                }
                if !self.repair_center.previous_snapshot.is_empty()
                    && repair_button(
                        ui,
                        tr("Проверить результат", "Verify cleanup"),
                        Some(Icon::Refresh),
                        satin::CONTROL,
                        !busy,
                    )
                    .clicked()
                {
                    a.run = Some(CenterOp::VerifyPreviousWindows);
                }
            });
            if !self.repair_center.previous_snapshot.is_empty() {
                ui.label(tr("В параметрах хранилища выбери «Предыдущие установки Windows». После очистки вернись для проверки.", "In Storage settings, select Previous Windows installation(s). Return here after cleanup to verify."));
            }
            self.center_card_progress(ui, ru, previous);
            if let Some(record) = record {
                self.center_show_record(ui, &record, ru);
            }
        });
    }

    fn draw_thumbnail_files(
        &mut self,
        ui: &mut egui::Ui,
        a: &mut CenterActions,
        ru: bool,
        busy: bool,
    ) {
        use crate::repair_center::{field, number, parse, rows};
        use ui::satin::{self, Icon};
        let tr = |r, e| repair_extra_text(ru, r, e);
        let files = self
            .repair_center
            .analyzed
            .as_ref()
            .map_or_else(Vec::new, |value| rows(value, "CacheFiles").to_vec());
        let mut changed = false;
        let latest = self
            .repair_center
            .latest(|op| matches!(op, CenterOp::ThumbnailCleanup(_)))
            .cloned();
        let cleanup = latest.as_ref().and_then(|record| parse(&record.raw));
        let available = files
            .iter()
            .filter(|value| {
                cleanup.as_ref().is_none_or(|result| {
                    !rows(result, "DeletedFiles").iter().any(|deleted| {
                        ["Path", "Hash", "Identity"]
                            .iter()
                            .all(|key| field(deleted, key) == field(value, key))
                    })
                })
            })
            .collect::<Vec<_>>();
        ui.horizontal_wrapped(|ui| {
            if repair_button(
                ui,
                tr("Найти эскизы", "Find thumbnails"),
                Some(Icon::Search),
                satin::BLUE,
                !busy,
            )
            .clicked()
            {
                a.run = Some(CenterOp::Analyze);
            }
            if repair_button(
                ui,
                tr("Выбрать всё", "Select all"),
                Some(Icon::Check),
                satin::GREEN,
                !busy && !available.is_empty(),
            )
            .clicked()
            {
                changed = true;
                self.repair_center.caches = available
                    .iter()
                    .map(|file| field(file, "Path").to_owned())
                    .collect();
            }
            if repair_button(
                ui,
                tr("Снять выбор", "Clear selection"),
                Some(Icon::Clear),
                satin::BRONZE,
                !busy && !self.repair_center.caches.is_empty(),
            )
            .clicked()
            {
                changed = true;
                self.repair_center.caches.clear();
            }
            if repair_button(
                ui,
                tr("Обновить", "Refresh"),
                Some(Icon::Refresh),
                satin::CONTROL,
                !busy && self.repair_center.analyzed.is_some(),
            )
            .clicked()
            {
                a.run = Some(CenterOp::Analyze);
            }
        });
        if let Some(root) = available
            .first()
            .and_then(|file| Path::new(field(file, "Path")).parent())
        {
            ui.label(root.to_string_lossy());
        }
        let skipped = self
            .repair_center
            .analyzed
            .as_ref()
            .and_then(|value| number(value, "CacheSkipped"))
            .unwrap_or(0.);
        if skipped > 0. {
            ui.colored_label(
                satin::GOLD,
                format!(
                    "{} {skipped:.0}",
                    tr(
                        "Недоступные или неподтверждённые файлы:",
                        "Unavailable or unverified files:"
                    )
                ),
            );
        }
        if available.is_empty() {
            ui.label(if self.repair_center.analyzed.is_some() {
                tr(
                    "Подходящие базы эскизов не найдены.",
                    "No eligible thumbnail databases found.",
                )
            } else {
                tr(
                    "Нажми «Найти эскизы», чтобы получить список.",
                    "Select Find thumbnails to load the list.",
                )
            });
        } else {
            let height = (ui.available_height() - 172.).clamp(32., 545.);
            egui::Frame::new()
                .fill(satin::CARD.bottom)
                .stroke(egui::Stroke::new(1., satin::CARD.border))
                .inner_margin(8)
                .corner_radius(8)
                .show(ui, |ui| {
                    let labels = [
                        tr("Файл", "File"),
                        tr("Размер", "Size"),
                        tr("Занято", "Allocated"),
                        tr("Состояние", "State"),
                    ];
                    let row = |ui: &mut egui::Ui, text: [&str; 4]| {
                        let width = ui.available_width();
                        let name = (width - 332.).max(76.);
                        for (i, (label, col)) in
                            text.into_iter().zip([name, 78., 84., 113.]).enumerate()
                        {
                            ui.add_sized(
                                [col, 25.],
                                egui::Label::new(label)
                                    .selectable(false)
                                    .sense(egui::Sense::hover())
                                    .truncate(),
                            )
                            .on_hover_text(label);
                            if i == 0 {
                                ui.add_space(4.);
                            }
                        }
                    };
                    egui::ScrollArea::horizontal()
                        .id_salt("thumbnail-table-x")
                        .show(ui, |ui| {
                            ui.set_min_width(465.);
                            ui.horizontal(|ui| {
                                ui.add_space(49.);
                                row(ui, labels);
                            });
                            egui::ScrollArea::vertical()
                                .id_salt("thumbnail-table-y")
                                .max_height(height)
                                .auto_shrink([false, true])
                                .show_rows(ui, 29., available.len(), |ui, range| {
                                    for file in &available[range] {
                                        let path = field(file, "Path");
                                        let mut value = self.repair_center.caches.contains(path);
                                        ui.horizontal(|ui| {
                                            let (rect, _) = ui.allocate_exact_size(
                                                egui::vec2(44., 24.),
                                                egui::Sense::hover(),
                                            );
                                            if satin::switch(
                                                ui,
                                                rect,
                                                ui.id().with(("thumb-selection", path)),
                                                path,
                                                value,
                                                !busy,
                                            )
                                            .clicked()
                                            {
                                                value = !value;
                                                changed = true;
                                                if value {
                                                    self.repair_center.caches.insert(path.into());
                                                } else {
                                                    self.repair_center.caches.remove(path);
                                                }
                                            }
                                            let name = Path::new(path)
                                                .file_name()
                                                .and_then(|name| name.to_str())
                                                .unwrap_or(path);
                                            let bytes = size_label(file, "Bytes", ru);
                                            let allocated = size_label(file, "AllocatedBytes", ru);
                                            let details = tr("Проверен", "Verified");
                                            let text_rect = ui
                                                .horizontal(|ui| {
                                                    row(ui, [name, &bytes, &allocated, details])
                                                })
                                                .response
                                                .rect;
                                            let reply = ui.interact(
                                                text_rect,
                                                ui.id().with(("thumb-row", path)),
                                                egui::Sense::click(),
                                            );
                                            if !busy && reply.clicked() {
                                                if !self.repair_center.caches.remove(path) {
                                                    self.repair_center
                                                        .caches
                                                        .insert(path.to_owned());
                                                }
                                                changed = true;
                                            }
                                            reply.on_hover_text(path).context_menu(|ui| {
                                                if repair_button(
                                                    ui,
                                                    tr("Копировать путь", "Copy path"),
                                                    Some(Icon::Copy),
                                                    satin::TOOL,
                                                    true,
                                                )
                                                .clicked()
                                                {
                                                    ui.ctx().copy_text(path.to_owned());
                                                    ui.close();
                                                }
                                            });
                                        });
                                    }
                                });
                        });
                });
        }
        if changed {
            self.repair_center.plan = None;
            self.repair_center.confirmed = false;
        }
        let selected = available
            .iter()
            .copied()
            .filter(|file| self.repair_center.caches.contains(field(file, "Path")))
            .collect::<Vec<_>>();
        let (logical, allocated) = thumbnail_totals(&selected);
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!(
                "{} {} {} {}",
                tr("Выбрано", "Selected"),
                selected.len(),
                tr("из", "of"),
                available.len()
            ));
            if let Some(logical) = logical {
                ui.label(format!(
                    "{} {}",
                    tr("Размер файлов:", "File size:"),
                    c4::bytes(logical, ru)
                ));
            }
            if let Some(allocated) = allocated {
                ui.label(format!(
                    "{} {}",
                    tr("К освобождению (оценка):", "Estimated reclaimable:"),
                    c4::bytes(allocated, ru)
                ));
            }
        });
        ui.horizontal_wrapped(|ui| {
            if repair_button(
                ui,
                tr("Очистить выбранные…", "Clear selected…"),
                Some(Icon::Trash),
                satin::RED,
                !busy && !selected.is_empty(),
            )
            .clicked()
            {
                a.stage = Some(CenterOp::ThumbnailCleanup(
                    selected
                        .iter()
                        .map(|file| crate::repair_center::CacheFile {
                            path: field(file, "Path").into(),
                            hash: field(file, "Hash").into(),
                            identity: field(file, "Identity").into(),
                        })
                        .collect(),
                ));
            }
            if let Some(record) = &latest {
                center_log_button(
                    ui,
                    &mut self.repair_center,
                    record.directory.clone(),
                    &record.raw,
                    ru,
                );
            }
            if repair_button(ui, tr("Закрыть", "Close"), None, satin::TOOL, true).clicked() {
                self.repair_center.detail = None;
            }
        });
        if let Some(record) = latest {
            if let Some(result) = cleanup {
                ui.label(format!(
                    "{} {}",
                    tr("Удалено файлов:", "Files deleted:"),
                    field(&result, "Deleted")
                ));
                let failed = rows(&result, "Skipped");
                if !failed.is_empty() {
                    ui.colored_label(
                        satin::GOLD,
                        format!("{} {}", tr("Пропущено:", "Skipped:"), failed.len()),
                    );
                }
            }
            self.center_show_record(ui, &record, ru);
        }
    }

    #[cfg(test)]
    fn draw_c5(&mut self, ui: &mut egui::Ui, a: &mut CenterActions, ru: bool, busy: bool) {
        use crate::repair_center::{Installer, field, parse, rows};
        use ui::satin::{self, Icon};
        let tr = |r, e| repair_extra_text(ru, r, e);
        egui::ScrollArea::vertical().auto_shrink([false,false]).id_salt("repair-program-manager-body").show(ui, |ui| {
        repair_card(ui, "C5", tr("Установленные программы", "Installed programs"), |ui| {
            ui.horizontal_wrapped(|ui| {
                let width = (ui.available_width() - 152.).max(170.);
                ui.add(egui::TextEdit::singleline(&mut self.repair_center.filter).desired_width(width).hint_text(tr("Поиск программы…", "Search programs…")));
                if repair_button(ui, tr("Обновить", "Refresh"), Some(Icon::Refresh), satin::CONTROL, !busy).clicked() {
                    a.run = Some(CenterOp::Analyze);
                }
            });
            let filter = self.repair_center.filter.to_lowercase();
            if let Some(v) = &self.repair_center.analyzed {
                let programs = rows(v, "Programs").iter().filter(|p| [field(p, "Name"), field(p, "Publisher")]
                    .iter().any(|text| text.to_lowercase().contains(&filter))).collect::<Vec<_>>();
                let height = (ui.ctx().content_rect().height() - 456.).clamp(96., 480.);
                let current = &mut self.repair_center.product;
                ui.horizontal(|ui| {
                    ui.add_space(26.);
                    let width = (ui.available_width() - 24.).max(0.);
                    for (label, ratio) in [(tr("Название", "Name"), 0.45), (tr("Версия", "Version"), 0.16),
                        (tr("Издатель", "Publisher"), 0.28), (tr("Тип", "Type"), 0.11)] {
                        ui.add_sized([(width * ratio).max(5.), 24.], egui::Label::new(
                            egui::RichText::new(label).strong().color(satin::CYAN)).truncate());
                    }
                });
                egui::ScrollArea::vertical().id_salt("repair-program-table").max_height(height).auto_shrink([false,false])
                    .show_rows(ui, 32., programs.len(), |ui, range| {
                        for program in &programs[range] {
                            let selected = current.as_ref() == Some(*program);
                            let info = format!("{} · {} · {} · {}", field(program, "Name"), field(program, "Version"), field(program, "Publisher"),
                                if !field(program, "ProductCode").is_empty() { "MSI" } else { tr("Тип не подтверждён", "Installer type unverified") });
                            let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 31.), egui::Sense::click());
                            response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, selected, &info));
                            satin::surface(ui.painter(), rect, 7, if selected { satin::CONTROL } else { satin::CARD });
                            Icon::Apps.draw(ui.painter(), egui::Rect::from_center_size(rect.left_center() + egui::vec2(15., 0.), egui::Vec2::splat(17.)), satin::INFO);
                            let left = rect.min.x + 30.;
                            let width = (rect.right() - left - 4.).max(0.);
                            let columns = [field(program, "Name"), field(program, "Version"), field(program, "Publisher"),
                                if !field(program, "ProductCode").is_empty() { "MSI" } else { "—" }];
                            for (index, (fraction, share)) in [(0., 0.45), (0.45, 0.16), (0.61, 0.28), (0.89, 0.11)].into_iter().enumerate() {
                                satin::label(ui.painter(), columns[index], egui::Rect::from_min_size(egui::pos2(left + width * fraction, rect.top()),
                                    egui::vec2((width * share - 5.).max(0.), rect.height())), 14., Weight::Regular, satin::TEXT, egui::Align::Min);
                            }
                            ui::paint::action_focus(ui.painter(), rect, &response, 7);
                            if response.on_hover_text(info).clicked() {
                                *current = Some((*program).clone());
                            }
                        }
                    });
                if programs.is_empty() { ui.label(tr("По запросу ничего не найдено.", "No programs match the search.")); }
            } else {
                ui.label(tr("Нажми «Обновить», чтобы прочитать список программ.", "Select Refresh to read the installed programs."));
            }
            let Some(program) = self.repair_center.product.as_ref() else {
                ui.label(tr("Выбери программу в списке.", "Select a program in the list."));
                return;
            };
            let code = field(program, "ProductCode").to_owned();
            ui.strong(format!("{} {}", tr("Выбрано:", "Selected:"), field(program, "Name")));
            if code.is_empty() {
                ui.label(tr("Для этой записи MSI ProductCode не подтверждён. Восстановление и удаление через WinDiag недоступны.", "This entry has no verified MSI ProductCode. WinDiag cannot repair or uninstall it."));
            }
            let latest = self.repair_center.latest(|op| matches!(op,CenterOp::AnalyzeProduct(id)|CenterOp::MsiRepair(id)|CenterOp::MsiRemove(id) if id==&code)).cloned();
            let removed = latest.as_ref().and_then(|record| parse(&record.raw)).is_some_and(|v| field(&v, "Status") == "REMOVAL_VERIFIED");
            ui.horizontal_wrapped(|ui| {
                for (op, label, icon, colors) in [
                    (CenterOp::AnalyzeProduct(code.clone()), tr("Определить", "Identify"), Icon::Search, satin::BLUE),
                    (CenterOp::MsiRepair(code.clone()), tr("Восстановить…", "Repair…"), Icon::Refresh, satin::GREEN),
                    (CenterOp::MsiRemove(code.clone()), tr("Удалить…", "Uninstall…"), Icon::Trash, satin::RED),
                ] {
                    if repair_button(ui, label, Some(icon), colors, !busy && op.valid() && !removed).clicked() {
                        if op.mutating() { a.stage = Some(op); } else { a.run = Some(op); }
                    }
                }
                let shown = ui.memory(|mem| mem.data.get_temp::<bool>(egui::Id::new("repair-program-facts"))).unwrap_or(false);
                if repair_button(ui, tr("Сведения", "Details"), Some(Icon::Info), satin::VIOLET, true).clicked() {
                    ui.memory_mut(|mem| mem.data.insert_temp(egui::Id::new("repair-program-facts"), !shown));
                }
                if shown {
                    ui.label(format!("{} · {} · MSI ProductCode {}", field(program, "Publisher"), field(program, "Version"),
                       if code.is_empty() { "—" } else { &code }));
                }
            });
            if let Some(record) = latest {
                self.center_show_record(ui, &record, ru);
            }
        });
        repair_card(ui, "MSI", tr("Установка из подписанного MSI", "Install from a signed MSI"), |ui| {
            let mut changed = false;
            ui.horizontal_wrapped(|ui| {
                let width = (ui.available_width() - 168.).max(178.);
                changed |= ui.add(egui::TextEdit::singleline(&mut self.repair_center.installer_path).desired_width(width)
                    .hint_text(tr("Полный путь к MSI", "Full MSI path"))).on_hover_text(&self.repair_center.installer_path).changed();
                if repair_button(ui, tr("Выбрать MSI", "Choose MSI"), Some(Icon::Folder), satin::BRONZE, !busy).clicked() {
                    match crate::win_dialog::open_msi(&exe_dir(), tr("Выбери MSI-пакет", "Choose an MSI package")) {
                        crate::win_dialog::SavePick::Path(path) => {
                            self.repair_center.installer_path = path.to_string_lossy().into_owned();
                            changed = true;
                        }
                        crate::win_dialog::SavePick::Cancelled => {}
                        crate::win_dialog::SavePick::Unavailable => {
                            self.repair_center.message = tr("Диалог выбора MSI недоступен.", "The MSI picker is unavailable.").into();
                        }
                    }
                }
            });
            if changed {
                self.repair_center.installer = None;
                self.repair_center.plan = None;
                self.repair_center.confirmed = false;
            }
            let inspect = CenterOp::AnalyzeInstaller(self.repair_center.installer_path.clone());
            let selected = self.repair_center.installer.as_ref().filter(|data| field(data, "Path") == self.repair_center.installer_path).cloned();
            let install = selected.as_ref().map(|p| CenterOp::MsiInstall(Installer {
                path: field(p, "Path").into(), hash: field(p, "Hash").into(),
                product: field(p, "ProductCode").into(), name: field(p, "Name").into(),
                publisher: field(p, "Publisher").into(), version: field(p, "Version").into(),
            }));
            ui.horizontal_wrapped(|ui| {
                if repair_button(ui, tr("Проверить пакет", "Inspect package"), Some(Icon::Search), satin::BLUE, !busy && inspect.valid()).clicked() {
                    self.repair_center.installer = None;
                    a.run = Some(inspect);
                }
                let allowed = install.as_ref().is_some_and(|op| op.valid());
                if repair_button(ui, tr("Установить…", "Install…"), Some(Icon::Check), satin::GREEN, !busy && allowed).clicked() {
                    a.stage = install;
                }
            });
            if let Some(p) = selected.as_ref() {
                ui.label(format!("{} · {} · {}", field(p, "Name"), field(p, "Publisher"), field(p, "Version")));
                ui.label(format!("{} {}", tr("Действительная подпись:", "Valid signature:"), field(p, "SignaturePublisher")));
            } else {
                ui.label(tr("Сначала нужна проверка цифровой подписи выбранного пакета.", "Inspect the selected package to verify its digital signature."));
            }
            if let Some(r) = self.repair_center.latest(|op| match op {
                CenterOp::AnalyzeInstaller(path) => path == &self.repair_center.installer_path,
                CenterOp::MsiInstall(installer) => installer.path == self.repair_center.installer_path,
                _ => false,
            }).cloned() {
                self.center_show_record(ui, &r, ru);
            }
        });
        repair_card(ui, "Microsoft", tr("Средство устранения неполадок Microsoft", "Microsoft troubleshooter"), |ui| {
            ui.strong("Microsoft Program Install and Uninstall Troubleshooter");
            ui.label(tr("Исправление проблем, препятствующих установке, обновлению или удалению программ.", "Troubleshooting issues that prevent installing, updating, or uninstalling programs."));
            let tool = *c8::TOOLS.iter().find(|tool| tool.is_diagnostic_package()).expect("C8 diagnostic package");
            self.repair_center.tools.bind(ru);
            let path = self.repair_center.tools.config.path(&self.repair_center.tools.root(), tool);
            let file = path.is_file() && tool.accepts_path(&path);
            let handler = file && crate::portable_tools::diagcab_handler().is_some();
            if !file {
                ui.label(tr("Пакет .diagcab не найден в комплекте C8.", "The .diagcab package is missing from the C8 kit.")).on_hover_text(path.to_string_lossy());
            } else if !handler {
                ui.label(tr("В этой Windows недоступен штатный обработчик .diagcab.", "Windows has no registered .diagcab handler."));
            }
            ui.horizontal_wrapped(|ui| {
                if repair_button(ui, tr("Запустить средство Microsoft", "Run Microsoft troubleshooter"), Some(Icon::Play), satin::BLUE, !busy && handler).clicked() {
                    a.tool = Some(C8Action::Launch(tool, path));
                }
                if repair_button(ui, tr("Официальная инструкция", "Official instructions"), Some(Icon::World), satin::TOOL, true).clicked() {
                    a.shell = Some(PathBuf::from("https://support.microsoft.com/en-us/windows/deployment/install-upgrade/fix-problems-that-block-programs-from-being-installed-or-removed"));
                }
            });
        });
        });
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
            } else if status == "PROBLEMS_FOUND" && v.get("NtfsEvidence").is_some() {
                c::RED_ERROR
            } else if matches!(
                status,
                "FAILED"
                    | "DISK_REPAIRED_ONLINE"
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

    fn center_log_window(&mut self, ctx: &egui::Context, ru: bool) {
        use ui::satin::{self, Icon};
        let tr = |a, b| repair_extra_text(ru, a, b);
        let Some((dir, raw)) = &self.repair_center.log else {
            return;
        };
        let live = self.repair_center.active_directory.as_ref() == Some(dir)
            || self.repair_busy() && self.repair_ui.directory.as_ref() == Some(dir);
        let state = &mut self.repair_center.log_view;
        state.refresh(dir, raw, live, ctx);
        let mut open = true;
        repair_dialog(
            ctx,
            "center-operation-log",
            tr("Журнал операции", "Operation log"),
            Icon::Terminal,
            [1020., 750.],
            &mut open,
            |ui| {
                if let Some(export) = &state.export {
                    match export.try_recv() {
                        Ok(Ok(path)) => {
                            state.notice =
                                format!("{} {}", tr("Сохранено:", "Saved:"), path.display());
                            state.export = None;
                        }
                        Ok(Err(error)) => {
                            state.notice = format!(
                                "{} {error}",
                                tr("Не удалось сохранить журнал:", "Could not save the log:")
                            );
                            state.export = None;
                        }
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            state.notice = tr(
                                "Сохранение журнала прервано.",
                                "Log export was interrupted.",
                            )
                            .into();
                            state.export = None;
                        }
                        Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    }
                }
                if !dir.as_os_str().is_empty() {
                    ui.label(dir.to_string_lossy());
                }
                let mut filters_changed = false;
                ui.horizontal_wrapped(|ui| {
                    for (filter, label) in [
                        (RepairLogFilter::Events, tr("События", "Events")),
                        (RepairLogFilter::Output, tr("Полный вывод", "Full output")),
                        (RepairLogFilter::Errors, tr("Ошибки", "Errors")),
                    ] {
                        let color = if state.filter == filter {
                            satin::VIOLET
                        } else {
                            satin::TOOL
                        };
                        if repair_button(ui, label, None, color, true).clicked() {
                            filters_changed |= state.filter != filter;
                            state.filter = filter;
                        }
                    }
                    filters_changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut state.search)
                                .desired_width(200.)
                                .hint_text(tr("Поиск по журналу…", "Search the log…")),
                        )
                        .changed();
                    repair_toggle(
                        ui,
                        "repair-log-autoscroll",
                        tr("Автопрокрутка", "Auto-scroll"),
                        &mut state.auto_scroll,
                        false,
                    );
                });
                if filters_changed {
                    state.filter_rows();
                }
                if state.snapshot.display_limited {
                    ui.colored_label(
                        satin::GOLD,
                        tr(
                            "Предпросмотр ограничен. Оригинальные файлы полностью сохранены.",
                            "Preview limited. The original files are available in full.",
                        ),
                    );
                }
                if state.snapshot.unavailable != 0 {
                    ui.colored_label(
                        satin::GOLD,
                        format!(
                            "{} {}",
                            tr("Файлов не прочитано:", "Files unread:"),
                            state.snapshot.unavailable
                        ),
                    );
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.add_sized([145., 23.], egui::Label::new(tr("Время", "Time")));
                    ui.add_sized(
                        [150., 23.],
                        egui::Label::new(tr("Этап / источник", "Stage / source")),
                    );
                    ui.label(tr("Сообщение", "Message"));
                });
                let height = (ui.available_height() - 78.).max(78.);
                let color = |tone| match tone {
                    RepairLogTone::Info => satin::INFO,
                    RepairLogTone::Success => satin::GREEN.border,
                    RepairLogTone::Warning => satin::GOLD,
                    RepairLogTone::Error => satin::RED.border,
                    RepairLogTone::Service => satin::MUTED,
                };
                if state.shown.is_empty() {
                    ui.label(if live || state.pending.is_some() {
                        tr("Ожидаются записи журнала.", "Waiting for log output.")
                    } else {
                        tr(
                            "По текущему фильтру записей нет.",
                            "No entries match the current filter.",
                        )
                    });
                }
                egui::ScrollArea::vertical()
                    .id_salt(("center-operation-log-lines", state.generation))
                    .auto_shrink([false, false])
                    .max_height(height)
                    .stick_to_bottom(state.auto_scroll)
                    .show_rows(ui, 23., state.shown.len(), |ui, range| {
                        for index in &state.shown[range] {
                            let row = &state.snapshot.rows[*index];
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [145., 23.],
                                    egui::Label::new(
                                        egui::RichText::new(repair_log_timestamp(&row.text))
                                            .monospace()
                                            .size(13.),
                                    ),
                                );
                                ui.add_sized(
                                    [150., 23.],
                                    egui::Label::new(egui::RichText::new(&row.stage).size(13.))
                                        .truncate(),
                                )
                                .on_hover_text(&row.stage);
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&row.text)
                                            .monospace()
                                            .size(13.5)
                                            .color(color(row.tone)),
                                    )
                                    .selectable(true)
                                    .truncate(),
                                )
                                .on_hover_text(&row.text);
                            });
                        }
                    });
                ui.horizontal_wrapped(|ui| {
                    if repair_button(
                        ui,
                        tr("Копировать", "Copy"),
                        Some(Icon::Copy),
                        satin::TOOL,
                        !state.shown.is_empty(),
                    )
                    .clicked()
                    {
                        ctx.copy_text(
                            state
                                .shown
                                .iter()
                                .map(|index| {
                                    let row = &state.snapshot.rows[*index];
                                    format!(
                                        "{} | {} | {}",
                                        repair_log_timestamp(&row.text),
                                        row.stage,
                                        row.text
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("\n"),
                        );
                    }
                    for (markdown, label) in [
                        (false, tr("Сохранить TXT", "Save TXT")),
                        (true, tr("Экспорт MD", "Export MD")),
                    ] {
                        if repair_button(
                            ui,
                            label,
                            Some(Icon::Save),
                            satin::BLUE,
                            state.export.is_none()
                                && (!dir.as_os_str().is_empty() || !raw.is_empty()),
                        )
                        .clicked()
                        {
                            let chosen = if markdown {
                                crate::win_dialog::save_markdown(
                                    &self.reports_root,
                                    "Repair-log.md",
                                    label,
                                )
                            } else {
                                crate::win_dialog::save_as(
                                    &self.reports_root,
                                    "Repair-log.txt",
                                    label,
                                )
                            };
                            match chosen {
                                crate::win_dialog::SavePick::Path(path) => {
                                    let directory = dir.clone();
                                    let receipt = raw.clone();
                                    let (tx, rx) = std::sync::mpsc::channel();
                                    state.export = Some(rx);
                                    std::thread::spawn(move || {
                                        let _ = tx.send(repair_log_file_export(
                                            &path, &directory, &receipt, markdown,
                                        ));
                                    });
                                }
                                crate::win_dialog::SavePick::Cancelled => {}
                                crate::win_dialog::SavePick::Unavailable => {
                                    state.notice = tr(
                                        "Диалог сохранения недоступен.",
                                        "The save dialog is unavailable.",
                                    )
                                    .into()
                                }
                            }
                        }
                    }
                    if repair_button(
                        ui,
                        tr("Открыть папку", "Open folder"),
                        Some(Icon::Folder),
                        satin::BRONZE,
                        dir.is_dir(),
                    )
                    .clicked()
                        && let Err(error) = crate::engine::shell_open_in(dir, None)
                    {
                        state.notice = error;
                    }
                });
                if !state.notice.is_empty() {
                    ui.label(&state.notice);
                }
            },
        );
        if !open {
            self.repair_center.log = None;
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
enum RepairLogFilter {
    Events,
    #[default]
    Output,
    Errors,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RepairLogTone {
    Info,
    Success,
    Warning,
    Error,
    Service,
}

struct RepairLogRow {
    stage: String,
    text: String,
    event: bool,
    stderr: bool,
    tone: RepairLogTone,
}

#[derive(Default)]
struct RepairLogSnapshot {
    rows: Vec<RepairLogRow>,
    unavailable: usize,
    display_limited: bool,
}

struct RepairLogRequest {
    generation: u64,
    result: Receiver<RepairLogSnapshot>,
}

struct RepairCenterLogView {
    directory: PathBuf,
    receipt: String,
    generation: u64,
    pending: Option<RepairLogRequest>,
    refreshed: Option<Instant>,
    was_live: bool,
    snapshot: RepairLogSnapshot,
    filter: RepairLogFilter,
    search: String,
    shown: Vec<usize>,
    auto_scroll: bool,
    notice: String,
    export: Option<Receiver<Result<PathBuf, String>>>,
}

impl Default for RepairCenterLogView {
    fn default() -> Self {
        Self {
            directory: PathBuf::new(),
            receipt: String::new(),
            generation: 0,
            pending: None,
            refreshed: None,
            was_live: false,
            snapshot: RepairLogSnapshot::default(),
            filter: RepairLogFilter::default(),
            search: String::new(),
            shown: Vec::new(),
            auto_scroll: true,
            notice: String::new(),
            export: None,
        }
    }
}

impl RepairCenterLogView {
    fn refresh(&mut self, dir: &Path, receipt: &str, live: bool, ctx: &egui::Context) {
        if self.directory != dir || self.receipt != receipt {
            self.generation = self.generation.wrapping_add(1);
            self.directory = dir.into();
            self.receipt = receipt.into();
            self.refreshed = None;
            self.snapshot = RepairLogSnapshot::default();
            self.notice.clear();
            self.shown.clear();
        }
        if self.was_live && !live {
            self.refreshed = None;
            self.generation = self.generation.wrapping_add(1);
        }
        self.was_live = live;
        if let Some(request) = &self.pending {
            match request.result.try_recv() {
                Ok(log) => {
                    if request.generation == self.generation {
                        self.snapshot = log;
                        self.filter_rows();
                    }
                    self.pending = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => self.pending = None,
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.pending.is_none()
            && (self.refreshed.is_none()
                || live
                    && self
                        .refreshed
                        .is_some_and(|time| time.elapsed() >= Duration::from_millis(650)))
        {
            let directory = self.directory.clone();
            let receipt = self.receipt.clone();
            let (tx, result) = std::sync::mpsc::channel();
            self.pending = Some(RepairLogRequest {
                generation: self.generation,
                result,
            });
            self.refreshed = Some(Instant::now());
            std::thread::spawn(move || {
                let _ = tx.send(read_repair_log(&directory, &receipt, 12 * 1024 * 1024));
            });
        }
        if self.pending.is_some() || self.export.is_some() || live {
            ctx.request_repaint_after(Duration::from_millis(180));
        }
    }

    fn filter_rows(&mut self) {
        let query = self.search.trim().to_lowercase();
        self.shown = self
            .snapshot
            .rows
            .iter()
            .enumerate()
            .filter_map(|(index, row)| {
                let shown = match self.filter {
                    RepairLogFilter::Events => row.event,
                    RepairLogFilter::Output => true,
                    RepairLogFilter::Errors => row.stderr || row.tone == RepairLogTone::Error,
                };
                (shown
                    && (query.is_empty()
                        || row.text.to_lowercase().contains(&query)
                        || row.stage.to_lowercase().contains(&query)))
                .then_some(index)
            })
            .collect();
    }
}

fn repair_log_source_paths(dir: &Path) -> Vec<PathBuf> {
    fn visit(dir: &Path, depth: u8, files: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
        {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & 0x0400 != 0 {
                    continue;
                }
            }
            if ft.is_dir() && depth < 4 {
                visit(&entry.path(), depth + 1, files);
            } else if ft.is_file()
                && entry.file_name().to_str().is_some_and(|name| {
                    ["-stdout.log", "-stderr.log", "-stdout.bin", "-stderr.bin"]
                        .iter()
                        .any(|tail| name.ends_with(tail))
                        || matches!(name, "msi.log" | "failure.txt")
                })
            {
                files.push(entry.path());
            }
        }
    }
    let mut output = Vec::new();
    if !dir.as_os_str().is_empty() && dir.is_dir() {
        visit(dir, 0, &mut output);
        output.sort();
    }
    output
}

fn repair_log_row(stage: &str, text: &str, event: bool, stderr: bool) -> RepairLogRow {
    let clean = text.trim_end_matches('\r');
    let lower = clean.trim_start().to_lowercase();
    let tone =
        if lower.starts_with("error") || lower.starts_with("ошибка") || lower.starts_with("failed")
        {
            RepairLogTone::Error
        } else if lower.starts_with("warning") || lower.starts_with("предупреждение") || stderr
        {
            RepairLogTone::Warning
        } else if lower.starts_with("success") || lower.starts_with("выполнено успешно")
        {
            RepairLogTone::Success
        } else if event {
            RepairLogTone::Service
        } else {
            RepairLogTone::Info
        };
    RepairLogRow {
        stage: stage.into(),
        text: clean.into(),
        event,
        stderr,
        tone,
    }
}

fn read_repair_log(dir: &Path, receipt: &str, view_bytes: u64) -> RepairLogSnapshot {
    use std::io::Read;
    let mut log = RepairLogSnapshot::default();
    if let Some(data) = crate::repair_center::parse(receipt) {
        for key in ["Status", "Error", "Detail", "Notice"] {
            let text = crate::repair_center::field(&data, key);
            if !text.is_empty() {
                log.rows
                    .push(repair_log_row("WinDiag", text, true, key == "Error"));
            }
        }
    } else if !receipt.is_empty() && !receipt.lines().any(|line| line.len() > 32768) {
        log.rows.extend(
            receipt
                .lines()
                .filter(|s| !s.is_empty())
                .map(|line| repair_log_row("WinDiag", line, true, false)),
        );
    }
    let mut remaining = view_bytes;
    for path in repair_log_source_paths(dir) {
        let name = path.strip_prefix(dir).unwrap_or(&path).to_string_lossy();
        let stderr = name.contains("-stderr.") || name.ends_with("failure.txt");
        let mut bytes = Vec::new();
        match std::fs::File::open(&path).and_then(|file| {
            file.take(remaining.saturating_add(1))
                .read_to_end(&mut bytes)
        }) {
            Ok(_) => {}
            Err(_) => {
                log.unavailable += 1;
                continue;
            }
        }
        if (bytes.len() as u64) > remaining {
            log.display_limited = true;
            bytes.truncate(remaining as usize);
        }
        remaining -= bytes.len() as u64;
        let display = crate::repair::decode(&bytes);
        log.rows
            .extend(display.lines().filter(|s| !s.is_empty()).map(|line| {
                repair_log_row(
                    &name,
                    line,
                    line.starts_with("WSD_REPAIR_PROGRESS "),
                    stderr,
                )
            }));
        if remaining == 0 {
            log.display_limited = true;
            break;
        }
    }
    log
}

fn repair_log_timestamp(text: &str) -> &str {
    let Some(time) = text.get(..19) else {
        return "—";
    };
    let separator = |at, expected| time.as_bytes().get(at).copied() == Some(expected);
    if separator(4, b'-')
        && separator(7, b'-')
        && (separator(10, b'T') || separator(10, b' '))
        && separator(13, b':')
        && separator(16, b':')
        && [0..4, 5..7, 8..10, 11..13, 14..16, 17..19]
            .iter()
            .all(|range| {
                time.get(range.clone())
                    .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
            })
    {
        time
    } else {
        "—"
    }
}

fn repair_log_file_export(
    path: &Path,
    dir: &Path,
    receipt: &str,
    markdown: bool,
) -> Result<PathBuf, String> {
    use std::io::{BufWriter, Write};
    let write = || -> std::io::Result<()> {
        let mut file = BufWriter::new(
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path)?,
        );
        let mut section = |name: &str, content: &str| -> std::io::Result<()> {
            if markdown {
                writeln!(file, "## {}", name.replace(['\r', '\n'], " "))?;
                if content.is_empty() {
                    writeln!(file, "\n—")?;
                }
                for line in content.lines() {
                    writeln!(file, "    {line}")?;
                }
                writeln!(file)?;
            } else {
                writeln!(file, "[{name}]")?;
                writeln!(file, "{content}\n")?;
            }
            Ok(())
        };
        if !receipt.is_empty() {
            section("WinDiag", receipt)?;
        }
        for source in repair_log_source_paths(dir) {
            let label = source
                .strip_prefix(dir)
                .unwrap_or(&source)
                .to_string_lossy();
            let raw = std::fs::read(&source)?;
            section(&label, &crate::repair::decode(&raw))?;
        }
        file.flush()
    };
    write()
        .map(|()| path.to_path_buf())
        .map_err(|err| err.to_string())
}

const COMPONENT_STORE_FIELDS: [((&str, &str), &[&str]); 7] = [
    (
        ("Фактический размер", "Actual size"),
        &[
            "actual size of component store",
            "фактический размер хранилища компонентов",
        ],
    ),
    (
        ("Совместно с Windows", "Shared with Windows"),
        &[
            "shared with windows",
            "совместно с windows",
            "совместное использование с windows",
        ],
    ),
    (
        ("Заменённые пакеты", "Reclaimable packages"),
        &[
            "number of reclaimable packages",
            "число освобождаемых пакетов",
            "количество освобождаемых пакетов",
        ],
    ),
    (
        ("Рекомендация Windows", "Windows recommendation"),
        &[
            "component store cleanup recommended",
            "рекомендуется очистка хранилища компонентов",
        ],
    ),
    (
        (
            "Резервные копии и отключённые функции",
            "Backups and disabled features",
        ),
        &[
            "backups and disabled features",
            "резервные копии и отключенные компоненты",
            "резервные копии и отключенные функции",
        ],
    ),
    (
        ("Кэш и временные данные", "Cache and temporary data"),
        &[
            "cache and temporary data",
            "кэш и временные данные",
            "кеш и временные данные",
        ],
    ),
    (
        ("Последняя очистка", "Last cleanup"),
        &["date of last cleanup", "дата последней очистки"],
    ),
];

fn component_store_fields(output: &str) -> Option<[Option<&str>; 7]> {
    let mut fields = [None; 7];
    for line in output.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_lowercase();
        let value = value.trim();
        if let Some(index) = COMPONENT_STORE_FIELDS
            .iter()
            .position(|(_, labels)| labels.contains(&name.as_str()))
            && !value.is_empty()
        {
            fields[index] = Some(value);
        }
    }
    fields.iter().any(Option::is_some).then_some(fields)
}

fn thumbnail_totals(files: &[&CenterJson]) -> (Option<u64>, Option<u64>) {
    let sum = |key| {
        (!files.is_empty())
            .then(|| {
                files.iter().try_fold(0u64, |bytes, file| {
                    let value = crate::repair_center::number(file, key)?;
                    if !(0.0..=9_007_199_254_740_992.).contains(&value) || value.fract() != 0. {
                        return None;
                    }
                    bytes.checked_add(value as u64)
                })
            })
            .flatten()
    };
    (sum("Bytes"), sum("AllocatedBytes"))
}

fn center_log_button(
    ui: &mut egui::Ui,
    state: &mut RepairCenterState,
    dir: PathBuf,
    raw: &str,
    ru: bool,
) {
    if repair_button(
        ui,
        repair_extra_text(ru, "Журнал", "Log"),
        Some(ui::satin::Icon::Terminal),
        ui::satin::TOOL,
        true,
    )
    .clicked()
    {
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
        CenterOp::DismCheckHealth => "DISM CheckHealth",
        CenterOp::DismSourceProbe(_) => "Identify DISM repair source",
        CenterOp::DismRestore(_) => "DISM RestoreHealth",
        CenterOp::SfcRestore => "Repair Windows system files",
        CenterOp::SfcFile { repair: false, .. } => "Verify one system file",
        CenterOp::SfcFile { repair: true, .. } => "Repair one system file",
        CenterOp::StabilizationCheck => "Check Windows stabilization readiness",
        CenterOp::UpdateCheck => "Check Windows Update",
        CenterOp::UpdateSearch => "Search for updates",
        CenterOp::UpdateCache => "Clear download cache",
        CenterOp::UpdateDeepCleanup => "Deep Windows Update cleanup",
        CenterOp::UpdateRepair => "Repair Windows Update",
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
        CenterOp::DismRestore(_) => {
            "DISM repairs the Windows component store using the selected source and verification options."
        }
        CenterOp::SfcRestore | CenterOp::SfcFile { repair: true, .. } => {
            "SFC may replace protected system files using the Windows component store."
        }
        CenterOp::PreviousWindowsCleanup => {
            "Windows removes previous installation and leftover upgrade files. Rollback will become unavailable. Back up needed files before starting."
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
        CenterOp::UpdateDeepCleanup => {
            "Reset the download cache and local Windows Update history. Original folders are retained for recovery. Installed updates remain and disk space is not reclaimed."
        }
        CenterOp::UpdateRepair => {
            "Reset the Windows Update Download, DataStore and catroot2 folders. Originals are preserved. Restore services and verify a search on the configured update server."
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
        "STABILIZATION_READY" => "Integrity checks passed; ready for cleanup",
        "STABILIZATION_BLOCKED" => "Stabilization prerequisites not met",
        "SOURCE_READY" => "Repair source inspected",
        "PARTIAL" => "Incomplete · see the log",
        "LOCAL_CHECKED" => "Completed",
        "LOCAL_PARTIAL" => "Coverage incomplete",
        "UPDATE_SEARCHED" => "Update search completed",
        "CACHE_PRESERVED" => "Old cache retained · 0 bytes reclaimed",
        "NO_CACHE" => "Download cache not present",
        "COMPONENT_ANALYZED" => "Component store analysis completed",
        "CLEANUP_COMPLETED" => "Cleanup completed",
        "CLEANUP_VERIFIED" => "Cleanup verified",
        "PREVIOUS_ABSENT" => "No previous Windows installation",
        "UPDATE_DEEP_CLEANED" => "Download cache and local update history reset",
        "UPDATE_REPAIR_VERIFIED" => "Windows Update responded to the verification search",
        "PREVIOUS_ANALYZED" => "Previous Windows installation checked",
        "AWAITING_WINDOWS_CLEANUP" => "Waiting for cleanup in Storage settings",
        "SYSTEM_CLEAN" | "DISK_CLEAN" => "No issues found",
        "SYSTEM_UNKNOWN" | "DISK_UNKNOWN" => "Check result unconfirmed",
        "DISK_REPAIRED_ONLINE" => "Repaired online",
        "UNSUPPORTED" => "File system check unsupported",
        "SKIPPED" => "Check skipped",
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

#[cfg(test)]
mod repair_details_135_tests {
    use super::*;

    fn run(
        app: &mut WinStateDiagApp,
        ctx: &egui::Context,
        event: Vec<egui::Event>,
        products: bool,
    ) -> Vec<(String, egui::Pos2)> {
        let mut actions = CenterActions::default();
        let mut result = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1030., 840.),
                )),
                events: event,
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    if products {
                        app.draw_c5(ui, &mut actions, true, false);
                    } else {
                        app.draw_thumbnail_files(ui, &mut actions, true, false);
                    }
                });
            },
        );
        fn labels(shape: &egui::Shape, target: &mut Vec<(String, egui::Pos2)>) {
            match shape {
                egui::Shape::Text(text) => target.push((
                    text.galley.text().into(),
                    text.pos + text.galley.size() * 0.5,
                )),
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|shape| labels(shape, target)),
                _ => {}
            }
        }
        let mut output = Vec::new();
        for shape in &result.shapes {
            labels(&shape.shape, &mut output);
        }
        result.textures_delta.clear();
        assert!(actions.stage.is_none() && actions.run.is_none());
        output
    }

    fn click_thumbnail_button(app: &mut WinStateDiagApp, ctx: &egui::Context, label: &str) {
        let output = run(app, ctx, Vec::new(), false);
        let (_, pos) = output
            .iter()
            .find(|(text, _)| text == label)
            .expect("Satin control should be rendered");
        for pressed in [true, false] {
            run(
                app,
                ctx,
                vec![
                    egui::Event::PointerMoved(*pos),
                    egui::Event::PointerButton {
                        pos: *pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                false,
            );
        }
    }

    #[test]
    fn thumbnails_mass_actions_reset_confirmation_and_sum_real_sizes() {
        let mut app = WinStateDiagApp::default();
        app.repair_center.analyzed = deep_checks::json::parse(
            r#"{
            "CacheFiles":[{"Path":"C:\\Fixture\\thumbcache_short.db","Bytes":24,"AllocatedBytes":4096},
                          {"Path":"C:\\Fixture\\thumbcache_large.db","Bytes":10000,"AllocatedBytes":12288}]
        }"#,
        );
        let ctx = egui::Context::default();
        fonts::install(&ctx);
        click_thumbnail_button(&mut app, &ctx, "thumbcache_large.db");
        assert_eq!(app.repair_center.caches.len(), 1);
        run(&mut app, &ctx, vec![], false);
        assert_eq!(app.repair_center.caches.len(), 1);
        click_thumbnail_button(&mut app, &ctx, "thumbcache_large.db");
        assert!(app.repair_center.caches.is_empty());
        app.repair_center.confirmed = true;
        click_thumbnail_button(&mut app, &ctx, "Выбрать всё");
        assert_eq!(app.repair_center.caches.len(), 2);
        assert!(!app.repair_center.confirmed);
        let data = app.repair_center.analyzed.as_ref().unwrap();
        let items: Vec<_> = crate::repair_center::rows(data, "CacheFiles")
            .iter()
            .collect();
        assert_eq!(thumbnail_totals(&items), (Some(10024), Some(16384)));
        click_thumbnail_button(&mut app, &ctx, "Снять выбор");
        assert!(app.repair_center.caches.is_empty());
        let old = deep_checks::json::parse(r#"{"Bytes":24}"#).unwrap();
        assert_eq!(thumbnail_totals(&[&old]), (Some(24), None));
    }

    #[test]
    fn programs_are_never_selected_by_rendering_inventory_or_filtering() {
        let mut app = WinStateDiagApp::default();
        app.repair_center.analyzed = deep_checks::json::parse(
            r#"{
            "Programs":[{"Name":"Fixture MSI","ProductCode":"{12345678-1234-1234-1234-123456789ABC}","Version":"1.0"},
                        {"Name":"Fixture application","Version":"2.0","Publisher":"Example"}]
        }"#,
        );
        let ctx = egui::Context::default();
        fonts::install(&ctx);
        let out = run(&mut app, &ctx, vec![], true);
        assert!(out.iter().any(|(label, _)| label == "Fixture MSI"));
        assert!(app.repair_center.product.is_none());
        app.repair_center.filter = "Fixture MSI".into();
        run(&mut app, &ctx, vec![], true);
        assert!(app.repair_center.product.is_none());
    }

    #[test]
    fn component_analysis_and_operation_log_keep_evidence_separate() {
        let data = component_store_fields("Actual Size of Component Store : 9 GB\nShared with Windows : 5 GB\nNumber of Reclaimable Packages : 3\n").unwrap();
        assert_eq!(
            data,
            [
                Some("9 GB"),
                Some("5 GB"),
                Some("3"),
                None,
                None,
                None,
                None
            ]
        );
        assert!(component_store_fields("Actual Size of Component Store : \n0%\n").is_none());
        let path = std::env::temp_dir().join(crate::repair::operation_id());
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(
            path.join("scan-stdout.log"),
            "2026-12-04 09:14:01 37.5%\nФактическая строка\n",
        )
        .unwrap();
        std::fs::write(path.join("scan-stderr.bin"), "Error: fixture failure\n").unwrap();
        let raw = r#"WSD_REPAIR_CENTER {"Status":"FAILED","Error":"Receipt failure"}"#;
        let result = read_repair_log(&path, raw, 64 * 1024);
        assert!(
            result
                .rows
                .iter()
                .any(|row| row.stderr && row.text == "Error: fixture failure")
        );
        assert!(
            result
                .rows
                .iter()
                .any(|row| row.event && row.stage == "WinDiag")
        );
        assert!(
            result
                .rows
                .iter()
                .any(|row| repair_log_timestamp(&row.text) == "2026-12-04 09:14:01")
        );
        let output = path.join("selected-export.md");
        repair_log_file_export(&output, &path, raw, true).unwrap();
        let export = std::fs::read_to_string(output).unwrap();
        assert!(
            export.contains("Фактическая строка")
                && export.contains("Error: fixture failure")
                && export.contains("Receipt failure")
        );
    }

    #[test]
    fn history_search_date_filter_and_comparison_require_same_bound_volume() {
        let record = |key: &str, serial: &str| RepairHistoryRow {
            key: key.into(),
            date: "2026-12-04T12:00:00".into(),
            kind: "CheckVolume".into(),
            operation: "CHKDSK".into(),
            target: "E:".into(),
            serial: serial.into(),
            status: "DISK_CLEAN".into(),
            ..Default::default()
        };
        let old = record("old", "SERIAL-FIXTURE");
        let new = record("new", "SERIAL-FIXTURE");
        assert!(old.comparable(&new));
        assert!(!old.comparable(&record("replaced", "DIFFERENT")));
        assert!(!old.comparable(&record("unknown", "")));
        assert!(old.matches(
            RepairHistoryFilter::Chkdsk,
            "disk_clean",
            "2026-11-01",
            "2026-12-04"
        ));
        assert!(!old.matches(RepairHistoryFilter::Dism, "", "", ""));
        assert!(!old.matches(RepairHistoryFilter::All, "", "", "2026-12-03"));
        assert!(repair_history_date("2024-02-29") && !repair_history_date("2026-02-29"));
    }
}
