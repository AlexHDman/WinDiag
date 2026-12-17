use super::{Action, DashboardVm, Pos2, Rect, Ui, i18n, l, r, t, tone_color, vec2};
use crate::ui::{
    fonts::font,
    satin::{self as s, Icon},
    vm::AnalyzerButtonVm,
};
use egui::{Align, Color32, Id, Sense};

fn text(p: &egui::Painter, rect: Rect, value: &str, size: f32, color: Color32, bold: bool) {
    s::label(
        p,
        value,
        rect,
        size,
        if bold {
            t::Weight::Semibold
        } else {
            t::Weight::Regular
        },
        color,
        Align::Min,
    );
}

fn segment(rect: Rect, x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect::from_min_size(rect.min + vec2(x, y), vec2(w.max(1.), h.max(1.)))
}

pub fn draw_smart(ui: &mut Ui, o: Pos2, vm: &DashboardVm, actions: &mut Vec<Action>) {
    let tr = |ru, en| {
        if vm.lang == i18n::Language::Ru {
            ru
        } else {
            en
        }
    };
    let rect = r(o, l::SMART_CARD);
    let p = ui.painter().with_clip_rect(ui.clip_rect().intersect(rect));
    s::surface(&p, rect, 13, s::CARD);
    let w = rect.width();
    let panel = &vm.drives;
    let title = tr("Накопители", "Drives");
    text(
        &p,
        segment(rect, 15., 8., w - 143., 29.),
        title,
        20.,
        s::CYAN,
        true,
    );
    let count = if panel.has_snapshot {
        panel.rows.len().to_string()
    } else {
        "—".to_owned()
    };
    s::label(
        &p,
        &count,
        segment(rect, w - 98., 9., 39., 27.),
        16.,
        t::Weight::Semibold,
        s::TEXT,
        Align::Center,
    );
    if s::button(
        ui,
        segment(rect, w - 54., 8., 39., 27.),
        Id::new("b4-refresh"),
        "",
        Some(Icon::Refresh),
        !panel.loading && !panel.working,
        s::TOOL,
        14.,
    )
    .on_hover_text(tr("Обновить накопители", "Refresh drives"))
    .clicked()
    {
        actions.push(Action::RefreshDrives);
    }
    let list = segment(rect, 13., 42., w - 26., 164.);
    if let Some(detail) = &panel.detail {
        let hit = if panel.rows.is_empty() {
            list
        } else {
            segment(rect, w - 292., 8., 185., 29.)
        };
        ui.interact(hit, Id::new("b4-inventory-detail"), Sense::hover())
            .on_hover_text(detail);
        if !panel.rows.is_empty() {
            s::label(
                &p,
                panel.status,
                hit,
                12.,
                t::Weight::Regular,
                s::GOLD,
                Align::Max,
            );
        }
    }
    if panel.rows.is_empty() {
        text(&p, list, panel.status, 15., s::TEXT, false);
    } else {
        ui.scope_builder(egui::UiBuilder::new().max_rect(list), |ui| {
            ui.set_clip_rect(ui.clip_rect().intersect(list));
            ui.spacing_mut().item_spacing.y = 2.;
            egui::ScrollArea::vertical()
                .id_salt("b4-drives")
                .max_height(list.height())
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for disk in &panel.rows {
                        let (row, _) =
                            ui.allocate_exact_size(vec2(ui.available_width(), 30.), Sense::hover());
                        let id = Id::new(("b4-disk", disk.index));
                        let res = ui.interact(row, id, Sense::click());
                        if disk.selected || res.hovered() || res.has_focus() {
                            s::surface(ui.painter(), row, 5, s::TOOL);
                        }
                        let w = row.width();
                        let storage_icon = if disk.media == "SSD" || disk.media == "M.2" {
                            Icon::Chip
                        } else {
                            Icon::Drive
                        };
                        storage_icon.draw(ui.painter(), segment(row, 5., 7., 17., 17.), s::INFO);
                        text(
                            ui.painter(),
                            segment(row, 27., 1., 37., 28.),
                            disk.media,
                            11.5,
                            s::INFO,
                            false,
                        );
                        let columns = [
                            (65., w - 266., disk.model.as_str(), s::TEXT),
                            (w - 200., 53., disk.volumes.as_str(), s::TEXT),
                            (w - 145., 61., disk.temperature.as_str(), s::TEXT),
                            (w - 83., 66., disk.status, tone_color(disk.tone)),
                        ];
                        for (x, width, value, color) in columns {
                            text(
                                ui.painter(),
                                segment(row, x, 0., width, 30.),
                                value,
                                13.,
                                color,
                                false,
                            );
                        }
                        Icon::Right.draw(
                            ui.painter(),
                            segment(row, w - 14., 10., 10., 10.),
                            s::INFO,
                        );
                        res.widget_info(|| {
                            egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &disk.model)
                        });
                        if res
                            .on_hover_text(format!(
                                "{} · {} · {}",
                                disk.detail, disk.temperature, disk.status
                            ))
                            .clicked()
                        {
                            actions.push(Action::OpenDrive(disk.index));
                        }
                    }
                });
        });
    }
    let status = tr("Состояние и обслуживание", "Health and maintenance");
    if s::button(
        ui,
        segment(rect, 13., 210., w - 26., 42.),
        Id::new("storage_optimization"),
        status,
        Some(Icon::Drive),
        true,
        s::CONTROL,
        16.,
    )
    .clicked()
    {
        actions.push(Action::OpenDriveOptimizer);
    }
    Icon::Right.draw(&p, segment(rect, w - 41., 225., 14., 14.), s::CYAN);
}

pub fn draw_crash(ui: &mut Ui, o: Pos2, vm: &DashboardVm, actions: &mut Vec<Action>) {
    let tr = |ru, en| {
        if vm.lang == i18n::Language::Ru {
            ru
        } else {
            en
        }
    };
    let rect = r(o, l::CRASH_CARD);
    let w = rect.width();
    let p = ui.painter().with_clip_rect(ui.clip_rect().intersect(rect));
    s::surface(
        &p,
        rect,
        13,
        s::Surface {
            border: s::INFO,
            ..s::CARD
        },
    );
    let head = &vm.crash;
    let counts = &head.overview;
    let badge = segment(rect, 8., 0., 28., 15.);

    s::label(
        &p,
        "B6",
        badge,
        11.,
        t::Weight::Semibold,
        s::GOLD,
        Align::Center,
    );
    text(
        &p,
        segment(rect, 18., 14., w * 0.54 - 27., 31.),
        i18n::t(vm.lang).crash_title,
        22.,
        s::CYAN,
        true,
    );
    let count = |n: Option<usize>| n.map_or_else(|| "—".into(), |v| v.to_string());
    let cw = (w - 30.) / 3.;
    for (i, (label, val, col, icon)) in [
        (
            tr("Файлы дампов", "Dump files"),
            counts.dump_files,
            s::INFO,
            Icon::Report,
        ),
        (
            tr("Подтверждённые BSOD", "Confirmed BSODs"),
            counts.confirmed_bsods,
            s::TEXT,
            Icon::Pulse,
        ),
        (
            tr("Неожиданные выключения", "Unexpected shutdowns"),
            counts.unexpected_shutdowns,
            s::GOLD,
            Icon::Stop,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let x = 15. + i as f32 * cw;
        let area = segment(rect, x, 47., cw - 4., 34.);
        s::surface(&p, area, 5, s::TOOL);
        icon.draw(&p, segment(area, 8., 7., 19., 19.), col);
        text(
            &p,
            segment(area, 34., 0., 41., 34.),
            &count(val),
            17.,
            col,
            true,
        );
        text(
            &p,
            segment(area, 75., 0., cw - 85., 34.),
            label,
            13.5,
            s::TEXT,
            false,
        );
    }
    let period = counts.period_days.map_or_else(
        || tr("За выбранный период", "Selected period").to_owned(),
        |n| format!("{}: {n} {}", tr("Период", "Period"), tr("дн.", "days")),
    );
    let event_line = format!(
        "{}  ·  {} {}  ·  {} {}  ·  {} {}{}",
        period,
        tr("Сбои", "Crashes"),
        count(counts.application_crashes),
        tr("Зависания", "Hangs"),
        count(counts.application_hangs),
        tr("Питание", "Power"),
        count(counts.unexpected_shutdowns),
        if counts.partial {
            tr("  ·  Неполные данные", "  ·  Partial coverage")
        } else {
            ""
        }
    );
    text(
        &p,
        segment(rect, 16., 87., w - 32., 28.),
        &event_line,
        14.,
        s::TEXT,
        false,
    );
    let list = segment(rect, 15., 147., w - 30., 106.);
    text(
        &p,
        segment(rect, 16., 117., w - 32., 26.),
        tr("Недавние события", "Recent events"),
        17.,
        s::CYAN,
        true,
    );
    if head.recent.is_empty() {
        let detail = if head.busy {
            tr("Чтение событий…", "Reading events…")
        } else if counts.partial {
            tr(
                "Нет доступных записей за выбранный период",
                "No available records in the selected period",
            )
        } else {
            tr(
                "За выбранный период событий нет",
                "No events in the selected period",
            )
        };
        text(&p, list, detail, 15., s::TEXT, false);
    } else {
        ui.scope_builder(egui::UiBuilder::new().max_rect(list), |ui| {
            ui.set_clip_rect(ui.clip_rect().intersect(list));
            ui.spacing_mut().item_spacing.y = 2.;
            egui::ScrollArea::vertical()
                .id_salt("b6-recent-events")
                .max_height(list.height())
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for entry in &head.recent {
                        let (row, _) =
                            ui.allocate_exact_size(vec2(ui.available_width(), 28.), Sense::hover());
                        let id = Id::new(("b6-recent", entry.id.as_str()));
                        let res = ui.interact(row, id, Sense::click());
                        if res.hovered() || res.has_focus() {
                            s::surface(ui.painter(), row, 5, s::TOOL);
                        }
                        let w = row.width();
                        let result = if entry.reviewed {
                            tr("Есть анализ", "Analyzed")
                        } else {
                            tr("Есть запись", "Recorded")
                        };
                        let cells = [
                            (8., 154., entry.time.as_str()),
                            (165., 184., entry.kind),
                            (351., w - 506., entry.detail.as_str()),
                            (w - 146., 124., result),
                        ];
                        for (x, width, value) in cells {
                            text(
                                ui.painter(),
                                segment(row, x, 0., width, 28.),
                                value,
                                13.,
                                s::TEXT,
                                false,
                            );
                        }
                        Icon::Right.draw(
                            ui.painter(),
                            segment(row, w - 18., 9., 10., 10.),
                            s::INFO,
                        );
                        res.widget_info(|| {
                            egui::WidgetInfo::labeled(egui::WidgetType::Button, true, entry.kind)
                        });
                        if res
                            .on_hover_text(format!(
                                "{} · {} · {}",
                                entry.time, entry.kind, entry.detail
                            ))
                            .clicked()
                        {
                            actions.push(Action::OpenCrashIncident(entry.id.clone()));
                        }
                    }
                });
        });
    }
    let bar = segment(rect, 15., 256., w - 30., 30.);
    s::surface(&p, bar, 5, s::TOOL);
    let action_width = if head.newer { 132. } else { 112. };
    text(
        &p,
        segment(bar, 8., 0., bar.width() - action_width - 18., 30.),
        &head.windbg,
        14.,
        if head.newer { s::GOLD } else { s::TEXT },
        true,
    );
    let (check, call) = if head.newer {
        (tr("Обновить", "Update"), Action::UpdateAnalyzer)
    } else {
        (tr("Проверить", "Check"), Action::CheckAnalyzer)
    };
    if s::button(
        ui,
        segment(bar, bar.width() - action_width, 0., action_width, 30.),
        Id::new("check-ms-windbg"),
        check,
        Some(Icon::Refresh),
        !head.busy && !matches!(head.analyzer, AnalyzerButtonVm::Progress { .. }),
        s::TOOL,
        14.,
    )
    .on_hover_text(tr(
        "Microsoft WinDbg · Проверка движка / обновление",
        "Microsoft WinDbg · Test engine / update",
    ))
    .clicked()
    {
        actions.push(call);
    }
    let manager = s::button(
        ui,
        segment(rect, 15., 291., w - 30., 45.),
        Id::new("open_intellibsod_manager"),
        tr(
            "Менеджер дампов · IntelliBSOD 3.0",
            "Dump manager · IntelliBSOD 3.0",
        ),
        Some(Icon::Pulse),
        true,
        s::ARCHIVE,
        17.,
    );
    if let Some(progress) = &head.analysis {
        manager
            .clone()
            .on_hover_text(format!("{} · {}", progress.dump_label, progress.elapsed));
    }
    if manager.clicked() {
        actions.push(Action::ManageDumps);
    }
    use AnalyzerButtonVm as Analyzer;
    let (caption, icon, color, surface, action, hint) = match &head.analyzer {
        Analyzer::Check => (
            tr("Проверка анализатора…", "Checking analyzer…").into(),
            Icon::Refresh,
            s::INFO,
            s::TOOL,
            None,
            None,
        ),
        Analyzer::Missing => (
            tr("Установить WinDbg", "Install WinDbg").into(),
            Icon::Cross,
            crate::ui::tokens::color::RED_ERROR,
            s::RED,
            Some(Action::InstallAnalyzer),
            None,
        ),
        Analyzer::Ready => (
            tr("Анализатор готов", "Analyzer ready").into(),
            Icon::Check,
            s::GREEN.border,
            s::GREEN,
            Some(Action::ShowAnalyzerLog),
            Some(tr(
                "Версия, путь и результат проверки CDB",
                "CDB version, path and check result",
            )),
        ),
        Analyzer::Damaged(reason) => (
            tr("Восстановить анализатор", "Repair analyzer").into(),
            Icon::Warning,
            s::GOLD,
            s::ARCHIVE,
            Some(Action::ShowAnalyzerLog),
            Some(reason.as_str()),
        ),
        Analyzer::Unavailable(_) => (
            tr("Проверить доступ", "Check access").into(),
            Icon::Warning,
            s::GOLD,
            s::ARCHIVE,
            Some(Action::ShowAnalyzerLog),
            Some(tr(
                "Открыть проверку Microsoft CDB",
                "Open Microsoft CDB verification",
            )),
        ),
        Analyzer::Progress { label, percent } => (
            percent.map_or_else(|| label.clone(), |percent| format!("{label} {percent}%")),
            Icon::Refresh,
            s::INFO,
            s::TOOL,
            None,
            None,
        ),
        Analyzer::Failed(reason) => (
            tr("Ошибка установки", "Installation failed").into(),
            Icon::Cross,
            s::RED.border,
            s::RED,
            Some(Action::ShowAnalyzerLog),
            Some(reason.as_str()),
        ),
    };
    let entries = [
        (
            "crash_folder",
            tr("Открыть папку отчёта", "Open report folder"),
            Icon::Folder,
            s::INFO,
            s::TOOL,
            Some(Action::OpenFolder),
            None,
        ),
        (
            "refresh_crash_overview",
            tr("Список дампов", "Refresh dumps"),
            Icon::Refresh,
            s::CYAN,
            s::TOOL,
            (!head.busy).then_some(Action::RefreshCrashOverview),
            None,
        ),
        (
            "b6_details",
            tr("Подробности", "Details"),
            Icon::Info,
            s::INFO,
            s::TOOL,
            head.has_details.then_some(Action::ShowCrashDetails),
            None,
        ),
        (
            "b6_analyzer",
            caption.as_str(),
            icon,
            color,
            surface,
            action,
            hint,
        ),
    ];
    let caption_font = font(t::TextStyle {
        size: 14.,
        weight: t::Weight::Semibold,
    });
    let natural = entries.each_ref().map(|(_, label, ..)| {
        p.layout_no_wrap((*label).into(), caption_font.clone(), s::TEXT)
            .size()
            .x
            + 54.
    });
    let gap = 8.;
    let available = w - 30. - 3. * gap;
    let share = ((available - natural.iter().sum::<f32>()) / 4.).max(0.);
    let mut x = 15.;
    for (index, (id, label, icon, color, surface, action, hint)) in entries.into_iter().enumerate()
    {
        let width = (natural[index] + share).min(w - 15. - x);
        let hit = segment(rect, x, 345., width, 32.);
        let button = s::button_colored_icon(
            ui,
            hit,
            Id::new(id),
            label,
            Some((icon, Some(color))),
            action.is_some(),
            surface,
            14.,
        );
        #[cfg(test)]
        ui.ctx().data_mut(|d| {
            d.insert_temp(
                Id::new(("b6-footer", index)),
                (hit, label.to_owned(), action.is_some(), natural[index]),
            )
        });
        if let Some(hint) = hint {
            button.clone().on_hover_text(hint);
        }
        if button.clicked()
            && let Some(action) = action
        {
            actions.push(action);
        }
        if index == 3
            && let Analyzer::Progress { percent, .. } = &head.analyzer
        {
            let track = hit.width() - 12.;
            let (offset, length) = if let Some(percent) = percent {
                (0., track * f32::from(*percent) / 100.)
            } else {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(65));
                let phase = ui.input(|input| (input.time * 1.3 % 2.) as f32);
                ((1. - (1. - phase).abs()) * track * 0.77, track * 0.23)
            };
            if length > 0. {
                p.rect_filled(
                    segment(hit, 6. + offset, hit.height() - 4., length, 2.),
                    1,
                    s::INFO,
                );
            }
        }
        x += width + gap;
    }
}
