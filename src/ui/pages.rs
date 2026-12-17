//! v0.4.4 two-page UI: page tabs and the new cards (EXPC stage table,
//! Group Policy / ADMX, compact journal, system state, sensors, SMART/NVMe,
//! crash-dump analyzer). Provisional visual master: function first.

use super::paint::{self, ButtonIcon, ButtonKind};
use super::tokens::{ACTIVE_DIAGNOSTICS_STROKE, color as c, layout as l, mrect, typography as t};
use super::vm::{Action, DashboardVm, InfoRow, Page, RowState, Tone};
use crate::details::StageState;
use crate::i18n;
use egui::{Align, Color32, CornerRadius, Painter, Pos2, Rect, Stroke, StrokeKind, Ui, pos2, vec2};

fn r(o: Pos2, v: l::R) -> Rect {
    mrect(o, v[0], v[1], v[2], v[3])
}

/// Card shell + title; returns the card rect.
fn card(p: &Painter, o: Pos2, v: l::R, title: &str) -> Rect {
    let rect = r(o, v);
    paint::card(p, rect);
    paint::text_clipped(
        p,
        rect.left() + 21.0,
        rect.top() + 26.0,
        rect.width() - 42.0,
        title,
        t::CARD_TITLE,
        c::TEXT_TITLE,
    );
    rect
}

pub fn tone_color(tone: Tone) -> Color32 {
    match tone {
        Tone::Idle => c::TEXT_PRIMARY,
        Tone::Running => c::BLUE_STATUS,
        Tone::Success => c::GREEN_SUCCESS,
        Tone::Warning => c::YELLOW_WARNING,
        Tone::Error => c::RED_ERROR,
    }
}

fn info_rows(
    p: &Painter,
    rows: &[InfoRow],
    x: f32,
    first_baseline: f32,
    pitch: f32,
    label_w: f32,
    right: f32,
) {
    for (i, row) in rows.iter().enumerate() {
        let b = first_baseline + i as f32 * pitch;
        paint::text_clipped(
            p,
            x,
            b,
            label_w - 8.0,
            &row.label,
            t::CAPTION,
            c::TEXT_SECONDARY,
        );
        let col = if row.tone == Tone::Idle {
            c::TEXT_BODY
        } else {
            tone_color(row.tone)
        };
        paint::text_clipped(
            p,
            x + label_w,
            b,
            right - x - label_w,
            &row.value,
            t::CAPTION,
            col,
        );
    }
}

// ---------------------------------------------------------------------
// Header: page tabs
// ---------------------------------------------------------------------

#[cfg(test)]
pub fn page_tab_rects(o: Pos2, _d: &i18n::Dict) -> [Rect; 4] {
    super::satin::tab_rects(Rect::from_min_size(
        o,
        vec2(super::tokens::CANVAS_W, super::satin::HEADER_HEIGHT),
    ))
}

#[cfg(test)]
pub fn draw_tabs(ui: &mut Ui, o: Pos2, vm: &DashboardVm, actions: &mut Vec<Action>) {
    let rects = page_tab_rects(o, i18n::t(vm.lang));
    draw_tabs_at(ui, rects, vm, actions, false);
}

pub(crate) fn tab_colors(page: Page) -> (super::satin::Surface, Color32) {
    use super::satin;
    match page {
        Page::Diagnostics => (
            satin::Surface {
                top: Color32::from_rgb(12, 54, 45),
                bottom: Color32::from_rgb(5, 34, 26),
                border: Color32::from_rgb(65, 174, 145),
            },
            Color32::from_rgb(32, 218, 151),
        ),
        Page::Hardware => (satin::BRONZE, Color32::from_rgb(255, 200, 73)),
        Page::Repair => (satin::RED, Color32::from_rgb(255, 83, 102)),
        Page::Maintenance => (
            satin::Surface {
                top: Color32::from_rgb(48, 26, 74),
                bottom: Color32::from_rgb(32, 18, 54),
                border: Color32::from_rgb(156, 97, 207),
            },
            Color32::from_rgb(184, 121, 255),
        ),
    }
}

pub(crate) fn draw_tabs_at(
    ui: &mut Ui,
    rects: [Rect; 4],
    vm: &DashboardVm,
    actions: &mut Vec<Action>,
    measured: bool,
) {
    use super::satin;
    let ru = vm.lang == i18n::Language::Ru;
    let captions = if ru {
        ["Диагностика", "Оборудование", "Ремонт", "Обслуживание"]
    } else {
        ["Diagnostics", "Hardware", "Repair", "Maintenance"]
    };
    let nodes = ["header.a", "header.b", "header.c", "header.maintenance"];
    let intents = ["page.a", "page.b", "page.c", "page.maintenance"];
    let size = (rects[0].width() / 12.).clamp(11., 23.);
    for (i, page) in [
        Page::Diagnostics,
        Page::Hardware,
        Page::Repair,
        Page::Maintenance,
    ]
    .into_iter()
    .enumerate()
    {
        let active = vm.page == page;
        let rect = rects[i];
        let (idle, accent) = tab_colors(page);
        let label = captions[i];
        let resp = ui.interact(rect, ui.id().with(intents[i]), egui::Sense::click());
        resp.widget_info(|| {
            egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, active, label)
        });
        let step = ui
            .ctx()
            .animate_bool_with_time(resp.id.with("selected"), active, 0.15);
        let colors = if active && page == Page::Maintenance {
            satin::VIOLET
        } else if active {
            satin::Surface {
                top: idle.top.gamma_multiply(1. + step * 0.44),
                bottom: idle.bottom.gamma_multiply(1. + step * 0.29),
                border: accent,
            }
        } else {
            idle
        };
        let p = ui.painter();
        if active || resp.hovered() {
            p.rect_filled(
                rect.expand(2.6),
                11,
                colors
                    .border
                    .gamma_multiply(if active { 0.32 } else { 0.17 }),
            );
        }
        satin::surface(p, rect, 9, colors);
        if page == Page::Hardware {
            let n = vm.drives.rows.iter().filter(|d| d.alert >= 2).count();
            if n > 0 {
                let at = rect.right_top() + egui::vec2(-12., 12.);
                let worst = vm.drives.rows.iter().map(|r| r.alert).max().unwrap_or(0);
                p.circle_filled(
                    at,
                    9.,
                    match worst {
                        4 => Color32::from_rgb(255, 93, 92),
                        3 => Color32::from_rgb(255, 151, 75),
                        _ => satin::GOLD,
                    },
                );
                p.text(
                    at,
                    egui::Align2::CENTER_CENTER,
                    n.to_string(),
                    egui::FontId::proportional(12.),
                    Color32::BLACK,
                );
            }
        }
        let digit_slot = (rect.width() * 0.16).clamp(22., 43.);
        let digit_x = rect.left() + digit_slot;
        satin::label(
            p,
            ["1", "2", "3", "4"][i],
            Rect::from_min_max(rect.min + vec2(3., 0.), pos2(digit_x, rect.bottom())),
            size + 3.,
            t::Weight::Bold,
            accent,
            Align::Center,
        );
        p.vline(
            digit_x,
            (rect.center().y - 13.)..=(rect.center().y + 13.),
            Stroke::new(1., accent.gamma_multiply(0.45)),
        );
        satin::label(
            p,
            label,
            rect.shrink2(vec2(digit_slot + 5., 0.)),
            size,
            t::Weight::Semibold,
            satin::TEXT,
            Align::Center,
        );
        paint::action_focus(p, rect, &resp, 9);
        if measured {
            crate::repair_layout::record(
                ui,
                nodes[i],
                rect,
                Some(intents[i]),
                Some(label),
                Some(true),
                Some(active),
            );
        }
        if resp.clicked() && !active {
            actions.push(Action::SetPage(page));
        }
    }
}

// ---------------------------------------------------------------------
// Diagnostics page
// ---------------------------------------------------------------------

fn stage_state_tone(s: StageState) -> Color32 {
    s.color()
}

/// v1.0: EXPC diagnostics are ACTUALLY running — the session can be
/// stopped and one stage row is running right now. Waiting, completed,
/// stopped or failed sessions never show the active focus.
pub fn expc_active(vm: &DashboardVm) -> bool {
    vm.stop_enabled && vm.stages.iter().any(|r| r.state == RowState::Running)
}

/// Breathing factor 0..1 of the EXPC focus glow (static 0.5 when frozen).
pub fn expc_glow_phase(vm: &DashboardVm) -> f32 {
    if !vm.animate {
        return 0.5;
    }
    let x = (vm.time / c::EXPC_GLOW_PERIOD * std::f64::consts::TAU).sin();
    (0.5 + 0.5 * x) as f32
}

/// The 14 EXPC stages as a table: №, stage, execution, result, finding,
/// duration, Details.
pub fn draw_stages_table(ui: &mut Ui, o: Pos2, vm: &DashboardVm, actions: &mut Vec<Action>) {
    let d = i18n::t(vm.lang);
    let p = ui.painter().clone();
    let active_focus = expc_active(vm);
    let card_rect = r(o, l::STAGE_TABLE_CARD);
    if active_focus {
        // Soft violet outer glow, calmly breathing (drawn under the card).
        let k = expc_glow_phase(vm);
        for (grow, alpha) in [(9.0_f32, 0.05_f32), (6.0, 0.08), (3.0, 0.14)] {
            p.rect_filled(
                card_rect.expand(grow),
                CornerRadius::same(l::CARD_RADIUS + grow as u8),
                c::EXPC_ACTIVE_GLOW.gamma_multiply(alpha * (0.55 + 0.45 * k)),
            );
        }
    }
    let rect = card(&p, o, l::STAGE_TABLE_CARD, d.stages_table_title);
    ui.ctx().data_mut(|d| {
        d.insert_temp(
            egui::Id::new("repair_a9_anchor"),
            rect.intersect(ui.clip_rect()),
        )
    });
    if active_focus {
        p.rect_stroke(
            rect,
            CornerRadius::same(l::CARD_RADIUS),
            ACTIVE_DIAGNOSTICS_STROKE,
            StrokeKind::Inside,
        );
    }
    if paint::button(
        ui,
        mrect(
            o,
            l::STAGE_TABLE_DETAILS_BUTTON[0],
            l::STAGE_TABLE_DETAILS_BUTTON[1],
            l::STAGE_TABLE_DETAILS_BUTTON[2],
            l::STAGE_TABLE_DETAILS_BUTTON[3],
        ),
        "expc_details",
        d.expc_details_button,
        ButtonKind::Secondary,
        true,
        ButtonIcon::None,
        t::BUTTON_TEXT_SMALL,
    )
    .clicked()
    {
        actions.push(Action::ShowExpcDetails);
    }
    if vm.stages.get(10).is_some_and(|r| r.repair_available)
        && vm.stages.get(11).is_some_and(|r| r.repair_available)
        && paint::button(
            ui,
            Rect::from_min_size(
                egui::pos2(rect.right() - 340.0, rect.top() + 10.0),
                vec2(170.0, 28.0),
            ),
            "repair_windows",
            "DISM → SFC",
            ButtonKind::Repair,
            true,
            ButtonIcon::None,
            t::BUTTON_TEXT_SMALL,
        )
        .on_hover_text("Один клик: DISM RestoreHealth → ScanHealth → SFC Scannow → VerifyOnly")
        .clicked()
    {
        actions.push(Action::RequestWindowsRepair);
    }
    let x0 = rect.left() + 16.0;
    // v1.0 polish: "Выполнение" is wider (real percent + bar); "Результат"
    // is a compact coloured indicator (text in its tooltip), so "Находка"
    // gains the freed width.
    let cols = stage_table_columns(x0);
    let head_b = rect.top() + 58.0;
    for (k, (x, h)) in cols
        .iter()
        .zip([
            if vm.lang == crate::i18n::Language::Ru {
                "№"
            } else {
                "No."
            },
            d.stages_col_stage,
            d.stages_col_exec,
            d.stages_col_result,
            d.stages_col_finding,
            d.stages_col_time,
        ])
        .enumerate()
    {
        if k == 3 {
            // Centred over the indicator column.
            paint::text(
                &p,
                (cols[3] + cols[4]) / 2.0 - 4.0,
                head_b,
                Align::Center,
                h,
                t::CAPTION,
                c::TEXT_MUTED,
            );
        } else {
            paint::text(&p, *x, head_b, Align::Min, h, t::CAPTION, c::TEXT_MUTED);
        }
    }
    p.line_segment(
        [
            egui::pos2(x0, head_b + 8.0),
            egui::pos2(rect.right() - 16.0, head_b + 8.0),
        ],
        Stroke::new(1.0, c::BORDER_INNER),
    );
    let pitch = 44.0;
    let top = head_b + 12.0;
    for (i, row) in vm.stages.iter().enumerate().take(14) {
        let row_rect = Rect::from_min_size(
            egui::pos2(x0 - 6.0, top + i as f32 * pitch),
            vec2(rect.width() - 20.0, pitch - 4.0),
        );
        let fill = if row.active && active_focus {
            c::EXPC_ACTIVE_ROW
        } else if row.active {
            c::BG_ROW_ACTIVE
        } else if i % 2 == 0 {
            c::BG_ROW
        } else {
            c::BG_CARD_INNER
        };
        p.rect_filled(row_rect, CornerRadius::same(4), fill);
        if row.active && active_focus {
            // Thin violet accent on the current row's left edge.
            p.rect_filled(
                Rect::from_min_size(row_rect.min, vec2(3.0, row_rect.height())),
                CornerRadius::same(2),
                c::EXPC_ACTIVE_ROW_ACCENT,
            );
        }
        let b = row_rect.center().y + 5.0;
        paint::text(
            &p,
            cols[0],
            b,
            Align::Min,
            &format!("{:02}", row.number),
            t::STAGE_LABEL,
            if row.started {
                c::YELLOW_WARNING
            } else {
                c::TEXT_SECONDARY
            },
        );
        paint::text_clipped(
            &p,
            cols[1],
            b,
            cols[2] - cols[1] - 10.0,
            &row.label,
            if row.number == 14 {
                firmware_label_style(&p, &row.label, cols[2] - cols[1] - 10.0)
            } else {
                t::STAGE_LABEL
            },
            if row.started {
                c::YELLOW_WARNING
            } else {
                c::TEXT_BODY
            },
        );
        // Execution: state + progress for running steps.
        let (exec, exec_col) = match row.state {
            RowState::Running => (
                if row.right_text.is_empty() {
                    "…".to_string()
                } else {
                    row.right_text.clone()
                },
                c::BLUE_STAGE,
            ),
            RowState::Done => (row.right_text.clone(), c::GREEN_PROGRESS),
            RowState::Partial => (row.right_text.clone(), c::YELLOW_WARNING),
            RowState::Error => (row.right_text.clone(), c::RED_ERROR),
            _ => (row.right_text.clone(), c::TEXT_MUTED),
        };
        if row.state == RowState::Running {
            // Real progress only: a determinate bar when the step reports a
            // percent, otherwise an indeterminate sweep (never a fake %).
            let bar = Rect::from_min_size(
                egui::pos2(cols[2], row_rect.center().y + 9.0),
                vec2(cols[3] - cols[2] - 16.0, 4.0),
            );
            ui.interact(
                Rect::from_min_max(
                    egui::pos2(cols[2], row_rect.top()),
                    egui::pos2(cols[3], row_rect.bottom()),
                ),
                ui.id().with(("a9_progress_tip", i)),
                egui::Sense::hover(),
            )
            .on_hover_text(&row.full_label);
            if vm.animate {
                super::spectrum::paint(ui, bar, row.fraction, c::BLUE_STAGE);
            } else if let Some(fraction) = row.fraction {
                paint::progress_bar(
                    &p,
                    bar,
                    paint::BAR_STAGE,
                    Some(fraction),
                    c::BLUE_STAGE,
                    None,
                );
            } else {
                paint::progress_bar(&p, bar, paint::BAR_STAGE, None, c::BLUE_STAGE, None);
            }
        }
        paint::text_clipped(
            &p,
            cols[2],
            if row.state == RowState::Running {
                b - 2.0
            } else {
                b
            },
            cols[3] - cols[2] - 10.0,
            &exec,
            t::CAPTION,
            exec_col,
        );
        // Result: compact coloured indicator; the state text (and the
        // short finding) live in its tooltip. Execution completion stays
        // in the "Выполнение" column — the two are never merged.
        let ind_center = egui::pos2((cols[3] + cols[4]) / 2.0 - 4.0, row_rect.center().y);
        match row.result {
            Some(res) => {
                draw_result_indicator(&p, ind_center, 18.0, res);
                let hover = Rect::from_center_size(ind_center, vec2(26.0, 26.0));
                let tip = if row.short_finding.is_empty() {
                    row.result_text.clone()
                } else {
                    format!("{} — {}", row.result_text, row.short_finding)
                };
                ui.interact(
                    hover,
                    egui::Id::new(("stage_result_indicator", i)),
                    egui::Sense::hover(),
                )
                .on_hover_text(tip);
            }
            None => {
                paint::text(
                    &p,
                    ind_center.x,
                    b,
                    Align::Center,
                    "—",
                    t::CAPTION,
                    c::TEXT_MUTED,
                );
            }
        }
        paint::text_clipped(
            &p,
            cols[4],
            b,
            cols[5] - cols[4] - 10.0 - if row.repair_available { 95.0 } else { 0.0 },
            if row.short_finding.is_empty() {
                "—"
            } else {
                &row.short_finding
            },
            t::CAPTION,
            if row.short_finding.is_empty() {
                c::TEXT_MUTED
            } else {
                c::TEXT_BODY
            },
        );
        if row.repair_available
            && paint::button(
                ui,
                Rect::from_min_size(
                    egui::pos2(cols[5] - 98.0, row_rect.top() + 6.0),
                    vec2(88.0, 28.0),
                ),
                &format!("stage_repair_{i}"),
                "Исправить",
                ButtonKind::Repair,
                true,
                ButtonIcon::None,
                t::BUTTON_TEXT_SMALL,
            )
            .on_hover_text(
                "SFC/DISM: нажатие запускает исправление Windows и повторную проверку. CHKDSK требует согласия на обслуживание",
            )
            .clicked()
        {
            actions.push(Action::RequestRepair(i));
        }
        paint::text(
            &p,
            cols[5],
            b,
            Align::Min,
            if row.duration.is_empty() {
                "—"
            } else {
                &row.duration
            },
            t::CAPTION,
            c::TEXT_SECONDARY,
        );
        let btn = Rect::from_min_size(
            egui::pos2(rect.right() - 92.0, row_rect.top() + 6.0),
            vec2(72.0, pitch - 16.0),
        );
        let enabled = row.result.is_some() || (row.active && (11..=13).contains(&row.number));
        if paint::button(
            ui,
            btn,
            &format!("stage_details_{i}"),
            d.stage_details_short,
            ButtonKind::Secondary,
            enabled,
            ButtonIcon::None,
            t::BUTTON_TEXT_SMALL,
        )
        .on_hover_text(&row.full_label)
        .clicked()
        {
            // v0.4.5: the row opens ONLY its own stage; the header button
            // keeps the global summary.
            actions.push(Action::ShowStageDetails(row.number.saturating_sub(1)));
        }
    }
}

/// v1.0 polish: x positions of the six stage-table columns (№, stage,
/// execution, result indicator, finding, time) from the table's left x.
pub(crate) fn firmware_label_style(p: &egui::Painter, label: &str, width: f32) -> t::TextStyle {
    let mut style = t::STAGE_LABEL;
    while p
        .layout_no_wrap(label.to_string(), super::fonts::font(style), c::TEXT_BODY)
        .size()
        .x
        > width
        && style.size > 10.0
    {
        style.size -= 0.25;
    }
    style
}

pub fn stage_table_columns(x0: f32) -> [f32; 6] {
    [
        x0,
        x0 + 34.0,
        x0 + 222.0,
        x0 + 350.0,
        x0 + 410.0,
        x0 + 606.0,
    ]
}

/// v1.0 polish: the compact result indicator of one stage row — a filled
/// disc in the result colour with a glyph (✓ OK / completed, ! attention,
/// × problem, i info, – skipped / not determined).
pub fn draw_result_indicator(p: &egui::Painter, center: Pos2, diameter: f32, s: StageState) {
    let col = stage_state_tone(s);
    let r = diameter / 2.0;
    match s {
        StageState::Ok => paint::icon_check_circle(p, center, diameter, col),
        StageState::Completed => paint::icon_check_ring(p, center, diameter, col),
        StageState::Problem => {
            p.circle_filled(center, r, col);
            let k = r * 0.38;
            let st = Stroke::new(2.2, c::BG_CARD);
            p.line_segment([center + vec2(-k, -k), center + vec2(k, k)], st);
            p.line_segment([center + vec2(-k, k), center + vec2(k, -k)], st);
        }
        StageState::Attention => {
            p.circle_filled(center, r, col);
            let w = (diameter * 0.12).max(2.0);
            p.line_segment(
                [center + vec2(0.0, -r * 0.5), center + vec2(0.0, r * 0.12)],
                Stroke::new(w, c::BG_CARD),
            );
            p.circle_filled(center + vec2(0.0, r * 0.46), w * 0.62, c::BG_CARD);
        }
        StageState::Info => {
            p.circle_filled(center, r, col);
            let w = (diameter * 0.12).max(2.0);
            p.circle_filled(center + vec2(0.0, -r * 0.46), w * 0.62, c::BG_CARD);
            p.line_segment(
                [center + vec2(0.0, -r * 0.12), center + vec2(0.0, r * 0.52)],
                Stroke::new(w, c::BG_CARD),
            );
        }
        _ => {
            paint::circle_outline(p, center, r, 1.8, col);
            p.line_segment(
                [center + vec2(-r * 0.4, 0.0), center + vec2(r * 0.4, 0.0)],
                Stroke::new(1.8, col),
            );
        }
    }
}

/// v1.0 compact "КОМПЬЮТЕР" passport: Windows, CPU, RAM and motherboard
/// only (disks live on the Hardware page; no technical metadata).
#[cfg(test)]
pub fn draw_passport(ui: &mut Ui, o: Pos2, vm: &DashboardVm) {
    draw_passport_actions(ui, o, vm, &mut Vec::new());
}
pub fn draw_passport_actions(ui: &mut Ui, o: Pos2, vm: &DashboardVm, actions: &mut Vec<Action>) {
    let d = i18n::t(vm.lang);
    let p = ui.painter().clone();
    let rect = card(&p, o, l::PASSPORT_CARD, d.passport_title);
    let x = rect.left() + 21.0;
    if paint::button(
        ui,
        Rect::from_min_size(
            egui::pos2(rect.right() - 132., rect.top() + 7.),
            vec2(120., 27.),
        ),
        "cpu_reference",
        "Benchmark",
        ButtonKind::Secondary,
        true,
        ButtonIcon::BarChart,
        t::BUTTON_TEXT_SMALL,
    )
    .on_hover_text(if vm.lang == i18n::Language::Ru {
        "Сравнить процессоры"
    } else {
        "Compare CPUs"
    })
    .clicked()
    {
        actions.push(Action::OpenCpuBenchmark);
    }
    let rows: Vec<InfoRow> = if vm.passport.is_empty() {
        [
            d.passport_windows,
            d.passport_cpu,
            d.passport_ram,
            d.passport_board,
            d.passport_bios,
        ]
        .into_iter()
        .map(|label| InfoRow::new(label, d.passport_collecting, Tone::Idle))
        .collect()
    } else {
        vm.passport.clone()
    };
    for (i, row) in rows.iter().take(5).enumerate() {
        if i == 4 {
            draw_bios_row(ui, rect, &row.value, &vm.bios, vm.lang, actions);
            continue;
        }
        let b = rect.top() + 56.0 + i as f32 * 21.0;
        // v1.1 UI contract: white labels, values in the identity palette.
        paint::text_clipped(&p, x, b, 100.0, &row.label, t::CAPTION, c::PASSPORT_LABEL);
        paint::text_clipped(
            &p,
            x + 104.0,
            b,
            rect.right()
                - x
                - 104.0
                - 16.0
                - if i == 2 {
                    98.
                } else if (1..=3).contains(&i) {
                    32.0
                } else {
                    0.0
                },
            &row.value,
            t::CAPTION,
            passport_card_value_color(d, &row.label, &row.value),
        );
        if i == 2 && !vm.passport.is_empty() {
            let area =
                Rect::from_center_size(egui::pos2(rect.right() - 61., b - 6.), vec2(26., 24.));
            let response = ui.interact(
                area,
                egui::Id::new(crate::ram_details::BUTTON_ID),
                egui::Sense::click(),
            );
            let ring = if response.hovered() || response.has_focus() {
                super::satin::CYAN
            } else {
                super::satin::INFO
            };
            p.circle(
                area.center(),
                10.,
                super::satin::TOOL.top,
                Stroke::new(1.3, ring),
            );
            p.text(
                area.center(),
                egui::Align2::CENTER_CENTER,
                "i",
                egui::FontId::proportional(15.),
                ring,
            );
            if response
                .on_hover_text(if vm.lang == i18n::Language::Ru {
                    "Информация об оперативной памяти"
                } else {
                    "Memory information"
                })
                .clicked()
            {
                actions.push(Action::ShowRamDetails);
            }
        }
        if (1..=3).contains(&i) {
            let r =
                Rect::from_min_size(egui::pos2(rect.right() - 38.0, b - 16.0), vec2(28.0, 21.0));
            let response = ui
                .interact(
                    r,
                    ui.id().with(("copy_passport_row", i)),
                    egui::Sense::click(),
                )
                .on_hover_text(&row.value);
            response.widget_info(|| {
                egui::WidgetInfo::labeled(
                    egui::WidgetType::Button,
                    true,
                    format!(
                        "{} · {}",
                        if vm.lang == i18n::Language::Ru {
                            "Копировать"
                        } else {
                            "Copy"
                        },
                        row.label
                    ),
                )
            });
            paint::action_focus(&p, r, &response, 4);
            paint::icon_copy(
                &p,
                Rect::from_center_size(r.center(), vec2(25., 24.)),
                if response.hovered() {
                    c::TEXT_TITLE
                } else {
                    c::TEXT_SECONDARY
                },
            );
            if response.clicked() {
                actions.push(Action::CopyPassportRow(i));
            }
        }
    }
}

/// v1.1 UI contract: the compact passport's value colour. Windows green,
/// CPU Intel blue / AMD red, RAM violet, board orange, BIOS teal. Missing
/// or still-collecting values are muted; an incomplete inventory is amber;
/// identity colours are never used for a state.
pub fn passport_card_value_color(d: &i18n::Dict, label: &str, value: &str) -> Color32 {
    let v = value.to_lowercase();
    if value.is_empty()
        || value == d.passport_collecting
        || value == d.passport_no_data
        || value == "—"
    {
        return c::TEXT_MUTED;
    }
    if v.contains("incomplete") || v.contains("неполн") {
        return c::YELLOW_WARNING;
    }
    if label == d.passport_windows {
        c::IDENT_WINDOWS
    } else if label == d.passport_cpu {
        if v.contains("intel") || v.contains("xeon") {
            c::IDENT_INTEL
        } else if v.contains("amd") || v.contains("ryzen") {
            c::IDENT_AMD
        } else {
            c::TEXT_BODY
        }
    } else if label == d.passport_ram {
        c::IDENT_RAM
    } else if label == d.passport_board {
        c::IDENT_BOARD
    } else if label == d.passport_bios {
        c::IDENT_BIOS
    } else {
        c::TEXT_BODY
    }
}

/// v1.0 Group Policy / ADMX: a very small secondary card — title with
/// [Проверить] [Детали], one status line (central + local store result).
pub fn draw_gpo_compact(ui: &mut Ui, o: Pos2, vm: &DashboardVm, actions: &mut Vec<Action>) {
    let d = i18n::t(vm.lang);
    let p = ui.painter().clone();
    let rect = r(o, l::GPO_COMPACT_CARD);
    paint::card(&p, rect);
    let x = rect.left() + 21.0;
    paint::text(
        &p,
        x,
        rect.top() + 22.0,
        Align::Min,
        d.gpo_row_label,
        t::CAPTION,
        c::TEXT_TITLE,
    );
    let actions_y = rect.top() + 1.0;
    let btn_details =
        Rect::from_min_size(egui::pos2(rect.right() - 92.0, actions_y), vec2(76.0, 24.0));
    let btn_check = Rect::from_min_size(
        egui::pos2(btn_details.left() - 90.0, actions_y),
        vec2(84.0, 24.0),
    );
    paint::text_clipped_right(
        &p,
        btn_details.right(),
        rect.top() + 44.0,
        rect.width() - 42.0,
        &vm.gpo.status,
        t::CAPTION,
        tone_color(vm.gpo.tone),
    );
    if paint::button(
        ui,
        btn_check,
        "gpo_check",
        d.gpo_check_button,
        ButtonKind::Secondary,
        !vm.gpo.busy,
        ButtonIcon::None,
        t::BUTTON_TEXT_SMALL,
    )
    .clicked()
    {
        actions.push(Action::RunGpoCheck);
    }
    if paint::button(
        ui,
        btn_details,
        "gpo_details",
        d.stage_details_short,
        ButtonKind::Secondary,
        vm.gpo.has_result,
        ButtonIcon::None,
        t::BUTTON_TEXT_SMALL,
    )
    .clicked()
    {
        actions.push(Action::ShowGpoDetails);
    }
}

#[allow(dead_code)]
/// v0.4.5 compact report action row (replaces the large Result card):
/// status + path on the left, [Открыть отчёт] [Папка] on the right.
pub fn draw_report_row(ui: &mut Ui, o: Pos2, vm: &DashboardVm, actions: &mut Vec<Action>) {
    use super::vm::ResultVm;
    let d = i18n::t(vm.lang);
    let p = ui.painter().clone();
    let rect = r(o, l::REPORT_ROW_CARD);
    paint::card(&p, rect);
    let icon = Rect::from_center_size(
        egui::pos2(rect.left() + 30.0, rect.center().y),
        vec2(18.0, 24.0),
    );
    let folder = Rect::from_min_size(
        egui::pos2(rect.right() - 98.0, rect.top() + 10.0),
        vec2(84.0, 30.0),
    );
    let open = Rect::from_min_size(
        egui::pos2(folder.left() - 142.0, rect.top() + 10.0),
        vec2(134.0, 30.0),
    );
    let x = rect.left() + 52.0;
    let w = open.left() - x - 10.0;
    let (icon_col, headline, head_col, sub, done) = match &vm.result {
        ResultVm::Idle => (
            c::TEXT_MUTED,
            d.result_idle.to_string(),
            c::TEXT_PRIMARY,
            String::new(),
            false,
        ),
        ResultVm::Running => (
            c::BLUE_ACCENT,
            d.result_running.to_string(),
            c::TEXT_PRIMARY,
            String::new(),
            false,
        ),
        ResultVm::Done { path_display, .. } => (
            c::GREEN_SUCCESS,
            d.result_ready.to_string(),
            c::GREEN_SUCCESS,
            path_display.clone(),
            true,
        ),
        ResultVm::Failed { message } => (
            c::RED_ERROR,
            d.result_failed.to_string(),
            c::RED_ERROR,
            message.lines().next().unwrap_or_default().to_string(),
            false,
        ),
    };
    paint::icon_document(&p, icon, icon_col);
    if sub.is_empty() {
        paint::text_clipped(
            &p,
            x,
            rect.center().y + 5.0,
            w,
            &headline,
            t::BODY,
            head_col,
        );
    } else {
        paint::text_clipped(&p, x, rect.top() + 21.0, w, &headline, t::CAPTION, head_col);
        paint::text_clipped(
            &p,
            x,
            rect.top() + 39.0,
            w,
            &sub,
            t::SSD_NOTE,
            c::TEXT_SECONDARY,
        );
    }
    let attention = matches!(
        &vm.result,
        ResultVm::Done {
            attention: true,
            ..
        }
    );
    let open_resp = paint::button(
        ui,
        open,
        "open_report",
        d.report_row_open,
        ButtonKind::Secondary,
        done,
        ButtonIcon::None,
        t::BUTTON_TEXT_SMALL,
    );
    if attention && vm.animate && !open_resp.hovered() {
        p.rect_stroke(
            open,
            CornerRadius::same(l::BUTTON_RADIUS),
            Stroke::new(
                1.0,
                paint::intensity(
                    c::ATTENTION_REPORT,
                    super::dashboard::running_stage_intensity(vm.time, vm.animate),
                ),
            ),
            StrokeKind::Inside,
        );
    }
    if open_resp.clicked() {
        actions.push(Action::OpenReport);
    }
    if paint::button(
        ui,
        folder,
        "open_folder",
        d.report_row_folder,
        ButtonKind::Secondary,
        done,
        ButtonIcon::None,
        t::BUTTON_TEXT_SMALL,
    )
    .clicked()
    {
        actions.push(Action::OpenFolder);
    }
}

/// Same A6 bounds/theme; the two-line label fits without moving neighbouring controls.
#[cfg(test)]
fn ai_report_button(ui: &mut Ui, rect: Rect, vm: &DashboardVm) -> egui::Response {
    if vm.ai_export_enabled {
        for (expand, alpha) in [(3.0, 22), (1.5, 45)] {
            ui.painter().rect_stroke(
                rect.expand(expand),
                CornerRadius::same(l::BUTTON_RADIUS),
                Stroke::new(
                    2.0,
                    c::PAGE_TAB_ACTIVE_GLOW.gamma_multiply(alpha as f32 / 255.0),
                ),
                StrokeKind::Outside,
            );
        }
    }
    let response = paint::button(
        ui,
        rect,
        "ai_export",
        "",
        ButtonKind::Nav,
        vm.ai_export_enabled,
        ButtonIcon::None,
        t::BUTTON_TEXT_SMALL,
    );
    let (_, _, color) = paint::button_colors(
        ButtonKind::Nav,
        vm.ai_export_enabled,
        response.hovered(),
        response.is_pointer_button_down_on(),
    );
    let p = ui.painter();
    paint::icon_document(
        p,
        Rect::from_center_size(
            egui::pos2(rect.left() + 12.0, rect.center().y),
            vec2(12.0, 15.0),
        ),
        color,
    );
    let label = if vm.ai_export_busy {
        if vm.lang == i18n::Language::Ru {
            "Готовлю…"
        } else {
            "Exporting…"
        }
    } else {
        i18n::t(vm.lang).journal_report_button
    };
    let galley = p.layout(
        label.to_string(),
        egui::FontId::proportional(9.0),
        color,
        rect.width() - 25.0,
    );
    p.galley(
        egui::pos2(rect.left() + 23.0, rect.center().y - galley.size().y / 2.0),
        galley,
        color,
    );
    response.on_hover_text(if vm.lang == i18n::Language::Ru {
        "Создать AI.zip с UTF-8 AI.txt из завершённой сессии. Правой кнопкой: другой ZIP или обычный отчёт. Повторной диагностики нет."
    } else { "Export AI.zip containing UTF-8 AI.txt. Right-click: another ZIP or the original report. No rescan." })
}

fn journal_menu(ui: &mut Ui, vm: &DashboardVm, actions: &mut Vec<Action>) {
    let d = i18n::t(vm.lang);
    let ru = vm.lang == i18n::Language::Ru;
    for (title, action, enabled) in [
        (d.journal_open_button, Action::OpenJournal, true),
        (
            if ru {
                "Обезличенная сводка ZIP (только счётчики)"
            } else {
                "Private ZIP summary (counts only)"
            },
            Action::ShareCounts,
            vm.session_zip_ready && !vm.session_zip_busy,
        ),
        (
            if ru {
                "Открыть AI.md"
            } else {
                "Open AI.md"
            },
            Action::SnapshotMarkdown,
            vm.markdown_ready && !vm.session_zip_busy,
        ),
        (
            if ru {
                "Сохранить AI.md…"
            } else {
                "Save AI.md…"
            },
            Action::SaveMarkdown,
            vm.markdown_ready && !vm.session_zip_busy,
        ),
        (d.journal_clear_button, Action::ClearLog, true),
        (
            if ru {
                "Разбор отчёта ИИ"
            } else {
                "AI report analysis"
            },
            Action::OpenAiAnalysis,
            true,
        ),
        (
            if ru {
                "Создать AI.zip"
            } else {
                "Export AI.zip"
            },
            Action::ExportAi,
            vm.ai_export_enabled,
        ),
        (
            if ru {
                "AI.zip из другого ZIP…"
            } else {
                "AI.zip from another ZIP…"
            },
            Action::SelectAiArchive,
            vm.ai_export_enabled,
        ),
    ] {
        if ui.add_enabled(enabled, egui::Button::new(title)).clicked() {
            actions.push(action);
            ui.close();
        }
    }
}

pub fn draw_journal_compact(ui: &mut Ui, o: Pos2, vm: &DashboardVm, actions: &mut Vec<Action>) {
    use super::satin::ReportAction;
    let d = i18n::t(vm.lang);
    let p = ui.painter().clone();
    let rect = card(&p, o, l::JOURNAL_COMPACT_CARD, d.journal_title);
    let done = matches!(&vm.result, super::vm::ResultVm::Done { .. });
    let ru = vm.lang == i18n::Language::Ru;
    let controls = [
        (
            "Постер 1",
            "Poster 1",
            "Светлый постер",
            "Light poster",
            Action::CreatePoster(true),
            !vm.session_zip_busy,
            ReportAction::Poster,
        ),
        (
            "Постер 2",
            "Poster 2",
            "Тёмный постер",
            "Dark poster",
            Action::CreatePoster(false),
            !vm.session_zip_busy,
            ReportAction::Poster,
        ),
        (
            "Отчёты",
            "Reports",
            "Открыть папку отчётов",
            "Open the reports folder",
            Action::OpenFolder,
            true,
            ReportAction::Folder,
        ),
        (
            "ZIP",
            "ZIP",
            "Сохранить AI.md и Evidence.json",
            "Save AI.md and Evidence.json",
            Action::ExportReportZip,
            !vm.session_zip_busy && (vm.session_zip_ready || done && !vm.markdown_ready),
            ReportAction::Zip,
        ),
    ];
    const JOURNAL_INSET: f32 = 12.;
    const BUTTON_HEIGHT: f32 = 29.;
    const JOURNAL_GAP: f32 = 5.;
    let left = rect.left() + JOURNAL_INSET;
    let right = rect.right() - JOURNAL_INSET;
    let title_width = p
        .layout_no_wrap(
            d.journal_title.to_owned(),
            super::fonts::font(t::CARD_TITLE),
            c::TEXT_TITLE,
        )
        .size()
        .x;
    let mut x = rect.left() + 21. + title_width + 9.;
    let y = rect.top() + 6.;
    let available = right - x;
    let measured = |size| {
        controls.each_ref().map(|(rus, eng, _, _, _, _, surface)| {
            surface.content_width(&p, if ru { rus } else { eng }, size)
        })
    };
    let mut size = 13.5;
    let mut widths = measured(size);
    if widths.iter().sum::<f32>() + 40. > available {
        size = 12.5;
        widths = measured(size);
    }
    let content: f32 = widths.iter().sum();
    let gaps = (controls.len() - 1) as f32;
    let gap = ((available - content) / gaps).clamp(2., 6.);
    let padding = (available - content - gap * gaps).max(0.) / controls.len() as f32;
    #[cfg(test)]
    let trace = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(egui::Id::new("a6-trace-enabled")))
        .unwrap_or_default();
    for (i, (rus, eng, tip, tip_en, action, ready, surface)) in controls.into_iter().enumerate() {
        let title = if ru { rus } else { eng };
        let width = widths[i] + padding;
        let slot = Rect::from_min_size(pos2(x, y), vec2(width, BUTTON_HEIGHT));
        #[cfg(feature = "development")]
        if ready && matches!(action, Action::ExportReportZip) {
            ui.ctx()
                .data_mut(|d| d.insert_temp(egui::Id::new("qa-zip"), slot.center()));
        }
        #[cfg(test)]
        if trace {
            ui.ctx()
                .data_mut(|d| d.insert_temp(egui::Id::new(("a6-trace", i)), (slot, ready, title)));
        }
        let tip = if ru { tip } else { tip_en };
        let reason = if vm.session_zip_busy {
            if ru {
                "Идёт экспорт ZIP."
            } else {
                "ZIP export is running."
            }
        } else if ru {
            "Сначала дождись появления материалов диагностики."
        } else {
            "Wait for diagnostic evidence to become available."
        };
        let response = surface
            .button(ui, slot, ui.id().with(("a6_report", i)), title, ready, size)
            .on_hover_text(if ready {
                tip.to_owned()
            } else {
                format!("{tip}\n{reason}")
            });
        if response.clicked() {
            actions.push(action);
        }
        if i == 2 {
            response.context_menu(|ui| journal_menu(ui, vm, actions));
        }
        x += width + gap;
    }
    let panel = Rect::from_min_max(
        pos2(left, y + BUTTON_HEIGHT + JOURNAL_GAP),
        pos2(right, rect.bottom() - JOURNAL_INSET),
    );
    p.rect(
        panel,
        CornerRadius::same(4),
        c::BG_JOURNAL,
        Stroke::new(1.0, c::BORDER_JOURNAL),
        StrokeKind::Inside,
    );
    ui.interact(panel, ui.id().with("journal-context"), egui::Sense::click())
        .context_menu(|ui| journal_menu(ui, vm, actions));
    let pitch = 18.0;
    let fit = ((panel.height() - 8.0) / pitch).floor() as usize;
    let start = vm.journal.len().saturating_sub(fit);
    for (i, line) in vm.journal[start..].iter().enumerate() {
        let b = panel.top() + 17.0 + i as f32 * pitch;
        paint::text(
            &p,
            panel.left() + 8.0,
            b,
            Align::Min,
            &line.timestamp,
            t::CAPTION,
            c::TEXT_MUTED,
        );
        paint::text_clipped(
            &p,
            panel.left() + 76.0,
            b,
            panel.width() - 86.0,
            &line.message,
            t::CAPTION,
            if line.dim {
                c::TEXT_MUTED
            } else {
                c::TEXT_BODY
            },
        );
    }
}

// ---------------------------------------------------------------------
// Hardware page
// ---------------------------------------------------------------------

pub fn draw_system_state(ui: &mut Ui, o: Pos2, vm: &DashboardVm) {
    let d = i18n::t(vm.lang);
    let p = ui.painter().clone();
    let rect = card(&p, o, l::SYSTEM_STATE_CARD, d.system_state_title);
    let x = rect.left() + 21.0;
    info_rows(
        &p,
        &[
            vm.system_state.hardware.clone(),
            vm.system_state.system.clone(),
        ],
        x,
        rect.top() + 54.0,
        21.0,
        130.0,
        rect.right() - 16.0,
    );
    paint::text_clipped(
        &p,
        x,
        rect.bottom() - 8.0,
        rect.width() - 42.0,
        vm.system_state.note.lines().next().unwrap_or(""),
        t::SSD_NOTE,
        c::TEXT_MUTED,
    );
    ui.interact(
        rect,
        egui::Id::new("system_state_reasons"),
        egui::Sense::hover(),
    )
    .on_hover_ui(|ui| {
        ui.set_max_width(560.0);
        egui::ScrollArea::vertical()
            .max_height(300.0)
            .show(ui, |ui| {
                ui.add(
                    egui::Label::new(&vm.system_state.note)
                        .wrap()
                        .selectable(true),
                );
            });
    });
}

/// v1.0 SENSOR card: "ДАТЧИКИ  T°C / Volt / Watt" on one line, the main
/// 4-column matrix (Наименование | T°C | Volt | Watt) on the left with every
/// expected row visible, and the thin-framed "Эталон" reference table on the
/// right. No dots / checkmarks: only the number is coloured. Provider and
/// debug states live in Details.
/// The header/footer are outside the scroller; every body draw is clipped to B3.
pub fn sensor_body_rect(card: Rect) -> Rect {
    Rect::from_min_max(
        card.min + vec2(18., 87.),
        egui::pos2(card.right() - 18., card.bottom() - 112.),
    )
}
pub fn sensor_detail_buttons(card: Rect) -> [Rect; 2] {
    let details = Rect::from_min_size(
        egui::pos2(card.right() - 92., card.top() + 8.),
        vec2(76., l::PAGE_ACTION_HEIGHT),
    );
    [details, details.translate(vec2(0., 37.))]
}
pub(crate) fn sensor_header_buttons(card: Rect) -> [Rect; 3] {
    let [details, _] = sensor_detail_buttons(card);
    let gap = 24.;
    let control = |right: f32, width: f32| {
        Rect::from_min_size(
            egui::pos2(right - width, details.top()),
            vec2(width, details.height()),
        )
    };
    let refresh = control(details.left() - gap, 94.);
    let aida = control(refresh.left() - gap, 86.);
    [aida, refresh, details]
}

fn sensor_reading_row(ui: &mut Ui, reading: &super::vm::SensorReadingVm) {
    let (row, response) = ui.allocate_exact_size(
        vec2((ui.available_width() - 10.).max(0.), 23.),
        egui::Sense::hover(),
    );
    response.on_hover_text(&reading.origin);
    let p = ui.painter();
    let value_width = paint::text_width(p, &reading.value, t::BODY_STRONG);
    paint::text_clipped(
        p,
        row.left(),
        row.top() + 17.,
        row.width() - value_width - 16.,
        &reading.label,
        t::CAPTION,
        c::TEXT_BODY,
    );
    paint::text(
        p,
        row.right() - 8.,
        row.top() + 17.,
        Align::Max,
        &reading.value,
        t::BODY_STRONG,
        c::TEXT_PRIMARY,
    );
}

pub fn draw_sensors(ui: &mut Ui, o: Pos2, vm: &DashboardVm, actions: &mut Vec<Action>) {
    use super::vm::SensorCell;
    let d = i18n::t(vm.lang);
    let rect = r(o, l::POWER_CARD);
    let p = ui.painter().clone();
    paint::card(&p, rect);
    paint::text(
        &p,
        rect.left() + 21.,
        rect.top() + 26.,
        Align::Min,
        d.sensors_title,
        t::CARD_TITLE,
        c::TEXT_TITLE,
    );
    let sv = &vm.sensors;
    let [_, powerlab] = sensor_detail_buttons(rect);
    let ru = vm.lang == crate::i18n::Language::Ru;
    let pawn = Rect::from_min_size(
        egui::pos2(powerlab.left() - 174., powerlab.top()),
        vec2(166., powerlab.height()),
    );
    if let Some(status) = &sv.aida {
        let area = Rect::from_min_max(
            egui::pos2(rect.left() + 21., powerlab.top()),
            egui::pos2(pawn.left() - 10., powerlab.bottom()),
        );
        if status.choose_exe {
            let width =
                (paint::text_width(&p, status.text, t::BUTTON_TEXT_SMALL) + 22.).min(area.width());
            let target = Rect::from_min_size(area.min, vec2(width, area.height()));
            if paint::button(
                ui,
                target,
                "sensors_aida_choose",
                status.text,
                ButtonKind::SensorAction,
                true,
                ButtonIcon::None,
                t::BUTTON_TEXT_SMALL,
            )
            .on_hover_text(&status.tooltip)
            .clicked()
            {
                actions.push(Action::ChooseAidaExecutable);
            }
        } else {
            paint::text_clipped(
                &p,
                area.left(),
                area.center().y + 5.,
                area.width(),
                status.text,
                t::SSD_NOTE,
                if status.connected {
                    c::GREEN_SUCCESS
                } else {
                    c::TEXT_SECONDARY
                },
            );
            if !status.tooltip.is_empty() {
                ui.interact(
                    area,
                    ui.id().with("sensors_aida_status"),
                    egui::Sense::hover(),
                )
                .on_hover_text(&status.tooltip);
            }
        }
    } else {
        paint::text(
            &p,
            rect.left() + 21.,
            rect.top() + 59.,
            Align::Min,
            d.sensors_header_units,
            t::SSD_NOTE,
            c::TEXT_SECONDARY,
        );
    }
    if sv.hardware.can_install {
        let hover = if sv.hardware.issue {
            format!(
                "{}\n{}",
                sv.hardware.message,
                if ru {
                    "Повторить установку PawnIO"
                } else {
                    "Retry PawnIO installation"
                },
            )
        } else {
            sv.hardware.message.clone()
        };
        if paint::button(
            ui,
            pawn,
            "pawn_install",
            &sv.hardware.caption,
            ButtonKind::Secondary,
            true,
            ButtonIcon::None,
            t::BUTTON_TEXT_SMALL,
        )
        .on_hover_text(hover)
        .clicked()
        {
            actions.push(Action::InstallPawnIo);
        }
    } else {
        let success = sv.hardware.available && !sv.hardware.issue;
        let col = if success {
            c::GREEN_SUCCESS
        } else if sv.hardware.issue || sv.hardware.busy {
            c::YELLOW_WARNING
        } else {
            c::TEXT_SECONDARY
        };
        let left = if success {
            paint::icon_check_ring(&p, egui::pos2(pawn.left() + 7., pawn.center().y), 11., col);
            pawn.left() + 18.
        } else {
            pawn.left()
        };
        paint::text_clipped(
            &p,
            left,
            pawn.center().y + 5.,
            pawn.right() - left,
            sv.hardware.caption.trim_start_matches("✓ "),
            t::SSD_NOTE,
            col,
        );
        let sense = if sv.hardware.can_view_log {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        };
        let status = ui.interact(pawn, ui.id().with("pawn_status"), sense);
        if !sv.hardware.message.is_empty() {
            status.clone().on_hover_text(&sv.hardware.message);
        }
        if status.clicked() {
            actions.push(Action::ShowPawnIoLog);
        }
    }
    let [aida, refresh, detail] = sensor_header_buttons(rect);
    for (left, right) in [(aida, refresh), (refresh, detail)] {
        let x = (left.right() + right.left()) * 0.5;
        let y = left.center().y;
        let stroke = Stroke::new(1.1, c::SENSOR_ACTION_GOLD);
        p.line_segment([egui::pos2(x - 6., y), egui::pos2(x + 6., y)], stroke);
        p.line_segment([egui::pos2(x + 2., y - 4.), egui::pos2(x + 6., y)], stroke);
        p.line_segment([egui::pos2(x + 2., y + 4.), egui::pos2(x + 6., y)], stroke);
    }
    for (area, id, label, style, enabled, action) in [
        (
            aida,
            "sensors_aida",
            "AIDA64",
            ButtonKind::SensorAida,
            true,
            Action::ConnectAida,
        ),
        (
            refresh,
            "sensors_refresh",
            d.sensors_refresh,
            ButtonKind::SensorAction,
            !sv.hardware.busy,
            Action::RefreshSensors,
        ),
        (
            detail,
            "sensors_details",
            d.sensors_details,
            ButtonKind::SensorAction,
            sv.has_data || !sv.hardware.message.is_empty(),
            Action::ShowSensorDetails,
        ),
        (
            powerlab,
            "sensors_powerlab",
            "PowerLab",
            ButtonKind::Secondary,
            true,
            Action::OpenPowerLab,
        ),
    ] {
        let response = paint::button(
            ui,
            area,
            id,
            label,
            style,
            enabled,
            ButtonIcon::None,
            t::BUTTON_TEXT_SMALL,
        );
        let highlight = match id {
            "sensors_refresh" => sv.highlights.0,
            "sensors_details" => sv.highlights.1,
            _ => 0.,
        };
        if highlight > 0. {
            for pad in [1.0, 2.4] {
                p.rect_stroke(
                    area.expand(pad),
                    CornerRadius::same(6),
                    Stroke::new(1., c::SENSOR_ACTION_GOLD.gamma_multiply(0.6 * highlight)),
                    StrokeKind::Outside,
                );
            }
        }
        if response.clicked() {
            actions.push(action);
        }
    }
    let body = sensor_body_rect(rect);
    let name_w = body.width() - 216.;
    let col = [body.right() - 144., body.right() - 72., body.right()];
    ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
        ui.set_clip_rect(body);
        egui::ScrollArea::vertical()
            .id_salt("b3-sensor-table")
            .auto_shrink([false, false])
            .max_height(body.height())
            .show(ui, |ui| {
                let (header, _) =
                    ui.allocate_exact_size(vec2(body.width() - 10., 20.), egui::Sense::hover());
                let header_painter = ui.painter();
                paint::text(
                    header_painter,
                    header.left(),
                    header.top() + 15.,
                    Align::Min,
                    d.sensors_col_name,
                    t::SSD_NOTE,
                    c::TEXT_MUTED,
                );
                for (x, caption) in col.into_iter().zip(["T°C", "Volt", "Watt"]) {
                    paint::text(
                        header_painter,
                        x - 10.,
                        header.top() + 15.,
                        Align::Max,
                        caption,
                        t::SSD_NOTE,
                        c::TEXT_MUTED,
                    );
                }
                if sv.matrix.is_empty() {
                    ui.label(if sv.busy {
                        d.sensors_reading
                    } else {
                        &sv.power_state
                    });
                }
                let measured = |row: &&super::vm::SensorMatrixRow| {
                    [&row.temp, &row.volt, &row.watt]
                        .into_iter()
                        .any(|cell| matches!(cell, SensorCell::Value { .. }))
                };
                let rows = sv
                    .matrix
                    .iter()
                    .filter(measured)
                    .chain(sv.matrix.iter().filter(|row| !measured(row)));
                for (i, row) in rows.enumerate() {
                    if i == 3 && !sv.cooling.is_empty() {
                        for entry in sv.cooling.iter().take(2) {
                            sensor_reading_row(ui, entry);
                        }
                    }
                    let (rr, response) =
                        ui.allocate_exact_size(vec2(body.width() - 10., 25.), egui::Sense::hover());
                    response.on_hover_text(&row.label);
                    let p = ui.painter();
                    paint::text_clipped(
                        p,
                        rr.left(),
                        rr.top() + 18.,
                        name_w,
                        &row.label,
                        t::CAPTION,
                        c::TEXT_BODY,
                    );
                    for (cell, x) in [
                        (&row.temp, col[0] - 10.),
                        (&row.volt, col[1] - 10.),
                        (&row.watt, col[2] - 10.),
                    ] {
                        let (text, tone, style) = match cell {
                            SensorCell::Value { text, tone } => {
                                (text.as_str(), *tone, t::BODY_STRONG)
                            }
                            SensorCell::NoData => (d.sensors_no_data, Tone::Idle, t::SSD_NOTE),
                            SensorCell::NotApplicable => ("—", Tone::Idle, t::CAPTION),
                        };
                        paint::text(
                            p,
                            x,
                            rr.top() + 18.,
                            Align::Max,
                            text,
                            style,
                            tone_color(tone),
                        );
                    }
                }
                if sv.matrix.len() <= 3 {
                    for entry in sv.cooling.iter().take(2) {
                        sensor_reading_row(ui, entry);
                    }
                }
                if sv.cooling.len() > 2 {
                    ui.collapsing(
                        if ru {
                            "Остальное охлаждение"
                        } else {
                            "More cooling readings"
                        },
                        |ui| {
                            for entry in sv.cooling.iter().skip(2) {
                                sensor_reading_row(ui, entry);
                            }
                        },
                    );
                }
                for (id, title, readings) in [
                    (
                        "b3-board-voltage",
                        if ru {
                            "Напряжения платы"
                        } else {
                            "Board voltages"
                        },
                        &sv.board_voltages,
                    ),
                    (
                        "b3-dimm-temperature",
                        if ru {
                            "Температуры модулей DIMM"
                        } else {
                            "DIMM temperatures"
                        },
                        &sv.dimm_temperatures,
                    ),
                ] {
                    if !readings.is_empty() {
                        egui::CollapsingHeader::new(title)
                            .id_salt(id)
                            .show(ui, |ui| {
                                for reading in readings {
                                    sensor_reading_row(ui, reading);
                                }
                            });
                    }
                }
                ui.separator();
                ui.collapsing(d.sensors_ref_title, |ui| {
                    for r in &sv.refs {
                        ui.label(format!("{}: {}", r.label, r.range));
                    }
                });
            });
    });
    let footer = Rect::from_min_max(
        egui::pos2(rect.left() + 21., rect.bottom() - 102.),
        rect.max - vec2(82., 10.),
    );
    let fp = p.with_clip_rect(footer);
    paint::text_clipped(
        &fp,
        footer.left(),
        footer.top() + 18.,
        footer.width(),
        &format!("{} {}", d.sensors_power_state_label, sv.power_state),
        t::CAPTION,
        tone_color(sv.power_tone),
    );
    let msg = if !sv.power_message.is_empty() {
        &sv.power_message
    } else {
        &sv.hardware.message
    };
    paint::text_clipped(
        &fp,
        footer.left(),
        footer.top() + 39.,
        footer.width(),
        msg,
        t::SSD_NOTE,
        c::TEXT_SECONDARY,
    );
    paint::text_clipped(
        &fp,
        footer.left(),
        footer.bottom() - 1.,
        footer.width(),
        d.sensors_note,
        t::SSD_NOTE,
        c::TEXT_MUTED,
    );
    draw_sensor_read_indicator(&p, rect, vm);
}

/// v1.0 item 8: lower-right READ indicator of the sensor card — a cyan
/// spinner ring with "READ" in the centre and the REAL elapsed time
/// (00:01, 00:02 …) under it; no percentage. ERROR: a static red ring.
/// Nothing is drawn when idle (the spinner disappears on success).
pub fn sensor_read_indicator_rect(card: Rect) -> Rect {
    Rect::from_center_size(
        egui::pos2(card.right() - 46.0, card.bottom() - 62.0),
        vec2(56.0, 56.0),
    )
}

fn draw_sensor_read_indicator(p: &Painter, card: Rect, vm: &DashboardVm) {
    use super::vm::SensorReadVm;
    let area = sensor_read_indicator_rect(card);
    let center = area.center();
    let r_mid = 22.0;
    match &vm.sensors.read {
        SensorReadVm::Idle => {}
        SensorReadVm::Reading { .. } => {
            paint::ring_track(p, center, r_mid, 3.0, c::BORDER_INNER);
            // Rotating 100° arc with a fading tail (time-driven; static
            // when animation is off, still clearly "in progress").
            let spin = if vm.animate {
                ((vm.time * 300.0) % 360.0) as f32
            } else {
                0.0
            };
            paint::arc_band(p, center, r_mid, 3.4, spin, spin + 110.0, |deg| {
                let k = ((deg - spin) / 110.0).clamp(0.0, 1.0);
                paint::with_alpha(c::TEXT_TITLE, 0.15 + 0.85 * k)
            });
            paint::text(
                p,
                center.x,
                center.y + 4.5,
                Align::Center,
                "READ",
                t::SSD_NOTE,
                c::TEXT_TITLE,
            );
            if let Some(e) = vm.sensors.read.elapsed_text() {
                paint::text(
                    p,
                    center.x,
                    area.bottom() + 14.0,
                    Align::Center,
                    &e,
                    t::SSD_NOTE,
                    c::TEXT_SECONDARY,
                );
            }
        }
        SensorReadVm::Error { .. } => {
            paint::ring_track(p, center, r_mid, 3.0, c::RED_ERROR);
            paint::text(
                p,
                center.x,
                center.y + 4.5,
                Align::Center,
                "ERROR",
                t::SSD_NOTE,
                c::RED_ERROR,
            );
        }
    }
}

/// v1.0 SMART / Health: one compact column — the selected NVMe disk's key
/// facts, then every ATA / SATA disk (HDDs included) with its read-only
/// SMART health and temperature.
mod equipment;
pub use equipment::{draw_crash, draw_smart};

pub fn draw_test_blocks(
    p: &Painter,
    frame: Rect,
    vm: &DashboardVm,
    tests: &[Option<super::vm::TestVm>; 2],
) {
    use super::vm::TestBlockVm;
    let blocks = [
        tests[0]
            .clone()
            .map(TestBlockVm::Done)
            .unwrap_or(TestBlockVm::Waiting(None)),
        match &tests[1] {
            Some(tv) => TestBlockVm::Done(tv.clone()),
            // No retest was needed: the explicit "not needed" caption.
            None => TestBlockVm::Waiting(Some(String::new())),
        },
    ];
    draw_test_block_pair(p, frame, vm, &blocks, tests[1].is_some());
}

/// v0.4.5 live Test 1 / Test 2 blocks: the active one pulses (cyan) with
/// its elapsed clock and live MB/s, a finished one is marked ГОТОВ with its
/// final values and stability, a pending one stays subdued. `retest` labels
/// Test 2 as the confirmation retest.
pub fn draw_test_block_pair(
    p: &Painter,
    frame: Rect,
    vm: &DashboardVm,
    blocks: &[super::vm::TestBlockVm; 2],
    retest: bool,
) {
    use super::vm::TestBlockVm;
    let d = i18n::t(vm.lang);
    let half = frame.width() / 2.0;
    let pulse = super::dashboard::running_stage_intensity(vm.time, vm.animate);
    let retest_busy = retest
        && blocks.iter().any(|b| {
            matches!(b, TestBlockVm::Active { .. })
                || matches!(b, TestBlockVm::Waiting(Some(s)) if !s.is_empty())
        });
    if retest_busy {
        p.rect_filled(
            frame,
            CornerRadius::same(8),
            c::YELLOW_WARNING.gamma_multiply(0.12),
        );
        p.rect_stroke(
            frame,
            CornerRadius::same(8),
            Stroke::new(2.0, c::YELLOW_WARNING),
            StrokeKind::Inside,
        );
        p.circle_filled(
            egui::pos2(frame.right() - 10.0, frame.top() + 10.0),
            4.0 + pulse,
            c::YELLOW_WARNING,
        );
    }
    for (i, block_vm) in blocks.iter().enumerate() {
        let block = Rect::from_min_size(
            egui::pos2(frame.left() + 10.0 + i as f32 * half, frame.top() + 12.0),
            vec2(half - 20.0, frame.height() - 24.0),
        );
        let active = matches!(block_vm, TestBlockVm::Active { .. });
        let waiting = matches!(block_vm, TestBlockVm::Waiting(_));
        let border = if active {
            paint::intensity(c::TEST_BLOCK_BORDER, pulse)
        } else if waiting {
            c::BORDER_INNER
        } else {
            c::TEST_BLOCK_BORDER
        };
        if active {
            // Soft outer glow of the running block.
            p.rect_stroke(
                block.expand(2.0),
                CornerRadius::same(8),
                Stroke::new(2.0, border.gamma_multiply(0.35)),
                StrokeKind::Outside,
            );
        }
        p.rect_stroke(
            block,
            CornerRadius::same(6),
            Stroke::new(if active { 1.5 } else { 1.0 }, border),
            StrokeKind::Inside,
        );
        let cx = block.center().x;
        let name = if i == 0 { d.test1_title } else { d.test2_title };
        let (title, title_col) = match block_vm {
            TestBlockVm::Active { elapsed, .. } => (format!("{name} · {elapsed}"), border),
            TestBlockVm::Done(_) => (format!("{name} · {}", d.test_done), c::TEST_BLOCK_BORDER),
            TestBlockVm::Waiting(_) => (name.to_string(), c::TEXT_MUTED),
        };
        paint::text(
            p,
            cx,
            block.top() + 24.0,
            Align::Center,
            &title,
            t::SSD_RING_LABEL,
            title_col,
        );
        // Caption: state, or (Test 2 of a retest) the two-line retest label.
        let caption = match block_vm {
            TestBlockVm::Waiting(Some(text)) if i == 1 && retest && !text.is_empty() => {
                text.clone()
            }
            _ if i == 1 && retest => d.test_retest_label.to_string(),
            TestBlockVm::Active { .. } => d.test_running.to_string(),
            TestBlockVm::Waiting(Some(text)) if !text.is_empty() => text.clone(),
            TestBlockVm::Waiting(Some(_)) => d.test2_none.to_string(),
            TestBlockVm::Waiting(None) => d.test_waiting.to_string(),
            TestBlockVm::Done(_) => String::new(),
        };
        let (line1, line2) = match caption.split_once(" — ") {
            Some((a, b)) => (a.to_string(), Some(b.to_string())),
            None => (caption.clone(), None),
        };
        for (k, line) in std::iter::once(Some(line1)).chain([line2]).enumerate() {
            let Some(line) = line.filter(|l| !l.is_empty()) else {
                continue;
            };
            paint::text_clipped(
                p,
                block.left() + 8.0,
                block.top() + 42.0 + k as f32 * 13.0,
                block.width() - 16.0,
                &line,
                t::SSD_NOTE,
                if active {
                    c::TEXT_SECONDARY
                } else {
                    c::TEXT_MUTED
                },
            );
        }
        // A pending retest keeps its countdown visible below the values.
        if let TestBlockVm::Waiting(Some(text)) = block_vm
            && !text.is_empty()
            && i == 1
            && retest
        {
            paint::text(
                p,
                cx,
                block.top() + 168.0,
                Align::Center,
                text,
                t::SSD_RING_LABEL,
                c::YELLOW_WARNING,
            );
        }
        let (read, write, value_col) = match block_vm {
            TestBlockVm::Active { read, write, .. } => (
                read.clone().unwrap_or_else(|| "—".into()),
                write.clone().unwrap_or_else(|| "—".into()),
                None,
            ),
            TestBlockVm::Done(tv) => (tv.read.clone(), tv.write.clone(), None),
            TestBlockVm::Waiting(_) => ("—".into(), "—".into(), Some(c::TEXT_MUTED)),
        };
        let rows = [
            ("READ", c::READ_LABEL, c::READ_CURRENT, &read, 90.0),
            ("WRITE", c::WRITE_LABEL, c::WRITE_CURRENT, &write, 136.0),
        ];
        for (label, label_col, value, text, y) in rows {
            paint::text(
                p,
                block.left() + 12.0,
                block.top() + y - 14.0,
                Align::Min,
                label,
                t::SSD_UNIT,
                if waiting { c::TEXT_MUTED } else { label_col },
            );
            paint::text(
                p,
                block.left() + 12.0,
                block.top() + y + 2.0,
                Align::Min,
                "MB/s",
                t::SSD_NOTE,
                c::TEXT_MUTED,
            );
            paint::text(
                p,
                block.right() - 12.0,
                block.top() + y + 8.0,
                Align::Max,
                text,
                t::TEST_METRIC,
                value_col.unwrap_or(value),
            );
        }
        if let TestBlockVm::Done(tv) = block_vm {
            // "STABLE · R 0.4% / W 2.1%": level, then the spreads.
            let (level, spread) = tv
                .stability
                .split_once(" · ")
                .unwrap_or((tv.stability.as_str(), ""));
            paint::text(
                p,
                cx,
                block.top() + 164.0,
                Align::Center,
                level,
                t::BODY_STRONG,
                tone_color(tv.tone),
            );
            paint::text_clipped(
                p,
                block.left() + 10.0,
                block.top() + 180.0,
                block.width() - 20.0,
                spread,
                t::SSD_NOTE,
                tone_color(tv.tone),
            );
            if let Some(delta) = &tv.delta {
                paint::text_clipped(
                    p,
                    block.left() + 10.0,
                    block.bottom() - 9.0,
                    block.width() - 20.0,
                    delta,
                    t::SSD_NOTE,
                    c::TEXT_MUTED,
                );
            }
        }
    }
}

#[cfg(test)]
mod ai_button_tests {
    use super::*;
    #[test]
    fn a6_label_and_icon_fit_original_bounds_ru_en() {
        for lang in [i18n::Language::Ru, i18n::Language::En] {
            let ctx = egui::Context::default();
            crate::ui::fonts::install(&ctx);
            let vm = crate::ui::fixture::master_vm_in(lang);
            let rect = Rect::from_min_size(
                egui::pos2(20.0, 20.0),
                vec2(
                    l::JOURNAL_COMPACT_REPORT_BUTTON[2],
                    l::JOURNAL_COMPACT_REPORT_BUTTON[3],
                ),
            );
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                ai_report_button(ui, rect, &vm);
            });
            out.textures_delta.clear();
            let text = out
                .shapes
                .iter()
                .find_map(|s| {
                    if let egui::Shape::Text(t) = &s.shape {
                        (t.galley.text() == i18n::t(lang).journal_report_button).then_some(t)
                    } else {
                        None
                    }
                })
                .unwrap();
            assert!(
                rect.expand(0.5)
                    .contains_rect(Rect::from_min_size(text.pos, text.galley.size())),
                "label overflow {:?} {:?}",
                text.pos,
                text.galley.size()
            );
        }
    }
}

/// Only the A1 BIOS row adapts; neighbouring cards and the first four rows stay fixed.
fn draw_bios_row(
    ui: &mut Ui,
    card: Rect,
    value: &str,
    vm: &super::vm::BiosVm,
    lang: i18n::Language,
    actions: &mut Vec<Action>,
) {
    let p = ui.painter().clone();
    let center = egui::pos2(card.right() - 23.0, card.bottom() - 16.0);
    let bounds = Rect::from_center_size(center, vec2(30., 30.));
    let tip = if lang == i18n::Language::Ru {
        "Проверить обновление BIOS"
    } else {
        "Check for BIOS updates"
    };
    let button = ui.interact(
        bounds,
        ui.id().with("bios_recheck"),
        if vm.enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    button.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, vm.enabled, tip));
    if vm.enabled && button.hovered() {
        p.rect_filled(bounds.shrink(1.), 6, c::BUTTON_SECONDARY_HOVER);
    }
    paint::icon_refresh(
        &p,
        center,
        13.5,
        if vm.enabled {
            c::BLUE_ACCENT
        } else {
            c::TEXT_MUTED
        },
    );
    paint::action_focus(&p, bounds, &button, 6);
    if button.on_hover_text(tip).clicked() && vm.enabled {
        actions.push(Action::CheckBios);
    }
    let right = bounds.left() - 7.0;
    let x = card.left() + 21.0;
    let font = egui::FontId::proportional(14.2);
    let value_g = p.layout_no_wrap(value.into(), font.clone(), c::IDENT_BIOS);
    let label = if vm.preview.is_empty() {
        vm.label.clone()
    } else {
        format!("{} · {}", vm.label, vm.preview)
    };
    let status_g = p.layout_no_wrap(
        label.clone(),
        egui::FontId::proportional(11.5),
        if vm.available {
            c::GOLD_ACCENT
        } else {
            c::TEXT_MUTED
        },
    );
    let fits = 38.0 + value_g.size().x + status_g.size().x + 18.0 <= right - x;
    let value_y = if fits {
        card.bottom() - 22.0
    } else {
        card.bottom() - 30.0
    };
    let value_font = if fits {
        font.clone()
    } else {
        egui::FontId::proportional(12.0)
    };
    let label_g = p.layout_no_wrap("BIOS".into(), value_font.clone(), c::PASSPORT_LABEL);
    p.galley(egui::pos2(x, value_y), label_g, c::PASSPORT_LABEL);
    let vx = x + 38.0;
    let vg = p.layout_no_wrap(value.into(), value_font, c::IDENT_BIOS);
    // Extremely long vendor strings stay available without ellipsis in a horizontal
    // scroll area; ordinary and long OEM versions use the full first line.
    let vw = if fits { vg.size().x } else { right - vx };
    let vr = Rect::from_min_size(egui::pos2(vx, value_y), vec2(vw, 17.0));
    if vg.size().x <= vw {
        p.galley(vr.min, vg, c::IDENT_BIOS);
    } else {
        ui.scope_builder(egui::UiBuilder::new().max_rect(vr), |ui| {
            egui::ScrollArea::horizontal()
                .id_salt("bios_version")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(value).size(12.0).color(c::IDENT_BIOS));
                });
        });
    }
    let sx = if fits { vx + vw + 10.0 } else { vx };
    let sy = if fits {
        value_y + 1.0
    } else {
        card.bottom() - 15.0
    };
    let status_rect = Rect::from_min_size(
        egui::pos2(sx, sy),
        vec2((status_g.size().x + 8.0).min(right - sx), 14.0),
    );
    if vm.available {
        p.rect_stroke(
            status_rect,
            CornerRadius::same(3),
            Stroke::new(1.0, c::GOLD_ACCENT),
            StrokeKind::Inside,
        );
    }
    let status_color = if vm.available {
        c::GOLD_ACCENT
    } else {
        c::TEXT_MUTED
    };
    if status_g.size().x + 8.0 <= status_rect.width() {
        p.galley(status_rect.min + vec2(4.0, 0.0), status_g, status_color);
    } else {
        // Keep the full result, including beta/uncertainty, reachable without
        // drawing over the refresh button or adjacent cards.
        ui.scope_builder(
            egui::UiBuilder::new().max_rect(status_rect.shrink2(vec2(4.0, 0.0))),
            |ui| {
                egui::ScrollArea::horizontal()
                    .id_salt("bios_status")
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new(&label).size(11.5).color(status_color));
                    });
            },
        );
    }
    let response = ui.interact(
        status_rect,
        egui::Id::new("bios_support_link"),
        if vm.available {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    if response.clicked() && vm.available {
        actions.push(Action::OpenBiosSupport)
    }
    response.on_hover_text(&vm.tooltip);
    ui.interact(vr, egui::Id::new("bios_identity_tip"), egui::Sense::hover())
        .on_hover_text(&vm.tooltip);
}

#[cfg(test)]
mod bios_layout_tests {
    use super::*;
    #[test]
    fn bios_value_date_status_and_preview_fit_a1_without_ellipsis() {
        for scale in [1.0, 1.25, 1.5, 2.0] {
            let ctx = egui::Context::default();
            crate::ui::fonts::install(&ctx);
            ctx.set_pixels_per_point(scale);
            for (value, label, preview) in [
                ("7D46v1R (24.08.2026)", "Актуален", ""),
                ("7E34v1AE0 (24.06.2026)", "Доступен: 7E34v1AF0", ""),
                (
                    "1.AZ0 (24.06.2026)",
                    "На сайте: 7E34v1AF0 · сопоставление не подтверждено",
                    "",
                ),
                ("7D46v1R (24.08.2026)", "Кэш: Актуален", ""),
                (
                    "7D91vHI (22.04.2026)",
                    "Доступен: 7D91vHJ",
                    "Бета: 7D91vHK1",
                ),
                (
                    "R2.43.0-OEM-20261115 (дата неизвестна)",
                    "Не удалось проверить",
                    "",
                ),
            ] {
                let card = Rect::from_min_size(egui::pos2(15.0, 15.0), vec2(539.0, 151.0));
                let vm = super::super::vm::BiosVm {
                    label: label.into(),
                    preview: preview.into(),
                    available: label.starts_with("Доступен"),
                    enabled: true,
                    ..Default::default()
                };
                let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                    draw_bios_row(ui, card, value, &vm, i18n::Language::Ru, &mut Vec::new())
                });
                out.textures_delta.clear();
                let text: Vec<_> = out
                    .shapes
                    .iter()
                    .filter_map(|s| {
                        if let egui::Shape::Text(t) = &s.shape {
                            Some(t)
                        } else {
                            None
                        }
                    })
                    .collect();
                assert!(
                    text.iter().any(|t| t.galley.text() == value),
                    "BIOS/version/date must be intact"
                );
                let right = card.right() - 45.0;
                for t in text {
                    let bounds = Rect::from_min_size(t.pos, t.galley.size());
                    assert!(
                        bounds.right() <= right + 1.0 && bounds.bottom() <= card.bottom() + 1.0,
                        "overflow {} {:?}",
                        t.galley.text(),
                        bounds
                    );
                }
            }
        }
    }
}
