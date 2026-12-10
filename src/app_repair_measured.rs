use crate::{repair_geometry as rg, repair_layout as rl};
use ui::tokens::typography::Weight;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RepairDetail {
    Windows(DeepCheck),
    Update,
    Stabilization,
    Thumbnails,
    ComponentStore,
    PreviousWindows,
}

#[derive(Clone)]
struct RepairVolume {
    drive: String,
    label: String,
    serial: String,
    system: bool,
    filesystem: String,
    media: String,
}

impl RepairVolume {
    fn caption(&self, ru: bool) -> String {
        if self.system {
            let tag = repair_extra_text(ru, "системный", "system");
            if self.label.is_empty() {
                tag.into()
            } else {
                format!("{} · {tag}", self.label)
            }
        } else {
            self.label.clone()
        }
    }
}

impl RepairCenterState {
    fn volumes(&self) -> Vec<RepairVolume> {
        use crate::repair_center::{field, rows};
        let Some(data) = self.volume_inventory.as_ref().or(self.analyzed.as_ref()) else {
            return Vec::new();
        };
        let system = {
            let s = field(data, "SystemDrive");
            if s.is_empty() {
                std::env::var("SystemDrive").unwrap_or_default()
            } else {
                s.into()
            }
        };
        let mut volumes: Vec<_> = rows(data, "Volumes")
            .iter()
            .filter_map(|v| {
                let drive = field(v, "Drive").to_ascii_uppercase();
                let serial = field(v, "VolumeSerialNumber");
                (matches!(
                    field(v, "FileSystem").to_ascii_uppercase().as_str(),
                    "NTFS" | "FAT" | "FAT32" | "EXFAT"
                ) && !serial.is_empty()
                    && CenterOp::CheckVolume(drive.clone()).valid())
                .then(|| RepairVolume {
                    system: drive.eq_ignore_ascii_case(&system),
                    drive,
                    label: field(v, "Label").into(),
                    serial: serial.into(),
                    filesystem: field(v, "FileSystem").into(),
                    media: if crate::repair_center::number(v, "DriveType") == Some(2.)
                        || field(v, "BusType").eq_ignore_ascii_case("USB")
                    {
                        "USB".into()
                    } else if field(v, "BusType").eq_ignore_ascii_case("NVMe") {
                        "NVMe".into()
                    } else {
                        field(v, "MediaType").to_ascii_uppercase()
                    },
                })
            })
            .collect();
        volumes.sort_by_key(|v| (!v.system, v.drive.clone()));
        volumes
    }

    fn reconcile_volumes(&mut self, volumes: &[RepairVolume]) {
        if self.volume_selection_lost {
            return;
        }
        if self.volume_serial.is_empty() {
            if let Some(volume) = volumes
                .iter()
                .find(|v| v.drive == self.volume)
                .or_else(|| volumes.first())
            {
                self.select_volume(volume);
            } else {
                self.volume.clear();
            }
            return;
        }
        let same_drive = volumes
            .iter()
            .find(|v| v.drive == self.volume && v.serial == self.volume_serial);
        let same_serial = || {
            let mut matches = volumes.iter().filter(|v| v.serial == self.volume_serial);
            matches.next().filter(|_| matches.next().is_none())
        };
        if let Some(volume) = same_drive.or_else(same_serial) {
            self.select_volume(volume);
        } else {
            self.volume.clear();
            self.volume_selection_lost = true;
        }
    }

    fn select_volume(&mut self, volume: &RepairVolume) {
        self.volume.clone_from(&volume.drive);
        self.volume_serial.clone_from(&volume.serial);
        self.volume_selection_lost = false;
    }

    fn open_detail(&mut self, detail: RepairDetail) {
        self.detail = Some(detail);
    }
}

fn repair_fixed_area(
    ctx: &egui::Context,
    id: &str,
    bounds: egui::Rect,
    add: impl FnOnce(&mut egui::Ui),
) {
    egui::Area::new(egui::Id::new(id))
        .fixed_pos(bounds.min)
        .default_size(bounds.size())
        .movable(false)
        .constrain(false)
        .show(ctx, |ui| {
            ui.set_min_size(bounds.size());
            ui.set_max_size(bounds.size());
            ui.set_clip_rect(bounds);
            add(ui);
        });
}

struct RepairButton<'a> {
    id: &'static str,
    intent: &'static str,
    glyph: &'static str,
    label: &'a str,
    size: f32,
    inset: f32,
}

impl RepairButton<'_> {
    fn draw(&self, ui: &mut egui::Ui, rect: egui::Rect, enabled: bool) -> egui::Response {
        let b =
            rl::Binding::new(self.id, self.intent).response(ui, rect, self.label, enabled, None);
        let inactive_scan = !enabled && self.id == "c1.run";
        let fill = if inactive_scan {
            rl::DISABLED
        } else {
            rl::ACTION
        };
        rl::face(ui, &b, fill, rl::CARD_LINE, 1., enabled);
        let center_offset = if self.id == "c1.run" {
            let reference = rl::metric(self.id).width() as f32;
            (rect.width() - reference) / 2.
        } else {
            0.
        };
        rl::art(ui, self.glyph, rect, center_offset, egui::Color32::WHITE);
        let style = rl::style(self.size, Weight::Regular);
        let color = if inactive_scan { rl::MUTED } else { rl::WHITE };
        let multiline = self.label.lines().count() > 1;
        let x = if self.id == "c1.run" {
            let text = rl::width(ui, self.label, self.size) as f32;
            // The approved action centres the icon and label together.
            (rect.center().x + 20. - text * 0.5).max(rect.left() + 36.)
        } else {
            rect.left() + self.inset
        };
        let p = ui.painter().with_clip_rect(rect.shrink(2.));
        for (i, label) in self.label.lines().enumerate() {
            ui::paint::text_clipped(
                &p,
                x,
                rect.center().y
                    + self.size * 0.33
                    + if multiline {
                        (i as f32 - 0.5) * 22.
                    } else {
                        0.
                    },
                rect.right() - x - 5.,
                label,
                style,
                color,
            );
        }
        b
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum VolumeFilter {
    #[default]
    All,
    System,
    Other,
}
impl VolumeFilter {
    fn label(self, ru: bool) -> &'static str {
        let tr = |a, b| repair_extra_text(ru, a, b);
        match self {
            Self::All => tr("Все тома", "All volumes"),
            Self::System => tr("Системный том", "System volume"),
            Self::Other => tr("Несистемные тома", "Other volumes"),
        }
    }

    fn keeps(self, volume: &RepairVolume) -> bool {
        match self {
            Self::All => true,
            Self::System => volume.system,
            Self::Other => !volume.system,
        }
    }
}

fn repair_tool_button(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    check: DeepCheck,
    ru: bool,
    selected: bool,
) -> (egui::Response, egui::Response) {
    use ui::satin::{self, Icon};
    let tr = |a, b| repair_extra_text(ru, a, b);
    let (id, intent, settings_id, icon, subtitle) = match check {
        DeepCheck::Dism => (
            "c1.dism",
            "repair.select.dism",
            "c1.dism.options",
            Icon::Windows,
            tr("Образ Windows", "Windows image"),
        ),
        DeepCheck::Sfc => (
            "c1.sfc",
            "repair.select.sfc",
            "c1.sfc.options",
            Icon::Report,
            tr("Системные файлы", "System files"),
        ),
        DeepCheck::Chkdsk => (
            "c1.chkdsk",
            "repair.select.chkdsk",
            "c1.chkdsk.options",
            Icon::Drive,
            tr("Файловая система", "File system"),
        ),
    };
    let gear = egui::Rect::from_center_size(
        rect.right_center() - egui::vec2(23., 0.),
        egui::Vec2::splat(36.),
    );
    let main = egui::Rect::from_min_max(rect.min, egui::pos2(gear.left() - 2., rect.bottom()));
    let response =
        rl::Binding::new(id, intent).response(ui, main, check.key(), true, Some(selected));
    rl::record(
        ui,
        id,
        rect,
        Some(intent),
        Some(check.key()),
        Some(true),
        Some(selected),
    );
    rl::record(
        ui,
        &format!("{id}.select"),
        main,
        Some(intent),
        Some(check.key()),
        Some(true),
        Some(selected),
    );
    let surface = if selected {
        satin::ARCHIVE
    } else {
        satin::CARD
    };
    satin::surface(ui.painter(), rect, 8, surface);
    let color = if selected { satin::GOLD } else { satin::INFO };
    let symbol = egui::Rect::from_center_size(
        rect.left_center() + egui::vec2(25., 0.),
        egui::Vec2::splat(30.),
    );
    icon.draw(ui.painter(), symbol, color);
    if check == DeepCheck::Chkdsk {
        Icon::Search.draw(
            ui.painter(),
            egui::Rect::from_center_size(
                symbol.right_bottom() - egui::vec2(4., 4.),
                egui::Vec2::splat(14.),
            ),
            color,
        );
    }
    let x = rect.left() + 48.;
    let text_right = (gear.left() - 4.).max(x + 3.);
    let subtitle_width =
        ui::paint::text_width(ui.painter(), subtitle, rl::style(14., Weight::Regular));
    let caption = if subtitle_width > text_right - x {
        match check {
            DeepCheck::Dism => tr("Образ ОС", "OS image"),
            DeepCheck::Sfc => tr("Файлы ОС", "OS files"),
            DeepCheck::Chkdsk => tr("Том", "Volume"),
        }
    } else {
        subtitle
    };
    for (text, y, size, weight) in [
        (check.key(), rect.top() + 28., 20., Weight::Bold),
        (caption, rect.bottom() - 14., 14., Weight::Regular),
    ] {
        ui::paint::text_clipped(
            ui.painter(),
            x,
            y,
            text_right - x,
            text,
            rl::style(size, weight),
            satin::TEXT,
        );
    }
    ui::paint::action_focus(ui.painter(), main, &response, 8);
    let tip = tr("Параметры исправления", "Repair options");
    let settings = satin::button(
        ui,
        gear,
        egui::Id::new(settings_id),
        "",
        Some(Icon::Gear),
        true,
        satin::TOOL,
        15.,
    )
    .on_hover_text(tip);
    rl::record(
        ui,
        settings_id,
        gear,
        Some("repair.options"),
        Some(tip),
        Some(true),
        None,
    );
    if selected {
        rl::record(
            ui,
            "c1.options",
            gear,
            Some("repair.options"),
            Some(tip),
            Some(true),
            None,
        );
    }
    (response.on_hover_text(subtitle), settings)
}

fn repair_volume_button(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    volume: &RepairVolume,
    index: usize,
    ru: bool,
    selected: bool,
) -> egui::Response {
    use ui::satin::{self, Icon};
    let node = format!("c1.vol{index}");
    let caption = if volume.label.is_empty() {
        volume.filesystem.clone()
    } else {
        format!("{} · {}", volume.caption(ru), volume.filesystem)
    };
    let label = format!("{} · {caption}", volume.drive);
    let response = ui.interact(
        rect,
        egui::Id::new(("repair-volume", volume.drive.as_str())),
        egui::Sense::click(),
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &label));
    rl::record(
        ui,
        &node,
        rect,
        Some(&format!("volume.select.{index}")),
        Some(&label),
        Some(true),
        Some(selected),
    );
    let p = ui.painter();
    satin::surface(
        p,
        rect,
        8,
        if selected {
            satin::ARCHIVE
        } else {
            satin::CARD
        },
    );
    let (icon, color) = if volume.system {
        (Icon::Windows, satin::INFO)
    } else {
        match volume.media.as_str() {
            "USB" => (Icon::Usb, satin::CYAN),
            "NVMe" | "SSD" => (Icon::Chip, satin::CYAN),
            _ => (Icon::Drive, satin::INFO),
        }
    };
    icon.draw(
        p,
        egui::Rect::from_center_size(
            rect.left_center() + egui::vec2(25., 0.),
            egui::Vec2::splat(30.),
        ),
        color,
    );
    let x = rect.left() + 49.;
    let text_right = rect.right() - if selected { 32. } else { 7. };
    ui::paint::text(
        p,
        x,
        rect.top() + 28.,
        egui::Align::Min,
        &volume.drive,
        rl::style(24., Weight::Bold),
        rl::WHITE,
    );
    satin::label(
        p,
        &caption,
        egui::Rect::from_min_max(
            egui::pos2(x, rect.bottom() - 30.),
            egui::pos2(text_right, rect.bottom() - 4.),
        ),
        14.,
        Weight::Regular,
        satin::TEXT,
        egui::Align::Min,
    );
    if selected {
        let center = rect.right_center() - egui::vec2(17., 0.);
        p.circle_filled(center, 9., satin::GOLD);
        p.add(egui::Shape::line(
            vec![
                center + egui::vec2(-4., 0.),
                center + egui::vec2(-1., 3.),
                center + egui::vec2(4., -4.),
            ],
            egui::Stroke::new(1.8, satin::ROOT),
        ));
    }
    ui::paint::action_focus(p, rect, &response, 8);
    let kind = if volume.media.is_empty() {
        ""
    } else {
        volume.media.as_str()
    };
    response.on_hover_text(format!("{label}\n{} {kind}", volume.filesystem))
}

impl WinStateDiagApp {
    fn draw_measured_repair(
        &mut self,
        ctx: &egui::Context,
        a: &mut CenterActions,
        ru: bool,
        busy: bool,
    ) {
        let client = ctx.content_rect();
        let dock_base = if self
            .repair_center
            .active_op
            .as_ref()
            .is_some_and(|op| *op != CenterOp::VolumeInventory)
            || self.repair_busy()
            || self.repair_center.space.rx.is_some()
        {
            102
        } else if self.repair_center.completion.is_some() {
            123
        } else {
            54
        };
        let expanded = if self.repair_center.expanded_log {
            self.repair_center
                .log_points
                .max(116.)
                .min((client.height() * 0.45).max(116.)) as i32
        } else {
            0
        };
        let page = rg::page(
            client.width().round() as i32,
            client.height().round() as i32,
            crate::ui::satin::HEADER_HEIGHT as i32 + 7,
            dock_base + expanded,
        );
        let body = rl::rect(page.body, client.min);
        let render = |app: &mut Self,
                      a: &mut CenterActions,
                      ui: &mut egui::Ui,
                      rect: egui::Rect,
                      side: Option<bool>| {
            ui.painter().rect_filled(rect, 0, rl::BACKGROUND);
            ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
            ui.spacing_mut().scroll.bar_width = 7.;
            let scroll = egui::ScrollArea::vertical()
                .id_salt("repair-page-scroll")
                .max_height(rect.height())
                .auto_shrink([false, false])
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                .show(ui, |ui| {
                    let start = ui.cursor().min;
                    let x = if side == Some(true) {
                        page.portable_x.0
                    } else {
                        page.tools_x.0
                    };
                    let origin = start - egui::vec2(x as f32, rg::REFERENCE_BODY_TOP as f32);
                    let column = |id, (left, right), shift| {
                        let r = rl::metric(id);
                        rg::Rect::new(left, r.top + shift, right - 10, r.bottom + shift)
                    };
                    let mut end = rg::REFERENCE_BODY_TOP;
                    if side != Some(true) {
                        let mut shift = app.draw_measured_c1(
                            ui,
                            a,
                            column("c1", page.tools_x, 0),
                            origin,
                            ru,
                            busy,
                        );
                        shift += app.draw_measured_actions(
                            ui,
                            a,
                            column("c2", page.tools_x, shift),
                            origin,
                            ru,
                            busy,
                            "c2",
                        );
                        let top = rl::metric("c4").top + shift;
                        let (left, right) = page.tools_x;
                        app.draw_stabilization_entry(
                            ui,
                            rl::rect(rg::Rect::new(left, top, right - 10, top + 88), origin),
                            ru,
                        );
                        shift += 99;
                        shift += app.draw_measured_actions(
                            ui,
                            a,
                            column("c4", page.tools_x, shift),
                            origin,
                            ru,
                            busy,
                            "c4",
                        );
                        end = rl::metric("c4").bottom + shift;
                    }
                    if side != Some(false) {
                        let top = if side.is_some() { end } else { end + 12 };
                        let (left, right) = page.portable_x;
                        let bounds = rg::Rect::new(
                            left,
                            top,
                            right - 10,
                            rg::REFERENCE_BODY_TOP + rect.height() as i32 - 4,
                        );
                        let (bottom, action) =
                            draw_c8(ui, &mut app.repair_center.tools, bounds, origin, ru);
                        a.tool = action;
                        end = bottom;
                    }
                    ui.allocate_space(egui::vec2(
                        (rect.width() - 10.).max(1.),
                        (end - rg::REFERENCE_BODY_TOP) as f32 + 3.,
                    ));
                });
            if side != Some(false) {
                let focused = ui.ctx().memory(|m| m.focused());
                let c8_focused = focused.is_some_and(|id| {
                    c8::TOOLS.iter().any(|tool| {
                        ["c8-launch", "c8-edit-path"]
                            .into_iter()
                            .any(|kind| id == egui::Id::new((kind, tool.id)))
                    })
                });
                if c8_focused || ui.rect_contains_pointer(scroll.inner_rect) {
                    let change = ui.input_mut(|i| {
                        use egui::{Key, Modifiers};
                        if i.consume_key(Modifiers::NONE, Key::PageDown) {
                            Some(rect.height() * 0.85)
                        } else if i.consume_key(Modifiers::NONE, Key::PageUp) {
                            Some(-rect.height() * 0.85)
                        } else if i.consume_key(Modifiers::NONE, Key::End) {
                            Some(f32::MAX)
                        } else if i.consume_key(Modifiers::NONE, Key::Home) {
                            Some(-f32::MAX)
                        } else {
                            None
                        }
                    });
                    if let Some(delta) = change {
                        let mut state = scroll.state;
                        state.offset.y = (state.offset.y + delta).clamp(
                            0.,
                            (scroll.content_size.y - scroll.inner_rect.height()).max(0.),
                        );
                        state.store(ui.ctx(), scroll.id);
                        ui.ctx().request_repaint();
                    }
                }
            }
        };
        if page.flow == rg::Flow::Columns {
            for (id, (left, right), portable) in [
                ("repair-tools", page.tools_x, false),
                ("repair-portable", page.portable_x, true),
            ] {
                let bounds = rl::rect(
                    rg::Rect::new(left, page.body.top, right, page.body.bottom),
                    client.min,
                );
                repair_fixed_area(ctx, id, bounds, |ui| {
                    render(self, a, ui, bounds, Some(portable))
                });
            }
        } else {
            repair_fixed_area(ctx, "repair-body", body, |ui| {
                render(self, a, ui, body, None)
            });
        }
        repair_fixed_area(ctx, "repair-dock", rl::rect(page.dock, client.min), |ui| {
            self.draw_measured_dock(ui, a, page.dock, client.min, expanded, ru, busy);
        });
        repair_fixed_area(
            ctx,
            "repair-footer",
            rl::rect(page.footer, client.min),
            |ui| {
                self.draw_repair_footer(ui, rl::rect(page.footer, client.min), ru);
            },
        );
    }

    fn draw_stabilization_entry(&mut self, ui: &mut egui::Ui, outer: egui::Rect, ru: bool) {
        let tr = |a, b| repair_extra_text(ru, a, b);
        rl::record_panel(ui, "c3", outer, rl::PANEL);
        rl::heading(ui, outer, tr("C3  Стабилизация", "C3  Stabilization"), 25.);
        let rect = egui::Rect::from_min_max(
            outer.min + egui::vec2(15., 34.),
            outer.max - egui::vec2(15., 10.),
        );
        let label = tr("Стабилизация Windows", "Windows stabilization");
        let response = rl::Binding::new("c3.stabilize", "servicing.stabilization")
            .response(ui, rect, label, true, None);
        let lime = egui::Color32::from_rgb(145, 235, 36);
        let color = if response.hovered() {
            egui::Color32::from_rgb(17, 30, 17)
        } else {
            egui::Color32::from_rgb(4, 8, 7)
        };
        rl::face(ui, &response, color, lime, 1.2, true);
        draw_stabilization_leaf(
            ui.painter(),
            egui::Rect::from_center_size(
                rect.left_center() + egui::vec2(26., 0.),
                egui::Vec2::splat(29.),
            ),
        );
        ui::satin::label(
            ui.painter(),
            label,
            egui::Rect::from_min_max(
                rect.min + egui::vec2(49., 0.),
                rect.max - egui::vec2(8., 0.),
            ),
            17.,
            Weight::Semibold,
            ui::satin::TEXT,
            egui::Align::Min,
        );
        if response.clicked() {
            self.repair_center.open_detail(RepairDetail::Stabilization);
        }
    }

    fn draw_measured_c1(
        &mut self,
        ui: &mut egui::Ui,
        a: &mut CenterActions,
        mut panel: rg::Rect,
        origin: egui::Pos2,
        ru: bool,
        busy: bool,
    ) -> i32 {
        use ui::satin::{self, Icon};
        let tr = |a, b| repair_extra_text(ru, a, b);
        let check = self.repair_center.tool.unwrap_or(DeepCheck::Dism);
        let is_disk = check == DeepCheck::Chkdsk;
        let all = if is_disk {
            self.repair_center.volumes()
        } else {
            Vec::new()
        };
        if is_disk {
            self.repair_center.reconcile_volumes(&all);
        }
        let filter = self.repair_center.volume_filter;
        let volumes = all.iter().filter(|v| filter.keeps(v)).collect::<Vec<_>>();
        const GAP: f32 = 8.;
        const TOOL_H: f32 = 70.;
        const VOLUME_H: f32 = 56.;
        let max_rows = if ui.ctx().content_rect().height() >= 900. {
            3
        } else {
            2
        };
        let rows = volumes.len().div_ceil(2).min(max_rows);
        let lower = if !is_disk {
            0
        } else if rows == 0 {
            43
        } else {
            rows as i32 * 64 + 7
        };
        let old_bottom = panel.bottom;
        panel.bottom = panel.top + 50 + (2. * TOOL_H + GAP) as i32 + 14 + lower;
        let outer = rl::rect(panel, origin);
        rl::record_panel(ui, "c1", outer, rl::PANEL);
        rl::heading(
            ui,
            outer,
            tr("C1  Windows и диск", "C1  Windows and disk"),
            29.,
        );
        if is_disk {
            let refresh = egui::Rect::from_min_size(
                outer.right_top() + egui::vec2(-49., 9.),
                egui::vec2(35., 30.),
            );
            if satin::button(
                ui,
                refresh,
                egui::Id::new("c1.refresh-volumes"),
                "",
                Some(Icon::Refresh),
                !busy,
                satin::TOOL,
                14.,
            )
            .on_hover_text(tr("Обновить список томов", "Refresh volumes"))
            .clicked()
                && !busy
            {
                a.run = Some(CenterOp::VolumeInventory);
            }
            if all.len() > 1 {
                let filter_rect = egui::Rect::from_min_size(
                    outer.right_top() + egui::vec2(-204., 9.),
                    egui::vec2(147., 29.),
                );
                ui.scope_builder(egui::UiBuilder::new().max_rect(filter_rect), |ui| {
                    repair_surface(ui);
                    ui.spacing_mut().interact_size.y = 28.;
                    egui::ComboBox::from_id_salt("repair_volume_filter")
                        .width(145.)
                        .selected_text(self.repair_center.volume_filter.label(ru))
                        .show_ui(ui, |ui| {
                            for mode in
                                [VolumeFilter::All, VolumeFilter::System, VolumeFilter::Other]
                            {
                                ui.selectable_value(
                                    &mut self.repair_center.volume_filter,
                                    mode,
                                    mode.label(ru),
                                );
                            }
                        });
                });
            }
        }
        let left = outer.left() + 15.;
        let top = outer.top() + 50.;
        let width = (outer.width() - 30. - GAP) * 0.5;
        let rect = |i: usize| {
            egui::Rect::from_min_size(
                egui::pos2(
                    left + (i % 2) as f32 * (width + GAP),
                    top + (i / 2) as f32 * (TOOL_H + GAP),
                ),
                egui::vec2(width, TOOL_H),
            )
        };
        for (i, tool) in [DeepCheck::Dism, DeepCheck::Sfc, DeepCheck::Chkdsk]
            .into_iter()
            .enumerate()
        {
            let (pick, options) = repair_tool_button(ui, rect(i), tool, ru, tool == check);
            if options.clicked() {
                self.repair_center.open_detail(RepairDetail::Windows(tool));
            }
            if pick.clicked() {
                self.repair_center.tool = Some(tool);
                if tool == DeepCheck::Chkdsk && check != DeepCheck::Chkdsk && !busy {
                    a.run = Some(CenterOp::VolumeInventory);
                }
            }
        }
        let selected = all.iter().find(|v| {
            v.drive == self.repair_center.volume && v.serial == self.repair_center.volume_serial
        });
        let run = if is_disk {
            selected.map(|v| CenterOp::CheckVolume(v.drive.clone()))
        } else {
            Some(CenterOp::CheckSystem(check))
        };
        let label = match &run {
            Some(CenterOp::CheckVolume(drive)) => format!("{} {drive}", tr("Проверить", "Check")),
            _ if is_disk => tr("Выбери том", "Select a volume").into(),
            _ => format!("{} {}", tr("Проверить", "Check"), check.key()),
        };
        let run_rect = rect(3);
        let enabled = !busy && run.is_some();
        let response = satin::button(
            ui,
            run_rect,
            egui::Id::new("c1.run"),
            &label,
            Some(Icon::Play),
            enabled,
            satin::BLUE,
            18.,
        );
        rl::record(
            ui,
            "c1.run",
            run_rect,
            Some("repair.run_selected"),
            Some(&label),
            Some(enabled),
            None,
        );
        if enabled && response.clicked() {
            a.run = run;
        }
        let volume_y = rect(3).bottom() + 8.;
        if is_disk && !volumes.is_empty() {
            let bounds = egui::Rect::from_min_size(
                egui::pos2(left, volume_y),
                egui::vec2(width * 2. + GAP, rows as f32 * (VOLUME_H + GAP) - GAP),
            );
            ui.scope_builder(egui::UiBuilder::new().max_rect(bounds), |ui| {
                ui.set_clip_rect(ui.clip_rect().intersect(bounds));
                egui::ScrollArea::vertical()
                    .id_salt("repair_volume_grid")
                    .max_height(bounds.height())
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let min = ui.cursor().min;
                        let cell = (ui.available_width() - GAP).min(width * 2.) * 0.5;
                        for (index, volume) in volumes.iter().enumerate() {
                            let r = egui::Rect::from_min_size(
                                min + egui::vec2(
                                    (index % 2) as f32 * (cell + GAP),
                                    (index / 2) as f32 * (VOLUME_H + GAP),
                                ),
                                egui::vec2(cell, VOLUME_H),
                            );
                            if repair_volume_button(
                                ui,
                                r,
                                volume,
                                index,
                                ru,
                                self.repair_center.volume == volume.drive,
                            )
                            .clicked()
                            {
                                self.repair_center.select_volume(volume);
                            }
                        }
                        ui.allocate_space(egui::vec2(
                            cell * 2. + GAP,
                            volumes.len().div_ceil(2) as f32 * (VOLUME_H + GAP) - GAP,
                        ));
                    });
            });
        } else if is_disk {
            rl::text(
                ui,
                left,
                volume_y + 22.,
                tr(
                    "Тома недоступны · обнови список",
                    "No volumes · refresh the list",
                ),
                14.,
                Weight::Regular,
                satin::MUTED,
            );
        }
        panel.bottom - old_bottom
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_measured_actions(
        &mut self,
        ui: &mut egui::Ui,
        a: &mut CenterActions,
        mut panel: rg::Rect,
        origin: egui::Pos2,
        ru: bool,
        busy: bool,
        section: &str,
    ) -> i32 {
        let tr = |a, b| repair_extra_text(ru, a, b);
        let entries: &[RepairButton<'_>] = match section {
            "c2" => &[
                RepairButton {
                    id: "c2.cache",
                    intent: "wu.clear_download_cache",
                    glyph: "c2.cache.icon",
                    label: tr("Очистить кэш", "Clear cache"),
                    size: 18.,
                    inset: 72.,
                },
                RepairButton {
                    id: "c2.deep",
                    intent: "wu.deep_clean",
                    glyph: "c2.deep.icon",
                    label: tr("Глубокая очистка", "Deep cleanup"),
                    size: 18.,
                    inset: 68.,
                },
                RepairButton {
                    id: "c2.repair",
                    intent: "wu.repair",
                    glyph: "c2.repair.icon",
                    label: tr("Восстановить", "Repair"),
                    size: 18.,
                    inset: 74.,
                },
            ],
            "c4" => &[
                RepairButton {
                    id: "c4.space",
                    intent: "space.open_analyzer",
                    glyph: "c4.space.icon",
                    label: tr("Анализ\nместа", "Space\nanalysis"),
                    size: 18.,
                    inset: 71.,
                },
                RepairButton {
                    id: "c4.thumbs",
                    intent: "cleanup.thumbnails",
                    glyph: "c4.thumbs.icon",
                    label: tr("Эскизы", "Thumbnails"),
                    size: 18.,
                    inset: 72.,
                },
                RepairButton {
                    id: "c4.winsxs",
                    intent: "cleanup.component_store",
                    glyph: "c4.winsxs.icon",
                    label: "WinSxS",
                    size: 18.,
                    inset: 71.,
                },
                RepairButton {
                    id: "c4.old",
                    intent: "cleanup.previous_windows",
                    glyph: "c4.old.icon",
                    label: tr("Удалить\nWindows.old", "Remove\nWindows.old"),
                    size: 16.,
                    inset: 64.,
                },
            ],
            _ => unreachable!("unknown repair card"),
        };
        let cells = entries.iter().map(|b| rl::metric(b.id)).collect::<Vec<_>>();
        let minimums = entries
            .iter()
            .map(|b| b.inset as i32 + rl::width(ui, b.label, b.size) + 5)
            .collect::<Vec<_>>();
        let (controls, wrap) = rl::fit(rl::metric(section), panel, &cells, &minimums);
        panel.bottom += wrap;
        let outer = rl::rect(panel, origin);
        rl::record_panel(ui, section, outer, rl::PANEL);
        let (heading, dy) = match section {
            "c2" => ("C2  Windows Update", 28.),
            "c4" => (tr("C4  Очистка", "C4  Cleanup"), 28.),
            _ => unreachable!("unknown repair section"),
        };
        rl::heading(ui, outer, heading, dy);
        if section == "c4" {
            let w = (outer.width() * 0.44).clamp(104., 169.);
            let rect = egui::Rect::from_min_size(
                egui::pos2(outer.right() - w - 11., outer.top() + 8.),
                egui::vec2(w, 32.),
            );
            if crate::ui::satin::button(
                ui,
                rect,
                egui::Id::new("c4_smart_clean"),
                "Smart Clean 2.0",
                (w > 143.).then_some(crate::ui::satin::Icon::Broom),
                true,
                crate::ui::satin::CONTROL,
                14.,
            )
            .clicked()
            {
                a.open_smart_clean = true;
            }
        }
        if section == "c2" {
            let title =
                egui::Rect::from_min_size(outer.min + egui::vec2(16., 5.), egui::vec2(240., 31.));
            let tip = tr("Подробности Windows Update", "Windows Update details");
            if rl::Binding::new("repair-update-details", "wu.details")
                .response(ui, title, tip, true, None)
                .on_hover_text(tip)
                .clicked()
            {
                self.repair_center.open_detail(RepairDetail::Update);
            }
        }
        for (entry, bounds) in entries.iter().zip(controls) {
            let enabled = !busy || entry.id == "c4.space";
            if !entry.draw(ui, rl::rect(bounds, origin), enabled).clicked() || !enabled {
                continue;
            }
            match entry.id {
                "c2.cache" => a.stage = Some(CenterOp::UpdateCache),
                "c2.deep" => a.stage = Some(CenterOp::UpdateDeepCleanup),
                "c2.repair" => a.stage = Some(CenterOp::UpdateRepair),
                "c4.space" => a.open_space = true,
                "c4.thumbs" => {
                    self.repair_center.open_detail(RepairDetail::Thumbnails);
                    if self.repair_center.analyzed.is_none() {
                        a.run = Some(CenterOp::Analyze);
                    }
                }
                "c4.winsxs" => self.repair_center.open_detail(RepairDetail::ComponentStore),
                "c4.old" => self
                    .repair_center
                    .open_detail(RepairDetail::PreviousWindows),
                _ => {}
            }
        }
        wrap
    }
}
