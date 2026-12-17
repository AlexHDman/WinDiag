fn repair_button(
    ui: &mut egui::Ui,
    label: &str,
    icon: Option<ui::satin::Icon>,
    palette: ui::satin::Surface,
    enabled: bool,
) -> egui::Response {
    let measured = ui.fonts_mut(|f| {
        f.layout_no_wrap(
            label.into(),
            crate::ui::fonts::font(rl::style(15., Weight::Semibold)),
            ui::satin::TEXT,
        )
        .size()
        .x
    });
    let width = measured.ceil() + if icon.is_some() { 59. } else { 28. };
    let id = ui.next_auto_id().with("repair-satin-button");
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(width.min(ui.available_width()), 37.),
        egui::Sense::hover(),
    );
    ui::satin::button(ui, rect, id, label, icon, enabled, palette, 15.)
}

fn repair_toggle(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    label: &str,
    value: &mut bool,
    confirmation: bool,
) -> egui::Response {
    let id = ui.id().with(id);
    let size = if confirmation {
        egui::vec2(52., 28.)
    } else {
        egui::vec2(44., 24.)
    };
    let width = (size.x + 9. + rl::width(ui, label, 15.) as f32 + 5.).min(ui.available_width());
    let (hit, _) = ui.allocate_exact_size(egui::vec2(width, size.y + 4.), egui::Sense::hover());
    let track =
        egui::Rect::from_center_size(hit.left_center() + egui::vec2(size.x * 0.5, 0.), size);
    let mut response =
        ui::satin::switch_with_track(ui, hit, track, id, label, *value, ui.is_enabled());
    if response.clicked() {
        *value = !*value;
        response.mark_changed();
    }
    ui::satin::label(
        ui.painter(),
        label,
        egui::Rect::from_min_max(hit.min + egui::vec2(size.x + 9., 0.), hit.max),
        15.,
        Weight::Regular,
        ui::satin::TEXT,
        egui::Align::Min,
    );
    response
}

fn repair_surface(ui: &mut egui::Ui) {
    use ui::satin;
    details_text_scale(ui.style_mut());
    let v = ui.visuals_mut();
    v.override_text_color = Some(satin::TEXT);
    v.panel_fill = satin::ROOT;
    v.window_fill = egui::Color32::from_rgb(7, 25, 39);
    v.extreme_bg_color = egui::Color32::from_rgb(11, 34, 52);
    v.widgets.inactive.weak_bg_fill = satin::TOOL.bottom;
    v.widgets.inactive.bg_fill = satin::CARD.top;
    v.widgets.inactive.bg_stroke = egui::Stroke::new(1., satin::TOOL.border);
    v.widgets.hovered.weak_bg_fill = satin::TOOL.top;
    v.widgets.hovered.bg_fill = satin::TOOL.top;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1., satin::CYAN);
    v.widgets.active.weak_bg_fill = satin::CONTROL.bottom;
    v.widgets.active.bg_stroke = egui::Stroke::new(1., satin::CYAN);
    for widget in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
    ] {
        widget.corner_radius = egui::CornerRadius::same(7);
        widget.fg_stroke.color = satin::TEXT;
    }
    v.selection.bg_fill = satin::CONTROL.top;
    v.selection.stroke = egui::Stroke::new(1.0, satin::CYAN);
    ui.spacing_mut().interact_size.y = 34.;
}

fn repair_window_heading(ui: &mut egui::Ui, title: &str, icon: ui::satin::Icon) {
    ui.horizontal_wrapped(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::Vec2::splat(25.), egui::Sense::hover());
        icon.draw(ui.painter(), rect, ui::satin::CYAN);
        ui.label(
            egui::RichText::new(title)
                .size(22.)
                .strong()
                .color(ui::satin::CYAN),
        );
    });
    ui.add_space(5.);
    ui.separator();
    ui.add_space(5.);
}

fn repair_dialog(
    ctx: &egui::Context,
    key: &str,
    title: &str,
    icon: ui::satin::Icon,
    preferred: [f32; 2],
    open: &mut bool,
    mut add: impl FnMut(&mut egui::Ui),
) {
    // Use the actual WinDiag owner for the tool and its confirmation.
    // Only one layer is submitted by repair_center_page each frame.
    let size = egui::Vec2::from(preferred)
        .min((ctx.content_rect().size() - egui::vec2(60., 66.)).max(egui::vec2(160., 140.)));
    let mut close = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    egui::Modal::new(egui::Id::new(("repair-dialog", key)))
        .frame(repair_modal_frame(ctx))
        .show(ctx, |ui| {
            ui.set_width(size.x);
            ui.set_height(size.y);
            repair_surface(ui);
            let top = ui.cursor().min;
            ui.scope_builder(
                egui::UiBuilder::new().max_rect(egui::Rect::from_min_size(
                    top,
                    egui::vec2(size.x - 40., 42.),
                )),
                |ui| repair_window_heading(ui, title, icon),
            );
            let rect = egui::Rect::from_min_size(
                top + egui::vec2(size.x - 32., 0.),
                egui::Vec2::splat(32.),
            );
            close |= ui::satin::button(
                ui,
                rect,
                egui::Id::new(("repair-close", key)),
                "×",
                None,
                true,
                ui::satin::TOOL,
                18.,
            )
            .clicked();
            if !close {
                add(ui);
            }
        });
    if close {
        *open = false;
        ctx.request_repaint();
    }
}

fn repair_modal_frame(ctx: &egui::Context) -> egui::Frame {
    egui::Frame::window(&ctx.global_style())
        .fill(egui::Color32::from_rgb(11, 34, 52))
        .stroke(egui::Stroke::new(1.8, ui::satin::CYAN))
        .corner_radius(10)
        .inner_margin(18)
}

fn draw_stabilization_leaf(painter: &egui::Painter, rect: egui::Rect) {
    static LEAF: std::sync::OnceLock<Vec<Vec<egui::Pos2>>> = std::sync::OnceLock::new();
    let paths = LEAF.get_or_init(|| {
        include_str!("../assets/repair/stabilization-leaf.svg")
            .split("points=\"")
            .skip(1)
            .filter_map(|p| p.split_once('"').map(|(points, _)| points))
            .map(|line| {
                line.split_ascii_whitespace()
                    .filter_map(|pair| {
                        let (x, y) = pair.split_once(',')?;
                        Some(egui::pos2(
                            x.parse::<f32>().ok()? / 32.,
                            y.parse::<f32>().ok()? / 32.,
                        ))
                    })
                    .collect()
            })
            .collect()
    });
    let stroke = egui::Stroke::new(1.45, egui::Color32::from_rgb(145, 235, 36));
    for path in paths {
        let points = path
            .iter()
            .map(|p| rect.min + p.to_vec2() * rect.size())
            .collect();
        painter.add(egui::Shape::line(points, stroke));
    }
}
