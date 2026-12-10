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
    let scale = ctx.pixels_per_point();
    let work = crate::window_placement::own_monitor_work_area();
    let viewport = ctx.content_rect();
    let available = work
        .map(|area| egui::vec2(area.width as f32, area.height as f32) / scale)
        .unwrap_or_else(|| viewport.size());
    let margin = egui::vec2(36., 66.);
    let size = egui::Vec2::from(preferred).min((available - margin).max(egui::vec2(300., 245.)));
    let frame = repair_modal_frame(ctx);
    let contents = |ui: &mut egui::Ui| {
        repair_surface(ui);
        repair_window_heading(ui, title, icon);
        add(ui);
    };
    if ctx.embed_viewports() {
        let mut close = false;
        let mut contents = contents;
        egui::Window::new(title)
            .id(egui::Id::new(("repair-dialog", key)))
            .title_bar(false)
            .frame(frame)
            .default_pos(viewport.center() - size * 0.5)
            .default_size(size - egui::Vec2::splat(36.))
            .max_size(size)
            .resizable(true)
            .open(open)
            .show(ctx, |ui| {
                let before = ui.available_rect_before_wrap();
                contents(ui);
                let rect = egui::Rect::from_min_size(
                    before.right_top() + egui::vec2(-29., -7.),
                    egui::Vec2::splat(28.),
                );
                let response = ui::satin::button(
                    ui,
                    rect,
                    egui::Id::new(("repair-close", key)),
                    "×",
                    None,
                    true,
                    ui::satin::TOOL,
                    17.,
                );
                close = response.clicked();
            });
        if close {
            *open = false;
        }
        return;
    }
    let mut builder = egui::ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(size)
        .with_min_inner_size(egui::vec2(320., 270.).min(size))
        .with_resizable(true);
    if let Some(area) = work {
        let monitor_origin = egui::pos2(area.left as f32 / scale, area.top as f32 / scale);
        builder =
            builder.with_position(monitor_origin + (available - size - egui::vec2(0., 26.)) * 0.5);
    }
    let mut contents = contents;
    detail_window_configured(ctx, key, builder, open, |ui| {
        frame.show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            contents(ui);
        });
    });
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
