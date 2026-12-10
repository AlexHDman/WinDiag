//! Common bounds and interior regions for bounded Satin dialogs.
use super::satin;
use egui::{Color32, Frame, Rect, Stroke, Ui, Vec2, pos2};

pub(crate) fn fit(view: Rect, preferred: Vec2) -> Vec2 {
    (view.size() - Vec2::splat(16.))
        .max(Vec2::splat(64.))
        .min(preferred)
}

pub(crate) fn modal(ctx: &egui::Context, id: egui::Id, size: Vec2, light: bool) -> egui::Modal {
    let top_left = ctx.content_rect().center() - size / 2.;
    let area = egui::Area::new(id)
        .kind(egui::UiKind::Modal)
        .order(egui::Order::Foreground)
        .sense(egui::Sense::hover())
        .fixed_pos(top_left)
        .default_size(size)
        .constrain(false);
    egui::Modal::new(id).area(area).frame(frame(light))
}

pub(crate) fn frame(light: bool) -> Frame {
    Frame::new()
        .corner_radius(11)
        .fill(if light {
            Color32::from_rgb(245, 249, 252)
        } else {
            satin::ROOT
        })
        .stroke(Stroke::new(1., satin::VIOLET.border))
}

pub(crate) fn title_color(light: bool) -> Color32 {
    if light {
        Color32::from_rgb(0, 92, 116)
    } else {
        satin::CYAN
    }
}

pub(crate) fn surface(ui: &mut Ui, outer_size: Vec2) -> Rect {
    let size = outer_size - Vec2::splat(2.);
    let rect = Rect::from_min_size(ui.cursor().min, size);
    ui.set_min_size(size);
    ui.set_max_size(size);
    rect.shrink(13.)
}

pub(crate) fn region(ui: &mut Ui, id: &'static str, rect: Rect) -> Ui {
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .id_salt(id)
            .max_rect(rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    child.set_clip_rect(ui.clip_rect().intersect(rect));
    child
}

pub(crate) fn split(body: Rect, threshold: f32, sidebar: f32, compact_height: f32) -> (Rect, Rect) {
    if body.width() >= threshold {
        let x = body.left() + sidebar;
        (
            Rect::from_min_max(body.min, pos2(x, body.bottom())),
            Rect::from_min_max(pos2(x + 12., body.top()), body.max),
        )
    } else {
        let y = body.top() + compact_height.min(body.height() * 0.38);
        (
            Rect::from_min_max(body.min, pos2(body.right(), y)),
            Rect::from_min_max(pos2(body.left(), y + 8.), body.max),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_at_supported_dpi() {
        for scale in [1., 1.25, 1.5] {
            let client = Rect::from_min_size(pos2(0., 0.), egui::vec2(1366., 768.) / scale);
            let size = fit(client, egui::vec2(640., 540.));
            assert_eq!(size.x, 640.);
            assert!(size.y <= client.height() - 16.);
        }
    }
}
