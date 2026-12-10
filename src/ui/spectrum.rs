use egui::{Color32, Rect, Ui, pos2};

const RED: Color32 = Color32::from_rgb(255, 64, 85);
const ORANGE: Color32 = Color32::from_rgb(255, 138, 36);
const YELLOW: Color32 = Color32::from_rgb(255, 212, 59);
const LIME: Color32 = Color32::from_rgb(168, 230, 61);
const GREEN: Color32 = Color32::from_rgb(36, 216, 117);
const CYAN: Color32 = Color32::from_rgb(38, 217, 232);
const BLUE: Color32 = Color32::from_rgb(57, 133, 255);
const VIOLET: Color32 = Color32::from_rgb(168, 85, 247);

/// For a folder, the whole active span has one hue. Blend only near the
/// boundaries so representative values keep their specified color.
pub(crate) fn space_color(fraction: f32) -> Color32 {
    let limits: [(f32, Color32, Color32); 7] = [
        (0.01, VIOLET, BLUE),
        (0.02, BLUE, CYAN),
        (0.05, CYAN, GREEN),
        (0.10, GREEN, LIME),
        (0.15, LIME, YELLOW),
        (0.25, YELLOW, ORANGE),
        (0.40, ORANGE, RED),
    ];
    for (edge, from, to) in limits {
        let begin = edge * 0.90;
        if fraction < begin {
            return from;
        }
        if fraction < edge {
            let weight = (fraction - begin) / (edge - begin);
            return egui::lerp(egui::Rgba::from(from)..=egui::Rgba::from(to), weight).into();
        }
    }
    RED
}

fn progress_window(fraction: Option<f32>, time: f64) -> (f32, f32) {
    if let Some(value) = fraction.filter(|v| v.is_finite()) {
        return (0.0, value.clamp(0.0, 1.0));
    }
    let right = (time as f32 * 0.68).rem_euclid(1.22);
    ((right - 0.22).max(0.0), right.min(1.0))
}

pub(crate) fn paint(ui: &mut Ui, rect: Rect, amount: Option<f32>, color: Color32) {
    let scale = ui.ctx().pixels_per_point();
    let left = (rect.left() * scale).ceil();
    let right = (rect.right() * scale).floor();
    let top = (rect.top() * scale).ceil() / scale;
    let bottom = (rect.bottom() * scale).floor() / scale;
    let width = right - left;
    if width < 1.0 || bottom <= top || !ui.is_rect_visible(rect) {
        return;
    }
    let (lo, hi) = progress_window(amount, ui.input(|input| input.time));
    let mut mesh = egui::Mesh::default();
    let stroke = if scale >= 1.5 { 2 } else { 1 };
    let step = stroke + 1;
    for offset in (0..width as usize).step_by(step) {
        let fraction = (offset as f32 + stroke as f32 * 0.5) / width;
        let tone = if fraction >= lo && fraction <= hi {
            color
        } else {
            Color32::from_rgb(31, 44, 58)
        };
        let x = left + offset as f32;
        mesh.add_colored_rect(
            Rect::from_min_max(
                pos2(x / scale, top),
                pos2((x + stroke as f32).min(right) / scale, bottom),
            ),
            tone,
        );
    }
    ui.painter().add(mesh);
    if amount.is_none() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(65));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_space_fill_uses_valid_boundary_colors() {
        for (fraction, color) in [
            (0.006, VIOLET),
            (0.014, BLUE),
            (0.032, CYAN),
            (0.075, GREEN),
            (0.12, LIME),
            (0.161, YELLOW),
            (0.273, ORANGE),
            (0.426, RED),
        ] {
            assert_eq!(space_color(fraction), color);
        }
        assert_eq!(space_color(0.40), RED);
        assert_ne!(space_color(0.395), ORANGE);
        assert_ne!(space_color(0.395), RED);
    }

    #[test]
    fn unknown_progress_produces_activity_not_an_estimated_counter() {
        assert_eq!(progress_window(Some(2.0), 0.5), (0.0, 1.0));
        assert_eq!(progress_window(Some(-0.1), 0.5), (0.0, 0.0));
        assert_ne!(progress_window(None, 0.2), progress_window(None, 0.8));
    }
}
