//! Optional paint layer. Layout, hit testing, diagnostics and completion all
//! belong to the standard dashboard. No clocks or timers for a known value.
use super::{
    paint,
    satin::{self, Surface},
    vm::{OverallVm, Tone},
};
use egui::{Color32 as C, Painter, Pos2, Rect, Stroke};

pub(super) const PANEL: Surface = Surface {
    top: C::from_rgb(28, 49, 70),
    bottom: C::from_rgb(13, 29, 46),
    border: C::from_rgb(65, 91, 118),
};

pub(super) fn finish(p: &Painter, r: Rect, radius: u8) {
    let inset = f32::from(radius) + 1.;
    if r.width() <= inset * 2. || r.height() < 15. {
        return;
    }
    let y = r.top() + 1.6;
    let to = r.left() + inset + (r.width() - 2. * inset) * 0.68;
    let start = Pos2::new(r.left() + inset, y);
    p.line_segment(
        [start, Pos2::new(to, y)],
        Stroke::new(0.8, C::from_white_alpha(26)),
    );
}
pub(super) fn control(p: &Painter, r: Rect, radius: u8, fill: C, border: C, pressed: bool) {
    satin::surface(
        p,
        r,
        radius,
        Surface {
            top: paint::lerp(fill, C::WHITE, if pressed { 0.02 } else { 0.084 }),
            bottom: paint::lerp(fill, C::BLACK, if pressed { 0.20 } else { 0.105 }),
            border,
        },
    );
}
pub(crate) fn widgets(v: &mut egui::Visuals) {
    v.window_corner_radius = egui::CornerRadius::same(10);
    v.window_fill = C::from_rgb(16, 30, 48);
    v.window_shadow.color = C::from_black_alpha(89);
    for (style, fill, line) in [
        (
            &mut v.widgets.inactive,
            C::from_rgb(33, 56, 79),
            C::from_rgb(68, 102, 132),
        ),
        (
            &mut v.widgets.hovered,
            C::from_rgb(34, 77, 106),
            C::from_rgb(82, 191, 225),
        ),
        (
            &mut v.widgets.active,
            C::from_rgb(17, 83, 143),
            C::from_rgb(103, 217, 255),
        ),
        (
            &mut v.widgets.open,
            C::from_rgb(58, 50, 109),
            C::from_rgb(179, 147, 252),
        ),
    ] {
        style.bg_stroke = Stroke::new(1., line);
        style.bg_fill = fill;
        style.weak_bg_fill = fill;
        style.corner_radius = egui::CornerRadius::same(6);
    }
}

fn confirmed(f: f32) -> Option<usize> {
    if !f.is_finite() {
        return None;
    }
    let f = f.clamp(0., 1.);
    // Compare with the same f32 steps used by the view model. 0.29 * 100
    // can round down with a naive cast. Never turn 99.9% into 100%.
    Some(
        (1..=100)
            .rev()
            .find(|n| (*n as f32 / 100.) <= f)
            .unwrap_or(0),
    )
}

pub(super) fn ring(p: &Painter, center: Pos2, r: f32, ov: &OverallVm, time: f64) -> String {
    let known = if ov.percent_text.ends_with('%') {
        confirmed(ov.fraction)
    } else {
        None
    };
    let count = known.unwrap_or(0);
    let pending = known.is_none() && ov.tone == Tone::Running;
    let inactive = C::from_rgb(54, 81, 105);
    let mut boundary = 0;
    if pending {
        boundary = (time * 42.).rem_euclid(100.) as usize;
        p.ctx()
            .request_repaint_after(std::time::Duration::from_millis(50));
    }
    for i in 0..100 {
        let deg = 3.6 * i as f32;
        let tip = i + 1 == count && count < 100 && ov.tone == Tone::Running;
        let color = if i < count {
            match ov.tone {
                Tone::Success => C::from_rgb(47, 228, 151),
                Tone::Warning => C::from_rgb(255, 194, 68),
                Tone::Error => C::from_rgb(251, 102, 124),
                _ if tip => C::from_rgb(195, 250, 255),
                _ => paint::lerp(
                    C::from_rgb(29, 137, 255),
                    C::from_rgb(0, 232, 227),
                    i as f32 / 99.,
                ),
            }
        } else if pending && (100 + boundary - i) % 100 < 10 {
            paint::lerp(
                C::from_rgb(54, 155, 192),
                inactive,
                ((100 + boundary - i) % 100) as f32 / 10.,
            )
        } else {
            inactive
        };
        let length = if tip {
            14.
        } else if i % 5 == 0 {
            12.
        } else {
            9.5
        };
        p.line_segment(
            [
                paint::polar(center, r + 3.25 - length, deg),
                paint::polar(center, r + 3.25, deg),
            ],
            Stroke::new(if tip { 3.1 } else { 2.65 }, color),
        );
    }
    known.map_or_else(|| "—".into(), |n| format!("{n}%"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn segments_never_cross_confirmed_fraction() {
        for n in 0..=100 {
            assert_eq!(confirmed(n as f32 / 100.), Some(n));
        }
        for (f, n) in [(0.99999, 99), (0.009, 0), (0.37999, 37), (0., 0), (1., 100)] {
            assert_eq!(confirmed(f), Some(n));
        }
        assert_eq!(confirmed(f32::NAN), None);
    }
}
