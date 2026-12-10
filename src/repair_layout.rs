//! Shared paint and widget primitives for the measured Repair layout.
use crate::{
    repair_geometry as g,
    ui::{paint, tokens::typography::Weight},
};
use egui::{
    Align, Color32, CornerRadius, Pos2, Rect, Response, Sense, Stroke, StrokeKind, Ui, pos2, vec2,
};

pub(crate) const BACKGROUND: Color32 = Color32::from_rgb(1, 13, 26);
pub(crate) const PANEL: Color32 = Color32::from_rgb(5, 23, 39);
pub(crate) const CARD: Color32 = Color32::from_rgb(12, 35, 57);
pub(crate) const ACTION: Color32 = Color32::from_rgb(25, 57, 93);
pub(crate) const DISABLED: Color32 = Color32::from_rgb(33, 73, 114);
pub(crate) const PANEL_LINE: Color32 = Color32::from_rgb(52, 92, 129);
pub(crate) const CARD_LINE: Color32 = Color32::from_rgb(72, 111, 145);
pub(crate) const YELLOW: Color32 = Color32::from_rgb(246, 228, 35);
pub(crate) const WHITE: Color32 = Color32::from_rgb(240, 242, 245);
pub(crate) const MUTED: Color32 = Color32::from_rgb(151, 185, 212);
pub(crate) const DOCK: Color32 = Color32::from_rgb(5, 26, 43);
pub(crate) const FOOTER: Color32 = Color32::from_rgb(6, 19, 31);

pub(crate) fn metric(id: &str) -> g::Rect {
    g::MEASUREMENTS
        .iter()
        .find(|m| m.id == id)
        .unwrap_or_else(|| panic!("Unknown Repair measurement {id}"))
        .reference_client_rect()
}

pub(crate) fn rect(r: g::Rect, origin: Pos2) -> Rect {
    Rect::from_min_max(
        origin + vec2(r.left as f32, r.top as f32),
        origin + vec2(r.right as f32, r.bottom as f32),
    )
}

pub(crate) fn style(size: f32, weight: Weight) -> crate::ui::tokens::typography::TextStyle {
    crate::ui::tokens::typography::TextStyle { size, weight }
}

pub(crate) fn width(ui: &Ui, label: &str, size: f32) -> i32 {
    let style = style(size, Weight::Regular);
    label
        .lines()
        .map(|line| paint::text_width(ui.painter(), line, style).ceil() as i32)
        .max()
        .unwrap_or(0)
}

pub(crate) fn text(
    ui: &Ui,
    x: f32,
    baseline: f32,
    label: &str,
    size: f32,
    weight: Weight,
    color: Color32,
) {
    paint::text(
        ui.painter(),
        x,
        baseline,
        Align::Min,
        label,
        style(size, weight),
        color,
    );
}

pub(crate) fn heading(ui: &Ui, panel: Rect, label: &str, offset: f32) {
    let identifier = label
        .get(..2)
        .filter(|id| id.as_bytes()[0] == b'C' && id.as_bytes()[1].is_ascii_digit());
    let caption = if let Some(id) = identifier {
        let top = (ui.clip_rect().top() + 7. - panel.top()).clamp(0., 7.);
        crate::ui::dashboard::draw_block_index(
            ui.painter(),
            panel.translate(egui::vec2(0., top)),
            id,
        );
        label[id.len()..].trim()
    } else {
        label
    };
    if !caption.is_empty() {
        text(
            ui,
            panel.left() + 18.,
            panel.top() + offset,
            caption,
            18.,
            Weight::Semibold,
            crate::ui::satin::CYAN,
        );
    }
}

pub(crate) fn frame(ui: &Ui, bounds: Rect, fill: Color32, border: Color32, stroke: f32) {
    ui.painter().rect(
        bounds,
        CornerRadius::same(8),
        fill,
        Stroke::new(stroke, border),
        StrokeKind::Inside,
    );
}

/// Fit a measured row using the live label widths. Split the row at the
/// last group of cells that fits; the canonical row keeps its measured gaps.
pub(crate) fn fit(
    original: g::Rect,
    current: g::Rect,
    cells: &[g::Rect],
    minima: &[i32],
) -> (Vec<g::Rect>, i32) {
    if let Some(row) = g::fit_row(original, current, cells, minima) {
        return (row, 0);
    }
    let height = cells.iter().map(|c| c.bottom - c.top).max().unwrap_or(0);
    let y = cells.iter().map(|c| c.top).min().unwrap_or(original.top) + current.top - original.top;
    let mut all = Vec::with_capacity(cells.len());
    let mut first = 0;
    let mut row_count = 0;
    while first < cells.len() {
        let top = y + row_count * (height + 8);
        let mut count = 1;
        while first + count < cells.len()
            && minima[first..=first + count].iter().sum::<i32>() + 8 * count as i32 + 28
                <= current.width()
        {
            count += 1;
        }
        let widths = &minima[first..first + count];
        let available = current.width() - 28 - (count as i32 - 1) * 8;
        let spare = (available - widths.iter().sum::<i32>()).max(0);
        let mut left = current.left + 14;
        let columns = widths.iter().map(|minimum| {
            let width = (*minimum + spare / count as i32).min((current.right - 14 - left).max(1));
            let cell = g::Rect::new(left, top, left + width, top + height);
            left += width + 8;
            cell
        });
        all.extend(columns);
        row_count += 1;
        first += count;
    }
    (all, (row_count - 1) * (height + 8))
}

#[derive(Clone, Copy)]
pub(crate) struct Binding<'a> {
    pub(crate) node: &'a str,
    pub(crate) intent: &'a str,
}

impl<'a> Binding<'a> {
    pub(crate) const fn new(node: &'a str, intent: &'a str) -> Self {
        Self { node, intent }
    }
    pub(crate) fn response(
        self,
        ui: &mut Ui,
        bounds: Rect,
        label: &str,
        enabled: bool,
        selected: Option<bool>,
    ) -> Response {
        let response = ui.interact(
            bounds,
            ui.id().with(self.node),
            if enabled {
                Sense::click()
            } else {
                Sense::hover()
            },
        );
        response.widget_info(|| match selected {
            Some(value) => {
                egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, enabled, value, label)
            }
            None => egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label),
        });
        record(
            ui,
            self.node,
            response.rect,
            Some(self.intent),
            Some(label),
            Some(enabled),
            selected,
        );
        if enabled {
            response.on_hover_cursor(egui::CursorIcon::PointingHand)
        } else {
            response
        }
    }
}

pub(crate) fn face(
    ui: &Ui,
    response: &Response,
    fill: Color32,
    border: Color32,
    stroke: f32,
    enabled: bool,
) {
    let fill = if enabled && paint::action_pressed(ui, response) {
        fill.gamma_multiply(0.82)
    } else if enabled && response.hovered() {
        fill.gamma_multiply(1.3)
    } else {
        fill
    };
    frame(ui, response.rect, fill, border, stroke);
    paint::action_focus(ui.painter(), response.rect, response, 8);
}

pub(crate) fn record_panel(ui: &Ui, id: &str, bounds: Rect, fill: Color32) {
    frame(ui, bounds, fill, PANEL_LINE, 1.);
    record(ui, id, bounds, None, None, None, None);
}

#[allow(unused_variables)]
pub(crate) fn record(
    ui: &Ui,
    id: &str,
    bounds: Rect,
    intent: Option<&str>,
    text: Option<&str>,
    enabled: Option<bool>,
    selected: Option<bool>,
) {
    #[cfg(test)]
    if ui.ctx().data(|d| {
        d.get_temp::<bool>(egui::Id::new("repair-trace-enabled"))
            .unwrap_or(false)
    }) {
        let qa = egui::Id::new("repair-trace-nodes");
        let scale = ui.ctx().pixels_per_point();
        let origin = ui.ctx().content_rect().min;
        let a = (bounds.min - origin) * scale;
        let b = (bounds.max - origin) * scale;
        ui.ctx().data_mut(|d| {
            d.get_temp_mut_or_default::<TraceNodes>(qa).insert(
                id.into(),
                TraceNode {
                    rect: [
                        a.x.round() as i32,
                        a.y.round() as i32,
                        b.x.round() as i32,
                        b.y.round() as i32,
                    ],
                    intent: intent.map(str::to_owned),
                    text: text.map(str::to_owned),
                    enabled,
                    selected,
                },
            );
        });
    }
}

#[cfg(test)]
type TraceNodes = std::collections::BTreeMap<String, TraceNode>;

#[cfg(test)]
#[derive(Clone)]
struct TraceNode {
    rect: [i32; 4],
    intent: Option<String>,
    text: Option<String>,
    enabled: Option<bool>,
    selected: Option<bool>,
}

#[cfg(test)]
pub(crate) fn trace_json(ctx: &egui::Context, state: &str, size: [u32; 2]) -> String {
    use crate::deep_checks::json::string;
    let nodes = ctx
        .data(|d| d.get_temp::<TraceNodes>(egui::Id::new("repair-trace-nodes")))
        .unwrap_or_default();
    let progress = ctx
        .data(|d| d.get_temp::<String>(egui::Id::new("repair-trace-progress")))
        .unwrap_or_default();
    let nodes = nodes
        .into_iter()
        .map(|(key, node)| {
            let mut fields = vec![format!("\"client_rect_px\":{:?}", node.rect)];
            for (key, value) in [("intent", node.intent), ("text", node.text)] {
                if let Some(value) = value {
                    fields.push(format!("{}:{}", string(key), string(&value)));
                }
            }
            for (key, value) in [("enabled", node.enabled), ("selected", node.selected)] {
                if let Some(value) = value {
                    fields.push(format!("{}:{value}", string(key)));
                }
            }
            format!("{}:{{{}}}", string(&key), fields.join(","))
        })
        .collect::<Vec<_>>()
        .join(",\n");
    format!(
        "{{\"format\":\"windiag-repair-trace/1\",\"scale\":{},\"client_size_px\":{size:?},\
         \"client_origin_in_image_px\":[0,0],\"progress_label\":{},\"state\":{state},\"nodes\":{{\n{nodes}\n}}}}\n",
        ctx.pixels_per_point(),
        string(&progress),
    )
}

struct Glyph {
    inset: [i32; 2],
    size: [usize; 2],
    rgba: &'static [u8],
}

include!("repair_art.rs");

pub(crate) fn art(ui: &Ui, id: &str, bounds: Rect, horizontal_shift: f32, tint: Color32) {
    let Some(g) = glyph(id) else { return };
    let texture_key = egui::Id::new(("repair-art", id));
    let texture = ui
        .ctx()
        .data(|d| d.get_temp::<egui::TextureHandle>(texture_key))
        .unwrap_or_else(|| {
            let texture = ui.ctx().load_texture(
                id,
                egui::ColorImage::from_rgba_unmultiplied(g.size, g.rgba),
                egui::TextureOptions::LINEAR,
            );
            ui.ctx()
                .data_mut(|d| d.insert_temp(texture_key, texture.clone()));
            texture
        });
    let image_rect = Rect::from_min_size(
        bounds.min + vec2(g.inset[0] as f32 + horizontal_shift, g.inset[1] as f32),
        vec2(g.size[0] as f32, g.size[1] as f32),
    );
    ui.painter().with_clip_rect(bounds).image(
        texture.id(),
        image_rect,
        Rect::from_min_max(Pos2::ZERO, pos2(1., 1.)),
        tint,
    );
}
