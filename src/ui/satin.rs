use super::{fonts::font, paint, tokens::typography::Weight};
use egui::{
    Align, Color32 as Color, CornerRadius, Mesh, Painter, Rect, Response, Sense, Shape, Stroke,
    StrokeKind, Ui, Vec2, pos2, vec2,
};

pub const HEADER_HEIGHT: f32 = 173.;
pub const ROOT: Color = Color::from_rgb(2, 13, 24);
pub const TEXT: Color = Color::from_rgb(243, 247, 252);
pub const MUTED: Color = Color::from_rgb(192, 210, 222);
pub const CYAN: Color = Color::from_rgb(25, 236, 240);
pub const GOLD: Color = Color::from_rgb(255, 208, 68);
pub const INFO: Color = Color::from_rgb(67, 203, 255);

#[derive(Clone, Copy)]
pub struct Surface {
    pub top: Color,
    pub bottom: Color,
    pub border: Color,
}
const fn rgb(value: u32) -> Color {
    Color::from_rgb((value >> 16) as u8, (value >> 8) as u8, value as u8)
}
const fn colors(top: u32, bottom: u32, border: u32) -> Surface {
    Surface {
        top: rgb(top),
        bottom: rgb(bottom),
        border: rgb(border),
    }
}
pub const CARD: Surface = colors(0x142e42, 0x071b2b, 0x49758e);
pub const CONTROL: Surface = colors(0x143448, 0x061a29, 0x19c6df);
pub const BLUE: Surface = colors(0x129df5, 0x005ce9, 0x42b9ff);
pub const GREEN: Surface = colors(0x106d55, 0x064133, 0x33e7a0);
pub const VIOLET: Surface = colors(0x8353b2, 0x4f2c84, 0xc09be9);
pub const BRONZE: Surface = colors(0x3b3321, 0x1c1b10, 0xc39a54);
pub const RED: Surface = colors(0x542739, 0x2f1424, 0xe66488);
pub const ARCHIVE: Surface = colors(0x393421, 0x232319, 0xf7be36);
pub const TOOL: Surface = colors(0x142c40, 0x0a1c2b, 0x4385a5);
pub const DISABLED: Surface = colors(0x315065, 0x142c3b, 0x577d93);

fn vertical_color(a: Color, b: Color, t: f32) -> Color {
    let a = a.to_array();
    let b = b.to_array();
    let lerp = |n| (f32::from(a[n]) + (f32::from(b[n]) - f32::from(a[n])) * t).round() as u8;
    Color::from_rgb(lerp(0), lerp(1), lerp(2))
}

pub fn surface(p: &Painter, r: Rect, radius: u8, colors: Surface) {
    surface_with_stroke(p, r, radius, colors, 1.2);
}

fn surface_with_stroke(p: &Painter, r: Rect, radius: u8, colors: Surface, stroke: f32) {
    if !r.is_positive() {
        return;
    }
    #[cfg(feature = "satin-soft")]
    let colors = Surface {
        top: vertical_color(colors.top, Color::from_rgb(195, 216, 241), 0.065),
        bottom: vertical_color(colors.bottom, Color::from_rgb(20, 29, 44), 0.15),
        border: vertical_color(colors.border, colors.top, 0.14),
    };
    let corner = f32::from(radius).min(r.width().min(r.height()) * 0.5);
    let corner_centers = [
        r.right_top() + vec2(-corner, corner),
        r.right_bottom() - Vec2::splat(corner),
        r.left_bottom() + vec2(corner, -corner),
        r.left_top() + Vec2::splat(corner),
    ];
    let mut mesh = Mesh::default();
    mesh.colored_vertex(r.center(), vertical_color(colors.top, colors.bottom, 0.5));
    for (index, center) in corner_centers.into_iter().enumerate() {
        for step in 0..=4 {
            let theta = ((index as f32 - 1.) + step as f32 / 4.) * std::f32::consts::FRAC_PI_2;
            let pos = center + Vec2::angled(theta) * corner;
            mesh.colored_vertex(
                pos,
                vertical_color(
                    colors.top,
                    colors.bottom,
                    ((pos.y - r.top()) / r.height()).clamp(0., 1.),
                ),
            );
        }
    }
    for i in 1..=20 {
        mesh.add_triangle(0, i, if i == 20 { 1 } else { i + 1 });
    }
    p.add(Shape::mesh(mesh));
    #[cfg(feature = "satin-soft")]
    super::soft::finish(p, r, radius);
    p.rect_stroke(
        r,
        CornerRadius::same(radius),
        Stroke::new(stroke, colors.border),
        StrokeKind::Inside,
    );
}

pub fn label(
    p: &Painter,
    text: &str,
    rect: Rect,
    size: f32,
    weight: Weight,
    color: Color,
    align: Align,
) {
    if !rect.is_positive() {
        return;
    }
    let style = super::tokens::typography::TextStyle { size, weight };
    let natural = p
        .layout_no_wrap(text.to_owned(), font(style), color)
        .size()
        .x;
    let size = size * (rect.width() / natural.max(1.)).min(1.);
    let x = match align {
        Align::Min => rect.left(),
        Align::Center => rect.center().x,
        Align::Max => rect.right(),
    };
    paint::text(
        &p.with_clip_rect(rect),
        x,
        rect.center().y + size * 0.35,
        align,
        text,
        super::tokens::typography::TextStyle { size, weight },
        color,
    );
}

#[derive(Clone, Copy)]
pub enum Icon {
    Terminal,
    Info,
    Lock,
    Gear,
    Play,
    Search,
    Stop,
    Pause,
    Report,
    Folder,
    Pulse,
    Compare,
    Calendar,
    Pencil,
    Copy,
    Printer,
    Moon,
    Sun,
    Broom,
    Star,
    Clear,
    Save,
    Trash,
    Layers,
    Refresh,
    World,
    Apps,
    Code,
    Chip,
    Windows,
    Shield,
    Check,
    Cross,
    Warning,
    Drive,
    Usb,
    Down,
    Right,
}
impl Icon {
    pub fn draw(self, p: &Painter, r: Rect, color: Color) {
        let side = r.width().min(r.height()).max(0.);
        let center = r.center();
        let square = Rect::from_center_size(center, Vec2::splat(side));
        let at = |x: f32, y: f32| square.min + vec2(x * side, y * side);
        let stroke = Stroke::new((side * 0.072).max(1.1), color);
        let line = |a, b| {
            p.line_segment([a, b], stroke);
        };
        let path = |points: &[(f32, f32)]| {
            p.add(Shape::line(
                points.iter().map(|&(x, y)| at(x, y)).collect(),
                stroke,
            ));
        };
        let outline = |x, y, a, b| {
            p.rect_stroke(
                Rect::from_min_max(at(x, y), at(a, b)),
                2,
                stroke,
                StrokeKind::Middle,
            );
        };
        let fill = |x, y, a, b| {
            p.rect_filled(Rect::from_min_max(at(x, y), at(a, b)), 1, color);
        };
        match self {
            Self::Pulse => path(&[
                (0.08, 0.53),
                (0.32, 0.53),
                (0.45, 0.22),
                (0.58, 0.78),
                (0.68, 0.53),
                (0.92, 0.53),
            ]),
            Self::Compare => {
                path(&[(0.13, 0.34), (0.87, 0.34), (0.71, 0.17)]);
                line(at(0.87, 0.34), at(0.71, 0.51));
                path(&[(0.87, 0.68), (0.13, 0.68), (0.29, 0.51)]);
                line(at(0.13, 0.68), at(0.29, 0.85));
            }
            Self::Calendar => {
                outline(0.13, 0.2, 0.87, 0.87);
                line(at(0.13, 0.41), at(0.87, 0.41));
                line(at(0.33, 0.09), at(0.33, 0.30));
                line(at(0.67, 0.09), at(0.67, 0.30));
                for x in [0.37, 0.62] {
                    for y in [0.52, 0.69] {
                        fill(x, y, x + 0.07, y + 0.07);
                    }
                }
            }
            Self::Terminal => {
                path(&[(0.22, 0.30), (0.48, 0.49), (0.22, 0.68)]);
                line(at(0.55, 0.72), at(0.82, 0.72));
            }
            Self::Info => {
                p.circle_stroke(center, side * 0.38, stroke);
                p.circle_filled(at(0.5, 0.31), side * 0.05, color);
                line(at(0.5, 0.46), at(0.5, 0.70));
            }
            Self::Lock => {
                outline(0.23, 0.49, 0.77, 0.83);
                path(&[
                    (0.34, 0.49),
                    (0.34, 0.32),
                    (0.42, 0.22),
                    (0.58, 0.22),
                    (0.66, 0.32),
                    (0.66, 0.49),
                ]);
            }
            Self::Gear => {
                p.circle_stroke(center, side * 0.29, stroke);
                p.circle_stroke(center, side * 0.11, stroke);
                for i in 0..8 {
                    let dir = Vec2::angled(i as f32 * std::f32::consts::FRAC_PI_4);
                    line(center + dir * side * 0.29, center + dir * side * 0.43);
                }
            }
            Self::Play => {
                p.add(Shape::convex_polygon(
                    vec![at(0.25, 0.14), at(0.87, 0.50), at(0.25, 0.86)],
                    color,
                    Stroke::NONE,
                ));
            }
            Self::Search => {
                p.circle_stroke(at(0.42, 0.42), side * 0.30, stroke);
                line(at(0.65, 0.65), at(0.92, 0.92));
            }
            Self::Stop => fill(0.22, 0.22, 0.78, 0.78),
            Self::Pause => {
                line(at(0.36, 0.20), at(0.36, 0.80));
                line(at(0.64, 0.20), at(0.64, 0.80));
            }
            Self::Report => paint::icon_document(p, square, color),
            Self::Broom => {
                path(&[
                    (0.76, 0.14),
                    (0.51, 0.55),
                    (0.68, 0.67),
                    (0.48, 0.87),
                    (0.15, 0.68),
                    (0.42, 0.51),
                    (0.51, 0.55),
                ]);
                line(at(0.47, 0.61), at(0.36, 0.77));
                line(at(0.56, 0.67), at(0.47, 0.81));
            }
            Self::Star => {
                let points: Vec<_> = (0..=10)
                    .map(|i| {
                        let rad = if i % 2 == 0 { 0.45 } else { 0.20 };
                        center
                            + Vec2::angled(
                                -std::f32::consts::FRAC_PI_2
                                    + i as f32 * std::f32::consts::TAU / 10.,
                            ) * side
                                * rad
                    })
                    .collect();
                p.add(Shape::line(points, stroke));
            }
            Self::Cross => {
                line(at(0.22, 0.22), at(0.78, 0.78));
                line(at(0.78, 0.22), at(0.22, 0.78));
            }
            Self::Warning => {
                path(&[(0.50, 0.12), (0.90, 0.85), (0.10, 0.85), (0.50, 0.12)]);
                line(at(0.50, 0.37), at(0.50, 0.59));
                p.circle_filled(at(0.50, 0.72), side * 0.036, color);
            }
            Self::Clear => {
                for (x, y, dx, dy) in [
                    (0.16, 0.16, 1., 1.),
                    (0.84, 0.16, -1., 1.),
                    (0.16, 0.84, 1., -1.),
                    (0.84, 0.84, -1., -1.),
                ] {
                    path(&[(x + 0.22 * dx, y), (x, y), (x, y + 0.22 * dy)]);
                }
            }
            Self::Save => {
                path(&[
                    (0.17, 0.13),
                    (0.74, 0.13),
                    (0.89, 0.28),
                    (0.89, 0.88),
                    (0.17, 0.88),
                    (0.17, 0.13),
                ]);
                outline(0.30, 0.14, 0.67, 0.38);
                outline(0.33, 0.58, 0.73, 0.87);
            }
            Self::Trash => {
                path(&[(0.18, 0.27), (0.25, 0.88), (0.76, 0.88), (0.83, 0.27)]);
                line(at(0.11, 0.26), at(0.89, 0.26));
                path(&[(0.35, 0.25), (0.38, 0.13), (0.62, 0.13), (0.65, 0.25)]);
                line(at(0.42, 0.40), at(0.42, 0.73));
                line(at(0.58, 0.40), at(0.58, 0.73));
            }
            Self::Layers => {
                path(&[
                    (0.07, 0.33),
                    (0.5, 0.12),
                    (0.93, 0.33),
                    (0.5, 0.54),
                    (0.07, 0.33),
                ]);
                for y in [0.52, 0.70] {
                    path(&[(0.07, y), (0.5, y + 0.21), (0.93, y)]);
                }
            }
            Self::Refresh => paint::icon_refresh(p, center, side * 0.9, color),
            Self::World => {
                p.circle_stroke(center, side * 0.43, stroke);
                let ellipse = (0..=20)
                    .map(|i| {
                        let t = i as f32 * std::f32::consts::TAU / 20.;
                        center + vec2(t.cos() * 0.19, t.sin() * 0.43) * side
                    })
                    .collect();
                p.add(Shape::line(ellipse, stroke));
                path(&[(0.13, 0.35), (0.34, 0.42), (0.66, 0.42), (0.87, 0.35)]);
                path(&[(0.13, 0.65), (0.34, 0.58), (0.66, 0.58), (0.87, 0.65)]);
            }
            Self::Apps => {
                for (x, y) in [(0.13, 0.13), (0.56, 0.13), (0.13, 0.56), (0.56, 0.56)] {
                    outline(x, y, x + 0.30, y + 0.30);
                }
            }
            Self::Code => {
                path(&[(0.28, 0.28), (0.07, 0.5), (0.28, 0.72)]);
                path(&[(0.72, 0.28), (0.93, 0.5), (0.72, 0.72)]);
                line(at(0.59, 0.16), at(0.41, 0.84));
            }
            Self::Chip => {
                outline(0.22, 0.22, 0.78, 0.78);
                for x in [0.32, 0.50, 0.68] {
                    line(at(x, 0.08), at(x, 0.21));
                    line(at(x, 0.79), at(x, 0.92));
                    line(at(0.08, x), at(0.21, x));
                    line(at(0.79, x), at(0.92, x));
                }
            }
            Self::Windows => paint::icon_windows_logo(p, center, side * 0.86, color),
            Self::Shield => {
                path(&[
                    (0.50, 0.07),
                    (0.89, 0.22),
                    (0.85, 0.58),
                    (0.72, 0.78),
                    (0.50, 0.91),
                    (0.28, 0.78),
                    (0.15, 0.58),
                    (0.11, 0.22),
                    (0.50, 0.07),
                ]);
                path(&[(0.31, 0.48), (0.45, 0.62), (0.70, 0.37)]);
            }
            Self::Check => {
                outline(0.14, 0.14, 0.86, 0.86);
                path(&[(0.28, 0.50), (0.43, 0.64), (0.73, 0.33)]);
            }
            Self::Copy => {
                path(&[(0.19, 0.69), (0.19, 0.14), (0.67, 0.14), (0.67, 0.28)]);
                outline(0.34, 0.31, 0.83, 0.86);
            }
            Self::Printer => {
                outline(0.16, 0.37, 0.84, 0.68);
                path(&[(0.29, 0.37), (0.29, 0.13), (0.71, 0.13), (0.71, 0.37)]);
                outline(0.29, 0.56, 0.71, 0.88);
            }
            Self::Moon => {
                path(&[
                    (0.62, 0.12),
                    (0.46, 0.22),
                    (0.39, 0.41),
                    (0.43, 0.59),
                    (0.57, 0.72),
                    (0.77, 0.74),
                    (0.88, 0.68),
                    (0.75, 0.84),
                    (0.52, 0.90),
                    (0.30, 0.82),
                    (0.16, 0.63),
                    (0.14, 0.40),
                    (0.27, 0.20),
                    (0.47, 0.11),
                    (0.62, 0.12),
                ]);
            }
            Self::Sun => {
                p.circle_stroke(at(0.50, 0.50), side * 0.22, stroke);
                for i in 0..8 {
                    let direction = Vec2::angled(i as f32 * std::f32::consts::FRAC_PI_4) * side;
                    line(center + direction * 0.32, center + direction * 0.43);
                }
            }
            Self::Pencil => {
                path(&[
                    (0.15, 0.84),
                    (0.22, 0.62),
                    (0.68, 0.16),
                    (0.82, 0.16),
                    (0.89, 0.26),
                    (0.89, 0.35),
                    (0.43, 0.81),
                    (0.15, 0.84),
                ]);
                line(at(0.60, 0.24), at(0.81, 0.44));
                line(at(0.24, 0.59), at(0.44, 0.79));
            }
            Self::Folder => {
                path(&[
                    (0.08, 0.74),
                    (0.08, 0.23),
                    (0.36, 0.23),
                    (0.48, 0.34),
                    (0.86, 0.34),
                    (0.86, 0.44),
                ]);
                path(&[
                    (0.08, 0.74),
                    (0.25, 0.44),
                    (0.94, 0.44),
                    (0.78, 0.79),
                    (0.12, 0.79),
                    (0.08, 0.74),
                ]);
            }
            Self::Usb => {
                outline(0.32, 0.40, 0.68, 0.84);
                path(&[(0.40, 0.40), (0.40, 0.18), (0.60, 0.18), (0.60, 0.40)]);
                line(at(0.47, 0.24), at(0.47, 0.31));
                line(at(0.54, 0.24), at(0.54, 0.31));
                line(at(0.43, 0.69), at(0.57, 0.69));
            }
            Self::Drive => {
                path(&[
                    (0.11, 0.77),
                    (0.11, 0.48),
                    (0.26, 0.17),
                    (0.74, 0.17),
                    (0.89, 0.48),
                    (0.89, 0.77),
                    (0.11, 0.77),
                ]);
                line(at(0.13, 0.50), at(0.87, 0.50));
                p.circle_filled(at(0.70, 0.65), side * 0.048, color);
            }
            Self::Down => path(&[(0.24, 0.39), (0.50, 0.65), (0.76, 0.39)]),
            Self::Right => path(&[(0.39, 0.24), (0.65, 0.50), (0.39, 0.76)]),
        }
    }
}

pub fn button(
    ui: &mut Ui,
    rect: Rect,
    id: egui::Id,
    caption: &str,
    icon: Option<Icon>,
    enabled: bool,
    colors: Surface,
    size: f32,
) -> Response {
    button_colored_icon(
        ui,
        rect,
        id,
        caption,
        icon.map(|icon| (icon, None)),
        enabled,
        colors,
        size,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn button_colored_icon(
    ui: &mut Ui,
    rect: Rect,
    id: egui::Id,
    caption: &str,
    icon: Option<(Icon, Option<Color>)>,
    enabled: bool,
    colors: Surface,
    size: f32,
) -> Response {
    let response = ui.interact(
        rect,
        id,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, caption));
    let palette = if !enabled {
        DISABLED
    } else if response.is_pointer_button_down_on() {
        Surface {
            top: colors.bottom,
            bottom: colors.top,
            border: colors.border,
        }
    } else {
        colors
    };
    let p = ui.painter();
    if enabled && response.hovered() {
        p.rect_filled(rect.expand(2.), 10, colors.border.gamma_multiply(0.19));
    }
    surface(p, rect, 8, palette);
    let ink = if enabled { TEXT } else { MUTED };
    if let Some((icon, accent)) = icon {
        let side = (rect.height() * 0.55).min(31.);
        let center = if caption.is_empty() {
            rect.center()
        } else {
            pos2(rect.left() + side * 0.5 + 13., rect.center().y)
        };
        icon.draw(
            p,
            Rect::from_center_size(center, Vec2::splat(side)),
            if enabled {
                accent.unwrap_or(if caption.is_empty() {
                    colors.border
                } else {
                    ink
                })
            } else {
                ink
            },
        );
        if !caption.is_empty() {
            label(
                p,
                caption,
                Rect::from_min_max(
                    pos2(center.x + side * 0.5 + 10., rect.top()),
                    rect.right_bottom() - vec2(10., 0.),
                ),
                size,
                Weight::Semibold,
                ink,
                Align::Center,
            );
        }
    } else {
        label(
            p,
            caption,
            rect.shrink2(vec2(8., 1.)),
            size,
            Weight::Semibold,
            ink,
            Align::Center,
        );
    }
    paint::action_focus(p, rect, &response, 8);
    response
}

/// Saturated report actions keep their identity even before a report exists.
#[derive(Clone, Copy)]
pub enum ReportAction {
    Poster,
    Folder,
    Zip,
}

impl ReportAction {
    fn colors(self) -> (Surface, Color) {
        let (accent, ink) = match self {
            Self::Poster => (rgb(0xE35058), Color::WHITE),
            Self::Folder => (rgb(0xE7B443), rgb(0xFFF4CE)),
            Self::Zip => (rgb(0x24B56A), Color::WHITE),
        };
        let shade = |degree: f32| {
            Color::from_rgb(
                (accent.r() as f32 * degree) as u8,
                (accent.g() as f32 * degree) as u8,
                (accent.b() as f32 * degree) as u8,
            )
        };
        (
            Surface {
                top: shade(0.88),
                bottom: shade(0.39),
                border: accent,
            },
            ink,
        )
    }

    pub fn content_width(self, painter: &Painter, caption: &str, size: f32) -> f32 {
        painter
            .layout_no_wrap(
                caption.to_owned(),
                font(super::tokens::typography::TextStyle {
                    size,
                    weight: Weight::Semibold,
                }),
                Color::WHITE,
            )
            .size()
            .x
            + if matches!(self, Self::Folder) {
                20.
            } else {
                0.
            }
    }

    pub fn button(
        self,
        ui: &mut Ui,
        rect: Rect,
        id: egui::Id,
        caption: &str,
        enabled: bool,
        size: f32,
    ) -> Response {
        let response = ui.interact(
            rect,
            id,
            if enabled {
                Sense::click()
            } else {
                Sense::hover()
            },
        );
        response
            .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, caption));
        let (colors, text) = self.colors();
        let (fill, border, ink) = if !enabled {
            (0.64, 0.55, 0.76)
        } else if response.is_pointer_button_down_on() {
            (0.75, 0.92, 1.)
        } else if response.hovered() {
            (1.18, 1.15, 1.)
        } else {
            (1., 1., 1.)
        };
        let colors = Surface {
            top: colors.top.gamma_multiply(fill),
            bottom: colors.bottom.gamma_multiply(fill),
            border: colors.border.gamma_multiply(border),
        };
        let p = ui.painter();
        surface_with_stroke(p, rect, 7, colors, 1.);
        if enabled {
            p.line_segment(
                [
                    rect.left_top() + vec2(7., 2.),
                    rect.right_top() + vec2(-7., 2.),
                ],
                Stroke::new(1., Color::from_white_alpha(16)),
            );
        }
        let content_width = self.content_width(p, caption, size);
        let content_start = rect.center().x - content_width * 0.5;
        let text_start = if matches!(self, Self::Folder) {
            Icon::Folder.draw(
                p,
                Rect::from_center_size(
                    pos2(content_start + 7.5, rect.center().y),
                    Vec2::splat(15.),
                ),
                colors.border,
            );
            content_start + 20.
        } else {
            content_start
        };
        p.text(
            pos2(text_start, rect.center().y),
            egui::Align2::LEFT_CENTER,
            caption,
            font(super::tokens::typography::TextStyle {
                size,
                weight: Weight::Semibold,
            }),
            text.gamma_multiply(ink),
        );
        paint::action_focus(p, rect, &response, 7);
        response
    }
}

pub fn switch(
    ui: &mut Ui,
    rect: Rect,
    id: egui::Id,
    name: &str,
    on: bool,
    enabled: bool,
) -> Response {
    switch_with_track(ui, rect, rect, id, name, on, enabled)
}

pub fn switch_with_track(
    ui: &mut Ui,
    hit: Rect,
    rect: Rect,
    id: egui::Id,
    name: &str,
    on: bool,
    enabled: bool,
) -> Response {
    let resp = ui.interact(
        hit,
        id,
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, enabled, on, name));
    let fraction = ui.ctx().animate_bool_with_time(id.with("slide"), on, 0.15);
    let space = rect.height() * 0.5;
    let p = ui.painter();
    let track = vertical_color(rgb(0x556575), rgb(0x08e9dc), fraction);
    p.rect_filled(rect, space as u8, track);
    let x = egui::lerp(rect.left() + space..=rect.right() - space, fraction);
    p.circle_filled(pos2(x, rect.center().y), space - 2.7, TEXT);
    paint::action_focus(p, rect, &resp, space as u8);
    resp
}

pub fn tab_rects(area: Rect) -> [Rect; 4] {
    let outer = 14.;
    let gap = 10.;
    let width = (area.width() - 2. * outer - 3. * gap).max(4.) / 4.;
    std::array::from_fn(|i| {
        Rect::from_min_size(
            area.min + vec2(outer + i as f32 * (width + gap), 108.),
            vec2(width, 49.),
        )
    })
}
