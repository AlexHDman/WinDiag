use crate::cpu_catalog::{self, Catalog, Cpu, DetectedCpu, Score, Spec, SpecStatus, Vendor};
use egui::{Align2, Color32, FontId, Pos2, Rect, RichText, Sense, Stroke, Ui, Vec2};

const PANEL: Color32 = Color32::from_rgb(13, 26, 42);
const ROW: Color32 = Color32::from_rgb(16, 30, 49);
const EDGE: Color32 = Color32::from_rgb(84, 121, 151);
const INK: Color32 = Color32::from_rgb(235, 242, 252);
const MUTED: Color32 = Color32::from_rgb(159, 183, 210);
const CYAN: Color32 = Color32::from_rgb(62, 229, 246);
const GOLD: Color32 = Color32::from_rgb(255, 225, 48);
const BAR: Color32 = Color32::from_rgb(99, 130, 159);
const COMPARISON_LIMIT: usize = 5;
const SPLITTER_HEIGHT: f32 = 14.;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RankingRow {
    Model(usize),
    Detected,
    UnscoredHeading,
}

#[derive(Default)]
pub struct State {
    identity: Option<String>,
    installed: Option<usize>,
    compared: Vec<usize>,
    chart_share: Option<f32>,
    jump: Option<RankingRow>,
    vendor: Vendor,
    query: String,
    search_open: bool,
    search_choice: usize,
    focus_search: bool,
}

fn label(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}

impl State {
    pub fn open(&mut self) {
        *self = Self {
            focus_search: true,
            ..Default::default()
        };
    }

    fn attach(&mut self, c: &Catalog, cpu: &str) {
        let key = cpu_catalog::model_key(cpu);
        if self.identity.as_deref() == Some(&key) {
            return;
        }
        self.identity = Some(key);
        self.installed = c.find(cpu);
        self.compared.retain(|i| Some(*i) != self.installed);
        self.jump = self.installed_row(cpu);
    }

    fn installed_row(&self, name: &str) -> Option<RankingRow> {
        self.installed
            .map(RankingRow::Model)
            .or_else(|| (!name.is_empty()).then_some(RankingRow::Detected))
    }

    fn can_add(&self, cpu: usize) -> bool {
        self.compared.len() < COMPARISON_LIMIT
            && self.installed != Some(cpu)
            && !self.compared.contains(&cpu)
    }

    fn add(&mut self, cpu: usize) {
        if self.can_add(cpu) {
            self.compared.push(cpu);
        }
    }

    fn remove(&mut self, cpu: usize) {
        self.compared.retain(|i| *i != cpu);
    }

    fn filter(&self, cpu: &Cpu) -> bool {
        self.vendor == Vendor::All || self.vendor == cpu.vendor
    }
}

fn panel() -> egui::Frame {
    egui::Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1., EDGE))
        .inner_margin(egui::Margin::same(12))
        .corner_radius(8)
}

pub fn draw(
    ui: &mut Ui,
    state: &mut State,
    ru: bool,
    machine: [&str; 3],
    support_available: bool,
) -> bool {
    let [cpu, board, bios] = machine;
    let Some(catalog) = cpu_catalog::embedded() else {
        ui.label(label(
            ru,
            "Каталог CPU недоступен",
            "CPU catalog unavailable",
        ));
        return false;
    };
    let detected = DetectedCpu::from_passport(cpu);
    state.attach(catalog, detected.name);
    let installed_row = state.installed_row(detected.name);
    let mut open_support = false;
    egui::ScrollArea::vertical()
        .id_salt("cpu_benchmark_content")
        .show(ui, |ui| {
            ui.heading(
                RichText::new(label(ru, "Сравнение процессоров", "CPU comparison"))
                    .size(30.)
                    .strong()
                    .color(CYAN),
            );
            ui.add_space(5.);
            panel().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(label(ru, "Ваш процессор", "Your CPU")).strong());
                    let name = state
                        .installed
                        .map_or(detected.name, |i| catalog.models()[i].name.as_str());
                    let (name, color) = if name.is_empty() {
                        (label(ru, "Нет данных", "No data"), MUTED)
                    } else {
                        (name, GOLD)
                    };
                    ui.label(RichText::new(name).size(23.).strong().color(color));
                    ui.separator();
                    ui.label(format!("{} {board}", label(ru, "Плата", "Board")));
                    if ui
                        .small_button(label(ru, "Копировать", "Copy"))
                        .on_hover_text(label(ru, "Копировать модель платы", "Copy board model"))
                        .clicked()
                    {
                        ui.ctx().copy_text(board.to_owned());
                    }
                    ui.label(format!("BIOS {bios}"));
                    if ui
                        .add_enabled(
                            support_available,
                            egui::Button::new(label(ru, "Поддержка платы ↗", "Board support ↗")),
                        )
                        .on_hover_text(label(
                            ru,
                            "Подтверждённая страница производителя",
                            "Verified manufacturer's page",
                        ))
                        .clicked()
                    {
                        open_support = true;
                    }
                });
            });
            ui.add_space(5.);
            controls(ui, catalog, state, installed_row, ru);
            ui.add_space(5.);
            let min_chart = 158.;
            let min_table = 182.;
            // Keep both panes reachable in small windows through the outer scrollbar.
            let available =
                (ui.available_height() - SPLITTER_HEIGHT - 34.).max(min_chart + min_table);
            let chart_height = (available * state.chart_share.unwrap_or(0.51))
                .clamp(min_chart, available - min_table);
            chart(
                ui,
                catalog,
                state,
                detected,
                installed_row,
                ru,
                chart_height,
            );
            let drag = splitter(ui, ru).drag_delta().y;
            if drag != 0. {
                let height = (chart_height + drag).clamp(min_chart, available - min_table);
                state.chart_share = Some(height / available);
                ui.ctx().request_repaint();
            }
            comparison_table(ui, catalog, state, detected, ru, available - chart_height);
            ui.add_space(7.);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} {} · {} · {}",
                        label(ru, "Blender", "Blender"),
                        catalog.benchmark.version,
                        label(
                            ru,
                            "Monster / Junkshop / Classroom",
                            "Monster / Junkshop / Classroom"
                        ),
                        catalog.benchmark.snapshot
                    ))
                    .color(MUTED),
                );
                ui.hyperlink_to("Data from TechAPI", cpu_catalog::TECHAPI);
                ui.hyperlink_to("Blender Open Data", cpu_catalog::BLENDER);
            });
        });
    open_support
}

fn controls(
    ui: &mut Ui,
    catalog: &Catalog,
    state: &mut State,
    installed: Option<RankingRow>,
    ru: bool,
) {
    ui.horizontal_wrapped(|ui| {
        let prior = state.vendor;
        ui.selectable_value(
            &mut state.vendor,
            Vendor::All,
            label(ru, "Все модели", "All models"),
        );
        ui.selectable_value(&mut state.vendor, Vendor::Intel, "Intel");
        ui.selectable_value(&mut state.vendor, Vendor::Amd, "AMD");
        if prior != state.vendor {
            state.jump = installed;
        }
        ui.add_enabled(
            false,
            egui::Button::new(label(ru, "Для моей платы", "For my board")),
        )
        .on_disabled_hover_text(label(
            ru,
            "Нет подтверждённого списка CPU производителя для точной платы, ревизии и BIOS",
            "No manufacturer CPU list verified for the exact board, revision and BIOS",
        ));
        if ui
            .add_enabled(
                installed.is_some(),
                egui::Button::new(label(ru, "К моему CPU", "My CPU")),
            )
            .clicked()
        {
            state.vendor = Vendor::All;
            state.jump = installed;
        }
        comparison_search(ui, catalog, state, ru);
        let count = state.compared.len();
        ui.label(
            RichText::new(if ru {
                format!("Выбрано {count} из {COMPARISON_LIMIT}")
            } else {
                format!("{count} of {COMPARISON_LIMIT} selected")
            })
            .color(MUTED),
        );
    });
}

fn comparison_search(ui: &mut Ui, catalog: &Catalog, state: &mut State, ru: bool) {
    let id = ui.make_persistent_id("cpu_comparison_add");
    if std::mem::take(&mut state.focus_search) {
        ui.memory_mut(|memory| memory.request_focus(id));
    }
    let hint = label(
        ru,
        "Найти процессор для сравнения…",
        "Find a processor to compare…",
    );
    let hint_width = ui
        .painter()
        .layout_no_wrap(
            hint.into(),
            egui::TextStyle::Body.resolve(ui.style()),
            MUTED,
        )
        .size()
        .x;
    let width = (hint_width + 16.0).max(236.0);
    let field = ui.add_sized(
        [width, ui.spacing().interact_size.y],
        egui::TextEdit::singleline(&mut state.query)
            .id(id)
            .desired_width(width)
            .hint_text(hint)
            .return_key(None)
            .event_filter(egui::EventFilter {
                horizontal_arrows: true,
                vertical_arrows: true,
                escape: true,
                ..Default::default()
            }),
    );
    if field.changed() || field.clicked() || field.gained_focus() {
        state.search_choice = 0;
        state.search_open = !state.query.trim().is_empty();
    }
    if !state.search_open {
        return;
    }
    let (up, down, enter, escape) = if field.has_focus() {
        ui.input_mut(|input| {
            (
                input.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
                input.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
                input.consume_key(egui::Modifiers::NONE, egui::Key::Enter),
                input.consume_key(egui::Modifiers::NONE, egui::Key::Escape),
            )
        })
    } else {
        (false, false, false, false)
    };
    if escape {
        state.search_open = false;
        return;
    }
    let matches: Vec<_> = catalog
        .search(&state.query)
        .into_iter()
        .filter(|&index| state.can_add(index))
        .collect();
    let last = matches.len().saturating_sub(1);
    if up {
        state.search_choice = state.search_choice.saturating_sub(1);
    }
    if down {
        state.search_choice += 1;
    }
    state.search_choice = state.search_choice.min(last);
    let mut chosen = enter
        .then(|| matches.get(state.search_choice).copied())
        .flatten();
    if chosen.is_none() {
        let popup = egui::Popup::from_response(&field)
            .close_behavior(egui::PopupCloseBehavior::IgnoreClicks)
            .show(|ui| {
                ui.set_min_width(field.rect.width());
                if matches.is_empty() {
                    let message = if state.compared.len() == COMPARISON_LIMIT {
                        label(ru, "Достигнут лимит сравнения", "Comparison limit reached")
                    } else {
                        label(ru, "Модели не найдены", "No matching models")
                    };
                    ui.label(message);
                }
                egui::ScrollArea::vertical()
                    .id_salt("cpu_search_results")
                    .max_height(258.0)
                    .show(ui, |ui| {
                        for (row, &index) in matches.iter().enumerate() {
                            let model = &catalog.models()[index];
                            let caption = if model.score.is_some() {
                                model.name.clone()
                            } else {
                                format!("{} · {}", model.name, label(ru, "Без оценки", "Unscored"))
                            };
                            let selected = row == state.search_choice;
                            let item = ui.selectable_label(selected, caption);
                            if selected && (up || down || field.changed()) {
                                item.scroll_to_me(None);
                            }
                            if item.clicked() {
                                chosen = Some(index);
                            }
                        }
                    });
            });
        if popup.is_some_and(|p| p.response.clicked_elsewhere()) && field.clicked_elsewhere() {
            state.search_open = false;
        }
    }
    if let Some(index) = chosen {
        state.add(index);
        state.query.clear();
        state.search_open = false;
        state.search_choice = 0;
        field.request_focus();
        ui.ctx().request_repaint();
    }
}

fn splitter(ui: &mut Ui, ru: bool) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), SPLITTER_HEIGHT),
        Sense::drag(),
    );
    let paint = ui.painter();
    paint.hline(
        rect.x_range(),
        rect.center().y,
        Stroke::new(1., EDGE.gamma_multiply(0.5)),
    );
    paint.rect_filled(
        Rect::from_center_size(rect.center(), egui::vec2(52., 4.)),
        2.,
        if response.hovered() || response.dragged() {
            CYAN
        } else {
            EDGE
        },
    );
    response
        .on_hover_cursor(egui::CursorIcon::ResizeVertical)
        .on_hover_text(label(
            ru,
            "Перетащить разделитель графика и таблицы",
            "Drag the divider between the chart and table",
        ))
}

fn family(cpu: &Cpu) -> Color32 {
    if cpu.vendor == Vendor::Amd {
        return Color32::from_rgb(169, 119, 232);
    }
    let name = &cpu.name;
    for (core, ultra, color) in [
        ("Core i3", "Ultra 3", Color32::from_rgb(61, 199, 244)),
        ("Core i5", "Ultra 5", Color32::from_rgb(79, 216, 108)),
        ("Core i7", "Ultra 7", Color32::from_rgb(255, 164, 73)),
        ("Core i9", "Ultra 9", Color32::from_rgb(253, 87, 108)),
    ] {
        if name.contains(core) || name.contains(ultra) {
            return color;
        }
    }
    INK
}

const ROW_HEIGHT: f32 = 38.;
const AXIS_HEIGHT: f32 = 22.;

fn ranking_rows(c: &Catalog, state: &State, installed: Option<RankingRow>) -> Vec<RankingRow> {
    let mut rows: Vec<_> = c
        .ranked
        .iter()
        .copied()
        .filter(|i| state.filter(&c.models()[*i]))
        .map(RankingRow::Model)
        .collect();
    let first_unscored = rows.len();
    // A result-less installed CPU starts its group, so the group heading is
    // visible when opening or returning to it.
    let unscored_installed = installed.filter(|row| match *row {
        RankingRow::Model(i) => c.models()[i].score.is_none() && state.filter(&c.models()[i]),
        RankingRow::Detected => state.vendor == Vendor::All,
        RankingRow::UnscoredHeading => false,
    });
    rows.extend(unscored_installed);
    rows.extend(c.models().iter().enumerate().filter_map(|(i, cpu)| {
        let row = RankingRow::Model(i);
        (cpu.score.is_none() && state.filter(cpu) && Some(row) != unscored_installed).then_some(row)
    }));
    if rows.len() > first_unscored {
        rows.insert(first_unscored, RankingRow::UnscoredHeading);
    }
    rows
}

fn chart(
    ui: &mut Ui,
    c: &Catalog,
    state: &mut State,
    detected: DetectedCpu<'_>,
    installed: Option<RankingRow>,
    ru: bool,
    height: f32,
) {
    panel().show(ui, |ui| {
        let width = ui.available_width();
        let start_y = ui.cursor().top();
        ui.set_min_width(width);
        let baseline = state.installed.and_then(|i| c.models()[i].score);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(label(
                    ru,
                    "Blender · CPU-рендеринг",
                    "Blender · CPU rendering",
                ))
                .size(22.)
                .strong()
                .color(CYAN),
            );
            ui.label(RichText::new(label(ru, "выборок/мин", "samples/min")).color(MUTED));
            if let Some(i) = state.installed.filter(|_| baseline.is_some()) {
                ui.label(format!(
                    "{} {}",
                    label(ru, "База сравнения", "Baseline"),
                    c.models()[i].name.as_str()
                ));
            }
        });

        let rows = ranking_rows(c, state, installed);
        if rows.is_empty() {
            ui.label(label(
                ru,
                "Нет моделей для этого фильтра",
                "No models for this filter",
            ));
            return;
        }
        let upper = match rows[0] {
            RankingRow::Model(i) => c.models()[i].score.map(|s| (s.mean / 100.).ceil() * 100.),
            _ => None,
        };
        let axis_space = if upper.is_some() { AXIS_HEIGHT } else { 0. };
        let row_gap = ui.spacing().item_spacing.y;
        let row_step = ROW_HEIGHT + row_gap;
        let header = ui.cursor().top() - start_y;
        let list_height = (height - 26. - header - axis_space - row_gap).max(ROW_HEIGHT);
        let visible_rows = ((list_height + row_gap) / row_step).floor() as usize;
        let visible_height = visible_rows as f32 * row_step - row_gap;
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt("cpu_blender_ranking")
            .max_height(visible_height)
            .auto_shrink([false, true]);
        if let Some(jump) = state.jump.take() {
            let first = rows
                .iter()
                .position(|row| *row == jump)
                .unwrap_or(0)
                .saturating_sub(visible_rows / 2)
                .min(rows.len().saturating_sub(visible_rows));
            scroll = scroll.vertical_scroll_offset(first as f32 * row_step);
        }
        scroll.show_rows(ui, ROW_HEIGHT, rows.len(), |ui, group| {
            for &row in &rows[group] {
                let current = installed == Some(row);
                let style = RowStyle {
                    current,
                    compared: matches!(row, RankingRow::Model(i) if state.compared.contains(&i)),
                    ru,
                    baseline,
                    upper: upper.unwrap_or(1.),
                };
                match row {
                    RankingRow::Model(i) => {
                        let cpu = &c.models()[i];
                        let result = chart_row(ui, &cpu.name, Some(cpu), style);
                        if !current && add_to_comparison(ui, result.rect, i, state, ru) {
                            state.add(i);
                        }
                    }
                    RankingRow::Detected => {
                        chart_row(ui, detected.name, None, style);
                    }
                    RankingRow::UnscoredHeading => {
                        let (rect, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), ROW_HEIGHT),
                            Sense::hover(),
                        );
                        ui.painter().text(
                            Pos2::new(rect.left() + 17., rect.center().y),
                            Align2::LEFT_CENTER,
                            label(ru, "Без оценки", "Unscored"),
                            FontId::proportional(17.),
                            CYAN,
                        );
                    }
                }
            }
        });
        ui.add_space((list_height - visible_height).max(0.));
        let Some(upper) = upper else {
            return;
        };
        let (axis, _) = ui.allocate_exact_size(Vec2::new(width, AXIS_HEIGHT), Sense::hover());
        let bars = bar_area(axis);
        let y = axis.top() + 4.;
        let paint = ui.painter();
        paint.hline(bars.left()..=bars.right(), y, Stroke::new(1., EDGE));
        for tick in 0..=4 {
            let x = bars.left() + bars.width() * tick as f32 / 4.;
            paint.vline(x, y..=y + 4., Stroke::new(1., EDGE));
            paint.text(
                Pos2::new(x, y + 5.),
                Align2::CENTER_TOP,
                format!("{:.0}", upper * f64::from(tick) / 4.),
                FontId::proportional(13.),
                MUTED,
            );
        }
    });
}

struct RowStyle {
    current: bool,
    compared: bool,
    ru: bool,
    baseline: Option<Score>,
    upper: f64,
}

const ADD_WIDTH: f32 = 103.;

fn score_right(row: Rect) -> f32 {
    row.right() - ADD_WIDTH - 12.
}

fn bar_area(row: Rect) -> Rect {
    let name_width = (row.width() * 0.36).min(425.);
    let left = row.left() + name_width;
    let right = score_right(row) - (row.width() * 0.19).clamp(91., 132.);
    Rect::from_min_max(
        Pos2::new(left, row.top() + 8.),
        Pos2::new(right.max(left + 1.), row.bottom() - 8.),
    )
}

fn add_to_comparison(ui: &mut Ui, row: Rect, index: usize, state: &State, ru: bool) -> bool {
    let rect = Rect::from_center_size(
        Pos2::new(row.right() - ADD_WIDTH / 2. - 5., row.center().y),
        egui::vec2(ADD_WIDTH - 4., 24.),
    );
    let mut builder = egui::UiBuilder::new()
        .id_salt(("compare-row", index))
        .max_rect(rect);
    if !state.can_add(index) {
        builder = builder.disabled();
    }
    let caption = if state.compared.contains(&index) {
        label(ru, "Добавлен", "Added")
    } else {
        label(ru, "+ Сравнить", "+ Compare")
    };
    let mut child = ui.new_child(builder);
    child
        .put(rect, egui::Button::new(caption).small())
        .clicked()
}

fn decimal(value: f64, ru: bool) -> String {
    let value = format!("{value:.1}");
    if ru { value.replace('.', ",") } else { value }
}

fn delta_text(value: f64, ru: bool) -> String {
    if value.abs() < 0.05 {
        return "0 %".into();
    }
    let sign = if value < 0. { '−' } else { '+' };
    format!("{sign}{} %", decimal(value.abs(), ru))
}

fn no_score(ru: bool) -> &'static str {
    label(
        ru,
        "Нет сопоставимого замера Blender",
        "No comparable Blender measurement",
    )
}

fn chart_row(ui: &mut Ui, name: &str, cpu: Option<&Cpu>, style: RowStyle) -> egui::Response {
    let (row, response) = ui.allocate_exact_size(
        Vec2::new(ui.available_width() - 1., ROW_HEIGHT),
        Sense::hover(),
    );
    let p = ui.painter();
    let fill = if response.hovered() {
        ROW.gamma_multiply(1.25)
    } else {
        ROW
    };
    p.rect_filled(row, 5., fill);
    if style.compared {
        p.circle_filled(Pos2::new(row.left() + 8., row.center().y), 3.5, CYAN);
    }

    let score = cpu.and_then(|cpu| cpu.score);
    let bars = bar_area(row);
    let score_column = if score.is_some() {
        bars.left() - 6.
    } else {
        score_right(row)
    };
    let name_col = p.with_clip_rect(Rect::from_min_max(
        row.min,
        Pos2::new(score_column, row.bottom()),
    ));
    let mut meta = match (style.current, score.is_some()) {
        (true, true) => label(style.ru, "Ваш CPU", "Your CPU").into(),
        (true, false) => format!(
            "{} · {}",
            label(style.ru, "Ваш CPU", "Your CPU"),
            no_score(style.ru)
        ),
        (false, false) => no_score(style.ru).into(),
        (false, true) => String::new(),
    };
    if score.is_some_and(Score::few) {
        if !meta.is_empty() {
            meta.push_str(" · ");
        }
        meta.push_str(few_measurements(style.ru));
    }
    let x = row.left() + 17.;
    name_col.text(
        Pos2::new(x, row.center().y - if meta.is_empty() { 0. } else { 7. }),
        Align2::LEFT_CENTER,
        name,
        FontId::proportional(if row.width() >= 750. { 17. } else { 15. }),
        if style.current {
            GOLD
        } else {
            cpu.map_or(INK, family)
        },
    );
    if !meta.is_empty() {
        name_col.text(
            Pos2::new(x, row.center().y + 9.),
            Align2::LEFT_CENTER,
            meta,
            FontId::proportional(12.),
            MUTED,
        );
    }
    let Some(value) = score else {
        return response.on_hover_text(format!("{name} · {}", no_score(style.ru)));
    };
    let bar = Rect::from_min_size(
        bars.min,
        Vec2::new(
            (bars.width() * (value.mean / style.upper) as f32).max(1.),
            bars.height(),
        ),
    );
    p.rect_filled(bar, 2., BAR);
    let score = decimal(value.mean, style.ru);
    let score_text = cpu_catalog::difference(Some(value), style.baseline).map_or_else(
        || score.clone(),
        |d| format!("{score} · {}", delta_text(d, style.ru)),
    );
    p.text(
        Pos2::new(score_right(row), row.center().y),
        Align2::RIGHT_CENTER,
        score_text,
        FontId::proportional(if row.width() >= 750. { 17. } else { 13. }),
        INK,
    );
    response.on_hover_text(format!(
        "{name}\n{} · {}: {} · {}: {}",
        measurement_count(value, style.ru),
        label(style.ru, "Выбросы", "Outliers"),
        value.excluded,
        label(style.ru, "Повторные публикации", "Duplicate publications"),
        value.duplicates
    ))
}

const FIELDS: [(&str, &str); 18] = [
    ("Blender, выборки/мин", "Blender, samples/min"),
    ("Разница к вашему CPU", "Relative to your CPU"),
    ("Число замеров", "Measurements"),
    ("Поколение", "Generation"),
    ("Сокет", "Socket"),
    ("Ядра / потоки", "Cores / threads"),
    ("P / E-ядра", "P / E cores"),
    ("Базовая частота", "Base clock"),
    ("Максимальная частота", "Max clock"),
    ("Кэш L2", "L2 cache"),
    ("Кэш L3", "L3 cache"),
    ("Встроенная графика", "Integrated graphics"),
    ("Тип памяти", "Memory type"),
    ("Штатная скорость, МТ/с", "Rated speed, MT/s"),
    ("Базовая мощность", "Base power"),
    ("Макс. мощность в турборежиме", "Maximum turbo power"),
    (
        "Расчётная тепловая мощность (TDP)",
        "Thermal design power (TDP)",
    ),
    ("Лимит мощности сокета (PPT)", "Socket power limit (PPT)"),
];
const HEAD_HEIGHT: f32 = 63.;
const CELL_HEIGHT: f32 = 34.;
const EXTRA_WIDTH: f32 = 174.;

fn few_measurements(ru: bool) -> &'static str {
    label(ru, "Мало замеров", "Few measurements")
}

fn measurement_count(score: Score, ru: bool) -> String {
    if score.few() {
        format!("{} · {}", score.accepted, few_measurements(ru))
    } else {
        score.accepted.to_string()
    }
}

fn spec_text(spec: Option<&Spec>, unit: &str, ru: bool) -> String {
    let Some(spec) = spec else {
        return label(ru, "Нет данных", "No data").into();
    };
    match spec.status {
        SpecStatus::NotApplicable => "—".into(),
        SpecStatus::Unknown => label(ru, "Нет данных", "No data").into(),
        SpecStatus::Absent => label(ru, "Нет встроенной", "None").into(),
        SpecStatus::Confirmed if unit.is_empty() => spec.value.clone(),
        SpecStatus::Confirmed => {
            let value = if ru {
                spec.value.replace('.', ",")
            } else {
                spec.value.clone()
            };
            format!("{value} {unit}")
        }
    }
}

fn comparison_values(
    cpu: Option<&Cpu>,
    detected: DetectedCpu<'_>,
    baseline: Option<Score>,
    ru: bool,
) -> [String; FIELDS.len()] {
    let missing = label(ru, "Нет данных", "No data");
    let get = |field: fn(&crate::cpu_catalog::Specs) -> &Spec| cpu.map(|model| field(&model.specs));
    let plain = |field| spec_text(get(field), "", ru);
    let amount = |field, unit| spec_text(get(field), unit, ru);
    let ghz = label(ru, "ГГц", "GHz");
    let mb = label(ru, "МБ", "MB");
    let watts = label(ru, "Вт", "W");
    let power = |field, vendor| {
        let spec: Option<&Spec> = get(field);
        let value = spec_text(spec, watts, ru);
        if spec.is_some_and(|s| s.status == SpecStatus::Confirmed) {
            format!("{value} · {vendor}")
        } else {
            value
        }
    };
    let pair = |first: String, second: String| {
        if (first == missing || first == "—") && first == second {
            first
        } else {
            format!("{first} / {second}")
        }
    };

    let score = cpu.and_then(|model| model.score);
    let cores = detected
        .topology
        .map_or_else(|| plain(|s| &s.cores), |(v, _)| v.to_string());
    let threads = detected
        .topology
        .filter(|(_, v)| *v > 0)
        .map_or_else(|| plain(|s| &s.threads), |(_, v)| v.to_string());

    [
        score.map_or_else(|| missing.into(), |s| decimal(s.mean, ru)),
        cpu_catalog::difference(score, baseline)
            .map_or_else(|| missing.into(), |d| delta_text(d, ru)),
        score.map_or_else(|| missing.into(), |s| measurement_count(s, ru)),
        plain(|s| &s.generation),
        plain(|s| &s.socket),
        pair(cores, threads),
        pair(plain(|s| &s.p_cores), plain(|s| &s.e_cores)),
        amount(|s| &s.base_clock, ghz),
        amount(|s| &s.boost_clock, ghz),
        amount(|s| &s.l2, mb),
        amount(|s| &s.l3, mb),
        plain(|s| &s.graphics),
        plain(|s| &s.memory_type),
        plain(|s| &s.memory_speed),
        power(|s| &s.pbp, "Intel"),
        power(|s| &s.mtp, "Intel"),
        power(|s| &s.tdp, "AMD"),
        power(|s| &s.ppt, "AMD"),
    ]
}

fn table_text(paint: &egui::Painter, rect: Rect, text: &str, color: Color32, size: f32) {
    if !rect.intersects(paint.clip_rect()) {
        return;
    }
    let mut job = egui::text::LayoutJob::simple(
        text.to_owned(),
        FontId::proportional(size),
        color,
        (rect.width() - 16.).max(1.),
    );
    job.wrap.max_rows = 2;
    let galley = paint.layout_job(job);
    let pos = Pos2::new(rect.left() + 8., rect.center().y - galley.size().y / 2.);
    paint.with_clip_rect(rect).galley(pos, galley, color);
}

fn table_column<'a>(
    paint: &egui::Painter,
    header: Rect,
    y: f32,
    text: impl IntoIterator<Item = &'a str>,
    features: bool,
) {
    paint.rect_filled(header, 0., Color32::from_rgb(23, 40, 59));
    let body = paint.with_clip_rect(Rect::from_min_max(
        header.left_bottom(),
        paint.clip_rect().right_bottom(),
    ));
    for (i, value) in text.into_iter().enumerate() {
        let row = Rect::from_min_size(
            Pos2::new(header.left(), y + HEAD_HEIGHT + i as f32 * CELL_HEIGHT),
            egui::vec2(header.width(), CELL_HEIGHT),
        );
        if !row.intersects(body.clip_rect()) {
            continue;
        }
        body.rect_filled(row, 0., if i % 2 == 0 { ROW } else { PANEL });
        let color = if features || matches!(value, "Нет данных" | "No data" | "—") {
            MUTED
        } else {
            INK
        };
        table_text(
            &body,
            row,
            value,
            color,
            if i < 3 && !features { 16. } else { 14. },
        );
    }
}

fn model_heading(
    ui: &mut Ui,
    paint: &egui::Painter,
    rect: Rect,
    title: (&str, Color32),
    model: Option<&Cpu>,
    ru: bool,
) {
    table_text(paint, rect, title.0, title.1, 16.);
    if let Some(url) = model.and_then(|cpu| cpu.product_url.as_deref())
        && (url.starts_with("https://www.intel.com/") || url.starts_with("https://www.amd.com/"))
    {
        let hit = rect.intersect(paint.clip_rect());
        if hit.is_positive()
            && ui
                .interact(
                    hit,
                    ui.id().with(("cpu-source", url, rect.left().to_bits())),
                    Sense::click(),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(label(
                    ru,
                    "Характеристики производителя",
                    "Manufacturer specifications",
                ))
                .clicked()
        {
            ui.ctx().open_url(egui::OpenUrl::new_tab(url));
        }
    }
}

fn memory_hover(ui: &mut Ui, paint: &egui::Painter, header: Rect, y: f32, cpu: &Cpu, ru: bool) {
    const MEMORY_SPEED_ROW: usize = 13;
    let speed = &cpu.specs.memory_speed;
    if speed.note.is_empty() || speed.status != SpecStatus::Confirmed {
        return;
    }
    let hit = Rect::from_min_size(
        Pos2::new(
            header.left(),
            y + HEAD_HEIGHT + MEMORY_SPEED_ROW as f32 * CELL_HEIGHT,
        ),
        egui::vec2(header.width(), CELL_HEIGHT),
    )
    .intersect(paint.clip_rect())
    .intersect(Rect::from_min_max(
        header.left_bottom(),
        paint.clip_rect().right_bottom(),
    ));
    if hit.is_positive() {
        let text = if speed.note.starts_with("Intel ARK:") {
            label(
                ru,
                "Максимум по Intel ARK. Штатная скорость может зависеть от числа DIMM на канал.",
                "Maximum from Intel ARK. Rated speed can depend on DIMMs per channel.",
            )
        } else {
            &speed.note
        };
        ui.interact(hit, ui.id().with(("cpu-memory", &cpu.name)), Sense::hover())
            .on_hover_text(text);
    }
}

fn comparison_table(
    ui: &mut Ui,
    c: &Catalog,
    state: &mut State,
    detected: DetectedCpu<'_>,
    ru: bool,
    height: f32,
) {
    panel().inner_margin(egui::Margin::same(8)).show(ui, |ui| {
        let width = ui.available_width();
        let feature_width = (width * 0.23).clamp(91., 190.);
        let own_width = (width * 0.27).clamp(112., 196.);
        let pinned_width = feature_width + own_width;
        let content_width = pinned_width + EXTRA_WIDTH * state.compared.len() as f32;
        let current = state.installed.map(|i| &c.models()[i]);
        let baseline = current.and_then(|c| c.score);

        let remove = egui::ScrollArea::both()
            .id_salt("cpu_comparison_table")
            .auto_shrink([false, false])
            .max_height((height - 18.).max(HEAD_HEIGHT + CELL_HEIGHT))
            .show_viewport(ui, |ui, viewport| {
                let origin = ui.max_rect().min;
                ui.set_min_size(egui::vec2(
                    content_width,
                    HEAD_HEIGHT + FIELDS.len() as f32 * CELL_HEIGHT,
                ));
                // One scrollbar state gives every column the same vertical offset.
                // The two frozen columns and the header paint at the viewport origin.
                let anchor = origin + viewport.min.to_vec2();
                let frozen_right = anchor.x + pinned_width;
                let clip = ui.clip_rect();
                let frozen = ui.painter().with_clip_rect(Rect::from_min_max(
                    clip.min,
                    Pos2::new(frozen_right, clip.bottom()),
                ));
                let extras = ui.painter().with_clip_rect(Rect::from_min_max(
                    Pos2::new(frozen_right, clip.top()),
                    clip.max,
                ));
                let features = Rect::from_min_size(anchor, egui::vec2(feature_width, HEAD_HEIGHT));
                table_column(
                    &frozen,
                    features,
                    origin.y,
                    FIELDS.map(|(a, b)| label(ru, a, b)),
                    true,
                );
                table_text(
                    &frozen,
                    features,
                    label(ru, "Характеристика", "Specification"),
                    MUTED,
                    15.,
                );

                let own = Rect::from_min_size(
                    Pos2::new(features.right(), anchor.y),
                    egui::vec2(own_width, HEAD_HEIGHT),
                );
                let values = comparison_values(current, detected, baseline, ru);
                table_column(
                    &frozen,
                    own,
                    origin.y,
                    values.iter().map(String::as_str),
                    false,
                );
                if let Some(cpu) = current {
                    memory_hover(ui, &frozen, own, origin.y, cpu, ru);
                }
                let ribbon = Rect::from_min_max(own.min, Pos2::new(own.right(), own.top() + 22.));
                table_text(&frozen, ribbon, label(ru, "Ваш CPU", "Your CPU"), CYAN, 13.);
                let name = current.map_or(detected.name, |cpu| cpu.name.as_str());
                let (title, color) = if name.is_empty() {
                    (label(ru, "Нет данных", "No data"), MUTED)
                } else {
                    (name, GOLD)
                };
                let title_rect = Rect::from_min_max(ribbon.left_bottom(), own.max);
                model_heading(ui, &frozen, title_rect, (title, color), current, ru);

                let mut remove = None;
                for (column, &index) in state.compared.iter().enumerate() {
                    let model = &c.models()[index];
                    let rect = Rect::from_min_size(
                        Pos2::new(
                            origin.x + pinned_width + column as f32 * EXTRA_WIDTH,
                            anchor.y,
                        ),
                        egui::vec2(EXTRA_WIDTH, HEAD_HEIGHT),
                    );
                    if !rect.intersects(extras.clip_rect()) {
                        continue;
                    }
                    let values =
                        comparison_values(Some(model), DetectedCpu::default(), baseline, ru);
                    table_column(
                        &extras,
                        rect,
                        origin.y,
                        values.iter().map(String::as_str),
                        false,
                    );
                    memory_hover(ui, &extras, rect, origin.y, model, ru);
                    let close_rect = Rect::from_min_size(
                        Pos2::new(rect.right() - 25., rect.top() + 6.),
                        egui::vec2(21., 21.),
                    );
                    let title_rect =
                        Rect::from_min_max(rect.min, Pos2::new(close_rect.left(), rect.bottom()));
                    model_heading(
                        ui,
                        &extras,
                        title_rect,
                        (&model.name, family(model)),
                        Some(model),
                        ru,
                    );
                    let mut child = ui.new_child(
                        egui::UiBuilder::new()
                            .id_salt(("remove-cpu", index))
                            .max_rect(close_rect),
                    );
                    child.set_clip_rect(extras.clip_rect().intersect(rect));
                    if child
                        .put(close_rect, egui::Button::new("×").frame(false))
                        .on_hover_text(format!("{} {}", label(ru, "Убрать", "Remove"), model.name))
                        .clicked()
                    {
                        remove = Some(index);
                    }
                }
                ui.painter().vline(
                    frozen_right,
                    clip.y_range(),
                    Stroke::new(1., EDGE.gamma_multiply(0.65)),
                );
                remove
            })
            .inner;
        if let Some(index) = remove {
            state.remove(index);
            ui.ctx().request_repaint();
        }
    });
}

#[cfg(test)]
pub(crate) fn catalog_capture_state() -> State {
    let catalog = cpu_catalog::embedded().unwrap();
    let mut state = State {
        chart_share: Some(0.18),
        ..Default::default()
    };
    state.attach(catalog, "Intel Core Ultra 7 270K Plus");
    for model in [
        "Intel Core i7-12700",
        "Intel Core i7-14700K",
        "AMD Ryzen 9 9950X3D",
    ] {
        state.add(catalog.find(model).unwrap());
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_search_accepts_short_exact_skus_across_vendors() {
        let catalog = cpu_catalog::embedded().unwrap();
        let first = |query| &catalog.models()[catalog.search(query)[0]];
        for query in ["14700k", "i7 14700K", "I7-14700-K"] {
            assert_eq!(first(query).name, "Intel Core i7-14700K");
            assert!(
                catalog
                    .search(query)
                    .iter()
                    .any(|&index| { catalog.models()[index].name == "Intel Core i7-14700KF" })
            );
        }
        assert_eq!(first("9950x3d").name, "AMD Ryzen 9 9950X3D");
        assert_eq!(first("285k").name, "Intel Core Ultra 9 285K");
        assert_eq!(first("Ryzen 3 4100").name, "AMD Ryzen 3 4100");
        assert!(first("Ryzen 3 4100").score.is_none());
    }

    #[test]
    fn comparison_search_adds_two_models_with_enter_and_keeps_focus() {
        let ctx = egui::Context::default();
        let mut state = State::default();
        state.open();
        state.vendor = Vendor::Intel;
        let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(1240.0, 860.0));
        let event = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let render = |state: &mut State, events: Vec<egui::Event>| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    draw(
                        ui,
                        state,
                        true,
                        ["Intel Core Ultra 7 270K Plus", "QA", "QA"],
                        false,
                    );
                },
            );
            output.textures_delta.clear();
            output
        };
        let _ = render(&mut state, vec![]);
        let _ = render(&mut state, vec![egui::Event::Text("9950x3d".into())]);
        assert!(state.search_open);
        let _ = render(&mut state, vec![event(egui::Key::Escape)]);
        assert!(!state.search_open);
        assert!(state.compared.is_empty());

        let _ = render(&mut state, vec![egui::Event::Text(" ".into())]);
        let _ = render(&mut state, vec![event(egui::Key::Enter)]);
        assert!(state.query.is_empty());
        let _ = render(&mut state, vec![egui::Event::Text("285k".into())]);
        let _ = render(&mut state, vec![event(egui::Key::ArrowDown)]);
        assert_eq!(state.search_choice, 1);
        let _ = render(&mut state, vec![event(egui::Key::ArrowUp)]);
        assert_eq!(state.search_choice, 0);
        let result = render(&mut state, vec![event(egui::Key::Enter)]);
        let catalog = cpu_catalog::embedded().unwrap();
        assert_eq!(
            state.compared,
            [
                catalog.find("AMD Ryzen 9 9950X3D").unwrap(),
                catalog.find("Intel Core Ultra 9 285K").unwrap(),
            ]
        );
        assert_eq!(
            state.installed,
            catalog.find("Intel Core Ultra 7 270K Plus")
        );
        assert!(state.query.is_empty());
        assert!(result.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "Выбрано 2 из 5")
        }));
    }

    #[test]
    fn comparison_preserves_order_and_excludes_duplicates_and_sixth_choice() {
        let c = cpu_catalog::embedded().unwrap();
        let mut state = State::default();
        state.attach(c, "Intel(R) Core(TM) Ultra 7 270K Plus");
        let own = state.installed.unwrap();
        state.add(own);
        assert!(state.compared.is_empty());
        let choices: Vec<_> = c
            .ranked
            .iter()
            .copied()
            .filter(|i| *i != own)
            .take(6)
            .collect();
        for &choice in &choices {
            state.add(choice);
            state.add(choice);
        }
        assert_eq!(state.compared, choices[..5]);
        state.remove(choices[2]);
        assert_eq!(
            state.compared,
            [choices[0], choices[1], choices[3], choices[4]]
        );
        state.add(choices[5]);
        assert_eq!(state.compared.last(), Some(&choices[5]));
    }

    #[test]
    fn comparison_rows_use_the_detected_cpu_as_the_only_baseline() {
        let c = cpu_catalog::embedded().unwrap();
        let cpu = |name| &c.models()[c.find(name).unwrap()];
        let installed = cpu("Intel Core Ultra 7 270K Plus");
        for (model, score, delta, count) in [
            (installed, "614,3", "0 %", "16"),
            (cpu("AMD Ryzen 9 9950X3D"), "642,8", "+4,6 %", "757"),
            (cpu("Intel Core Ultra 9 285K"), "558,4", "−9,1 %", "227"),
        ] {
            let fields =
                comparison_values(Some(model), DetectedCpu::default(), installed.score, true);
            assert_eq!(fields[..3], [score, delta, count]);
        }
        let unscored = cpu("AMD Ryzen 3 4100");
        let values = comparison_values(
            Some(unscored),
            DetectedCpu::default(),
            installed.score,
            true,
        );
        assert_eq!(values[..3], ["Нет данных"; 3]);
        assert_eq!(values[12], "DDR4");
        assert!(values[13].contains("4×2R: 2667"));
        let no_baseline = comparison_values(
            Some(installed),
            DetectedCpu::default(),
            unscored.score,
            true,
        );
        assert_eq!(no_baseline[1], "Нет данных");
        let amd = comparison_values(
            Some(cpu("AMD Ryzen 9 9950X3D")),
            DetectedCpu::default(),
            installed.score,
            false,
        );
        assert_eq!(amd[14..], ["—", "—", "170 W · AMD", "200 W · AMD"]);
        let few = c
            .models()
            .iter()
            .find_map(|model| model.score.filter(|score| score.few()))
            .unwrap();
        assert_eq!(
            measurement_count(few, true),
            format!("{} · Мало замеров", few.accepted)
        );

        assert_eq!(
            no_baseline[14..],
            ["125 Вт · Intel", "250 Вт · Intel", "—", "—"]
        );
    }
}
