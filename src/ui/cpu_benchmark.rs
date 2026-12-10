use crate::cpu_catalog::{
    self, Catalog, Cpu, DetectedCpu, FormFilter, Score, Spec, SpecStatus, Vendor,
};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ComparisonCpu {
    Local,
    Model(usize),
}

#[derive(Default)]
pub struct State {
    identity: Option<String>,
    installed: Option<usize>,
    include_local: bool,
    compared: Vec<usize>,
    baseline: Option<ComparisonCpu>,
    chart_share: Option<f32>,
    jump: Option<RankingRow>,
    vendor: Vendor,
    form: FormFilter,
    add_search: CpuPicker,
    baseline_search: CpuPicker,
}

fn label(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}

impl State {
    pub fn open(&mut self) {
        self.add_search.focus = true;
    }

    fn attach(&mut self, c: &Catalog, cpu: &str) {
        let key = cpu_catalog::model_key(cpu);
        if self.identity.as_deref() == Some(&key) {
            return;
        }
        // A new passport can arrive after opening the dialog. When a model was
        // already selected by search, adopt that column as the local one.
        let first_cpu = self.identity.as_ref().is_none_or(String::is_empty);
        self.identity = Some(key);
        self.installed = c.find(cpu);
        if cpu.is_empty() {
            self.remove(ComparisonCpu::Local);
        } else if first_cpu && self.compared.len() < COMPARISON_LIMIT + 1 {
            self.include_local = true;
        }
        if self.include_local {
            self.adopt_selected_local();
        }
        self.jump = self.installed_row(cpu);
    }

    fn adopt_selected_local(&mut self) {
        if let Some(index) = self.installed {
            self.compared.retain(|&i| i != index);
            if self.baseline == Some(ComparisonCpu::Model(index)) {
                self.baseline = Some(ComparisonCpu::Local);
            }
        }
    }

    fn installed_row(&self, name: &str) -> Option<RankingRow> {
        self.installed
            .map(RankingRow::Model)
            .or_else(|| (!name.is_empty()).then_some(RankingRow::Detected))
    }

    fn additional_limit(&self) -> usize {
        COMPARISON_LIMIT + usize::from(!self.include_local)
    }

    fn can_restore(&self) -> bool {
        !self.include_local
            && (self.compared.len() <= COMPARISON_LIMIT
                || self.installed.is_some_and(|i| self.compared.contains(&i)))
    }

    fn restore_local(&mut self) {
        if self.can_restore() {
            self.baseline = self.base();
            self.include_local = true;
            self.adopt_selected_local();
        }
    }

    fn can_add(&self, cpu: usize) -> bool {
        if self.installed == Some(cpu) {
            return self.can_restore();
        }
        self.compared.len() < self.additional_limit() && !self.compared.contains(&cpu)
    }

    fn add(&mut self, cpu: usize) {
        if !self.can_add(cpu) {
            return;
        }
        if self.installed == Some(cpu) {
            self.restore_local();
        } else {
            self.compared.push(cpu);
        }
    }

    fn remove(&mut self, cpu: ComparisonCpu) {
        match cpu {
            ComparisonCpu::Local => self.include_local = false,
            ComparisonCpu::Model(index) => self.compared.retain(|i| *i != index),
        }
        if self.baseline == Some(cpu) {
            self.baseline = None;
        }
    }

    fn base(&self) -> Option<ComparisonCpu> {
        self.baseline.or_else(|| {
            if self.include_local {
                Some(ComparisonCpu::Local)
            } else {
                self.compared.first().copied().map(ComparisonCpu::Model)
            }
        })
    }

    fn model<'a>(&self, catalog: &'a Catalog, column: ComparisonCpu) -> Option<&'a Cpu> {
        let index = match column {
            ComparisonCpu::Local => self.installed?,
            ComparisonCpu::Model(index) => index,
        };
        Some(&catalog.models()[index])
    }

    fn baseline_score(&self, catalog: &Catalog) -> Option<Score> {
        self.model(catalog, self.base()?)?.score
    }

    fn matches_ranking(&self, cpu: &Cpu) -> bool {
        (self.vendor == Vendor::All || self.vendor == cpu.vendor) && cpu.form.matches(self.form)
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
            // Keep one full ranking row when more space is given to the
            // specifications pane on a compact screen.
            let min_chart = 112.;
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
        let prior = (state.vendor, state.form);
        ui.selectable_value(
            &mut state.vendor,
            Vendor::All,
            label(ru, "Все марки", "All brands"),
        );
        ui.selectable_value(&mut state.vendor, Vendor::Intel, "Intel");
        ui.selectable_value(&mut state.vendor, Vendor::Amd, "AMD");
        ui.separator();
        ui.selectable_value(&mut state.form, FormFilter::All, label(ru, "Все", "All"));
        ui.selectable_value(
            &mut state.form,
            FormFilter::Desktop,
            label(ru, "Настольные", "Desktop"),
        );
        ui.selectable_value(
            &mut state.form,
            FormFilter::Mobile,
            label(ru, "Мобильные", "Mobile"),
        );
        if prior != (state.vendor, state.form) {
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
            state.form = FormFilter::All;
            state.jump = installed;
        }
        if !state.include_local
            && installed.is_some()
            && ui
                .add_enabled(
                    state.can_restore(),
                    egui::Button::new(label(ru, "Мой процессор", "Restore my CPU")),
                )
                .on_disabled_hover_text(label(
                    ru,
                    "Уберите один процессор из сравнения",
                    "Remove a processor from the comparison",
                ))
                .clicked()
        {
            state.restore_local();
        }
        select_cpu(ui, catalog, state, PickerKind::Add, ru);
        if !state.include_local {
            select_cpu(ui, catalog, state, PickerKind::Baseline, ru);
        }
        let count = state.compared.len();
        let limit = state.additional_limit();
        ui.label(
            RichText::new(if ru {
                format!("Выбрано {count} из {limit}")
            } else {
                format!("{count} of {limit} selected")
            })
            .color(MUTED),
        );
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PickerKind {
    Add,
    Baseline,
}

impl PickerKind {
    fn input(self, state: &mut State) -> &mut CpuPicker {
        match self {
            Self::Add => &mut state.add_search,
            Self::Baseline => &mut state.baseline_search,
        }
    }
}

#[derive(Default)]
struct CpuPicker {
    query: String,
    results: Vec<usize>,
    open: bool,
    choice: usize,
    focus: bool,
}

fn select_cpu(ui: &mut Ui, catalog: &Catalog, state: &mut State, kind: PickerKind, ru: bool) {
    let mut picker = std::mem::take(kind.input(state));
    let at_limit = state.compared.len() == state.additional_limit();
    let empty = if at_limit {
        label(ru, "Достигнут лимит сравнения", "Comparison limit reached")
    } else {
        label(ru, "Модели не найдены", "No matching models")
    };
    let eligible = |index| {
        state.can_add(index) || (kind == PickerKind::Baseline && state.compared.contains(&index))
    };
    let selected = picker.show(ui, catalog, kind, ru, empty, eligible);
    *kind.input(state) = picker;
    if let Some(index) = selected {
        state.add(index);
        if kind == PickerKind::Baseline {
            state.baseline = Some(if state.installed == Some(index) {
                ComparisonCpu::Local
            } else {
                ComparisonCpu::Model(index)
            });
        }
    }
}

impl CpuPicker {
    fn show(
        &mut self,
        ui: &mut Ui,
        catalog: &Catalog,
        kind: PickerKind,
        ru: bool,
        empty: &str,
        eligible: impl Fn(usize) -> bool,
    ) -> Option<usize> {
        let (id_salt, hint) = match kind {
            PickerKind::Add => (
                "cpu_comparison_add",
                label(
                    ru,
                    "Найти процессор для сравнения…",
                    "Find a processor to compare…",
                ),
            ),
            PickerKind::Baseline => (
                "cpu_comparison_baseline",
                label(ru, "Найти базовый процессор…", "Find a baseline processor…"),
            ),
        };
        let id = ui.make_persistent_id(id_salt);
        if std::mem::take(&mut self.focus) {
            ui.memory_mut(|memory| memory.request_focus(id));
        }
        let hint_width = ui
            .painter()
            .layout_no_wrap(
                hint.into(),
                egui::TextStyle::Body.resolve(ui.style()),
                MUTED,
            )
            .size()
            .x;
        let width = (hint_width + 16.).max(236.);
        let field = ui.add_sized(
            [width, ui.spacing().interact_size.y],
            egui::TextEdit::singleline(&mut self.query)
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
        if field.changed() {
            self.results = catalog.search(&self.query);
            ui.ctx().request_repaint();
        }
        let reset = field.changed() || field.clicked() || field.gained_focus();
        if reset {
            self.choice = 0;
            self.open = !self.query.trim().is_empty();
        }
        if !self.open {
            return None;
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
        if escape || (field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Tab))) {
            self.open = false;
            return None;
        }
        let matches: Vec<_> = self
            .results
            .iter()
            .copied()
            .filter(|&i| eligible(i))
            .collect();
        self.choice = (self.choice + usize::from(down))
            .saturating_sub(usize::from(up))
            .min(matches.len().saturating_sub(1));
        let mut chosen = enter.then(|| matches.get(self.choice).copied()).flatten();
        if chosen.is_none() {
            let popup = egui::Popup::from_response(&field)
                .close_behavior(egui::PopupCloseBehavior::IgnoreClicks)
                .show(|ui| {
                    ui.set_min_width(field.rect.width());
                    if matches.is_empty() {
                        ui.label(empty);
                        return;
                    }

                    const MAX_HEIGHT: f32 = 258.;
                    let row_height = ui.spacing().interact_size.y;
                    let scroll_id = egui::IdSalt::new("cpu_search_results");
                    let mut scroll = egui::ScrollArea::vertical()
                        .id_salt(scroll_id)
                        .max_height(MAX_HEIGHT);
                    if reset {
                        scroll = scroll.vertical_scroll_offset(0.);
                    } else if up || down {
                        let offset = egui::scroll_area::State::load(
                            ui.ctx(),
                            ui.make_persistent_id(scroll_id),
                        )
                        .map_or(0., |state| state.offset.y);
                        let top = self.choice as f32 * (row_height + ui.spacing().item_spacing.y);
                        let offset = offset.clamp((top + row_height - MAX_HEIGHT).max(0.), top);
                        scroll = scroll.vertical_scroll_offset(offset);
                    }
                    scroll.show_rows(ui, row_height, matches.len(), |ui, rows| {
                        for row in rows {
                            let index = matches[row];
                            let model = &catalog.models()[index];
                            let caption = if model.score.is_some() {
                                model.name.clone()
                            } else {
                                format!("{} · {}", model.name, unscored(ru))
                            };
                            let row_width = field.rect.width();
                            let item = ui
                                .allocate_ui_with_layout(
                                    egui::vec2(row_width, row_height),
                                    egui::Layout::top_down_justified(egui::Align::Min),
                                    |ui| {
                                        ui.add(
                                            egui::Button::selectable(
                                                self.choice == row,
                                                caption.as_str(),
                                            )
                                            .truncate(),
                                        )
                                    },
                                )
                                .inner;
                            if item.clicked() {
                                chosen = Some(index);
                            }
                            item.on_hover_text(caption);
                        }
                    });
                });
            if popup.is_some_and(|p| p.response.clicked_elsewhere()) && field.clicked_elsewhere() {
                self.open = false;
            }
        }
        if chosen.is_some() {
            self.query.clear();
            self.results.clear();
            self.open = false;
            self.choice = 0;
            field.request_focus();
            ui.ctx().request_repaint();
        }
        chosen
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
        .filter(|i| state.matches_ranking(&c.models()[*i]))
        .map(RankingRow::Model)
        .collect();
    let first_unscored = rows.len();
    // A result-less installed CPU starts its group, so the group heading is
    // visible when opening or returning to it.
    let unscored_installed = installed.filter(|row| match *row {
        RankingRow::Model(i) => {
            c.models()[i].score.is_none() && state.matches_ranking(&c.models()[i])
        }
        RankingRow::Detected => state.vendor == Vendor::All && state.form == FormFilter::All,
        RankingRow::UnscoredHeading => false,
    });
    rows.extend(unscored_installed);
    rows.extend(c.models().iter().enumerate().filter_map(|(i, cpu)| {
        let row = RankingRow::Model(i);
        (cpu.score.is_none() && state.matches_ranking(cpu) && Some(row) != unscored_installed)
            .then_some(row)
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
        let baseline = state.baseline_score(c);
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
            if let Some(base) = state.base() {
                let name = state
                    .model(c, base)
                    .map_or(detected.name, |model| model.name.as_str());
                let status = if baseline.is_some() {
                    "100 %"
                } else {
                    unscored(ru)
                };
                ui.label(format!(
                    "{} {name} · {status}",
                    label(ru, "База сравнения", "Baseline")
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
                        if (!current || !state.include_local)
                            && add_to_comparison(ui, result.rect, i, state, ru)
                        {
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

fn percent_text(value: f64, ru: bool) -> String {
    let number = if (value - 100.).abs() < 0.05 {
        "100".into()
    } else {
        decimal(value, ru)
    };
    format!("{number} %")
}

fn unscored(ru: bool) -> &'static str {
    label(ru, "Без оценки", "Unscored")
}

fn no_score(ru: bool) -> &'static str {
    label(
        ru,
        "Нет сопоставимого замера Blender",
        "No comparable Blender measurement",
    )
}

fn measurement_range(score: Score, ru: bool) -> String {
    format!("{}–{}", decimal(score.min, ru), decimal(score.max, ru))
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
    let score_text = cpu_catalog::relative(Some(value), style.baseline).map_or_else(
        || score.clone(),
        |r| format!("{score} · {}", percent_text(r, style.ru)),
    );
    p.text(
        Pos2::new(score_right(row), row.center().y - 7.),
        Align2::RIGHT_CENTER,
        score_text,
        FontId::proportional(if row.width() >= 750. { 17. } else { 13. }),
        INK,
    );
    p.text(
        Pos2::new(score_right(row), row.center().y + 10.),
        Align2::RIGHT_CENTER,
        format!(
            "{} · n={}",
            measurement_range(value, style.ru),
            value.accepted
        ),
        FontId::proportional(10.),
        MUTED,
    );
    response.on_hover_text(format!(
        "{name}\n{}: {} · {} · {}: {} · {}: {}",
        label(style.ru, "Диапазон", "Range"),
        measurement_range(value, style.ru),
        measurement_count(value, style.ru),
        label(style.ru, "Выбросы", "Outliers"),
        value.excluded,
        label(style.ru, "Повторные публикации", "Duplicate publications"),
        value.duplicates
    ))
}

const FIELDS: [(&str, &str); 19] = [
    ("Blender, выборки/мин", "Blender, samples/min"),
    ("Относительно базы", "Relative to baseline"),
    ("Число замеров", "Measurements"),
    ("Диапазон замеров", "Measurement range"),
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
        cpu_catalog::relative(score, baseline)
            .map_or_else(|| missing.into(), |r| percent_text(r, ru)),
        score.map_or_else(|| missing.into(), |s| measurement_count(s, ru)),
        score.map_or_else(|| missing.into(), |s| measurement_range(s, ru)),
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
    const MEMORY_SPEED_ROW: usize = 14;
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
        if !state.include_local && state.compared.is_empty() {
            ui.label(label(
                ru,
                "Добавьте процессоры для сравнения",
                "Add processors to compare",
            ));
            return;
        }
        let width = ui.available_width();
        let feature_width = (width * 0.23).clamp(91., 190.);
        let local_width = if state.include_local {
            (width * 0.27).clamp(142., 196.)
        } else {
            0.
        };
        let frozen_width = feature_width + local_width;
        let content_width = frozen_width + EXTRA_WIDTH * state.compared.len() as f32;
        let base = state.base();
        let baseline = state.baseline_score(c);

        let (remove, promote) = egui::ScrollArea::both()
            .id_salt("cpu_comparison_table")
            .auto_shrink([false, false])
            .max_height((height - 18.).max(HEAD_HEIGHT + CELL_HEIGHT))
            .show_viewport(ui, |ui, viewport| {
                let origin = ui.max_rect().min;
                ui.set_min_size(egui::vec2(
                    content_width,
                    HEAD_HEIGHT + FIELDS.len() as f32 * CELL_HEIGHT,
                ));
                // Pin specification labels and the local column, when present.
                let anchor = origin + viewport.min.to_vec2();
                let frozen_right = anchor.x + frozen_width;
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

                let mut remove = None;
                let mut promote = None;
                let local = state.include_local.then_some(ComparisonCpu::Local);
                let columns = local
                    .into_iter()
                    .chain(state.compared.iter().copied().map(ComparisonCpu::Model));
                for (position, column) in columns.enumerate() {
                    let own = column == ComparisonCpu::Local;
                    let (paint, left, width) = if own {
                        (&frozen, features.right(), local_width)
                    } else {
                        let index = position - usize::from(state.include_local);
                        (
                            &extras,
                            origin.x + frozen_width + index as f32 * EXTRA_WIDTH,
                            EXTRA_WIDTH,
                        )
                    };
                    let rect = Rect::from_min_size(
                        Pos2::new(left, anchor.y),
                        egui::vec2(width, HEAD_HEIGHT),
                    );
                    if !rect.intersects(paint.clip_rect()) {
                        continue;
                    }
                    let model = state.model(c, column);
                    let live = if own {
                        detected
                    } else {
                        DetectedCpu::default()
                    };
                    let values = comparison_values(model, live, baseline, ru);
                    table_column(
                        paint,
                        rect,
                        origin.y,
                        values.iter().map(String::as_str),
                        false,
                    );
                    if let Some(cpu) = model {
                        memory_hover(ui, paint, rect, origin.y, cpu, ru);
                    }
                    let name = model.map_or(live.name, |cpu| cpu.name.as_str());
                    let color = if own { GOLD } else { model.map_or(INK, family) };
                    let title_rect = Rect::from_min_max(rect.min + egui::vec2(0., 25.), rect.max);
                    model_heading(ui, paint, title_rect, (name, color), model, ru);

                    let actions =
                        Rect::from_min_max(rect.min, Pos2::new(rect.right(), rect.top() + 25.));
                    let mut child = ui.new_child(
                        egui::UiBuilder::new()
                            .id_salt(("cpu-header", column))
                            .max_rect(actions),
                    );
                    child.set_clip_rect(paint.clip_rect().intersect(actions));
                    let base_rect =
                        Rect::from_min_size(actions.min + egui::vec2(5., 3.), egui::vec2(58., 20.));
                    let is_base = base == Some(column);
                    if child
                        .put(
                            base_rect,
                            egui::Button::selectable(is_base, label(ru, "База", "Base")).small(),
                        )
                        .on_hover_text(label(
                            ru,
                            "Назначить базой сравнения",
                            "Set as comparison baseline",
                        ))
                        .clicked()
                    {
                        promote = Some(column);
                    }
                    if own {
                        let badge = Rect::from_min_max(
                            Pos2::new(base_rect.right() - 2., actions.top()),
                            Pos2::new(actions.right() - 22., actions.bottom()),
                        );
                        table_text(paint, badge, label(ru, "Ваш CPU", "Your CPU"), CYAN, 11.);
                    }
                    let close_rect = Rect::from_min_size(
                        Pos2::new(actions.right() - 24., actions.top() + 3.),
                        egui::vec2(21., 21.),
                    );
                    if child
                        .put(close_rect, egui::Button::new("×").frame(false))
                        .on_hover_text(format!("{} {name}", label(ru, "Убрать", "Remove")))
                        .clicked()
                    {
                        remove = Some(column);
                    }
                }
                ui.painter().vline(
                    frozen_right,
                    clip.y_range(),
                    Stroke::new(1., EDGE.gamma_multiply(0.65)),
                );
                (remove, promote)
            })
            .inner;
        if let Some(column) = promote {
            state.baseline = Some(column);
            ui.ctx().request_repaint();
        }
        if let Some(column) = remove {
            state.remove(column);
            ui.ctx().request_repaint();
        }
    });
}

#[cfg(test)]
pub(crate) fn catalog_capture_state(mobile: bool) -> State {
    let catalog = cpu_catalog::embedded().unwrap();
    let mut state = State {
        chart_share: Some(0.18),
        ..Default::default()
    };
    state.attach(catalog, "Intel Core Ultra 7 270K Plus");
    let models: &[&str] = if mobile {
        state.remove(ComparisonCpu::Local);
        state.form = FormFilter::Mobile;
        &["Intel Core i5-1235U", "AMD Ryzen 5 7530U"]
    } else {
        &[
            "Intel Core i7-12700",
            "Intel Core i7-14700K",
            "AMD Ryzen 9 9950X3D",
        ]
    };
    for model in models {
        state.add(catalog.find(model).unwrap());
    }
    if mobile {
        state.baseline = state.compared.get(1).copied().map(ComparisonCpu::Model);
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
        assert!(state.add_search.open);
        let _ = render(&mut state, vec![event(egui::Key::Escape)]);
        assert!(!state.add_search.open);
        assert!(state.compared.is_empty());

        let _ = render(&mut state, vec![egui::Event::Text(" ".into())]);
        let _ = render(&mut state, vec![event(egui::Key::Enter)]);
        assert!(state.add_search.query.is_empty());
        let _ = render(&mut state, vec![egui::Event::Text("285k".into())]);
        let _ = render(&mut state, vec![event(egui::Key::ArrowDown)]);
        assert_eq!(state.add_search.choice, 1);
        let _ = render(&mut state, vec![event(egui::Key::ArrowUp)]);
        assert_eq!(state.add_search.choice, 0);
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
        assert!(state.add_search.query.is_empty());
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
        state.remove(ComparisonCpu::Model(choices[2]));
        assert_eq!(
            state.compared,
            [choices[0], choices[1], choices[3], choices[4]]
        );
        state.add(choices[5]);
        assert_eq!(state.compared.last(), Some(&choices[5]));
    }

    #[test]
    fn comparison_uses_the_selected_baseline_and_displays_accepted_range() {
        let c = cpu_catalog::embedded().unwrap();
        let model = |name| &c.models()[c.find(name).unwrap()];
        let intel = model("Intel Core i5-1235U");
        let amd = model("AMD Ryzen 5 7530U");
        let compare = |model, baseline| {
            comparison_values(Some(model), DetectedCpu::default(), baseline, true)
        };
        let intel_values = compare(intel, intel.score);
        let amd_values = compare(amd, intel.score);
        assert_eq!(intel_values[..4], ["63,8", "100 %", "14", "26,2–103,2"]);
        assert_eq!(amd_values[..4], ["80,3", "125,8 %", "6", "55,9–103,8"]);
        assert_eq!(compare(intel, amd.score)[1], "79,5 %");
        assert_eq!(
            intel_values[15..],
            ["15 Вт · Intel", "55 Вт · Intel", "—", "—"]
        );
        let desktop = model("AMD Ryzen 3 4100");
        assert_eq!(
            compare(desktop, intel.score)[..3],
            ["Нет данных", "Нет данных", "Нет данных"]
        );
        assert_eq!(compare(intel, desktop.score)[1], "Нет данных");
        assert_eq!(compare(desktop, None)[13], "DDR4");
        let few = c
            .models()
            .iter()
            .find_map(|model| model.score.filter(|score| score.few()))
            .unwrap();
        assert_eq!(
            measurement_count(few, true),
            format!("{} · Мало замеров", few.accepted)
        );
    }

    #[test]
    fn local_cpu_removal_changes_capacity_and_baseline_without_affecting_selection() {
        let c = cpu_catalog::embedded().unwrap();
        let index = |name| c.find(name).unwrap();
        let mut state = State::default();
        state.attach(c, "Intel Core Ultra 7 270K Plus");
        let intel = index("Intel Core i5-1235U");
        let amd = index("AMD Ryzen 5 7530U");
        state.remove(ComparisonCpu::Local);
        assert_eq!(state.base(), None);
        assert_eq!(state.additional_limit(), 6);
        state.add(intel);
        state.add(amd);
        state.add(intel);
        assert_eq!(state.compared, [intel, amd]);
        assert_eq!(state.base(), Some(ComparisonCpu::Model(intel)));
        state.baseline = Some(ComparisonCpu::Model(amd));
        state.form = FormFilter::Mobile;
        state.vendor = Vendor::Intel;
        assert!(state.matches_ranking(&c.models()[intel]));
        assert!(!state.matches_ranking(&c.models()[amd]));
        assert!(!state.matches_ranking(&c.models()[state.installed.unwrap()]));
        state.open();
        state.attach(c, "Intel(R) Core(TM) Ultra 7 270K Plus");
        assert_eq!(state.compared, [intel, amd]);
        assert_eq!(state.base(), Some(ComparisonCpu::Model(amd)));
        state.remove(ComparisonCpu::Model(amd));
        assert_eq!(state.base(), Some(ComparisonCpu::Model(intel)));
        state.remove(ComparisonCpu::Model(intel));
        assert_eq!(state.base(), None);
        state.restore_local();
        state.restore_local();
        assert!(state.include_local);
        assert_eq!(state.base(), Some(ComparisonCpu::Local));
        assert_eq!(state.additional_limit(), 5);
        assert!(state.compared.is_empty());
    }
}
