use super::*;
use crate::{
    ui::{
        satin::{self as s, Icon, Surface},
        spectrum,
    },
    win_dialog::{self, SavePick},
};
use egui::{Align, Color32 as Color, Rect, RichText, Stroke, Ui, Vec2, pos2, vec2};

#[path = "center.rs"]
mod center;

const TEAL: Surface = Surface {
    top: Color::from_rgb(12, 90, 108),
    bottom: Color::from_rgb(3, 56, 67),
    border: Color::from_rgb(33, 223, 224),
};
const GOLD: Surface = Surface {
    top: Color::from_rgb(112, 81, 28),
    bottom: Color::from_rgb(61, 43, 14),
    border: Color::from_rgb(255, 200, 56),
};
const PANEL_FILL: Color = Color::from_rgb(8, 27, 43);

fn tr<'a>(ru: bool, a: &'a str, b: &'a str) -> &'a str {
    if ru { a } else { b }
}

fn button(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    text: &str,
    icon: Option<Icon>,
    dimensions: (Vec2, f32),
    enabled: bool,
    surface: Surface,
) -> egui::Response {
    let (size, font) = dimensions;
    let width = size.x.min(ui.available_width()).max(30.);
    let (rect, _) = ui.allocate_exact_size(vec2(width, size.y), egui::Sense::hover());
    let id = ui.make_persistent_id(id);
    s::button(ui, rect, id, text, icon, enabled, surface, font)
}

fn section(ui: &mut Ui, name: &str) {
    ui.label(
        RichText::new(name)
            .size(19.)
            .strong()
            .color(crate::ui::dialog::title_color(!ui.visuals().dark_mode)),
    );
}

fn status(status: &str, ru: bool) -> &str {
    match status {
        "COMPLETED" => tr(ru, "Анализ завершён", "Analysis completed"),
        "CACHE_HIT" => tr(
            ru,
            "Использован сохранённый анализ",
            "Saved analysis reused",
        ),
        "CANCELLED" => tr(ru, "Остановлено", "Stopped"),
        "TIMED_OUT" => tr(ru, "Истекло время анализа", "Analysis timed out"),
        "OPEN_FAILED" => tr(ru, "Дамп недоступен", "Dump cannot be opened"),
        "READ_FAILED" => tr(ru, "Не удалось прочитать файл", "File read failed"),
        "DAMAGED_OR_UNSUPPORTED" => tr(
            ru,
            "Повреждённый или неподдерживаемый дамп",
            "Damaged or unsupported dump",
        ),
        "DEBUGGER_UNAVAILABLE" => tr(
            ru,
            "Базовый анализ · CDB недоступен",
            "Basic analysis · CDB unavailable",
        ),
        "NOT_ANALYZED" => tr(ru, "Ещё не анализировался", "Not analyzed"),
        "FAILED" => tr(ru, "Ошибка анализа", "Analysis failed"),
        "WORKER_ERROR" => tr(ru, "Сбор прерван", "Collection interrupted"),
        _ => status,
    }
}

fn confidence(level: &str, ru: bool) -> &'static str {
    match level {
        "HIGH" => tr(ru, "Высокая", "High"),
        "MEDIUM" => tr(ru, "Средняя", "Medium"),
        "LOW" => tr(ru, "Низкая", "Low"),
        _ => tr(ru, "Недостаточно данных", "Insufficient evidence"),
    }
}

impl Manager {
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        ru: bool,
        existing: Option<&Inventory>,
        root: &Path,
        blocked: bool,
        audit: Option<&crate::driver_audit::AuditReport>,
    ) {
        self.tools.prepare(root);
        if !self.open {
            return;
        }
        if !self.completed && !self.busy() && !blocked {
            self.scan_overview(ctx, existing.cloned(), false);
        }
        if self.completed && !blocked && !self.install_running && !self.busy() && !cfg!(test) {
            if std::mem::take(&mut self.tools.auto_pending)
                && self.tools.auto_analysis
                && matches!(
                    self.analyzer_check(),
                    Some(super::analyzer::AnalyzerCheck::Ready { .. })
                )
            {
                let queue = self
                    .rows
                    .iter()
                    .enumerate()
                    .filter_map(|(i, r)| (r.local && self.queueable(i)).then_some(i))
                    .collect();
                self.analysis(ctx, queue, false, root.join("Symbols"), audit);
            } else if self.page == Page::Analyzer && !self.tools.inspected {
                self.tools.inspected = true;
                self.tools.inspect(ctx, 0);
            }
        }
        if !self.cleanup.open
            && (self.page != Page::Overview || self.result_journal)
            && ctx.input_mut(|keys| keys.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.back_from_center();
        }
        let screen = ctx.content_rect();
        let width = (screen.width() - if screen.width() > 1000. { 64. } else { 22. }).min(1580.);
        let height = (screen.height() - if screen.height() > 780. { 59. } else { 20. }).min(920.);
        use crate::ui::dialog;
        let size = dialog::fit(screen, vec2(width, height));
        let light = ctx.theme() == egui::Theme::Light;
        let frame = egui::Frame::new()
            .fill(if light {
                Color::from_rgb(245, 249, 252)
            } else {
                PANEL_FILL
            })
            .stroke(Stroke::new(1.5, s::INFO))
            .corner_radius(16);
        let modal = dialog::modal(ctx, egui::Id::new("intellibsod_manager"), size, light)
            .frame(frame)
            .backdrop_color(Color::from_black_alpha(151));
        let result = modal.show(ctx, |ui| {
            let body = dialog::surface(ui, size);
            let mut region = dialog::region(ui, "intellibsod-main", body);
            let ui = &mut region;
            ui.style_mut()
                .text_styles
                .insert(egui::TextStyle::Body, egui::FontId::proportional(15.5));
            ui.style_mut()
                .text_styles
                .insert(egui::TextStyle::Button, egui::FontId::proportional(14.5));
            let compact = size.y < 610.;
            crate::ui::paint::panel_action_style(
                ui.style_mut(),
                crate::ui::paint::ButtonKind::Secondary,
            );
            ui.spacing_mut().interact_size.y = if compact { 22. } else { 25. };
            ui.spacing_mut().button_padding = vec2(7., 3.);
            let visuals = ui.visuals_mut();
            if light {
                let strong = Color::from_rgb(21, 47, 62);
                let border = Color::from_rgb(122, 160, 183);
                visuals.override_text_color = Some(strong);
                visuals.hyperlink_color = Color::from_rgb(0, 88, 131);
                let mut styles = [
                    (
                        &mut visuals.widgets.inactive,
                        Color::from_rgb(222, 236, 244),
                    ),
                    (&mut visuals.widgets.hovered, Color::from_rgb(199, 225, 239)),
                    (&mut visuals.widgets.active, Color::from_rgb(178, 213, 231)),
                    (&mut visuals.widgets.open, Color::from_rgb(202, 228, 241)),
                ];
                for (state, fill) in &mut styles {
                    state.bg_fill = *fill;
                    state.weak_bg_fill = *fill;
                    state.fg_stroke.color = strong;
                    state.bg_stroke = Stroke::new(1., border);
                }
            }
            visuals.selection.bg_fill = if light {
                Color::from_rgb(195, 225, 238)
            } else {
                Color::from_rgb(14, 66, 86)
            };
            visuals.selection.stroke = Stroke::new(
                1.,
                if light {
                    Color::from_rgb(18, 109, 140)
                } else {
                    s::INFO
                },
            );
            let gap = if compact { 4. } else { 8. };
            ui.spacing_mut().item_spacing.y = if compact { 4. } else { 6. };
            self.heading(ui, ru);
            ui.add_space(gap);
            self.center_toolbar(ui, ru, root, blocked, audit, compact);
            ui.add_space(gap);
            let available = ui.available_rect_before_wrap();
            let footer_h = if self.batch.is_some() { 41. } else { 30. };
            let divider = available.bottom() - footer_h;
            let main = Rect::from_min_max(available.min, pos2(available.right(), divider - gap));
            let footer = Rect::from_min_max(pos2(available.left(), divider), available.max);
            let mut main = dialog::region(ui, "b6-center-body", main);
            self.center_body(&mut main, ru, root, blocked, audit, compact);
            let mut footer = dialog::region(ui, "b6-center-footer", footer);
            self.center_footer(&mut footer, ru);
        });
        self.show_cleanup(ctx, ru, root, blocked);
        if result.should_close() {
            self.open = false;
        }
        if !self.open {
            self.cancel_read();
            let focus = self.journal_target.take().map_or_else(
                || egui::Id::new("open_intellibsod_manager"),
                |id| egui::Id::new(("b6-recent", id)),
            );
            self.reveal_selection = false;
            ctx.memory_mut(|m| m.request_focus(focus));
        }
    }

    fn heading(&mut self, ui: &mut Ui, ru: bool) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("B6")
                    .color(if ui.visuals().dark_mode {
                        s::GOLD
                    } else {
                        Color::from_rgb(115, 80, 0)
                    })
                    .strong()
                    .size(15.),
            );
            ui.separator();
            let width = ui.available_width();
            ui.label(
                RichText::new(tr(
                    ru,
                    "Менеджер дампов · IntelliBSOD 3.0",
                    "Dump manager · IntelliBSOD 3.0",
                ))
                .strong()
                .size(if width < 770. { 20. } else { 27. }),
            );
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                if button(
                    ui,
                    "b6-close",
                    "×",
                    None,
                    (vec2(32., 31.), 23.),
                    true,
                    s::TOOL,
                )
                .clicked()
                {
                    if self.page != Page::Overview || self.result_journal {
                        self.back_from_center();
                    } else {
                        self.open = false;
                    }
                }
                if button(
                    ui,
                    "b6-analyzer",
                    self.analyzer_text(ru),
                    Some(Icon::Info),
                    (vec2(if width < 770. { 166. } else { 203. }, 30.), 13.),
                    true,
                    self.analyzer_surface(),
                )
                .clicked()
                {
                    self.goto_center(Page::Analyzer);
                }
            });
        });
    }

    fn choose_dump_files(&mut self, ru: bool, folder: &Path) -> Vec<usize> {
        let status = std::fs::read_dir(folder).err();
        let initial = if status.is_none() {
            folder.to_owned()
        } else {
            dump_root()
        };
        let title = if let Some(err) = status {
            if err.kind() == io::ErrorKind::PermissionDenied {
                tr(
                    ru,
                    "Нет доступа к Minidump. Выбери другой каталог",
                    "Minidump access denied. Choose another folder",
                )
            } else {
                tr(
                    ru,
                    "Каталог Minidump недоступен. Выбери другой каталог",
                    "Minidump unavailable. Choose another folder",
                )
            }
        } else {
            tr(ru, "Выбрать дампы Windows", "Choose Windows dumps")
        };
        match win_dialog::open_dumps(&initial, title) {
            Ok(paths) => {
                let mut ids = BTreeSet::new();
                for path in paths {
                    match self.import(&path) {
                        Ok(()) => {
                            if let Some(id) = self.selected_file {
                                ids.insert(id);
                            }
                        }
                        Err(error) => self.issue = Some(error),
                    }
                }
                if let Some(index) = self.selected_file.filter(|id| ids.contains(id)) {
                    self.page = Page::Overview;
                    self.selected = Some((self.rows[index].kind, self.rows[index].group_name()));
                    self.focused_incident = self
                        .incidents
                        .iter()
                        .find(|e| e.artifacts.contains(&index))
                        .map(|e| e.id.clone());
                    self.reveal_selection = true;
                }
                ids.into_iter().collect()
            }
            Err(SavePick::Cancelled) => Vec::new(),
            Err(_) => {
                self.issue = Some(
                    tr(
                        ru,
                        "Не удалось открыть выбор файлов.",
                        "Could not open the file picker.",
                    )
                    .into(),
                );
                Vec::new()
            }
        }
    }

    fn queue_status(&mut self, ui: &mut Ui, ru: bool) {
        let Some(batch) = &self.batch else { return };
        ui.horizontal(|ui| {
            let name = batch
                .current
                .and_then(|i| self.rows.get(i))
                .map_or("—", |row| row.dump.name.as_str());
            let phase = batch
                .stage
                .map_or(tr(ru, "Подготовка", "Preparing"), |s| s.text(ru));
            let line = format!(
                "{}/{} · {phase} · {name} · {} s",
                (batch.done + 1).min(batch.total),
                batch.total,
                batch.started.elapsed().as_secs()
            );
            ui.add_sized(
                vec2((ui.available_width() - 144.).max(1.), 25.),
                egui::Label::new(&line).truncate(),
            )
            .on_hover_text(&line);
            if button(
                ui,
                "cancel",
                tr(ru, "Остановить", "Stop"),
                Some(Icon::Stop),
                (vec2(135., 26.), 14.),
                !batch.cancel.load(Ordering::Relaxed),
                s::RED,
            )
            .clicked()
            {
                self.cancel_read();
            }
        });
        let (rect, _) =
            ui.allocate_exact_size(vec2(ui.available_width(), 4.), egui::Sense::hover());
        spectrum::paint(
            ui,
            rect,
            Some(batch.done as f32 / batch.total.max(1) as f32),
            s::CYAN,
        );
        ui.ctx().request_repaint_after(Duration::from_millis(200));
    }

    fn period_controls(&mut self, ui: &mut Ui, ru: bool) {
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .desired_width(165.)
                    .hint_text(tr(ru, "Имя или тип", "Name or type")),
            );
            egui::ComboBox::from_id_salt("intellibsod-date-range")
                .selected_text(period_label(self.period, ru))
                .show_ui(ui, |ui| {
                    for p in [0, 7, 14, 30, 90, 1] {
                        ui.selectable_value(&mut self.period, p, period_label(p, ru));
                    }
                });
            if self.period == 1 {
                ui.add(
                    egui::TextEdit::singleline(&mut self.range_start)
                        .desired_width(108.)
                        .hint_text("YYYY-MM-DD"),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.range_end)
                        .desired_width(108.)
                        .hint_text("YYYY-MM-DD"),
                );
                if self.period_limits().is_none() {
                    ui.colored_label(
                        s::GOLD,
                        tr(
                            ru,
                            "Укажи начальную и конечную даты.",
                            "Enter start and end dates.",
                        ),
                    );
                }
            }
        });
    }

    pub(super) fn period_limits(&self) -> Option<(i64, i64)> {
        self.period_at(time::unix(&self.apps.observed_to))
    }

    pub(super) fn period_at(&self, anchor: Option<i64>) -> Option<(i64, i64)> {
        match self.period {
            0 => Some((i64::MIN, i64::MAX)),
            2 => self
                .checkpoints
                .get(self.checkpoint)
                .and_then(|m| time::unix(&m.when))
                .map(|at| (at, i64::MAX)),
            1 => {
                let start = time::unix(&format!("{}T00:00:00", self.range_start.trim()))?;
                let end = time::unix(&format!("{}T23:59:59", self.range_end.trim()))?;
                (start <= end).then_some((start, end))
            }
            days => {
                let now = anchor.or_else(|| {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .ok()
                        .map(|elapsed| elapsed.as_secs() as i64)
                })?;
                Some((now - i64::from(days) * 86400, now))
            }
        }
    }

    pub(super) fn in_period(&self, date: Option<i64>) -> bool {
        self.period == 0
            || date
                .zip(self.period_limits())
                .is_some_and(|(date, (from, to))| (from..=to).contains(&date))
    }

    fn group_rows(&self, group: &timeline::IncidentGroup) -> Vec<usize> {
        group
            .artifacts
            .iter()
            .copied()
            .filter(|index| {
                let row = &self.rows[*index];
                self.in_period(
                    self.facts
                        .get(index)
                        .and_then(Facts::primary_time)
                        .or_else(|| time::unix(&row.dump.modified)),
                )
            })
            .collect()
    }

    fn evidence_drilldown(
        &mut self,
        ui: &mut Ui,
        ru: bool,
        group: &timeline::IncidentGroup,
        root: &Path,
        blocked: bool,
        audit: Option<&crate::driver_audit::AuditReport>,
    ) {
        ui.collapsing(
            tr(ru, "Каталоги дампов приложений", "Application dump folders"),
            |ui| {
                ui.label(format!(
                    "{} · {}",
                    tr(ru, "Снимок получен", "Snapshot read"),
                    time::shown(&self.apps.observed_to, ru)
                ));
                for check in &self.apps.source_folders {
                    let state = match check.state {
                        "COLLECTED" => tr(ru, "Проверено", "Read"),
                        "EMPTY" => tr(ru, "Пусто", "Empty"),
                        "ABSENT" => tr(ru, "Отсутствует", "Absent"),
                        "ACCESS_DENIED" => tr(ru, "Нет доступа", "Access denied"),
                        "PARTIAL" => tr(ru, "Частично", "Partial"),
                        _ => tr(ru, "Ошибка", "Error"),
                    };
                    ui.label(format!(
                        "{} · {} · {}",
                        check.path.display(),
                        state,
                        check.count.map_or_else(|| "—".into(), |n| n.to_string())
                    ))
                    .on_hover_text(&check.error);
                }
            },
        );
        if let Some(DebuggerStatus::Installed { cdb }) = &self.debugger {
            ui.label(cdb);
        }
        for &j in &group.incidents {
            let e = &self.incidents[j];
            if !self.in_period(e.epoch()) {
                continue;
            }
            ui.strong(format!("{} · {}", e.kind.description(ru), e.id));
            ui.label(e.association);
            for proof in &e.evidence {
                ui.label(format!(
                    "{} · {} · {} · Event ID {} · Record ID {} · Report ID {}",
                    proof
                        .time
                        .as_ref()
                        .map_or_else(|| "—".into(), |t| time::shown(&t.raw, ru)),
                    proof.computer,
                    proof.channel,
                    proof.event_id.map_or_else(|| "—".into(), |v| v.to_string()),
                    proof
                        .record_id
                        .map_or_else(|| "—".into(), |v| v.to_string()),
                    if proof.report_id.is_empty() {
                        "—"
                    } else {
                        proof.report_id.as_str()
                    }
                ));
                if !proof.message.is_empty() {
                    ui.collapsing(
                        tr(ru, "Исходное сообщение", "Original message"),
                        |ui| {
                            ui.label(&proof.message);
                        },
                    );
                }
                ui.label(format!(
                    "{} · {:?} · {}",
                    proof.source, proof.event_id, proof.description
                ));
                if let Some(cper) = &proof.cper {
                    for section in &cper.sections {
                        ui.label(format!(
                            "CPER {} · {} · {:?}",
                            section.kind, section.severity, section.values
                        ));
                    }
                }
            }
        }
        let rows = self.group_rows(group);
        let picked = self.selected_file.filter(|index| rows.contains(index));
        let can_select_pair = !self.busy();
        for id in rows {
            let row = self.rows[id].clone();
            let facts = self.facts.get(&id).cloned();
            let time = facts
                .as_ref()
                .and_then(|f| f.date.as_deref())
                .unwrap_or(&row.dump.modified);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .selectable_label(picked == Some(id), &row.dump.name)
                    .on_hover_text(&row.dump.path)
                    .clicked()
                {
                    if ui.input(|i| i.modifiers.ctrl)
                        && can_select_pair
                        && let Some(first) = self.selected_file.filter(|first| *first != id)
                    {
                        self.checked = [first, id].into_iter().collect();
                        self.comparison = vec![first, id];
                        self.comparison_snapshot = vec![first, id];
                        self.goto_center(Page::Compare);
                    }
                    self.selected_file = Some(id);
                    self.raw_text = None;
                }
                ui.label(time::shown(time, ru));
                ui.label(if row.local {
                    tr(ru, "Этот ПК", "This PC")
                } else {
                    tr(ru, "Импорт", "Imported")
                });
                ui.label(crate::space_analysis::bytes(row.dump.size, ru));
                if let Some(facts) = &facts {
                    ui.weak(if facts.cache_hit {
                        tr(ru, "Повтор из кэша", "Cached analysis")
                    } else {
                        status(facts.status, ru)
                    });
                }
                if ui
                    .selectable_label(
                        self.checked.contains(&id),
                        tr(ru, "Сравнить файл", "Compare file"),
                    )
                    .clicked()
                    && !self.checked.insert(id)
                {
                    self.checked.remove(&id);
                }
            });
        }
        if let Some(i) = picked {
            ui.separator();
            ui.label(&self.rows[i].dump.path);
            egui::ComboBox::from_id_salt(("service-group", i))
                .selected_text(self.rows[i].group.label(ru))
                .show_ui(ui, |ui| {
                    for group in [
                        Group::Unassigned,
                        Group::BeforeService,
                        Group::AfterService,
                        Group::AfterDriverUpdate,
                        Group::AfterWindowsUpdate,
                    ] {
                        ui.selectable_value(&mut self.rows[i].group, group, group.label(ru));
                    }
                });
            let value = self.facts.get(&i).cloned();
            if let Some(f) = &value {
                ui.label(status(f.status, ru));
                for stamp in &f.clocks {
                    ui.label(format!(
                        "{} · {} · {} · {}",
                        stamp.source,
                        time::shown(&stamp.raw, ru),
                        stamp
                            .zone
                            .as_deref()
                            .unwrap_or(tr(ru, "зона неизвестна", "unknown zone")),
                        stamp.raw
                    ));
                }
                if let Ok(details) = serde_json::to_string_pretty(f) {
                    ui.collapsing(
                        tr(ru, "Структурированные поля", "Structured fields"),
                        |ui| {
                            ui.code(&details);
                        },
                    );
                }
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !self.busy() && !blocked,
                        egui::Button::new(tr(ru, "Повторный анализ", "Analyze again")),
                    )
                    .clicked()
                {
                    self.analysis(ui.ctx(), vec![i], true, root.join("Symbols"), audit);
                }
                if ui
                    .button(tr(ru, "Открыть расположение", "Open location"))
                    .clicked()
                    && !cfg!(test)
                    && !self.rows[i].dump.path.is_empty()
                    && let Err(error) =
                        crate::engine::reveal_in_explorer(Path::new(&self.rows[i].dump.path))
                {
                    self.issue = Some(error.to_string());
                }
                if ui
                    .button(tr(ru, "Копировать сведения", "Copy details"))
                    .clicked()
                {
                    let value = value
                        .as_ref()
                        .and_then(|f| serde_json::to_string_pretty(f).ok());
                    ui.ctx()
                        .copy_text(value.unwrap_or_else(|| self.rows[i].dump.name.clone()));
                }
                if ui
                    .add_enabled(
                        value.as_ref().is_some_and(|f| f.raw_log.is_some()),
                        egui::Button::new(tr(ru, "Вывод CDB", "CDB transcript")),
                    )
                    .clicked()
                    && let Some(log) = value.as_ref().and_then(|f| f.raw_log.as_deref())
                {
                    match cache::raw_text(log) {
                        Ok(text) => self.raw_text = Some(text),
                        Err(error) => self.issue = Some(error.to_string()),
                    }
                }
            });
        }
    }

    fn repair(&mut self, ui: &mut Ui, ru: bool) {
        section(
            ui,
            tr(
                ru,
                "Отметки ремонта · До / После",
                "Repair markers · Before / After",
            ),
        );
        if self.repair_date.is_empty() {
            let t = crate::ui::sysinfo::local_time();
            self.repair_date = format!("{:04}-{:02}-{:02}T{}", t.year, t.month, t.day, t.hms());
        }
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.repair_date)
                    .desired_width(182.)
                    .hint_text("YYYY-MM-DDTHH:MM:SS"),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.repair_note)
                    .desired_width(230.)
                    .hint_text(tr(ru, "Что сделано", "Work performed")),
            );
            if button(
                ui,
                "save-repair",
                tr(ru, "Сохранить отметку", "Save marker"),
                Some(Icon::Save),
                (vec2(154., 34.), 14.),
                !self.repair_note.trim().is_empty() && time::unix(&self.repair_date).is_some(),
                s::BLUE,
            )
            .clicked()
            {
                match checkpoints::add(&self.repair_date, &self.repair_note) {
                    Ok(marker) => {
                        self.checkpoints.insert(0, marker);
                        self.checkpoint = 0;
                        self.repair_note.clear();
                    }
                    Err(error) => self.issue = Some(error.to_string()),
                }
            }
        });
        egui::ComboBox::from_id_salt("intellibsod-marker")
            .selected_text(
                self.checkpoints
                    .get(self.checkpoint)
                    .map(|c| time::shown(&c.when, ru))
                    .unwrap_or_else(|| tr(ru, "Выбрать отметку", "Choose marker").into()),
            )
            .show_ui(ui, |ui| {
                for (i, c) in self.checkpoints.iter().enumerate() {
                    ui.selectable_value(
                        &mut self.checkpoint,
                        i,
                        format!("{} · {}", time::shown(&c.when, ru), c.description),
                    );
                }
            });
        if let Some(marker) = self.checkpoints.get(self.checkpoint) {
            let view = checkpoints::compare(marker, &self.incidents, &self.apps);
            ui.label(format!(
                "{} → {} → {}",
                epoch_label(view.before_start, ru),
                time::shown(&marker.when, ru),
                epoch_label(view.after_end, ru)
            ));
            if let (Some(before), Some(after)) = (&view.before, &view.after) {
                ui.label(format!(
                    "{} {:.1}",
                    tr(ru, "Суток в каждом интервале", "Days per interval"),
                    view.seconds_each as f64 / 86400.
                ));
                for kind in [
                    Kind::Kernel,
                    Kind::HardwareError,
                    Kind::LiveKernel,
                    Kind::UnexpectedShutdown,
                    Kind::ApplicationCrash,
                    Kind::ApplicationHang,
                ] {
                    ui.label(format!(
                        "{} · {} → {}",
                        kind.description(ru),
                        before
                            .get(&kind)
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "—".into()),
                        after
                            .get(&kind)
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "—".into())
                    ));
                }
                ui.label(format!(
                    "{} · {}",
                    tr(ru, "Повторившиеся сигнатуры", "Recurring signatures"),
                    view.signatures_returned
                ));
            } else {
                ui.colored_label(
                    s::GOLD,
                    tr(
                        ru,
                        "Сопоставимый интервал не подтверждён. Результат неизвестен.",
                        "Comparable coverage is unconfirmed. Outcome unknown.",
                    ),
                );
            }
        }
    }

    fn reports(&mut self, ui: &mut Ui, ru: bool, _root: &Path) {
        section(ui, tr(ru, "Отчёты IntelliBSOD", "IntelliBSOD reports"));
        ui.horizontal_wrapped(|ui| {
            if button(
                ui,
                "include",
                tr(ru, "Включить в A6", "Include in A6"),
                Some(Icon::Report),
                (vec2(151., 36.), 14.),
                self.completed && !self.busy(),
                s::BLUE,
            )
            .clicked()
            {
                self.export = Some(self.report());
            }
            if button(
                ui,
                "write-reports",
                tr(ru, "Сохранить…", "Save reports…"),
                Some(Icon::Save),
                (vec2(149., 36.), 14.),
                self.completed && !self.busy(),
                GOLD,
            )
            .clicked()
                && let SavePick::Path(dir) =
                    win_dialog::open_folder(tr(ru, "Каталог отчёта", "Report folder"))
            {
                match write_report_set(&dir, &self.report()) {
                    Ok(output) => {
                        self.last_report_dir = Some(output);
                        self.issue = None;
                    }
                    Err(error) => self.issue = Some(error),
                }
            }
            if button(
                ui,
                "open-reports",
                tr(ru, "Открыть папку", "Open folder"),
                Some(Icon::Folder),
                (vec2(151., 36.), 14.),
                self.last_report_dir.is_some(),
                s::TOOL,
            )
            .clicked()
                && let Some(dir) = &self.last_report_dir
                && !cfg!(test)
                && let Err(error) = crate::engine::open_report(dir)
            {
                self.issue = Some(error.to_string());
            }
        });
        let mut network = self.online_symbols;
        if ui
            .checkbox(
                &mut network,
                tr(
                    ru,
                    "Загружать символы Microsoft по сети",
                    "Fetch Microsoft symbols online",
                ),
            )
            .changed()
        {
            match cache::save_network_preference(network) {
                Ok(()) => self.online_symbols = network,
                Err(error) => self.issue = Some(error.to_string()),
            }
        }
        if ui
            .button(tr(ru, "Открыть журнал анализа", "Open analysis journal"))
            .clicked()
        {
            self.page = Page::Overview;
            self.back_stack.clear();
            self.result_journal = true;
        }
    }

    fn journal_view(&mut self, ui: &mut Ui, ru: bool, root: &Path) {
        if self.journal.is_empty() {
            ui.label(tr(ru, "Журнал пока пуст.", "No analysis runs yet."));
        }
        for entry in self.journal.iter().rev() {
            let message = format!(
                "{} · {} · {}",
                time::shown(&entry.when, ru),
                entry.file,
                status(entry.status, ru)
            );
            let message = entry.seconds.map_or(message.clone(), |seconds| {
                format!("{message} · {seconds} s")
            });
            let response = ui.label(message);
            if let Some(detail) = &entry.detail {
                response.on_hover_text(detail);
            }
        }
        if let Some(raw) = &self.raw_text {
            egui::CollapsingHeader::new(tr(ru, "Полный вывод отладчика", "Full debugger output"))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.raw_query)
                                .desired_width(170.)
                                .hint_text(tr(ru, "Поиск в журнале", "Search transcript")),
                        );
                        if ui.button(tr(ru, "Копировать", "Copy")).clicked() {
                            ui.ctx().copy_text(raw.clone());
                        }
                        if ui
                            .button(tr(ru, "Сохранить локально…", "Save locally…"))
                            .clicked()
                            && let SavePick::Path(path) = win_dialog::save_as(
                                root,
                                "IntelliBSOD-CDB.txt",
                                tr(ru, "Сохранить вывод CDB", "Save CDB transcript"),
                            )
                        {
                            use std::io::Write;
                            match OpenOptions::new()
                                .create_new(true)
                                .write(true)
                                .open(path)
                                .and_then(|mut file| file.write_all(raw.as_bytes()))
                            {
                                Ok(()) => {}
                                Err(error) => self.issue = Some(error.to_string()),
                            }
                        }
                    });
                    let query = self.raw_query.to_lowercase();
                    let lines: Vec<_> = raw
                        .lines()
                        .filter(|l| query.is_empty() || l.to_lowercase().contains(&query))
                        .collect();
                    egui::ScrollArea::both()
                        .max_height(190.)
                        .id_salt("raw-cdb-scroll")
                        .show_rows(ui, 17., lines.len(), |ui, range| {
                            for line in &lines[range] {
                                ui.monospace(*line);
                            }
                        });
                });
        }
    }
}

fn panel(ui: &mut Ui, rect: Rect, id: &str, content: impl FnOnce(&mut Ui)) {
    let surface = if ui.visuals().dark_mode {
        s::CARD
    } else {
        Surface {
            top: Color::from_rgb(251, 253, 255),
            bottom: Color::from_rgb(233, 242, 248),
            border: Color::from_rgb(129, 164, 188),
        }
    };
    s::surface(ui.painter(), rect, 11, surface);
    let inner = rect.shrink(11.);
    ui.scope_builder(egui::UiBuilder::new().id_salt(id).max_rect(inner), |ui| {
        ui.set_clip_rect(ui.clip_rect().intersect(inner));
        ui.set_max_size(inner.size());
        content(ui);
    });
}

fn epoch_label(when: Option<i64>, ru: bool) -> String {
    when.map_or_else(
        || "—".into(),
        |unix| time::shown(&format!("unix:{unix}"), ru),
    )
}

fn dump_root() -> std::path::PathBuf {
    std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_default()
}

fn period_label(n: u16, ru: bool) -> String {
    match n {
        0 => tr(ru, "Весь период", "All available").into(),
        1 => tr(ru, "Диапазон", "Date range").into(),
        _ => format!("{n} {}", tr(ru, "дней", "days")),
    }
}

fn write_report_set(dir: &Path, files: &[EvidenceFile]) -> Result<PathBuf, String> {
    use std::io::Write;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis();
    let root = dir.join(format!("WinDiag-BSOD-{stamp}"));
    fs::create_dir(&root).map_err(|e| e.to_string())?;
    for file in files {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(root.join(&file.name))
            .and_then(|mut out| out.write_all(&file.bytes))
            .map_err(|e| e.to_string())?;
    }
    Ok(root)
}
