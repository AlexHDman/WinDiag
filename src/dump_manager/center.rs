use super::*;
use egui::{CornerRadius, Sense, StrokeKind};

const CATEGORIES: [(&str, &str, Color); 7] = [
    ("BSOD", "BSOD", Color::from_rgb(251, 95, 114)),
    ("Питание", "Power", Color::from_rgb(250, 152, 76)),
    ("Зависания", "Hangs", Color::from_rgb(243, 198, 58)),
    (
        "Ядро и оборудование",
        "Kernel and hardware",
        Color::from_rgb(100, 179, 250),
    ),
    (
        "Сбои приложений",
        "App crashes",
        Color::from_rgb(42, 211, 193),
    ),
    ("Ремонт", "Repair", Color::from_rgb(181, 130, 255)),
    (
        "Не определено",
        "Unclassified",
        Color::from_rgb(153, 166, 181),
    ),
];

const LIGHT_LEGEND: [Color; 7] = [
    Color::from_rgb(154, 42, 62),
    Color::from_rgb(133, 56, 13),
    Color::from_rgb(111, 81, 7),
    Color::from_rgb(16, 80, 135),
    Color::from_rgb(1, 101, 92),
    Color::from_rgb(105, 54, 146),
    Color::from_rgb(65, 82, 99),
];

fn category(kind: Kind) -> usize {
    match kind {
        Kind::Kernel => 0,
        Kind::UnexpectedShutdown => 1,
        Kind::SystemHang | Kind::ApplicationHang => 2,
        Kind::LiveKernel | Kind::HardwareError | Kind::HardwareContext => 3,
        Kind::ApplicationCrash => 4,
        Kind::Unidentified => 6,
    }
}

fn shown_date(e: &timeline::CrashIncident, ru: bool) -> String {
    e.occurred.as_ref().or(e.observed.as_ref()).map_or_else(
        || epoch_label(None, ru),
        |stamp| time::shown(&stamp.raw, ru),
    )
}

fn event_title(e: &timeline::CrashIncident, ru: bool) -> &str {
    if e.group.eq_ignore_ascii_case("startmenuexperiencehost.exe") {
        tr(ru, "Меню «Пуск» Windows", "Windows Start menu")
    } else if e.group.is_empty() {
        e.kind.description(ru)
    } else {
        &e.group
    }
}

impl Manager {
    pub(in crate::dump_manager) fn goto_center(&mut self, page: Page) {
        if self.page != page {
            self.back_stack.push(self.page);
            self.page = page;
        }
    }

    pub(in crate::dump_manager) fn back_from_center(&mut self) {
        if self.page != Page::Overview {
            self.page = self.back_stack.pop().unwrap_or(Page::Overview);
            if self.page == Page::Overview {
                self.back_stack.clear();
            }
        } else {
            self.result_journal = false;
        }
    }

    fn event_index(&self) -> Option<usize> {
        let key = self.focused_incident.as_deref()?;
        self.incidents.iter().position(|e| e.id == key)
    }

    pub(in crate::dump_manager) fn select_center_event(
        &mut self,
        index: usize,
        ctrl: bool,
        scroll: bool,
    ) {
        let Some(e) = self.incidents.get(index) else {
            return;
        };
        if ctrl {
            if self.comparison_events.is_empty()
                && let Some(prior) = &self.focused_incident
                && *prior != e.id
            {
                self.comparison_events.insert(prior.clone());
            }
            if !self.comparison_events.insert(e.id.clone()) {
                self.comparison_events.remove(&e.id);
            }
        }
        self.focused_incident = Some(e.id.clone());
        self.selected = Some((e.kind, e.group.clone()));
        self.selected_file = (e.artifacts.len() == 1).then(|| e.artifacts[0]);
        self.raw_text = None;
        self.reveal_selection |= scroll;
    }

    fn visible_center(&self, ru: bool) -> Vec<usize> {
        let query = self.query.trim().to_lowercase();
        let repeated: BTreeMap<_, _> = if self.repeats_only {
            self.groups
                .iter()
                .map(|g| ((g.kind, g.name.as_str()), g.incidents.len()))
                .collect()
        } else {
            BTreeMap::new()
        };
        let mut ids: Vec<_> = self
            .incidents
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                let shown = self.category_hidden & (1 << category(e.kind)) == 0
                    && self.in_period(e.epoch())
                    && match self.file_filter {
                        1 => !e.artifacts.is_empty(),
                        2 => e.artifacts.is_empty(),
                        _ => true,
                    }
                    && (!self.repeats_only
                        || repeated
                            .get(&(e.kind, e.group.as_str()))
                            .copied()
                            .unwrap_or(0)
                            > 1)
                    && (query.is_empty()
                        || [event_title(e, ru), &e.group, e.kind.description(ru), &e.id]
                            .iter()
                            .any(|value| value.to_lowercase().contains(&query))
                        || e.evidence.iter().any(|proof| {
                            [
                                proof.description.as_str(),
                                proof.source.as_str(),
                                proof.channel.as_str(),
                            ]
                            .iter()
                            .any(|value| value.to_lowercase().contains(&query))
                                || proof.event_id.is_some_and(|id| id.to_string() == query)
                        })
                        || e.artifacts.iter().any(|i| {
                            self.rows
                                .get(*i)
                                .is_some_and(|r| r.dump.name.to_lowercase().contains(&query))
                        }));
                shown.then_some(i)
            })
            .collect();
        ids.sort_by_key(|&i| self.incidents[i].epoch());
        if !self.sort_oldest {
            ids.reverse();
        }
        ids
    }

    fn scope_files(&self) -> Vec<usize> {
        let files: Vec<_> = match self.analysis_scope {
            1 => self.selected_file.into_iter().collect(),
            2 => self
                .selected
                .as_ref()
                .and_then(|(kind, name)| {
                    self.groups
                        .iter()
                        .find(|g| g.kind == *kind && g.name.eq_ignore_ascii_case(name))
                })
                .map_or_else(Vec::new, |g| self.group_rows(g)),
            _ => (0..self.rows.len()).collect(),
        };
        files.into_iter().filter(|&i| self.queueable(i)).collect()
    }

    pub(super) fn analyzer_text(&self, ru: bool) -> &'static str {
        if self.install_running {
            return tr(ru, "Установка / проверка", "Installing / verifying");
        }
        if self.installer_failed && !self.debugger.as_ref().is_some_and(DebuggerStatus::usable) {
            return tr(ru, "Ошибка установки", "Installation error");
        }
        match self.analyzer_check() {
            Some(analyzer::AnalyzerCheck::Ready { .. }) => {
                tr(ru, "Анализатор готов", "Analyzer ready")
            }
            Some(analyzer::AnalyzerCheck::Damaged { .. }) => {
                tr(ru, "Восстановить анализатор", "Restore analyzer")
            }
            Some(analyzer::AnalyzerCheck::Missing) => {
                tr(ru, "Установить анализатор", "Install analyzer")
            }
            Some(analyzer::AnalyzerCheck::Unavailable(_)) => {
                tr(ru, "Проверить доступ", "Check access")
            }
            None if self.debugger.as_ref().is_some_and(DebuggerStatus::usable) => {
                tr(ru, "CDB обнаружен", "CDB detected")
            }
            None if self.busy() => tr(ru, "Проверяется", "Checking"),
            None => tr(ru, "Установить анализатор", "Install analyzer"),
        }
    }

    pub(super) fn analyzer_surface(&self) -> Surface {
        if self.install_running {
            return s::BLUE;
        }
        if self.installer_failed && !self.debugger.as_ref().is_some_and(DebuggerStatus::usable) {
            return s::RED;
        }
        match self.analyzer_check() {
            Some(analyzer::AnalyzerCheck::Ready { .. }) => TEAL,
            Some(
                analyzer::AnalyzerCheck::Damaged { .. } | analyzer::AnalyzerCheck::Unavailable(_),
            ) => GOLD,
            Some(analyzer::AnalyzerCheck::Missing) => s::RED,
            None => s::TOOL,
        }
    }

    pub(super) fn center_toolbar(
        &mut self,
        ui: &mut Ui,
        ru: bool,
        root: &Path,
        blocked: bool,
        audit: Option<&crate::driver_audit::AuditReport>,
        compact: bool,
    ) {
        let ids = self.scope_files();
        let idle = !self.busy() && !blocked && !self.install_running;
        let ready = self.debugger.as_ref().is_some_and(DebuggerStatus::usable);
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 2. * ui.spacing().item_spacing.x) / 3.;
            let size = vec2(width, if compact { 33. } else { 44. });
            let text_size = if compact { 14. } else { 17. };
            let command = format!(
                "{} · {}",
                tr(ru, "Углублённый анализ", "In-depth analysis"),
                ids.len()
            );
            if button(
                ui,
                ("primary", 0),
                &command,
                Some(Icon::Pulse),
                (size, text_size),
                idle && ready && !ids.is_empty(),
                s::VIOLET,
            )
            .on_hover_text(tr(
                ru,
                "Область и число файлов указаны под кнопкой.",
                "Scope and file count are shown below.",
            ))
            .clicked()
            {
                self.page = Page::Overview;
                self.back_stack.clear();
                let force = std::mem::take(&mut self.force_analysis);
                self.analysis(ui.ctx(), ids, force, root.join("Symbols"), audit);
            }
            if button(
                ui,
                ("primary", 1),
                tr(ru, "Открыть дамп", "Open dump"),
                Some(Icon::Folder),
                (size, text_size),
                idle,
                s::BLUE,
            )
            .clicked()
            {
                let imported = self.choose_dump_files(ru, &dump_root().join("Minidump"));
                if !imported.is_empty() {
                    self.analysis_scope = if imported.len() == 1 { 1 } else { 0 };
                    // Without CDB, the same worker can still validate headers and extract bounded facts.
                    self.analysis(ui.ctx(), imported, false, root.join("Symbols"), audit);
                }
            }
            if button(
                ui,
                ("primary", 2),
                tr(ru, "Отчёт", "Report"),
                Some(Icon::Report),
                (size, text_size),
                true,
                GOLD,
            )
            .clicked()
            {
                if self.page == Page::Reports {
                    self.back_from_center();
                } else {
                    self.goto_center(Page::Reports);
                }
            }
        });
    }

    fn controls(&mut self, ui: &mut Ui, ru: bool, blocked: bool) {
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("b6-scope")
                .selected_text(scope_label(self.analysis_scope, ru))
                .show_ui(ui, |ui| {
                    for id in 0..=2 {
                        ui.selectable_value(&mut self.analysis_scope, id, scope_label(id, ru));
                    }
                });
            ui.checkbox(
                &mut self.force_analysis,
                tr(ru, "Повторить без кэша", "Bypass cache"),
            );
            egui::ComboBox::from_id_salt("b6-file-filter")
                .selected_text(file_label(self.file_filter, ru))
                .show_ui(ui, |ui| {
                    for id in 0..=2 {
                        ui.selectable_value(&mut self.file_filter, id, file_label(id, ru));
                    }
                });
            ui.checkbox(&mut self.repeats_only, tr(ru, "Повторяющиеся", "Recurring"));
            if button(
                ui,
                "refresh",
                tr(ru, "Обновить", "Refresh"),
                Some(Icon::Refresh),
                (vec2(112., 26.), 13.),
                !self.busy() && !blocked && !self.install_running,
                s::TOOL,
            )
            .clicked()
            {
                self.scan_overview(ui.ctx(), None, true);
            }
            ui.menu_button(tr(ru, "Действия", "Actions"), |ui| {
                if ui
                    .button(tr(ru, "До / После ремонта", "Before / after repair"))
                    .clicked()
                {
                    self.goto_center(Page::Repair);
                    ui.close();
                }
                if ui
                    .add_enabled(
                        !blocked && !self.busy(),
                        egui::Button::new(tr(ru, "Очистить старые дампы…", "Clean old dumps…")),
                    )
                    .clicked()
                {
                    self.open_cleanup();
                    ui.close();
                }
                if ui
                    .button(tr(ru, "Сравнить файлы", "Compare dump files"))
                    .clicked()
                {
                    self.comparison_snapshot.clear();
                    self.goto_center(Page::Compare);
                    ui.close();
                }
            });
        });
        self.period_controls(ui, ru);
    }

    pub(super) fn center_body(
        &mut self,
        ui: &mut Ui,
        ru: bool,
        root: &Path,
        blocked: bool,
        audit: Option<&crate::driver_audit::AuditReport>,
        compact: bool,
    ) {
        if !matches!(self.page, Page::Overview | Page::Summary) {
            ui.horizontal(|ui| {
                if button(
                    ui,
                    "b6-back",
                    tr(ru, "Назад", "Back"),
                    None,
                    (vec2(100., 29.), 14.),
                    true,
                    s::TOOL,
                )
                .clicked()
                {
                    self.back_from_center();
                }
                ui.weak(tr(ru, "IntelliBSOD 3.0", "IntelliBSOD 3.0"));
            });
            let height = ui.available_height();
            egui::ScrollArea::vertical()
                .max_height(height)
                .auto_shrink([false, false])
                .id_salt(("b6-center-detail", self.page as u8))
                .show(ui, |ui| match self.page {
                    Page::Compare => self.center_comparison(ui, ru, root, blocked, audit),
                    Page::Reports => self.center_report(ui, ru, root),
                    Page::Details => self.center_sources(ui, ru, root, blocked, audit),
                    Page::Repair => self.repair(ui, ru),
                    Page::Analyzer => self.center_analyzer(ui, ru, root, blocked),
                    _ => {}
                });
            return;
        }
        self.controls(ui, ru, blocked);
        let ids = self.visible_center(ru);
        if !ui.ctx().egui_wants_keyboard_input() && !self.cleanup.open && !ids.is_empty() {
            let action = ui.input_mut(|keys| {
                let next = keys.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown);
                let previous = keys.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp);
                let details = keys.consume_key(egui::Modifiers::NONE, egui::Key::Enter);
                (next, previous, details)
            });
            if action.0 || action.1 {
                let pos = self
                    .event_index()
                    .and_then(|id| ids.iter().position(|&i| i == id));
                let position = pos.map_or(0, |n| {
                    if action.0 {
                        (n + 1).min(ids.len() - 1)
                    } else {
                        n.saturating_sub(1)
                    }
                });
                self.select_center_event(ids[position], false, true);
            }
            if action.2 && self.event_index().is_some() {
                self.goto_center(Page::Details);
            }
        }
        self.counters_line(ui, ru, &ids);
        self.center_plot(ui, ru, &ids, compact);
        let (rect, _) = ui.allocate_exact_size(ui.available_size(), Sense::hover());
        let spacing = 8.;
        let (left, right) = if rect.width() >= 696. {
            let width = rect.width() * 0.45 - spacing / 2.;
            (
                Rect::from_min_max(rect.min, pos2(rect.left() + width, rect.bottom())),
                Rect::from_min_max(pos2(rect.left() + width + spacing, rect.top()), rect.max),
            )
        } else {
            let h = (rect.height() - spacing).max(0.) * 0.43;
            (
                Rect::from_min_max(rect.min, pos2(rect.right(), rect.top() + h)),
                Rect::from_min_max(pos2(rect.left(), rect.top() + h + spacing), rect.max),
            )
        };
        panel(ui, left, "b6-conclusion", |ui| {
            self.center_conclusion(ui, ru, &ids)
        });
        panel(ui, right, "b6-chronological", |ui| {
            self.center_history(ui, ru, root, &ids)
        });
    }

    fn counters_line(&self, ui: &mut Ui, ru: bool, ids: &[usize]) {
        let count = self.counters();
        let number = |n: Option<usize>| n.map_or("—".to_owned(), |v| v.to_string());
        let kernel = ids
            .iter()
            .filter(|&&i| {
                matches!(
                    self.incidents[i].kind,
                    Kind::LiveKernel | Kind::HardwareError | Kind::HardwareContext
                )
            })
            .count();
        let caption = format!(
            "{} {}  ·  BSOD {}  ·  {} {}  ·  {} {}  ·  {} {}  ·  {} {}",
            tr(ru, "Дампы", "Dumps"),
            number(count.dump_files),
            number(count.confirmed_bsods),
            tr(ru, "Выключения", "Shutdowns"),
            number(count.unexpected_shutdowns),
            tr(ru, "Сбои", "Crashes"),
            number(count.application_crashes),
            tr(ru, "Зависания", "Hangs"),
            number(count.application_hangs),
            tr(ru, "Ядро/оборудование", "Kernel/hardware"),
            if self.completed {
                kernel.to_string()
            } else {
                "—".into()
            }
        );
        ui.add(egui::Label::new(RichText::new(&caption).strong()).truncate())
            .on_hover_text(format!(
                "{caption}\n{} → {}",
                time::shown(&count.observed_from, ru),
                time::shown(&count.observed_to, ru),
            ));
    }

    fn center_plot(&mut self, ui: &mut Ui, ru: bool, ids: &[usize], compact: bool) {
        let (outer, _) = ui.allocate_exact_size(
            vec2(ui.available_width(), if compact { 43. } else { 64. }),
            Sense::hover(),
        );
        let line = outer.shrink2(vec2(11., 7.));
        let picked = self.period_limits();
        let stamps = ids
            .iter()
            .filter_map(|&i| self.incidents[i].epoch())
            .chain(self.checkpoints.iter().filter_map(|m| time::unix(&m.when)))
            .filter(|&epoch| picked.is_none_or(|(from, to)| (from..=to).contains(&epoch)));
        let bounds = center_plot_bounds(picked, stamps);
        ui.painter().hline(
            line.x_range(),
            line.center().y,
            Stroke::new(1., s::CARD.border),
        );
        if let Some((start, end)) = bounds {
            let project = |t: i64| {
                let p = if end <= start {
                    0.5
                } else {
                    (((t as f64 - start as f64) / (end as f64 - start as f64)).clamp(0., 1.)) as f32
                };
                egui::lerp(line.left()..=line.right(), p)
            };
            let slots = (line.width() / 23.).round().max(1.) as i32;
            if self.category_hidden & (1 << 5) == 0 {
                let checkpoints: Vec<_> = self
                    .checkpoints
                    .iter()
                    .enumerate()
                    .filter_map(|(i, m)| {
                        let t = time::unix(&m.when)?;
                        (t >= start && t <= end).then(|| (i, t, m.description.clone()))
                    })
                    .collect();
                for (i, t, description) in checkpoints {
                    let x = project(t);
                    let color = CATEGORIES[5].2;
                    let mut y = line.top();
                    while y < line.bottom() {
                        ui.painter().vline(
                            x,
                            y..=(y + 3.).min(line.bottom()),
                            Stroke::new(1.5, color),
                        );
                        y += 6.;
                    }
                    if ui
                        .interact(
                            Rect::from_center_size(
                                pos2(x, line.center().y),
                                vec2(10., line.height()),
                            ),
                            ui.make_persistent_id(("repair-mark", i)),
                            Sense::click(),
                        )
                        .on_hover_text(format!(
                            "{} · {} · {description}",
                            tr(ru, "Ремонт", "Repair"),
                            epoch_label(Some(t), ru)
                        ))
                        .clicked()
                    {
                        self.checkpoint = i;
                        self.goto_center(Page::Repair);
                    }
                }
            }
            let mut clusters: BTreeMap<i32, Vec<usize>> = BTreeMap::new();
            for &i in ids {
                if let Some(when) = self.incidents[i].epoch() {
                    let position = if end > start {
                        (project(when) - line.left()) / line.width().max(1.)
                    } else {
                        0.5
                    };
                    clusters
                        .entry((position * slots as f32).floor() as i32)
                        .or_default()
                        .push(i);
                }
            }
            for (slot, members) in clusters {
                let selected = members.iter().any(|&i| {
                    self.focused_incident.as_deref() == Some(self.incidents[i].id.as_str())
                });
                let first = &self.incidents[members[0]];
                let x = if members.len() == 1 {
                    project(first.epoch().unwrap_or(start))
                } else {
                    egui::lerp(
                        line.left()..=line.right(),
                        ((slot as f32 + 0.5) / slots as f32).min(1.),
                    )
                };
                let y = line.center().y;
                let point = pos2(x, y);
                let color = if members.len() == 1
                    || members
                        .iter()
                        .all(|&i| self.incidents[i].kind == first.kind)
                {
                    CATEGORIES[category(first.kind)].2
                } else {
                    s::INFO
                };
                let hit = Rect::from_center_size(point, vec2(22., 24.));
                let hover = members
                    .iter()
                    .take(8)
                    .map(|&i| self.marker_hint(i, ru))
                    .collect::<Vec<_>>()
                    .join("\n");
                let hover = if members.len() > 8 {
                    format!("{hover}\n+ {}", members.len() - 8)
                } else {
                    hover
                };
                let response = ui
                    .interact(
                        hit,
                        ui.make_persistent_id(("b6-plot", slot)),
                        Sense::click(),
                    )
                    .on_hover_text(hover);
                let painter = ui.painter();
                if selected || response.hovered() {
                    painter.circle_stroke(point, 11., Stroke::new(1.5, color));
                }
                if members.len() > 1 {
                    painter.circle_filled(point, 9., color);
                    painter.text(
                        point,
                        egui::Align2::CENTER_CENTER,
                        members.len().to_string(),
                        egui::FontId::proportional(10.),
                        Color::BLACK,
                    );
                } else if matches!(first.kind, Kind::Kernel | Kind::UnexpectedShutdown) {
                    painter.rect_filled(
                        Rect::from_center_size(point, vec2(10., 10.)),
                        CornerRadius::same(2),
                        color,
                    );
                } else {
                    painter.circle_filled(point, 5.5, color);
                }
                if response.clicked() {
                    self.plotted_cluster = if members.len() > 1 {
                        members
                            .iter()
                            .map(|&i| self.incidents[i].id.clone())
                            .collect()
                    } else {
                        Vec::new()
                    };
                    self.result_journal = false;
                    self.select_center_event(members[0], false, true);
                }
            }
            let text = egui::FontId::proportional(10.);
            let ink = ui.visuals().weak_text_color();
            ui.painter().text(
                outer.left_bottom(),
                egui::Align2::LEFT_BOTTOM,
                epoch_label(Some(start), ru),
                text.clone(),
                ink,
            );
            if start != end {
                ui.painter().text(
                    outer.right_bottom(),
                    egui::Align2::RIGHT_BOTTOM,
                    epoch_label(Some(end), ru),
                    text,
                    ink,
                );
            }
        } else {
            ui.painter().text(
                line.center(),
                egui::Align2::CENTER_CENTER,
                tr(ru, "Датированных событий нет", "No dated events"),
                egui::FontId::proportional(12.),
                ui.visuals().weak_text_color(),
            );
        }
        ui.horizontal_wrapped(|ui| {
            for (index, &(rus, eng, color)) in CATEGORIES.iter().enumerate() {
                let label = tr(ru, rus, eng);
                let show = self.category_hidden & (1 << index) == 0;
                let ink = if !show {
                    ui.visuals().weak_text_color()
                } else if ui.visuals().dark_mode {
                    color
                } else {
                    LIGHT_LEGEND[index]
                };
                if ui
                    .selectable_label(show, RichText::new(label).size(12.).color(ink))
                    .clicked()
                {
                    self.category_hidden ^= 1 << index;
                    self.plotted_cluster.clear();
                }
            }
        });
    }

    fn marker_hint(&self, index: usize, ru: bool) -> String {
        let e = &self.incidents[index];
        let details = e
            .evidence
            .first()
            .map_or("", |proof| proof.description.as_str());
        let dump = if e.artifacts.is_empty() {
            tr(ru, "Дампа нет", "No dump")
        } else {
            tr(ru, "Дамп найден", "Dump recorded")
        };
        let code = e
            .artifacts
            .iter()
            .find_map(|id| self.facts.get(id))
            .and_then(|f| f.bugcheck.as_deref().or(f.exception.as_deref()))
            .unwrap_or("");
        format!(
            "{} · {} · {} · {dump}\n{} {code}",
            shown_date(e, ru),
            e.kind.description(ru),
            event_title(e, ru),
            details.chars().take(160).collect::<String>()
        )
    }
}

fn center_plot_bounds(
    period: Option<(i64, i64)>,
    mut events: impl Iterator<Item = i64>,
) -> Option<(i64, i64)> {
    if let Some((start, end)) = period
        && start != i64::MIN
        && end != i64::MAX
    {
        return (end >= start).then_some((start, end));
    }
    let first = events.next()?;
    let (earliest, latest) = events.fold((first, first), |(min, max), t| (min.min(t), max.max(t)));
    let (start, end) = period.unwrap_or((i64::MIN, i64::MAX));
    let start = if start == i64::MIN { earliest } else { start };
    let end = if end == i64::MAX { latest } else { end };
    (end >= start).then_some((start, end))
}

fn stowed_reason(state: &str, ru: bool) -> &str {
    match state {
        "ORIGINAL_MEMORY_NOT_CAPTURED_OR_INVALID" => tr(
            ru,
            "Минидамп не содержит читаемых страниц исходного исключения.",
            "The minidump has no readable pages for the original exception.",
        ),
        "PROCESSOR_ARCHITECTURE_UNKNOWN" => tr(
            ru,
            "Архитектура процесса не определена.",
            "Process architecture is unknown.",
        ),
        "EXCEPTION_PARAMETERS_MISSING" => tr(
            ru,
            "Параметры исходного исключения отсутствуют.",
            "The original exception parameters are unavailable.",
        ),
        _ => tr(
            ru,
            "Сведения в дампе неполны.",
            "The dump has incomplete evidence.",
        ),
    }
}

fn scope_label(scope: u8, ru: bool) -> &'static str {
    match scope {
        1 => tr(ru, "Выбранный дамп", "Selected dump"),
        2 => tr(ru, "Выбранная группа", "Selected group"),
        _ => tr(ru, "Все доступные дампы", "All available dumps"),
    }
}

fn file_label(filter: u8, ru: bool) -> &'static str {
    match filter {
        1 => tr(ru, "С дампами", "With dumps"),
        2 => tr(ru, "Без дампов", "Without dumps"),
        _ => tr(ru, "Все события", "All events"),
    }
}

enum HistoryItem {
    Group(usize),
    Event(usize),
}

fn clipped_text(ui: &Ui, at: egui::Pos2, width: f32, text: &str, size: f32, color: Color) {
    let mut job = egui::text::LayoutJob::simple(
        text.into(),
        egui::FontId::proportional(size),
        color,
        width.max(1.),
    );
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    ui.painter().galley(at, ui.painter().layout_job(job), color);
}

fn fact_line(ui: &mut Ui, title: &str, detail: impl Into<egui::WidgetText>) {
    ui.strong(title);
    ui.label(detail);
    ui.add_space(3.);
}

impl Manager {
    fn history_items(&self, ids: &[usize]) -> Vec<HistoryItem> {
        if !self.repeats_only || !self.plotted_cluster.is_empty() {
            return ids.iter().copied().map(HistoryItem::Event).collect();
        }
        let mut used = BTreeSet::new();
        let groups: BTreeMap<_, _> = self
            .groups
            .iter()
            .enumerate()
            .map(|(i, g)| ((g.kind, g.name.as_str()), i))
            .collect();
        let mut rows = Vec::new();
        let mut grouped = BTreeMap::<usize, Vec<usize>>::new();
        for &id in ids {
            let e = &self.incidents[id];
            if let Some(&group) = groups.get(&(e.kind, e.group.as_str())) {
                grouped.entry(group).or_default().push(id);
            }
        }
        for &id in ids {
            let e = &self.incidents[id];
            let Some(&group) = groups.get(&(e.kind, e.group.as_str())) else {
                continue;
            };
            if !used.insert(group) {
                continue;
            }
            rows.push(HistoryItem::Group(group));
            let expanded = self.expanded_history.contains(&(e.kind, e.group.clone()))
                || self.focused_incident.as_ref().is_some_and(|key| {
                    grouped[&group]
                        .iter()
                        .any(|&i| self.incidents[i].id == *key)
                });
            if expanded {
                rows.extend(grouped[&group].iter().copied().map(HistoryItem::Event));
            }
        }
        rows
    }

    fn center_history(&mut self, ui: &mut Ui, ru: bool, root: &Path, ids: &[usize]) {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut self.result_journal,
                false,
                tr(ru, "История событий", "Event history"),
            );
            ui.selectable_value(
                &mut self.result_journal,
                true,
                tr(ru, "Журнал анализа", "Analysis log"),
            );
        });
        if self.result_journal {
            egui::ScrollArea::vertical()
                .id_salt("b6-analysis-log")
                .show(ui, |ui| self.journal_view(ui, ru, root));
            return;
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .small_button(if self.sort_oldest {
                    tr(ru, "Сначала старые ↑", "Oldest first ↑")
                } else {
                    tr(ru, "Сначала новые ↓", "Newest first ↓")
                })
                .clicked()
            {
                self.sort_oldest = !self.sort_oldest;
                self.reveal_selection = self.focused_incident.is_some();
            }
            let count = self.comparison_events.len();
            if count > 0 {
                ui.label(format!("{} {count}", tr(ru, "Выбрано", "Selected")));
                if ui
                    .add_enabled(count == 2, egui::Button::new(tr(ru, "Сравнить", "Compare")))
                    .clicked()
                {
                    self.comparison_snapshot = self.selected_pair();
                    self.goto_center(Page::Compare);
                }
                if ui.small_button(tr(ru, "Снять выбор", "Clear")).clicked() {
                    self.comparison_events.clear();
                }
            }
            if !self.plotted_cluster.is_empty()
                && ui
                    .small_button(format!(
                        "{} {} ×",
                        tr(ru, "В точке", "At point"),
                        self.plotted_cluster.len()
                    ))
                    .clicked()
            {
                self.plotted_cluster.clear();
                self.reveal_selection = true;
            }
        });
        let clustered = !self.plotted_cluster.is_empty();
        let in_cluster: Vec<_> = ids
            .iter()
            .copied()
            .filter(|&i| !clustered || self.plotted_cluster.contains(&self.incidents[i].id))
            .collect();
        let rows = self.history_items(&in_cluster);
        if rows.is_empty() {
            ui.label(if self.busy() {
                tr(ru, "Чтение истории Windows…", "Reading Windows history…")
            } else {
                tr(
                    ru,
                    "В этом представлении событий нет.",
                    "There are no events in this view.",
                )
            });
            return;
        }
        let height = 47.;
        let mut scroll = egui::ScrollArea::vertical()
            .id_salt("b6-event-history")
            .auto_shrink([false, false]);
        if self.reveal_selection
            && let Some(selected) = self.event_index()
        {
            if let Some(index) = rows
                .iter()
                .position(|row| matches!(row,HistoryItem::Event(i)if *i==selected))
            {
                let step = height + ui.spacing().item_spacing.y;
                scroll = scroll.vertical_scroll_offset((index as f32 * step - step).max(0.));
            }
            self.reveal_selection = false;
        }
        scroll.show_rows(ui, height, rows.len(), |ui, visible| {
            for row in &rows[visible] {
                match *row {
                    HistoryItem::Event(i) => self.event_row(ui, ru, i, height),
                    HistoryItem::Group(i) => {
                        let g = &self.groups[i];
                        let key = (g.kind, g.name.clone());
                        let count = g
                            .incidents
                            .iter()
                            .filter(|id| in_cluster.contains(id))
                            .count();
                        let name = format!("{} · {}", g.title(ru), count);
                        let open = self.expanded_history.contains(&key);
                        if button(
                            ui,
                            ("repeat-group", i),
                            &format!("{} {name}", if open { "−" } else { "+" }),
                            None,
                            (vec2(ui.available_width(), height), 14.),
                            true,
                            s::TOOL,
                        )
                        .clicked()
                            && !self.expanded_history.insert(key.clone())
                        {
                            self.expanded_history.remove(&key);
                        }
                    }
                }
            }
        });
    }

    fn event_row(&mut self, ui: &mut Ui, ru: bool, index: usize, h: f32) {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::hover());
        let e = &self.incidents[index];
        let active = self.focused_incident.as_deref() == Some(e.id.as_str());
        let compared = self.comparison_events.contains(&e.id);
        let mut response = ui.interact(
            rect,
            ui.make_persistent_id(("b6-event", &e.id)),
            Sense::click(),
        );
        let color = CATEGORIES[category(e.kind)].2;
        let base = if ui.visuals().dark_mode {
            Color::from_rgb(18, 49, 68)
        } else {
            Color::from_rgb(211, 232, 244)
        };
        if active || compared || response.hovered() || response.has_focus() {
            ui.painter().rect(
                rect,
                CornerRadius::same(7),
                base,
                Stroke::new(
                    if active { 1.5 } else { 1. },
                    if active || compared {
                        s::INFO
                    } else {
                        s::TOOL.border
                    },
                ),
                StrokeKind::Inside,
            );
        }
        ui.painter()
            .circle_filled(pos2(rect.left() + 10., rect.top() + 11.), 3.4, color);
        let stamp = shown_date(e, ru);
        let title = format!("{}  ·  {stamp}", event_title(e, ru));
        let ink = ui.visuals().text_color();
        let weak = ui.visuals().weak_text_color();
        clipped_text(
            ui,
            rect.min + vec2(19., 3.),
            rect.width() - 26.,
            &title,
            14.,
            ink,
        );
        let description = e.evidence.first().map_or("", |r| r.description.as_str());
        let desc = if e.association == "FILE_OBSERVATION" {
            format!(
                "{} · {}",
                e.kind.description(ru),
                tr(
                    ru,
                    "Файл без связанной записи Windows",
                    "File without a linked Windows record"
                )
            )
        } else {
            format!("{}  {}", e.kind.description(ru), description)
        };
        clipped_text(
            ui,
            rect.min + vec2(19., 19.),
            rect.width() - 26.,
            &desc,
            11.8,
            ink,
        );
        let flags = self.dump_status(index, ru);
        clipped_text(
            ui,
            rect.min + vec2(19., 33.),
            rect.width() - 26.,
            &flags,
            11.,
            weak,
        );
        response = response.on_hover_text(self.marker_hint(index, ru));
        if response.clicked() {
            self.select_center_event(index, ui.input(|x| x.modifiers.ctrl), false);
        }
        if response.double_clicked() {
            self.goto_center(Page::Details);
        }
    }

    fn dump_status(&self, index: usize, ru: bool) -> String {
        let event = &self.incidents[index];
        if event.artifacts.is_empty() {
            return tr(
                ru,
                "Дамп отсутствует · запись журнала",
                "No dump · log record",
            )
            .into();
        }
        let existing = event
            .artifacts
            .iter()
            .filter(|&&i| self.queueable(i))
            .count();
        let checked = event
            .artifacts
            .iter()
            .filter(|&&i| self.facts.get(&i).is_some_and(|f| f.status == "COMPLETED"))
            .count();
        let first = if existing == 0 {
            tr(ru, "Исходный файл недоступен", "Original dump unavailable")
        } else {
            tr(ru, "Дамп найден", "Dump recorded")
        };
        if checked == 0 {
            format!(
                "{first} · {}",
                tr(
                    ru,
                    "Углублённый анализ ожидается",
                    "Awaiting in-depth analysis"
                )
            )
        } else {
            format!(
                "{first} · {} {checked}/{}",
                tr(ru, "Анализ выполнен", "Analyzed"),
                event.artifacts.len()
            )
        }
    }

    pub(in crate::dump_manager) fn selected_pair(&self) -> Vec<usize> {
        if self.comparison_events.len() != 2 {
            return Vec::new();
        }
        self.comparison_events
            .iter()
            .filter_map(|id| self.incidents.iter().find(|event| event.id == *id))
            .filter_map(|event| {
                if event.artifacts.len() == 1 {
                    event.artifacts.first().copied()
                } else {
                    let mut candidates = event
                        .artifacts
                        .iter()
                        .copied()
                        .filter(|i| self.checked.contains(i));
                    let first = candidates.next()?;
                    candidates.next().is_none().then_some(first)
                }
            })
            .collect()
    }

    fn center_conclusion(&mut self, ui: &mut Ui, ru: bool, ids: &[usize]) {
        ui.horizontal_wrapped(|ui| {
            section(
                ui,
                tr(ru, "Заключение IntelliBSOD", "IntelliBSOD conclusion"),
            );
            if self.focused_incident.is_some()
                && ui.small_button(tr(ru, "Сводка", "Overview")).clicked()
            {
                self.focused_incident = None;
                self.selected = None;
                self.selected_file = None;
                self.plotted_cluster.clear();
            }
        });
        let selected = self.event_index();
        let focus = self.focused_incident.clone();
        egui::ScrollArea::vertical()
            .id_salt(("b6-conclusion-scroll", focus))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if let Some(i) = selected {
                    let e = &self.incidents[i];
                    let verdict = timeline::assess(&[e], &self.apps, &self.facts);
                    let matches = rules::matched(e, &self.facts);
                    ui.heading(event_title(e, ru));
                    fact_line(
                        ui,
                        tr(ru, "Что произошло", "What happened"),
                        format!("{} · {}", shown_date(e, ru), e.kind.description(ru)),
                    );
                    if !e.group.is_empty() {
                        fact_line(ui, tr(ru, "Компонент", "Component"), e.group.as_str());
                    }
                    let importance = if e.kind == Kind::Kernel {
                        tr(
                            ru,
                            "Критично · остановка Windows",
                            "Critical · Windows stopped",
                        )
                    } else if e.kind == Kind::Unidentified {
                        tr(ru, "Тяжесть не установлена", "Severity undetermined")
                    } else {
                        tr(ru, "Требует внимания", "Needs attention")
                    };
                    fact_line(ui, tr(ru, "Серьёзность", "Severity"), importance);
                    let start_menu = matches
                        .iter()
                        .any(|rule| rule.id == "APP.START_MENU_STOWED");
                    if start_menu {
                        let group = self
                            .groups
                            .iter()
                            .find(|g| g.kind == e.kind && g.name.eq_ignore_ascii_case(&e.group));
                        let codes = group
                            .map(|g| {
                                g.incidents
                                    .iter()
                                    .filter_map(|&index| self.incidents.get(index))
                                    .flat_map(|entry| entry.artifacts.iter().copied())
                                    .filter(|id| {
                                        self.facts.get(id).is_some_and(|f| {
                                            f.exception.as_ref().is_some_and(|s| {
                                                s.to_ascii_lowercase().contains("c000027b")
                                            }) || f.exception.is_none()
                                                && f.bucket.as_ref().is_some_and(|s| {
                                                    s.to_ascii_lowercase()
                                                        .starts_with("stowed_exception_c000027b")
                                                })
                                        })
                                    })
                                    .collect::<BTreeSet<_>>()
                            })
                            .unwrap_or_default();
                        let start_dll = codes
                            .iter()
                            .filter(|id| {
                                self.facts.get(id).is_some_and(|f| {
                                    f.image.as_ref().is_some_and(|name| {
                                        name.eq_ignore_ascii_case("StartMenu.dll")
                                    }) || f.module.as_ref().is_some_and(|name| {
                                        crate::crash_dump::module_stem(name) == "startmenu"
                                    }) || f.bucket.as_ref().is_some_and(|name| {
                                        name.to_ascii_lowercase().contains("_startmenu.dll!")
                                    })
                                })
                            })
                            .count();
                        fact_line(
                            ui,
                            tr(ru, "Что установлено", "Established facts"),
                            format!(
                                "{} — {}. {} — {}.",
                                tr(
                                    ru,
                                    "Дампов меню «Пуск» с кодом",
                                    "Start menu dumps with code"
                                ),
                                codes.len(),
                                tr(
                                    ru,
                                    "Связаны со StartMenu.dll",
                                    "Associated with StartMenu.dll"
                                ),
                                start_dll
                            ),
                        );
                    } else {
                        fact_line(
                            ui,
                            tr(ru, "Что установлено", "Established facts"),
                            self.dump_status(i, ru),
                        );
                    }
                    let stowed: Vec<_> = e
                        .artifacts
                        .iter()
                        .filter_map(|id| self.facts.get(id)?.stowed.as_ref())
                        .collect();
                    if start_menu || matches.iter().any(|rule| rule.id == "EXC.STOWED") {
                        let codes = stowed
                            .iter()
                            .flat_map(|s| s.records.iter().map(|r| r.hresult.as_str()))
                            .collect::<BTreeSet<_>>();
                        if codes.is_empty() {
                            ui.label(tr(
                                ru,
                                "Исходное исключение не извлечено.",
                                "The original exception could not be extracted.",
                            ));
                            if let Some(e) = stowed.first() {
                                ui.weak(stowed_reason(e.state, ru));
                            }
                        } else {
                            ui.label(format!(
                                "HRESULT · {}",
                                codes.into_iter().collect::<Vec<_>>().join(", ")
                            ));
                        }
                    }
                    if let Some(rule) = matches.first() {
                        ui.label(rules::localized(&rule.description, ru));
                        fact_line(
                            ui,
                            tr(ru, "Возможные проявления", "Possible symptoms"),
                            rules::localized(&rule.symptoms, ru),
                        );
                    }
                    fact_line(
                        ui,
                        tr(ru, "Возможная причина", "Possible cause"),
                        verdict.topic.name(ru),
                    );
                    fact_line(
                        ui,
                        tr(ru, "Что проверить", "What to check"),
                        matches.first().map_or_else(
                            || verdict.topic.next(ru),
                            |rule| rules::localized(&rule.check, ru),
                        ),
                    );
                    fact_line(
                        ui,
                        tr(ru, "Уверенность в причине", "Root-cause confidence"),
                        confidence(verdict.confidence, ru),
                    );
                    if let Some(rule) = matches.first() {
                        ui.weak(format!(
                            "{} · {}",
                            tr(
                                ru,
                                "Уверенность в зафиксированном механизме",
                                "Confidence in recorded mechanism"
                            ),
                            confidence(&rule.confidence, ru)
                        ));
                    }
                    let mut sources = e
                        .evidence
                        .iter()
                        .map(|e| e.source.as_str())
                        .collect::<BTreeSet<_>>();
                    if e.artifacts
                        .iter()
                        .any(|idx| self.facts.get(idx).is_some_and(|f| f.status == "COMPLETED"))
                    {
                        sources.insert("Microsoft CDB");
                    }
                    if !sources.is_empty() {
                        fact_line(
                            ui,
                            tr(ru, "Источники", "Sources"),
                            sources.into_iter().collect::<Vec<_>>().join(" · "),
                        );
                    }
                    if button(
                        ui,
                        "b6-provenance",
                        tr(ru, "Откуда эти данные?", "Where did these facts come from?"),
                        Some(Icon::Info),
                        (vec2(224., 30.), 13.),
                        true,
                        s::TOOL,
                    )
                    .clicked()
                    {
                        self.goto_center(Page::Details);
                    }
                } else {
                    self.center_overview_text(ui, ru, ids);
                    if ui
                        .button(tr(ru, "Источники сбора", "Collection sources"))
                        .clicked()
                    {
                        self.goto_center(Page::Details);
                    }
                }
            });
    }

    fn center_overview_text(&self, ui: &mut Ui, ru: bool, ids: &[usize]) {
        let refs: Vec<_> = ids.iter().map(|&i| &self.incidents[i]).collect();
        let assessment = timeline::assess(&refs, &self.apps, &self.facts);
        let confirmed = refs.iter().filter(|e| e.independently_identified()).count();
        let records: usize = refs.iter().map(|e| e.evidence.len()).sum();
        let related = refs
            .iter()
            .filter(|e| matches!(e.association, "AMBIGUOUS_REPORT" | "UNLINKED_WER"))
            .count();
        let count = self.counters();
        let state = if !self.completed {
            tr(ru, "Базовый сбор выполняется", "Collecting basic evidence")
        } else if refs.is_empty() {
            tr(ru, "Недостаточно данных", "Insufficient evidence")
        } else if count.partial {
            tr(
                ru,
                "Базовый анализ · частичное покрытие",
                "Basic analysis · partial coverage",
            )
        } else {
            tr(ru, "Базовый анализ", "Basic analysis")
        };
        ui.strong(state);
        ui.label(format!(
            "{} {} · {} {records} · {} {confirmed} · {} {related}",
            tr(ru, "События и наблюдения", "Events and observations"),
            refs.len(),
            tr(ru, "Исходные записи", "Source records"),
            tr(ru, "Подтверждённые инциденты", "Confirmed incidents"),
            tr(ru, "Связь требует уточнения", "Associations to verify")
        ));
        ui.weak(format!(
            "{} → {}",
            time::shown(&count.observed_from, ru),
            time::shown(&count.observed_to, ru)
        ));
        if !refs.is_empty() {
            fact_line(ui, tr(ru, "Вывод", "Conclusion"), assessment.topic.name(ru));
            fact_line(
                ui,
                tr(ru, "Что проверить", "What to check"),
                assessment.topic.next(ru),
            );
            ui.weak(format!(
                "{} · {}",
                tr(ru, "Уверенность в причине", "Root-cause confidence"),
                confidence(assessment.confidence, ru)
            ));
            let repeat = timeline::repeats(&refs);
            if !repeat.is_empty() {
                ui.label(format!(
                    "{} {}",
                    tr(ru, "Повторяющиеся сигнатуры", "Recurring signatures"),
                    repeat.len()
                ));
            }
        }
    }

    fn center_sources(
        &mut self,
        ui: &mut Ui,
        ru: bool,
        root: &Path,
        blocked: bool,
        audit: Option<&crate::driver_audit::AuditReport>,
    ) {
        section(
            ui,
            tr(ru, "Откуда эти данные?", "Where did these facts come from?"),
        );
        let Some(i) = self.event_index() else {
            let fallback = timeline::IncidentGroup {
                kind: Kind::Unidentified,
                name: String::new(),
                artifacts: vec![],
                incidents: vec![],
                newest: None,
            };
            ui.label(tr(
                ru,
                "Источники базового сбора Windows",
                "Basic Windows evidence sources",
            ));
            self.evidence_drilldown(ui, ru, &fallback, root, blocked, audit);
            return;
        };
        let e = &self.incidents[i];
        ui.label(self.marker_hint(i, ru));
        if e.artifacts.is_empty() {
            ui.weak(tr(
                ru,
                "Сохранилась запись источника, связанного файла нет.",
                "A source record remains, with no linked file.",
            ));
        }
        let group = timeline::IncidentGroup {
            kind: e.kind,
            name: e.group.clone(),
            artifacts: e.artifacts.clone(),
            incidents: vec![i],
            newest: e.epoch(),
        };
        for &id in &group.artifacts {
            let row = &self.rows[id];
            ui.strong(&row.dump.name);
            ui.label(&row.dump.path);
            let availability = match self.row_state(id) {
                FileState::Found => tr(
                    ru,
                    "Файл существовал на момент сбора",
                    "File observed at collection",
                ),
                FileState::Missing => tr(ru, "Файл удалён или перемещён", "File deleted or moved"),
                FileState::AccessDenied => tr(ru, "Отказано в доступе", "Access denied"),
                FileState::Unavailable => tr(ru, "Файл недоступен", "File unavailable"),
            };
            ui.label(format!(
                "{availability} · {}",
                crate::space_analysis::bytes(row.dump.size, ru)
            ));
            if let Some(result) = self.facts.get(&id)
                && self.row_state(id) != FileState::Found
            {
                ui.weak(format!(
                    "{} · {}",
                    tr(
                        ru,
                        "Ранее сохранённый результат",
                        "Previous result retained"
                    ),
                    status(result.status, ru)
                ));
            }
        }
        let nearby = timeline::related(e, &self.apps, &self.related_index);
        if !nearby.is_empty() {
            ui.collapsing(
                tr(
                    ru,
                    "Хронология · −30 / +10 мин · до 100 ближайших записей",
                    "Timeline · −30 / +10 min · up to 100 nearest records",
                ),
                |ui| {
                    ui.weak(tr(
                        ru,
                        "Близость по времени требует проверки связи.",
                        "Timing alone requires corroboration.",
                    ));
                    for event in nearby {
                        ui.label(format!(
                            "{} · {} · {} · Event ID {} · {:+} s · {} · #{}",
                            time::shown(event.time, ru),
                            event.source,
                            event.channel,
                            event.event_id,
                            event.seconds_apart,
                            event.kind,
                            event
                                .record_id
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "—".into())
                        ));
                    }
                },
            );
        }
        for rule in rules::matched(e, &self.facts) {
            ui.hyperlink_to(
                format!("{} · {}", rule.id, rules::localized(&rule.title, ru)),
                &rule.source,
            );
        }
        self.evidence_drilldown(ui, ru, &group, root, blocked, audit);
    }

    pub(super) fn center_footer(&mut self, ui: &mut Ui, ru: bool) {
        if self.batch.is_some() {
            self.queue_status(ui, ru);
            return;
        }
        ui.horizontal(|ui| {
            let ready = self.debugger.as_ref().is_some_and(DebuggerStatus::usable);
            let mut line = if self.cancelled {
                tr(
                    ru,
                    "Анализ остановлен · результаты сохранены",
                    "Analysis stopped · results retained",
                )
                .to_owned()
            } else if self.busy() {
                tr(ru, "Сбор данных Windows…", "Reading Windows evidence…").to_owned()
            } else if ready {
                tr(
                    ru,
                    "Углублённый анализ доступен",
                    "In-depth analysis available",
                )
                .to_owned()
            } else {
                tr(
                    ru,
                    "Базовый анализ · CDB недоступен",
                    "Basic analysis · CDB unavailable",
                )
                .to_owned()
            };
            if let Some((done, errors, skipped, reused)) = self.batch_receipt {
                line = format!(
                    "{} {done} · {} {errors} · {} {skipped} · {} {reused}",
                    tr(ru, "Обработано", "Analyzed"),
                    tr(ru, "Ошибки", "Errors"),
                    tr(ru, "Пропуски", "Skipped"),
                    tr(ru, "Из кэша", "Cached")
                );
            }
            if let Some(issue) = &self.issue {
                line = format!("{line} · {}", issue.lines().next().unwrap_or(issue));
            }
            let width = (ui.available_width() - 144.).max(1.);
            ui.add_sized(vec2(width, 23.), egui::Label::new(&line).truncate())
                .on_hover_text(&line);
            if button(
                ui,
                "b6-journal-shortcut",
                tr(ru, "Журнал анализа", "Analysis log"),
                None,
                (vec2(137., 25.), 13.),
                true,
                s::TOOL,
            )
            .clicked()
            {
                self.page = Page::Overview;
                self.back_stack.clear();
                self.result_journal = true;
            }
        });
    }
}

impl Manager {
    fn center_report(&mut self, ui: &mut Ui, ru: bool, root: &Path) {
        let ids = self.visible_center(ru);
        self.center_overview_text(ui, ru, &ids);
        ui.separator();
        if let Some(index) = self.event_index() {
            let event = &self.incidents[index];
            ui.strong(event_title(event, ru));
            ui.label(self.marker_hint(index, ru));
            for rule in rules::matched(event, &self.facts) {
                ui.label(rules::localized(&rule.description, ru));
                ui.label(rules::localized(&rule.check, ru));
            }
        }
        if ui
            .button(tr(ru, "Копировать заключение", "Copy conclusion"))
            .clicked()
        {
            let assessment = timeline::assess(
                &ids.iter().map(|&i| &self.incidents[i]).collect::<Vec<_>>(),
                &self.apps,
                &self.facts,
            );
            let mut text = format!(
                "WinDiag {} · IntelliBSOD 3.0\n{}\n{}\n",
                crate::APP_VERSION,
                assessment.topic.name(ru),
                assessment.topic.next(ru)
            );
            if let Some(index) = self.event_index() {
                let event = &self.incidents[index];
                text.push_str(event_title(event, ru));
                text.push('\n');
                for rule in rules::matched(event, &self.facts) {
                    text.push_str(rules::localized(&rule.description, ru));
                    text.push('\n');
                    text.push_str(rules::localized(&rule.check, ru));
                    text.push('\n');
                }
            }
            ui.ctx().copy_text(text);
        }
        self.reports(ui, ru, root);
    }

    fn center_comparison(
        &mut self,
        ui: &mut Ui,
        ru: bool,
        root: &Path,
        blocked: bool,
        audit: Option<&crate::driver_audit::AuditReport>,
    ) {
        let select_events = !self.comparison_events.is_empty();
        if !select_events {
            egui::CollapsingHeader::new(tr(ru, "Файлы для сравнения", "Choose files to compare"))
                .default_open(self.checked.len() != 2)
                .show(ui, |ui| {
                    for (i, row) in self.rows.iter().enumerate() {
                        let mut check = self.checked.contains(&i);
                        if ui
                            .checkbox(&mut check, &row.dump.name)
                            .on_hover_text(&row.dump.path)
                            .changed()
                        {
                            if check {
                                self.checked.insert(i);
                            } else {
                                self.checked.remove(&i);
                            }
                            self.comparison_snapshot.clear();
                        }
                    }
                });
        }
        let count = if select_events {
            self.comparison_events.len()
        } else {
            self.checked.len()
        };
        section(
            ui,
            &format!("{} · {}", tr(ru, "Сравнение", "Comparison"), count),
        );
        if count != 2 {
            ui.label(tr(
                ru,
                "Для сравнения выбери ровно две записи или два файла.",
                "Select exactly two events or two dumps to compare.",
            ));
            return;
        }
        let choose = |event: &timeline::CrashIncident| {
            if event.artifacts.len() == 1 {
                Some(event.artifacts[0])
            } else {
                let mut ids = event
                    .artifacts
                    .iter()
                    .copied()
                    .filter(|i| self.checked.contains(i));
                let first = ids.next()?;
                ids.next().is_none().then_some(first)
            }
        };
        let pairs: Vec<_> = if select_events {
            self.comparison_events
                .iter()
                .filter_map(|key| self.incidents.iter().find(|item| item.id == *key))
                .map(|event| (Some(event), choose(event)))
                .collect()
        } else {
            self.checked
                .iter()
                .map(|&i| {
                    (
                        self.incidents.iter().find(|e| e.artifacts.contains(&i)),
                        Some(i),
                    )
                })
                .collect()
        };
        if pairs.len() != 2 {
            ui.label(tr(
                ru,
                "Доступна только часть выбранных записей.",
                "Some selected records are unavailable.",
            ));
            return;
        }
        let selected_files = pairs
            .iter()
            .filter_map(|(_, id)| *id)
            .filter(|&id| self.queueable(id))
            .collect::<Vec<_>>();
        let launch = button(
            ui,
            "compare-analysis",
            tr(
                ru,
                "Анализировать выбранные файлы",
                "Analyze selected dumps",
            ),
            Some(Icon::Play),
            (vec2(290., 34.), 14.),
            !self.busy() && !blocked && !selected_files.is_empty(),
            s::BLUE,
        )
        .clicked();
        let missing = tr(ru, "Нет данных", "No data");
        let fields = |pair: (Option<&timeline::CrashIncident>, Option<usize>)| -> [String; 11] {
            let (event, id) = pair;
            let row = id.and_then(|i| self.rows.get(i));
            let facts = id.and_then(|i| self.facts.get(&i));
            let val = |s: Option<&str>| s.filter(|v| !v.is_empty()).unwrap_or(missing).to_owned();
            [
                event.map_or_else(
                    || row.map_or(missing.to_owned(), |r| time::shown(&r.dump.modified, ru)),
                    |e| shown_date(e, ru),
                ),
                val(facts
                    .and_then(|f| f.process.as_deref())
                    .or_else(|| event.map(|e| e.group.as_str()))),
                val(facts.and_then(|f| f.image.as_deref().or(f.module.as_deref()))),
                val(facts.and_then(|f| f.version.as_deref())),
                val(facts.and_then(|f| f.exception.as_deref().or(f.bugcheck.as_deref()))),
                val(facts.and_then(|f| f.bucket.as_deref())),
                facts
                    .filter(|f| !f.stack.is_empty())
                    .map_or(missing.into(), |f| {
                        f.stack
                            .iter()
                            .take(5)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join("\n")
                    }),
                facts
                    .and_then(|f| f.stowed.as_ref())
                    .map_or(missing.into(), |s| {
                        if s.records.is_empty() {
                            s.state.into()
                        } else {
                            s.records
                                .iter()
                                .map(|r| r.hresult.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        }
                    }),
                event
                    .filter(|e| !e.evidence.is_empty())
                    .map_or(missing.into(), |e| {
                        e.evidence
                            .iter()
                            .map(|e| {
                                format!(
                                    "{} {}",
                                    e.source,
                                    e.event_id.map_or("—".into(), |n| n.to_string())
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    }),
                event
                    .map_or_else(
                        || row.map_or(missing, |r| r.kind.description(ru)),
                        |e| e.kind.description(ru),
                    )
                    .into(),
                facts.map_or(missing, |f| status(f.status, ru)).into(),
            ]
        };
        let left = fields(pairs[0]);
        let right = fields(pairs[1]);
        let labels = [
            ("Дата и время", "Time"),
            ("Процесс", "Process"),
            ("Модуль", "Module"),
            ("Версия", "Version"),
            ("Исключение / BugCheck", "Exception / BugCheck"),
            ("Failure Bucket", "Failure Bucket"),
            ("Стек", "Stack"),
            ("Исходное исключение", "Original exception"),
            ("Связанные события", "Associated events"),
            ("Категория", "Category"),
            ("Результат", "Result"),
        ];
        let width = ((ui.available_width() - 174.) / 2.).max(85.);
        egui::Grid::new("b6-evidence-comparison")
            .num_columns(3)
            .max_col_width(width)
            .striped(true)
            .show(ui, |ui| {
                ui.label("");
                for (e, id) in &pairs {
                    ui.add(
                        egui::Label::new(
                            RichText::new(id.and_then(|i| self.rows.get(i)).map_or_else(
                                || e.map_or(missing, |e| event_title(e, ru)),
                                |r| r.dump.name.as_str(),
                            ))
                            .strong(),
                        )
                        .truncate(),
                    );
                }
                ui.end_row();
                for ((name, a), b) in labels.into_iter().zip(&left).zip(&right) {
                    ui.strong(tr(ru, name.0, name.1));
                    let tint = if a == missing || b == missing {
                        ui.visuals().weak_text_color()
                    } else if a == b {
                        crate::ui::dialog::title_color(!ui.visuals().dark_mode)
                    } else {
                        if ui.visuals().dark_mode {
                            s::GOLD
                        } else {
                            Color::from_rgb(112, 73, 7)
                        }
                    };
                    for value in [a, b] {
                        ui.add(egui::Label::new(RichText::new(value).color(tint)).wrap())
                            .on_hover_text(value);
                    }
                    ui.end_row();
                }
            });
        let comparable = [1, 2, 3, 4, 5, 6, 7, 9];
        let same: Vec<_> = comparable
            .iter()
            .filter(|&&i| left[i] == right[i] && left[i] != missing)
            .map(|&i| tr(ru, labels[i].0, labels[i].1))
            .collect();
        let different: Vec<_> = comparable
            .iter()
            .filter(|&&i| left[i] != right[i] && left[i] != missing && right[i] != missing)
            .map(|&i| tr(ru, labels[i].0, labels[i].1))
            .collect();
        fact_line(
            ui,
            tr(ru, "Общие признаки", "Shared evidence"),
            if same.is_empty() {
                missing.into()
            } else {
                same.join(", ")
            },
        );
        fact_line(
            ui,
            tr(ru, "Различия", "Differences"),
            if different.is_empty() {
                missing.into()
            } else {
                different.join(", ")
            },
        );
        let recurrence = (left[5] != missing && left[5] == right[5])
            || (left[4] != missing
                && left[4] == right[4]
                && left[2] != missing
                && left[2] == right[2]);
        ui.label(if recurrence {
            tr(
                ru,
                "Есть общий признак повторения. Общая первопричина требует проверки.",
                "Evidence suggests recurrence. A shared root cause needs verification.",
            )
        } else {
            tr(
                ru,
                "Данных для вывода о повторении одного сценария недостаточно.",
                "There is insufficient evidence of the same recurring scenario.",
            )
        });
        if launch {
            self.analysis(ui.ctx(), selected_files, false, root.join("Symbols"), audit);
        }
    }

    fn center_analyzer(&mut self, ui: &mut Ui, ru: bool, root: &Path, blocked: bool) {
        use crate::ui::vm::Action;
        section(
            ui,
            tr(
                ru,
                "Управление анализатором дампов",
                "Dump Analyzer Manager",
            ),
        );
        ui.label(tr(ru,"Базовая история доступна сразу. Углублённый анализ использует проверенный Microsoft CDB.",
            "Basic history is available immediately. In-depth analysis uses verified Microsoft CDB."));
        if let Some(note) = &self.install_notice {
            ui.label(note);
        }
        if let Some(note) = &self.analyzer_issue {
            ui.label(note);
        }
        if self.install_running || self.busy() && self.analyzer_issue.is_some() {
            let (rect, _) =
                ui.allocate_exact_size(vec2(ui.available_width().min(560.), 4.), Sense::hover());
            spectrum::paint(
                ui,
                rect,
                self.installer_percent.map(|p| f32::from(p) / 100.),
                s::CYAN,
            );
        }
        self.setup_ui(ui, ru, root, blocked);
        let check = self.analyzer_check().cloned();
        match &check {
            Some(analyzer::AnalyzerCheck::Ready { path, version }) => {
                let source = check.as_ref().map(analyzer::AnalyzerCheck::summary);
                let source = source
                    .as_ref()
                    .and_then(|m| m["discovery_source"].as_str())
                    .unwrap_or("CUSTOM");
                let source = match source {
                    "SDK" => "Windows SDK",
                    "WINDBG" => "WinDbg",
                    _ => tr(ru, "Пользовательский", "Custom"),
                };
                ui.label(format!(
                    "Microsoft CDB {version} · {source} · {}",
                    std::env::consts::ARCH
                ));
                ui.collapsing(
                    tr(ru, "Технические подробности", "Technical details"),
                    |ui| {
                        ui.label(path);
                    },
                );
                ui.weak(tr(
                    ru,
                    "Подпись Microsoft проверена. Запуск CDB подтверждён.",
                    "Microsoft signature verified. CDB launch confirmed.",
                ));
            }
            Some(
                analyzer::AnalyzerCheck::Damaged { reason, .. }
                | analyzer::AnalyzerCheck::Unavailable(reason),
            ) => {
                let text = if reason.starts_with("ACCESS_DENIED") {
                    tr(
                        ru,
                        "Windows запрещает запуск найденного CDB. Можно использовать Debugging Tools или указать другой экземпляр.",
                        "Windows denied access to CDB. Use Debugging Tools or select another installation.",
                    )
                } else {
                    tr(
                        ru,
                        "CDB недоступен. Проверьте доступ или укажите другой экземпляр Microsoft CDB.",
                        "CDB is unavailable. Check access or select another Microsoft CDB installation.",
                    )
                };
                ui.label(text);
                ui.collapsing(
                    tr(ru, "Технические подробности", "Technical details"),
                    |ui| {
                        ui.label(reason);
                    },
                );
            }
            _ => {}
        }
        let idle = !blocked && !self.busy() && !self.install_running;
        ui.horizontal_wrapped(|ui| {
            let damaged = matches!(check, Some(analyzer::AnalyzerCheck::Damaged { .. }));
            if matches!(
                check,
                Some(analyzer::AnalyzerCheck::Missing | analyzer::AnalyzerCheck::Damaged { .. })
            ) && button(
                ui,
                "b6-winget",
                if damaged {
                    tr(ru, "Восстановить через WinGet", "Repair with WinGet")
                } else {
                    tr(ru, "Установить WinDbg", "Install WinDbg")
                },
                Some(Icon::Play),
                (vec2(224., 33.), 14.),
                idle,
                s::BLUE,
            )
            .clicked()
            {
                self.dashboard_action = Some(if damaged {
                    Action::RestoreAnalyzer
                } else {
                    Action::InstallAnalyzer
                });
            }
            if button(
                ui,
                "b6-reprobe",
                tr(ru, "Проверить движок", "Test Engine"),
                Some(Icon::Refresh),
                (vec2(176., 33.), 14.),
                idle,
                s::TOOL,
            )
            .clicked()
            {
                self.check_analyzer(ui.ctx(), None);
            }
            if button(
                ui,
                "b6-pick-cdb",
                tr(ru, "Указать CDB…", "Select CDB…"),
                Some(Icon::Folder),
                (vec2(153., 33.), 14.),
                idle,
                s::TOOL,
            )
            .clicked()
                && let SavePick::Path(path) = win_dialog::open_tool(
                    root,
                    tr(ru, "Выбрать существующий CDB", "Choose installed CDB"),
                    true,
                )
            {
                self.check_analyzer(ui.ctx(), Some(path));
            }
        });
        ui.hyperlink_to(
            tr(
                ru,
                "Официальная загрузка WinDbg",
                "Official WinDbg download",
            ),
            "https://learn.microsoft.com/windows-hardware/drivers/debugger/",
        );
        ui.hyperlink_to(
            tr(ru, "Установить Debugging Tools", "Install Debugging Tools"),
            "https://learn.microsoft.com/windows-hardware/drivers/debugger/debugger-download-tools",
        );
        if !matches!(check, Some(analyzer::AnalyzerCheck::Ready { .. })) {
            ui.weak(tr(ru, "В официальном установщике Windows SDK выберите только Debugging Tools for Windows.",
                "In the official Windows SDK installer, select only Debugging Tools for Windows."));
        }
        ui.horizontal_wrapped(|ui| {
            if button(
                ui,
                "b6-local-kit",
                tr(ru, "Выбрать локальный пакет…", "Choose local package…"),
                Some(Icon::Folder),
                (vec2(235., 33.), 14.),
                idle,
                s::TOOL,
            )
            .clicked()
                && let SavePick::Path(path) = win_dialog::open_debugger_package(
                    root,
                    tr(ru, "Подписанный пакет WinDbg", "Signed WinDbg package"),
                )
            {
                self.local_kit = Some(path);
            }
            if button(
                ui,
                "b6-install-kit",
                tr(ru, "Установить выбранный пакет", "Install selected package"),
                Some(Icon::Play),
                (vec2(232., 33.), 14.),
                idle && self.local_kit.is_some(),
                s::BLUE,
            )
            .clicked()
                && let Some(path) = self.local_kit.clone()
            {
                self.start_local_debugger(ui.ctx(), path);
            }
        });
        if let Some(path) = &self.local_kit {
            ui.label(path.display().to_string());
        }
        ui.weak(tr(ru,"WinGet требует доступного источника и пользовательского сеанса. Локально принимается подписанный пакет Microsoft.WinDbg.",
            "WinGet needs an available source and a user session. Local installation accepts a signed Microsoft.WinDbg package."));
    }
}

#[cfg(test)]
mod tests {
    use super::center_plot_bounds;
    #[test]
    fn unbounded_plot_uses_observed_time_and_never_sentinel_arithmetic() {
        assert_eq!(
            center_plot_bounds(Some((i64::MIN, i64::MAX)), [23, 49, 2].into_iter()),
            Some((2, 49))
        );
        assert_eq!(
            center_plot_bounds(Some((4, i64::MAX)), [100].into_iter()),
            Some((4, 100))
        );
        assert_eq!(
            center_plot_bounds(Some((15, 25)), std::iter::empty()),
            Some((15, 25))
        );
        assert_eq!(
            center_plot_bounds(Some((i64::MIN, i64::MAX)), std::iter::empty()),
            None
        );
    }
}
