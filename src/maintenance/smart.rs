//! C4 uses the same bounded Maintenance scan and handle-based cleanup.
use super::*;
use crate::ui::satin::{self as s, Icon};
use egui::{Color32, Context, Rect, RichText, ScrollArea, Sense, Ui, vec2};

pub(super) type RecycleObservation = Vec<(PathBuf, Option<(u64, u64)>)>;

#[derive(Default)]
pub(super) struct State {
    open: bool,
    pub(super) roots: BTreeMap<String, Vec<Job>>,
    expanded: BTreeSet<&'static str>,
    plan: Option<FilePlan>,
    pub(super) recycle: Option<RecycleObservation>,
    pub(super) errors: Vec<String>,
}

const GROUPS: [(&str, &str, &str); 5] = [
    ("temporaries", "Временные файлы", "Temporary files"),
    ("thumbnail", "Кэш эскизов", "Thumbnail cache"),
    ("system_cache", "Кэш шейдеров", "Shader caches"),
    ("browsers", "Кэши браузеров", "Browser caches"),
    ("applications", "Кэши приложений", "Application caches"),
];

pub(super) fn rule(r: &Rule) -> bool {
    if r.id == "thumbnail" {
        return r.operation == Operation::Preview;
    }
    r.can_clean()
        && match r.category.as_str() {
            "temporaries" => matches!(r.id.as_str(), "user-temp" | "windows-temp"),
            "system_cache" => r.id == "d3d-cache" || r.id.contains("-shader-"),
            "browsers" => matches!(
                r.relative.as_str(),
                "Cache"
                    | "GPUCache"
                    | "Code Cache"
                    | "Media Cache"
                    | "cache2"
                    | "startupCache"
                    | "shader-cache"
            ),
            "applications" => matches!(
                r.id.as_str(),
                "discord" | "discord-gpu" | "teams" | "steam" | "epic" | "telegram"
            ),
            _ => false,
        }
}

fn group(r: &Rule) -> &str {
    if r.id == "thumbnail" {
        "thumbnail"
    } else {
        &r.category
    }
}

pub(super) fn available_roots(host: &Host, db: &Database) -> BTreeMap<String, Vec<Job>> {
    db.rules
        .iter()
        .filter(|r| rule(r))
        .map(|r| (r.id.clone(), host.smart_roots(r)))
        .collect()
}

pub(super) fn selection(
    db: &Database,
    roots: &BTreeMap<String, Vec<Job>>,
    recommended: bool,
) -> Selection {
    Selection {
        selected: db
            .rules
            .iter()
            .filter(|r| {
                rule(r)
                    && r.general_selection()
                    && (!recommended || r.selected_by_default)
                    && roots.get(&r.id).is_some_and(|rows| !rows.is_empty())
            })
            .map(|r| r.id.clone())
            .collect(),
        ..Default::default()
    }
}

fn tr<'a>(ru: bool, russian: &'a str, english: &'a str) -> &'a str {
    if ru { russian } else { english }
}

fn size(bytes: u64, ru: bool) -> String {
    crate::measure::display(bytes, ru)
}

fn button(
    ui: &mut Ui,
    id: &str,
    caption: &str,
    icon: Option<Icon>,
    enabled: bool,
    colors: s::Surface,
) -> bool {
    let width = ui
        .painter()
        .layout_no_wrap(caption.to_owned(), egui::FontId::proportional(15.), s::CYAN)
        .size()
        .x
        + if icon.is_some() { 43. } else { 24. };
    let (rect, _) = ui.allocate_exact_size(vec2(width, 34.), Sense::hover());
    s::button(
        ui,
        rect,
        ui.id().with(id),
        caption,
        icon,
        enabled,
        colors,
        15.,
    )
    .clicked()
}

impl Maintenance {
    pub fn new_smart() -> Self {
        let mut maintenance = Self::default();
        maintenance.smart = Some(State::default());
        maintenance
    }

    pub fn open_smart(&mut self) {
        if let Some(state) = &mut self.smart {
            state.open = true;
        }
    }

    pub fn smart_open(&self) -> bool {
        self.smart.as_ref().is_some_and(|state| state.open)
    }

    pub fn smart_view(&mut self, ctx: &Context, root: &Path, ru: bool, conflicted: bool) -> bool {
        if !self.smart_open() {
            return false;
        }
        let mut open_thumbnails = false;
        let mut close = false;
        let busy = self.busy.is_some();
        let screen = ctx.content_rect();
        let modal = egui::Modal::new(egui::Id::new("smart_clean_2_window"))
            .frame(
                egui::Frame::new()
                    .fill(s::ROOT)
                    .corner_radius(14)
                    .inner_margin(14)
                    .stroke(crate::ui::tokens::ACTIVE_DIAGNOSTICS_STROKE),
            )
            .backdrop_color(Color32::from_black_alpha(150))
            .show(ctx, |ui| {
                ui.set_width((screen.width() - 62.).clamp(225., 840.));
                ui.horizontal(|ui| {
                    ui.heading(RichText::new("Smart Clean 2.0").color(s::CYAN));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        close = button(ui, "smart-close", "×", None, !self.cleaning, s::TOOL);
                    });
                });
                if let Some(reason) = &self.blocked {
                    ui.colored_label(s::GOLD, tr(ru, "Правила недоступны", "Rules unavailable"))
                        .on_hover_text(reason);
                    return;
                }
                if self.db.is_none() {
                    ui.spinner();
                    ui.label(tr(
                        ru,
                        "Определяются доступные каталоги…",
                        "Discovering available folders…",
                    ));
                    return;
                }
                if self
                    .smart
                    .as_ref()
                    .is_some_and(|smart| smart.plan.is_some())
                {
                    self.smart_confirm(ui, root, ru, conflicted);
                    return;
                }
                ui.label(tr(
                    ru,
                    "Текущий пользователь · локальные диски",
                    "Current user · local disks",
                ));
                let mut selection = None;
                ui.horizontal_wrapped(|ui| {
                    for (id, title, action) in [
                        (
                            "recommended",
                            tr(ru, "Рекомендуемые", "Recommended"),
                            Some(true),
                        ),
                        ("all", tr(ru, "Выбрать все", "Select all"), Some(false)),
                        ("none", tr(ru, "Снять выбор", "Clear selection"), None),
                    ] {
                        if button(ui, id, title, None, !busy, s::TOOL) {
                            selection = Some(action);
                        }
                    }
                });
                if let (Some(action), Some(db), Some(state)) = (selection, &self.db, &self.smart) {
                    self.selection = action.map_or_else(Selection::default, |recommended| {
                        selection_for(db, state, recommended)
                    });
                    self.invalidate();
                }
                ui.separator();
                ScrollArea::vertical()
                    .id_salt("smart-clean-groups")
                    .max_height((screen.height() - 285.).max(105.))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (id, russian, english) in GROUPS {
                            self.smart_group(ui, id, tr(ru, russian, english), ru);
                            if id == "thumbnail"
                                && self.smart.as_ref().is_some_and(|s| s.expanded.contains(id))
                                && button(
                                    ui,
                                    "thumbnail",
                                    tr(ru, "Открыть очистку эскизов", "Open thumbnail cleanup"),
                                    Some(Icon::Layers),
                                    !busy && !conflicted,
                                    s::TOOL,
                                )
                            {
                                open_thumbnails = true;
                            }
                        }
                        self.smart_recycle(ui, ru);
                        self.smart_status(ui, ru);
                    });
                ui.separator();
                let any_selected = !self.selection.selected.is_empty();
                ui.horizontal_wrapped(|ui| {
                    if button(
                        ui,
                        "analyze",
                        if self.preview.is_some() || self.record.is_some() {
                            tr(ru, "Повторить анализ", "Analyze again")
                        } else {
                            tr(ru, "Анализ", "Analyze")
                        },
                        Some(Icon::Search),
                        !busy && any_selected,
                        s::BLUE,
                    ) {
                        self.result_open = false;
                        self.scan(ctx);
                    }
                    if busy
                        && button(
                            ui,
                            "stop",
                            tr(ru, "Остановить", "Stop"),
                            Some(Icon::Stop),
                            true,
                            s::TOOL,
                        )
                    {
                        self.stop();
                    }
                    if button(
                        ui,
                        "clean",
                        tr(ru, "План очистки", "Review cleanup"),
                        Some(Icon::Broom),
                        !busy
                            && !conflicted
                            && self.selected_summary.0 != 0
                            && self
                                .preview
                                .as_ref()
                                .is_some_and(|preview| !preview.data.stopped),
                        s::CONTROL,
                    ) {
                        let plan = self.file_plan(Dialog::Normal);
                        if let Some(state) = &mut self.smart {
                            state.plan = plan;
                        }
                    }
                });
            });
        if close || open_thumbnails || (modal.should_close() && !self.cleaning) {
            if let Some(state) = &mut self.smart {
                if !close && !open_thumbnails && state.plan.is_some() {
                    state.plan = None;
                } else {
                    state.open = false;
                    state.plan = None;
                }
            }
            if self.busy.is_some() && !self.cleaning {
                self.stop();
            }
            ctx.memory_mut(|m| m.request_focus(egui::Id::new("c4_smart_clean")));
        }
        open_thumbnails
    }

    pub(super) fn smart_scan_evidence(&self) -> Option<Vec<EvidenceFile>> {
        let preview = self.preview.as_ref()?;
        let status = if preview.data.stopped {
            "CANCELLED"
        } else if self.message.as_deref() == Some("PARTIAL") {
            "PARTIAL"
        } else {
            "COMPLETED"
        };
        let categories: Vec<_> = preview.sources.iter().map(|(rule, sources)| {
            let (count, logical) = self.scan_stats.get(rule).copied().unwrap_or_default();
            serde_json::json!({"id": rule, "available_roots": sources, "found": count, "logical_bytes": logical})
        }).collect();
        let output = serde_json::json!({
            "producer": crate::APP_VERSION, "status": status, "profile": "smart-clean-current-user",
            "found": preview.data.objects.len(), "skipped": preview.data.skipped, "checked": preview.data.checked,
            "logical_bytes": preview.data.logical, "estimated_allocated_bytes": preview.data.estimated,
            "elapsed_ms": preview.data.elapsed_ms, "limit_reached": preview.data.limited,
            "categories": categories, "recycle_mode": "ESTIMATE_ONLY",
        });
        let json = serde_json::to_vec_pretty(&output).ok()?;
        let mut text = format!(
            "WinDiag {} · Smart Clean
Status: {status}
Found: {}
Skipped: {}
Logical: {} B
Estimated allocation: {} B
Duration: {} ms
",
            crate::APP_VERSION,
            preview.data.objects.len(),
            preview.data.skipped,
            preview.data.logical,
            preview.data.estimated,
            preview.data.elapsed_ms
        );
        for (rule, roots) in &preview.sources {
            let (count, logical) = self.scan_stats.get(rule).copied().unwrap_or_default();
            text.push_str(&format!(
                "{rule} · {roots} roots · {count} files · {logical} B
"
            ));
        }
        Some(vec![
            EvidenceFile::new("Cleanup_Preview.json", json),
            EvidenceFile::new("Cleanup_Preview.txt", text.into_bytes()),
        ])
    }

    fn smart_group(&mut self, ui: &mut Ui, id: &'static str, title: &str, ru: bool) {
        let rules: Vec<_> = self
            .db
            .iter()
            .flat_map(|db| &db.rules)
            .filter(|r| rule(r) && group(r) == id)
            .cloned()
            .collect();
        let Some(state) = &mut self.smart else {
            return;
        };
        let available: Vec<_> = rules
            .iter()
            .filter(|r| state.roots.get(&r.id).is_some_and(|v| !v.is_empty()))
            .collect();
        let enabled = available
            .iter()
            .any(|r| self.selection.selected.contains(&r.id));
        let (count, bytes) = rules
            .iter()
            .filter_map(|r| self.scan_stats.get(&r.id))
            .fold((0, 0u64), |(count, bytes), r| {
                (count + r.0, bytes.saturating_add(r.1))
            });
        let mut changed = false;
        let (row, _) = ui.allocate_exact_size(vec2(ui.available_width(), 40.), Sense::hover());
        s::surface(ui.painter(), row, 8, s::TOOL);
        let toggle = Rect::from_center_size(row.right_center() - vec2(32., 0.), vec2(46., 25.));
        let header = Rect::from_min_max(row.min, egui::pos2(toggle.left() - 6., row.bottom()));
        let open = state.expanded.contains(id);
        let known = self.preview.is_some()
            && rules.iter().any(|r| {
                self.preview
                    .as_ref()
                    .is_some_and(|p| p.sources.get(&r.id).is_some_and(|n| *n > 0))
            });
        let caption = if known {
            format!("{title} · {count} · {}", size(bytes, ru))
        } else {
            title.into()
        };
        if s::button(
            ui,
            header,
            ui.id().with((id, "details")),
            &caption,
            Some(if open { Icon::Down } else { Icon::Right }),
            true,
            s::TOOL,
            15.,
        )
        .clicked()
        {
            if open {
                state.expanded.remove(id);
            } else {
                state.expanded.insert(id);
            }
        }
        if s::switch(
            ui,
            toggle,
            ui.id().with((id, "group")),
            title,
            enabled,
            !available.is_empty() && self.busy.is_none(),
        )
        .on_hover_text(tr(ru, "Включить в анализ", "Include in analysis"))
        .clicked()
        {
            for r in available {
                if enabled {
                    self.selection.selected.remove(&r.id);
                } else {
                    self.selection.selected.insert(r.id.clone());
                }
            }
            changed = true;
        }
        if state.expanded.contains(id) {
            if id == "thumbnail" {
                ui.label(tr(
                    ru,
                    "Предпросмотр. Эскизы очищаются отдельно.",
                    "Preview. Thumbnails are cleaned separately.",
                ));
            }
            if id == "temporaries" {
                ui.label(tr(
                    ru,
                    "Только .tmp и .temp. Учитывается возраст файла.",
                    "Only .tmp and .temp files. Minimum age applies.",
                ));
            }
            for r in &rules {
                let jobs = self
                    .smart
                    .as_ref()
                    .and_then(|state| state.roots.get(&r.id))
                    .filter(|rows| !rows.is_empty());
                let mut selected = self.selection.selected.contains(&r.id);
                let mut caption = r.title.get(ru).to_owned();
                if let Some((n, b)) = self.scan_stats.get(&r.id) {
                    caption.push_str(&format!(" · {n} · {}", size(*b, ru)));
                }
                if jobs.is_none()
                    || self.preview.as_ref().and_then(|p| p.sources.get(&r.id)) == Some(&0)
                {
                    caption.push_str(tr(
                        ru,
                        " · нет доступного источника",
                        " · source unavailable",
                    ));
                }
                let help = jobs.map_or_else(
                    || r.relative.clone(),
                    |rows| {
                        rows.iter()
                            .map(|job| job.root.display().to_string())
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                );
                if ui
                    .add_enabled(
                        jobs.is_some() && self.busy.is_none(),
                        egui::Checkbox::new(&mut selected, caption),
                    )
                    .on_hover_text(format!(
                        "{}\n{}\n{}",
                        r.description.get(ru),
                        r.warning.get(ru),
                        help
                    ))
                    .changed()
                {
                    if selected {
                        self.selection.selected.insert(r.id.clone());
                    } else {
                        self.selection.selected.remove(&r.id);
                    }
                    changed = true;
                }
                if self.scan_stats.contains_key(&r.id) && !changed {
                    egui::CollapsingHeader::new(tr(ru, "Найденные файлы", "Discovered files"))
                        .id_salt(("smart-file-list", &r.id))
                        .show(ui, |ui| self.smart_files(ui, &r.id, ru));
                }
            }
        }
        if changed {
            self.invalidate();
        }
    }

    fn smart_files(&mut self, ui: &mut Ui, rule: &str, ru: bool) {
        let Some(preview) = &self.preview else {
            return;
        };
        let ids: Vec<_> = preview
            .data
            .objects
            .iter()
            .enumerate()
            .filter(|(_, item)| preview.jobs[item.job].rule == rule)
            .map(|(i, _)| i)
            .collect();
        let mut changed = false;
        let eligible: Vec<_> = ids
            .iter()
            .copied()
            .filter(|i| preview.data.objects[*i].can_clean(&preview.jobs))
            .collect();
        if !eligible.is_empty() {
            let selected = eligible
                .iter()
                .filter(|i| !self.deselected.contains(*i))
                .count();
            let mut all = selected == eligible.len();
            let partial = selected > 0 && !all;
            if ui
                .add(
                    egui::Checkbox::new(
                        &mut all,
                        format!(
                            "{} · {selected}/{}",
                            tr(ru, "Вся группа", "Entire group"),
                            eligible.len()
                        ),
                    )
                    .indeterminate(partial),
                )
                .changed()
            {
                for i in eligible {
                    if all {
                        self.deselected.remove(&i);
                    } else {
                        self.deselected.insert(i);
                    }
                }
                changed = true;
            }
        }
        ScrollArea::vertical()
            .id_salt(rule)
            .max_height(165.)
            .show_rows(ui, 24., ids.len(), |ui, rows| {
                for row in rows {
                    let idx = ids[row];
                    let item = &preview.data.objects[idx];
                    ui.horizontal(|ui| {
                        if item.can_clean(&preview.jobs) {
                            let mut included = !self.deselected.contains(&idx);
                            if ui.checkbox(&mut included, "").changed() {
                                if included {
                                    self.deselected.remove(&idx);
                                } else {
                                    self.deselected.insert(idx);
                                }
                                changed = true;
                            }
                        }
                        ui.label(size(item.size(), ru));
                        let path = item.path.display().to_string();
                        ui.add(egui::Label::new(&path).truncate())
                            .on_hover_text(path);
                    });
                }
            });
        if changed {
            self.refresh_summary();
        }
    }

    fn smart_recycle(&self, ui: &mut Ui, ru: bool) {
        egui::CollapsingHeader::new(tr(ru, "Корзина · отдельно", "Recycle Bin · separate"))
            .id_salt("smart-recycle")
            .show(ui, |ui| {
                if let Some(rows) = self.smart.as_ref().and_then(|state| state.recycle.as_ref()) {
                    for (drive, entry) in rows {
                        let state = entry.map_or_else(
                            || tr(ru, "Недоступно", "Unavailable").into(),
                            |(count, bytes)| format!("{count} · {}", size(bytes, ru)),
                        );
                        ui.label(format!("{} · {state}", drive.display()));
                    }
                }
                ui.label(tr(
                    ru,
                    "Только оценка. Для выбора отдельных объектов откройте Корзину.",
                    "Estimate only. Open Recycle Bin to select individual objects.",
                ));
                if button(
                    ui,
                    "recycle-explorer",
                    tr(ru, "Открыть корзину", "Open Recycle Bin"),
                    Some(Icon::Trash),
                    true,
                    s::TOOL,
                ) && !cfg!(test)
                {
                    let _ = std::process::Command::new("explorer.exe")
                        .arg("shell:RecycleBinFolder")
                        .spawn();
                }
            });
    }

    fn smart_status(&self, ui: &mut Ui, ru: bool) {
        if self.busy.is_some() {
            let title = self
                .db
                .iter()
                .flat_map(|db| &db.rules)
                .find(|r| r.id == self.progress.action)
                .map_or("—", |r| r.title.get(ru));
            let operation = if self.cleaning {
                tr(ru, "Очистка", "Cleaning")
            } else {
                tr(ru, "Анализ", "Analyzing")
            };
            ui.label(format!(
                "{operation} · {title} · {} · {} · {:.1} {}",
                self.progress.found,
                size(self.progress.bytes, ru),
                self.progress.elapsed.as_secs_f32(),
                tr(ru, "с", "s")
            ));
            let (bar, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.), Sense::hover());
            crate::ui::spectrum::paint(ui, bar, None, s::CYAN);
            return;
        }
        if let Some(message) = &self.message {
            let caption = match message.as_str() {
                "CANCELLED" => tr(
                    ru,
                    "Анализ остановлен. Показаны частичные данные.",
                    "Analysis stopped. Showing partial data.",
                ),
                "PARTIAL" => tr(
                    ru,
                    "Анализ завершён с ограничениями.",
                    "Analysis completed with limits.",
                ),
                "WORKER_ERROR" => tr(
                    ru,
                    "Операция прервана. Проверьте журнал.",
                    "Operation interrupted. Check the log.",
                ),
                _ => tr(
                    ru,
                    "Не удалось сохранить результат.",
                    "Could not save the result.",
                ),
            };
            ui.colored_label(s::GOLD, caption).on_hover_text(message);
        }
        if let Some(preview) = &self.preview {
            ui.label(format!(
                "{} {} · {} · {} {} · {:.1} {}",
                tr(ru, "Найдено", "Found"),
                preview.data.objects.len(),
                size(preview.data.logical, ru),
                tr(ru, "Пропущено", "Skipped"),
                preview.data.skipped,
                preview.data.elapsed_ms as f64 / 1000.,
                tr(ru, "с", "s")
            ));
            if !preview.data.issues.is_empty() {
                ui.collapsing(tr(ru, "Журнал анализа", "Analysis log"), |ui| {
                    for item in &preview.data.issues {
                        ui.label(item);
                    }
                });
            }
        }
        if self.result_open
            && let Some(record) = &self.record
        {
            let m = &record.measures;
            let caption = if m.interrupted {
                tr(ru, "Очистка остановлена", "Cleanup stopped")
            } else {
                tr(ru, "Результат очистки", "Cleanup result")
            };
            ui.heading(RichText::new(caption).color(s::CYAN));
            ui.label(format!(
                "{} {} · {} {} · {} {}",
                tr(ru, "Удалено", "Removed"),
                m.removed,
                tr(ru, "Пропущено", "Skipped"),
                m.skipped,
                tr(ru, "Не обработано", "Unattempted"),
                m.unattempted
            ));
            ui.label(format!(
                "{} {} · {} {}",
                tr(ru, "Выбрано", "Selected"),
                size(m.chosen_logical_bytes, ru),
                tr(ru, "Удалено данных", "Data removed"),
                size(m.deleted_logical_bytes, ru)
            ));
            ui.strong(tr(ru, "Изменение свободного места", "Change in free space"));
            if m.volume_free_delta_bytes.is_empty() {
                ui.label(tr(ru, "Нет данных", "Unavailable"));
            }
            for (drive, delta) in &m.volume_free_delta_bytes {
                ui.label(format!(
                    "{drive} · {}{}",
                    if *delta < 0 { "−" } else { "+" },
                    size(delta.unsigned_abs(), ru)
                ));
            }
            if let Some(smart) = &self.smart
                && !smart.errors.is_empty()
            {
                ui.collapsing(tr(ru, "Журнал очистки", "Cleanup log"), |ui| {
                    for error in &smart.errors {
                        ui.label(error);
                    }
                });
            }
        }
    }

    fn smart_confirm(&mut self, ui: &mut Ui, root: &Path, ru: bool, conflicted: bool) {
        let Some(plan) = self.smart.as_ref().and_then(|state| state.plan.as_ref()) else {
            return;
        };
        ui.heading(tr(ru, "Подтверждение очистки", "Confirm cleanup"));
        ui.label(tr(
            ru,
            "Файлы будут удалены безвозвратно.",
            "Files will be permanently deleted.",
        ));
        let mut groups = BTreeMap::<String, BTreeMap<&str, Vec<usize>>>::new();
        let mut logical = 0u64;
        for (index, item) in plan.choices.iter().enumerate() {
            let id = plan.jobs[item.job].rule.as_str();
            let owner = self
                .db
                .iter()
                .flat_map(|d| &d.rules)
                .find(|r| r.id == id)
                .map(|r| r.application.trim())
                .filter(|v| !v.is_empty())
                .unwrap_or(id);
            groups
                .entry(owner.to_owned())
                .or_default()
                .entry(id)
                .or_default()
                .push(index);
            logical = logical.saturating_add(item.size());
        }
        let mut groups: Vec<_> = groups
            .into_iter()
            .map(|(name, cats)| {
                let total = cats
                    .values()
                    .flatten()
                    .map(|i| plan.choices[*i].size())
                    .fold(0u64, u64::saturating_add);
                (total, name, cats)
            })
            .collect();
        groups.sort_by_key(|g| std::cmp::Reverse(g.0));
        ui.label(format!(
            "{} {} · {} {} · {} · {} {}",
            tr(ru, "Приложений и источников", "Apps and sources"),
            groups.len(),
            tr(ru, "Файлов", "Files"),
            plan.choices.len(),
            size(logical, ru),
            tr(ru, "На диске (оценка)", "Allocated (estimate)"),
            size(plan.selected_estimate, ru)
        ));
        let (track, _) = ui.allocate_exact_size(vec2(ui.available_width(), 7.), Sense::hover());
        let mut x = track.left();
        for (i, (bytes, _, _)) in groups.iter().enumerate() {
            let right = (x + track.width() * (*bytes as f64 / logical.max(1) as f64) as f32)
                .min(track.right());
            let color = [
                s::CYAN,
                egui::Color32::from_rgb(110, 140, 240),
                egui::Color32::from_rgb(190, 132, 240),
                egui::Color32::from_rgb(245, 187, 87),
            ][i % 4];
            ui.painter().rect_filled(
                egui::Rect::from_min_max(
                    egui::pos2(x, track.top()),
                    egui::pos2(right, track.bottom()),
                ),
                0.,
                color,
            );
            x = right;
        }
        ScrollArea::vertical()
            .id_salt("smart-clean-plan")
            .max_height((ui.ctx().content_rect().height() - 285.).max(90.))
            .show(ui, |ui| {
                for (bytes, name, cats) in groups {
                    let count = cats.values().map(Vec::len).sum::<usize>();
                    let allocated = cats
                        .values()
                        .flatten()
                        .map(|i| plan.choices[*i].allocated())
                        .fold(0u64, u64::saturating_add);
                    let icon = self
                        .db
                        .iter()
                        .flat_map(|d| &d.rules)
                        .find(|r| cats.contains_key(r.id.as_str()))
                        .map_or(Icon::Apps, |r| match group(r) {
                            "browsers" => Icon::World,
                            "system_cache" => Icon::Chip,
                            "temporaries" => Icon::Folder,
                            "thumbnail" => Icon::Layers,
                            _ => Icon::Apps,
                        });
                    egui::CollapsingHeader::new(format!(
                        "{name} · {count} · {} · {} {}",
                        size(bytes, ru),
                        tr(ru, "на диске", "allocated"),
                        size(allocated, ru)
                    ))
                    .icon(move |ui, opening, response| {
                        icon.draw(
                            ui.painter(),
                            response.rect,
                            if opening > 0.5 { s::GOLD } else { s::CYAN },
                        );
                    })
                    .id_salt(("app", &name))
                    .show(ui, |ui| {
                        for (id, rows) in cats {
                            let title = self
                                .db
                                .iter()
                                .flat_map(|d| &d.rules)
                                .find(|r| r.id == id)
                                .map_or(id, |r| r.title.get(ru));
                            let subtotal = rows
                                .iter()
                                .map(|i| plan.choices[*i].size())
                                .fold(0u64, u64::saturating_add);
                            let allocated = rows
                                .iter()
                                .map(|i| plan.choices[*i].allocated())
                                .fold(0u64, u64::saturating_add);
                            let title = format!(
                                "{title} · {} {}",
                                tr(ru, "на диске", "allocated"),
                                size(allocated, ru)
                            );
                            egui::CollapsingHeader::new(format!(
                                "{title} · {} · {}",
                                rows.len(),
                                size(subtotal, ru)
                            ))
                            .id_salt(("rule", id))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt(("objects", id))
                                    .max_height(138.)
                                    .show_rows(ui, 22., rows.len(), |ui, range| {
                                        for i in range {
                                            let item = &plan.choices[rows[i]];
                                            let path = item.path.display().to_string();
                                            ui.add(
                                                egui::Label::new(format!(
                                                    "{} · {path}",
                                                    size(item.size(), ru)
                                                ))
                                                .truncate(),
                                            )
                                            .on_hover_text(path);
                                        }
                                    });
                            });
                        }
                    });
                    ui.add(
                        egui::ProgressBar::new((bytes as f64 / logical.max(1) as f64) as f32)
                            .desired_height(4.)
                            .fill(s::CYAN),
                    );
                }
            });
        let mut run = false;
        let mut cancel = false;
        ui.horizontal_wrapped(|ui| {
            cancel = button(
                ui,
                "cancel-plan",
                tr(ru, "Отмена", "Cancel"),
                None,
                true,
                s::TOOL,
            );
            run = button(
                ui,
                "delete",
                tr(ru, "Удалить файлы", "Delete files"),
                Some(Icon::Trash),
                !conflicted,
                s::ARCHIVE,
            );
        });
        if (run || cancel)
            && let Some(plan) = self.smart.as_mut().and_then(|state| state.plan.take())
            && run
        {
            self.begin_file_plan(ui.ctx(), plan, root);
        }
    }
}

fn selection_for(db: &Database, state: &State, recommended: bool) -> Selection {
    selection(db, &state.roots, recommended)
}

#[cfg(test)]
impl Maintenance {
    pub(crate) fn seed_smart_138(&mut self, scene: &str) {
        self.seed_fixture();
        self.open_smart();
        let objects = vec![
            Object::screenshot_fixture(r"C:\QA\Кэш\старый.tmp", 45 << 20, 1),
            Object::screenshot_fixture(r"C:\QA\Кэш\старый2.temp", 25 << 20, 2),
        ];
        let job = Job {
            rule: "user-temp".into(),
            root: r"C:\QA\Кэш".into(),
            profile: String::new(),
            age: std::time::Duration::ZERO,
            access: Access::Cleanup,
            blocked_by: &[],
            exclude: Vec::new(),
        };
        let Some(state) = &mut self.smart else {
            return;
        };
        state.roots.insert(job.rule.clone(), vec![job.clone()]);
        state.expanded.insert("temporaries");
        state.recycle = Some(vec![(r"C:\".into(), Some((2, 8192)))]);
        self.selection.selected.insert(job.rule.clone());
        if matches!(scene, "running" | "plan" | "result") {
            self.preview = Some(PreviewResult {
                jobs: vec![job],
                sources: BTreeMap::from([("user-temp".into(), 1)]),
                data: Preview {
                    objects,
                    logical: 70 << 20,
                    estimated: 70 << 20,
                    checked: 14,
                    elapsed_ms: 421,
                    ..Default::default()
                },
                recycle: state.recycle.clone(),
            });
            self.scan_stats.insert("user-temp".into(), (2, 70 << 20));
            self.refresh_summary();
        }
        match scene {
            "plan" => {
                let plan = self.file_plan(Dialog::Normal);
                self.smart.as_mut().unwrap().plan = plan;
            }
            "running" => {
                self.busy = Some(mpsc::channel().1);
                self.progress = Progress {
                    action: "user-temp".into(),
                    checked: 82,
                    found: 8,
                    bytes: 70 << 20,
                    elapsed: std::time::Duration::from_millis(1420),
                };
            }
            "result" => {
                self.record = Some(make_record(
                    Outcome {
                        planned: 2,
                        removed: 1,
                        skipped: 1,
                        chosen_logical_bytes: 70 << 20,
                        deleted_logical_bytes: 45 << 20,
                        volume_free_delta_bytes: BTreeMap::from([("C:".into(), 45 << 20)]),
                        ..Default::default()
                    },
                    70 << 20,
                    70 << 20,
                    1,
                    "smart-clean-current-user",
                    BTreeSet::from(["user-temp".into()]),
                ));
                self.result_open = true;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_selection_obeys_available_roots_and_does_not_include_special_operations() {
        let db = Database::bundled().unwrap();
        let mut maintenance = Maintenance::new_smart();
        maintenance.seed_smart_138("plan");
        let state = maintenance.smart.as_ref().unwrap();
        assert_eq!(
            selection(&db, &state.roots, false).selected,
            BTreeSet::from(["user-temp".into()])
        );
        for id in [
            "recycle",
            "windows-old",
            "component-store",
            "installer-temp",
            "chrome-history",
            "chrome-cookies",
            "archives",
        ] {
            assert!(!db.rules.iter().filter(|r| r.id == id).any(rule), "{id}");
        }
        assert!(
            db.rules
                .iter()
                .any(|r| r.id == "thumbnail" && rule(r) && !r.can_clean())
        );
    }

    #[test]
    fn confirmed_plan_keeps_exact_selection_and_partial_reports_exclude_private_paths() {
        let mut maintenance = Maintenance::new_smart();
        maintenance.seed_smart_138("plan");
        maintenance.deselected.insert(0);
        assert_eq!(
            maintenance.file_plan(Dialog::Normal).unwrap().choices.len(),
            1
        );
        let plan = maintenance.smart.as_mut().unwrap().plan.take().unwrap();
        assert_eq!(plan.choices.len(), 2);
        assert_eq!(plan.selected_estimate, 70 << 20);
        assert!(!maintenance.mutating());
        maintenance.preview.as_mut().unwrap().data.stopped = true;
        assert!(maintenance.file_plan(Dialog::Normal).is_none());
        let published = maintenance.smart_scan_evidence().unwrap();
        for file in &published {
            let text = std::str::from_utf8(&file.bytes).unwrap();
            assert!(text.contains("CANCELLED"));
            assert!(!text.contains(r"C:\QA"));
        }
    }
}
