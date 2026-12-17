use super::*;
use crate::{
    space_analysis::bytes,
    ui::{
        satin::{self, Icon},
        tokens::{ACTIVE_DIAGNOSTICS_STROKE, color as c, typography::Weight},
    },
};
use egui::{Align, Button, Frame, Rect, RichText, ScrollArea, Sense, Stroke, Ui, pos2, vec2};

const GROUPS: [(&str, &str, &str, Icon); 10] = [
    (
        "temporaries",
        "Временные файлы",
        "Temporary files",
        Icon::Trash,
    ),
    (
        "system_cache",
        "Системный кэш",
        "System caches",
        Icon::Layers,
    ),
    (
        "updates",
        "Обновления Windows",
        "Windows updates",
        Icon::Refresh,
    ),
    ("browsers", "Браузеры", "Browsers", Icon::World),
    ("applications", "Приложения", "Applications", Icon::Apps),
    ("development", "Разработка", "Development tools", Icon::Code),
    ("installers", "Драйверы", "Driver installers", Icon::Chip),
    ("recycle", "Корзина", "Recycle Bin", Icon::Trash),
    (
        "windows_old",
        "Предыдущая Windows",
        "Previous Windows",
        Icon::Windows,
    ),
    (
        "privacy",
        "Приватность",
        "History and privacy",
        Icon::Shield,
    ),
];

fn tr<'a>(ru: bool, russian: &'a str, english: &'a str) -> &'a str {
    if ru { russian } else { english }
}
fn panel() -> Frame {
    Frame::new()
        .fill(satin::ROOT)
        .stroke(Stroke::new(1., satin::CARD.border))
        .corner_radius(9)
        .inner_margin(egui::Margin::same(9))
}

fn slice(row: Rect, left: f32, right: f32) -> Rect {
    Rect::from_min_max(
        pos2(row.left() + left, row.top()),
        pos2(row.left() + right, row.bottom()),
    )
}
fn row(ui: &mut Ui, height: f32) -> Rect {
    ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover())
        .0
}

fn browser_mark(painter: &egui::Painter, rect: Rect, app: &str) {
    use egui::Color32;
    let center = rect.center();
    let radius = rect.width() * 0.45;
    let white = Color32::from_rgb(248, 250, 255);
    if app == "Google Chrome" {
        for (index, color) in [
            Color32::from_rgb(232, 67, 53),
            Color32::from_rgb(252, 193, 24),
            Color32::from_rgb(52, 168, 83),
        ]
        .into_iter()
        .enumerate()
        {
            let angle = index as f32 * std::f32::consts::TAU / 3.;
            let mut pieces = vec![center];
            pieces.extend((0..=8).map(|i| {
                center
                    + egui::Vec2::angled(angle + (i as f32 / 8.) * std::f32::consts::TAU / 3.)
                        * radius
            }));
            painter.add(egui::Shape::convex_polygon(pieces, color, Stroke::NONE));
        }
        painter.circle(
            center,
            radius * 0.48,
            Color32::from_rgb(46, 127, 241),
            Stroke::new(1., white),
        );
    } else {
        let (text, accent) = match app {
            "Microsoft Edge" => ("e", Color32::from_rgb(34, 151, 198)),
            "Mozilla Firefox" => ("F", Color32::from_rgb(250, 114, 58)),
            "Opera" => ("O", Color32::from_rgb(232, 52, 82)),
            "Opera GX" => ("GX", Color32::from_rgb(207, 51, 93)),
            "Яндекс Браузер" => ("Я", Color32::from_rgb(238, 58, 58)),
            "Brave" => ("B", Color32::from_rgb(231, 101, 49)),
            "Vivaldi" => ("V", Color32::from_rgb(219, 60, 71)),
            _ => {
                Icon::World.draw(painter, rect, satin::CYAN);
                return;
            }
        };
        painter.circle_filled(center, radius, accent);
        satin::label(
            painter,
            text,
            rect,
            14.,
            Weight::Semibold,
            white,
            Align::Center,
        );
    }
}

impl Maintenance {
    pub fn view(
        &mut self,
        ui: &mut Ui,
        area: Rect,
        ru: bool,
        root: &Path,
        conflicts: bool,
        crash_evidence: bool,
    ) -> Option<CenterOp> {
        let ctx = ui.ctx().clone();
        let wide = area.width() >= 880.;
        let dock_height = if area.width() >= 710. { 160. } else { 179. };
        let body = Rect::from_min_max(
            area.min,
            pos2(area.max.x, (area.bottom() - dock_height).max(area.top())),
        );
        let mut action = None;
        ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.set_clip_rect(body);
            ui.spacing_mut().item_spacing = vec2(12., 8.);
            if let Some(reason) = &self.blocked {
                ui.label(RichText::new(reason).color(c::YELLOW_WARNING));
                return;
            }
            if self.db.is_none() {
                ui.label(tr(
                    ru,
                    "Загрузка правил обслуживания…",
                    "Loading maintenance rules…",
                ));
                ui.spinner();
                return;
            }
            self.toolbar(ui, ru, root);
            self.hosts.view(ui, ru, root, conflicts);
            ScrollArea::vertical()
                .id_salt("maintenance_categories")
                .max_height((body.bottom() - ui.cursor().min.y - 3.).max(0.))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let query = self.query.trim().to_lowercase();
                    let groups: Vec<_> = GROUPS
                        .iter()
                        .filter(|(id, title, en, _)| {
                            query.is_empty()
                                || title.to_lowercase().contains(&query)
                                || en.to_lowercase().contains(&query)
                                || self
                                    .db
                                    .iter()
                                    .flat_map(|d| &d.rules)
                                    .any(|r| r.category == *id && self.matches(r, &query))
                        })
                        .collect();
                    let columns = if wide { 2 } else { 1 };
                    for batch in groups.chunks(columns) {
                        let rect = row(ui, 71.);
                        let width = (rect.width() - 12. * (columns - 1) as f32) / columns as f32;
                        for (i, group) in batch.iter().enumerate() {
                            let left = i as f32 * (width + 12.);
                            self.card_header(ui, slice(rect, left, left + width), group, ru);
                        }
                        for group in batch {
                            if (self.expanded.contains(group.0) || !query.is_empty())
                                && let Some(op) =
                                    self.details_group(ui, group.0, ru, &query, conflicts)
                            {
                                action = Some(op);
                            }
                        }
                        ui.add_space(5.);
                    }
                    if groups.is_empty() {
                        ui.label(tr(ru, "Совпадений нет", "No matching rules"));
                    }
                    self.archive_card(ui, ru, crash_evidence);
                    if self.expanded.contains("diagnostics") {
                        let _ = self.details_group(ui, "diagnostics", ru, "", conflicts);
                    }
                });
        });
        let dock = Rect::from_min_max(pos2(area.left(), body.bottom() + 8.), area.max);
        ui.scope_builder(egui::UiBuilder::new().max_rect(dock), |ui| {
            ui.set_clip_rect(dock);
            self.dock(ui, ru, conflicts);
        });
        self.confirm(&ctx, ru, root, conflicts);
        self.confirm_native(&ctx, ru, root, conflicts);
        self.files_window(&ctx, ru, conflicts);
        self.results(&ctx, ru);
        self.file_tools.view(&ctx, ru, conflicts || self.cleaning);
        self.startup_tools
            .view(&ctx, ru, conflicts || self.cleaning);
        action
    }

    fn matches(&self, rule: &Rule, query: &str) -> bool {
        [
            &rule.title.ru,
            &rule.title.en,
            &rule.application,
            &rule.relative,
            &rule.id,
        ]
        .iter()
        .any(|text| text.to_lowercase().contains(query))
            || self.preview.as_ref().is_some_and(|p| {
                p.jobs.iter().any(|j| {
                    j.rule == rule.id && j.root.to_string_lossy().to_lowercase().contains(query)
                })
            })
    }

    fn apply_preset(&mut self, preset: Preset) {
        if preset != Preset::Custom
            && let Some(db) = &self.db
        {
            self.selection = Selection::defaults(db, preset == Preset::Full);
            self.invalidate();
        }
        self.preset = preset;
    }

    fn toolbar(&mut self, ui: &mut Ui, ru: bool, root: &Path) {
        let area = row(ui, 41.);
        let width = area.width();
        let settings_width = width.min(144.);
        let presets = (width - settings_width - 12.).clamp(90., 460.);
        for (index, (preset, name)) in [
            (Preset::Quick, tr(ru, "Быстрое", "Quick")),
            (Preset::Full, tr(ru, "Полное", "Full")),
            (Preset::Custom, tr(ru, "Выборочное", "Custom")),
        ]
        .into_iter()
        .enumerate()
        {
            let w = presets / 3.;
            let left = index as f32 * w;
            let color = if self.preset == preset {
                satin::VIOLET
            } else {
                satin::TOOL
            };
            if satin::button(
                ui,
                slice(area, left, left + w - 3.),
                ui.id().with(("preset", index)),
                name,
                None,
                self.busy.is_none(),
                color,
                16.,
            )
            .clicked()
            {
                self.apply_preset(preset);
            }
        }
        if satin::button(
            ui,
            slice(area, width - settings_width, width),
            ui.id().with("maintenance_settings"),
            tr(ru, "Настройки", "Settings"),
            Some(Icon::Gear),
            true,
            satin::TOOL,
            16.,
        )
        .clicked()
        {
            self.settings_open = !self.settings_open;
        }
        ui.add_space(3.);
        ui.separator();
        if self.settings_open {
            let mut open = true;
            let ctx = ui.ctx().clone();
            window(
                tr(ru, "Настройки обслуживания", "Maintenance settings"),
                "maintenance_settings_panel",
                &ctx,
            )
            .open(&mut open)
            .default_width(550.)
            .show(&ctx, |ui| {
                self.settings_contents(ui, ru, root);
            });
            self.settings_open = open;
        }
        if self.host.as_ref().and_then(|h| h.servicing.pending_restart) == Some(true) {
            ui.label(
                RichText::new(tr(
                    ru,
                    "Windows ожидает перезагрузки",
                    "Windows restart pending",
                ))
                .color(satin::GOLD),
            );
        }
    }

    fn settings_contents(&mut self, ui: &mut Ui, ru: bool, root: &Path) {
        let mut changed = false;
        if let Some(host) = &self.host {
            ui.add_enabled_ui(self.busy.is_none(), |ui| {
                let disk = host
                    .volumes
                    .get(self.drive)
                    .map_or_else(|| "—".into(), |path| path.display().to_string());
                egui::ComboBox::from_id_salt("maintenance_volume")
                    .selected_text(format!("{} {disk}", tr(ru, "Диск", "Drive")))
                    .show_ui(ui, |ui| {
                        for (index, drive) in host.volumes.iter().enumerate() {
                            changed |= ui
                                .selectable_value(
                                    &mut self.drive,
                                    index,
                                    drive.display().to_string(),
                                )
                                .changed();
                        }
                    });
                let name = |profile: &discover::Profile| {
                    if profile.current {
                        tr(ru, "Текущий пользователь", "Current user").to_owned()
                    } else {
                        profile.name.clone()
                    }
                };
                egui::ComboBox::from_id_salt("maintenance_profile")
                    .selected_text(
                        host.profiles
                            .get(self.profile)
                            .map_or_else(|| "—".into(), name),
                    )
                    .show_ui(ui, |ui| {
                        for (index, profile) in host.profiles.iter().enumerate() {
                            changed |= ui
                                .selectable_value(&mut self.profile, index, name(profile))
                                .changed();
                        }
                    });
            });
        }
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.query).hint_text(tr(
                ru,
                "Поиск по названию или пути",
                "Search name or path",
            )));
            if ui
                .button(tr(ru, "Сбросить поиск", "Clear search"))
                .clicked()
            {
                self.query.clear();
            }
        });
        ui.add_enabled_ui(self.busy.is_none(), |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button(tr(ru, "Рекомендуемые", "Recommended")).clicked() {
                    self.apply_preset(Preset::Quick);
                }
                if ui
                    .button(tr(ru, "Снять выбор", "Clear selection"))
                    .clicked()
                {
                    self.selection = Selection::default();
                    self.preset = Preset::Custom;
                    changed = true;
                }
                if ui
                    .button(tr(ru, "Сохранить профиль", "Save profile"))
                    .clicked()
                {
                    self.message = Some(
                        save_profile(root, &self.selection)
                            .err()
                            .unwrap_or_else(|| tr(ru, "Профиль сохранён", "Profile saved").into()),
                    );
                }
                if ui
                    .button(tr(ru, "Восстановить профиль", "Restore profile"))
                    .clicked()
                    && let Some(selection) = load_profile(root)
                {
                    self.selection = selection;
                    self.preset = Preset::Custom;
                    changed = true;
                }
            });
        });
        if let Some(db) = &self.db {
            ui.separator();
            ui.label(format!(
                "{} {} · {}",
                tr(ru, "База правил", "Rule database"),
                db.version,
                db.rules.len()
            ));
            ui.add_enabled_ui(self.busy.is_none(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(tr(
                            ru,
                            "Импорт подписанной базы…",
                            "Import signed database…",
                        ))
                        .clicked()
                        && let crate::win_dialog::SavePick::Path(path) =
                            crate::win_dialog::open_cleanup_update(
                                root,
                                tr(ru, "Подписанная база EXPC", "Signed EXPC rules"),
                            )
                    {
                        self.update_database(ui.ctx(), root.to_path_buf(), Some(path));
                    }
                    if ui
                        .button(tr(ru, "Предыдущая база", "Previous database"))
                        .clicked()
                    {
                        self.update_database(ui.ctx(), root.to_path_buf(), None);
                    }
                });
            });
        }
        ui.label(tr(
            ru,
            "Исключения объектов доступны в предпросмотре результатов.",
            "Individual exclusions are available in the scan preview.",
        ));
        if changed {
            self.invalidate();
        }
    }

    fn tools_menu(&mut self, _ui: &mut Ui, response: &egui::Response, ru: bool) {
        let _ = egui::Popup::menu(response).show(|ui| {
            let drive = self
                .host
                .as_ref()
                .and_then(|h| h.volumes.get(self.drive))
                .map(PathBuf::as_path);
            for (index, title) in [
                tr(ru, "Поиск дубликатов", "Duplicates"),
                tr(ru, "Крупные файлы", "Large files"),
                tr(ru, "Карта диска", "Disk space map"),
            ]
            .into_iter()
            .enumerate()
            {
                if ui.button(title).clicked() {
                    self.file_tools.open_mode(index, drive);
                    ui.close();
                }
            }
            if ui
                .button(tr(ru, "Автозагрузка и ярлыки", "Startup and shortcuts"))
                .clicked()
            {
                self.startup_tools.open(ui.ctx());
                ui.close();
            }
        });
    }

    fn selection_count(&self, scope: &str, rules: &[Rule]) -> usize {
        if self.selection.disabled_scopes.contains(scope) {
            return 0;
        }
        rules.iter().filter(|r| self.selection.active(r)).count()
    }

    fn select_scope(&mut self, scope: &str, rules: &[Rule], on: bool) {
        if !on {
            self.selection.toggle_scope(scope, false);
        } else {
            let Some(host) = &self.host else { return };
            let Some(drive) = host.volumes.get(self.drive) else {
                return;
            };
            let profile = host.profiles.get(self.profile);
            let eligible: Vec<_> = rules
                .iter()
                .filter(|rule| {
                    host.build.is_some_and(|build| rule.supports(build))
                        && match rule.operation {
                            Operation::Diagnostics => false,
                            Operation::Recycle => {
                                host.recycle.get(self.drive).is_some_and(Option::is_some)
                            }
                            Operation::Delivery | Operation::Components => {
                                host.windows.as_deref().and_then(files::volume).as_ref()
                                    == Some(drive)
                            }
                            _ if cfg!(test) => true,
                            _ => !host.roots(rule, profile, drive).is_empty(),
                        }
                })
                .collect();
            if eligible.is_empty() {
                self.message = Some("SCOPE_UNAVAILABLE".into());
                return;
            }
            self.selection.enable_scope(scope, &eligible);
        }
        self.preset = Preset::Custom;
        self.invalidate();
    }

    fn expand(&mut self, key: &str) {
        if !self.expanded.remove(key) {
            self.expanded.insert(key.to_owned());
        }
    }

    fn card_header(&mut self, ui: &mut Ui, rect: Rect, group: &(&str, &str, &str, Icon), ru: bool) {
        let (id, title, en, icon) = *group;
        let rules: Vec<_> = self
            .db
            .iter()
            .flat_map(|d| &d.rules)
            .filter(|r| r.category == id)
            .cloned()
            .collect();
        let count = self.selection_count(id, &rules);
        let on = count != 0;
        let p = ui.painter().clone();
        satin::surface(&p, rect, 10, satin::CARD);
        let gap = 59.;
        let icon_size = 28.;
        icon.draw(
            &p,
            Rect::from_center_size(
                rect.left_center() + vec2(gap * 0.49, 0.),
                vec2(icon_size, icon_size),
            ),
            satin::CYAN,
        );
        p.vline(
            rect.left() + gap,
            (rect.top() + 19.)..=(rect.bottom() - 19.),
            Stroke::new(1., satin::CARD.border),
        );
        let toggle = Rect::from_center_size(rect.right_center() - vec2(86., 0.), vec2(40., 32.));
        let tx = rect.left() + gap + 12.;
        let end = (toggle.left() - 12.).max(tx + 2.);
        let main = Rect::from_min_max(pos2(tx, rect.top()), pos2(end, rect.bottom()));
        let name = tr(ru, title, en);
        satin::label(
            &p,
            name,
            main.translate(vec2(0., -11.)),
            18.,
            Weight::Semibold,
            satin::TEXT,
            Align::Min,
        );
        let shown = if ru {
            format!("Выбрано {count} из {}", rules.len())
        } else {
            format!("Selected {count} of {}", rules.len())
        };
        let found: u64 = rules
            .iter()
            .filter_map(|r| self.scan_stats.get(&r.id).map(|x| x.1))
            .sum();
        let description = match id {
            "temporaries" => tr(
                ru,
                "Остаточные файлы Windows и программ.",
                "Temporary Windows and application files.",
            ),
            "system_cache" => tr(
                ru,
                "Эскизы, DirectX и графические кэши.",
                "Thumbnails, DirectX and graphics caches.",
            ),
            "updates" => tr(
                ru,
                "Остатки загруженных обновлений.",
                "Downloaded update remnants.",
            ),
            "browsers" => tr(
                ru,
                "Кэш и временные данные браузеров.",
                "Browser cache and temporary files.",
            ),
            "applications" => tr(
                ru,
                "Временные данные установленных программ.",
                "Temporary data from installed applications.",
            ),
            "development" => tr(
                ru,
                "Кэши компиляторов и пакетов.",
                "Compiler and package caches.",
            ),
            "installers" => tr(
                ru,
                "Остатки установочных пакетов.",
                "Installer package remnants.",
            ),
            "recycle" => tr(
                ru,
                "Удалённые пользователем файлы.",
                "Files removed by the user.",
            ),
            "windows_old" => tr(
                ru,
                "Файлы предыдущей установки системы.",
                "Files from the previous Windows installation.",
            ),
            _ => tr(
                ru,
                "История и следы использования.",
                "History and usage data.",
            ),
        };
        let detail = if found > 0 {
            format!("{description} · {}", bytes(found, ru))
        } else {
            description.to_owned()
        };
        satin::label(
            &p,
            &detail,
            main.translate(vec2(0., 14.)),
            15.,
            Weight::Regular,
            satin::MUTED,
            Align::Min,
        );
        let track = Rect::from_center_size(toggle.center(), vec2(32., 17.));
        if satin::switch_with_track(
            ui,
            toggle,
            track,
            ui.id().with(("scope", id)),
            name,
            on,
            self.busy.is_none(),
        )
        .on_hover_text(shown)
        .clicked()
        {
            self.select_scope(id, &rules, !on);
        }
        let arrow = Rect::from_center_size(rect.right_center() - vec2(30., 0.), vec2(42., 38.));
        p.vline(
            rect.right() - 65.,
            (rect.top() + 24.)..=(rect.bottom() - 24.),
            Stroke::new(1., satin::CARD.border),
        );
        let glyph = if self.expanded.contains(id) {
            Icon::Down
        } else {
            Icon::Right
        };
        glyph.draw(&p, arrow.shrink(8.), satin::TEXT);
        let title_hit = Rect::from_min_max(rect.min, pos2(toggle.left() - 5., rect.bottom()));
        if ui
            .interact(title_hit, ui.id().with(("group", id)), Sense::click())
            .clicked()
            || ui
                .interact(arrow, ui.id().with(("expand", id)), Sense::click())
                .clicked()
        {
            self.expand(id);
        }
    }

    fn archive_card(&mut self, ui: &mut Ui, ru: bool, crash: bool) {
        let rect = row(ui, 84.);
        let p = ui.painter().clone();
        satin::surface(&p, rect, 11, satin::ARCHIVE);
        Icon::Shield.draw(
            &p,
            Rect::from_center_size(rect.left_center() + vec2(54., 0.), vec2(48., 48.)),
            satin::GOLD,
        );
        p.vline(
            rect.left() + 101.,
            (rect.top() + 17.)..=(rect.bottom() - 17.),
            Stroke::new(1., satin::GOLD.gamma_multiply(0.56)),
        );
        let view = Rect::from_center_size(rect.right_center() - vec2(112., 0.), vec2(195., 45.));
        let words = Rect::from_min_max(
            pos2(rect.left() + 125., rect.top()),
            pos2(view.left() - 8., rect.bottom()),
        );
        satin::label(
            &p,
            tr(ru, "Диагностические архивы", "Diagnostic archives"),
            words.translate(vec2(0., -15.)),
            23.,
            Weight::Semibold,
            satin::TEXT,
            Align::Min,
        );
        let caption = if crash {
            tr(
                ru,
                "Сохрани материалы недавнего сбоя",
                "Keep evidence from the recent failure",
            )
        } else {
            tr(
                ru,
                "Дампы и журналы исключены из очистки.",
                "Dumps and logs are excluded from cleanup.",
            )
        };
        satin::label(
            &p,
            caption,
            words.translate(vec2(0., 15.)),
            17.,
            Weight::Regular,
            satin::MUTED,
            Align::Min,
        );
        if satin::button(
            ui,
            view,
            ui.id().with("archive_view"),
            tr(ru, "Просмотреть", "View"),
            None,
            true,
            satin::ARCHIVE,
            18.,
        )
        .clicked()
        {
            self.expand("diagnostics");
        }
    }

    fn details_group(
        &mut self,
        ui: &mut Ui,
        id: &str,
        ru: bool,
        query: &str,
        conflicts: bool,
    ) -> Option<CenterOp> {
        let mut operation = None;
        let rules: Vec<_> = self
            .db
            .iter()
            .flat_map(|d| &d.rules)
            .filter(|r| r.category == id)
            .cloned()
            .collect();
        panel().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if matches!(id, "browsers" | "applications" | "development") {
                let mut apps: BTreeMap<&str, Vec<Rule>> = BTreeMap::new();
                for rule in &rules {
                    apps.entry(&rule.application)
                        .or_default()
                        .push(rule.clone());
                }
                let mut matched = false;
                for (app, group) in apps {
                    if !query.is_empty() && !group.iter().any(|r| self.matches(r, query)) {
                        continue;
                    }
                    let scope = format!("{id}:{app}");
                    let browser_ids = if id == "browsers" {
                        self.host
                            .as_ref()
                            .and_then(|host| host.browsers.get(self.profile))
                            .and_then(|items| items.get(app))
                            .cloned()
                    } else {
                        None
                    };
                    if id == "browsers" && browser_ids.is_none() {
                        continue;
                    }
                    matched = true;
                    let rect = row(ui, 39.);
                    satin::surface(ui.painter(), rect, 8, satin::TOOL);
                    let toggle =
                        Rect::from_center_size(rect.right_center() - vec2(36., 0.), vec2(49., 25.));
                    let chosen = self.selection_count(&scope, &group);
                    let caption = if let Some(ids) = &browser_ids {
                        let found: u64 = group
                            .iter()
                            .filter_map(|r| self.scan_stats.get(&r.id).map(|stats| stats.1))
                            .sum();
                        let volume = if found > 0 {
                            format!(" · {}", bytes(found, ru))
                        } else {
                            String::new()
                        };
                        format!(
                            "{app} · {} {} · {chosen}/{}{volume}",
                            ids.len(),
                            tr(ru, "проф.", "profiles"),
                            group.len()
                        )
                    } else {
                        format!("{app} · {chosen}/{}", group.len())
                    };
                    let title = Rect::from_min_max(
                        rect.min + vec2(if browser_ids.is_some() { 44. } else { 12. }, 0.),
                        pos2(toggle.left() - 9., rect.bottom()),
                    );
                    if browser_ids.is_some() {
                        browser_mark(
                            ui.painter(),
                            Rect::from_center_size(
                                rect.left_center() + vec2(24., 0.),
                                vec2(25., 25.),
                            ),
                            app,
                        );
                    }
                    let expanded = self.expanded.contains(&scope);
                    if satin::button(
                        ui,
                        title,
                        ui.id().with((&scope, "open")),
                        &caption,
                        Some(if expanded { Icon::Down } else { Icon::Right }),
                        true,
                        satin::TOOL,
                        16.,
                    )
                    .clicked()
                    {
                        self.expand(&scope);
                    }
                    if satin::switch(
                        ui,
                        toggle,
                        ui.id().with((&scope, "state")),
                        app,
                        chosen > 0,
                        self.busy.is_none(),
                    )
                    .clicked()
                    {
                        self.select_scope(&scope, &group, chosen == 0);
                    }
                    if self.expanded.contains(&scope) || !query.is_empty() {
                        if let Some(ids) = &browser_ids {
                            let key = browser_profile_key(
                                self.host
                                    .as_ref()
                                    .and_then(|host| host.profiles.get(self.profile)),
                                app,
                            );
                            let mut current = self
                                .selection
                                .browser_profiles
                                .get(&key)
                                .cloned()
                                .unwrap_or_else(|| ids.iter().cloned().collect());
                            let mut change = false;
                            ui.horizontal_wrapped(|ui| {
                                ui.label(tr(ru, "Профили", "Profiles"));
                                for name in ids {
                                    let mut enabled = current.contains(name);
                                    if ui
                                        .add_enabled(
                                            self.busy.is_none(),
                                            egui::Checkbox::new(&mut enabled, name),
                                        )
                                        .changed()
                                    {
                                        if enabled {
                                            current.insert(name.clone());
                                        } else {
                                            current.remove(name);
                                        }
                                        change = true;
                                    }
                                }
                            });
                            if change {
                                self.selection.browser_profiles.insert(key, current);
                                self.preset = Preset::Custom;
                                self.invalidate();
                            }
                        }
                        for rule in &group {
                            if let Some(op) = self.rule(ui, rule, ru, conflicts) {
                                operation = Some(op);
                            }
                        }
                    }
                }
                if id == "browsers" && !matched {
                    ui.label(if query.is_empty() {
                        tr(
                            ru,
                            "Профили браузеров не найдены или недоступны.",
                            "Browser profiles were not found or could not be read.",
                        )
                    } else {
                        tr(
                            ru,
                            "В доступных профилях нет совпадений.",
                            "No matches in accessible browser profiles.",
                        )
                    });
                }
            } else {
                for rule in &rules {
                    if let Some(op) = self.rule(ui, rule, ru, conflicts) {
                        operation = Some(op);
                    }
                }
            }
        });
        operation
    }

    fn rule(&mut self, ui: &mut Ui, rule: &Rule, ru: bool, conflicts: bool) -> Option<CenterOp> {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().interact_size.y = 36.;
            ui.style_mut().text_styles.insert(egui::TextStyle::Body, egui::FontId::proportional(15.));
            let mut enabled = self.selection.selected.contains(&rule.id);
            let scan = !matches!(
                rule.operation,
                Operation::Components | Operation::Delivery | Operation::Recycle
            );
            if ui
                .add_enabled(
                    scan && self.busy.is_none(),
                    egui::Checkbox::new(&mut enabled, rule.title.get(ru)),
                )
                .on_hover_text(format!(
                    "{}\n{}\n{}",
                    rule.description.get(ru),
                    rule.relative,
                    rule.warning.get(ru)
                ))
                .changed()
            {
                if enabled {
                    self.selection.selected.insert(rule.id.clone());
                    self.selection.analysis_only.remove(&rule.id);
                    self.selection.toggle_scope(&rule.category, true);
                    self.selection
                        .toggle_scope(&format!("{}:{}", rule.category, rule.application), true);
                } else {
                    self.selection.selected.remove(&rule.id);
                }
                self.preset = Preset::Custom;
                self.invalidate();
            }
            ui.label(
                RichText::new(match rule.risk {
                    rules::Risk::Safe => "SAFE",
                    rules::Risk::Advanced => "ADVANCED",
                    rules::Risk::Expert => "EXPERT",
                    rules::Risk::Protected => "PROTECTED",
                })
                .small()
                .color(c::TEXT_SECONDARY),
            );
            if rule.operation==Operation::Preview {
                ui.label(tr(ru,"Только анализ","Analysis only")).on_hover_text(if rule.category=="browsers" {
                    tr(ru,"Данные хранятся в общем профиле. Для выборочного удаления используй параметры этого браузера.",
                        "The profile uses a shared store. Use this browser's settings for selective removal.")
                }else{rule.warning.get(ru)});
            }
            if let Some((count, total)) = self.scan_stats.get(&rule.id).copied() {
                if ui
                    .small_button(format!("{count} · {} ›", bytes(total, ru)))
                    .clicked()
                {
                    self.list_rule = Some(rule.id.clone());
                    self.list_filter.clear();
                    self.refresh_list();
                }
            } else if let Some(count) = self.preview.as_ref().and_then(|p| p.sources.get(&rule.id))
            {
                ui.label(if *count == 0 {
                    tr(ru, "Источник недоступен", "Source unavailable")
                } else {
                    tr(ru, "Нет подходящих файлов", "No matching files")
                });
            }
        });
        let system = self.host.as_ref().is_some_and(|host| {
            host.windows.as_deref().and_then(files::volume).as_ref() == host.volumes.get(self.drive)
        });
        match rule.operation {
            Operation::Components => {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !conflicts && system,
                            Button::new(tr(ru, "Анализ WinSxS", "Analyze WinSxS")),
                        )
                        .clicked()
                    {
                        Some(CenterOp::ComponentAnalysis)
                    } else if ui
                        .add_enabled(
                            !conflicts && system,
                            Button::new(tr(ru, "Очистить WinSxS…", "Clean WinSxS…")),
                        )
                        .clicked()
                    {
                        Some(CenterOp::ComponentCleanup)
                    } else {
                        None
                    }
                })
                .inner
            }
            Operation::WindowsOld
                if ui
                    .add_enabled(
                        !conflicts && system,
                        Button::new(tr(ru, "Инструмент Windows…", "Windows cleanup tool…")),
                    )
                    .clicked() =>
            {
                Some(CenterOp::PreviousAnalysis)
            }
            Operation::Delivery => {
                if let Some((all, complete)) = self.host.as_ref().and_then(|host| {
                    host.servicing
                        .delivery_total
                        .zip(host.servicing.delivery_complete)
                }) {
                    ui.label(format!(
                        "{} {complete}/{all}",
                        tr(ru, "Завершённые загрузки", "Completed downloads")
                    ));
                }
                if let Some(host) = &self.host
                    && let Some(drive) = host.volumes.get(self.drive)
                    && host.servicing.delivery_cleanup
                    && system
                {
                    for row in host.servicing.delivery_objects.iter().take(48) {
                        let mut on = self.delivery_choices.contains(&row.id);
                        if ui
                            .checkbox(
                                &mut on,
                                format!(
                                    "{} · {}",
                                    row.id.chars().take(14).collect::<String>(),
                                    bytes(row.bytes, ru)
                                ),
                            )
                            .changed()
                        {
                            if on {
                                self.delivery_choices.insert(row.id.clone());
                            } else {
                                self.delivery_choices.remove(&row.id);
                            }
                        }
                    }
                    let items: Vec<_> = host
                        .servicing
                        .delivery_objects
                        .iter()
                        .filter(|row| self.delivery_choices.contains(&row.id))
                        .cloned()
                        .collect();
                    if ui
                        .add_enabled(
                            !items.is_empty() && !conflicts && self.busy.is_none(),
                            Button::new(tr(
                                ru,
                                "Очистить выбранные загрузки…",
                                "Clear selected downloads…",
                            )),
                        )
                        .clicked()
                    {
                        self.native_pending = Some(native::Plan::Delivery {
                            drive: drive.clone(),
                            items,
                        });
                    }
                    if host.servicing.delivery_objects.is_empty() {
                        ui.label(tr(
                            ru,
                            "Нет подтверждённых завершённых файлов",
                            "No completed eligible files",
                        ));
                    }
                } else {
                    ui.label(tr(ru,"Штатная очистка доступна только на системном томе при наличии командлета.",
                        "Windows cleanup requires the system drive and the Delivery Optimization cmdlet."));
                }
                None
            }
            Operation::Recycle => {
                if let Some(host) = &self.host
                    && let Some(drive) = host.volumes.get(self.drive)
                    && let Some(Some((count, amount))) = host.recycle.get(self.drive)
                {
                    ui.label(format!("{count} · {}", bytes(*amount, ru)));
                    if ui
                        .add_enabled(
                            !conflicts && self.busy.is_none(),
                            Button::new(tr(
                                ru,
                                "Проверить корзину перед очисткой…",
                                "Preview Recycle Bin cleanup…",
                            )),
                        )
                        .clicked()
                    {
                        self.preview_recycle(ui.ctx(), drive.clone());
                    }
                } else {
                    ui.label(tr(
                        ru,
                        "Корзина тома недоступна",
                        "Recycle Bin for this drive is unavailable",
                    ));
                }
                if ui
                    .small_button(tr(
                        ru,
                        "Выбрать файлы в корзине",
                        "Select files in Recycle Bin",
                    ))
                    .clicked()
                    && !cfg!(test)
                {
                    let _ = std::process::Command::new("explorer.exe")
                        .arg("shell:RecycleBinFolder")
                        .spawn();
                }
                None
            }
            _ => None,
        }
    }

    fn dock(&mut self, ui: &mut Ui, ru: bool, conflicts: bool) {
        let busy = self.busy.is_some();
        let p = ui.painter().clone();
        let info = row(ui, 48.);
        satin::surface(&p, info, 8, satin::TOOL);
        let free = self
            .host
            .as_ref()
            .and_then(|h| h.free.get(self.drive))
            .and_then(|v| *v)
            .map_or_else(
                || tr(ru, "Объём недоступен", "Capacity unavailable").to_owned(),
                |value| format!("{} {}", tr(ru, "Свободно", "Free"), bytes(value, ru)),
            );
        let (selected, all) = self.db.as_ref().map_or((0, 0), |db| {
            (
                db.rules
                    .iter()
                    .filter(|r| r.general_selection() && self.selection.active(r))
                    .count(),
                db.rules.len(),
            )
        });
        Icon::Drive.draw(
            &p,
            Rect::from_center_size(info.left_center() + vec2(24., 0.), vec2(26., 26.)),
            satin::TEXT,
        );
        satin::label(
            &p,
            &free,
            slice(info, 52., info.width() * 0.46),
            18.,
            Weight::Regular,
            satin::TEXT,
            Align::Min,
        );
        let selection = if ru {
            format!("Выбрано {selected} из {all}")
        } else {
            format!("Selected {selected} of {all}")
        };
        let chosen = (info.width() * 0.23).clamp(115., 215.);
        Icon::Check.draw(
            &p,
            Rect::from_center_size(info.right_center() - vec2(chosen, 0.), vec2(25., 25.)),
            satin::TEXT,
        );
        satin::label(
            &p,
            &selection,
            slice(info, info.width() - chosen + 16., info.width() - 10.),
            18.,
            Weight::Regular,
            satin::TEXT,
            Align::Max,
        );
        if let Some(scan) = &self.preview {
            let tex = format!(
                "{} {} · {}",
                tr(ru, "Найдено / выбрано", "Found / selected"),
                bytes(scan.data.logical, ru),
                bytes(self.selected_summary.1, ru)
            );
            satin::label(
                &p,
                &tex,
                slice(info, info.width() * 0.46, info.width() - chosen - 22.),
                14.,
                Weight::Regular,
                satin::MUTED,
                Align::Center,
            );
        }
        ui.add_space(20.);
        let controls = row(ui, 55.);
        let gap = 10.;
        let slots = if busy { 6. } else { 4. };
        let tools_width = (controls.width() * 0.18).clamp(87., 149.);
        let width = (controls.width() - tools_width - (slots - 1.) * gap) / (slots - 1.);
        let allowed = !busy
            && !conflicts
            && self.selected_summary.0 > 0
            && self.preview.as_ref().is_some_and(|p| !p.data.stopped);
        let buttons = [
            (
                tr(ru, "Сканировать", "Scan"),
                Icon::Search,
                !busy && self.db.is_some() && !conflicts,
                if allowed { satin::CONTROL } else { satin::BLUE },
            ),
            (
                if self.paused {
                    tr(ru, "Продолжить", "Resume")
                } else {
                    tr(ru, "Пауза", "Pause")
                },
                if self.paused { Icon::Play } else { Icon::Pause },
                busy && self.db.is_some(),
                satin::TOOL,
            ),
            (
                tr(ru, "Остановить", "Stop"),
                Icon::Stop,
                busy && self.db.is_some(),
                satin::RED,
            ),
            (
                tr(ru, "Очистить", "Clean"),
                Icon::Broom,
                allowed,
                satin::BLUE,
            ),
            (
                tr(ru, "Отчёт", "Report"),
                Icon::Report,
                self.record.is_some() || !self.history.is_empty(),
                satin::CONTROL,
            ),
        ];
        let tools = satin::button(
            ui,
            slice(controls, controls.width() - tools_width, controls.width()),
            ui.id().with("maintenance_tools"),
            tr(ru, "Инструменты", "Tools"),
            None,
            true,
            satin::TOOL,
            16.,
        );
        self.tools_menu(ui, &tools, ru);
        let visible = buttons
            .into_iter()
            .enumerate()
            .filter(|(i, _)| busy || !matches!(i, 1 | 2));
        for (position, (i, (title, icon, enabled, color))) in visible.enumerate() {
            let x = position as f32 * (width + gap);
            let clicked = satin::button(
                ui,
                slice(controls, x, x + width),
                ui.id().with(("maintenance_action", i)),
                title,
                (width > 110.).then_some(icon),
                enabled,
                color,
                if width < 140. { 15. } else { 21. },
            )
            .clicked();
            if clicked {
                match i {
                    0 => self.scan(ui.ctx()),
                    1 => {
                        self.paused = !self.paused;
                        self.control.pause(self.paused);
                    }
                    2 => self.stop(),
                    3 => self.pending = Some(Dialog::Normal),
                    4 => self.result_open = true,
                    _ => {}
                }
            }
        }
        let status = if busy && self.db.is_some() {
            let title = self
                .db
                .iter()
                .flat_map(|d| &d.rules)
                .find(|r| r.id == self.progress.action)
                .map_or("", |r| r.title.get(ru));
            Some(format!(
                "{title} · {} / {} · {} · {:.1} s",
                self.progress.checked,
                self.progress.found,
                bytes(self.progress.bytes, ru),
                self.progress.elapsed.as_secs_f32()
            ))
        } else if let Some(message) = &self.message {
            Some(
                match message.as_str() {
                    "CANCELLED" => tr(ru, "Сканирование остановлено", "Scan cancelled"),
                    "PARTIAL" => tr(
                        ru,
                        "Предпросмотр неполный. Есть пропуски.",
                        "Some objects could not be previewed.",
                    ),
                    "WORKER_ERROR" => tr(
                        ru,
                        "Фоновая операция прервалась",
                        "Background operation ended unexpectedly",
                    ),
                    "RECYCLE_UNAVAILABLE" => tr(
                        ru,
                        "Состав корзины не подтверждён. Выберите файлы в Проводнике.",
                        "Recycle Bin contents could not be verified. Select files in Explorer.",
                    ),
                    "RECYCLE_PROTECTED" => tr(
                        ru,
                        "В корзине есть папки, защищённые файлы или объекты неизвестного типа.",
                        "Recycle Bin contains folders, protected files, or unverified object types.",
                    ),
                    "RECYCLE_EMPTY" => tr(ru, "Корзина пуста", "Recycle Bin is empty"),
                    "SCOPE_UNAVAILABLE" => tr(ru,"Для выбранного диска или профиля источник недоступен.","Source unavailable for this drive or profile."),
                    other => other,
                }
                .to_owned(),
            )
        } else {
            self.record.as_ref().map(|r| {
                let delta: i64 = r.measures.volume_free_delta_bytes.values().copied().sum();
                format!(
                    "{} {} · {} · {} {delta:+} B",
                    tr(ru, "Удалено файлов", "Removed"),
                    r.measures.removed,
                    bytes(r.measures.deleted_logical_bytes, ru),
                    tr(ru, "изменение свободного места", "free space changed by")
                )
            })
        };
        if let Some(status) = status {
            ui.label(RichText::new(status).color(if busy { satin::MUTED } else { satin::GOLD }));
        }
    }

    fn confirm(&mut self, ctx: &egui::Context, ru: bool, root: &Path, conflicts: bool) {
        let Some(kind) = self.pending else { return };
        let mut open = true;
        let mut run = false;
        window(
            tr(ru, "Подтверждение очистки", "Confirm cleanup"),
            "cleanup_confirm",
            ctx,
        )
        .open(&mut open)
        .resizable(false)
        .show(ctx, |ui| {
            ui.set_max_width(420.);
            let line = match kind {
                Dialog::Normal => format!(
                    "{} {} · {}.",
                    tr(ru, "Удалить выбранные файлы?", "Delete selected files?"),
                    self.selected_summary.0,
                    bytes(self.selected_summary.1, ru)
                ),
                Dialog::Diagnostic => format!(
                    "{} {}.",
                    tr(
                        ru,
                        "Удалить отдельные диагностические файлы?",
                        "Delete selected diagnostic files?"
                    ),
                    self.chosen_diagnostics.len()
                ),
            };
            ui.label(line);
            ui.label(tr(
                ru,
                "Удаление необратимо. Отсутствующие и изменённые объекты будут пропущены.",
                "Deletion is permanent. Missing or changed objects will be skipped.",
            ));
            run = ui
                .add_enabled(
                    !conflicts,
                    Button::new(tr(ru, "Удалить файлы", "Delete files")),
                )
                .clicked();
        });
        if run || !open {
            self.pending = None;
        }
        if run && !conflicts {
            self.begin(ctx, kind, root);
        }
    }

    fn confirm_native(&mut self, ctx: &egui::Context, ru: bool, root: &Path, conflicts: bool) {
        let Some(plan) = self.native_pending.as_ref() else {
            return;
        };
        let (count, amount) = plan.totals();
        let title = match plan {
            native::Plan::Recycle { drive, .. } => format!(
                "{} {}",
                tr(ru, "Очистить всю корзину диска", "Empty the Recycle Bin on"),
                drive.display()
            ),
            native::Plan::Delivery { .. } => tr(
                ru,
                "Удалить выбранные файлы кэша",
                "Delete selected cached files",
            )
            .into(),
        };
        let mut open = true;
        let mut run = false;
        window(
            tr(
                ru,
                "Подтверждение очистки Windows",
                "Confirm Windows cleanup",
            ),
            "native_cleanup_confirm",
            ctx,
        )
        .open(&mut open)
        .resizable(false)
        .show(ctx, |ui| {
            ui.label(title);
            ui.label(format!("{count} · {}", bytes(amount, ru)));
            if let native::Plan::Recycle { items, .. } = plan {
                ScrollArea::vertical().max_height(200.).show_rows(
                    ui,
                    18.,
                    items.len(),
                    |ui, rows| {
                        for index in rows {
                            ui.label(items[index].display_name());
                        }
                    },
                );
            }
            ui.label(tr(
                ru,
                "Windows повторно проверит доступность. Операция необратима.",
                "Availability is checked again. This operation is permanent.",
            ));
            run = ui
                .add_enabled(
                    !conflicts && self.busy.is_none(),
                    Button::new(tr(ru, "Подтвердить", "Confirm")),
                )
                .clicked();
        });
        if run && let Some(plan) = self.native_pending.take() {
            self.begin_native(ctx, plan, root);
        }
        if !open {
            self.native_pending = None;
        }
    }

    fn files_window(&mut self, ctx: &egui::Context, ru: bool, conflicts: bool) {
        if self.list_rule.is_none() || self.preview.is_none() {
            return;
        }
        let mut open = true;
        let editable = self.busy.is_none();
        window(
            tr(ru, "Найденные файлы", "Discovered files"),
            "cleanup_preview",
            ctx,
        )
        .open(&mut open)
        .default_size([720., 380.])
        .show(ctx, |ui| {
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.list_filter).hint_text(tr(
                        ru,
                        "Поиск по пути",
                        "Filter by path",
                    )),
                )
                .changed()
            {
                self.refresh_list();
            }
            let preview = self.preview.as_ref().expect("preview opened after scan");
            let mut changed = false;
            ScrollArea::vertical().max_height(320.).show_rows(
                ui,
                25.,
                self.list_ids.len(),
                |ui, rows| {
                    for row in rows {
                        let index = self.list_ids[row];
                        let item = &preview.data.objects[index];
                        let job = &preview.jobs[item.job];
                        ui.horizontal(|ui| {
                            let mut included = match job.access {
                                Access::Cleanup => !self.deselected.contains(&index),
                                Access::Diagnostic => self.chosen_diagnostics.contains(&index),
                                Access::Preview => false,
                            };
                            if ui
                                .add_enabled(
                                    editable && job.access != Access::Preview,
                                    egui::Checkbox::without_text(&mut included),
                                )
                                .changed()
                            {
                                match (job.access, included) {
                                    (Access::Cleanup, true) => {
                                        self.deselected.remove(&index);
                                    }
                                    (Access::Cleanup, false) => {
                                        self.deselected.insert(index);
                                    }
                                    (Access::Diagnostic, true) => {
                                        self.chosen_diagnostics.insert(index);
                                    }
                                    (Access::Diagnostic, false) => {
                                        self.chosen_diagnostics.remove(&index);
                                    }
                                    _ => {}
                                }
                                changed = true;
                            }
                            if ui
                                .small_button("↗")
                                .on_hover_text(tr(ru, "Открыть расположение", "Open location"))
                                .clicked()
                                && !cfg!(test)
                            {
                                let _ = crate::engine::open_containing_folder(&item.path);
                            }
                            ui.label(bytes(item.size(), ru));
                            if !job.profile.is_empty() {
                                ui.label(&job.profile);
                            }
                            ui.add(egui::Label::new(item.path.display().to_string()).truncate())
                                .on_hover_text(item.path.display().to_string());
                        });
                    }
                },
            );
            if changed {
                self.refresh_summary();
            }
            if !self.chosen_diagnostics.is_empty()
                && ui
                    .add_enabled(
                        !conflicts && editable,
                        Button::new(tr(
                            ru,
                            "Удалить выбранные архивы…",
                            "Delete selected archives…",
                        )),
                    )
                    .clicked()
            {
                self.pending = Some(Dialog::Diagnostic);
            }
        });
        if !open {
            self.list_rule = None;
        }
    }

    fn results(&mut self, ctx: &egui::Context, ru: bool) {
        let mut open = self.result_open;
        if !open {
            return;
        }
        window(
            tr(ru, "Результат обслуживания", "Maintenance result"),
            "cleanup_result",
            ctx,
        )
        .open(&mut open)
        .default_width(460.)
        .show(ctx, |ui| {
            if let Some(record) = &self.record {
                ui.label(format!(
                    "{} {} · {} {}",
                    tr(ru, "Удалено", "Removed"),
                    record.measures.removed,
                    tr(ru, "Пропущено", "Skipped"),
                    record.measures.skipped
                ));
                for (drive, delta) in &record.measures.volume_free_delta_bytes {
                    ui.label(format!(
                        "{drive} · {} {}{}",
                        tr(ru, "Изменение свободного места", "Change in free space"),
                        if *delta >= 0 { "+" } else { "−" },
                        bytes(delta.unsigned_abs(), ru)
                    ));
                }
                if !record.measures.errors.is_empty() {
                    ui.label(
                        RichText::new(record.measures.errors.join(" · ")).color(c::YELLOW_WARNING),
                    );
                }
                if ui
                    .button(tr(ru, "Включить в A6", "Include in A6"))
                    .clicked()
                {
                    self.export = Some(self.make_evidence());
                }
            }
        });
        self.result_open = open;
    }
}

pub(super) fn window(title: &str, id: &'static str, ctx: &egui::Context) -> egui::Window<'static> {
    egui::Window::new(title.to_owned())
        .id(egui::Id::new(id))
        .frame(Frame::window(&ctx.global_style()).stroke(ACTIVE_DIAGNOSTICS_STROKE))
}
