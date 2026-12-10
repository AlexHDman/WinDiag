use super::*;
use egui::{Rect, Stroke, pos2, vec2};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum Tab {
    #[default]
    Overview,
    Smart,
    Writes,
    History,
    Maintenance,
}

fn date(raw: &str, ru: bool) -> String {
    crate::dump_manager::epoch_of_evidence(raw)
        .and_then(|e| u64::try_from(e).ok())
        .and_then(crate::ui::sysinfo::local_time_of_unix)
        .map_or_else(
            || unknown(ru).into(),
            |t| {
                if ru {
                    format!("{} {:02}:{:02}", t.date_dmy(), t.hour, t.minute)
                } else {
                    format!(
                        "{:04}-{:02}-{:02} {:02}:{:02}",
                        t.year, t.month, t.day, t.hour, t.minute
                    )
                }
            },
        )
}

fn rate(v: Option<f64>, ru: bool) -> String {
    v.map_or_else(
        || unknown(ru).into(),
        |v| format!("{:.2} {}", v / 1048576., tr(ru, "МиБ/с", "MiB/s")),
    )
}

fn graph(ui: &mut Ui, values: &[Option<f64>], color: Color32) {
    let Some(top) = values.iter().flatten().copied().reduce(f64::max) else {
        return;
    };
    if values.len() < 2 {
        return;
    }
    let (rect, _) = ui.allocate_exact_size(
        vec2(ui.available_width().max(20.), 52.),
        egui::Sense::hover(),
    );
    let plot = rect.shrink2(vec2(5., 4.));
    ui.painter().rect_stroke(
        rect,
        6,
        Stroke::new(1., satin::TOOL.border),
        egui::StrokeKind::Inside,
    );
    let point = |i: usize, v: f64| {
        pos2(
            plot.left() + plot.width() * i as f32 / (values.len() - 1) as f32,
            plot.bottom() - plot.height() * (v / top.max(0.01)).clamp(0., 1.) as f32,
        )
    };
    for (i, pair) in values.windows(2).enumerate() {
        if let [Some(a), Some(b)] = pair {
            ui.painter()
                .line_segment([point(i, *a), point(i + 1, *b)], Stroke::new(2., color));
        }
    }
}

fn spectrum(ui: &mut Ui, fraction: Option<f32>, color: Color32) {
    let (r, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width().max(20.), 4.),
        egui::Sense::hover(),
    );
    crate::ui::spectrum::paint(ui, r, fraction, color);
}

fn action(ui: &mut Ui, label: &str, enabled: bool) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(label)
            .min_size(egui::vec2(32., 32.))
            .corner_radius(6),
    )
}

pub(crate) fn scoped_style(ui: &mut Ui, light: bool) {
    let s = ui.style_mut();
    s.visuals = if light {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    for (role, size) in [
        (egui::TextStyle::Heading, 24.),
        (egui::TextStyle::Body, 16.5),
        (egui::TextStyle::Button, 15.5),
    ] {
        s.text_styles.insert(role, egui::FontId::proportional(size));
    }
    if !light {
        s.visuals.override_text_color = Some(satin::TEXT);
        for (widget, colors) in [
            (&mut s.visuals.widgets.inactive, satin::TOOL),
            (&mut s.visuals.widgets.hovered, satin::CONTROL),
            (&mut s.visuals.widgets.active, satin::VIOLET),
        ] {
            widget.weak_bg_fill = colors.top;
            widget.bg_stroke = egui::Stroke::new(1., colors.border);
        }
    }
}

impl Window {
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        ru: bool,
        elevated: bool,
        other_work: bool,
    ) -> bool {
        if !self.open {
            return false;
        }
        if self.running() || self.busy_read() || self.monitor.running() {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        use crate::ui::dialog;
        let size = dialog::fit(ctx.content_rect(), vec2(1040., 652.));
        let light = self.light || ctx.theme() == egui::Theme::Light;
        let modal =
            dialog::modal(ctx, egui::Id::new("drive_optimization"), size, light).show(ctx, |ui| {
                let rect = dialog::surface(ui, size);
                scoped_style(ui, light);
                let head = Rect::from_min_size(rect.min, vec2(rect.width(), 40.));
                let close = ui
                    .put(
                        Rect::from_min_size(head.right_top() - vec2(35., 0.), vec2(35., 34.)),
                        egui::Button::new("×"),
                    )
                    .on_hover_text(tr(ru, "Закрыть", "Close"))
                    .clicked();
                let refresh =
                    Rect::from_min_size(head.right_top() - vec2(148., 0.), vec2(103., 34.));
                let enabled = !self.busy_read() && !self.running() && !self.monitor.running();
                if ui
                    .scope_builder(egui::UiBuilder::new().max_rect(refresh), |ui| {
                        ui.add_enabled_ui(enabled, |ui| {
                            ui.put(refresh, egui::Button::new(tr(ru, "Обновить", "Refresh")))
                        })
                        .inner
                    })
                    .inner
                    .clicked()
                {
                    self.refresh(true);
                }
                let mut title = dialog::region(
                    ui,
                    "drive_header",
                    Rect::from_min_max(head.min, pos2(refresh.left() - 7., head.bottom())),
                );
                title.add(
                    egui::Label::new(
                        RichText::new(if rect.width() >= 740. {
                            tr(
                                ru,
                                "Накопители · Состояние и обслуживание",
                                "Drives · Health and maintenance",
                            )
                        } else {
                            tr(ru, "Состояние и обслуживание", "Health and maintenance")
                        })
                        .strong()
                        .size(20.)
                        .color(dialog::title_color(light)),
                    )
                    .wrap(),
                );
                let dock_height =
                    if self.staged.is_some() || self.running() || self.selected_receipt().is_some()
                    {
                        92.
                    } else {
                        32.
                    };
                let split = rect.bottom() - dock_height;
                for y in [head.bottom(), split] {
                    ui.painter()
                        .hline(rect.x_range(), y, Stroke::new(1., satin::TOOL.border));
                }
                let body = Rect::from_min_max(
                    head.left_bottom() + vec2(0., 6.),
                    pos2(rect.right(), split - 6.),
                );
                let (drives, details) = dialog::split(body, 750., 221., 52.);
                let mut selector = dialog::region(ui, "drive_selector", drives);
                if elevated && let Some(detail) = self.panel(ru).detail {
                    selector.collapsing(
                        tr(ru, "Диагностика источников", "Inventory diagnostics"),
                        |ui| {
                            ui.add(egui::Label::new(detail).wrap().selectable(true));
                        },
                    );
                }
                if body.width() >= 750. {
                    selector.strong(tr(ru, "Физические диски", "Physical drives"));
                    egui::ScrollArea::vertical()
                        .max_height(selector.available_height())
                        .auto_shrink([false, false])
                        .show(&mut selector, |ui| self.choose_from(ui, ru));
                } else {
                    let selected = self.selected_disk().map_or_else(
                        || tr(ru, "Выберите диск", "Select a drive").into(),
                        |d| disk_name(d, ru),
                    );
                    egui::ComboBox::from_id_salt("compact_disks")
                        .width(selector.available_width() - 8.)
                        .selected_text(selected)
                        .show_ui(&mut selector, |ui| self.choose_from(ui, ru));
                }
                let mut data = dialog::region(ui, "drive_content", details);
                self.scroll_details(&mut data, details.height(), ru, elevated, other_work);
                let mut dock = dialog::region(
                    ui,
                    "drive_dock",
                    Rect::from_min_max(pos2(rect.left(), split + 6.), rect.max),
                );
                let confirmed = egui::ScrollArea::vertical()
                    .max_height(dock_height - 6.)
                    .show(&mut dock, |ui| self.dock(ui, ru, other_work))
                    .inner;
                (close, confirmed)
            });
        if modal.inner.0 || modal.should_close() {
            self.staged = None;
            self.open = false;
            if let Some(id) = self.return_focus.take() {
                ctx.memory_mut(|m| m.request_focus(id));
            }
            return false;
        }
        modal.inner.1
    }

    fn choose_from(&mut self, ui: &mut Ui, ru: bool) {
        let Some(s) = &self.snapshot else { return };
        let mut next = None;
        for disk in &s.disks {
            let picked = self.selected_disk().is_some_and(|d| d.index == disk.index);
            let enabled = !self.running() && !self.monitor.running() && self.inventory_rx.is_none();
            let (rect, _) = ui.allocate_exact_size(
                vec2(ui.available_width().min(216.), 68.),
                egui::Sense::hover(),
            );
            let response = ui.interact(
                rect,
                ui.id().with(("drive-card", disk.index)),
                if enabled {
                    egui::Sense::click()
                } else {
                    egui::Sense::hover()
                },
            );
            response.widget_info(|| {
                egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, disk_name(disk, ru))
            });
            let light = self.light || ui.ctx().theme() == egui::Theme::Light;
            let text_color = if light {
                Color32::from_rgb(18, 43, 61)
            } else {
                satin::TEXT
            };
            let mut card = if picked { satin::CONTROL } else { satin::CARD };
            if light {
                card.top = if picked {
                    Color32::from_rgb(207, 235, 244)
                } else {
                    Color32::from_rgb(241, 247, 250)
                };
                card.bottom = card.top;
            }
            satin::surface(ui.painter(), rect, 9, card);
            let icon = if disk.bus == "NVMe" {
                satin::Icon::Chip
            } else if disk.media == Media::Ssd {
                satin::Icon::Layers
            } else {
                satin::Icon::Drive
            };
            icon.draw(
                ui.painter(),
                Rect::from_min_size(rect.min + vec2(8., 9.), vec2(22., 22.)),
                satin::INFO,
            );
            let h = disk.key.as_ref().and_then(|key| self.health.get(key));
            let letters = s
                .volumes
                .iter()
                .filter(|v| {
                    v.disk_index == Some(disk.index)
                        && v.disk_key == disk.key
                        && !v.letter.is_empty()
                })
                .map(|v| format!("{}:", v.letter))
                .collect::<Vec<_>>()
                .join(" ");
            let capacity = format!(
                "{} · {} {}",
                media(disk.media, ru),
                size(Some(disk.size), ru),
                letters
            );
            let temp = h
                .and_then(|h| h.temperature_c)
                .map_or("—".into(), |v| format!("{v:.0} °C"));
            let status = if h.is_some_and(|h| h.critical) {
                tr(ru, "Внимание", "Attention")
            } else if h.is_some_and(|h| h.status == "OK") {
                "OK"
            } else {
                tr(ru, "Нет данных", "No data")
            };
            let mut content = egui::UiBuilder::new().id_salt(("drive-labels", disk.index));
            content.max_rect = Some(Rect::from_min_max(
                rect.min + vec2(36., 6.),
                rect.max - vec2(7., 3.),
            ));
            let mut labels = ui.new_child(content);
            labels.set_clip_rect(ui.clip_rect().intersect(rect));
            labels.spacing_mut().item_spacing.y = 0.;
            for (text, size) in [
                (&disk.model, 14.),
                (&capacity, 12.),
                (&format!("{temp} · SMART {status}"), 12.),
            ] {
                labels.add(
                    egui::Label::new(RichText::new(text).size(size).color(text_color)).truncate(),
                );
            }
            if response
                .on_hover_text(format!("{}\n{capacity}", disk_name(disk, ru)))
                .clicked()
            {
                next = Some(disk.clone());
            }
        }
        if let Some(d) = next {
            self.choose(&d)
        }
    }

    fn scroll_details(
        &mut self,
        ui: &mut Ui,
        height: f32,
        ru: bool,
        elevated: bool,
        other_work: bool,
    ) {
        egui::ScrollArea::vertical()
            .id_salt(("drive_detail", &self.select.disk_key))
            .max_height(height)
            .auto_shrink([false, false])
            .show(ui, |ui| self.details(ui, ru, elevated, other_work));
    }

    fn details(&mut self, ui: &mut Ui, ru: bool, elevated: bool, other_work: bool) {
        if let Some(m) = self.notice.as_deref().or(self.inventory_error.as_deref()) {
            ui.label(error_text(m, ru));
        }
        if self.inventory_rx.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(tr(
                    ru,
                    "Читаем диски и тома…",
                    "Reading drives and volumes…",
                ));
            });
        }
        let Some(d) = self.selected_disk().cloned() else {
            ui.heading(if self.select.disk_key.is_some() {
                tr(
                    ru,
                    "Выбранный накопитель недоступен",
                    "Selected drive unavailable",
                )
            } else {
                tr(ru, "Выберите накопитель", "Select a drive")
            });
            if let Some(s) = &self.snapshot {
                let n = s.volumes.iter().filter(|v| v.disk_key.is_none()).count();
                if n > 0 {
                    fact(
                        ui,
                        tr(
                            ru,
                            "Томов с неопределённой связью",
                            "Volumes with unverified mapping",
                        ),
                        n.to_string(),
                    );
                }
            }
            return;
        };
        ui.heading(&d.model);
        fact(
            ui,
            media(d.media, ru),
            format!(
                "{} · {} · {} {}",
                d.bus,
                size(Some(d.size), ru),
                tr(ru, "Диск", "Disk"),
                d.index
            ),
        );
        let s = self.snapshot.as_ref().unwrap();
        let mut selected = None;
        ui.horizontal_wrapped(|ui| {
            for v in s.volumes.iter().filter(|v| v.disk_index == Some(d.index)) {
                let name = volume_caption(v, ru);
                let ok = v.key.is_some() && v.disk_key == d.key && d.key.is_some();
                let b = ui.add_enabled(
                    ok && !self.running() && !self.monitor.running(),
                    egui::Button::selectable(ok && v.key == self.select.volume_key, name)
                        .min_size(egui::vec2(42., 28.)),
                );
                if b.clicked() {
                    selected = v.key.clone();
                } else if !ok {
                    b.on_disabled_hover_text(&v.mapping);
                } else {
                    b.on_hover_text(volume_name(v, ru));
                }
            }
        });
        if let Some(key) = selected {
            if self.select.volume_key.as_ref() != Some(&key) {
                self.monitor.clear_target();
            }
            self.select.volume_key = Some(key);
            self.staged = None;
            self.save_selection();
        }
        if self.selected_volume().is_none() {
            ui.label(tr(
                ru,
                "Нет выбранного тома с подтверждённой связью.",
                "No selected volume with verified mapping.",
            ));
        }
        ui.horizontal_wrapped(|ui| {
            for (t, label) in [
                (Tab::Overview, tr(ru, "Обзор", "Overview")),
                (Tab::Smart, "SMART"),
                (Tab::Writes, tr(ru, "Запись", "Writes")),
                (Tab::History, tr(ru, "История", "History")),
                (Tab::Maintenance, tr(ru, "Обслуживание", "Maintenance")),
            ] {
                ui.selectable_value(&mut self.tab, t, label);
            }
        });
        ui.separator();
        match self.tab {
            Tab::Overview => self.overview(ui, &d, ru),
            Tab::Smart => self.smart_details(ui, &d, ru),
            Tab::Writes => self.write_details(ui, &d, ru, other_work),
            Tab::History => self.history_details(ui, &d, ru),
            Tab::Maintenance => self.maintenance(ui, &d, ru, elevated, other_work),
        }
    }

    fn overview(&self, ui: &mut Ui, d: &Disk, ru: bool) {
        let h = d.key.as_ref().and_then(|k| self.health.get(k));
        let v = self.selected_volume().cloned();
        let critical = h.is_some_and(|h| h.critical) || d.health_state == "Unhealthy";
        let scans = ["REALLOCATED", "PENDING", "UNCORRECTABLE", "INTERFACE_CRC"];
        ui.strong(if critical {
            tr(
                ru,
                "Сначала резервная копия и диагностика.",
                "Back up and diagnose the drive first.",
            )
        } else if d.media == Media::Hdd
            && h.is_some_and(|x| {
                x.status == "OK"
                    && scans
                        .iter()
                        .all(|k| x.errors.get(*k).is_some_and(|v| v == "0"))
            })
        {
            tr(
                ru,
                "По доступным счётчикам ошибок нет. Можно проверить фрагментацию.",
                "Available counters show no errors. You can analyze fragmentation.",
            )
        } else if h.is_some_and(|x| x.status == "OK") {
            tr(
                ru,
                "Доступные данные SMART получены.",
                "Available SMART data has been read.",
            )
        } else {
            tr(
                ru,
                "Состояние SMART пока не подтверждено.",
                "SMART status is unverified.",
            )
        });
        let mut metrics = vec![
            (
                tr(ru, "Температура", "Temperature"),
                h.and_then(|x| x.temperature_c)
                    .map_or("—".into(), |v| format!("{v:.0} °C")),
            ),
            (
                tr(ru, "Наработка", "Power-on time"),
                h.and_then(|x| x.hours.as_deref())
                    .map_or("—".into(), |v| format!("{v} {}", tr(ru, "ч", "h"))),
            ),
        ];
        if d.media == Media::Ssd {
            metrics.extend([
                (
                    tr(ru, "Израсходовано ресурса", "Endurance used"),
                    h.and_then(|x| x.used_percent)
                        .map_or("—".into(), |v| format!("{v} %")),
                ),
                (
                    tr(ru, "Оценочный остаток", "Estimated endurance left"),
                    h.and_then(|x| x.remaining_percent)
                        .map_or("—".into(), |v| format!("{v} %")),
                ),
            ]);
        }
        let light = !ui.visuals().dark_mode;
        let columns = if ui.available_width() < 360. { 1 } else { 2 };
        let width = (ui.available_width() - (columns - 1) as f32 * ui.spacing().item_spacing.x)
            / columns as f32;
        for cards in metrics.chunks(columns) {
            ui.horizontal(|ui| {
                for (label, value) in cards {
                    egui::Frame::new()
                        .fill(if light {
                            Color32::from_rgb(230, 242, 248)
                        } else {
                            satin::CARD.top
                        })
                        .stroke(Stroke::new(1., satin::TOOL.border))
                        .corner_radius(8)
                        .inner_margin(9)
                        .show(ui, |ui| {
                            ui.set_width((width - 20.).max(90.));
                            ui.label(*label);
                            ui.strong(value);
                        });
                }
            });
        }
        if let Some(v) = &v {
            let used = v
                .size
                .zip(v.free)
                .and_then(|(total, free)| total.checked_sub(free));
            fact(
                ui,
                tr(ru, "Занято / свободно", "Used / free"),
                format!("{} / {}", size(used, ru), size(v.free, ru)),
            );
            if let Some((used, total)) = used.zip(v.size).filter(|(_, total)| *total > 0) {
                let f = used as f32 / total as f32;
                spectrum(ui, Some(f), crate::ui::spectrum::space_color(f));
            }
        }
    }

    fn maintenance(&mut self, ui: &mut Ui, d: &Disk, ru: bool, elevated: bool, other_work: bool) {
        let v = self.selected_volume().cloned();
        let h = d.key.as_ref().and_then(|k| self.health.get(k));
        let snapshot = self.snapshot.as_ref().unwrap();
        if let Some(v) = &v {
            if d.media == Media::Ssd {
                fact(
                    ui,
                    tr(ru, "TRIM · поддержка тома", "TRIM · volume support"),
                    match v.trim.supported {
                        Some(true) => tr(ru, "Подтверждена", "Confirmed"),
                        Some(false) => tr(ru, "Нет", "Unsupported"),
                        None => unknown(ru),
                    },
                );
                fact(
                    ui,
                    tr(ru, "TRIM · настройка Windows", "TRIM · Windows policy"),
                    yes_no(snapshot.policy(&v.fs), ru),
                );
                let last = self.history.iter().find(|r| {
                    r.result.status == Status::Completed
                        && r.target.action == Action::ReTrim
                        && v.key.as_ref() == Some(&r.target.volume_key)
                        && v.disk_key.as_ref() == Some(&r.target.disk_key)
                });
                fact(
                    ui,
                    tr(ru, "Последний ReTRIM · WinDiag", "Last ReTRIM · WinDiag"),
                    last.map_or_else(|| unknown(ru).into(), |r| date(&r.finished_at, ru)),
                );
            }
        }
        let analyzed = self.history.iter().any(|r| {
            r.result.status == Status::Completed
                && r.target.action == Action::Analyze
                && v.as_ref().is_some_and(|v| {
                    v.key.as_ref() == Some(&r.target.volume_key)
                        && v.disk_key.as_ref() == Some(&r.target.disk_key)
                        && v.offset == Some(r.target.offset)
                        && v.letter == r.target.letter
                })
        });
        let pending = d.key.as_ref().is_some_and(|k| self.is_pending_on_disk(k));
        if pending {
            ui.label(error_text("PREVIOUS_STOP_UNVERIFIED", ru));
        }
        let known = h.is_some();
        let actions: &[Action] = match d.media {
            Media::Ssd => &[Action::ReTrim],
            Media::Hdd => &[Action::Analyze, Action::Defrag],
            Media::Unknown => &[],
        };
        let mut staged = None;
        ui.horizontal_wrapped(|ui| {
            for &a in actions {
                let p = self.current_plan(a, elevated);
                let can = a != Action::Defrag || analyzed;
                let b = action(
                    ui,
                    a.label(ru),
                    !pending
                        && !other_work
                        && !self.running()
                        && !self.monitor.running()
                        && known
                        && self.inventory_error.is_none()
                        && self.inventory_rx.is_none()
                        && p.is_ok()
                        && can,
                );
                if b.clicked() {
                    staged = p.ok()
                } else if let Err(e) = p {
                    b.on_disabled_hover_text(block_text(e, ru));
                } else if !can {
                    b.on_disabled_hover_text(tr(
                        ru,
                        "Сначала анализ фрагментации",
                        "Run fragmentation analysis first",
                    ));
                }
            }
        });
        if let Some(p) = staged {
            self.staged = Some(p);
        }
        egui::CollapsingHeader::new(tr(
            ru,
            "Настройки Windows · только чтение",
            "Windows settings · read-only",
        ))
        .show(ui, |ui| system_settings(ui, &snapshot.settings, ru));
    }

    fn smart_details(&mut self, ui: &mut Ui, d: &Disk, ru: bool) {
        let h = d.key.as_ref().and_then(|k| self.health.get(k));
        let Some(h) = h else {
            ui.label(unknown(ru));
            return;
        };
        fact(
            ui,
            tr(ru, "Источник", "Source"),
            format!("{} · {}", h.source, date(&h.at, ru)),
        );
        if h.status != "OK" {
            ui.label(if h.status == "ACCESS_DENIED" {
                tr(
                    ru,
                    "Отказано в доступе. Используйте права администратора и обновите данные.",
                    "Access denied. Use administrator rights and refresh.",
                )
            } else {
                tr(ru, "Данные SMART недоступны.", "SMART data unavailable.")
            });
        }
        if !h.ata_attributes.is_empty() {
            egui::ScrollArea::horizontal()
                .id_salt("ata_smart_columns")
                .show(ui, |ui| {
                    egui::Grid::new("ata_smart_attributes")
                        .striped(true)
                        .show(ui, |ui| {
                            for title in [
                                tr(ru, "Атрибут", "Attribute"),
                                tr(ru, "Значение", "Value"),
                                tr(ru, "Порог", "Threshold"),
                                "RAW",
                                tr(ru, "Состояние", "Status"),
                            ] {
                                ui.strong(title);
                            }
                            ui.end_row();
                            for attr in &h.ata_attributes {
                                ui.label(format!(
                                    "{} · {}",
                                    attr.id,
                                    crate::ata_smart::attribute_name(attr.id)
                                ));
                                ui.label(attr.current.to_string());
                                ui.label(attr.threshold.map_or("—".into(), |n| n.to_string()));
                                ui.label(format!("0x{:012X}", attr.raw));
                                if attr.failing() {
                                    ui.colored_label(
                                        satin::GOLD,
                                        tr(ru, "Достигнут порог", "Threshold reached"),
                                    );
                                } else {
                                    ui.label(if attr.threshold.is_some_and(|n| n > 0) {
                                        tr(ru, "Выше порога", "Above threshold")
                                    } else {
                                        tr(ru, "Нет порога", "Threshold unavailable")
                                    });
                                }
                                ui.end_row();
                            }
                        });
                });
            ui.weak(tr(
                ru,
                "Значение и порог нормализованы. RAW сохраняет код производителя.",
                "Value and threshold are normalized. RAW preserves the vendor encoding.",
            ));
        } else if let Some(warning) = h.critical_warning {
            let known = |value: Option<String>| value.unwrap_or_else(|| "—".into());
            let mut rows = vec![
                (
                    tr(ru, "Температура", "Temperature"),
                    known(h.temperature_c.map(|n| format!("{n:.1} °C"))),
                    known(h.nvme_critical_c.map(|n| format!("{n:.1} °C"))),
                    known(h.nvme_temperature_k.map(|n| format!("{n} K"))),
                    h.warnings.iter().any(|w| w == "TEMPERATURE_LIMIT"),
                ),
                (
                    tr(ru, "Резерв", "Available spare"),
                    known(h.available_spare.map(|(n, _)| format!("{n} %"))),
                    known(h.available_spare.map(|(_, n)| format!("{n} %"))),
                    known(h.available_spare.map(|(n, _)| n.to_string())),
                    h.available_spare.is_some_and(|(n, limit)| n < limit),
                ),
                (
                    tr(ru, "Израсходовано ресурса", "Percentage used"),
                    known(h.used_percent.map(|n| format!("{n} %"))),
                    "—".into(),
                    known(h.used_percent.map(|n| n.to_string())),
                    h.used_percent.is_some_and(|n| n >= 100),
                ),
                (
                    tr(ru, "Критические признаки", "Critical warning"),
                    if warning == 0 {
                        tr(ru, "Нет флагов", "No flags").into()
                    } else {
                        tr(ru, "Есть флаги", "Flags set").into()
                    },
                    "—".into(),
                    format!("0x{warning:02X}"),
                    warning != 0,
                ),
                (
                    tr(ru, "Записано контроллером", "Controller lifetime writes"),
                    size(h.written_bytes, ru),
                    "—".into(),
                    known(h.nvme_written_units.clone()),
                    false,
                ),
            ];
            rows.extend(h.errors.iter().map(|(key, value)| {
                (
                    counter_name(key, ru),
                    value.clone(),
                    "—".into(),
                    value.clone(),
                    key == "MEDIA_DATA_INTEGRITY" && value.parse::<u128>().is_ok_and(|n| n != 0),
                )
            }));
            egui::ScrollArea::horizontal()
                .id_salt("nvme_smart_columns")
                .show(ui, |ui| {
                    egui::Grid::new("nvme_smart_log")
                        .striped(true)
                        .show(ui, |ui| {
                            for title in [
                                tr(ru, "Показатель", "Metric"),
                                tr(ru, "Значение", "Value"),
                                tr(ru, "Порог", "Threshold"),
                                "RAW",
                                tr(ru, "Состояние", "Status"),
                            ] {
                                ui.strong(title);
                            }
                            ui.end_row();
                            for (name, value, limit, raw, flagged) in rows {
                                ui.label(name);
                                ui.label(value);
                                ui.label(limit);
                                ui.label(raw);
                                if flagged {
                                    ui.colored_label(satin::GOLD, tr(ru, "Внимание", "Attention"));
                                } else {
                                    ui.label("—");
                                }
                                ui.end_row();
                            }
                        });
                });
            ui.weak(tr(
                ru,
                "RAW счётчика записи · 512 000 байт на единицу NVMe.",
                "Write counter RAW · 512,000 bytes per NVMe unit.",
            ));
        } else if d.media == Media::Hdd {
            for k in ["REALLOCATED", "PENDING", "UNCORRECTABLE", "INTERFACE_CRC"] {
                fact(
                    ui,
                    counter_name(k, ru),
                    h.errors.get(k).map_or(unknown(ru), String::as_str),
                );
            }
        } else {
            if let Some(n) = h.remaining_percent {
                fact(
                    ui,
                    tr(
                        ru,
                        "Оценка остатка ресурса",
                        "Estimated remaining endurance",
                    ),
                    format!("{n} %"),
                );
            }
            if let Some((id, n)) = h.vendor_wear {
                fact(
                    ui,
                    tr(ru, "Атрибут производителя", "Vendor attribute"),
                    format!("{id}: {n}"),
                );
            }
            if let Some(wear) = h.windows_wear_reported {
                let source = if wear == 0. {
                    tr(
                        ru,
                        "Windows Wear · 0, достоверность не подтверждена",
                        "Windows Wear · 0, unverified",
                    )
                } else {
                    tr(
                        ru,
                        "Windows Wear · дополнительный источник",
                        "Windows Wear · secondary source",
                    )
                };
                fact(ui, source, format!("{wear} %"));
            }
            fact(
                ui,
                tr(ru, "Прочитано контроллером", "Controller lifetime reads"),
                size(h.read_bytes, ru),
            );
            fact(
                ui,
                tr(ru, "Записано контроллером", "Controller lifetime writes"),
                size(h.written_bytes, ru),
            );
            if let Some(cycles) = &h.power_cycles {
                fact(ui, tr(ru, "Включений", "Power cycles"), cycles);
            }
            if let Some(shutdowns) = &h.unsafe_shutdowns {
                fact(
                    ui,
                    tr(ru, "Некорректных отключений", "Unsafe shutdowns"),
                    shutdowns,
                );
            }
            for (k, v) in &h.errors {
                fact(ui, counter_name(k, ru), v);
            }
        }
        if !h.warnings.is_empty() {
            ui.label(
                h.warnings
                    .iter()
                    .map(|w| counter_name(w, ru))
                    .collect::<Vec<_>>()
                    .join(" · "),
            );
        }
        egui::CollapsingHeader::new(tr(ru, "Подробнее", "Details")).show(ui, |ui| {
            fact(ui, tr(ru, "Метка источника", "Source timestamp"), &h.at);
            fact(ui, tr(ru, "Статус", "Status"), &h.status);
            if let Some(d) = &h.detail {
                ui.label(d);
            }
        });
        if action(
            ui,
            tr(ru, "Сохранить снимок в отчёт", "Save snapshot to report"),
            true,
        )
        .clicked()
        {
            self.export_requested = true;
        }
    }

    fn write_details(&mut self, ui: &mut Ui, d: &Disk, ru: bool, other_work: bool) {
        let mut minutes = self.monitor.minutes.max(1);
        let running = self.monitor.running();
        let volume = self.selected_volume().cloned();
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(!running, |ui| {
                egui::ComboBox::from_id_salt("live_duration")
                    .selected_text(format!("{minutes} {}", tr(ru, "мин", "min")))
                    .show_ui(ui, |ui| {
                        for n in [1, 5, 15, 30] {
                            ui.selectable_value(
                                &mut minutes,
                                n,
                                format!("{n} {}", tr(ru, "мин", "min")),
                            );
                        }
                    });
            });
            if action(
                ui,
                tr(ru, "Начать наблюдение", "Start monitoring"),
                !running && !self.running() && !other_work && d.key.is_some(),
            )
            .clicked()
            {
                self.monitor.start(d, volume.as_ref(), minutes);
            }
            if action(
                ui,
                tr(ru, "Остановить", "Stop"),
                running && !self.monitor.stopping(),
            )
            .clicked()
            {
                self.monitor.stop();
            }
        });
        if !running {
            self.monitor.minutes = minutes;
        }
        let t = &self.monitor.totals;
        if t.disk_series.len() > 1 {
            ui.strong(tr(ru, "Активность диска · МиБ/с", "Disk activity · MiB/s"));
            graph(
                ui,
                &t.disk_series.iter().copied().collect::<Vec<_>>(),
                satin::INFO,
            );
        }
        fact(
            ui,
            tr(
                ru,
                "Диск · сейчас / среднее / всего",
                "Disk · current / average / total",
            ),
            format!(
                "{} / {} / {}",
                rate(t.disk_rate, ru),
                rate(t.disk_average, ru),
                size(t.disk_average.map(|_| t.disk_total), ru)
            ),
        );
        fact(
            ui,
            tr(
                ru,
                "Том · сейчас / за наблюдение",
                "Volume · current / observed total",
            ),
            format!("{} / {}", rate(t.volume_rate, ru), size(t.volume_total, ru)),
        );
        fact(
            ui,
            tr(ru, "Прошло / пропуски", "Elapsed / gaps"),
            format!(
                "{} {} · {}",
                self.monitor.elapsed.as_secs(),
                tr(ru, "с", "s"),
                t.gaps
            ),
        );
        if let Some(s) = self.monitor.result.as_deref() {
            ui.label(match s {
                "STOPPED" => tr(ru, "Остановлено", "Stopped"),
                "COMPLETED" => tr(ru, "Интервал завершён", "Interval completed"),
                _ => error_text(s, ru),
            });
        } else if self.monitor.stopping() {
            ui.label(tr(ru, "Запрошена остановка", "Stopping"));
        }
        ui.strong(tr(
            ru,
            "Запись процессов · все диски и прочий I/O",
            "Process writes · all disks and other I/O",
        ));
        let peak = t.process_rates.first().map_or(1., |p| p.2.max(1.));
        for (name, pid, v) in &t.process_rates {
            fact(ui, &format!("{name} · {pid}"), rate(Some(*v), ru));
            spectrum(ui, Some((*v / peak) as f32), satin::INFO);
        }
        if t.process_rates.is_empty() {
            ui.label(tr(
                ru,
                "Нет сопоставимых замеров процессов.",
                "No comparable process samples.",
            ));
        }
    }

    fn history_details(&self, ui: &mut Ui, d: &Disk, ru: bool) {
        let Some(key) = &d.key else { return };
        let p = self.samples.points(key);
        if let [new, old, ..] = p {
            if let Some(daily) = live::per_day(old, new) {
                fact(
                    ui,
                    tr(ru, "Оценка среднего за сутки", "Estimated daily average"),
                    format!(
                        "{:.2} {} · {} {}",
                        daily / 1073741824.,
                        tr(ru, "ГиБ/сут по интервалу", "GiB/day from an interval of"),
                        new.epoch - old.epoch,
                        tr(ru, "с", "s")
                    ),
                );
            }
        } else {
            ui.label(tr(ru, "Нужен повторный замер", "Another reading is needed"));
        }
        if let (Some(first), Some(last)) = (p.last(), p.first()) {
            fact(
                ui,
                tr(ru, "Период наблюдения", "Observation period"),
                format!(
                    "{} → {} · {} {}",
                    date(&first.at, ru),
                    date(&last.at, ru),
                    (last.epoch - first.epoch).max(0),
                    tr(ru, "с", "s")
                ),
            );
            if p.iter().filter(|v| v.temperature_c.is_some()).count() > 1 {
                ui.label(tr(ru, "Температура по замерам", "Temperature by sample"));
                graph(
                    ui,
                    &p.iter().rev().map(|v| v.temperature_c).collect::<Vec<_>>(),
                    satin::INFO,
                );
            }
        }
        egui::Grid::new("drive_smart_history")
            .striped(true)
            .show(ui, |ui| {
                for header in [
                    tr(ru, "Дата", "Date"),
                    tr(ru, "Температура", "Temperature"),
                    tr(ru, "Износ", "Endurance used"),
                    tr(ru, "Записано всего", "Lifetime writes"),
                ] {
                    ui.strong(header);
                }
                ui.end_row();
                for frame in p {
                    ui.label(date(&frame.at, ru));
                    ui.label(
                        frame
                            .temperature_c
                            .map_or("—".into(), |v| format!("{v:.0} °C")),
                    );
                    ui.label(frame.used_percent.map_or("—".into(), |v| format!("{v} %")));
                    ui.label(size(frame.written_bytes, ru));
                    ui.end_row();
                }
            });
        for r in self
            .history
            .iter()
            .filter(|r| &r.target.disk_key == key)
            .take(32)
        {
            egui::CollapsingHeader::new(format!(
                "{} · {}: · {}",
                date(&r.finished_at, ru),
                r.target.letter,
                r.target.action.label(ru)
            ))
            .id_salt(&r.id)
            .show(ui, |ui| summary(ui, r, ru));
        }
    }

    fn dock(&mut self, ui: &mut Ui, ru: bool, other_work: bool) -> bool {
        if let Some(p) = &self.staged {
            fact(
                ui,
                tr(ru, "Подтвердите действие", "Confirm operation"),
                format!(
                    "{} · {}: · {} · {}",
                    p.model,
                    p.letter,
                    p.fs,
                    p.action.label(ru)
                ),
            );
            if p.action == Action::Defrag
                && let Some(r) = self.history.iter().find(|r| {
                    r.result.status == Status::Completed
                        && r.target.action == Action::Analyze
                        && r.target.disk_key == p.disk_key
                        && r.target.volume_key == p.volume_key
                })
            {
                ui.label(format!(
                    "{} {} · {}",
                    tr(ru, "Анализ завершён", "Analysis completed"),
                    date(&r.finished_at, ru),
                    r.provider_detail.first().map_or("", String::as_str)
                ));
            }
            return ui
                .horizontal_wrapped(|ui| {
                    let yes = action(ui, tr(ru, "Выполнить", "Run"), !other_work).clicked();
                    if action(ui, tr(ru, "Отмена", "Cancel"), true).clicked() {
                        self.staged = None;
                    }
                    yes
                })
                .inner;
        }
        if let Some(a) = &self.active {
            let stage = if a.verifying {
                tr(ru, "Сверяем результат", "Verifying result")
            } else if a.cancel_requested {
                tr(ru, "Запрошена остановка", "Stopping")
            } else if a.started {
                tr(ru, "Выполняет Windows", "Running in Windows")
            } else {
                tr(ru, "Проверяем цель", "Verifying target")
            };
            let progress = a.percent.map(|v| f32::from(v) / 100.);
            let cancel = ui
                .horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "{} · {}: · {stage} · {} {}",
                        a.target.action.label(ru),
                        a.target.letter,
                        a.since.elapsed().as_secs(),
                        tr(ru, "с", "s")
                    ));
                    action(
                        ui,
                        tr(ru, "Остановить", "Stop"),
                        !a.cancel_requested && !a.verifying,
                    )
                    .clicked()
                })
                .inner;
            spectrum(ui, progress, satin::INFO);
            if cancel {
                self.cancel();
            }
        } else if let Some(r) = self.selected_receipt() {
            let caption = format!(
                "{} · {}: · {} · {}",
                finish_label(r.result.status, ru),
                r.target.letter,
                r.target.action.label(ru),
                error_text(&r.result.detail, ru)
            );
            ui.horizontal_wrapped(|ui| {
                ui.label(caption);
                if action(ui, tr(ru, "Журнал", "History"), true).clicked() {
                    self.tab = Tab::History;
                }
            });
        } else {
            ui.label(if self.monitor.running() {
                tr(
                    ru,
                    "Идёт наблюдение за записью",
                    "Write monitoring is active",
                )
            } else {
                tr(ru, "Операция не запущена", "No operation started")
            });
        }
        false
    }
}
