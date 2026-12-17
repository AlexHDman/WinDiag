//! Build information and license materials in a single, bounded dialog.
use crate::about_release::{self as github, Failure, Release};
use crate::{
    portable,
    ui::{dashboard::expc_header_logo, dialog, satin},
};
use egui::{Color32, Id, Rect, RichText, Stroke, Ui, Vec2, vec2};
use std::{sync::mpsc, time::Duration};

const BUILD_DATE: &str = env!("WSD_BUILD_DATE");

const CHANGES: &[(&str, &str)] = &[
    (
        "IntelliStorage 3.0 · выбор диска, SMART и история",
        "IntelliStorage 3.0 · drive selection, SMART and history",
    ),
    (
        "Сравнение с CrystalDiskInfo и импорт из Victoria",
        "CrystalDiskInfo comparison and Victoria import",
    ),
    (
        "Единый отчёт SMART и замеров B5",
        "SMART and B5 results in one report",
    ),
];

fn tr(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}

#[derive(Default)]
pub struct AboutUi {
    pub open: bool,
    access: crate::access::ui::Settings,
    licenses: bool,
    release: Release,
    release_rx: Option<mpsc::Receiver<Release>>,
    materials_rx: Option<mpsc::Receiver<Result<portable::Prepared, String>>>,
    materials_error: Option<String>,
    catalog: Vec<Component>,
    selected: usize,
    document: Option<&'static str>,
    license: String,
}

impl AboutUi {
    pub(crate) fn open_access(&mut self) {
        self.access.open = true;
    }

    pub fn show(&mut self, ctx: &egui::Context, ru: bool) {
        self.poll(ctx);
        if self.access.open {
            self.access.show(ctx, ru);
            return;
        }
        if !self.open {
            self.licenses = false;
            return;
        }
        let size = dialog::fit(ctx.content_rect(), vec2(640., 540.));
        let light = ctx.theme() == egui::Theme::Light;
        let modal =
            dialog::modal(ctx, egui::Id::new("about_windiag"), size, light).show(ctx, |ui| {
                let rect = dialog::surface(ui, size);
                let styles = &mut ui.style_mut().text_styles;
                styles.insert(egui::TextStyle::Body, egui::FontId::proportional(15.5));
                styles.insert(egui::TextStyle::Button, egui::FontId::proportional(15.));

                let head = Rect::from_min_max(rect.min, egui::pos2(rect.right(), rect.top() + 38.));
                let body_bottom = rect.bottom()
                    - if !self.licenses && rect.width() < 520. {
                        76.
                    } else {
                        40.
                    };
                let body = Rect::from_min_max(
                    head.left_bottom() + vec2(0., 5.),
                    egui::pos2(rect.right(), body_bottom - 7.),
                );
                let footer = Rect::from_min_max(egui::pos2(rect.left(), body_bottom), rect.max);
                let title = if self.licenses {
                    tr(ru, "Лицензии", "Licenses")
                } else {
                    tr(ru, "О программе", "About")
                };
                ui.painter().text(
                    head.left_center(),
                    egui::Align2::LEFT_CENTER,
                    title,
                    egui::FontId::proportional(21.),
                    dialog::title_color(light),
                );
                let close = satin::button(
                    ui,
                    Rect::from_min_size(head.right_top() - vec2(34., 0.), vec2(34., 32.)),
                    Id::new("about-close"),
                    "×",
                    None,
                    true,
                    satin::TOOL,
                    20.,
                )
                .on_hover_text(tr(ru, "Закрыть", "Close"));
                ui.painter().hline(
                    rect.x_range(),
                    body_bottom - 4.,
                    Stroke::new(1., satin::TOOL.border),
                );
                if self.licenses {
                    self.license_view(ui, body, ru, light);
                    let back = short_button(
                        ui,
                        footer.left_top(),
                        vec2(110., 33.),
                        tr(ru, "Назад", "Back"),
                    );
                    #[cfg(test)]
                    ui.ctx()
                        .data_mut(|d| d.insert_temp(Id::new("about-test-back"), back.rect));
                    if back.clicked() {
                        self.licenses = false;
                    }
                } else {
                    let mut content = dialog::region(ui, "about_body", body);
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .max_height(body.height())
                        .show(&mut content, |ui| self.version_view(ui, ru, light));
                    self.actions(ui, footer, ru);
                }
                close.clicked()
            });
        #[cfg(test)]
        ctx.data_mut(|d| d.insert_temp(Id::new("about-test-window"), modal.response.rect));
        if modal.inner || modal.should_close() {
            self.open = false;
            self.licenses = false;
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.release_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.release = result;
                    self.release_rx = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.release = Release::Error(Failure::Connection);
                    self.release_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100))
                }
            }
        }
        if let Some(rx) = &self.materials_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.materials_rx = None;
                    self.materials_error = result
                        .and_then(|prepared| {
                            crate::engine::shell_open_in(&prepared.root.join("licenses"), None)?;
                            crate::engine::shell_open_in(
                                &prepared.root.join("PowerLab/licenses"),
                                None,
                            )
                        })
                        .err();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.materials_rx = None;
                    self.materials_error = Some("Worker disconnected".into());
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100))
                }
            }
        }
    }

    fn information(&self, ru: bool) -> String {
        format!(
            "EXPC WinDiag {}\n{}: {BUILD_DATE} UTC\nGitHub: {}\n{}",
            github::installed(),
            tr(ru, "Дата сборки", "Build date"),
            self.release.text(ru),
            crate::manifest::build_identity()
        )
    }

    fn version_view(&self, ui: &mut Ui, ru: bool, light: bool) {
        egui::CollapsingHeader::new(tr(ru, "Данные сборки", "Build identity")).show(ui, |ui| {
            ui.add(
                egui::Label::new(crate::manifest::build_identity())
                    .wrap()
                    .selectable(true),
            );
        });
        let logo = expc_header_logo(ui.ctx());
        ui.horizontal_wrapped(|ui| {
            ui.image((logo.id(), vec2(110., 42.)));
            ui.label(RichText::new("WinDiag").size(29.).strong());
            egui::Frame::new()
                .corner_radius(7)
                .fill(satin::VIOLET.bottom)
                .inner_margin(egui::Margin::symmetric(9, 4))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(github::installed())
                            .size(19.)
                            .strong()
                            .color(Color32::WHITE),
                    );
                });
        });
        ui.add_space(6.);
        ui.label(tr(
            ru,
            "Диагностика Windows и оборудования, ремонт и отчёты.",
            "Windows and hardware diagnostics, repair and reporting.",
        ));
        ui.add_space(9.);
        egui::Frame::group(ui.style())
            .inner_margin(11)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let date = if ru {
                    crate::report_facts::display_date(BUILD_DATE)
                } else {
                    BUILD_DATE.to_owned()
                };
                ui.label(format!(
                    "{} · {date} UTC",
                    tr(ru, "Дата сборки", "Build date")
                ));
                ui.label(format!(
                    "{} · {}",
                    tr(ru, "Установлена", "Installed"),
                    github::installed()
                ));
                ui.horizontal_wrapped(|ui| {
                    ui.strong(tr(
                        ru,
                        "Последний стабильный выпуск",
                        "Latest stable release",
                    ));
                    if matches!(self.release, Release::Checking) {
                        ui.spinner();
                    }
                    ui.label(self.release.text(ru));
                });
                if let Release::Stable(record) = &self.release {
                    ui.horizontal_wrapped(|ui| {
                        ui.hyperlink_to(tr(ru, "Открыть выпуск ↗", "Open release ↗"), &record.page);
                        if let Some(url) = &record.download {
                            ui.hyperlink_to(
                                tr(ru, "Скачать WinDiag.exe ↗", "Download WinDiag.exe ↗"),
                                url,
                            );
                        }
                    });
                    if !record.notes.is_empty() {
                        egui::CollapsingHeader::new(tr(
                            ru,
                            "Примечания к выпуску",
                            "Release notes",
                        ))
                        .show(ui, |ui| {
                            ui.label(&record.published);
                            ui.label(&record.notes);
                        });
                    }
                }
            });
        ui.add_space(12.);
        ui.label(
            RichText::new(tr(ru, "Что нового", "What's new"))
                .size(23.)
                .strong()
                .color(dialog::title_color(light)),
        );
        for &(a, b) in CHANGES {
            ui.label(format!("• {}", tr(ru, a, b)));
        }
    }

    fn actions(&mut self, ui: &mut Ui, rect: Rect, ru: bool) {
        let labels = [
            tr(ru, "Проверить обновления", "Check for updates"),
            tr(ru, "Скопировать сведения", "Copy details"),
            tr(ru, "Доступ", "Access"),
            tr(ru, "Лицензии", "Licenses"),
        ];
        let gap = 6.;
        let wide = rect.width() >= 520.;
        let available = rect.width() - 3. * gap;
        let sizes = if wide {
            [
                available * 0.33,
                available * 0.33,
                available * 0.16,
                available * 0.18,
            ]
        } else {
            [(rect.width() - gap) / 2.; 4]
        };
        let mut x = rect.left();
        for (i, title) in labels.into_iter().enumerate() {
            if !wide && i == 2 {
                x = rect.left();
            }
            let y = rect.top() + if !wide && i >= 2 { 35. } else { 0. };
            let target = Rect::from_min_size(egui::pos2(x, y), vec2(sizes[i], 33.));
            let response = satin::button(
                ui,
                target,
                Id::new(("about-action", i)),
                title,
                None,
                i != 0 || self.release_rx.is_none(),
                if i == 0 { satin::BLUE } else { satin::TOOL },
                14.,
            );
            #[cfg(test)]
            ui.ctx()
                .data_mut(|d| d.insert_temp(Id::new(("about-test-action", i)), response.rect));
            if response.clicked() {
                match i {
                    0 => self.check_updates(ui.ctx()),
                    1 => ui.ctx().copy_text(self.information(ru)),
                    2 => self.open_access(),
                    3 => self.open_licenses(),
                    _ => unreachable!(),
                }
            }
            x += sizes[i] + gap;
        }
    }

    fn check_updates(&mut self, ctx: &egui::Context) {
        self.release = Release::Checking;
        let (tx, rx) = mpsc::channel();
        self.release_rx = Some(rx);
        let ctx = ctx.clone();
        #[cfg(not(test))]
        let fetch = github::fetch;
        #[cfg(test)]
        let fetch = github::fixture;
        std::thread::spawn(move || {
            let _ = tx.send(fetch());
            ctx.request_repaint();
        });
    }

    fn open_licenses(&mut self) {
        if self.catalog.is_empty() {
            self.catalog = components();
            self.choose_component(0);
        }
        self.licenses = true;
    }

    fn choose_component(&mut self, index: usize) {
        self.selected = index;
        self.document = self.catalog[index].documents().next();
        self.license = self
            .document
            .and_then(portable::license_document)
            .unwrap_or_default();
    }

    fn license_view(&mut self, ui: &mut Ui, body: Rect, ru: bool, light: bool) {
        let (list, detail) = dialog::split(body, 520., 184., 126.);
        let mut nav = dialog::region(ui, "license_nav", list);
        let mut selection = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .max_height(list.height())
            .show(&mut nav, |ui| {
                for (i, component) in self.catalog.iter().enumerate() {
                    if ui
                        .add(egui::Button::selectable(i == self.selected, &component.name).wrap())
                        .clicked()
                    {
                        selection = Some(i);
                    }
                }
            });
        if let Some(i) = selection {
            self.choose_component(i);
        }
        let mut child = dialog::region(ui, "license_details", detail);
        let component = &self.catalog[self.selected];
        let mut open_files = false;
        let mut document = None;
        egui::ScrollArea::vertical()
            .id_salt(self.selected)
            .auto_shrink([false, false])
            .max_height(detail.height())
            .show(&mut child, |ui| {
                ui.label(
                    RichText::new(&component.name)
                        .size(20.)
                        .strong()
                        .color(dialog::title_color(light)),
                );
                if let Some(version) = &component.version {
                    ui.label(format!("{} · {version}", tr(ru, "Версия", "Version")));
                }
                let license = component.license.as_deref().unwrap_or(tr(
                    ru,
                    "См. уведомления",
                    "See notices",
                ));
                ui.label(format!("{} · {license}", tr(ru, "Лицензия", "License")));
                if self.selected == 0 {
                    ui.label(portable::license_text(ru));
                    ui.hyperlink_to("TechAPI · CC BY-SA 4.0", crate::cpu_catalog::TECHAPI);
                    ui.hyperlink_to(
                        "Creative Commons BY-SA 4.0",
                        "https://creativecommons.org/licenses/by-sa/4.0/",
                    );
                    ui.hyperlink_to("Blender Open Data · CC0", crate::cpu_catalog::BLENDER);
                    ui.hyperlink_to(
                        "Creative Commons CC0",
                        "https://creativecommons.org/publicdomain/zero/1.0/",
                    );
                }
                if let Some(url) = &component.source {
                    ui.hyperlink_to(tr(ru, "Исходный проект ↗", "Source project ↗"), url);
                }
                if component.documents().count() > 1 {
                    egui::ComboBox::from_id_salt("license_document")
                        .selected_text(self.document.map(file_name).unwrap_or_default())
                        .show_ui(ui, |ui| {
                            for name in component.documents() {
                                if ui
                                    .selectable_label(self.document == Some(name), file_name(name))
                                    .clicked()
                                {
                                    document = Some(name);
                                }
                            }
                        });
                }
                egui::CollapsingHeader::new(tr(ru, "Подробнее", "Details")).show(ui, |ui| {
                    for name in &component.files {
                        ui.label(*name);
                        if name.ends_with(".json")
                            && let Some(text) = portable::license_document(name)
                        {
                            ui.collapsing(file_name(name), |ui| {
                                ui.label(text);
                            });
                        }
                    }
                    open_files = ui
                        .add_enabled(
                            self.materials_rx.is_none(),
                            egui::Button::new(tr(
                                ru,
                                "Открыть полные материалы и исходники",
                                "Open complete materials and sources",
                            )),
                        )
                        .clicked();
                    if self.materials_rx.is_some() {
                        ui.spinner();
                    }
                    if let Some(error) = &self.materials_error {
                        ui.label(tr(
                            ru,
                            "Не удалось открыть материалы",
                            "Could not open materials",
                        ))
                        .on_hover_text(error);
                    }
                });
                if !self.license.is_empty() {
                    ui.separator();
                    ui.label(&self.license);
                }
            });
        if let Some(name) = document {
            self.document = Some(name);
            self.license = portable::license_document(name).unwrap_or_default();
        }
        if open_files && !cfg!(test) {
            let (tx, rx) = mpsc::channel();
            self.materials_rx = Some(rx);
            let ctx = ui.ctx().clone();
            std::thread::spawn(move || {
                let _ = tx.send(portable::prepare());
                ctx.request_repaint();
            });
        }
    }
}

fn short_button(ui: &mut Ui, pos: egui::Pos2, size: Vec2, text: &str) -> egui::Response {
    satin::button(
        ui,
        Rect::from_min_size(pos, size),
        Id::new("about-back"),
        text,
        None,
        true,
        satin::TOOL,
        15.,
    )
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

#[derive(Default)]
struct Component {
    name: String,
    version: Option<String>,
    license: Option<String>,
    source: Option<String>,
    files: Vec<&'static str>,
}

impl Component {
    fn documents(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.files
            .iter()
            .copied()
            .filter(|name| !name.ends_with(".json") && !name.ends_with(".zip"))
    }
}

fn components() -> Vec<Component> {
    let mut keys = std::collections::BTreeMap::<&str, Vec<&'static str>>::new();
    for (path, _) in portable::license_entries() {
        let mut parts = path.split('/').rev();
        parts.next();
        keys.entry(parts.next().unwrap_or("licenses"))
            .or_default()
            .push(path);
    }
    let hardware = portable::license_document("licenses/hardware/DEPENDENCIES.json")
        .and_then(|s| serde_json::from_str::<Vec<serde_json::Value>>(&s).ok())
        .unwrap_or_default();
    let mut entries = vec![Component {
        name: "WinDiag / PowerLab".into(),
        license: None,
        files: keys.remove("hardware").unwrap_or_default(),
        ..Default::default()
    }];
    for (folder, files) in keys {
        let mut entry = Component {
            name: folder.to_owned(),
            files,
            ..Default::default()
        };
        if let Some(provenance) = entry
            .files
            .iter()
            .find(|p| p.ends_with("/PROVENANCE.json"))
            .and_then(|p| portable::license_document(p))
            .and_then(|p| serde_json::from_str::<serde_json::Value>(&p).ok())
        {
            entry.name = provenance["name"].as_str().unwrap_or(folder).to_owned();
            entry.version = provenance["version"].as_str().map(str::to_owned);
            entry.license = provenance["license"].as_str().map(str::to_owned);
            entry.source = provenance["repository"]
                .as_str()
                .filter(|u| u.starts_with("https://"))
                .map(str::to_owned);
        } else if let Some((name, version)) = folder
            .rsplit_once('-')
            .filter(|(_, v)| v.as_bytes().first().is_some_and(u8::is_ascii_digit))
        {
            entry.name = name.to_owned();
            entry.version = Some(version.to_owned());
            let package = format!("{name}/{version}");
            entry.license = hardware
                .iter()
                .find(|v| v["package"].as_str() == Some(&package))
                .and_then(|v| v["declared_license"].as_str())
                .map(str::to_owned);
            if name == "Microsoft.NETCore.App" {
                entry.license = Some("MIT".into());
            }
        }
        entries.push(entry);
    }
    entries[1..].sort_by_cached_key(|e| e.name.to_ascii_lowercase());
    entries
}

#[cfg(test)]
impl AboutUi {
    pub(crate) fn preview_release(&mut self, live: bool) {
        self.release = if live {
            github::fetch()
        } else {
            github::fixture()
        };
    }
    pub(crate) fn preview_licenses(&mut self) {
        self.open_licenses();
        if let Some(i) = self.catalog.iter().position(|p| p.name == "egui") {
            self.choose_component(i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn about_buttons_fit_and_switch_in_place_at_each_dpi() {
        use egui::{Event, Modifiers, PointerButton, Pos2, RawInput};
        for ru in [true, false] {
            for dpi in [1., 1.25, 1.5] {
                let ctx = egui::Context::default();
                ctx.set_pixels_per_point(dpi);
                crate::ui::fonts::install(&ctx);
                let client = Rect::from_min_size(Pos2::ZERO, vec2(1366., 768.) / dpi);
                let mut about = AboutUi {
                    open: true,
                    ..Default::default()
                };
                let draw = |about: &mut AboutUi, events: Vec<Event>| {
                    let mut output = ctx.run_ui(
                        RawInput {
                            screen_rect: Some(client),
                            events,
                            ..Default::default()
                        },
                        |_| about.show(&ctx, ru),
                    );
                    output.textures_delta.clear();
                };
                let get = |name: Id| ctx.data(|d| d.get_temp::<Rect>(name)).unwrap();
                let id = Id::new("about-test-window");
                draw(&mut about, vec![]);
                draw(&mut about, vec![]);
                let first = get(id);
                assert!(client.contains_rect(first), "{first:?}");
                assert!((first.width() - 640.).abs() <= 2., "{first:?}");
                for i in 0..4 {
                    assert!(first.contains_rect(get(Id::new(("about-test-action", i as usize)))));
                }
                let click = |about: &mut AboutUi, id| {
                    let pos = get(id).center();
                    for pressed in [true, false] {
                        draw(
                            about,
                            vec![
                                Event::PointerMoved(pos),
                                Event::PointerButton {
                                    pos,
                                    button: PointerButton::Primary,
                                    pressed,
                                    modifiers: Modifiers::NONE,
                                },
                            ],
                        );
                    }
                    draw(about, vec![]);
                };
                click(&mut about, Id::new(("about-test-action", 3_usize)));
                assert!(about.licenses);
                assert_eq!(first, get(id));
                click(&mut about, Id::new("about-test-back"));
                assert!(!about.licenses);
                click(&mut about, Id::new(("about-test-action", 0_usize)));
                for _ in 0..50 {
                    if about.release_rx.is_none() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                    draw(&mut about, vec![]);
                }
                assert!(matches!(about.release, Release::Stable(_)));
                assert_eq!(first, get(id));
            }
        }
    }

    #[test]
    fn available_license_materials_are_all_reachable() {
        let catalog = components();
        let listed: std::collections::BTreeSet<_> = catalog
            .iter()
            .flat_map(|p| p.files.iter().copied())
            .collect();
        assert_eq!(
            listed,
            portable::license_entries().map(|(p, _)| p).collect()
        );
        let egui = catalog.iter().find(|p| p.name == "egui").unwrap();
        assert!(egui.version.is_some() && egui.license.is_some());
        let path = egui.documents().next().unwrap();
        assert!(
            portable::license_document(path)
                .is_some_and(|s| s.contains("Apache License") || s.contains("MIT License"))
        );
        assert!(!egui.documents().any(|p| p.ends_with(".json")));
    }
}
