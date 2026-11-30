//! Local build information and explicitly requested public release metadata.
use crate::about_release::{self as github, Failure, Release};
use crate::{
    APP_VERSION, portable,
    ui::{dashboard::expc_header_logo, paint},
};
use egui::{Color32, RichText, Stroke, vec2};
use std::{sync::mpsc, time::Duration};

const BUILD_DATE: &str = env!("WSD_BUILD_DATE");
const CYAN: Color32 = Color32::from_rgb(51, 237, 243);
const WHITE: Color32 = Color32::from_rgb(238, 244, 255);
const MUTED: Color32 = Color32::from_rgb(193, 207, 237);

const CHANGES: &[(&str, &str, Color32, &str)] = &[
    (
        "Доступ к датчикам PawnIO и свежие измерения",
        "PawnIO access and live sensor readings",
        CYAN,
        "B3",
    ),
    (
        "Объяснение BSOD по каждому дампу",
        "BSOD explanation for each dump",
        CYAN,
        "B6",
    ),
    (
        "Ремонт Windows, очистка и проверка результата",
        "Windows repair, cleanup and verification",
        CYAN,
        "C",
    ),
];

fn local(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}

#[derive(Default)]
pub struct AboutUi {
    pub open: bool,
    licenses: bool,
    release: Release,
    release_rx: Option<mpsc::Receiver<Release>>,
    license_rx: Option<mpsc::Receiver<Result<portable::Prepared, String>>>,
    prepared: Option<portable::Prepared>,
    message: String,
    selected: Option<&'static str>,
    text: String,
}

impl AboutUi {
    fn poll(&mut self, ctx: &egui::Context, ru: bool) {
        if let Some(rx) = self.release_rx.as_ref() {
            match rx.try_recv() {
                Ok(release) => {
                    self.release = release;
                    self.release_rx = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.release = Release::Error(Failure::Connection);
                    self.release_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(150))
                }
            }
        }
        if let Some(rx) = self.license_rx.as_ref() {
            match rx.try_recv() {
                Ok(result) => {
                    self.license_rx = None;
                    match result {
                        Ok(value) => self.prepared = Some(value),
                        Err(error) => self.message = error,
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.license_rx = None;
                    self.message = local(
                        ru,
                        "Подготовка лицензий прервана",
                        "License preparation interrupted",
                    )
                    .into();
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(150))
                }
            }
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, ru: bool) {
        self.poll(ctx, ru);
        if !self.open {
            return;
        }
        let mut open = true;
        let bounds = ctx.content_rect().shrink(4.0);
        egui::Window::new(local(ru, "О программе", "About"))
            .id(egui::Id::new("about_windiag"))
            .open(&mut open)
            .default_size(vec2(672., 672.))
            .min_size(vec2(390., 330.))
            .constrain_to(bounds)
            .max_height((bounds.height() - 12.0).max(330.0))
            .collapsible(false)
            .resizable(true)
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(6, 15, 43))
                    .stroke(crate::ui::tokens::ACTIVE_DIAGNOSTICS_STROKE)
                    .corner_radius(12)
                    .inner_margin(egui::Margin::same(18)),
            )
            .show(ctx, |ui| {
                let actions_height = if ui.available_width() >= 630. {
                    56.
                } else {
                    106.
                };
                egui::ScrollArea::vertical()
                    .max_height((ui.available_height() - actions_height).max(154.))
                    .show(ui, |ui| {
                        self.content(ui, ru);
                        if self.licenses {
                            self.licensing(ui, ru);
                        }
                    });
                self.actions(ui, ru);
            });
        self.open = open;
    }

    fn information(&self, ru: bool) -> String {
        format!(
            "EXPC WinDiag {}\n{}: {BUILD_DATE} UTC\nGitHub: {}",
            github::installed(),
            local(ru, "Дата сборки", "Build date"),
            self.release.text(ru)
        )
    }

    fn content(&mut self, ui: &mut egui::Ui, ru: bool) {
        let logo = expc_header_logo(ui.ctx());
        ui.horizontal_wrapped(|ui| {
            ui.image((logo.id(), vec2(205., 78.2)));
            ui.label(
                RichText::new("/")
                    .color(Color32::from_rgb(44, 124, 254))
                    .size(38.),
            );
            ui.label(RichText::new("WinDiag").strong().color(WHITE).size(44.));
            let (badge, _) = ui.allocate_exact_size(vec2(82., 44.), egui::Sense::hover());
            ui.painter()
                .rect_filled(badge, 9, Color32::from_rgb(131, 23, 237));
            ui.painter().text(
                badge.center(),
                egui::Align2::CENTER_CENTER,
                github::installed(),
                egui::FontId::proportional(29.),
                Color32::WHITE,
            );
            let (r, _) = ui.allocate_exact_size(vec2(97., 44.), egui::Sense::hover());
            paint::icon_pulse(ui.painter(), r, CYAN);
        });
        ui.label(
            RichText::new(local(
                ru,
                "Диагностика Windows и оборудования, мониторинг датчиков и отчёты для клиента.",
                "Windows and hardware diagnostics, sensor monitoring and client reports.",
            ))
            .size(22.)
            .color(WHITE),
        );
        ui.add_space(12.);
        egui::Frame::new()
            .fill(Color32::from_rgb(20, 36, 75))
            .stroke(Stroke::new(1., Color32::from_rgb(58, 92, 157)))
            .corner_radius(11)
            .inner_margin(13)
            .show(ui, |ui| {
                ui.set_min_width((ui.available_width() - 1.).max(200.));
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(local(ru, "Дата сборки", "Build date"))
                            .size(19.)
                            .color(MUTED),
                    );
                    let date = if ru {
                        crate::report_facts::display_date(BUILD_DATE)
                    } else {
                        BUILD_DATE.to_owned()
                    };
                    ui.label(
                        RichText::new(format!("{date} UTC"))
                            .strong()
                            .size(19.)
                            .color(WHITE),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(local(ru, "Установлена", "Installed"))
                            .size(19.)
                            .color(MUTED),
                    );
                    ui.label(
                        RichText::new(github::installed())
                            .strong()
                            .size(19.)
                            .color(WHITE),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(local(
                            ru,
                            "Последний стабильный выпуск",
                            "Latest stable release",
                        ))
                        .size(19.)
                        .color(MUTED),
                    );
                    if matches!(self.release, Release::Checking) {
                        ui.spinner();
                    }
                    let color = if matches!(self.release, Release::Error(_)) {
                        Color32::from_rgb(255, 184, 111)
                    } else {
                        WHITE
                    };
                    ui.label(RichText::new(self.release.text(ru)).size(18.).color(color));
                });
                if let Release::Stable(record) = &self.release {
                    if !record.published.is_empty() {
                        let date = if ru {
                            crate::report_facts::display_date(&record.published)
                        } else {
                            record.published.clone()
                        };
                        ui.label(RichText::new(date).color(MUTED));
                    }
                    if !record.notes.is_empty() {
                        ui.label(&record.notes);
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.hyperlink_to(
                            local(ru, "Открыть выпуск ↗", "Open release ↗"),
                            &record.page,
                        );
                        if let Some(url) = &record.download {
                            ui.hyperlink_to(
                                local(ru, "Скачать WinDiag.exe ↗", "Download WinDiag.exe ↗"),
                                url,
                            );
                        } else {
                            ui.label(local(
                                ru,
                                "Файл WinDiag.exe в этом выпуске отсутствует",
                                "This release has no WinDiag.exe asset",
                            ));
                        }
                    });
                }
            });
        ui.add_space(11.);
        ui.label(
            RichText::new(format!(
                "{} {APP_VERSION}",
                local(ru, "Что нового в", "What's new in")
            ))
            .size(29.)
            .strong()
            .color(CYAN),
        );
        for &(a, b, tone, glyph) in CHANGES {
            ui.horizontal(|ui| {
                egui::Frame::new()
                    .stroke(Stroke::new(1.2, tone))
                    .corner_radius(5)
                    .inner_margin(egui::Margin::symmetric(4, 2))
                    .show(ui, |ui| {
                        ui.set_min_width(37.);
                        ui.label(RichText::new(glyph).size(16.).strong().color(tone));
                    });
                ui.label(RichText::new(local(ru, a, b)).size(20.).color(WHITE));
            });
            ui.add_space(5.);
        }
    }

    fn actions(&mut self, ui: &mut egui::Ui, ru: bool) {
        ui.add_space(12.);
        ui.horizontal_wrapped(|ui| {
            let update = egui::Button::new(
                RichText::new(local(ru, "↻ Проверить обновления", "↻ Check for updates"))
                    .size(19.)
                    .color(Color32::WHITE),
            )
            .min_size(vec2(205., 45.))
            .fill(Color32::from_rgb(5, 107, 225))
            .stroke(Stroke::new(1., CYAN))
            .corner_radius(9);
            if ui.add_enabled(self.release_rx.is_none(), update).clicked() {
                self.release = Release::Checking;
                let (tx, rx) = mpsc::channel();
                self.release_rx = Some(rx);
                #[cfg(not(test))]
                let task = github::fetch;
                #[cfg(test)]
                let task = || Release::NoPublished;
                std::thread::spawn(move || {
                    let _ = tx.send(task());
                });
                ui.ctx().request_repaint();
            }
            if action(ui, local(ru, "Скопировать сведения", "Copy details"), 236.).clicked()
            {
                ui.ctx().copy_text(self.information(ru));
            }
            if action(ui, local(ru, "Лицензии", "Licenses"), 141.).clicked() {
                self.licenses = !self.licenses;
                if self.licenses && self.prepared.is_none() && self.license_rx.is_none() {
                    let (tx, rx) = mpsc::channel();
                    self.license_rx = Some(rx);
                    #[cfg(not(test))]
                    std::thread::spawn(move || {
                        let _ = tx.send(portable::prepare());
                    });
                    #[cfg(test)]
                    let _ = tx.send(Err("Fixture".into()));
                }
            }
        });
    }

    fn licensing(&mut self, ui: &mut egui::Ui, ru: bool) {
        ui.separator();
        ui.label(if ru { portable::license_text() } else {
            "WinDiag / PowerLab — EXPC.\nLibreHardwareMonitorLib — MPL-2.0.\nPawnIO.Modules — LGPL-2.1-or-later. The original offline installer has separate upstream terms.\n.NET and Rust dependencies retain their notices and license files."
        });
        ui.horizontal_wrapped(|ui| {
            ui.hyperlink_to("Data from TechAPI", crate::cpu_catalog::TECHAPI);
            ui.hyperlink_to(
                "CC BY-SA 4.0",
                "https://creativecommons.org/licenses/by-sa/4.0/",
            );
            ui.label(local(
                ru,
                "Характеристики CPU. Приведены к полям WinDiag.",
                "CPU specifications adapted to the WinDiag catalog.",
            ));
        });
        ui.horizontal_wrapped(|ui| {
            ui.hyperlink_to("Blender Open Data", crate::cpu_catalog::BLENDER);
            ui.hyperlink_to("CC0", "https://creativecommons.org/publicdomain/zero/1.0/");
            ui.label(local(
                ru,
                "Средние результаты CPU-рендеринга",
                "Mean CPU rendering scores",
            ));
        });
        if self.license_rx.is_some() {
            ui.spinner();
        }
        if !self.message.is_empty() {
            ui.colored_label(Color32::YELLOW, &self.message);
        }
        if let Some(prepared) = &self.prepared {
            if ui
                .button(local(
                    ru,
                    "Открыть материалы лицензий",
                    "Open license materials",
                ))
                .clicked()
            {
                #[cfg(not(test))]
                let _ = std::process::Command::new("explorer.exe")
                    .arg(prepared.root.join("PowerLab/licenses"))
                    .spawn();
            }
            egui::ScrollArea::vertical()
                .max_height(175.)
                .id_salt("about_files")
                .show(ui, |ui| {
                    for (name, size) in portable::license_entries() {
                        if ui
                            .selectable_label(self.selected == Some(name), name)
                            .clicked()
                        {
                            self.selected = Some(name);
                            self.text = if size <= 2 * 1024 * 1024 && !name.ends_with(".zip") {
                                std::fs::read_to_string(prepared.root.join(name)).unwrap_or_else(
                                    |_| {
                                        local(
                                            ru,
                                            "Файл доступен в папке материалов.",
                                            "File available in the materials folder.",
                                        )
                                        .into()
                                    },
                                )
                            } else {
                                local(
                                    ru,
                                    "Архив доступен в папке материалов.",
                                    "Archive available in the materials folder.",
                                )
                                .into()
                            };
                        }
                    }
                });
            egui::ScrollArea::vertical()
                .max_height(215.)
                .id_salt("about_license")
                .show(ui, |ui| {
                    ui.label(&self.text);
                });
        }
    }
}

fn action(ui: &mut egui::Ui, title: &str, width: f32) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(title).size(18.).color(WHITE))
            .min_size(vec2(width, 45.))
            .fill(Color32::from_rgb(11, 26, 58))
            .stroke(Stroke::new(1., MUTED))
            .corner_radius(9),
    )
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
}
