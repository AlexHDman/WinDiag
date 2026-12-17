use crate::{portable_tools as c8, space_analysis as c4};
use std::collections::HashSet;

fn repair_extra_text(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}

include!("app_space_analysis.rs");

#[derive(Default)]
struct MicrosoftToolUi {
    path: PathBuf,
    open: bool,
    state: Option<(crate::microsoft_tool::Status, String)>,
    rx: Option<Receiver<(crate::microsoft_tool::Status, String)>>,
    remember: bool,
    log_launch: bool,
}

impl MicrosoftToolUi {
    fn check(&mut self, path: PathBuf, launch: bool, remember: bool, ctx: &egui::Context) {
        if self.rx.is_some() {
            return;
        }
        self.path = path.clone();
        self.open = !launch;
        self.remember = remember;
        self.log_launch = launch;
        self.state = None;
        let (tx, rx) = std::sync::mpsc::channel();
        self.rx = Some(rx);
        let ctx = ctx.clone();
        if cfg!(test) {
            let _ = tx.send((crate::microsoft_tool::Status::Missing, String::new()));
        } else {
            std::thread::spawn(move || {
                let _ = tx.send(crate::microsoft_tool::check(&path, launch));
                ctx.request_repaint();
            });
        }
    }
}

#[derive(Default)]
struct PortableToolsUi {
    config: c8::Settings,
    microsoft: MicrosoftToolUi,
    selected_root: Option<PathBuf>,
    initialized: bool,
    message: String,
    #[cfg(test)]
    fixture_root: Option<PathBuf>,
}

impl PortableToolsUi {
    fn root(&self) -> PathBuf {
        #[cfg(test)]
        if let Some(path) = &self.fixture_root {
            return path.clone();
        }
        self.selected_root
            .clone()
            .unwrap_or_else(|| c8::root(&exe_dir()))
    }

    fn bind(&mut self, ru: bool) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        #[cfg(not(test))]
        {
            let install = exe_dir();
            match c8::selected_root(&install, &crate::app_paths::data_root(&install)) {
                Ok(path) => self.selected_root = Some(path),
                Err(err) => {
                    self.message = format!(
                        "{} · {err}",
                        repair_extra_text(
                            ru,
                            "Не удалось прочитать путь к папке программ",
                            "Could not read the tool folder path"
                        )
                    )
                }
            }
        }
        match c8::Settings::load(&self.root()) {
            Ok(settings) => self.config = settings,
            Err(err) => {
                self.message = format!(
                    "{} · {err}",
                    repair_extra_text(
                        ru,
                        "Не удалось прочитать tools.json",
                        "Could not read tools.json"
                    )
                )
            }
        }
    }

    fn remember_tool(&mut self, tool: c8::Tool, path: &Path, ru: bool) -> std::io::Result<()> {
        let config = c8::save(&self.root(), tool, path)?;
        self.message = if tool.is_disk_diagnostic() && !config.is_portable(tool) {
            repair_extra_text(
                ru,
                "Путь сохранён · файл вне папки WinDiag",
                "Path saved · file is outside the WinDiag folder",
            )
        } else {
            repair_extra_text(ru, "Путь сохранён", "Path saved")
        }
        .into();
        self.config = config;
        Ok(())
    }
}

enum C8Action {
    Hosts,
    Privacy,
    Folder(PathBuf),
    SelectFolder,
    Edit(c8::Tool, PathBuf),
    Launch(c8::Tool, PathBuf),
}

fn c8_texture(ctx: &egui::Context, tool: c8::Tool) -> Option<egui::TextureId> {
    let key = egui::Id::new(("c8-icon", tool.id));
    if let Some(handle) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(key)) {
        return Some(handle.id());
    }
    let handle = ctx.load_texture(
        format!("c8-{}", tool.id),
        tool.image()?,
        egui::TextureOptions::LINEAR,
    );
    let id = handle.id();
    ctx.data_mut(|d| d.insert_temp(key, handle));
    Some(id)
}

struct PortableTile {
    node: &'static str,
    tool_id: &'static str,
    label: &'static str,
    purpose: (&'static str, &'static str),
}

impl PortableTile {
    fn tool(&self) -> c8::Tool {
        *c8::TOOLS
            .iter()
            .find(|tool| tool.id == self.tool_id)
            .expect("C8 tool")
    }
}

const PORTABLE_TILES: [PortableTile; 18] = [
    PortableTile {
        node: "c8.aida64",
        tool_id: "aida64",
        label: "AIDA64",
        purpose: (
            "Паспорт оборудования и датчики",
            "Hardware inventory and sensors",
        ),
    },
    PortableTile {
        node: "c8.crystaldiskinfo",
        tool_id: "crystaldiskinfo",
        label: "CrystalDisk",
        purpose: ("Состояние SMART и NVMe", "SMART and NVMe health"),
    },
    PortableTile {
        node: "c8.victoria",
        tool_id: "victoria",
        label: "Victoria",
        purpose: ("Диагностика накопителей", "Drive diagnostics"),
    },
    PortableTile {
        node: "c8.lhm",
        tool_id: "lhm",
        label: "LibreMonitor",
        purpose: ("Датчики оборудования", "Hardware sensors"),
    },
    PortableTile {
        node: "c8.macrorit",
        tool_id: "diskscanner",
        label: "Disk Scanner",
        purpose: ("Проверка поверхности диска", "Disk surface scanner"),
    },
    PortableTile {
        node: "c8.auslogics_defrag",
        tool_id: "defrag",
        label: "Disk Defrag",
        purpose: ("Дефрагментация накопителей", "Disk defragmentation"),
    },
    PortableTile {
        node: "c8.auslogics_ssd",
        tool_id: "ssdoptimizer",
        label: "SSD Optimizer",
        purpose: ("Обслуживание SSD", "SSD maintenance"),
    },
    PortableTile {
        node: "c8.optimizer",
        tool_id: "optimizer",
        label: "Optimizer",
        purpose: ("Настройка Windows", "Windows configuration"),
    },
    PortableTile {
        node: "c8.bleachbit",
        tool_id: "bleachbit",
        label: "BleachBit",
        purpose: ("Очистка временных файлов", "Temporary file cleanup"),
    },
    PortableTile {
        node: "c8.cleanmgrplus",
        tool_id: "cleanmgrplus",
        label: "CleanMgr+",
        purpose: ("Очистка Windows", "Windows disk cleanup"),
    },
    PortableTile {
        node: "c8.reg_organizer",
        tool_id: "regorganizer",
        label: "Reg Organizer",
        purpose: ("Обслуживание системы", "System maintenance"),
    },
    PortableTile {
        node: "c8.dismpp",
        tool_id: "dismpp",
        label: "Dism++",
        purpose: ("Обслуживание образов Windows", "Windows image maintenance"),
    },
    PortableTile {
        node: "c8.multron",
        tool_id: "multron",
        label: "Multron",
        purpose: (
            "Предпросмотр объектов очистки Windows",
            "Preview Windows cleanup items",
        ),
    },
    PortableTile {
        node: "c8.win11debloat",
        tool_id: "win11debloat",
        label: "Win11Debloat",
        purpose: (
            "Настройка компонентов Windows",
            "Windows components configuration",
        ),
    },
    PortableTile {
        node: "c8.windows_repair_toolbox",
        tool_id: "wrt",
        label: "Repair Toolbox",
        purpose: (
            "Набор инструментов восстановления",
            "Windows repair toolkit",
        ),
    },
    PortableTile {
        node: "c8.minersearch",
        tool_id: "minersearch",
        label: "MinerSearch",
        purpose: (
            "Поиск нежелательных программ и майнеров",
            "Unwanted software and miner detection",
        ),
    },
    PortableTile {
        node: "c8.expcdelete",
        tool_id: "expcdelete",
        label: "EXPC Delete",
        purpose: ("Удаление программ", "Program uninstaller"),
    },
    PortableTile {
        node: "c8.microsoft_fix",
        tool_id: "microsoft_fix",
        label: "Microsoft Troubleshooter",
        purpose: (
            "Устранение неполадок установки и удаления",
            "Program install and uninstall troubleshooter",
        ),
    },
];

fn draw_c8_tile(
    ui: &mut egui::Ui,
    tile: &PortableTile,
    panel: egui::Rect,
    target: PathBuf,
    ru: bool,
) -> Option<C8Action> {
    use ui::satin::{self, Icon, Surface};
    let tr = |a, b| repair_extra_text(ru, a, b);
    let tool = tile.tool();
    let error = if !tool.accepts_path(&target) {
        Some(tr(
            "Этот тип файла не поддерживается",
            "This file type is unsupported",
        ))
    } else {
        match std::fs::metadata(&target) {
            Ok(meta) if meta.is_file() => None,
            Ok(_) => Some(tr(
                "Указанный путь не является файлом",
                "This path is not a file",
            )),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                Some(tr("Нет доступа к файлу", "File access denied"))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Some(tr("Файл не найден", "File not found"))
            }
            Err(_) => Some(tr("Путь недоступен", "Path unavailable")),
        }
    };
    let edit = tr("Изменить путь", "Edit path");
    let edit_rect = egui::Rect::from_min_size(
        panel.right_top() + egui::vec2(-35., 3.),
        egui::Vec2::splat(32.),
    );
    let main = ui.interact(
        egui::Rect::from_min_max(panel.min, egui::pos2(edit_rect.left(), panel.bottom())),
        egui::Id::new(("c8-launch", tool.id)),
        egui::Sense::click(),
    );
    let pencil = ui.interact(
        edit_rect,
        egui::Id::new(("c8-edit-path", tool.id)),
        egui::Sense::click(),
    );
    let edit_label = format!("{edit} · {}", tool.name);
    let action = if error.is_some() {
        tr("Указать файл", "Locate file")
    } else {
        tr("Запустить", "Launch")
    };
    main.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::WidgetType::Button,
            true,
            format!("{action} · {}", tool.name),
        )
    });
    pencil.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &edit_label));

    let id = tile.node.strip_prefix("c8.").unwrap();
    rl::record(ui, tile.node, panel, None, Some(tile.label), None, None);
    rl::record(
        ui,
        &format!("{}.launch", tile.node),
        main.rect,
        Some(&format!("portable.launch.{id}")),
        Some(tile.label),
        Some(true),
        None,
    );
    rl::record(
        ui,
        &format!("{}.edit", tile.node),
        pencil.rect,
        Some(&format!("portable.edit.{id}")),
        Some(edit),
        Some(true),
        None,
    );

    let hovered = main.contains_pointer() || pencil.contains_pointer() || pencil.has_focus();
    let pressed = ui::paint::action_pressed(ui, &main) || ui::paint::action_pressed(ui, &pencil);
    let mix = if error.is_some() {
        0.66
    } else if pressed {
        0.76
    } else if hovered {
        1.20
    } else {
        1.
    };
    let palette = Surface {
        top: satin::CARD.top.gamma_multiply(mix),
        bottom: satin::CARD.bottom.gamma_multiply(mix),
        border: if hovered {
            satin::CYAN
        } else {
            satin::CARD.border
        },
    };
    let p = ui.painter();
    satin::surface(p, panel, 9, palette);
    p.hline(
        panel.x_range().shrink(8.),
        panel.top() + 2.,
        egui::Stroke::new(1., egui::Color32::from_white_alpha(20)),
    );

    let horizontal = panel.height() <= 75.;
    let icon_center = if horizontal {
        panel.left_center() + egui::vec2(33., 0.)
    } else {
        egui::pos2(panel.center().x, panel.top() + panel.height() * 0.40)
    };
    let icon = egui::Rect::from_center_size(icon_center, egui::Vec2::splat(48.));
    let ink = if error.is_some() {
        egui::Color32::from_gray(158)
    } else {
        egui::Color32::WHITE
    };
    if let Some(icon_id) = c8_texture(ui.ctx(), tool) {
        p.image(
            icon_id,
            icon,
            egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1., 1.)),
            ink,
        );
    } else {
        // Microsoft distributes this as a cabinet, which has no embedded application icon.
        Icon::Gear.draw(
            p,
            icon.shrink(3.),
            if error.is_some() {
                satin::MUTED
            } else {
                satin::INFO
            },
        );
        p.circle_filled(icon.right_bottom() - egui::Vec2::splat(9.), 8., satin::ROOT);
        Icon::Check.draw(
            p,
            egui::Rect::from_center_size(
                icon.right_bottom() - egui::Vec2::splat(9.),
                egui::Vec2::splat(16.),
            ),
            satin::GOLD,
        );
    }
    let caption = if horizontal {
        egui::Rect::from_min_max(
            panel.min + egui::vec2(64., 3.),
            panel.max - egui::vec2(31., 3.),
        )
    } else {
        egui::Rect::from_min_max(
            egui::pos2(panel.left() + 5., panel.bottom() - 31.),
            panel.right_bottom() - egui::vec2(5., 3.),
        )
    };
    // At narrow widths the two wide actions may stack; keep the complete product
    // name available to accessibility and in the tooltip in every layout.
    let label = if horizontal && tool.id == "microsoft_fix" && caption.width() < 165. {
        "Microsoft Fix"
    } else {
        tile.label
    };
    if tool.is_diagnostic_package() && !horizontal {
        for (i, line) in ["Microsoft", "Troubleshooter"].into_iter().enumerate() {
            let top = panel.bottom() - 33. + i as f32 * 15.;
            let line_rect = egui::Rect::from_min_size(
                egui::pos2(panel.left() + 3., top),
                egui::vec2(panel.width() - 6., 16.),
            );
            satin::label(
                p,
                line,
                line_rect,
                13.,
                Weight::Semibold,
                if error.is_some() {
                    satin::MUTED
                } else {
                    satin::TEXT
                },
                egui::Align::Center,
            );
        }
    } else {
        satin::label(
            p,
            label,
            caption,
            15.,
            Weight::Semibold,
            if error.is_some() {
                satin::MUTED
            } else {
                satin::TEXT
            },
            if horizontal {
                egui::Align::Min
            } else {
                egui::Align::Center
            },
        );
    }
    {
        if pencil.hovered() || pencil.has_focus() {
            p.rect_filled(pencil.rect.shrink(1.), 6, satin::CARD.top);
        }
        Icon::Pencil.draw(
            p,
            egui::Rect::from_center_size(pencil.rect.center(), egui::Vec2::splat(17.)),
            satin::INFO,
        );
    }
    ui::paint::action_focus(p, panel, &main, 9);
    ui::paint::action_focus(p, pencil.rect, &pencil, 6);

    let reason = error.unwrap_or("");
    let mut info = format!(
        "{}\n{}\n{}",
        tool.name,
        if ru { tile.purpose.0 } else { tile.purpose.1 },
        target.display()
    );
    if !reason.is_empty() {
        info.push_str(&format!("\n{reason} · {action}"));
    }
    let mut edit_requested = pencil.on_hover_text(edit).clicked();
    main.context_menu(|ui| {
        if ui.button(edit).clicked() {
            edit_requested = true;
            ui.close();
        }
    });
    let launch = main
        .on_hover_text(info)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked();
    if edit_requested || (launch && error.is_some() && !tool.is_diagnostic_package()) {
        Some(C8Action::Edit(tool, target))
    } else {
        launch.then_some(C8Action::Launch(tool, target))
    }
}

fn draw_c8(
    ui: &mut egui::Ui,
    model: &mut PortableToolsUi,
    mut panel: rg::Rect,
    origin: egui::Pos2,
    ru: bool,
) -> (i32, Option<C8Action>) {
    use ui::satin::{self, Icon};
    const INSET: i32 = 13;
    const GAP: i32 = 8;
    const BUTTON_H: i32 = 31;
    let tr = |a, b| repair_extra_text(ru, a, b);
    model.bind(ru);
    let root = model.root();
    let available = root.is_dir();
    let title = tr("C8  Портативные программы", "C8  Portable tools");
    let buttons = [
        (
            "c8.choose_root",
            "portable.choose_root",
            tr("Выбрать папку", "Choose folder"),
        ),
        (
            "c8.open_root",
            "portable.open_root",
            tr("Открыть папку", "Open folder"),
        ),
    ];
    let widths = buttons.map(|(_, _, label)| rl::width(ui, label, 13.) + 38);
    let all_buttons = widths[0] + GAP + widths[1];
    let inner = (panel.width() - 2 * INSET).max(1);
    let inline = rl::width(ui, title, 18.) + all_buttons + GAP <= inner;
    let split_buttons = all_buttons > inner;
    let header = panel.top
        + if inline {
            48
        } else if split_buttons {
            118
        } else {
            80
        };
    let message = if available || !model.message.is_empty() {
        &model.message
    } else {
        tr("Папка программ недоступна", "Tool folder unavailable")
    };
    let y = header + GAP + if message.is_empty() { 0 } else { 21 };

    let four = inner >= 4 * 92 + 3 * GAP;
    let columns = if four {
        4
    } else if inner >= 202 {
        2
    } else {
        1
    };
    let rows = [
        [0, 1, 4, 5],
        [2, 3, 6, 7],
        [8, 9, 13, 14],
        [10, 11, 15, 19],
        [12, 18, 16, 17],
    ];
    const HEADINGS: i32 = 24;
    let row_count = if four {
        5
    } else {
        (20 + columns - 1) / columns
    };
    let headings = if four { 2 * HEADINGS } else { 0 };
    let tile_w = (inner - (columns - 1) * GAP) / columns;
    let tile_h =
        ((panel.bottom - y - headings - INSET - (row_count - 1) * GAP) / row_count).clamp(80, 107);
    panel.bottom = y + headings + row_count * tile_h + (row_count - 1) * GAP + INSET;
    let outer = rl::rect(panel, origin);
    rl::record_panel(ui, "c8", outer, rl::PANEL);
    rl::heading(ui, outer, title, 32.);
    ui.painter().hline(
        outer.x_range().shrink(INSET as f32),
        origin.y + header as f32,
        egui::Stroke::new(1., rl::PANEL_LINE),
    );
    if !message.is_empty() {
        ui::paint::text_clipped(
            ui.painter(),
            outer.left() + INSET as f32,
            origin.y + header as f32 + 19.,
            inner as f32,
            message,
            rl::style(14., Weight::Regular),
            rl::MUTED,
        );
    }

    let mut action = None;
    let mut bx = if inline {
        panel.right - INSET - all_buttons
    } else {
        panel.left + INSET
    };
    let mut by = panel.top + if inline { 8 } else { 43 };
    for (i, (node, intent, label)) in buttons.into_iter().enumerate() {
        let width = widths[i].min(inner);
        let bounds = rl::rect(rg::Rect::new(bx, by, bx + width, by + BUTTON_H), origin);
        let enabled = i == 0 || available;
        let response = rl::Binding::new(node, intent).response(ui, bounds, label, enabled, None);
        rl::face(ui, &response, rl::CARD, rl::CARD_LINE, 1., enabled);
        Icon::Folder.draw(
            ui.painter(),
            egui::Rect::from_center_size(
                bounds.left_center() + egui::vec2(16., 0.),
                egui::Vec2::splat(17.),
            ),
            satin::GOLD,
        );
        satin::label(
            ui.painter(),
            label,
            egui::Rect::from_min_max(
                bounds.min + egui::vec2(28., 0.),
                bounds.max - egui::vec2(4., 0.),
            ),
            13.,
            Weight::Semibold,
            if enabled { satin::TEXT } else { satin::MUTED },
            egui::Align::Min,
        );
        if response.on_hover_text(root.display().to_string()).clicked() && enabled {
            action = Some(if i == 0 {
                C8Action::SelectFolder
            } else {
                C8Action::Folder(root.clone())
            });
        }
        if split_buttons {
            by += BUTTON_H + GAP;
        } else {
            bx += width + GAP;
        }
    }
    let x = panel.left + INSET;
    let mut draw_slot = |index: usize, r: i32, c: i32, span: i32| {
        let top = y
            + r * (tile_h + GAP)
            + if four {
                if r < 2 { HEADINGS } else { 2 * HEADINGS }
            } else {
                0
            };
        let left = x + c * (tile_w + GAP);
        let card = rl::rect(
            rg::Rect::new(
                left,
                top,
                left + span * tile_w + (span - 1) * GAP,
                top + tile_h,
            ),
            origin,
        );
        if !ui.is_rect_visible(card) {
            return;
        }
        if index == 19 {
            let title = tr("Файл hosts", "Hosts file");
            rl::record(
                ui,
                "c8.hosts",
                card,
                Some("repair.hosts"),
                Some(title),
                Some(true),
                None,
            );
            if satin::button(
                ui,
                card,
                ui.id().with("c8.hosts"),
                title,
                Some(Icon::Report),
                true,
                satin::TOOL,
                15.,
            )
            .clicked()
            {
                action = Some(C8Action::Hosts);
            }
        } else if index == 18 {
            rl::record(
                ui,
                "c8.privacy",
                card,
                Some("portable.privacy"),
                Some("Privacy"),
                Some(true),
                None,
            );
            let id = ui.id().with("c8.privacy");
            let r = ui.interact(card, id, egui::Sense::click());
            r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Privacy"));
            let p = ui.painter();
            satin::surface(
                p,
                card,
                9,
                if r.hovered() || r.has_focus() {
                    satin::VIOLET
                } else {
                    satin::CARD
                },
            );
            Icon::Shield.draw(
                p,
                egui::Rect::from_center_size(
                    egui::pos2(card.center().x, card.top() + card.height() * 0.40),
                    egui::Vec2::splat(39.),
                ),
                satin::VIOLET.border,
            );
            satin::label(
                p,
                "Privacy",
                egui::Rect::from_min_max(
                    egui::pos2(card.left() + 4., card.bottom() - 28.),
                    card.max - egui::vec2(4., 2.),
                ),
                14.,
                Weight::Semibold,
                satin::TEXT,
                egui::Align::Center,
            );
            ui::paint::action_focus(p, card, &r, 9);
            if r.on_hover_text(tr("Конфиденциальность Windows", "Windows privacy"))
                .clicked()
            {
                action = Some(C8Action::Privacy);
            }
        } else {
            let tile = &PORTABLE_TILES[index];
            if let Some(clicked) =
                draw_c8_tile(ui, tile, card, model.config.path(&root, tile.tool()), ru)
            {
                action = Some(clicked);
            }
        }
    };
    if four {
        for (r, row) in rows.iter().enumerate() {
            for (c, &slot) in row.iter().enumerate() {
                draw_slot(slot, r as i32, c as i32, 1);
            }
        }
        for (name, top, col) in [
            (tr("ИНФО", "INFO"), y, 0),
            (tr("ДИСКИ", "DRIVES"), y, 2),
            (
                tr("ОЧИСТКА", "CLEANUP"),
                y + HEADINGS + 2 * (tile_h + GAP),
                0,
            ),
            (
                tr("ИНСТРУМЕНТЫ", "TOOLS"),
                y + HEADINGS + 2 * (tile_h + GAP),
                2,
            ),
        ] {
            rl::text(
                ui,
                origin.x + (x + col * (tile_w + GAP)) as f32,
                origin.y + top as f32 + 17.,
                name,
                15.,
                Weight::Bold,
                rl::YELLOW,
            );
        }
    } else {
        for (position, index) in rows.into_iter().flatten().enumerate() {
            let p = position as i32;
            draw_slot(index, p / columns, p % columns, 1);
        }
    }
    (panel.bottom, action)
}

impl WinStateDiagApp {
    fn add_repair_extra(
        &mut self,
        operation: &str,
        target: &str,
        status: &str,
        detail: &str,
        candidate_bytes: Option<u64>,
        skipped: Option<u64>,
    ) {
        let time = local_iso(crate::ui::sysinfo::local_time());
        #[cfg(not(test))]
        let root = crate::app_paths::data_root(&exe_dir()).join("Logs/Repair");
        #[cfg(test)]
        let root =
            std::env::temp_dir().join(format!("windiag-repair-extra-{}", std::process::id()));
        let r = crate::repair_center::extra_record(
            &root,
            &self.computer_name,
            operation,
            target,
            status,
            detail,
            (candidate_bytes, skipped),
        );
        let message = crate::repair_center::status_label(status);
        self.repair_center
            .history_titles
            .push(format!("{time} · {target} · {message}"));
        self.repair_center.history.push(r);
        push_journal(&mut self.journal, format!("Ремонт: {target} · {message}"));
    }

    fn aida64_c8_path(&mut self, ru: bool) -> PathBuf {
        let tools = &mut self.repair_center.tools;
        tools.bind(ru);
        tools.config.path(&tools.root(), c8::AIDA64)
    }

    fn connect_powerlab_aida(&mut self, launch: bool) {
        let path = self.aida64_c8_path(self.language == Language::Ru);
        self.powerlab.request_aida(path, launch);
    }

    fn choose_aida_executable(&mut self) {
        let ru = self.language == Language::Ru;
        let path = self.aida64_c8_path(ru);
        self.act_c8(C8Action::Edit(c8::AIDA64, path), ru);
    }

    fn microsoft_tool_window(&mut self, ctx: &egui::Context, ru: bool) {
        use crate::microsoft_tool::{self, Status};
        let l = |a, b| repair_extra_text(ru, a, b);
        let model = &mut self.repair_center.tools;
        let tool = c8::MICROSOFT_TOOL;
        let state = &mut model.microsoft;
        let complete = state.rx.as_ref().and_then(|rx| match rx.try_recv() {
            Ok(result) => Some(result),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                Some((Status::Unknown, String::new()))
            }
            _ => None,
        });
        let mut log = None;
        if let Some((status, detail)) = complete {
            state.rx = None;
            state.open |= status != Status::Dispatched;
            model.message = format!("{} · {}", tool.name, status.label(ru));
            if state.log_launch || state.remember {
                log = Some((status.code(), format!("{} · {detail}", status.label(ru))));
            }
            let selected = state
                .remember
                .then(|| state.path.clone())
                .filter(|_| status.trusted());
            state.state = Some((status, detail));
            state.remember = false;
            state.log_launch = false;
            if let Some(p) = selected
                && let Err(error) = model.remember_tool(tool, &p, ru)
            {
                model.message = error.to_string();
            }
        }
        if let Some((code, text)) = log {
            self.add_repair_extra("PortableTool", tool.name, code, &text, None, None);
        }
        let model = &mut self.repair_center.tools;
        if !model.microsoft.open {
            return;
        }
        let root = model.root();
        let state = &mut model.microsoft;
        let mut next = None;
        let modal = egui::Modal::new(egui::Id::new("microsoft_troubleshooter"))
            .frame(crate::ui::dialog::frame(ctx.theme() == egui::Theme::Light).inner_margin(15))
            .show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 64.).clamp(250., 490.));
                ui.heading(l("Мастер Microsoft", "Microsoft troubleshooter"));
                ui.label(state.path.file_name().unwrap_or_default().to_string_lossy());
                ui.label(if state.path.is_file() {
                    l("Пакет обнаружен", "Package found")
                } else {
                    l("Пакет недоступен", "Package unavailable")
                });
                if let Some((status, detail)) = &state.state {
                    ui.label(if status.trusted() {
                        l(
                            "Подпись Microsoft и SHA256 подтверждены",
                            "Microsoft signature and SHA256 verified",
                        )
                    } else {
                        l("Подлинность не подтверждена", "Package trust not verified")
                    });
                    ui.label(status.label(ru)).on_hover_text(detail);
                } else if state.rx.is_some() {
                    ui.spinner();
                }
                ui.collapsing(l("Расположение", "Location"), |ui| {
                    ui.label(state.path.display().to_string());
                });
                ui.horizontal_wrapped(|ui| {
                    if ui.button(l("Выбрать файл…", "Choose file…")).clicked() {
                        next = Some(C8Action::Edit(tool, state.path.clone()));
                    }
                    if ui.button(l("Открыть папку", "Open folder")).clicked() && root.is_dir()
                    {
                        next = Some(C8Action::Folder(root.clone()));
                    }
                    if ui
                        .add_enabled(
                            state.rx.is_none(),
                            egui::Button::new(l("Проверить снова", "Check again")),
                        )
                        .clicked()
                    {
                        state.check(state.path.clone(), false, false, ctx);
                    }
                    if state
                        .state
                        .as_ref()
                        .is_some_and(|(s, _)| *s == Status::Ready)
                        && ui
                            .button(l("Открыть мастер", "Open troubleshooter"))
                            .clicked()
                    {
                        next = Some(C8Action::Launch(tool, state.path.clone()));
                    }
                });
                ui.hyperlink_to(
                    l("Официальная справка Microsoft", "Microsoft support"),
                    microsoft_tool::HELP,
                );
                if ui
                    .button(l("Установленные приложения", "Installed apps"))
                    .clicked()
                    && !cfg!(test)
                {
                    let url = Path::new("ms-settings:appsfeatures");
                    let _ = crate::engine::shell_open_in(url, None);
                }
                ui.button(l("Закрыть", "Close")).clicked()
            });
        if modal.inner || modal.should_close() {
            state.open = false;
        }
        if let Some(action) = next {
            self.act_c8(action, ru);
        }
    }

    fn act_c8(&mut self, action: C8Action, ru: bool) {
        let l = |a, b| repair_extra_text(ru, a, b);
        match action {
            C8Action::Hosts => self.maintenance.hosts.open_editor(),
            C8Action::Privacy => self.privacy_ui.open(),
            C8Action::Folder(path) => {
                self.repair_center.tools.message = if path.is_dir() {
                    crate::engine::shell_open_in(&path, None)
                        .err()
                        .unwrap_or_default()
                } else {
                    l(
                        "Папка =CLEAN= рядом с WinDiag.exe не найдена",
                        "The =CLEAN= folder next to WinDiag.exe was not found",
                    )
                    .into()
                };
            }
            C8Action::SelectFolder => {
                match crate::win_dialog::open_folder(l(
                    "Выбери папку портативных программ",
                    "Choose the portable tools folder",
                )) {
                    crate::win_dialog::SavePick::Path(picked) => {
                        let install = exe_dir();
                        match c8::select_root(
                            &install,
                            &crate::app_paths::data_root(&install),
                            &picked,
                        ) {
                            Ok((root, config)) => {
                                self.repair_center.tools.selected_root = Some(root);
                                self.repair_center.tools.config = config;
                                self.repair_center.tools.message =
                                    l("Папка программ выбрана", "Tool folder selected").into();
                            }
                            Err(err) => {
                                self.repair_center.tools.message = format!(
                                    "{} · {err}",
                                    l(
                                        "Не удалось сохранить папку программ",
                                        "Could not save the tool folder"
                                    )
                                )
                            }
                        }
                    }
                    crate::win_dialog::SavePick::Cancelled => {}
                    crate::win_dialog::SavePick::Unavailable => {
                        self.repair_center.tools.message = l(
                            "Диалог выбора папки недоступен",
                            "Folder picker unavailable",
                        )
                        .into()
                    }
                }
            }
            C8Action::Edit(tool, target) => {
                let root = self.repair_center.tools.root();
                let dir = target.parent().filter(|p| p.is_dir()).unwrap_or(&root);
                let title = l("Выбери файл утилиты", "Choose the tool file");
                let picked = if tool.is_diagnostic_package() {
                    crate::win_dialog::open_diagcab(
                        &root,
                        l(
                            "Выбрать мастер Microsoft…",
                            "Choose Microsoft troubleshooter…",
                        ),
                    )
                } else {
                    crate::win_dialog::open_tool(dir, title, !tool.relative.ends_with(".bat"))
                };
                match picked {
                    crate::win_dialog::SavePick::Path(path) if tool.is_diagnostic_package() => {
                        if let Some(ctx) = self.repaint.as_ref() {
                            self.repair_center
                                .tools
                                .microsoft
                                .check(path, false, true, ctx);
                        }
                    }
                    crate::win_dialog::SavePick::Path(path) => {
                        if let Err(err) = self.repair_center.tools.remember_tool(tool, &path, ru) {
                            self.repair_center.tools.message = format!(
                                "{} · {err}",
                                l("Не удалось сохранить путь", "Could not save the path")
                            );
                        }
                    }
                    crate::win_dialog::SavePick::Cancelled => {}
                    crate::win_dialog::SavePick::Unavailable => {
                        self.repair_center.tools.message =
                            l("Диалог выбора файла недоступен", "File picker unavailable").into()
                    }
                }
            }
            C8Action::Launch(tool, path) if tool.is_diagnostic_package() => {
                if let Some(ctx) = self.repaint.as_ref() {
                    self.repair_center
                        .tools
                        .microsoft
                        .check(path, true, false, ctx);
                }
            }
            C8Action::Launch(tool, path) => {
                let launched = c8::launch(tool, &path);
                let (code, detail) = match launched {
                    Ok(()) => (
                        "TOOL_LAUNCHED",
                        format!(
                            "{} · {}",
                            tool.name,
                            match tool.name {
                                "CrystalDiskInfo" => l("только запуск. Сбор отчёта — в B4", "launch only. Collect the report in B4"),
                                "Victoria" => l("только запуск. Импорт отчёта — в B4", "launch only. Import the report in B4"),
                                _ => l("запуск передан Windows", "launch requested"),
                            }
                        ),
                    ),
                    Err(error) => (
                        "TOOL_LAUNCH_ERROR",
                        format!(
                            "{} · {} · {error}",
                            tool.name,
                            l("Ошибка запуска", "Launch error")
                        ),
                    ),
                };
                self.repair_center.tools.message = detail.clone();
                self.add_repair_extra("PortableTool", tool.name, code, &detail, None, None);
            }
        }
    }
}

#[cfg(test)]
mod v115_repair_tests {
    use super::*;
    fn c8_frame(
        model: &mut PortableToolsUi,
        ctx: &egui::Context,
        width: f32,
        events: Vec<egui::Event>,
    ) -> (egui::FullOutput, Option<C8Action>) {
        let mut action = None;
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 1220.),
                )),
                events,
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    let panel = rg::Rect::new(0, 0, ui.available_width().round() as i32, 774);
                    action = draw_c8(ui, model, panel, ui.cursor().min, true).1;
                });
            },
        );
        output.textures_delta.clear();
        (output, action)
    }

    fn c8_click(
        model: &mut PortableToolsUi,
        ctx: &egui::Context,
        point: egui::Pos2,
    ) -> Option<C8Action> {
        let mut result = None;
        for events in [
            vec![egui::Event::PointerMoved(point)],
            super::v11_tests::pointer_button(point, true),
            super::v11_tests::pointer_button(point, false),
        ] {
            if let Some(action) = c8_frame(model, ctx, 1230., events).1 {
                assert!(result.is_none());
                result = Some(action);
            }
        }
        result
    }

    fn placement(ctx: &egui::Context, tool: c8::Tool, id: &str) -> egui::Response {
        ctx.read_response(egui::Id::new((id, tool.id))).unwrap()
    }

    fn verify_launch(action: Option<C8Action>, tool: c8::Tool, expected: &Path) {
        let Some(C8Action::Launch(picked, target)) = action else {
            panic!("missing launch for {}", tool.name)
        };
        assert_eq!(picked.id, tool.id);
        c8::launch_with(picked, &target, |path, work_dir| {
            assert_eq!(path, expected);
            assert_eq!(Some(work_dir), expected.parent());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn c8_pointer_and_keyboard_select_only_one_action_and_restore_path() {
        for tool in [c8::CRYSTALDISKINFO, c8::VICTORIA] {
            let home =
                std::env::temp_dir().join(format!("c8-disks-{}", crate::repair::operation_id()));
            let kit = c8::root(&home);
            let original = kit.join(tool.relative);
            std::fs::create_dir_all(original.parent().unwrap()).unwrap();
            std::fs::write(&original, b"fixture, never executed").unwrap();
            let mut model = PortableToolsUi {
                fixture_root: Some(kit.clone()),
                ..Default::default()
            };
            let ctx = egui::Context::default();
            fonts::install(&ctx);
            let _ = c8_frame(&mut model, &ctx, 1230., vec![]);
            let launch = placement(&ctx, tool, "c8-launch");
            let pencil = placement(&ctx, tool, "c8-edit-path");
            assert!(
                !launch.rect.intersects(pencil.rect) || launch.rect.right() == pencil.rect.left()
            );
            assert!(pencil.rect.width() >= 32. && pencil.rect.height() >= 32.);
            verify_launch(
                c8_click(&mut model, &ctx, launch.rect.center()),
                tool,
                &original,
            );
            let pointing = c8_click(&mut model, &ctx, pencil.rect.center());
            assert!(
                matches!(pointing,Some(C8Action::Edit(item,path)) if item.id==tool.id && path==original)
            );
            assert!(!kit.join("tools.json").exists());

            let keyboard = |key| {
                vec![egui::Event::Key {
                    key,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Default::default(),
                }]
            };
            ctx.memory_mut(|m| m.request_focus(launch.id));
            let _ = c8_frame(&mut model, &ctx, 1230., vec![]);
            assert!(placement(&ctx, tool, "c8-launch").has_focus());
            assert!(!placement(&ctx, tool, "c8-edit-path").has_focus());
            let pressed = c8_frame(&mut model, &ctx, 1230., keyboard(egui::Key::Enter)).1;
            verify_launch(pressed, tool, &original);
            ctx.memory_mut(|m| m.request_focus(pencil.id));
            let _ = c8_frame(&mut model, &ctx, 1230., vec![]);
            assert!(!placement(&ctx, tool, "c8-launch").has_focus());
            assert!(placement(&ctx, tool, "c8-edit-path").has_focus());
            let pressed = c8_frame(&mut model, &ctx, 1230., keyboard(egui::Key::Space)).1;
            assert!(
                matches!(pressed,Some(C8Action::Edit(item,path)) if item.id==tool.id && path==original)
            );

            let moved = home
                .join("New tools")
                .join(format!("Новое имя {}.exe", tool.name));
            std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
            std::fs::rename(&original, &moved).unwrap();
            let _ = c8_frame(&mut model, &ctx, 1230., vec![]);
            let lost = placement(&ctx, tool, "c8-launch").rect.center();
            assert!(
                matches!(c8_click(&mut model,&ctx,lost),Some(C8Action::Edit(item,_)) if item.id==tool.id)
            );
            model.remember_tool(tool, &moved, true).unwrap();
            let mut restarted = PortableToolsUi {
                fixture_root: Some(kit.clone()),
                ..Default::default()
            };
            let ctx = egui::Context::default();
            fonts::install(&ctx);
            let _ = c8_frame(&mut restarted, &ctx, 1230., vec![]);
            assert_eq!(restarted.config.path(&kit, tool), moved);
            let launch = placement(&ctx, tool, "c8-launch").rect.center();
            verify_launch(c8_click(&mut restarted, &ctx, launch), tool, &moved);
        }
    }

    #[test]
    fn all_eighteen_cards_hit_launch_and_edit_separately() {
        let home = std::env::temp_dir().join(format!("c8-hit-{}", crate::repair::operation_id()));
        let kit = c8::root(&home);
        for tool in c8::TOOLS {
            let path = kit.join(tool.relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"fixture, never executed").unwrap();
        }
        let mut model = PortableToolsUi {
            fixture_root: Some(kit.clone()),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        fonts::install(&ctx);
        for tile in &PORTABLE_TILES {
            let _ = c8_frame(&mut model, &ctx, 1230., vec![]);
            let tool = tile.tool();
            let launch = placement(&ctx, tool, "c8-launch");
            let edit = placement(&ctx, tool, "c8-edit-path");
            assert!(!launch.rect.intersects(edit.rect) || launch.rect.right() == edit.rect.left());
            assert_eq!(edit.rect.width(), 32.);
            let target = kit.join(tool.relative);
            verify_launch(
                c8_click(&mut model, &ctx, launch.rect.center()),
                tool,
                &target,
            );
            // The picker is deliberately left canceled. The launch route must not run.
            assert!(matches!(c8_click(&mut model, &ctx, edit.rect.center()),
                Some(C8Action::Edit(picked, path)) if picked.id == tool.id && path == target));
            assert!(!kit.join("tools.json").exists());
        }
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn c8_keeps_all_logos_without_the_folder_and_reflows_four_to_two() {
        let missing =
            std::env::temp_dir().join(format!("c8-unplugged-{}", crate::repair::operation_id()));
        let mut model = PortableToolsUi {
            fixture_root: Some(missing),
            ..Default::default()
        };
        for (width, columns) in [(1230., 4), (775., 4), (480., 4), (380., 2)] {
            let ctx = egui::Context::default();
            fonts::install(&ctx);
            let (output, _) = c8_frame(&mut model, &ctx, width, vec![]);
            assert!(
                super::v11_tests::visible_benchmark_text(&output, "Папка программ недоступна")
                    .is_some()
            );
            assert!(super::v11_tests::visible_benchmark_text(&output, "Выбрать папку").is_some());
            let first = placement(&ctx, c8::TOOLS[0], "c8-launch").rect;
            let same_line = PORTABLE_TILES
                .iter()
                .filter(|tile| placement(&ctx, tile.tool(), "c8-launch").rect.top() == first.top())
                .count();
            assert_eq!(same_line, columns);
            for tool in c8::TOOLS {
                let cached = ctx.data(|d| {
                    d.get_temp::<egui::TextureHandle>(egui::Id::new(("c8-icon", tool.id)))
                });
                assert_eq!(
                    cached.is_some(),
                    !tool.is_diagnostic_package(),
                    "logo cache for {}",
                    tool.name
                );
            }
        }
    }

    #[test]
    fn space_worker_history_and_read_only_control_flow() {
        let mut app = WinStateDiagApp::default();
        let root =
            std::env::temp_dir().join(format!("c4-worker-{}", crate::repair::operation_id()));
        std::fs::create_dir_all(&root).unwrap();
        let sample = root.join("marker.txt");
        std::fs::write(&sample, b"sample").unwrap();
        let space = &mut app.repair_center.space;
        space.volumes.push(c4::Volume {
            info: String::new(),
            root: root.clone(),
            capacity: None,
        });
        space.start().unwrap();
        let cancel = Arc::clone(&space.cancelled);
        space.start().unwrap();
        assert!(
            Arc::ptr_eq(&space.cancelled, &cancel),
            "second start while active reused the worker"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.repair_center.space.rx.is_some() && Instant::now() < deadline {
            app.poll_space_analysis();
            std::thread::yield_now();
        }
        let space = &app.repair_center.space;
        assert!(space.rx.is_none());
        assert_eq!(space.toast.unwrap().0, c4::Status::Complete);
        assert_eq!(space.scan.as_ref().unwrap().visited, 1);
        assert_eq!(std::fs::read(&sample).unwrap(), b"sample");
        let saved = app.repair_center.history.last().unwrap();
        assert!(saved.error.is_none());
        assert!(
            space_history_detail(&saved.raw, false)
                .unwrap()
                .contains("Unique candidate size 0 B")
        );
        let metadata = std::fs::read_to_string(saved.directory.join("operation.json")).unwrap();
        let metadata = crate::deep_checks::json::parse(&metadata).unwrap();
        assert_eq!(
            crate::repair_center::field(&metadata, "producer_version"),
            crate::APP_VERSION
        );
        assert_eq!(
            crate::repair_center::field(&metadata, "target"),
            root.to_string_lossy()
        );
        assert!(!crate::repair_center::field(&metadata, "started_at").is_empty());
        let context = egui::Context::default();
        let mut close = egui::Pos2::ZERO;
        for frame in 0..7 {
            let events = match frame {
                3 => vec![egui::Event::PointerMoved(close)],
                4 | 5 => super::v11_tests::pointer_button(close, frame == 4),
                _ => vec![],
            };
            let mut output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(980., 730.),
                    )),
                    events,
                    time: Some(frame as f64 * 0.1),
                    ..Default::default()
                },
                |_| app.space_notice(&context, true),
            );
            if frame == 2 {
                close = super::v11_tests::visible_benchmark_text(&output, "×")
                    .unwrap()
                    .center();
            }
            output.textures_delta.clear();
        }
        assert!(app.repair_center.space.toast.is_none());
        assert_eq!(app.repair_center.history.len(), 1);
        assert!(app.repair_center.space.scan.is_some());
        let check = crate::repair_center::Operation::CheckVolume("C:".into());
        assert!(app.repair_center.latest(|op| *op == check).is_none());
        app.repair_center.card_results.push((
            check.clone(),
            crate::repair_center::ResultRecord {
                directory: PathBuf::new(),
                raw: r#"WSD_REPAIR_CENTER {"Status":"DISK_CLEAN"}"#.into(),
                error: None,
            },
        ));
        assert_eq!(
            record_outcome(app.repair_center.latest(|op| *op == check).unwrap()),
            "Нарушений не найдено"
        );
        app.finish_space_analysis(None);
        let error = app.repair_center.history.last().unwrap();
        assert!(
            space_history_detail(&error.raw, false)
                .unwrap()
                .contains("Unique candidate size no data")
        );
    }
}
