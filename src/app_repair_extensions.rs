use crate::{portable_tools as c8, space_analysis as c4};
use std::collections::HashSet;

fn repair_extra_text(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}

#[derive(Default)]
struct SpaceAnalysisUi {
    open: bool,
    volumes: Vec<c4::Volume>,
    volume: usize,
    active_volume: String,
    scan: Option<c4::Scan>,
    rx: Option<Receiver<c4::Scan>>,
    cancelled: Arc<AtomicBool>,
    progress: Arc<Mutex<c4::Progress>>,
    view: c4::View,
    filter: c4::Filter,
    search: String,
    expanded: HashSet<usize>,
    rows: Vec<(usize, usize)>,
    selected: Option<usize>,
    toast: Option<(c4::Status, Instant)>,
    message: String,
}

impl SpaceAnalysisUi {
    fn show(&mut self) {
        self.open = true;
        if self.rx.is_none() {
            let previous = self.volumes.get(self.volume).map(|v| v.root.clone());
            self.volumes = c4::volumes();
            let system = system_drive();
            self.volume = self
                .volumes
                .iter()
                .position(|v| Some(&v.root) == previous.as_ref())
                .or_else(|| {
                    self.volumes
                        .iter()
                        .position(|v| v.root.to_string_lossy().starts_with(&system))
                })
                .unwrap_or(0);
        }
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    fn refresh_rows(&mut self) {
        self.rows = self.scan.as_ref().map_or_else(Vec::new, |scan| {
            scan.rows(self.view, self.filter, &self.search, &self.expanded)
        });
    }

    fn start(&mut self) -> std::io::Result<()> {
        if self.rx.is_some() {
            return Ok(());
        }
        let Some(volume) = self.volumes.get(self.volume) else {
            return Ok(());
        };
        let root = volume.root.clone();
        self.active_volume = root.to_string_lossy().into_owned();
        self.scan = None;
        self.rows.clear();
        self.selected = None;
        self.expanded.clear();
        self.message.clear();
        self.toast = None;
        self.progress = Arc::new(Mutex::new(c4::Progress {
            folder: root.clone(),
            files: 0,
        }));
        self.cancelled = Arc::new(AtomicBool::new(false));
        let progress = Arc::clone(&self.progress);
        let cancel = Arc::clone(&self.cancelled);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("windiag-space".into())
            .spawn(move || {
                let result = c4::scan(root, &c4::Rules::windows(), &cancel, &progress);
                let _ = tx.send(result);
            })?;
        self.rx = Some(rx);
        Ok(())
    }

    fn progress(&self) -> c4::Progress {
        self.progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[derive(Default)]
struct PortableToolsUi {
    config: c8::Settings,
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
    Folder(PathBuf),
    SelectFolder,
    Edit(c8::Tool, PathBuf),
    Launch(c8::Tool, PathBuf),
}

fn c8_texture(ctx: &egui::Context, tool: c8::Tool) -> egui::TextureId {
    let key = egui::Id::new(("c8-icon", tool.id));
    if let Some(handle) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(key)) {
        return handle.id();
    }
    let handle = ctx.load_texture(
        format!("c8-{}", tool.id),
        tool.image(),
        egui::TextureOptions::LINEAR,
    );
    let id = handle.id();
    ctx.data_mut(|d| d.insert_temp(key, handle));
    id
}

fn c8_pencil(painter: &egui::Painter, center: egui::Pos2, line: egui::Color32) {
    let diagonal = std::f32::consts::FRAC_1_SQRT_2;
    let along = egui::vec2(diagonal, -diagonal);
    let across = egui::vec2(diagonal, diagonal);
    let point = |x, y| center + along * x + across * y;
    let stroke = egui::Stroke::new(1., line);
    let body = [(-5., -2.5), (4., -2.5), (4., 2.5), (-5., 2.5)];
    let eraser = [
        (4., -2.5),
        (7.8, -2.5),
        (8.7, -1.5),
        (8.7, 1.5),
        (7.8, 2.5),
        (4., 2.5),
    ];
    let tip = [(-8.8, 0.), (-5., -2.5), (-5., 2.5)];
    for (shape, fill) in [
        (&body[..], c::BG_FIELD),
        (&eraser[..], c::BUTTON_SECONDARY_HOVER),
        (&tip[..], line),
    ] {
        painter.add(egui::Shape::convex_polygon(
            shape.iter().map(|&(x, y)| point(x, y)).collect(),
            fill,
            stroke,
        ));
    }
}

fn draw_c8_tool(ui: &mut egui::Ui, tool: c8::Tool, target: PathBuf, ru: bool) -> Option<C8Action> {
    use ui::paint;
    use ui::tokens::typography as t;
    let l = |a, b| repair_extra_text(ru, a, b);
    let error = if !tool.accepts_path(&target) {
        Some(l(
            "Этот тип файла не поддерживается",
            "This file type is unsupported",
        ))
    } else {
        match std::fs::metadata(&target) {
            Ok(meta) if meta.is_file() => None,
            Ok(_) => Some(l(
                "Указанный путь не является файлом",
                "This path is not a file",
            )),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                Some(l("Нет доступа к файлу", "File access denied"))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Some(l("Файл не найден", "File not found"))
            }
            Err(_) => Some(l("Путь недоступен", "Path unavailable")),
        }
    };
    let specify = if tool.relative.ends_with(".bat") {
        l("Указать файл", "Locate file")
    } else {
        l("Указать EXE", "Locate EXE")
    };
    let (panel, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 54.), egui::Sense::hover());
    let edit_rect = egui::Rect::from_center_size(
        egui::pos2(panel.right() - 28., panel.center().y),
        egui::vec2(36., 36.),
    );
    let main_rect =
        egui::Rect::from_min_max(panel.min, egui::pos2(edit_rect.left() - 3., panel.bottom()));
    let main = ui.interact(
        main_rect,
        egui::Id::new(("c8-launch", tool.id)),
        egui::Sense::click(),
    );
    let pencil = ui.interact(
        edit_rect,
        egui::Id::new(("c8-edit-path", tool.id)),
        egui::Sense::click(),
    );
    let change = l("Изменить путь", "Edit path");
    main.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::WidgetType::Button,
            true,
            format!(
                "{} · {}",
                if error.is_some() {
                    specify
                } else {
                    l("Запустить", "Launch")
                },
                tool.name
            ),
        )
    });
    pencil.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::WidgetType::Button,
            true,
            format!("{change} · {}", tool.name),
        )
    });

    let p = ui.painter();
    let (fill, border, _) = paint::button_colors(
        paint::ButtonKind::Secondary,
        true,
        main.hovered(),
        paint::action_pressed(ui, &main),
    );
    p.rect(
        panel,
        egui::CornerRadius::same(9),
        fill,
        egui::Stroke::new(1., border),
        egui::StrokeKind::Inside,
    );
    if pencil.hovered() || paint::action_pressed(ui, &pencil) {
        let (fill, _, _) = paint::button_colors(
            paint::ButtonKind::Secondary,
            true,
            true,
            paint::action_pressed(ui, &pencil),
        );
        p.rect_filled(edit_rect, egui::CornerRadius::same(6), fill);
    }
    paint::action_focus(p, main_rect.shrink(2.), &main, 8);
    paint::action_focus(p, edit_rect, &pencil, 6);

    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(panel.left() + 26., panel.center().y),
        egui::vec2(30., 30.),
    );
    p.image(
        c8_texture(ui.ctx(), tool),
        icon_rect,
        egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1., 1.)),
        egui::Color32::WHITE,
    );
    let x = icon_rect.right() + 10.;
    let max_width = main_rect.right() - x - 6.;
    let mut name_style = t::BUTTON_TEXT;
    if paint::text_width(p, tool.name, name_style) > max_width {
        name_style = t::BUTTON_TEXT_SMALL;
    }
    paint::text_clipped(
        p,
        x,
        panel.center().y + name_style.size * 0.36 - if error.is_some() { 8. } else { 0. },
        max_width,
        tool.name,
        name_style,
        c::TEXT_PRIMARY,
    );
    if error.is_some() {
        paint::text_clipped(
            p,
            x,
            panel.center().y + 17.,
            max_width,
            specify,
            t::SSD_NOTE,
            c::GOLD_ACCENT,
        );
    }
    c8_pencil(
        p,
        edit_rect.center(),
        if pencil.hovered() || pencil.has_focus() {
            c::TEXT_TITLE
        } else {
            c::TEXT_SECONDARY
        },
    );
    let info = match error {
        Some(reason) => format!("{reason} · {}", target.display()),
        None => target.to_string_lossy().into_owned(),
    };
    let launch = main
        .on_hover_text(info)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked();
    if pencil
        .on_hover_text(change)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
        || (launch && error.is_some())
    {
        Some(C8Action::Edit(tool, target))
    } else if launch {
        Some(C8Action::Launch(tool, target))
    } else {
        None
    }
}

fn draw_c8(ui: &mut egui::Ui, model: &mut PortableToolsUi, ru: bool) -> Option<C8Action> {
    let l = |a, b| repair_extra_text(ru, a, b);
    model.bind(ru);
    let root = model.root();
    let available = root.is_dir();
    let mut action = None;
    repair_panel(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui::paint::repair_section_title(ui, "C8", l("Портативные программы", "Portable tools"));
            if available {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(l("Открыть папку", "Open folder"))
                        .on_hover_text(root.to_string_lossy())
                        .clicked()
                    {
                        action = Some(C8Action::Folder(root.clone()));
                    }
                    if ui.button(l("Выбрать папку…", "Choose folder…")).clicked() {
                        action = Some(C8Action::SelectFolder);
                    }
                });
            }
        });
        if !available {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(l("Папка программ недоступна", "Tool folder unavailable"))
                        .color(c::GOLD_ACCENT),
                )
                .on_hover_text(root.to_string_lossy());
                if ui.button(l("Выбрать папку…", "Choose folder…")).clicked() {
                    action = Some(C8Action::SelectFolder);
                }
            });
        }
        let columns = if ui.available_width() >= 900. {
            3
        } else if ui.available_width() >= 590. {
            2
        } else {
            1
        };
        for (title, tools) in [
            (
                l("Диагностика оборудования", "Hardware diagnostics"),
                &c8::TOOLS[0..3],
            ),
            (
                l("Обслуживание накопителей", "Drive maintenance"),
                &c8::TOOLS[3..7],
            ),
            (l("Очистка системы", "System cleanup"), &c8::TOOLS[7..10]),
            (
                l("Инструменты Windows", "Windows tools"),
                &c8::TOOLS[10..13],
            ),
        ] {
            ui.add_space(4.);
            ui.label(
                egui::RichText::new(title)
                    .font(fonts::font(ui::tokens::typography::CARD_TITLE))
                    .color(c::TEXT_TITLE),
            );
            for row in tools.chunks(columns) {
                ui.columns(columns, |cols| {
                    for (col, &tool) in cols.iter_mut().zip(row) {
                        let path = model.config.path(&root, tool);
                        if let Some(clicked) = draw_c8_tool(col, tool, path, ru) {
                            action = Some(clicked);
                        }
                    }
                });
            }
        }
        if !model.message.is_empty() {
            ui.label(&model.message);
        }
    });
    action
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

    fn act_c8(&mut self, action: C8Action, ru: bool) {
        let l = |a, b| repair_extra_text(ru, a, b);
        match action {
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
                match crate::win_dialog::open_tool(
                    dir,
                    l("Выбери файл утилиты", "Choose the tool executable"),
                    !tool.relative.ends_with(".bat"),
                ) {
                    crate::win_dialog::SavePick::Path(path) => {
                        if let Err(err) = self.repair_center.tools.remember_tool(tool, &path, ru) {
                            self.repair_center.tools.message = format!(
                                "{} · {err}",
                                l("Не удалось сохранить путь", "Could not save the path")
                            );
                        } else if tool.id == c8::AIDA64.id
                            && (self.powerlab.open || self.page == Page::Hardware)
                        {
                            self.connect_powerlab_aida(true);
                        }
                    }
                    crate::win_dialog::SavePick::Cancelled => {}
                    crate::win_dialog::SavePick::Unavailable => {
                        self.repair_center.tools.message =
                            l("Диалог выбора файла недоступен", "File picker unavailable").into()
                    }
                }
            }
            C8Action::Launch(tool, path) => {
                let launched = c8::launch(tool, &path);
                let (code, detail) = match launched {
                    Ok(()) => (
                        "TOOL_LAUNCHED",
                        l("Утилита открыта", "Tool opened").to_owned(),
                    ),
                    Err(error) => (
                        "TOOL_LAUNCH_ERROR",
                        format!("{} · {error}", l("Ошибка запуска", "Launch error")),
                    ),
                };
                self.repair_center.tools.message = detail.clone();
                self.add_repair_extra("PortableTool", tool.name, code, &detail, None, None);
            }
        }
    }

    fn poll_space_analysis(&mut self) {
        let Some(rx) = &self.repair_center.space.rx else {
            return;
        };
        let scan = match rx.try_recv() {
            Ok(scan) => Some(scan),
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            Err(_) => None,
        };
        self.repair_center.space.rx = None;
        self.finish_space_analysis(scan);
    }

    fn finish_space_analysis(&mut self, scan: Option<c4::Scan>) {
        let ru = self.language == Language::Ru;
        let space = &mut self.repair_center.space;
        let status = scan.as_ref().map_or(c4::Status::Error, |scan| scan.status);
        let measured = scan.as_ref().and_then(|scan| {
            (scan.status != c4::Status::Error).then(|| {
                (
                    scan.nodes[0].totals(c4::View::Candidates).bytes,
                    scan.skipped(),
                )
            })
        });
        let root_skips = scan.as_ref().map(c4::Scan::skipped);
        space.scan = scan;
        space.refresh_rows();
        space.toast = Some((status, Instant::now()));
        let volume = space.active_volume.clone();
        let detail = if let Some(message) = (!space.message.is_empty()).then_some(&space.message) {
            message.clone()
        } else {
            status.name(ru).to_owned()
        };
        self.add_repair_extra(
            "SpaceAnalysis",
            &volume,
            status.code(),
            &detail,
            measured.map(|(bytes, _)| bytes),
            root_skips,
        );
    }

    fn space_analysis_window(&mut self, ctx: &egui::Context, ru: bool) {
        let busy = self.report_busy();
        let space = &mut self.repair_center.space;
        let l = |a, b| repair_extra_text(ru, a, b);
        if space.open {
            let mut open = space.open;
            let mut start = false;
            detail_window(
                ctx,
                "space-analysis",
                l("Анализ места", "Space analysis"),
                [1120., 750.],
                &mut open,
                |ui| {
                    let widgets = &mut ui.style_mut().visuals.widgets;
                    widgets.inactive.bg_fill = c::BG_FIELD;
                    widgets.inactive.weak_bg_fill = c::BG_FIELD;
                    widgets.inactive.bg_stroke = egui::Stroke::new(1., c::BORDER_NORMAL);
                    ui.horizontal_wrapped(|ui| {
                        let current = space.volumes.get(space.volume).map_or_else(
                            || l("Нет локальных томов", "No local volumes").into(),
                            |v| v.root.to_string_lossy(),
                        );
                        ui.add_enabled_ui(space.rx.is_none(), |ui| {
                            egui::ComboBox::from_id_salt("space-volume")
                                .selected_text(current)
                                .show_ui(ui, |ui| {
                                    for (i, volume) in space.volumes.iter().enumerate() {
                                        ui.selectable_value(
                                            &mut space.volume,
                                            i,
                                            volume.root.to_string_lossy(),
                                        );
                                    }
                                });
                        });
                        if let Some((used, free)) =
                            space.volumes.get(space.volume).and_then(|v| v.capacity)
                        {
                            ui.label(format!(
                                "{} {} · {} {}",
                                l("Занято", "Used"),
                                c4::bytes(used, ru),
                                l("Свободно", "Free"),
                                c4::bytes(free, ru)
                            ));
                        } else {
                            ui.label(l("Объём тома недоступен", "Volume capacity unavailable"));
                        }
                        if space.rx.is_some() {
                            if ui.button(l("Отмена", "Cancel")).clicked() {
                                space.cancel();
                            }
                        } else if ui
                            .add_enabled(
                                !busy && !space.volumes.is_empty(),
                                egui::Button::new(l("Анализировать", "Analyze")),
                            )
                            .clicked()
                        {
                            start = true;
                        }
                    });
                    if space.rx.is_some() {
                        let progress = space.progress();
                        ui.label(format!(
                            "{} · {}",
                            l("Просмотрено файлов", "Files inspected"),
                            progress.files
                        ));
                        ui.label(progress.folder.to_string_lossy());
                        ui.add(egui::ProgressBar::new(0.).animate(true));
                        ctx.request_repaint_after(Duration::from_millis(100));
                    }
                    if !space.message.is_empty() {
                        ui.label(&space.message);
                    }
                    draw_space_results(ui, space, ru);
                },
            );
            space.open = open;
            if start && let Err(e) = space.start() {
                space.message = e.to_string();
                self.finish_space_analysis(None);
            }
        }
    }

    fn space_notice(&mut self, ctx: &egui::Context, ru: bool) {
        let l = |a, b| repair_extra_text(ru, a, b);
        let space = &mut self.repair_center.space;
        if let Some((status, time)) = space.toast
            && time.elapsed() < Duration::from_secs(10)
        {
            let mut close = false;
            egui::Area::new(egui::Id::new("space-notice"))
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-18., -24.))
                .show(ctx, |ui| {
                    egui::Frame::new()
                        .fill(c::BG_CARD)
                        .stroke(ACTIVE_DIAGNOSTICS_STROKE)
                        .corner_radius(6)
                        .inner_margin(11)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(status.name(ru));
                                close = ui
                                    .small_button("×")
                                    .on_hover_text(l("Закрыть уведомление", "Dismiss notice"))
                                    .clicked();
                            });
                        });
                });
            if close {
                space.toast = None;
            }
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }
}

fn space_folder_glyph(painter: &egui::Painter, p: egui::Pos2) {
    let at = |x, y| p + egui::vec2(x, y);
    let shape = [
        (-7., 5.),
        (-7., -6.),
        (-1., -6.),
        (1., -4.),
        (7., -4.),
        (7., 5.),
        (-7., 5.),
    ];
    painter.add(egui::Shape::line(
        shape.into_iter().map(|(x, y)| at(x, y)).collect(),
        egui::Stroke::new(1.2, c::TEXT_TITLE),
    ));
}

fn draw_space_results(ui: &mut egui::Ui, space: &mut SpaceAnalysisUi, ru: bool) {
    let l = |a, b| repair_extra_text(ru, a, b);
    let Some(scan) = space.scan.as_ref() else {
        return;
    };
    ui.separator();
    let before = (space.view, space.filter);
    let mut search_changed = false;
    ui.horizontal_wrapped(|ui| {
        for (view, title) in [
            (c4::View::Space, l("Что занимает место", "Space usage")),
            (
                c4::View::Candidates,
                l("Кандидаты на очистку", "Cleanup candidates"),
            ),
            (
                c4::View::Diagnostics,
                l("Диагностические данные", "Diagnostic data"),
            ),
        ] {
            ui.selectable_value(&mut space.view, view, title);
        }
        search_changed = ui
            .add(
                egui::TextEdit::singleline(&mut space.search)
                    .desired_width(196.)
                    .hint_text(l("Имя или полный путь", "Name or full path")),
            )
            .changed();
        egui::ComboBox::from_id_salt("space-filter")
            .selected_text(match space.filter {
                c4::Filter::All => l("Файлы и папки", "Files and folders"),
                c4::Filter::Files => l("Только файлы", "Files only"),
                c4::Filter::Folders => l("Только папки", "Folders only"),
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(
                    &mut space.filter,
                    c4::Filter::All,
                    l("Файлы и папки", "Files and folders"),
                );
                ui.selectable_value(
                    &mut space.filter,
                    c4::Filter::Files,
                    l("Только файлы", "Files only"),
                );
                ui.selectable_value(
                    &mut space.filter,
                    c4::Filter::Folders,
                    l("Только папки", "Folders only"),
                );
            });
    });
    if search_changed || before != (space.view, space.filter) {
        space.rows = scan.rows(space.view, space.filter, &space.search, &space.expanded);
        space.selected = None;
    }

    let totals = scan.nodes[0].totals(space.view);
    let description = match space.view {
        c4::View::Space => l("Логический объём по путям", "Logical size by path"),
        c4::View::Candidates => l("Уникальный объём кандидатов", "Unique candidate size"),
        c4::View::Diagnostics => l(
            "Объём диагностических материалов",
            "Diagnostic evidence size",
        ),
    };
    if scan.status == c4::Status::Error {
        ui.label(format!(
            "{} · {} · {} {}",
            scan.status.name(ru),
            scan.root.display(),
            l("Пропуски", "Skipped"),
            scan.skipped()
        ));
    } else {
        let summary = ui.label(format!(
            "{} · {} · {} {} · {} {} · {} {}",
            scan.status.name(ru),
            scan.root.display(),
            description,
            c4::bytes(totals.bytes, ru),
            l("Файлов", "Files"),
            totals.files,
            l("Пропуски", "Skipped"),
            scan.skipped()
        ));
        if space.view == c4::View::Candidates {
            summary.on_hover_text(l(
                "Логический объём уникальных файлов. Освобождаемое место зависит от других жёстких ссылок и выделения на диске.",
                "Logical size of unique files. Recoverable space depends on other hard links and on-disk allocation.",
            ));
        }
    }
    if scan.limited {
        ui.label(l(
            "Достигнут предел индекса. Показана обработанная часть.",
            "Index limit reached. Showing the scanned portion.",
        ));
    }
    if scan.inaccessible != 0 || scan.identity_unavailable != 0 || scan.links_skipped != 0 {
        egui::CollapsingHeader::new(l(
            "Непроверенные участки и ссылки",
            "Unchecked paths and links",
        ))
        .show(ui, |ui| {
            ui.label(format!(
                "{} {} · {} {} · {} {}",
                l("Недоступно", "Inaccessible"),
                scan.inaccessible,
                l(
                    "Точки повторной обработки пропущены",
                    "Reparse points skipped"
                ),
                scan.links_skipped,
                l(
                    "Файл без подтверждённой идентичности",
                    "Unverified file identity"
                ),
                scan.identity_unavailable
            ));
            for missing in &scan.skips {
                ui.label(missing.to_string_lossy());
            }
        });
    }

    if let Some(i) = space.selected {
        let path = scan.path(i);
        let node = &scan.nodes[i];
        ui.horizontal_wrapped(|ui| {
            if ui.button(l("Открыть папку", "Open folder")).clicked() {
                let dir = if node.folder {
                    path.as_path()
                } else {
                    path.parent().unwrap_or(&scan.root)
                };
                space.message = crate::engine::shell_open_in(dir, None)
                    .err()
                    .unwrap_or_default();
            }
            if ui
                .button(l("Скопировать полный путь", "Copy full path"))
                .clicked()
            {
                ui.ctx().copy_text(path.to_string_lossy().into_owned());
            }
        });
        ui.label(path.to_string_lossy());
        if let Some(reason) = node.reason {
            ui.label(reason.name(ru));
        }
        if space.view == c4::View::Candidates && !node.folder {
            if node.collision {
                ui.label(l(
                    "Объём учтён по другой жёсткой ссылке",
                    "Size already counted at another hard link",
                ));
            } else if node.totals(c4::View::Candidates).files == 0 {
                ui.label(l(
                    "Объём не учтён: идентификатор файла недоступен",
                    "Size excluded: file identity unavailable",
                ));
            }
        }
    }
    let mut changed = false;
    egui::ScrollArea::vertical()
        .id_salt("space-result-tree")
        .auto_shrink([false, false])
        .show_rows(ui, 30., space.rows.len(), |ui, range| {
            for &(i, depth) in &space.rows[range] {
                let node = &scan.nodes[i];
                ui.push_id(i, |ui| {
                    let row_width = ui.available_width();
                    ui.allocate_ui_with_layout(
                        egui::vec2(row_width, 30.),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            let indent = (depth as f32 * 12.).min(87.);
                            ui.add_space(indent);
                            let (marker, _) =
                                ui.allocate_exact_size(egui::vec2(16., 24.), egui::Sense::hover());
                            if node.folder && space.search.trim().is_empty() {
                                let toggle = ui.interact(
                                    marker,
                                    ui.id().with("toggle"),
                                    egui::Sense::click(),
                                );
                                let p = marker.center();
                                let expanded = space.expanded.contains(&i);
                                let offsets = if expanded {
                                    [(-4., -2.), (0., 2.), (4., -2.)]
                                } else {
                                    [(-2., -4.), (2., 0.), (-2., 4.)]
                                };
                                let points = offsets.map(|(x, y)| p + egui::vec2(x, y));
                                let stroke = egui::Stroke::new(
                                    1.5,
                                    if toggle.hovered() {
                                        c::TEXT_TITLE
                                    } else {
                                        c::TEXT_MUTED
                                    },
                                );
                                ui.painter().line_segment([points[0], points[1]], stroke);
                                ui.painter().line_segment([points[1], points[2]], stroke);
                                if toggle
                                    .on_hover_text(if expanded {
                                        l("Свернуть", "Collapse")
                                    } else {
                                        l("Раскрыть", "Expand")
                                    })
                                    .clicked()
                                {
                                    if !space.expanded.remove(&i) {
                                        space.expanded.insert(i);
                                    }
                                    changed = true;
                                }
                            }
                            let (icon, _) =
                                ui.allocate_exact_size(egui::vec2(18., 18.), egui::Sense::hover());
                            if node.folder {
                                space_folder_glyph(ui.painter(), icon.center());
                            } else {
                                crate::ui::paint::icon_document(
                                    ui.painter(),
                                    icon.shrink(3.),
                                    c::TEXT_MUTED,
                                );
                            }
                            let name = node.name.to_string_lossy();
                            let label = match (space.view, node.reason) {
                                (c4::View::Candidates, Some(reason)) => {
                                    format!("{name} · {}", reason.name(ru))
                                }
                                _ => name.into_owned(),
                            };
                            let color = if space.selected == Some(i) {
                                c::TEXT_TITLE
                            } else {
                                c::TEXT_PRIMARY
                            };
                            let path_width = (row_width * 0.57 - indent - 48.).max(62.);
                            let target = ui
                                .allocate_ui_with_layout(
                                    egui::vec2(path_width, 26.),
                                    egui::Layout::top_down(egui::Align::Min)
                                        .with_main_align(egui::Align::Center),
                                    |ui| {
                                        ui.set_max_width(path_width);
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(label).color(color),
                                            )
                                            .truncate()
                                            .sense(egui::Sense::click()),
                                        )
                                    },
                                )
                                .inner;
                            if target.clicked() {
                                space.selected = Some(i);
                            }
                            if target.hovered() {
                                target.on_hover_text(scan.path(i).to_string_lossy());
                            }
                            let totals = node.totals(space.view);
                            let size = if node.folder {
                                totals.bytes
                            } else {
                                node.totals(c4::View::Space).bytes
                            };
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(c4::bytes(size, ru));
                                    if node.folder {
                                        let count = if space.view == c4::View::Candidates {
                                            totals.paths
                                        } else {
                                            totals.files
                                        };
                                        let unit = if ru {
                                            match (count % 100, count % 10) {
                                                (11..=14, _) => "файлов",
                                                (_, 1) => "файл",
                                                (_, 2..=4) => "файла",
                                                _ => "файлов",
                                            }
                                        } else if count == 1 {
                                            "file"
                                        } else {
                                            "files"
                                        };
                                        ui.label(format!("{count} {unit}"));
                                    } else if let Some(time) = node
                                        .modified
                                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                        .and_then(|t| sysinfo::local_time_of_unix(t.as_secs()))
                                    {
                                        ui.label(format!("{} {}", time.date_dmy(), time.hm()));
                                    } else {
                                        ui.label(l("Дата недоступна", "Date unavailable"));
                                    }
                                },
                            );
                        },
                    );
                });
            }
        });
    if changed {
        space.refresh_rows();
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
                egui::CentralPanel::default().show(ui, |ui| action = draw_c8(ui, model, true));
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
        let visible = super::v11_tests::visible_benchmark_text;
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
            assert!(!launch.rect.intersects(pencil.rect));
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
            let (view, _) = c8_frame(&mut model, &ctx, 1230., vec![]);
            assert!(visible(&view, "Указать EXE").is_some());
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
    fn c8_keeps_all_logos_without_the_folder_and_reflows_3_2_1() {
        let missing =
            std::env::temp_dir().join(format!("c8-unplugged-{}", crate::repair::operation_id()));
        let mut model = PortableToolsUi {
            fixture_root: Some(missing),
            ..Default::default()
        };
        for (width, columns) in [(1230., 3), (775., 2), (480., 1)] {
            let ctx = egui::Context::default();
            fonts::install(&ctx);
            let (output, _) = c8_frame(&mut model, &ctx, width, vec![]);
            assert!(
                super::v11_tests::visible_benchmark_text(&output, "Папка программ недоступна")
                    .is_some()
            );
            assert!(super::v11_tests::visible_benchmark_text(&output, "Выбрать папку…").is_some());
            let first = placement(&ctx, c8::TOOLS[0], "c8-launch").rect;
            let same_line = c8::TOOLS[..3]
                .iter()
                .filter(|&&tool| placement(&ctx, tool, "c8-launch").rect.top() == first.top())
                .count();
            assert_eq!(same_line, columns);
            for tool in c8::TOOLS {
                let cached = ctx.data(|d| {
                    d.get_temp::<egui::TextureHandle>(egui::Id::new(("c8-icon", tool.id)))
                });
                assert!(cached.is_some(), "lost logo for {}", tool.name);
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
