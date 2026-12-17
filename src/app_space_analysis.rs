#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SpaceMode {
    #[default]
    Folders,
    TreeMap,
    FileTypes,
    Large,
    Duplicates,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpaceOrder {
    Name,
    Size,
    Allocated,
    Files,
    Folders,
    Modified,
}

#[derive(Default)]
struct SpaceAnalysisUi {
    open: bool,
    volumes: Vec<c4::Volume>,
    volume: usize,
    chosen_folder: Option<PathBuf>,
    typed_path: String,
    active_volume: String,
    active_capacity: Option<(u64, u64)>,
    scan: Option<Arc<c4::Scan>>,
    rx: Option<Receiver<c4::Scan>>,
    pending: Arc<Mutex<Option<c4::Batch>>>,
    cancelled: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    progress: Arc<Mutex<c4::Progress>>,
    repaint: Option<egui::Context>,
    view: c4::View,
    filter: c4::Filter,
    search: String,
    mode: SpaceMode,
    expanded: HashSet<usize>,
    rows: Vec<(usize, usize)>,
    selected: Option<usize>,
    focused_file: Option<usize>,
    sort: Option<(SpaceOrder, bool)>,
    sorted: Vec<usize>,
    min_large_mib: u64,
    large_cached: Vec<usize>,
    large_total: usize,
    column_width: Vec<f32>,
    extended: bool,
    volume_picker: bool,
    export_open: bool,
    export_rx: Option<Receiver<Result<PathBuf, String>>>,
    duplicates: Option<crate::maintenance::DiskDuplicateResult>,
    duplicates_rx: Option<Receiver<crate::maintenance::DiskDuplicateResult>>,
    duplicate_control: crate::maintenance::DiskDuplicateControl,
    toast: Option<(c4::Status, Instant)>,
    message: String,
}

impl SpaceAnalysisUi {
    fn show(&mut self) {
        self.open = true;
        self.volume_picker = true;
        if self.rx.is_none() {
            self.refresh_volumes();
        }
    }

    fn refresh_volumes(&mut self) {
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

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.duplicate_control.stop();
    }

    fn refresh_rows(&mut self) {
        self.rows = self
            .scan
            .as_ref()
            .map_or_else(Vec::new, |scan| scan.folder_rows(&self.expanded));
    }

    fn start(&mut self) -> std::io::Result<()> {
        if self.rx.is_some() || self.duplicates_rx.is_some() {
            return Ok(());
        }
        let (root, capacity) = if let Some(folder) = &self.chosen_folder {
            let matching = self.volumes.iter().find(|v| folder.starts_with(&v.root));
            (folder.clone(), matching.and_then(|v| v.capacity))
        } else if let Some(volume) = self.volumes.get(self.volume) {
            (volume.root.clone(), volume.capacity)
        } else {
            return Err(std::io::Error::other("No local volume selected"));
        };
        if !root.is_absolute() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Choose an absolute local path.",
            ));
        }
        if self.chosen_folder.is_some()
            && (!self.volumes.iter().any(|v| root.starts_with(&v.root))
                || root.ancestors().any(|p| {
                    std::fs::symlink_metadata(p).map_or(true, |m| !m.is_dir() || c4::redirected(&m))
                }))
        {
            return Err(std::io::Error::other(
                "Folder inaccessible, redirected or no longer on a local drive",
            ));
        }
        self.active_volume = if self.chosen_folder.is_some() {
            // Arbitrary filenames remain local. A folder run's automatic report
            // records its scope and volume, not its full personal path.
            format!(
                "Folder scan · {}",
                root.ancestors().last().unwrap_or(&root).display()
            )
        } else {
            root.to_string_lossy().into_owned()
        };
        self.active_capacity = capacity;
        self.scan = Some(Arc::new(c4::Scan::running(root.clone())));
        self.rows.clear();
        self.selected = None;
        self.focused_file = None;
        self.expanded.clear();
        self.sorted.clear();
        self.large_cached.clear();
        self.large_total = 0;
        self.duplicates = None;
        self.message.clear();
        self.toast = None;
        self.pending = Arc::default();
        self.progress = Arc::new(Mutex::new(c4::Progress {
            folder: root.clone(),
            ..Default::default()
        }));
        self.cancelled = Arc::default();
        self.paused = Arc::default();
        let progress = Arc::clone(&self.progress);
        let cancel = Arc::clone(&self.cancelled);
        let paused = Arc::clone(&self.paused);
        let pending = Arc::clone(&self.pending);
        let repaint = self.repaint.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("windiag-space".into())
            .spawn(move || {
                let notify = || {
                    if let Some(ctx) = &repaint {
                        ctx.request_repaint();
                    }
                };
                let result = c4::scan_live(
                    root,
                    &c4::Rules::windows(),
                    &cancel,
                    &paused,
                    &progress,
                    |batch| {
                        let mut slot = pending.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(previous) = slot.as_mut() {
                            previous.merge(batch);
                        } else {
                            *slot = Some(batch);
                        }
                        drop(slot);
                        notify();
                    },
                );
                let _ = tx.send(result);
                notify();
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

    fn accept_pending(&mut self) {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let (Some(batch), Some(scan)) = (pending, self.scan.as_mut())
            && let Some(scan) = Arc::get_mut(scan)
            && batch.apply(scan)
        {
            self.refresh_rows();
        }
    }

    fn choose_directory(&mut self, index: usize) {
        self.selected = Some(index).filter(|index| *index != 0);
        self.focused_file = None;
        self.rebuild_sort();
    }

    fn rebuild_sort(&mut self) {
        self.sorted.clear();
        let Some(scan) = self.scan.as_ref() else {
            return;
        };
        let query = self.search.trim().replace('\\', "/").to_lowercase();
        let filtered =
            self.view != c4::View::Space || self.filter != c4::Filter::All || !query.is_empty();
        if !filtered && (self.sort.is_none() || self.rx.is_some()) {
            return;
        }
        let matches = |index: usize| {
            let node = &scan.nodes[index];
            scan.matches_view(index, self.view)
                && (self.filter != c4::Filter::Files || !node.folder)
                && (self.filter != c4::Filter::Folders || node.folder)
                && (query.is_empty()
                    || node.name.to_string_lossy().to_lowercase().contains(&query)
                    || (query.contains('/')
                        && scan
                            .path(index)
                            .to_string_lossy()
                            .replace('\\', "/")
                            .to_lowercase()
                            .contains(&query)))
        };
        if query.is_empty() {
            self.sorted.extend(
                scan.nodes[self.selected.unwrap_or(0)]
                    .children
                    .iter()
                    .copied()
                    .filter(|&i| matches(i)),
            );
        } else {
            self.sorted
                .extend((1..scan.nodes.len()).filter(|&i| matches(i)));
        }
        let Some((order, ascending)) = self.sort.filter(|_| self.rx.is_none()) else {
            return;
        };
        let by = |left: usize, right: usize| {
            let a = &scan.nodes[left];
            let b = &scan.nodes[right];
            let aa = a.totals(self.view);
            let bb = b.totals(self.view);
            let cmp = match order {
                SpaceOrder::Name => a.name.cmp(&b.name),
                SpaceOrder::Size => aa.bytes.cmp(&bb.bytes),
                SpaceOrder::Allocated => aa.allocated.cmp(&bb.allocated),
                SpaceOrder::Files => aa.files.cmp(&bb.files),
                SpaceOrder::Folders => aa.folders.cmp(&bb.folders),
                SpaceOrder::Modified => a.modified.cmp(&b.modified),
            };
            if ascending { cmp } else { cmp.reverse() }
        };
        self.sorted
            .sort_unstable_by(|a, b| by(*a, *b).then_with(|| a.cmp(b)));
    }

    fn read_duplicates(&mut self, ctx: &egui::Context) {
        let Some(scan) = &self.scan else {
            return;
        };
        if self.rx.is_some() || self.duplicates_rx.is_some() {
            return;
        }
        self.duplicates = None;
        self.duplicate_control = Default::default();
        let (tx, rx) = std::sync::mpsc::channel();
        let control = self.duplicate_control.clone();
        let root = scan.root.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(crate::maintenance::read_disk_duplicates(&root, &control));
            ctx.request_repaint();
        });
        self.duplicates_rx = Some(rx);
    }

    fn prepare_large(&mut self) {
        self.large_cached.clear();
        self.large_total = 0;
        let Some(scan) = &self.scan else {
            return;
        };
        if self.rx.is_some() {
            return;
        }
        let min = self.min_large_mib.max(1).saturating_mul(1_000_000);
        // Keep the largest 2048 in a bounded heap. Their paths remain in the
        // shared scan, and a filtered count explains results beyond the list.
        let mut largest = std::collections::BinaryHeap::new();
        for (index, node) in scan.nodes.iter().enumerate() {
            let size = node.totals(c4::View::Space).bytes;
            if node.folder || size < min {
                continue;
            }
            self.large_total += 1;
            let pair = std::cmp::Reverse((size, index));
            if largest.len() < 2048 {
                largest.push(pair);
            } else if largest.peek().is_some_and(|old| pair < *old) {
                largest.pop();
                largest.push(pair);
            }
        }
        self.large_cached = largest
            .into_sorted_vec()
            .into_iter()
            .map(|std::cmp::Reverse((_, index))| index)
            .collect();
    }
}

impl WinStateDiagApp {
    fn poll_space_analysis(&mut self) {
        let space = &mut self.repair_center.space;
        if let Some(rx) = &space.duplicates_rx {
            match rx.try_recv() {
                Ok(result) => {
                    space.duplicates = Some(result);
                    space.duplicates_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    space.duplicates_rx = None;
                    space.message = if self.language == Language::Ru {
                        "Поток проверки дубликатов завершён без результата."
                    } else {
                        "The duplicate worker returned no result."
                    }
                    .into();
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &space.export_rx {
            match rx.try_recv() {
                Ok(result) => {
                    space.message = match result {
                        Ok(path) => path.display().to_string(),
                        Err(error) => error,
                    };
                    space.export_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    space.export_rx = None;
                    space.message = if self.language == Language::Ru {
                        "Экспорт не завершён."
                    } else {
                        "Export did not finish."
                    }
                    .into();
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        let Some(rx) = &space.rx else {
            return;
        };
        let scan = match rx.try_recv() {
            Ok(scan) => Some(scan),
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                space.accept_pending();
                return;
            }
            Err(_) => None,
        };
        space.rx = None;
        self.finish_space_analysis(scan);
    }

    fn finish_space_analysis(&mut self, scan: Option<c4::Scan>) {
        let ru = self.language == Language::Ru;
        let space = &mut self.repair_center.space;
        let status = scan.as_ref().map_or(c4::Status::Error, |scan| scan.status);
        let measured = scan.as_ref().and_then(|scan| {
            (scan.status != c4::Status::Error)
                .then(|| scan.nodes[0].totals(c4::View::Candidates).bytes)
        });
        let root_skips = scan.as_ref().map(c4::Scan::skipped);
        let detail = if let Some(scan) = scan.as_ref() {
            let values = scan.nodes[0].totals(c4::View::Space);
            let progress = space.progress();
            format!(
                "{} · files={} · folders={} · logical_bytes={} · known_allocated_bytes={} · allocation_unknown={} · inaccessible={} · skipped_links={} · offline={} · elapsed_ms={}",
                status.name(ru),
                values.files,
                values.folders,
                values.bytes,
                values.allocated,
                values.allocation_unknown,
                scan.inaccessible,
                scan.links_skipped,
                scan.offline_skipped,
                progress.elapsed.as_millis()
            )
        } else if !space.message.is_empty() {
            space.message.clone()
        } else {
            status.name(ru).to_owned()
        };
        space.scan = scan.map(Arc::new);
        space.pending = Arc::default();
        space.refresh_rows();
        space.rebuild_sort();
        if space.mode == SpaceMode::Large {
            space.prepare_large();
        }
        space.toast = Some((status, Instant::now()));
        let volume = space.active_volume.clone();
        self.add_repair_extra(
            "SpaceAnalysis",
            &volume,
            status.code(),
            &detail,
            measured,
            root_skips,
        );
    }
}

impl WinStateDiagApp {
    fn space_analysis_window(&mut self, ctx: &egui::Context, ru: bool) {
        let busy = self.report_busy();
        let space = &mut self.repair_center.space;
        if !space.open {
            return;
        }
        let title = repair_extra_text(
            ru,
            "EXPC Disk Analyzer — Анализ дискового пространства",
            "Disk Space Analyzer",
        );
        let mut open = true;
        let mut close = false;
        space.repaint = Some(ctx.clone());
        repair_dialog(
            ctx,
            "space-analysis",
            title,
            ui::satin::Icon::Drive,
            [1200., 820.],
            &mut open,
            |ui| {
                close |= draw_space_analyzer(ui, space, ru, busy);
            },
        );
        space.open = open && !close;
    }

    fn space_notice(&mut self, ctx: &egui::Context, ru: bool) {
        let tr = |a, b| repair_extra_text(ru, a, b);
        let space = &mut self.repair_center.space;
        if let Some((status, time)) = space.toast
            && time.elapsed() < Duration::from_secs(10)
        {
            let mut close = false;
            egui::Area::new(egui::Id::new("space-notice"))
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-18., -24.))
                .show(ctx, |ui| {
                    space_panel(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(status.name(ru));
                            close = ui
                                .small_button("×")
                                .on_hover_text(tr("Закрыть уведомление", "Dismiss notice"))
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

fn space_panel<R>(ui: &mut egui::Ui, body: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(ui::satin::CARD.bottom)
        .stroke(egui::Stroke::new(1., ui::satin::CARD.border))
        .corner_radius(8)
        .inner_margin(9.)
        .show(ui, body)
        .inner
}

fn space_action(
    ui: &mut egui::Ui,
    id: &'static str,
    label: &str,
    icon: Option<ui::satin::Icon>,
    surface: ui::satin::Surface,
    enabled: bool,
) -> egui::Response {
    let text = ui
        .painter()
        .layout_no_wrap(
            label.into(),
            ui::fonts::font(rl::style(14., Weight::Semibold)),
            ui::satin::TEXT,
        )
        .size()
        .x;
    let width = (text + if icon.is_some() { 48. } else { 22. }).max(34.);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 34.), egui::Sense::hover());
    ui::satin::button(
        ui,
        rect,
        ui.id().with(id),
        label,
        icon,
        enabled,
        surface,
        14.,
    )
}

fn draw_space_analyzer(
    ui: &mut egui::Ui,
    space: &mut SpaceAnalysisUi,
    ru: bool,
    busy: bool,
) -> bool {
    use ui::satin::{self, Icon};
    let tr = |a, b| repair_extra_text(ru, a, b);
    ui.visuals_mut().selection.bg_fill = satin::CONTROL.bottom;
    ui.visuals_mut().selection.stroke = egui::Stroke::new(1., satin::CYAN);
    let widgets = &mut ui.style_mut().visuals.widgets;
    widgets.inactive.bg_fill = satin::CARD.top;
    widgets.inactive.weak_bg_fill = satin::CARD.bottom;
    widgets.inactive.bg_stroke = egui::Stroke::new(1., satin::CARD.border);
    widgets.hovered.bg_fill = satin::CONTROL.top;
    widgets.hovered.weak_bg_fill = satin::CONTROL.bottom;
    widgets.hovered.bg_stroke = egui::Stroke::new(1., satin::CYAN);
    widgets.active = widgets.hovered;
    let running = space.rx.is_some();
    let hash_running = space.duplicates_rx.is_some();
    let can_choose = !running && !hash_running;
    let can_start =
        can_choose && !busy && (space.chosen_folder.is_some() || !space.volumes.is_empty());
    let paused = space.paused.load(Ordering::Acquire);
    let cancelling = space.cancelled.load(Ordering::Acquire);
    let progress = space.progress();
    let scan = space.scan.as_ref().map(Arc::clone);
    let mut start = false;
    let mut close = false;
    ui.heading(
        egui::RichText::new("EXPC Disk Analyzer")
            .size(21.)
            .strong()
            .color(satin::CYAN),
    );
    ui.horizontal_wrapped(|ui| {
        if space_action(
            ui,
            "drive",
            tr("Выбрать диск", "Choose drive"),
            Some(Icon::Drive),
            satin::BRONZE,
            can_choose,
        )
        .clicked()
        {
            space.volume_picker = !space.volume_picker;
        }
        if space_action(
            ui,
            "folder",
            tr("Выбрать папку", "Choose folder"),
            Some(Icon::Folder),
            satin::BRONZE,
            can_choose,
        )
        .clicked()
        {
            match crate::win_dialog::open_folder(tr(
                "Выбрать папку для анализа",
                "Choose folder to scan",
            )) {
                crate::win_dialog::SavePick::Cancelled => {}
                crate::win_dialog::SavePick::Unavailable => {
                    space.message = tr(
                        "Диалог недоступен. Введите путь вручную.",
                        "Picker unavailable. Enter a path manually.",
                    )
                    .into()
                }
                crate::win_dialog::SavePick::Path(path) => {
                    if space.volumes.iter().any(|v| path.starts_with(&v.root)) {
                        space.chosen_folder = Some(path);
                    } else {
                        space.message = tr(
                            "Выбери папку на локальном диске.",
                            "Choose a folder on a local drive.",
                        )
                        .into();
                    }
                }
            }
        }
        start |= space_action(
            ui,
            "scan",
            tr("Сканировать", "Scan"),
            Some(Icon::Play),
            satin::BLUE,
            can_start,
        )
        .clicked();
        let pause_label = if paused {
            tr("Продолжить", "Resume")
        } else {
            tr("Пауза", "Pause")
        };
        if space_action(
            ui,
            "pause",
            pause_label,
            Some(if paused { Icon::Play } else { Icon::Pause }),
            satin::TOOL,
            running && !cancelling,
        )
        .clicked()
        {
            space.paused.store(!paused, Ordering::Release);
        }
        if space_action(
            ui,
            "stop",
            tr("Остановить", "Stop"),
            Some(Icon::Stop),
            satin::RED,
            (running || hash_running) && !cancelling,
        )
        .clicked()
        {
            space.cancel();
            if hash_running {
                space.message = tr(
                    "Запрошена остановка поиска дубликатов…",
                    "Duplicate search cancellation requested…",
                )
                .into();
            }
        }
        if space_action(
            ui,
            "refresh",
            tr("Обновить", "Refresh"),
            Some(Icon::Refresh),
            satin::CONTROL,
            can_start,
        )
        .clicked()
        {
            space.refresh_volumes();
            start = true;
        }
        if space_action(
            ui,
            "export",
            tr("Экспорт", "Export"),
            Some(Icon::Report),
            satin::TOOL,
            !running && scan.is_some() && space.export_rx.is_none(),
        )
        .clicked()
        {
            space.export_open = !space.export_open;
        }
        close |=
            space_action(ui, "close", tr("Закрыть", "Close"), None, satin::TOOL, true).clicked();
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("Путь", "Path"));
        ui.add_enabled(
            can_choose,
            egui::TextEdit::singleline(&mut space.typed_path).desired_width(235.),
        );
        if ui
            .add_enabled(can_choose, egui::Button::new(tr("Выбрать", "Select")))
            .clicked()
        {
            let path = PathBuf::from(space.typed_path.trim());
            if path.is_absolute()
                && space.volumes.iter().any(|v| path.starts_with(&v.root))
                && path
                    .components()
                    .all(|c| !matches!(c, std::path::Component::ParentDir))
                && path.ancestors().all(|p| {
                    std::fs::symlink_metadata(p).is_ok_and(|m| {
                        m.is_dir() && !m.file_type().is_symlink() && !c4::redirected(&m)
                    })
                })
            {
                space.chosen_folder = Some(path);
                space.message.clear();
            } else {
                space.message = tr(
                    "Путь недоступен или не является локальной папкой.",
                    "Inaccessible or unsupported local path.",
                )
                .into();
            }
        }
    });
    if space.volume_picker && can_choose {
        space_panel(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (i, volume) in space.volumes.iter().enumerate() {
                    let mut name = format!("{} {}", volume.root.display(), volume.info);
                    if let Some((used, free)) = volume.capacity {
                        let total = used.saturating_add(free);
                        name += &format!(
                            "  {} / {} · {:.0}% · {} {}",
                            c4::bytes(used, ru),
                            c4::bytes(total, ru),
                            used as f64 * 100. / total.max(1) as f64,
                            tr("свободно", "free"),
                            c4::bytes(free, ru)
                        );
                    }
                    if ui
                        .selectable_label(space.chosen_folder.is_none() && i == space.volume, name)
                        .clicked()
                    {
                        space.volume = i;
                        space.chosen_folder = None;
                        space.volume_picker = false;
                    }
                }
            });
        });
    }
    if space.export_open
        && !running
        && let Some(scan) = &scan
    {
        ui.horizontal_wrapped(|ui| {
            for (id, name, fmt) in [
                ("csv", "CSV", c4::ExportFormat::Csv),
                ("html", "HTML", c4::ExportFormat::Html),
                ("md", "Markdown", c4::ExportFormat::Markdown),
            ] {
                let label = format!("{} {name}", tr("Сохранить", "Save"));
                if space_action(
                    ui,
                    id,
                    &label,
                    Some(Icon::Save),
                    satin::TOOL,
                    space.export_rx.is_none(),
                )
                .clicked()
                {
                    space.export_open = false;
                    let name = format!("EXPC-Disk-Analyzer.{}", fmt.extension());
                    let dir = exe_dir();
                    if let crate::win_dialog::SavePick::Path(file) =
                        crate::win_dialog::save_as(&dir, &name, &label)
                    {
                        let (tx, rx) = std::sync::mpsc::channel();
                        let scan = Arc::clone(scan);
                        let wake = ui.ctx().clone();
                        std::thread::spawn(move || {
                            let result = scan
                                .export(&file, fmt)
                                .map(|_| file)
                                .map_err(|e| e.to_string());
                            let _ = tx.send(result);
                            wake.request_repaint();
                        });
                        space.export_rx = Some(rx);
                    }
                }
            }
        });
    }
    let target = space
        .chosen_folder
        .as_deref()
        .or_else(|| space.volumes.get(space.volume).map(|v| v.root.as_path()));
    if let Some(path) = target {
        ui.label(egui::RichText::new(path.to_string_lossy()).color(satin::MUTED))
            .on_hover_text(path.display().to_string());
    } else {
        ui.label(tr(
            "Нет доступных локальных томов",
            "No local volumes available",
        ));
    }
    if start && let Err(error) = space.start() {
        space.message = format!(
            "{}: {error}",
            tr("Не удалось начать анализ", "Unable to start scan")
        );
    }
    if !space.message.is_empty() {
        ui.label(egui::RichText::new(&space.message).color(satin::GOLD));
    }

    if let Some(scan) = &scan {
        draw_space_overview(ui, space, scan, &progress, ru);
        if running {
            let state = if cancelling {
                tr("Запрошена остановка…", "Cancellation requested…")
            } else if paused {
                tr("Пауза", "Paused")
            } else {
                tr("Анализ выполняется…", "Scanning…")
            };
            ui.label(format!("{state}  ·  {}", progress.folder.display()))
                .on_hover_text(progress.folder.display().to_string());
            let (rect, _) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 12.), egui::Sense::hover());
            crate::ui::spectrum::paint(
                ui,
                rect,
                if paused || cancelling { Some(0.) } else { None },
                satin::CYAN,
            );
        } else {
            ui.colored_label(
                match scan.status {
                    c4::Status::Complete => satin::GREEN.border,
                    c4::Status::Error => satin::RED.border,
                    _ => satin::GOLD,
                },
                scan.status.name(ru),
            );
        }
        if scan.limited {
            ui.label(tr(
                "Достигнут предел индекса. Результат неполный.",
                "Index limit reached. Results are partial.",
            ));
        }
        if running || hash_running || space.export_rx.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }

        ui.horizontal_wrapped(|ui| {
            for (mode, id, label) in [
                (SpaceMode::Folders, "folders", tr("Папки", "Folders")),
                (SpaceMode::TreeMap, "map", tr("Карта диска", "TreeMap")),
                (
                    SpaceMode::FileTypes,
                    "types",
                    tr("Типы файлов", "File types"),
                ),
                (
                    SpaceMode::Large,
                    "large",
                    tr("Крупные файлы", "Large files"),
                ),
                (
                    SpaceMode::Duplicates,
                    "duplicates",
                    tr("Дубликаты", "Duplicates"),
                ),
            ] {
                let surface = if space.mode == mode {
                    satin::VIOLET
                } else {
                    satin::TOOL
                };
                if space_action(ui, id, label, None, surface, true).clicked() && space.mode != mode
                {
                    space.mode = mode;
                    if mode == SpaceMode::Large {
                        space.prepare_large();
                    }
                }
            }
        });
        match space.mode {
            SpaceMode::Folders => draw_space_folders(ui, space, scan, ru),
            SpaceMode::TreeMap => draw_space_treemap(ui, space, scan, ru),
            SpaceMode::FileTypes => draw_space_file_types(ui, scan, ru),
            SpaceMode::Large => draw_space_large(ui, space, scan, ru),
            SpaceMode::Duplicates => draw_space_duplicates(ui, space, ru),
        }
    } else {
        space_panel(ui, |ui| {
            ui.label(tr(
                "Выбери диск или папку и запусти анализ.",
                "Choose a drive or folder and start the scan.",
            ));
        });
    }
    close
}

fn draw_space_overview(
    ui: &mut egui::Ui,
    space: &SpaceAnalysisUi,
    scan: &c4::Scan,
    progress: &c4::Progress,
    ru: bool,
) {
    use ui::satin;
    let tr = |a, b| repair_extra_text(ru, a, b);
    let totals = scan.nodes[0].totals(c4::View::Space);
    let unknown = tr("—", "—");
    let (used, free) = space.active_capacity.unzip();
    let seconds = progress.elapsed.as_secs_f64();
    let counters = [
        (
            tr("Объём тома", "Volume capacity"),
            used.zip(free)
                .map(|(a, b)| c4::bytes(a.saturating_add(b), ru))
                .unwrap_or_else(|| unknown.into()),
        ),
        (
            tr("Занято", "Used"),
            used.map(|b| c4::bytes(b, ru))
                .unwrap_or_else(|| unknown.into()),
        ),
        (
            tr("Свободно", "Free"),
            free.map(|b| c4::bytes(b, ru))
                .unwrap_or_else(|| unknown.into()),
        ),
        (
            tr("Учтено на диске", "Allocated so far"),
            c4::bytes(totals.allocated, ru),
        ),
        (
            tr("Просмотрено файлов", "Files inspected"),
            progress.files.to_string(),
        ),
        (
            tr("Просмотрено папок", "Folders inspected"),
            progress.folders.to_string(),
        ),
        (
            tr("Ошибки доступа", "Access errors"),
            scan.inaccessible.to_string(),
        ),
        (
            tr("Файлов/с", "Files/s"),
            if seconds > 0. {
                format!("{:.0}", progress.files as f64 / seconds)
            } else {
                unknown.into()
            },
        ),
        (
            tr("Время", "Elapsed"),
            format!(
                "{:02}:{:02}",
                progress.elapsed.as_secs() / 60,
                progress.elapsed.as_secs() % 60
            ),
        ),
    ];
    space_panel(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            for (key, value) in counters {
                ui.label(egui::RichText::new(format!("{key}  {value}")).color(satin::TEXT));
            }
        });
        let response = ui.label(
            egui::RichText::new(format!(
                "{} {}  ·  {} {}",
                tr("Недоступное выделение", "Unknown allocation"),
                totals.allocation_unknown,
                tr("Пропущено ссылок / вне сети", "Skipped links / offline"),
                scan.links_skipped + scan.offline_skipped,
            ))
            .color(satin::MUTED)
            .small(),
        );
        response.on_hover_text(tr(
            "Занятое место берётся у Windows. Учёт файлов зависит от доступности, жёстких ссылок, метаданных и снимков тома.",
            "Windows supplies volume usage. File totals depend on access, hard links, metadata and snapshots.",
        ));
        if let (Some(used), Some(free)) = (used, free) {
            draw_space_rail(ui, scan, used, free, ru);
        }
    });
}

fn draw_space_rail(ui: &mut egui::Ui, scan: &c4::Scan, used: u64, free: u64, ru: bool) {
    use crate::ui::spectrum;
    use ui::satin;
    let tr = |a, b| repair_extra_text(ru, a, b);
    let capacity = used.saturating_add(free);
    if capacity == 0 {
        return;
    }
    let (rail, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 24.), egui::Sense::hover());
    let total = scan.nodes[0].totals(c4::View::Space).allocated;
    let mut x = rail.left();
    let mut add =
        |ui: &mut egui::Ui, amount: u64, tint: egui::Color32, key: usize, detail: String| {
            if amount == 0 {
                return;
            }
            let width = rail.width() * (amount as f64 / capacity as f64) as f32;
            let rect = egui::Rect::from_min_size(
                egui::pos2(x, rail.top()),
                egui::vec2(width, rail.height()),
            );
            x += width;
            let response = ui.interact(
                rect,
                ui.id().with(("space-rail", key)),
                if key < usize::MAX - 3 {
                    egui::Sense::click()
                } else {
                    egui::Sense::hover()
                },
            );
            spectrum::paint(ui, rect, Some(1.), tint);
            if response.on_hover_text(detail).clicked() && key < usize::MAX - 3 {
                let path = scan.path(key);
                if scan.nodes[key].folder {
                    let _ = crate::engine::shell_open_in(&path, None);
                } else {
                    let _ = crate::engine::reveal_in_explorer(&path);
                }
            }
        };
    let mut available = used.min(total);
    for &key in scan.nodes[0].children.iter().take(40) {
        let object = &scan.nodes[key];
        let a = object.totals(c4::View::Space);
        let amount = a.allocated.min(available);
        available -= amount;
        let fraction = if total > 0 {
            a.allocated as f32 / total as f32
        } else {
            0.
        };
        let detail = format!(
            "{}\n{}\n{} {} · {} {} · {:.2}% · {} {}",
            object.name.to_string_lossy(),
            scan.path(key).display(),
            tr("Размер", "Size"),
            c4::bytes(a.bytes, ru),
            tr("На диске", "Allocated"),
            c4::bytes(a.allocated, ru),
            fraction * 100.,
            a.files,
            tr("файлов", "files")
        );
        add(ui, amount, spectrum::space_color(fraction), key, detail);
    }
    add(
        ui,
        available,
        satin::INFO,
        usize::MAX - 2,
        tr("Другие учтённые объекты", "Other accounted items").into(),
    );
    add(
        ui,
        used.saturating_sub(total),
        egui::Color32::from_rgb(96, 106, 126),
        usize::MAX - 1,
        tr("Занято, ещё не учтено", "Used, not accounted").into(),
    );
    add(
        ui,
        free,
        egui::Color32::from_rgb(27, 54, 69),
        usize::MAX,
        tr("Свободное место", "Free space").into(),
    );
    let text = if total > used {
        tr(
            "Учтённый объём превышает снимок занятого места. Значения получены в разные моменты.",
            "Accounted allocation exceeds the used-space snapshot. Values were measured at different times.",
        )
    } else {
        tr(
            "Цвет показывает долю объёма. Серый — занято, ещё не учтено. Тёмный — свободно.",
            "Color shows size share. Gray is used, not accounted. Dark is free.",
        )
    };
    ui.small(text);
}

fn space_node_issue(node: &c4::Node, ru: bool) -> &'static str {
    let tr = |a, b| repair_extra_text(ru, a, b);
    match node.issue {
        Some(c4::NodeIssue::Inaccessible) => tr("Нет доступа", "Access unavailable"),
        Some(c4::NodeIssue::Reparse) => tr(
            "Точка повторной обработки / junction",
            "Reparse point / junction",
        ),
        Some(c4::NodeIssue::Symlink) => tr("Символическая ссылка", "Symbolic link"),
        Some(c4::NodeIssue::Offline) => tr("Нет локального содержимого", "Offline placeholder"),
        None if node.physical_alias => tr(
            "Место учтено по другой жёсткой ссылке",
            "Allocation attributed to another hard link",
        ),
        None => "",
    }
}

fn draw_space_folders(ui: &mut egui::Ui, space: &mut SpaceAnalysisUi, scan: &c4::Scan, ru: bool) {
    use ui::satin::{self, Icon};
    let tr = |a, b| repair_extra_text(ru, a, b);
    let mut refresh = false;
    ui.horizontal_wrapped(|ui| {
        for (mode, id, label) in [
            (c4::View::Space, "by_path", tr("Всё", "All items")),
            (
                c4::View::Candidates,
                "candidates",
                tr("Кандидаты на очистку", "Cleanup candidates"),
            ),
            (
                c4::View::Diagnostics,
                "evidence",
                tr("Диагностические данные", "Diagnostic evidence"),
            ),
        ] {
            let surface = if space.view == mode {
                satin::VIOLET
            } else {
                satin::TOOL
            };
            if space_action(ui, id, label, None, surface, true).clicked() {
                space.view = mode;
                refresh = true;
            }
        }
        refresh |= ui
            .add(
                egui::TextEdit::singleline(&mut space.search)
                    .desired_width(165.)
                    .hint_text(tr("Имя или путь", "Name or path")),
            )
            .changed();
        let old = space.filter;
        egui::ComboBox::from_id_salt("space-kind-filter")
            .selected_text(match space.filter {
                c4::Filter::All => tr("Файлы и папки", "Files and folders"),
                c4::Filter::Files => tr("Файлы", "Files"),
                c4::Filter::Folders => tr("Папки", "Folders"),
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(
                    &mut space.filter,
                    c4::Filter::All,
                    tr("Файлы и папки", "Files and folders"),
                );
                ui.selectable_value(&mut space.filter, c4::Filter::Files, tr("Файлы", "Files"));
                ui.selectable_value(
                    &mut space.filter,
                    c4::Filter::Folders,
                    tr("Папки", "Folders"),
                );
            });
        refresh |= old != space.filter;
        if space_action(
            ui,
            "columns",
            tr("Колонки", "Columns"),
            Some(Icon::Gear),
            if space.extended {
                satin::VIOLET
            } else {
                satin::TOOL
            },
            true,
        )
        .clicked()
        {
            space.extended = !space.extended;
        }
    });
    if refresh {
        space.rebuild_sort();
    }
    let whole = ui.available_size();
    let wide = whole.x >= 580.;
    let mut target = None;
    let mut draw_tree = |ui: &mut egui::Ui, space: &mut SpaceAnalysisUi, height: f32| {
        space_panel(ui, |ui| {
            ui.strong(tr("Дерево каталогов", "Directory tree"));
            if ui
                .selectable_label(space.selected.is_none(), scan.root.to_string_lossy())
                .clicked()
            {
                target = Some(0);
            }
            let mut expand = None;
            egui::ScrollArea::vertical()
                .id_salt("space-directory-tree")
                .max_height((height - 145.).max(48.))
                .auto_shrink([false, false])
                .show_rows(ui, 25., space.rows.len(), |ui, range| {
                    for &(index, depth) in &space.rows[range] {
                        let node = &scan.nodes[index];
                        ui.horizontal(|ui| {
                            ui.add_space((depth.min(8) * 10) as f32);
                            let (icon_rect, _) = ui
                                .allocate_exact_size(egui::Vec2::splat(19.), egui::Sense::hover());
                            let toggle = ui.interact(
                                icon_rect,
                                ui.id().with(("expand", index)),
                                egui::Sense::click(),
                            );
                            let expanded = space.expanded.contains(&index);
                            let tip = if expanded {
                                tr("Свернуть", "Collapse")
                            } else {
                                tr("Раскрыть", "Expand")
                            };
                            toggle.widget_info(|| {
                                egui::WidgetInfo::labeled(egui::WidgetType::Button, true, tip)
                            });
                            (if expanded { Icon::Down } else { Icon::Right }).draw(
                                ui.painter(),
                                icon_rect.shrink(3.),
                                satin::INFO,
                            );
                            if toggle.on_hover_text(tip).clicked() && node.issue.is_none() {
                                expand = Some(index);
                            }
                            let (icon, _) = ui
                                .allocate_exact_size(egui::Vec2::splat(16.), egui::Sense::hover());
                            Icon::Folder.draw(ui.painter(), icon, satin::GOLD);
                            let observed = node.totals(c4::View::Space).allocated;
                            let label = if node.issue.is_some() {
                                format!("{} · —", node.name.to_string_lossy())
                            } else {
                                format!(
                                    "{} · {}",
                                    node.name.to_string_lossy(),
                                    c4::bytes(observed, ru)
                                )
                            };
                            if ui
                                .selectable_label(space.selected == Some(index), label)
                                .on_hover_text(format!(
                                    "{}\n{}",
                                    scan.path(index).display(),
                                    space_node_issue(node, ru)
                                ))
                                .clicked()
                            {
                                target = Some(index);
                            }
                        });
                    }
                });
            if let Some(index) = expand {
                if !space.expanded.remove(&index) {
                    space.expanded.insert(index);
                }
                space.refresh_rows();
            }
            ui.separator();
            ui.strong(tr("Локальные диски", "Local drives"));
            egui::ScrollArea::vertical()
                .id_salt("space-local-drives")
                .max_height(78.)
                .show(ui, |ui| {
                    for (i, volume) in space.volumes.iter().enumerate() {
                        let label = volume.capacity.map_or_else(
                            || volume.root.display().to_string(),
                            |(used, free)| {
                                let total = used.saturating_add(free);
                                let pct = if total == 0 {
                                    0.
                                } else {
                                    free as f64 * 100. / total as f64
                                };
                                format!(
                                    "{} · {} / {} · {:.1}%",
                                    volume.root.display(),
                                    c4::bytes(free, ru),
                                    c4::bytes(total, ru),
                                    pct
                                )
                            },
                        );
                        if ui
                            .selectable_label(
                                space.volume == i && space.chosen_folder.is_none(),
                                label,
                            )
                            .on_hover_text(tr(
                                "Свободно / ёмкость · доля свободного",
                                "Free / capacity · free share",
                            ))
                            .clicked()
                            && space.rx.is_none()
                        {
                            space.volume = i;
                            space.chosen_folder = None;
                        }
                    }
                });
        });
    };
    if wide {
        let left = (whole.x * 0.32).clamp(185., 390.);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(left, whole.y),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_max_width(left);
                    draw_tree(ui, space, whole.y);
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2((whole.x - left - 12.).max(250.), whole.y),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    draw_space_table(ui, space, scan, ru);
                },
            );
        });
    } else {
        ui.collapsing(tr("Дерево и диски", "Tree and drives"), |ui| {
            draw_tree(ui, space, 170.)
        });
        draw_space_table(ui, space, scan, ru);
    }
    if let Some(index) = target {
        space.choose_directory(index);
    }
}

fn draw_space_table(ui: &mut egui::Ui, space: &mut SpaceAnalysisUi, scan: &c4::Scan, ru: bool) {
    use ui::satin::{self, Icon};
    let tr = |a, b| repair_extra_text(ru, a, b);
    let parent = space.selected.unwrap_or(0);
    let total = scan.nodes[parent].totals(space.view).allocated;
    let mut target = None;
    let mut open_parent = None;
    let mut focus = None;
    let mut sort = None;
    let pathname = scan.path(parent);
    ui.horizontal_wrapped(|ui| {
        if let Some(previous) = scan.nodes[parent].parent
            && space_action(ui, "up", tr("Выше", "Parent"), None, satin::TOOL, true).clicked()
        {
            open_parent = Some(previous);
        }
        ui.label(egui::RichText::new(pathname.display().to_string()).strong())
            .on_hover_text(pathname.display().to_string());
    });
    if space.column_width.is_empty() {
        space.column_width = vec![
            233., 103., 108., 146., 67., 69., 128., 126., 100., 108., 96., 122., 238.,
        ];
    }
    let cols = [
        (tr("Имя", "Name"), Some(SpaceOrder::Name)),
        (tr("Размер", "Size"), Some(SpaceOrder::Size)),
        (tr("На диске", "Allocated"), Some(SpaceOrder::Allocated)),
        (tr("Доля родителя", "Share of parent"), None),
        (tr("Файлы", "Files"), Some(SpaceOrder::Files)),
        (tr("Папки", "Folders"), Some(SpaceOrder::Folders)),
        (tr("Изменено", "Modified"), Some(SpaceOrder::Modified)),
        (tr("Создано", "Created"), None),
        (tr("Атрибуты", "Attributes"), None),
        (tr("Тип файла", "File type"), None),
        (tr("Владелец", "Owner"), None),
        (tr("Последний доступ", "Last access"), None),
        (tr("Полный путь", "Full path"), None),
    ];
    let count = if space.extended { cols.len() } else { 7 };
    let height = (ui.available_height() - 82.).max(48.);
    let width = space.column_width[..count].iter().sum::<f32>();
    let row_height = 29.;
    let sorted = space.sort.is_some() && space.rx.is_none();
    let rows = if sorted
        || space.view != c4::View::Space
        || space.filter != c4::Filter::All
        || !space.search.trim().is_empty()
    {
        space.sorted.as_slice()
    } else {
        scan.nodes[parent].children.as_slice()
    };
    let columns = &mut space.column_width;
    egui::ScrollArea::horizontal()
        .id_salt("space-table-horizontal")
        .show(ui, |ui| {
            let (header, _) =
                ui.allocate_exact_size(egui::vec2(width, row_height), egui::Sense::hover());
            ui.painter().rect_filled(header, 5, satin::CARD.top);
            let mut x = header.left();
            for (column, (label, order)) in cols[..count].iter().copied().enumerate() {
                let w = columns[column];
                let r = egui::Rect::from_min_size(
                    egui::pos2(x, header.top()),
                    egui::vec2(w, row_height),
                );
                if order.is_some() && space.rx.is_none() {
                    let resp = ui.interact(
                        r.shrink2(egui::vec2(4., 0.)),
                        ui.id().with(("space-sort", column)),
                        egui::Sense::click(),
                    );
                    resp.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label)
                    });
                    if resp.clicked() {
                        sort = order;
                    }
                }
                let caption = if space.sort.is_some_and(|(value, _)| Some(value) == order) {
                    format!(
                        "{label} {}",
                        if space.sort.is_some_and(|(_, ascending)| ascending) {
                            "↑"
                        } else {
                            "↓"
                        }
                    )
                } else {
                    label.into()
                };
                satin::label(
                    ui.painter(),
                    &caption,
                    r.shrink2(egui::vec2(8., 0.)),
                    14.,
                    Weight::Semibold,
                    satin::TEXT,
                    egui::Align::Min,
                );
                let grip =
                    egui::Rect::from_center_size(r.right_center(), egui::vec2(6., row_height));
                let resp = ui
                    .interact(
                        grip,
                        ui.id().with(("space-column-width", column)),
                        egui::Sense::drag(),
                    )
                    .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                if resp.dragged() {
                    columns[column] = (w + resp.drag_delta().x).clamp(54., 460.);
                }
                ui.painter().vline(
                    r.right(),
                    r.y_range(),
                    egui::Stroke::new(1., satin::CARD.border),
                );
                x += w;
            }
            egui::ScrollArea::vertical()
                .id_salt(("space-table-rows", parent))
                .max_height(height)
                .auto_shrink([false, false])
                .show_rows(ui, row_height, rows.len(), |ui, range| {
                    for &index in &rows[range] {
                        let node = &scan.nodes[index];
                        let totals = node.totals(space.view);
                        let (r, _) = ui.allocate_exact_size(
                            egui::vec2(width, row_height),
                            egui::Sense::hover(),
                        );
                        let resp = ui.interact(
                            r,
                            ui.id().with(("space-file-row", index)),
                            egui::Sense::click(),
                        );
                        resp.widget_info(|| {
                            egui::WidgetInfo::labeled(
                                egui::WidgetType::Button,
                                true,
                                node.name.to_string_lossy(),
                            )
                        });
                        if resp.clicked() {
                            focus = Some(index);
                        }
                        if resp.double_clicked() && node.folder && node.issue.is_none() {
                            target = Some(index);
                        }
                        if space.focused_file == Some(index) {
                            ui.painter().rect_filled(r, 5, satin::CONTROL.bottom);
                            ui.painter().rect_stroke(
                                r,
                                5,
                                egui::Stroke::new(1., satin::CYAN),
                                egui::StrokeKind::Inside,
                            );
                        } else if resp.hovered() {
                            ui.painter().rect_filled(r, 5, satin::CARD.top);
                        }
                        let fraction = (total > 0
                            && totals.allocation_unknown < totals.files.max(1)
                            && node.issue.is_none())
                        .then(|| (totals.allocated as f64 / total as f64).clamp(0., 1.) as f32);
                        let allocation = if node.issue.is_some()
                            || (totals.allocation_unknown > 0 && totals.allocated == 0)
                        {
                            "—".into()
                        } else if totals.allocation_unknown > 0 {
                            format!("{} + ?", c4::bytes(totals.allocated, ru))
                        } else {
                            c4::bytes(totals.allocated, ru)
                        };
                        let issue = space_node_issue(node, ru);
                        let name = node.name.to_string_lossy();
                        let full = scan.path(index);
                        let display_path = full.to_string_lossy();
                        let typ = if node.folder {
                            tr("Каталог", "Folder")
                        } else {
                            full.extension().and_then(|v| v.to_str()).unwrap_or("—")
                        };
                        let attrs = if node.attributes == 0 {
                            "—".into()
                        } else {
                            format!("0x{:04X}", node.attributes)
                        };
                        let mut logical = c4::bytes(totals.bytes, ru);
                        if node.issue.is_some() {
                            logical = "—".into();
                        }
                        let mut labels = vec![
                            name.into_owned(),
                            logical,
                            allocation,
                            String::new(),
                            totals.files.to_string(),
                            totals.folders.to_string(),
                            space_date(node.modified),
                        ];
                        if space.extended {
                            labels.extend([
                                space_date(node.created),
                                attrs,
                                typ.to_owned(),
                                "—".into(),
                                "—".into(),
                                display_path.to_string(),
                            ]);
                        }
                        let mut x = r.left();
                        for (column, text) in labels.into_iter().enumerate() {
                            let w = columns[column];
                            let rect = egui::Rect::from_min_size(
                                egui::pos2(x, r.top()),
                                egui::vec2(w, r.height()),
                            );
                            x += w;
                            if column == 3 {
                                if let Some(frac) = fraction {
                                    let scale = egui::Rect::from_min_max(
                                        rect.left_top() + egui::vec2(6., 7.),
                                        rect.right_bottom() - egui::vec2(54., 7.),
                                    );
                                    crate::ui::spectrum::paint(
                                        ui,
                                        scale,
                                        Some(frac),
                                        crate::ui::spectrum::space_color(frac),
                                    );
                                    let value = format!("{:.2}%", frac * 100.);
                                    satin::label(
                                        ui.painter(),
                                        &value,
                                        egui::Rect::from_min_max(
                                            rect.left_top() + egui::vec2(w - 52., 0.),
                                            rect.right_bottom() - egui::vec2(4., 0.),
                                        ),
                                        13.,
                                        Weight::Regular,
                                        satin::TEXT,
                                        egui::Align::Max,
                                    );
                                } else {
                                    satin::label(
                                        ui.painter(),
                                        "—",
                                        rect,
                                        14.,
                                        Weight::Regular,
                                        satin::MUTED,
                                        egui::Align::Center,
                                    );
                                }
                                continue;
                            }
                            let pad = if column == 0 { 31. } else { 8. };
                            if column == 0 {
                                let icon = if node.folder {
                                    Icon::Folder
                                } else {
                                    Icon::Report
                                };
                                icon.draw(
                                    ui.painter(),
                                    egui::Rect::from_center_size(
                                        rect.left_center() + egui::vec2(16., 0.),
                                        egui::Vec2::splat(17.),
                                    ),
                                    if node.folder {
                                        satin::GOLD
                                    } else {
                                        satin::INFO
                                    },
                                );
                            }
                            let lr = egui::Rect::from_min_max(
                                rect.left_top() + egui::vec2(pad, 0.),
                                rect.right_bottom() - egui::vec2(4., 0.),
                            );
                            ui::paint::text_clipped(
                                ui.painter(),
                                lr.left(),
                                lr.center().y + 4.8,
                                lr.width(),
                                &text,
                                rl::style(14., Weight::Regular),
                                if issue.is_empty() {
                                    satin::TEXT
                                } else {
                                    satin::MUTED
                                },
                            );
                        }
                        if resp.hovered() {
                            let purpose = node
                                .reason
                                .map(|reason| reason.name(ru))
                                .unwrap_or_default();
                            resp.on_hover_text(format!("{display_path}\n{issue}\n{purpose}"));
                        }
                    }
                });
        });
    if let Some(index) = target.or(open_parent) {
        space.choose_directory(index);
    } else if let Some(index) = focus {
        space.focused_file = Some(index);
    }
    if let Some(order) = sort {
        let ascending = !space
            .sort
            .is_some_and(|(current, asc)| current == order && asc);
        space.sort = Some((order, ascending));
        space.rebuild_sort();
    }
    if let Some(index) = space.focused_file {
        draw_space_path_actions(ui, space, scan, index, ru);
    } else if parent != 0 {
        draw_space_path_actions(ui, space, scan, parent, ru);
    }
}

fn space_date(time: Option<std::time::SystemTime>) -> String {
    time.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|t| sysinfo::local_time_of_unix(t.as_secs()))
        .map_or_else(
            || "—".to_owned(),
            |t| format!("{} {}", t.date_dmy(), t.hm()),
        )
}

fn draw_space_path_actions(
    ui: &mut egui::Ui,
    space: &mut SpaceAnalysisUi,
    scan: &c4::Scan,
    index: usize,
    ru: bool,
) {
    use ui::satin::{self, Icon};
    let tr = |a, b| repair_extra_text(ru, a, b);
    let path = scan.path(index);
    let node = &scan.nodes[index];
    ui.horizontal_wrapped(|ui| {
        if space_action(
            ui,
            "copy_path",
            tr("Копировать путь", "Copy path"),
            Some(Icon::Copy),
            satin::TOOL,
            true,
        )
        .clicked()
        {
            ui.ctx().copy_text(path.display().to_string());
        }
        if space_action(
            ui,
            "explorer",
            tr("Проводник", "Explorer"),
            Some(Icon::Folder),
            satin::BRONZE,
            node.issue.is_none(),
        )
        .clicked()
        {
            let result = if node.folder {
                crate::engine::shell_open_in(&path, None)
            } else {
                crate::engine::reveal_in_explorer(&path)
            };
            if let Err(error) = result {
                space.message = error;
            }
        }
        if space_action(
            ui,
            "properties",
            tr("Свойства", "Properties"),
            Some(Icon::Info),
            satin::TOOL,
            node.issue.is_none(),
        )
        .clicked()
            && !space_shell_properties(&path)
        {
            space.message = tr("Свойства недоступны", "Properties unavailable").into();
        }
        if space_action(
            ui,
            "scan_here",
            tr("Анализ папки", "Scan folder"),
            Some(Icon::Refresh),
            satin::CONTROL,
            node.folder
                && node.issue.is_none()
                && space.rx.is_none()
                && space.duplicates_rx.is_none(),
        )
        .clicked()
        {
            space.chosen_folder = Some(path.clone());
            if let Err(e) = space.start() {
                space.message = e.to_string();
            }
        }
    });
}

fn space_shell_properties(path: &Path) -> bool {
    #[cfg(all(windows, not(test)))]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::{SHOP_FILEPATH, SHObjectProperties};
        let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        (unsafe {
            SHObjectProperties(
                std::ptr::null_mut(),
                SHOP_FILEPATH as u32,
                wide.as_ptr(),
                std::ptr::null(),
            )
        }) != 0
    }
    #[cfg(any(not(windows), test))]
    {
        let _ = path;
        false
    }
}

fn draw_space_file_types(ui: &mut egui::Ui, scan: &c4::Scan, ru: bool) {
    let tr = |a, b| repair_extra_text(ru, a, b);
    let mut rows: Vec<_> = scan.types.iter().collect();
    rows.sort_unstable_by_key(|(name, totals)| (std::cmp::Reverse(totals.allocated), *name));
    let total = scan.nodes[0].totals(c4::View::Space).allocated;
    ui.strong(tr(
        "Расширение  ·  Файлов  ·  Размер  ·  Занято на диске  ·  Доля",
        "Extension  ·  Files  ·  Size  ·  Allocated  ·  Share",
    ));
    egui::ScrollArea::vertical()
        .id_salt("space-file-types")
        .show_rows(ui, 28., rows.len(), |ui, range| {
            for (ext, counts) in &rows[range] {
                let name = match ext.as_str() {
                    "" => tr("Без расширения", "No extension"),
                    "*" => tr("Прочие", "Other"),
                    _ => ext,
                };
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "{name}  ·  {}  ·  {}  ·  {}",
                        counts.files,
                        c4::bytes(counts.bytes, ru),
                        c4::bytes(counts.allocated, ru)
                    ));
                    if total > 0 {
                        let frac = (counts.allocated as f64 / total as f64) as f32;
                        let (rect, _) =
                            ui.allocate_exact_size(egui::vec2(145., 16.), egui::Sense::hover());
                        crate::ui::spectrum::paint(
                            ui,
                            rect,
                            Some(frac),
                            crate::ui::spectrum::space_color(frac),
                        );
                        ui.label(format!("{:.2}%", frac * 100.));
                    } else {
                        ui.label("—");
                    }
                });
            }
        });
}

fn draw_space_large(ui: &mut egui::Ui, space: &mut SpaceAnalysisUi, scan: &c4::Scan, ru: bool) {
    let tr = |a, b| repair_extra_text(ru, a, b);
    if space.rx.is_some() {
        ui.label(tr(
            "Список крупнейших файлов сортируется после окончания обхода.",
            "Largest files are ranked when the scan finishes.",
        ));
        return;
    }
    ui.horizontal(|ui| {
        ui.label(tr("Минимум, MB", "Minimum, MB"));
        if ui
            .add(egui::DragValue::new(&mut space.min_large_mib).range(1..=1_048_576))
            .changed()
        {
            space.prepare_large();
        }
        ui.label(format!(
            "{} / {}",
            space.large_cached.len(),
            space.large_total
        ));
    });
    let mut chosen = None;
    egui::ScrollArea::vertical()
        .id_salt("space-large-files")
        .max_height((ui.available_height() - 42.).max(50.))
        .show_rows(ui, 30., space.large_cached.len(), |ui, range| {
            for &index in &space.large_cached[range] {
                let node = &scan.nodes[index];
                let label = format!(
                    "{}  ·  {}",
                    c4::bytes(node.totals(c4::View::Space).bytes, ru),
                    scan.path(index).display()
                );
                if ui
                    .selectable_label(space.focused_file == Some(index), label)
                    .clicked()
                {
                    chosen = Some(index);
                }
            }
        });
    if let Some(index) = chosen {
        space.focused_file = Some(index);
    }
    if let Some(index) = space.focused_file
        && space.large_cached.contains(&index)
    {
        draw_space_path_actions(ui, space, scan, index, ru);
    }
}

fn draw_space_duplicates(ui: &mut egui::Ui, space: &mut SpaceAnalysisUi, ru: bool) {
    use ui::satin::{self, Icon};
    let tr = |a, b| repair_extra_text(ru, a, b);
    let pending = space.duplicates_rx.is_some();
    if space_action(
        ui,
        "compare_hash",
        tr("Найти дубликаты", "Find duplicates"),
        Some(Icon::Search),
        satin::BLUE,
        !pending && space.rx.is_none(),
    )
    .clicked()
    {
        space.read_duplicates(ui.ctx());
    }
    ui.label(tr(
        "Равенство подтверждается содержимым. Файлы не удаляются.",
        "Matches are verified by content. No files are removed.",
    ));
    if pending {
        ui.label(tr("Проверяем содержимое…", "Comparing contents…"));
        return;
    }
    if let Some(result) = &space.duplicates {
        let count = result.groups.len();
        let coverage = if result.incomplete {
            tr("Неполный результат", "Partial result")
        } else {
            tr("Завершено", "Complete")
        };
        ui.label(format!("{coverage}  ·  {} {count}", tr("Групп", "Groups")));
        egui::ScrollArea::vertical()
            .id_salt("space-duplicate-text")
            .show_rows(ui, 29., count, |ui, range| {
                for index in range {
                    let group = &result.groups[index];
                    let text = format!(
                        "{} · {} {} · {}",
                        index + 1,
                        group.len(),
                        tr("совпадений", "matches"),
                        c4::bytes(group[0].1, ru)
                    );
                    let evidence = group
                        .iter()
                        .map(|(path, _)| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join("\n");
                    if ui
                        .add(egui::Label::new(text).sense(egui::Sense::click()))
                        .on_hover_text(&evidence)
                        .clicked()
                    {
                        ui.ctx().copy_text(evidence);
                    }
                }
            });
    }
}

fn space_map_rects(bounds: egui::Rect, weights: &[u64], result: &mut Vec<egui::Rect>) {
    if weights.len() <= 1 {
        if !weights.is_empty() {
            result.push(bounds);
        }
        return;
    }
    let sum: u64 = weights.iter().copied().sum();
    if sum == 0 {
        return;
    }
    let pivot = weights
        .iter()
        .scan(0u64, |acc, n| {
            *acc += *n;
            Some(*acc)
        })
        .position(|n| n >= sum / 2)
        .unwrap_or(0);
    let split = (pivot + 1).min(weights.len() - 1);
    let left: u64 = weights[..split].iter().sum();
    let portion = left as f32 / sum as f32;
    let mut a = bounds;
    let mut b = bounds;
    if bounds.width() >= bounds.height() {
        let x = bounds.left() + bounds.width() * portion;
        a.max.x = x;
        b.min.x = x;
    } else {
        let y = bounds.top() + bounds.height() * portion;
        a.max.y = y;
        b.min.y = y;
    }
    space_map_rects(a, &weights[..split], result);
    space_map_rects(b, &weights[split..], result);
}

fn draw_space_treemap(ui: &mut egui::Ui, space: &mut SpaceAnalysisUi, scan: &c4::Scan, ru: bool) {
    use ui::satin::{self, Icon};
    let tr = |a, b| repair_extra_text(ru, a, b);
    let parent = space.selected.unwrap_or(0);
    let pathname = scan.path(parent);
    let mut next = None;
    ui.horizontal_wrapped(|ui| {
        if let Some(previous) = scan.nodes[parent].parent
            && space_action(
                ui,
                "map_up",
                tr("Выше", "Parent"),
                Some(Icon::Folder),
                satin::TOOL,
                true,
            )
            .clicked()
        {
            next = Some(previous);
        }
        ui.label(pathname.display().to_string());
    });
    let total = scan.nodes[parent].totals(c4::View::Space).allocated;
    if total == 0 {
        ui.label(tr(
            "Выделенное место пока не подтверждено.",
            "Allocated space is not available yet.",
        ));
        if let Some(index) = next {
            space.choose_directory(index);
        }
        return;
    }
    let mut items: Vec<_> = scan.nodes[parent]
        .children
        .iter()
        .take(256)
        .filter_map(|&index| {
            let bytes = scan.nodes[index].totals(c4::View::Space).allocated;
            (bytes > 0).then_some((Some(index), bytes))
        })
        .collect();
    items.sort_unstable_by_key(|&(_, bytes)| std::cmp::Reverse(bytes));
    items.truncate(24);
    let accounted = items.iter().map(|&(_, bytes)| bytes).sum::<u64>();
    if total > accounted {
        items.push((None, total - accounted));
    }
    let (bounds, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), (ui.available_height() - 44.).max(60.)),
        egui::Sense::hover(),
    );
    let mut rects = Vec::new();
    let weights: Vec<_> = items.iter().map(|&(_, w)| w).collect();
    space_map_rects(bounds, &weights, &mut rects);
    let mut selected_file = None;
    for ((index, bytes), rect) in items.into_iter().zip(rects) {
        if rect.width() < 2. || rect.height() < 2. {
            continue;
        }
        let frac = (bytes as f64 / total as f64) as f32;
        let color = crate::ui::spectrum::space_color(frac);
        let surface = satin::Surface {
            top: color.gamma_multiply(0.53),
            bottom: color.gamma_multiply(0.31),
            border: color,
        };
        satin::surface(ui.painter(), rect.shrink(1.), 4, surface);
        if let Some(index) = index {
            let node = &scan.nodes[index];
            let label = format!("{} · {}", node.name.to_string_lossy(), c4::bytes(bytes, ru));
            satin::label(
                ui.painter(),
                &label,
                rect.shrink(5.),
                14.,
                Weight::Semibold,
                satin::TEXT,
                egui::Align::Center,
            );
            if ui
                .interact(
                    rect,
                    ui.id().with(("disk-map", index)),
                    egui::Sense::click(),
                )
                .on_hover_text(scan.path(index).display().to_string())
                .clicked()
            {
                if node.folder && node.issue.is_none() {
                    next = Some(index);
                } else {
                    selected_file = Some(index);
                }
            }
        } else {
            satin::label(
                ui.painter(),
                tr("Остальные объекты", "Other items"),
                rect.shrink(5.),
                14.,
                Weight::Regular,
                satin::TEXT,
                egui::Align::Center,
            );
        }
    }
    if let Some(index) = next {
        space.choose_directory(index);
    }
    if let Some(index) = selected_file {
        space.focused_file = Some(index);
    }
    if let Some(index) = space.focused_file {
        draw_space_path_actions(ui, space, scan, index, ru);
    }
}

#[cfg(test)]
impl SpaceAnalysisUi {
    fn render_fixture(scene: &str) -> Self {
        let scan = c4::render_fixture();
        let capacity = Some((12_000_000_000, 48_000_000_000));
        let mode = match scene {
            "analyzer-treemap" => SpaceMode::TreeMap,
            "analyzer-large" => SpaceMode::Large,
            "analyzer-types" => SpaceMode::FileTypes,
            _ => SpaceMode::Folders,
        };
        let mut state = Self {
            open: true,
            active_capacity: capacity,
            volumes: vec![c4::Volume {
                info: String::new(),
                root: scan.root.clone(),
                capacity,
            }],
            progress: Arc::new(Mutex::new(c4::Progress {
                folder: scan.root.join("Media"),
                files: scan.visited,
                folders: 5,
                skipped: 0,
                elapsed: Duration::from_millis(4_261),
            })),
            scan: Some(Arc::new(scan)),
            mode,
            ..Self::default()
        };
        if scene == "analyzer-scanning" {
            let (_, rx) = std::sync::mpsc::channel();
            state.rx = Some(rx);
        }
        state.refresh_rows();
        if mode == SpaceMode::Large {
            state.prepare_large();
        }
        state
    }
}
