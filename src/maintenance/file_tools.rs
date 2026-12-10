use super::files::{self, Access, Control, Job, Object, Preview, Progress};
use crate::{
    space_analysis::bytes,
    ui::{satin, tokens::typography::Weight},
};
use egui::{Align, Pos2, Rect, ScrollArea, Stroke, Ui, vec2};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver},
    },
    time::Duration,
};

const CHUNK: usize = 64 * 1024;
const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Large,
    Map,
    Duplicate,
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Category {
    #[default]
    All,
    Pictures,
    Documents,
    Video,
    Audio,
    Archive,
    Installer,
    Image,
    Backup,
    Dump,
    Ai,
    Build,
}
impl Category {
    fn title(self, ru: bool) -> &'static str {
        let label = match self {
            Self::All => ("Все", "All"),
            Self::Pictures => ("Фото", "Pictures"),
            Self::Documents => ("Документы", "Documents"),
            Self::Video => ("Видео", "Video"),
            Self::Audio => ("Аудио", "Audio"),
            Self::Archive => ("Архивы", "Archives"),
            Self::Installer => ("Установщики", "Installers"),
            Self::Image => ("Образы дисков", "Disk images"),
            Self::Backup => ("Резервные копии", "Backups"),
            Self::Dump => ("Дампы", "Dumps"),
            Self::Ai => ("Модели ИИ", "AI models"),
            Self::Build => ("Сборки проектов", "Project builds"),
        };
        tr(ru, label.0, label.1)
    }
    fn for_path(path: &Path) -> Self {
        let ext = path
            .extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        if path
            .iter()
            .any(|v| v.eq_ignore_ascii_case("target") || v.eq_ignore_ascii_case("node_modules"))
        {
            return Self::Build;
        }
        match ext.as_str() {
            "jpg" | "jpeg" | "png" | "webp" | "heic" | "tif" | "bmp" | "raw" => Self::Pictures,
            "doc" | "docx" | "pdf" | "xls" | "xlsx" | "txt" | "odt" | "rtf" | "md" => {
                Self::Documents
            }
            "mp4" | "mkv" | "mov" | "avi" | "webm" => Self::Video,
            "mp3" | "wav" | "flac" | "ogg" | "aac" => Self::Audio,
            "zip" | "7z" | "rar" | "tar" | "gz" => Self::Archive,
            "exe" | "msi" | "msix" | "cab" => Self::Installer,
            "iso" | "vhd" | "vhdx" | "vmdk" | "vdi" => Self::Image,
            "bak" | "bkp" | "backup" | "tib" | "vbk" => Self::Backup,
            "dmp" | "mdmp" | "hdmp" => Self::Dump,
            "gguf" | "safetensors" | "onnx" | "ckpt" | "pt" | "pth" => Self::Ai,
            _ => Self::All,
        }
    }
}
const CATEGORIES: [Category; 12] = [
    Category::All,
    Category::Pictures,
    Category::Documents,
    Category::Video,
    Category::Audio,
    Category::Archive,
    Category::Installer,
    Category::Image,
    Category::Backup,
    Category::Dump,
    Category::Ai,
    Category::Build,
];

#[derive(Default)]
struct Filter {
    minimum_mib: u32,
    age_days: u32,
    category: Category,
    extension: String,
}
impl Filter {
    fn matches(&self, object: &Object) -> bool {
        let age_ok = self.age_days == 0
            || crate::ssd_history::now_unix().saturating_sub(object.dates().1)
                >= u64::from(self.age_days) * 86400;
        age_ok
            && object.size() >= u64::from(self.minimum_mib) * 1024 * 1024
            && (self.category == Category::All || self.category == Category::for_path(&object.path))
            && (self.extension.trim().is_empty()
                || object.path.extension().is_some_and(|ext| {
                    self.extension
                        .split([',', ';', ' '])
                        .any(|part| ext.eq_ignore_ascii_case(part.trim_start_matches('.')))
                }))
    }
}
struct ScanResult {
    preview: Arc<Preview>,
    jobs: Vec<Job>,
    groups: Vec<Vec<usize>>,
    hash_partial: bool,
    initial_map: Vec<(PathBuf, Usage)>,
}
enum Message {
    Scan(ScanResult),
    Map(PathBuf, Vec<(PathBuf, Usage)>),
    Cleanup(files::Outcome),
}

#[derive(Default)]
pub(super) struct Tools {
    pub open: bool,
    mode: Mode,
    roots: Vec<PathBuf>,
    filter: Filter,
    rx: Option<Receiver<Message>>,
    control: Control,
    progress: Arc<Mutex<Progress>>,
    result: Option<ScanResult>,
    paused: bool,
    confirm: bool,
    pub cleaning: bool,
    choices: BTreeSet<usize>,
    browsed: PathBuf,
    hierarchy: Vec<(PathBuf, Usage)>,
    review: BTreeSet<PathBuf>,
    filtered: Vec<usize>,
    notice: String,
}
fn tr<'a>(ru: bool, a: &'a str, b: &'a str) -> &'a str {
    if ru { a } else { b }
}
impl Tools {
    #[cfg(test)]
    pub fn seed_render_state(&mut self, objects: Vec<Object>, duplicates: bool) {
        self.open = true;
        self.mode = if duplicates {
            Mode::Duplicate
        } else {
            Mode::Map
        };
        self.roots = vec![r"C:\QA".into()];
        let groups = if duplicates { vec![vec![0, 1]] } else { vec![] };
        self.result = Some(ScanResult {
            preview: Arc::new(Preview {
                objects,
                ..Default::default()
            }),
            jobs: vec![],
            groups,
            hash_partial: false,
            initial_map: Vec::new(),
        });
        self.refresh_filter();
        let fixture = self.result.as_ref().unwrap();
        self.hierarchy = map_level(&fixture.preview.objects, &self.browsed);
    }

    pub fn open_mode(&mut self, mode: usize, drive: Option<&Path>) {
        if self.rx.is_none() {
            let next = [Mode::Duplicate, Mode::Large, Mode::Map][mode.min(2)];
            if next != self.mode {
                self.mode = next;
                self.result = None;
                self.choices.clear();
                self.filtered.clear();
            }
        }
        if self.roots.is_empty()
            && let Some(drive) = drive
        {
            self.roots.push(drive.to_path_buf());
        }
        self.open = true;
    }

    pub fn pump(&mut self) {
        let Some(rx) = &self.rx else {
            return;
        };
        match rx.try_recv() {
            Ok(Message::Scan(mut report)) => {
                self.choices.clear();
                self.browsed.clear();
                self.hierarchy = std::mem::take(&mut report.initial_map);
                self.result = Some(report);
                self.rx = None;
                self.paused = false;
                self.refresh_filter();
            }
            Ok(Message::Map(path, hierarchy)) => {
                self.browsed = path;
                self.hierarchy = hierarchy;
                self.rx = None;
            }
            Ok(Message::Cleanup(result)) => {
                self.notice = format!(
                    "{} · {} / {} · {} B · {:?}",
                    if result.stopped {
                        "CANCELLED"
                    } else {
                        "COMPLETED"
                    },
                    result.removed,
                    result.removed + result.skipped,
                    result.deleted_logical_bytes,
                    result.volume_free_delta_bytes
                );
                self.cleaning = false;
                self.rx = None;
                self.choices.clear();
                self.result = None;
                self.filtered.clear();
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.rx = None;
                self.cleaning = false;
                self.notice = "WORKER_ERROR".into();
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }

    pub fn cancel(&self) {
        self.control.stop();
    }
    fn refresh_filter(&mut self) {
        self.filtered = self.result.as_ref().map_or_else(Vec::new, |scan| {
            let mut list: Vec<_> = scan
                .preview
                .objects
                .iter()
                .enumerate()
                .filter_map(|(i, x)| self.filter.matches(x).then_some(i))
                .collect();
            list.sort_unstable_by_key(|i| std::cmp::Reverse(scan.preview.objects[*i].size()));
            list
        });
    }

    fn jobs(&self, access: Access) -> Vec<Job> {
        self.roots
            .iter()
            .filter(|p| files::volume(p).is_some())
            .map(|root| Job {
                rule: "space_tools".into(),
                root: root.clone(),
                profile: String::new(),
                age: Duration::ZERO,
                access,
                blocked_by: &[],
                exclude: vec!["$Recycle.Bin".into(), "System Volume Information".into()],
            })
            .collect()
    }

    fn start(&mut self, ctx: &egui::Context) {
        let jobs = self.jobs(Access::Preview);
        if jobs.is_empty() || self.rx.is_some() {
            return;
        }
        self.control = Control::default();
        self.progress = Arc::default();
        self.paused = false;
        self.result = None;
        self.hierarchy.clear();
        self.choices.clear();
        self.notice.clear();
        let control = self.control.clone();
        let progress = self.progress.clone();
        let (tx, rx) = mpsc::channel();
        let ui = ctx.clone();
        self.rx = Some(rx);
        let mode = self.mode;
        std::thread::spawn(move || {
            let preview = files::scan(&jobs, &control, |value| {
                *progress.lock().unwrap_or_else(|e| e.into_inner()) = value;
                ui.request_repaint();
            });
            let (groups, hash_partial) = if !preview.stopped && mode == Mode::Duplicate {
                duplicate_groups(&preview.objects, &control)
            } else {
                (Vec::new(), false)
            };
            let hierarchy = (mode == Mode::Map).then(|| map_level(&preview.objects, Path::new("")));
            let _ = tx.send(Message::Scan(ScanResult {
                preview: Arc::new(preview),
                jobs,
                groups,
                hash_partial,
                initial_map: hierarchy.unwrap_or_default(),
            }));
            ui.request_repaint();
        });
    }

    fn cleanup(&mut self, ctx: &egui::Context) {
        let Some(scan) = self.result.as_ref() else {
            return;
        };
        let jobs: Vec<_> = scan
            .jobs
            .iter()
            .cloned()
            .map(|mut job| {
                job.access = Access::Cleanup;
                job
            })
            .collect();
        if self.rx.is_some() || scan.preview.stopped || jobs.is_empty() {
            return;
        }
        let mut plans = Vec::new();
        for group in &scan.groups {
            let choices: Vec<_> = group
                .iter()
                .filter(|id| self.choices.contains(id))
                .copied()
                .collect();
            if choices.is_empty() {
                continue;
            }
            let Some(keep) = group.iter().find(|i| !self.choices.contains(i)) else {
                return;
            };
            if choices
                .iter()
                .any(|i| !scan.preview.objects[*i].removable_duplicate())
            {
                return;
            }
            plans.push((
                scan.preview.objects[*keep].clone(),
                choices
                    .into_iter()
                    .map(|i| scan.preview.objects[i].clone())
                    .collect::<Vec<_>>(),
            ));
        }
        if plans.is_empty() {
            return;
        }
        self.cleaning = true;
        self.control = Control::default();
        self.paused = false;
        let control = self.control.clone();
        let ui = ctx.clone();
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        std::thread::spawn(move || {
            let mut total = files::Outcome::default();
            for (keep, selected) in plans {
                if !control.proceed() {
                    total.stopped = true;
                    break;
                }
                let Ok(mut anchor) = keep.read_verified() else {
                    total.skipped += selected.len() as u64;
                    continue;
                };
                for item in selected {
                    let matching = if let Ok(mut candidate) = item.read_verified() {
                        equal(&mut anchor, &mut candidate, item.size(), &control).unwrap_or(false)
                    } else {
                        false
                    };
                    if !matching {
                        total.skipped += 1;
                        continue;
                    }
                    let one = files::clean(&jobs, &[item], false, &control, |_| {});
                    total.removed += one.removed;
                    total.skipped += one.skipped;
                    total.deleted_logical_bytes = total
                        .deleted_logical_bytes
                        .saturating_add(one.deleted_logical_bytes);
                    for (drive, delta) in one.volume_free_delta_bytes {
                        *total.volume_free_delta_bytes.entry(drive).or_default() += delta;
                    }
                    if one.stopped {
                        total.stopped = true;
                        break;
                    }
                }
            }
            let _ = tx.send(Message::Cleanup(total));
            ui.request_repaint();
        });
    }

    pub fn view(&mut self, ctx: &egui::Context, ru: bool, conflicts: bool) {
        if !self.open {
            return;
        }
        let mut open = self.open;
        let mut start = false;
        egui::Window::new(tr(
            ru,
            "Анализ файлов и пространства",
            "File and disk space analysis",
        ))
        .id(egui::Id::new("maintenance_file_tools"))
        .open(&mut open)
        .default_width(1000.)
        .default_height(620.)
        .frame(
            egui::Frame::window(&ctx.global_style())
                .stroke(crate::ui::tokens::ACTIVE_DIAGNOSTICS_STROKE),
        )
        .show(ctx, |ui| {
            let before = self.mode;
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled_ui(self.rx.is_none(), |ui| {
                    ui.selectable_value(
                        &mut self.mode,
                        Mode::Duplicate,
                        tr(ru, "Дубликаты", "Duplicates"),
                    );
                    ui.selectable_value(
                        &mut self.mode,
                        Mode::Large,
                        tr(ru, "Крупные файлы", "Large files"),
                    );
                    ui.selectable_value(
                        &mut self.mode,
                        Mode::Map,
                        tr(ru, "Карта пространства", "Space map"),
                    );
                    if ui
                        .button(tr(ru, "Добавить каталог…", "Add folder…"))
                        .clicked()
                        && let crate::win_dialog::SavePick::Path(p) =
                            crate::win_dialog::open_folder(tr(ru, "Корень анализа", "Scan root"))
                        && files::volume(&p).is_some()
                        && !self.roots.contains(&p)
                    {
                        self.roots.push(p);
                        self.result = None;
                        self.choices.clear();
                    }
                    if ui.button(tr(ru, "Очистить пути", "Clear roots")).clicked() {
                        self.roots.clear();
                        self.result = None;
                        self.choices.clear();
                    }
                    start = ui
                        .add_enabled(
                            !self.roots.is_empty() && !conflicts,
                            egui::Button::new(tr(ru, "Сканировать", "Scan")),
                        )
                        .clicked();
                });
                if self.rx.is_some()
                    && ui
                        .button(if self.paused {
                            tr(ru, "Продолжить", "Resume")
                        } else {
                            tr(ru, "Пауза", "Pause")
                        })
                        .clicked()
                {
                    self.paused = !self.paused;
                    self.control.pause(self.paused);
                }
                if self.rx.is_some() && ui.button(tr(ru, "Остановить", "Stop")).clicked()
                {
                    self.cancel();
                }
            });
            if before != self.mode {
                self.result = None;
                self.filtered.clear();
                self.choices.clear();
            }
            if !self.roots.is_empty() {
                ui.label(
                    self.roots
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(" · "),
                );
            }
            let mut changed = false;
            ui.horizontal_wrapped(|ui| {
                if self.mode != Mode::Map {
                    changed |= ui
                        .add(
                            egui::DragValue::new(&mut self.filter.minimum_mib)
                                .prefix(tr(ru, "Минимум ", "Minimum "))
                                .suffix(" MiB"),
                        )
                        .changed();
                    changed |= ui
                        .add(
                            egui::DragValue::new(&mut self.filter.age_days)
                                .prefix(tr(ru, "Старше ", "Older than "))
                                .suffix(tr(ru, " дней", " days")),
                        )
                        .changed();
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut self.filter.extension)
                                .hint_text(tr(ru, "Расширения", "Extensions"))
                                .desired_width(130.),
                        )
                        .changed();
                    egui::ComboBox::from_id_salt("space_categories")
                        .selected_text(self.filter.category.title(ru))
                        .show_ui(ui, |ui| {
                            for category in CATEGORIES {
                                changed |= ui
                                    .selectable_value(
                                        &mut self.filter.category,
                                        category,
                                        category.title(ru),
                                    )
                                    .changed();
                            }
                        });
                }
            });
            if changed {
                self.refresh_filter();
            }
            if self.rx.is_some() {
                let p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
                ui.label(format!(
                    "{} · {} · {}",
                    tr(ru, "Проверено", "Checked"),
                    p.checked,
                    bytes(p.bytes, ru)
                ));
            }
            if !self.notice.is_empty() {
                ui.label(&self.notice);
            }
            let Some(scan) = self.result.as_ref() else {
                return;
            };
            if scan.preview.limited
                || scan.preview.stopped
                || scan.hash_partial
                || scan.preview.skipped > 0
            {
                ui.label(tr(
                    ru,
                    "Частичное покрытие. Есть пропущенные объекты.",
                    "Partial coverage. Some objects were skipped.",
                ));
            }
            let objects = &scan.preview.objects;
            match self.mode {
                Mode::Large => {
                    ui.label(format!(
                        "{} · {}",
                        self.filtered.len(),
                        tr(ru, "файлов", "files")
                    ));
                    ScrollArea::vertical().max_height(370.).show_rows(
                        ui,
                        31.,
                        self.filtered.len(),
                        |ui, indices| {
                            for row in indices {
                                let item = &objects[self.filtered[row]];
                                line_file(ui, item, ru, &mut self.review);
                            }
                        },
                    );
                }
                Mode::Map => {
                    let mut next = self.browsed.clone();
                    draw_map(ui, &self.hierarchy, &mut next, ru, &mut self.review);
                    if next != self.browsed && self.rx.is_none() {
                        let preview = Arc::clone(&scan.preview);
                        let ctx = ui.ctx().clone();
                        let (tx, rx) = mpsc::channel();
                        self.rx = Some(rx);
                        std::thread::spawn(move || {
                            let level = map_level(&preview.objects, &next);
                            let _ = tx.send(Message::Map(next, level));
                            ctx.request_repaint();
                        });
                    }
                }
                Mode::Duplicate => {
                    let group_list = &scan.groups;
                    ui.label(format!(
                        "{} · {} · {}",
                        tr(ru, "Подтверждённые группы", "Verified groups"),
                        group_list.len(),
                        bytes(
                            group_list
                                .iter()
                                .map(|g| objects[g[0]]
                                    .allocated()
                                    .saturating_mul((g.len() - 1) as u64))
                                .sum(),
                            ru
                        )
                    ));
                    if ui
                        .add_enabled(
                            !self.choices.is_empty()
                                && self.rx.is_none()
                                && !conflicts
                                && !scan.preview.stopped,
                            egui::Button::new(tr(ru, "Удалить выбор…", "Remove selection…")),
                        )
                        .clicked()
                    {
                        self.confirm = true;
                    }
                    ScrollArea::vertical().max_height(370.).show(ui, |ui| {
                        for (index, group) in group_list.iter().enumerate().take(500) {
                            if !group.iter().any(|i| self.filter.matches(&objects[*i])) {
                                continue;
                            }
                            let label = format!(
                                "{} · {} × {}",
                                index + 1,
                                group.len(),
                                bytes(objects[group[0]].size(), ru)
                            );
                            egui::CollapsingHeader::new(label)
                                .id_salt(index)
                                .show(ui, |ui| {
                                    for id in group {
                                        let object = &objects[*id];
                                        ui.horizontal(|ui| {
                                            let mut chosen = self.choices.contains(id);
                                            let allowed = object.removable_duplicate()
                                                && self.rx.is_none()
                                                && (chosen
                                                    || group
                                                        .iter()
                                                        .filter(|i| !self.choices.contains(i))
                                                        .count()
                                                        > 1);
                                            if ui
                                                .add_enabled(
                                                    allowed,
                                                    egui::Checkbox::without_text(&mut chosen),
                                                )
                                                .changed()
                                            {
                                                if chosen {
                                                    self.choices.insert(*id);
                                                } else {
                                                    self.choices.remove(id);
                                                }
                                            }
                                            line_file(ui, object, ru, &mut self.review);
                                        });
                                    }
                                });
                        }
                    });
                }
            }
        });
        self.open = open;
        if start {
            self.start(ctx);
        }
        if self.confirm {
            egui::Window::new(tr(ru,"Подтвердить удаление дубликатов","Confirm duplicate removal"))
                .id(egui::Id::new("duplicates_confirmation")).collapsible(false).show(ctx,|ui|{
                    ui.label(tr(ru,"Будут затронуты только выбранные копии. Содержимое и оставшаяся копия проверяются повторно.",
                        "Only selected copies are affected. Contents and the retained copy are checked again."));
                    ui.label(format!("{} {}",tr(ru,"Выбрано","Selected"),self.choices.len()));
                    ui.horizontal(|ui|{
                        if ui.button(tr(ru,"Отмена","Cancel")).clicked(){self.confirm=false;}
                        if ui.add_enabled(!conflicts,egui::Button::new(tr(ru,"Удалить","Remove"))).clicked(){
                            self.confirm=false;self.cleanup(ctx);
                        }
                    });
            });
        }
    }
}

fn line_file(ui: &mut Ui, item: &Object, ru: bool, review: &mut BTreeSet<PathBuf>) {
    ui.horizontal(|ui| {
        let display = item.path.display().to_string();
        let readable = |n| {
            crate::ui::sysinfo::local_time_of_unix(n)
                .map_or_else(|| "—".to_owned(), |t| t.date_dmy())
        };
        let (created, modified) = item.dates();
        let label = format!(
            "{}\n{} · {}",
            display,
            readable(created),
            readable(modified)
        );
        let width = (ui.available_width() - 245.).max(100.);
        ui.add_sized([width, 24.], egui::Label::new(&display).truncate())
            .on_hover_text(label);
        ui.label(bytes(item.size(), ru));
        ui.label(Category::for_path(&item.path).title(ru));
        if ui.small_button(tr(ru, "Папка", "Folder")).clicked() && !cfg!(test) {
            let _ = crate::engine::open_containing_folder(&item.path);
        }
        if ui.small_button(tr(ru, "На проверку", "Review")).clicked() {
            review.insert(item.path.clone());
        }
    });
}

#[derive(Default, Clone)]
struct Usage {
    logical: u64,
    allocated: u64,
    files: u64,
    directory: bool,
}
fn map_level(items: &[Object], parent: &Path) -> Vec<(PathBuf, Usage)> {
    let mut result: BTreeMap<PathBuf, Usage> = BTreeMap::new();
    for item in items {
        let target = if parent.as_os_str().is_empty() {
            let mut root = PathBuf::new();
            for component in item.path.components().take(2) {
                root.push(component.as_os_str());
            }
            (!root.as_os_str().is_empty()).then_some(root)
        } else {
            item.path
                .strip_prefix(parent)
                .ok()
                .and_then(|r| r.components().next())
                .map(|v| parent.join(v.as_os_str()))
        };
        if let Some(path) = target {
            let directory = item.path != path;
            let u = result.entry(path).or_default();
            u.directory |= directory;
            u.logical = u.logical.saturating_add(item.size());
            u.allocated = u.allocated.saturating_add(item.allocated());
            u.files += 1;
        }
    }
    let mut result: Vec<_> = result.into_iter().collect();
    result.sort_by_key(|(_, v)| std::cmp::Reverse(v.allocated));
    result
}

fn draw_map(
    ui: &mut Ui,
    hierarchy: &[(PathBuf, Usage)],
    parent: &mut PathBuf,
    ru: bool,
    review: &mut BTreeSet<PathBuf>,
) {
    ui.horizontal(|ui| {
        if ui.button(tr(ru, "Вверх", "Up")).clicked() {
            *parent = parent
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .to_path_buf();
        }
        ui.label(if parent.as_os_str().is_empty() {
            tr(ru, "Все выбранные диски", "All selected drives").to_owned()
        } else {
            parent.display().to_string()
        });
        if ui.button(tr(ru, "Копировать путь", "Copy path")).clicked() {
            ui.ctx().copy_text(parent.display().to_string());
        }
    });
    let sum: u64 = hierarchy.iter().map(|(_, u)| u.allocated).sum();
    let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), 160.), egui::Sense::hover());
    let mut x = area.left();
    for (i, (path, vol)) in hierarchy.iter().take(22).enumerate() {
        if sum == 0 {
            break;
        }
        let ratio = vol.allocated as f64 / sum as f64;
        let end = x + area.width() * ratio as f32;
        let rect = Rect::from_min_max(Pos2::new(x, area.top()), Pos2::new(end, area.bottom()));
        x = end;
        let color = match Category::for_path(path) {
            Category::Video | Category::Pictures => satin::BLUE,
            Category::Ai | Category::Build => satin::VIOLET,
            Category::Archive | Category::Backup => satin::BRONZE,
            Category::Dump => satin::RED,
            _ => satin::CARD,
        };
        satin::surface(ui.painter(), rect.shrink(1.), 4, color);
        let title = path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy();
        if rect.width() > 32. {
            satin::label(
                ui.painter(),
                &title,
                rect.shrink(3.),
                15.,
                Weight::Semibold,
                satin::TEXT,
                Align::Center,
            );
        }
        if ui
            .interact(rect, ui.id().with(("treemap", i)), egui::Sense::click())
            .on_hover_text(format!(
                "{} · {} / {} · {} · {:.1} %",
                path.display(),
                bytes(vol.logical, ru),
                bytes(vol.allocated, ru),
                vol.files,
                ratio * 100.
            ))
            .clicked()
        {
            if vol.directory {
                *parent = path.clone();
            } else {
                review.insert(path.clone());
            }
        }
    }
    ui.painter().rect_stroke(
        area,
        5,
        Stroke::new(1., satin::CARD.border),
        egui::StrokeKind::Inside,
    );
    ScrollArea::vertical().max_height(179.).show(ui, |ui| {
        for (path, vol) in hierarchy.iter().take(600) {
            ui.horizontal(|ui| {
                let name = path
                    .file_name()
                    .unwrap_or(path.as_os_str())
                    .to_string_lossy();
                if ui.button(name).clicked() {
                    if vol.directory {
                        *parent = path.clone();
                    } else {
                        review.insert(path.clone());
                    }
                }
                ui.label(format!(
                    "{} / {} · {}",
                    bytes(vol.logical, ru),
                    bytes(vol.allocated, ru),
                    vol.files
                ));
                if ui.small_button(tr(ru, "Папка", "Folder")).clicked() && !cfg!(test) {
                    let _ = crate::engine::open_containing_folder(path);
                }
                if ui.small_button(tr(ru, "На проверку", "Review")).clicked() {
                    review.insert(path.clone());
                }
            });
        }
    });
    if !review.is_empty() {
        egui::CollapsingHeader::new(format!(
            "{} ({})",
            tr(ru, "На рассмотрение", "For review"),
            review.len()
        ))
        .show(ui, |ui| {
            for path in review.iter() {
                ui.label(path.display().to_string());
            }
        });
    }
}

struct ControlledReader<'a> {
    file: File,
    control: &'a Control,
}
impl Read for ControlledReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.control.proceed() {
            return Err(io::Error::other("Scan cancelled"));
        }
        self.file.read(buf)
    }
}

fn fragments(file: &mut File, size: u64) -> io::Result<String> {
    if size < (CHUNK * 6) as u64 {
        return Ok(String::new());
    }
    let mut out = vec![0; CHUNK * 3];
    for (n, offset) in [0, size / 2, size - CHUNK as u64].into_iter().enumerate() {
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut out[n * CHUNK..(n + 1) * CHUNK])?;
    }
    crate::content_hash::sha256(out.as_slice())
}

fn equal(a: &mut File, b: &mut File, size: u64, control: &Control) -> io::Result<bool> {
    a.seek(SeekFrom::Start(0))?;
    b.seek(SeekFrom::Start(0))?;
    let mut left = vec![0u8; CHUNK];
    let mut right = vec![0u8; CHUNK];
    let mut remaining = size;
    while remaining > 0 {
        if !control.proceed() {
            return Err(io::Error::other("Scan cancelled"));
        }
        let part = remaining.min(CHUNK as u64) as usize;
        a.read_exact(&mut left[..part])?;
        b.read_exact(&mut right[..part])?;
        if left[..part] != right[..part] {
            return Ok(false);
        }
        remaining -= part as u64;
    }
    Ok(true)
}

pub(super) fn duplicate_groups(objects: &[Object], control: &Control) -> (Vec<Vec<usize>>, bool) {
    let mut sizes: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    let mut partial = false;
    for (idx, object) in objects.iter().enumerate() {
        if !files::protected(&object.path) {
            sizes.entry(object.size()).or_default().push(idx);
        }
    }
    let mut groups = Vec::new();
    let mut examined = 0u64;
    for (size, candidates) in sizes.into_iter().filter(|(_, ids)| ids.len() > 1) {
        let mut quick: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for idx in candidates {
            if !control.proceed() {
                return (groups, true);
            }
            match objects[idx]
                .read_verified()
                .and_then(|mut f| fragments(&mut f, size))
            {
                Ok(hash) => quick.entry(hash).or_default().push(idx),
                Err(_) => partial = true,
            }
        }
        let mut digests: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for members in quick.into_values().filter(|ids| ids.len() > 1) {
            for idx in members {
                if !control.proceed() || examined.saturating_add(size) > MAX_HASH_BYTES {
                    return (groups, true);
                }
                examined += size;
                match objects[idx].read_verified().and_then(|file| {
                    crate::content_hash::sha256(ControlledReader { file, control })
                }) {
                    Ok(digest) => digests.entry(digest).or_default().push(idx),
                    Err(_) => partial = true,
                }
            }
        }
        for members in digests.into_values().filter(|ids| ids.len() > 1) {
            let first = members[0];
            let Ok(mut anchor) = objects[first].read_verified() else {
                partial = true;
                continue;
            };
            let mut same = vec![first];
            for idx in &members[1..] {
                match objects[*idx]
                    .read_verified()
                    .and_then(|mut file| equal(&mut anchor, &mut file, size, control))
                {
                    Ok(true) => same.push(*idx),
                    _ => partial = true,
                }
            }
            if same.len() > 1 {
                groups.push(same);
            }
        }
    }
    groups.sort_by_key(|g| {
        std::cmp::Reverse(objects[g[0]].size().saturating_mul((g.len() - 1) as u64))
    });
    (groups, partial)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicates_use_sizes_then_content_and_leave_a_verified_copy() {
        let tmp = std::env::temp_dir().join(format!("windiag-dups-{}", std::process::id()));
        std::fs::create_dir(&tmp).unwrap();
        std::fs::write(tmp.join("A.bin"), b"same").unwrap();
        std::fs::write(tmp.join("B.bin"), b"same").unwrap();
        std::fs::write(tmp.join("C.bin"), b"diff").unwrap();
        std::fs::write(tmp.join("Old.AI.md"), b"same").unwrap();
        let job = Job {
            root: tmp.clone(),
            rule: "fixture".into(),
            profile: String::new(),
            age: Duration::ZERO,
            access: Access::Preview,
            blocked_by: &[],
            exclude: vec![],
        };
        let preview = files::scan(&[job.clone()], &Control::default(), |_| {});
        let (result, partial) = duplicate_groups(&preview.objects, &Control::default());
        assert!(!partial);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].len(), 2);
        let [keep, remove] = result[0][..] else {
            panic!("two verified copies")
        };
        let keeper = preview.objects[keep].read_verified().unwrap();
        let outcome = files::clean(
            &[Job {
                access: Access::Cleanup,
                ..job
            }],
            &[preview.objects[remove].clone()],
            false,
            &Control::default(),
            |_| {},
        );
        assert_eq!(outcome.removed, 1);
        assert!(preview.objects[keep].path.is_file());
        assert!(tmp.join("Old.AI.md").is_file() && tmp.join("C.bin").is_file());
        drop(keeper);
        std::fs::remove_dir_all(tmp).unwrap();
    }
}
