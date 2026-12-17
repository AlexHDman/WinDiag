use super::delivery::{Op, lookup, version};
use super::*;
use egui::{Color32, Ui};
use std::io::Write;
use std::time::Instant;
#[derive(Default)]
pub(super) struct Tools {
    pub(super) latest: Option<String>,
    pub(super) checked: String,
    pub(super) update_error: Option<String>,
    channel: Option<Receiver<Answer>>,
    pub(super) readiness: Option<serde_json::Value>,
    pub(super) config: bool,
    pub(super) proposal: u32,
    pub(super) storage_note: String,
    symbol_status: String,
    symbol_size: Option<(u64, usize)>,
    pub(super) cache: Option<PathBuf>,
    loaded: bool,
    pub(super) auto_analysis: bool,
    pub(super) auto_pending: bool,
    pub(super) inspected: bool,
    confirm_clean: bool,
    issue: String,
    op: Option<Op>,
    started: Option<Instant>,
    stop: Arc<AtomicBool>,
    journal: Vec<String>,
}
enum Answer {
    Latest(Result<String, String>),
    Symbol(Result<String, String>),
    Cache(Result<(u64, usize), String>),
    Readiness(Result<serde_json::Value, String>),
}
fn tr<'a>(r: bool, a: &'a str, b: &'a str) -> &'a str {
    if r { a } else { b }
}
impl Tools {
    #[cfg(test)]
    pub(super) fn sample_symbols(&mut self) {
        self.symbol_status = "HTTP 200".into();
        self.symbol_size = Some((0, 0));
    }
    pub(super) fn symbol_result(&self) -> &'static str {
        if self.symbol_status.is_empty() {
            "UNCHECKED"
        } else if self.symbol_status.starts_with("HTTPS ×") {
            "UNAVAILABLE"
        } else {
            "SERVER_REACHABLE"
        }
    }
    pub(super) fn waiting(&self) -> bool {
        self.channel.is_some()
    }
    fn request(&mut self, ctx: &egui::Context, task: impl FnOnce() -> Answer + Send + 'static) {
        if self.waiting() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.channel = Some(rx);
        let ctx = ctx.clone();
        self.issue.clear();
        std::thread::spawn(move || {
            let _ = tx.send(task());
            ctx.request_repaint();
        });
    }
    pub(super) fn poll(&mut self) {
        let Some(rx) = &self.channel else { return };
        match rx.try_recv() {
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            Err(_) => self.issue = "Worker disconnected".into(),
            Ok(Answer::Latest(res)) => {
                self.checked = crate::repair::timestamp();
                self.latest = res.as_ref().ok().cloned();
                self.update_error = res.err()
            }
            Ok(Answer::Symbol(v)) => {
                self.symbol_status = v.unwrap_or_else(|msg| format!("HTTPS × {msg}"))
            }
            Ok(Answer::Cache(v)) => match v {
                Ok(n) => self.symbol_size = Some(n),
                Err(e) => {
                    self.symbol_size = None;
                    self.issue = e
                }
            },
            Ok(Answer::Readiness(v)) => match v {
                Ok(n) => {
                    self.storage_note = n["action"].as_str().unwrap_or_default().to_string();
                    self.readiness = Some(n)
                }
                Err(e) => {
                    self.readiness = None;
                    self.issue = e
                }
            },
        }
        self.channel = None;
    }
    pub(super) fn inspect(&mut self, ctx: &egui::Context, change: i32) {
        let expected = self
            .readiness
            .as_ref()
            .and_then(|r| r["fingerprint"].as_str())
            .unwrap_or_default()
            .to_owned();
        self.request(ctx, move || {
            Answer::Readiness(super::recording::read(change, &expected))
        });
    }
    fn cache_path(&self, root: &Path) -> PathBuf {
        self.cache.clone().unwrap_or_else(|| root.join("Symbols"))
    }
    pub(super) fn prepare(&mut self, root: &Path) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        if let Ok(s) = fs::read_to_string(root.join("wd-symbol-cache.txt")) {
            let p = PathBuf::from(s);
            if managed(&p) {
                self.cache = Some(p)
            }
        }
    }
}
const TAG: &str = ".wd-symbols-v1";
pub(super) fn managed(p: &Path) -> bool {
    p.is_absolute()
        && p.file_name().is_some_and(|n| n == "WinDiag-Symbols")
        && !p.to_string_lossy().contains(['*', ';', '\n', '\r'])
        && !p.to_string_lossy().starts_with(r"\\")
        && wer::plain_directory(p).is_ok()
        && fs::read(p.join(TAG)).is_ok_and(|b| b == b"WinDiag-148")
}
fn create_cache(parent: &Path, root: &Path) -> Result<PathBuf, String> {
    if !parent.is_absolute()
        || parent.to_string_lossy().starts_with(r"\\")
        || parent.to_string_lossy().contains(['*', ';'])
    {
        return Err("Invalid local path".into());
    }
    wer::plain_directory(parent).map_err(|e| e.to_string())?;
    let p = parent.join("WinDiag-Symbols");
    if !managed(&p) {
        fs::create_dir(&p).map_err(|e| e.to_string())?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p.join(TAG))
            .and_then(|mut f| f.write_all(b"WinDiag-148"))
            .map_err(|e| e.to_string())?;
    }
    if !managed(&p) {
        return Err("Invalid cache".into());
    }
    let dest = root.join("wd-symbol-cache.txt");
    let temp = root.join(crate::repair::operation_id());
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .and_then(|mut f| f.write_all(p.to_string_lossy().as_bytes()))
        .map_err(|e| e.to_string())?;
    crate::report_package::rename_archive(&temp, &dest, true).map_err(|e| e.to_string())?;
    Ok(p)
}
fn measure(path: &Path, clean: bool) -> Result<(u64, usize), String> {
    if clean && !managed(path) {
        return Err("Not a WinDiag cache".into());
    }
    let mut total = 0;
    let mut count = 0;
    let mut work = vec![path.to_owned()];
    let mut budget = 100000;
    while let Some(p) = work.pop() {
        wer::plain_directory(&p).map_err(|e| e.to_string())?;
        for f in fs::read_dir(p).map_err(|e| e.to_string())? {
            if budget == 0 {
                return Err("Cache too large".into());
            }
            budget -= 1;
            let f = f.map_err(|e| e.to_string())?;
            let m = fs::symlink_metadata(f.path()).map_err(|e| e.to_string())?;
            if m.file_attributes() & 0x400 != 0 {
                continue;
            }
            if m.is_dir() {
                work.push(f.path());
                continue;
            }
            if f.file_name() == TAG {
                continue;
            }
            if clean
                && m.is_file()
                && f.path()
                    .extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case("pdb"))
            {
                fs::remove_file(f.path()).map_err(|e| e.to_string())?;
                continue;
            }
            total += m.len();
            if f.path()
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("pdb"))
            {
                count += 1;
            }
        }
    }
    Ok((total, count))
}
pub(crate) fn open_dir(path: &Path) {
    if path.is_dir() {
        let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
    }
}
impl Manager {
    pub(crate) fn begin_setup(&mut self, op: Op) -> Arc<AtomicBool> {
        let t = &mut self.tools;
        t.op = Some(op);
        t.started = Some(Instant::now());
        t.stop = Arc::default();
        t.journal.clear();
        t.stop.clone()
    }
    pub(crate) fn setup_line(&mut self, line: &str) {
        let t = &mut self.tools;
        if t.journal.len() >= 160 {
            t.journal.remove(0);
        }
        t.journal.push(line.chars().take(360).collect());
    }
    pub(crate) fn setup_problem(&self, error: Option<&str>) -> Option<String> {
        let op = self.tools.op?;
        if let Some(e) = error
            && !e.contains("Current")
        {
            return Some(e.into());
        }
        if !analyzer::package().is_some_and(|p| p.0) {
            return Some("Microsoft.WinDbg registration not verified".into());
        }
        if op == Op::Update && self.has_update() {
            return Some("WinDbg version unchanged".into());
        }
        None
    }
    pub(crate) fn has_update(&self) -> bool {
        let installed = analyzer::package()
            .and_then(|p| p.1)
            .and_then(|s| version(&s));
        self.tools
            .latest
            .as_deref()
            .and_then(version)
            .zip(installed)
            .is_some_and(|(a, b)| a > b)
    }
    pub(crate) fn compact_status(&self, ru: bool) -> String {
        let package = analyzer::package();
        let state = match package {
            Some((true, Some(v))) => v,
            Some((true, None)) => tr(ru, "Установлен", "Installed").into(),
            Some((false, _)) => tr(ru, "Не установлен", "Not installed").into(),
            None => tr(ru, "Не проверено", "Not checked").into(),
        };
        let update = if self.tools.update_error.is_some() {
            tr(ru, "Ошибка проверки", "Check failed").into()
        } else if let Some(v) = &self.tools.latest {
            if analyzer::package()
                .and_then(|p| p.1)
                .is_some_and(|s| version(&s).is_some() && version(&s) == version(v))
            {
                tr(ru, "Актуальная версия", "Up to date").into()
            } else {
                if self.has_update() {
                    format!("{} {v}", tr(ru, "Доступно обновление", "Update available"))
                } else {
                    format!("Microsoft: {v}")
                }
            }
        } else {
            tr(ru, "Обновления не проверены", "Updates not checked").into()
        };
        format!("Microsoft WinDbg · {state} · {update}")
    }
    pub(super) fn setup_ui(&mut self, ui: &mut Ui, ru: bool, root: &Path, blocked: bool) {
        let t = |a, b| tr(ru, a, b);
        let idle = !blocked && !self.busy() && !self.install_running;
        let ready = matches!(
            self.analyzer_check(),
            Some(analyzer::AnalyzerCheck::Ready { .. })
        );
        let installed = analyzer::package().is_some_and(|s| s.0);
        ui.colored_label(
            if self.has_update() {
                Color32::GOLD
            } else if ready {
                Color32::LIGHT_GREEN
            } else {
                Color32::LIGHT_GRAY
            },
            self.compact_status(ru),
        );
        if ready && let Some(when) = analyzer::verification() {
            ui.weak(format!(
                "CDB · {} · {when}",
                t(
                    "последняя проверка с тестовым дампом",
                    "last test dump verified"
                )
            ));
        }
        if let Some(when) = &self.last_successful_analysis {
            ui.label(format!(
                "{} · {when}",
                t("Последний анализ", "Last analysis")
            ));
        }
        if !self.tools.checked.is_empty() {
            ui.weak(format!(
                "{} · {}",
                t("Каталог Microsoft", "Microsoft catalog"),
                self.tools.checked
            ));
        }
        if let Some(error) = &self.tools.update_error {
            ui.colored_label(
                Color32::GOLD,
                format!(
                    "{} · {error}",
                    t("Не удалось проверить обновления", "Update check failed")
                ),
            );
        }
        ui.add_enabled_ui(idle, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(t("Проверить обновления", "Check updates"))
                    .clicked()
                {
                    self.tools.latest = None;
                    self.tools.update_error = None;
                    self.tools
                        .request(ui.ctx(), || Answer::Latest(lookup(false)));
                }
                if self.has_update() && ui.button(t("Обновить WinDbg", "Update WinDbg")).clicked()
                {
                    self.dashboard_action = Some(crate::ui::vm::Action::UpdateAnalyzer);
                }
                if analyzer::package().is_some_and(|p| !p.0)
                    && ready
                    && ui
                        .button(t("Установить WinDbg", "Install WinDbg"))
                        .clicked()
                {
                    self.dashboard_action = Some(crate::ui::vm::Action::InstallAnalyzer);
                }
                if installed
                    && matches!(
                        self.analyzer_check(),
                        Some(analyzer::AnalyzerCheck::Unavailable(_))
                    )
                    && ui
                        .button(t("Восстановить WinDbg", "Repair WinDbg"))
                        .clicked()
                {
                    self.dashboard_action = Some(crate::ui::vm::Action::RestoreAnalyzer);
                }
                if !installed
                    && matches!(
                        self.analyzer_check(),
                        Some(analyzer::AnalyzerCheck::Unavailable(_))
                    )
                    && ui
                        .button(t("Установить WinDbg", "Install WinDbg"))
                        .clicked()
                {
                    self.dashboard_action = Some(crate::ui::vm::Action::InstallAnalyzer);
                }
                if let Some(analyzer::AnalyzerCheck::Ready { path, .. }) = self.analyzer_check()
                    && ui.button(t("Открыть папку", "Open folder")).clicked()
                    && let Some(p) = Path::new(path).parent()
                {
                    open_dir(p)
                }
            });
        });
        if self.tools.waiting() {
            ui.spinner();
        }
        if self.install_running || !self.tools.journal.is_empty() {
            ui.group(|ui| {
                if self.install_running
                    && let Some(at) = self.tools.started
                {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.label(format!(
                            "Microsoft WinDbg · {} · {} s",
                            match self.tools.op.unwrap_or_default() {
                                Op::Install => t("Установка", "Install"),
                                Op::Update => t("Обновление", "Update"),
                                Op::Repair => t("Восстановление", "Repair"),
                            },
                            at.elapsed().as_secs()
                        ));
                        if ui.button(t("Свернуть", "Minimize")).clicked() {
                            self.open = false;
                        }
                        if ui
                            .button(t("Отменить загрузку", "Cancel download"))
                            .on_hover_text(t(
                                "Уже начатая регистрация или установка WinGet завершится штатно",
                                "Active WinGet deployment or registration must finish normally",
                            ))
                            .clicked()
                        {
                            self.tools
                                .stop
                                .store(true, std::sync::atomic::Ordering::Release);
                        }
                    });
                    ui.ctx().request_repaint_after(Duration::from_millis(240));
                }
                if let Some(line) = self.tools.journal.last() {
                    ui.label(line);
                }
                ui.collapsing(t("Журнал установки", "Setup log"), |ui| {
                    for l in &self.tools.journal {
                        ui.monospace(l);
                    }
                });
            });
        }
        if !ready || self.installer_failed {
            ui.hyperlink_to(
                t(
                    "Microsoft Store · выберите «Установить» в Магазине",
                    "Microsoft Store · select Install in Store",
                ),
                "https://apps.microsoft.com/detail/9pgjgd53tn86",
            );
        }
        egui::CollapsingHeader::new(t("Символы Microsoft","Microsoft symbols")).default_open(cfg!(test) && !self.tools.symbol_status.is_empty()).show(ui,|ui|{
 let path=self.tools.cache_path(root);
 ui.label(path.display().to_string());
 ui.label(format!("{} · {}",crash::MS_SYMBOL_SERVER,if self.tools.symbol_status.is_empty(){t("Не проверено","Not checked")}else{&self.tools.symbol_status}));
 if let Some((size,n))=self.tools.symbol_size{ui.label(format!("{size} B · {n} PDB"));}
 if let Some(f)=self.facts.values().last(){ui.label(format!("{} · {}",t("Символы дампа","Dump symbols"),f.symbols.unwrap_or("—")));}
 ui.add_enabled_ui(idle,|ui|{ui.horizontal_wrapped(|ui|{
 if ui.button(t("Проверить сервер","Check server")).clicked(){self.tools.request(ui.ctx(),||Answer::Symbol(lookup(true)))}
 if ui.button(t("Размер кэша","Measure cache")).clicked(){let p=path.clone();self.tools.request(ui.ctx(),move||Answer::Cache(measure(&p,false)))}
 if ui.button(t("Открыть","Open")).clicked(){open_dir(&path);}
 if ui.button(t("Выбрать папку","Select folder")).clicked() && let crate::win_dialog::SavePick::Path(p)=crate::win_dialog::open_folder(t("Кэш символов","Symbols cache")){
 match create_cache(&p,root){Ok(p)=>{self.tools.cache=Some(p);self.tools.symbol_size=None;self.tools.confirm_clean=false},Err(e)=>self.tools.issue=e}
 }
 if self.tools.cache.is_some() && ui.button(t("Очистить PDB","Clear PDBs")).clicked(){self.tools.confirm_clean=true;}
 });
 if self.tools.confirm_clean{
 ui.label(t("Удалить только PDB из выделенной папки WinDiag-Symbols?","Remove PDBs only from the dedicated WinDiag-Symbols directory?"));
 if ui.button(t("Подтвердить","Confirm")).clicked(){self.tools.confirm_clean=false; self.tools.request(ui.ctx(),move||Answer::Cache(measure(&path,true)))}
 if ui.button(t("Отмена","Cancel")).clicked(){self.tools.confirm_clean=false;}
 }
 let mut allow=self.online_symbols;
 if ui.checkbox(&mut allow,t("Загружать недостающие символы при анализе","Download missing symbols during analysis")).changed(){
 match cache::save_network_preference(allow){Ok(())=>self.online_symbols=allow,Err(e)=>self.tools.issue=e.to_string()}
 }
 });
 ui.weak(t("Для повторной загрузки выберите «Повторить анализ». Доступность HTTPS не гарантирует наличие частных символов.","Use Reanalyze to retry symbol loading. HTTPS connectivity does not guarantee private symbols."));
 });
        ui.checkbox(
            &mut self.tools.auto_analysis,
            t(
                "После обновления списка анализировать доступные локальные дампы (этот сеанс)",
                "Analyze available local dumps after inventory refresh (this session)",
            ),
        );
        self.recording_ui(ui, ru, idle);
        if !self.tools.issue.is_empty() {
            ui.colored_label(Color32::GOLD, &self.tools.issue);
        }
    }
}

#[cfg(test)]
mod symbol_tests {
    use super::*;
    #[test]
    fn managed_cache_does_not_touch_foreign_files() {
        let path = std::env::temp_dir().join(crate::repair::operation_id());
        fs::create_dir(&path).unwrap();
        let cache = create_cache(&path, &path).unwrap();
        let foreign = cache.join("notes.txt");
        fs::write(&foreign, b"notes").unwrap();
        let pdb = cache.join("test.pdb");
        fs::write(&pdb, b"symbols").unwrap();
        assert!(measure(&path, true).is_err());
        measure(&cache, true).unwrap();
        assert!(!pdb.exists());
        assert_eq!(fs::read(&foreign).unwrap(), b"notes");
        fs::remove_dir_all(path).unwrap();
    }
}
