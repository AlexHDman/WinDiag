fn hardware_ui_text<'a>(ru: bool, a: &'a str, b: &'a str) -> &'a str {
    if ru { a } else { b }
}

#[derive(Default)]
struct HardwareSupportState {
    operation: Option<crate::hardware_support::Operation>,
    rx: Option<Receiver<crate::hardware_support::Event>>,
    queued: Option<crate::hardware_support::Operation>,
    state: String,
    message: String,
    install_issue: String,
    ignore_reader_before_ms: u64,
    raw: String,
    install_raw: String,
    initialized: bool,
    log_open: bool,
}
impl HardwareSupportState {
    fn install_pending(&self) -> bool {
        self.queued.is_some()
            || self
                .operation
                .is_some_and(crate::hardware_support::Operation::is_install)
    }
}

impl WinStateDiagApp {
    fn pawn_install_can_keep_collecting(&self) -> bool {
        self.powerlab.reader_state().as_deref() == Some("ABSENT")
    }

    fn request_pawnio_install(&mut self) {
        let s = &mut self.hardware_support;
        if s.install_pending()
            || s.rx.is_some()
            || self.reference.is_some()
            || !crate::hardware_support::can_install(&s.state)
        {
            return;
        }
        s.queued = Some(crate::hardware_support::Operation::Install);
        s.install_issue.clear();
        s.message = hardware_ui_text(
            self.language == Language::Ru,
            "Ожидаем завершения опроса…",
            "Waiting for sensor read…",
        )
        .into();
        if !self.pawn_install_can_keep_collecting() {
            self.powerlab.stop();
        }
    }

    fn start_hardware_support(&mut self, op: crate::hardware_support::Operation) {
        if self.reference.is_some()
            || self.hardware_support.rx.is_some()
            || self.sensors_rx.is_some()
            || (op.is_install() && self.powerlab.owns_reader() && !self.pawn_install_can_keep_collecting())
        {
            return;
        }
        if op.is_install() && !crate::hardware_support::can_install(&self.hardware_support.state) {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.hardware_support.rx = Some(rx);
        self.hardware_support.initialized = true;
        self.hardware_support.operation = Some(op);
        self.hardware_support.message.clear();
        let base = crate::app_paths::data_root(&std::env::current_exe().unwrap_or_default())
            .join("Logs")
            .join("HardwareSupport");
        crate::hardware_support::start(op, base, tx);
    }

    fn poll_hardware_support(&mut self) {
        use crate::hardware_support::{Event, Operation, field};
        if let Some(op) = self.hardware_support.queued
            && self.reference.is_none()
            && self.hardware_support.rx.is_none()
            && self.sensors_rx.is_none()
            && (!self.powerlab.owns_reader() || self.pawn_install_can_keep_collecting())
        {
            self.hardware_support.queued = None;
            if !cfg!(test) {
                self.start_hardware_support(op);
            }
        }
        let event = self
            .hardware_support
            .rx
            .as_ref()
            .and_then(|rx| match rx.try_recv() {
                Ok(v) => Some(v),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    Some(Event::Done(Err("Hardware observer disconnected".into())))
                }
                Err(_) => None,
            });
        let ru = self.language == Language::Ru;
        let tr = |a, b| hardware_ui_text(ru, a, b);
        match event {
            Some(Event::Progress(s)) => {
                self.hardware_support.message = match field(&s, "stage").as_str() {
                    "Checking" => tr("Проверка PawnIO…", "Checking PawnIO…"),
                    "Preparing" => tr("Подготовка установки…", "Preparing installation…"),
                    "VerifyingFile" => tr(
                        "Проверка подписи и SHA256…",
                        "Checking signature and SHA256…",
                    ),
                    "InstallingWinGet" => tr("Установка через WinGet…", "Installing with WinGet…"),
                    "InstallingBundled" => tr("Установка из комплекта…", "Installing from bundle…"),
                    "VerifyingDriver" => tr("Проверка драйвера…", "Checking driver…"),
                    _ => tr("Операция с аппаратным источником…", "Hardware operation…"),
                }
                .into();
            }
            Some(Event::Done(result)) => {
                self.hardware_support.rx = None;
                let op = self.hardware_support.operation.take();
                let installation = op.is_some_and(Operation::is_install);
                let mut refresh = false;
                match result {
                    Ok(o) => {
                        if let Some(current) = o.dependency_state() {
                            self.hardware_support.state = current;
                        }
                        if installation {
                            let status = o.install_label(ru);
                            if !o.reread && o.state != "REBOOT_REQUIRED" {
                                self.hardware_support.install_issue = status.clone();
                            }
                            let error = field(&o.raw, "error");
                            self.hardware_support.message = if error.is_empty() {
                                status.clone()
                            } else {
                                format!("{status}\n{error}")
                            };
                            self.hardware_support.install_raw = o.raw.clone();
                            // Ignore pre-install observations still buffered by the old helper.
                            self.hardware_support.ignore_reader_before_ms = sensor_stream_now_ms();
                            push_journal(&mut self.journal, status);
                        }
                        refresh |= o.reread;
                        self.hardware_support.raw = o.raw;
                    }
                    Err(e) => {
                        if installation {
                            self.hardware_support.install_raw = e.clone();
                            self.hardware_support.install_issue =
                                tr("Сбой установки PawnIO", "PawnIO installation failed").into();
                        } else {
                            self.hardware_support.state = "INITIALIZATION_ERROR".into();
                        }
                        self.hardware_support.message = tr(
                            "Ошибка аппаратного доступа — см. журнал",
                            "Hardware access failed — see log",
                        )
                        .into();
                        self.hardware_support.raw = e.clone();
                        push_journal(&mut self.journal, format!("Hardware support: {e}"));
                    }
                }
                if !cfg!(test) {
                    if refresh {
                        self.powerlab.refresh();
                        self.powerlab.sample_immediately();
                    } else if installation && !self.powerlab.owns_reader() {
                        self.powerlab.refresh();
                    }
                }
            }
            None => {}
        }
    }

    fn poll_live_b3(&mut self) {
        if self.hardware_support.install_pending() || self.hardware_support.state == "REBOOT_REQUIRED" {
            return;
        }
        if let Some((state, timestamp_ms)) = self.powerlab.reader_observation()
            && timestamp_ms >= self.hardware_support.ignore_reader_before_ms
        {
            self.hardware_support.state = state;
            self.hardware_support.initialized = true;
        }
    }

    fn hardware_support_vm(&self) -> crate::ui::vm::HardwareSupportVm {
        let s = &self.hardware_support;
        let ru = self.language == Language::Ru;
        let busy = s.rx.is_some() || s.install_pending();
        let available = !busy && s.state == "ACCESSIBLE";
        let can_install = !busy && crate::hardware_support::can_install(&s.state);
        let tr = |a, b| hardware_ui_text(ru, a, b);
        let issue = !s.install_issue.is_empty() && !busy;
        let caption = if s.install_pending() {
            if s.message.is_empty() {
                tr("Подготовка PawnIO…", "Preparing PawnIO…")
            } else {
                &s.message
            }
        } else if issue {
            &s.install_issue
        } else if available {
            tr("✓ PawnIO доступен", "✓ PawnIO available")
        } else if can_install {
            tr("Установить PawnIO", "Install PawnIO")
        } else if s.state == "REBOOT_REQUIRED" {
            tr("Требуется перезагрузка", "Restart required")
        } else if s.state.is_empty() || busy {
            tr("Проверка PawnIO…", "Checking PawnIO…")
        } else {
            tr("PawnIO · нет доступа", "PawnIO · access unavailable")
        };
        crate::ui::vm::HardwareSupportVm {
            caption: caption.into(),
            available,
            message: if s.message.is_empty() {
                crate::hardware_support::status_text(&s.state, ru).into()
            } else {
                s.message.clone()
            },
            busy,
            can_install,
            issue,
            can_view_log: !busy && !s.install_raw.is_empty(),
        }
    }

    fn hardware_support_windows(&mut self, ctx: &egui::Context) {
        let s = &mut self.hardware_support;
        let ru = self.language == Language::Ru;
        let tr = |a, b| hardware_ui_text(ru, a, b);
        if s.log_open {
            egui::Window::new(tr("Журнал PawnIO", "PawnIO log"))
                .id(egui::Id::new("pawnio-log"))
                .open(&mut s.log_open)
                .default_width(500.)
                .show(ctx, |ui| {
                    if !s.message.is_empty() {
                        ui.label(&s.message);
                    }
                    egui::ScrollArea::vertical()
                        .max_height(350.)
                        .show(ui, |ui| {
                            if !s.install_raw.is_empty() {
                                let folder =
                                    crate::hardware_support::field(&s.install_raw, "log_directory");
                                if !folder.is_empty()
                                    && ui
                                        .button(tr("Открыть папку журнала", "Open log folder"))
                                        .clicked()
                                    && let Err(e) =
                                        crate::engine::shell_open_in(Path::new(&folder), None)
                                {
                                    ui.label(e);
                                }
                                ui.monospace(&s.install_raw);
                            }
                            if !s.raw.is_empty() && s.raw != s.install_raw {
                                ui.monospace(&s.raw);
                            }
                        });
                });
        }
    }
}
