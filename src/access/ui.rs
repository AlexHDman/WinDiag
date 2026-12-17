use super::{Account, Error, Result};
use crate::{
    i18n::Language,
    ui::tokens::{ACTIVE_DIAGNOSTICS_STROKE, color as c},
    win_dialog::{self, SavePick},
};
use egui::{Color32, RichText};
use std::{
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver},
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};

fn label(ru: bool, russian: &'static str, english: &'static str) -> &'static str {
    if ru { russian } else { english }
}

enum Reply {
    Account(Result<Account>),
    Login(Result<Option<Error>>),
}

pub struct Gate {
    receiver: Option<Receiver<Reply>>,
    account: Option<Account>,
    password: Zeroizing<String>,
    confirmation: Zeroizing<String>,
    imported: Option<PathBuf>,
    show: bool,
    remember: bool,
    recovery: bool,
    backup_key: Zeroizing<String>,
    recovery_password: Zeroizing<String>,
    recovery_confirm: Zeroizing<String>,
    authorized: bool,
    warning: Option<Error>,
    force: bool,
    ru: bool,
}

impl Gate {
    #[cfg(test)]
    pub fn fixture(ru: bool) -> Self {
        Self {
            receiver: None,
            account: Some(Account::Password),
            password: Zeroizing::default(),
            confirmation: Zeroizing::default(),
            imported: None,
            show: false,
            remember: false,
            recovery: false,
            backup_key: Zeroizing::default(),
            recovery_password: Zeroizing::default(),
            recovery_confirm: Zeroizing::default(),
            authorized: false,
            warning: None,
            force: false,
            ru,
        }
    }

    pub fn new(ctx: &egui::Context, language: Language, force: bool) -> Self {
        let mut gate = Self {
            receiver: None,
            account: None,
            password: Zeroizing::new(String::new()),
            confirmation: Zeroizing::new(String::new()),
            imported: None,
            show: false,
            remember: false,
            recovery: false,
            backup_key: Zeroizing::default(),
            recovery_password: Zeroizing::default(),
            recovery_confirm: Zeroizing::default(),
            authorized: false,
            warning: None,
            force,
            ru: language == Language::Ru,
        };
        #[cfg(feature = "production")]
        gate.load(ctx);
        #[cfg(feature = "development")]
        {
            let _ = ctx;
            gate.authorized = super::initialize_test_identity().is_ok();
            if !gate.authorized {
                std::process::exit(super::DENIED);
            }
        }
        gate
    }

    fn load(&mut self, ctx: &egui::Context) {
        let (sender, receiver) = mpsc::channel();
        let ctx = ctx.clone();
        let force = self.force;
        self.receiver = Some(receiver);
        std::thread::spawn(move || {
            let result =
                crate::lifecycle::measure(crate::lifecycle::Log::Startup, "owner-account", || {
                    super::account(force)
                });
            let _ = sender.send(Reply::Account(result));
            ctx.request_repaint();
        });
    }

    pub fn tick(&mut self) -> bool {
        let result = self.receiver.as_ref().map(Receiver::try_recv);
        match result {
            Some(Ok(Reply::Account(Ok(Account::Trusted)))) => {
                self.authorized = true;
                self.receiver = None;
            }
            Some(Ok(Reply::Account(Ok(other)))) => {
                self.account = Some(other);
                self.receiver = None;
            }
            Some(Ok(Reply::Login(Ok(warning)))) => {
                self.authorized = true;
                self.warning = warning;
                self.receiver = None;
            }
            Some(Ok(Reply::Login(Err(error)) | Reply::Account(Err(error)))) => {
                self.warning = Some(error);
                self.receiver = None;
            }
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                self.warning = Some(Error::Unavailable);
                self.receiver = None;
            }
            _ => {}
        }
        self.authorized
    }

    pub fn warning(&mut self) -> Option<String> {
        self.warning.take().map(|error| error.message(self.ru))
    }

    fn submit(&mut self, ctx: &egui::Context) {
        let setup = matches!(self.account, Some(Account::Setup | Account::Import));
        if matches!(self.account, Some(Account::Import)) && self.imported.is_none() {
            self.warning = Some(Error::ImportedOwnerRequired);
            return;
        }
        if setup && self.imported.is_none() && self.password.as_str() != self.confirmation.as_str()
        {
            self.warning = Some(Error::Invalid);
            self.confirmation.zeroize();
            return;
        }
        let (tx, rx) = mpsc::channel();
        let password = std::mem::replace(&mut self.password, Zeroizing::new(String::new()));
        self.confirmation.zeroize();
        let remember = self.remember;
        let imported = self.imported.clone();
        let ctx = ctx.clone();
        self.warning = None;
        self.receiver = Some(rx);
        std::thread::spawn(move || {
            let result = if setup {
                super::setup(&password, imported.as_deref(), remember)
            } else {
                super::authenticate(&password, remember)
            };
            drop(password);
            let _ = tx.send(Reply::Login(result));
            ctx.request_repaint();
        });
    }

    fn reset_backup(&mut self, ctx: &egui::Context) {
        if self.recovery_password.as_str() != self.recovery_confirm.as_str() {
            self.warning = Some(Error::Invalid);
            self.recovery_confirm.zeroize();
            return;
        }
        let code = std::mem::take(&mut self.backup_key);
        let password = std::mem::take(&mut self.recovery_password);
        self.recovery_confirm.zeroize();
        let (tx, rx) = mpsc::channel();
        let ui = ctx.clone();
        self.receiver = Some(rx);
        self.warning = None;
        std::thread::spawn(move || {
            let result = super::recover_with_key(&code, &password).map(|()| None);
            let _ = tx.send(Reply::Login(result));
            ui.request_repaint();
        });
    }

    pub fn show(&mut self, ui: &mut egui::Ui) {
        let ru = self.ru;
        crate::app::apply_theme(ui.ctx());
        let rect = ui.ctx().content_rect();
        ui.painter().rect_filled(rect, 0, c::BG_ROOT);
        let width = rect.width().clamp(320., 444.) - 36.;
        let mut enter = false;
        let mut reset = false;
        egui::Window::new("EXPC WinDiag")
            .id(egui::Id::new("owner_sign_in"))
            .collapsible(false).resizable(false).title_bar(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .frame(egui::Frame::window(ui.style()).stroke(ACTIVE_DIAGNOSTICS_STROKE))
            .show(ui.ctx(), |ui| {
                ui.set_width(width);
                ui.horizontal(|ui| {
                    let logo = crate::ui::dashboard::expc_header_logo(ui.ctx());
                    ui.add(egui::Image::new((logo.id(), egui::vec2(108., 41.2)))
                        .alt_text("EXPC"));
                    ui.label(RichText::new("WinDiag").strong().size(24.).color(c::TEXT_HEADLINE));
                    ui.label(RichText::new(crate::APP_VERSION).color(c::EXPC_ACTIVE_BORDER));
                });
                ui.add_space(8.);
                if self.receiver.is_some() {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(label(ru, "Проверяется доступ…", "Checking access…"));
                    });
                } else if let Some(account) = self.account {
                    let setup = matches!(account, Account::Setup | Account::Import);
                    let import_required = matches!(account,Account::Import);
                    ui.label(label(ru, "Пароль владельца", "Owner password"));
                    let input_id = egui::Id::new("owner_password");
                    let response = ui.add_sized([width, 26.], egui::TextEdit::singleline(&mut *self.password)
                        .id(input_id).password(!self.show).char_limit(512));
                    let first = ui.data_mut(|data| !data.get_temp::<bool>(input_id).unwrap_or(false));
                    if first {
                        response.request_focus();
                        ui.data_mut(|data| data.insert_temp(input_id, true));
                    }
                    enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if setup && !import_required && self.imported.is_none() {
                        ui.label(label(ru, "Повтори пароль", "Repeat password"));
                        let response = ui.add_sized([width, 26.], egui::TextEdit::singleline(&mut *self.confirmation)
                            .password(!self.show).char_limit(512));
                        enter |= response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut self.show, label(ru, "Показать пароль", "Show password"));
                        if caps_on() {
                            ui.label(RichText::new("Caps Lock").color(c::YELLOW_WARNING));
                        }
                    });
                    ui.checkbox(&mut self.remember, label(ru, "Доверять этому компьютеру", "Trust this computer"));
                    if setup {
                        ui.label(if import_required {
                            label(ru,"Выбери исходный профиль владельца для перенесённого комплекта.",
                                "Choose the original owner profile for this copied kit.")
                        }else{label(ru, "На новом ПК выбери файл профиля EXPC или настрой первый компьютер владельца.",
                            "On a new PC, import the EXPC owner profile or enrol the first owner's computer.")});
                        if ui.button(label(ru, "Выбрать профиль владельца…", "Choose owner profile…")).clicked()
                            && let SavePick::Path(path) = win_dialog::open_owner_profile(
                                label(ru, "Профиль владельца WinDiag", "WinDiag owner profile"))
                        {
                            self.imported = Some(path);
                        }
                        if self.imported.is_some() {
                            ui.label(label(ru, "Профиль выбран. Введи его пароль.", "Profile selected. Enter its password."));
                        }
                    } else if ui.link(label(ru, "Забыли пароль?", "Forgot password?")).clicked() {
                        self.recovery = !self.recovery;
                    }
                    if self.recovery {
                        ui.label(label(ru,"Email-восстановление ожидает подключения службы EXPC.",
                            "Email recovery is pending EXPC service configuration."));
                        ui.label(label(ru,"Одноразовый резервный ключ","Single-use backup key"));
                        ui.add(egui::TextEdit::singleline(&mut *self.backup_key).password(true).char_limit(96));
                        ui.add(egui::TextEdit::singleline(&mut *self.recovery_password).hint_text(label(ru,"Новый пароль","New password")).password(true).char_limit(512));
                        ui.add(egui::TextEdit::singleline(&mut *self.recovery_confirm).hint_text(label(ru,"Повтори новый пароль","Repeat new password")).password(true).char_limit(512));
                        reset=ui.add_enabled(!self.backup_key.is_empty()&&!self.recovery_password.is_empty(),
                            egui::Button::new(label(ru,"Восстановить доступ","Recover access"))).clicked();
                    }
                    let ready=!self.password.is_empty()&&(!import_required||self.imported.is_some());
                    ui.horizontal(|ui|{
                        if setup && ui.button(label(ru,"Настройки","Settings")).clicked()
                            && let SavePick::Path(path)=win_dialog::open_owner_profile(label(ru,"Профиль владельца WinDiag","WinDiag owner profile"))
                        {self.imported=Some(path);}
                        let (rect,_)=ui.allocate_exact_size(egui::vec2(120.,35.),egui::Sense::hover());
                        let skin=crate::ui::satin::GREEN;
                        if crate::ui::satin::button(ui,rect,ui.id().with("owner_sign_in_submit"),label(ru,"Вход","Sign in"),
                            Some(crate::ui::satin::Icon::Lock),ready,skin,15.).clicked(){enter=true;}
                    });
                } else if ui.button(label(ru, "Повторить проверку", "Retry access check")).clicked() {
                    self.load(ui.ctx());
                }
                if let Some(error) = &self.warning {
                    ui.label(RichText::new(error.message(ru)).color(c::YELLOW_WARNING));
                }
                if ui.button(label(ru, "Выход", "Exit")).clicked() {
                    self.password.zeroize();
                    self.confirmation.zeroize();
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        if reset && self.receiver.is_none() {
            self.reset_backup(ui.ctx());
        } else if enter && !self.password.is_empty() && self.receiver.is_none() {
            self.submit(ui.ctx());
        }
        if self.receiver.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(180));
        }
    }
}

fn caps_on() -> bool {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_CAPITAL};
    unsafe { GetKeyState(i32::from(VK_CAPITAL)) & 1 != 0 }
}

#[derive(Default)]
pub struct Settings {
    pub open: bool,
    password: Zeroizing<String>,
    new_password: Zeroizing<String>,
    message: Option<(bool, String)>,
    receiver: Option<Receiver<Result<SettingsResult>>>,
    recovery_key: Option<Zeroizing<String>>,
    reveal_key: bool,
}
enum SettingsResult {
    Updated,
    Key(Zeroizing<String>),
}

impl Settings {
    pub fn show(&mut self, ctx: &egui::Context, ru: bool) {
        if let Some(rx) = &self.receiver {
            match rx.try_recv() {
                Ok(result) => {
                    self.receiver = None;
                    self.message = Some(match result {
                        Ok(SettingsResult::Updated) => (
                            true,
                            label(ru, "Доступ обновлён.", "Access settings updated.").into(),
                        ),
                        Ok(SettingsResult::Key(key)) => {
                            self.recovery_key = Some(key);
                            self.reveal_key = false;
                            (
                                true,
                                label(
                                    ru,
                                    "Резервный ключ выпущен. Сохрани его отдельно.",
                                    "Backup key issued. Keep it separately.",
                                )
                                .into(),
                            )
                        }
                        Err(error) => (false, error.message(ru)),
                    });
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.receiver = None;
                    self.message = Some((false, Error::Unavailable.message(ru)));
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if !self.open {
            return;
        }
        let mut open = self.open;
        let mut action = None;
        egui::Window::new(label(ru, "Доступ WinDiag", "WinDiag access"))
            .id(egui::Id::new("expc_owner_settings")).open(&mut open)
            .collapsible(false).default_width(440.)
            .frame(egui::Frame::window(&ctx.global_style()).stroke(ACTIVE_DIAGNOSTICS_STROKE))
            .show(ctx, |ui| {
                ui.add_enabled_ui(self.receiver.is_none(), |ui| {
                    ui.label(label(ru, "Текущий пароль", "Current password"));
                    ui.add(egui::TextEdit::singleline(&mut *self.password).password(true).char_limit(512));
                    ui.label(label(ru, "Новый пароль", "New password"));
                    ui.add(egui::TextEdit::singleline(&mut *self.new_password).password(true).char_limit(512));
                    if ui.add_enabled(!self.password.is_empty() && !self.new_password.is_empty(),
                        egui::Button::new(label(ru, "Сменить пароль", "Change password"))).clicked() {
                        action = Some(Change::Password);
                    }
                    if ui.add_enabled(!self.password.is_empty(), egui::Button::new(
                        label(ru, "Сохранить профиль для другого ПК…", "Save profile for another PC…"))).clicked()
                        && let SavePick::Path(path) = win_dialog::save_as(Path::new(""),
                            "WinDiag.owner-profile.txt", label(ru, "Сохранить профиль владельца", "Save owner profile"))
                    {
                        action = Some(Change::Export(path));
                    }
                    if ui.add_enabled(!self.password.is_empty(),egui::Button::new(
                        label(ru,"Выпустить одноразовый резервный ключ","Issue a single-use backup key"))).clicked(){
                        action = Some(Change::Recovery);
                    }
                    if ui.button(label(ru, "Отозвать доверие этого пользователя", "Revoke trust for this user")).clicked() {
                        action = Some(Change::Revoke);
                    }
                    ui.label(label(ru, "Сохраняй профиль вне диагностических отчётов. Он содержит проверочные данные пароля.",
                        "Keep this profile outside diagnostic reports. It contains password verification data."));
                });
                if let Some(key)=&self.recovery_key {
                    ui.checkbox(&mut self.reveal_key,label(ru,"Показать резервный ключ","Show backup key"));
                    if self.reveal_key{ui.monospace(key.as_str());}
                }
                if let Some((ok, text)) = &self.message {
                    ui.label(RichText::new(text).color(if *ok { Color32::LIGHT_GREEN } else { c::YELLOW_WARNING }));
                }
            });
        self.open = open;
        if !open {
            self.password.zeroize();
            self.new_password.zeroize();
            self.recovery_key = None;
            self.reveal_key = false;
        }
        if let Some(action) = action {
            let password = std::mem::take(&mut self.password);
            let new = std::mem::take(&mut self.new_password);
            let (tx, rx) = mpsc::channel();
            let ui = ctx.clone();
            self.receiver = Some(rx);
            std::thread::spawn(move || {
                let result = match action {
                    Change::Password => {
                        super::replace(&password, &new).map(|()| SettingsResult::Updated)
                    }
                    Change::Export(path) => {
                        super::export_owner(&password, &path).map(|()| SettingsResult::Updated)
                    }
                    Change::Revoke => super::revoke().map(|()| SettingsResult::Updated),
                    Change::Recovery => {
                        super::create_recovery_key(&password).map(SettingsResult::Key)
                    }
                };
                let _ = tx.send(result);
                ui.request_repaint();
            });
        }
    }
}

enum Change {
    Password,
    Export(PathBuf),
    Revoke,
    Recovery,
}
