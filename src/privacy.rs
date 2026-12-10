//! Local Windows policy controls. The worker revalidates the visible plan before writing.
use crate::ui::satin::{self, Icon};
use egui::{Context, RichText, Ui, vec2};
use serde::{Deserialize, Serialize};
use std::{
    os::windows::process::CommandExt,
    path::PathBuf,
    process::Command,
    sync::mpsc::{self, Receiver, TryRecvError},
    time::Duration,
};

const SCRIPT: &str = include_str!("../embedded/WinStateDiag/Privacy.ps1");

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Snapshot {
    status: String,
    error: String,
    rows: Vec<Row>,
    results: Vec<ChangeResult>,
    reboot_required: bool,
    management: String,
    mdm: String,
    after_boot_verified: Option<bool>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Row {
    id: String,
    scope: String,
    state: String,
    reason: String,
    can_change: bool,
    owned: bool,
    origin: String,
    mechanism: String,
    dword: Option<i64>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ChangeResult {
    id: String,
    result: String,
    detail: Option<String>,
}

#[derive(Clone, Serialize)]
struct Change {
    id: String,
    from: String,
    restrict: bool,
}

enum Decision {
    Apply(Vec<Change>),
    Restart,
}

#[derive(Default)]
pub(crate) struct Window {
    changing: bool,
    open: bool,
    input: std::collections::BTreeMap<String, bool>,
    snapshot: Option<Snapshot>,
    decision: Option<Decision>,
    rx: Option<Receiver<Result<Snapshot, String>>>,
    error: Option<String>,
}

fn tr(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}

fn setting(id: &str, ru: bool) -> (&'static str, &'static str) {
    match id {
        "diagnostics" => (
            tr(
                ru,
                "Необязательные диагностические данные",
                "Optional diagnostic data",
            ),
            tr(
                ru,
                "Оставить обязательный уровень диагностики Windows.",
                "Keep required Windows diagnostic data.",
            ),
        ),
        "advertising" => (
            tr(ru, "Рекламный идентификатор", "Advertising ID"),
            tr(
                ru,
                "Запретить приложениям использовать рекламный идентификатор Windows.",
                "Prevent apps from using the Windows advertising ID.",
            ),
        ),
        "tailored" => (
            tr(
                ru,
                "Персонализированные предложения",
                "Tailored experiences",
            ),
            tr(
                ru,
                "Запретить использование диагностических данных для персонализации.",
                "Keep diagnostic data out of personalized Windows experiences.",
            ),
        ),
        "tips" => (
            tr(ru, "Советы Windows", "Windows tips"),
            tr(
                ru,
                "Отключить советы Windows по локальной политике.",
                "Turn off Windows tips by local policy.",
            ),
        ),
        "feedback" => (
            tr(ru, "Запросы отзывов", "Feedback prompts"),
            tr(
                ru,
                "Убрать запросы Windows об обратной связи.",
                "Suppress Windows feedback prompts.",
            ),
        ),
        _ => (tr(ru, "Настройка Windows", "Windows setting"), ""),
    }
}

fn caption(value: &str, ru: bool) -> &str {
    match value {
        "RESTRICTED" => tr(ru, "Ограничено", "Restricted"),
        "PERMITTED" => tr(ru, "Разрешено политикой", "Allowed by policy"),
        "UNCONFIGURED" => tr(ru, "Политика отсутствует", "No local policy"),
        "UNSUPPORTED" => tr(
            ru,
            "Выпуск или сборка Windows не поддерживается",
            "Windows edition or build is unsupported",
        ),
        "ORGANIZATION" => tr(
            ru,
            "Компьютером управляет организация",
            "Managed by an organization",
        ),
        "DOMAIN" => tr(
            ru,
            "Компьютер в домене Windows",
            "Joined to a Windows domain",
        ),
        "MDM" => tr(
            ru,
            "Подтверждена регистрация в MDM",
            "MDM registration verified",
        ),
        "DIRECTORY_JOINED" => tr(
            ru,
            "Подключено к каталогу организации",
            "Joined to an organization directory",
        ),
        "WORKPLACE_REGISTERED" => tr(
            ru,
            "Подключена рабочая учётная запись",
            "A work account is connected",
        ),
        "LOCAL_GPO" => tr(
            ru,
            "Подтверждена локальная групповая политика",
            "Local Group Policy verified",
        ),
        "DOMAIN_GPO" => tr(
            ru,
            "Подтверждена доменная групповая политика",
            "Domain Group Policy verified",
        ),
        "GPO_UNCONFIRMED" => tr(
            ru,
            "Источник групповой политики не установлен",
            "Group Policy origin unconfirmed",
        ),
        "PROBE_ACCESS_DENIED" => tr(
            ru,
            "Нет доступа для проверки политики",
            "Access denied while checking policy",
        ),
        "PROBE_INCOMPLETE" => tr(
            ru,
            "Чтение политики завершилось ошибкой",
            "Policy read failed",
        ),
        "EXTERNAL_POLICY" => tr(
            ru,
            "Значение существует, источник не установлен",
            "Existing value, origin undetermined",
        ),
        "EXTERNAL_CHANGE" => tr(
            ru,
            "Значение изменилось вне WinDiag",
            "The value changed outside WinDiag",
        ),
        "ADMIN_REQUIRED" => tr(
            ru,
            "Нужен запуск WinDiag через UAC",
            "Launch WinDiag through UAC",
        ),
        "APPLIED" => tr(ru, "Запись подтверждена", "Write verified"),
        "RESTORED" => tr(
            ru,
            "Исходное состояние подтверждено",
            "Original state verified",
        ),
        "NO_CHANGE" => tr(ru, "Изменений нет", "No change"),
        "VERIFY_FAILED" => tr(
            ru,
            "Повторное чтение не подтвердило запись",
            "Readback did not verify the change",
        ),
        _ => tr(ru, "Состояние не подтверждено", "State unconfirmed"),
    }
}

fn mdm_status() -> &'static str {
    use windows_sys::Win32::{
        Foundation::FreeLibrary,
        System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
    };
    // Read the registration flag without requesting the principal name.
    let result = unsafe {
        let library = LoadLibraryExW(
            windows_sys::w!("mdmregistration.dll"),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if library.is_null() {
            return "UNKNOWN";
        }
        let function = GetProcAddress(library, c"IsDeviceRegisteredWithManagement".as_ptr().cast());
        let result = function.and_then(|function| {
            let check: unsafe extern "system" fn(*mut i32, u32, *mut u16) -> i32 =
                std::mem::transmute(function);
            let mut registered = 0;
            let hr = check(&mut registered, 0, std::ptr::null_mut());
            (hr == 0).then_some(registered != 0)
        });
        FreeLibrary(library);
        result
    };
    match result {
        Some(true) => "REGISTERED",
        Some(false) => "NOT_REGISTERED",
        None => "UNKNOWN",
    }
}

fn proposed(restrict: bool, ru: bool) -> &'static str {
    caption(
        if restrict {
            "RESTRICTED"
        } else {
            "UNCONFIGURED"
        },
        ru,
    )
}

fn restart_label(ru: bool, required: bool) -> &'static str {
    if required {
        tr(
            ru,
            "Требуется перезагрузка Windows.",
            "Windows must be restarted.",
        )
    } else {
        tr(
            ru,
            "Требование перезагрузки не установлено.",
            "A restart requirement has not been established.",
        )
    }
}

fn worker(changes: Option<Vec<Change>>) -> Result<Snapshot, String> {
    let windows =
        PathBuf::from(std::env::var_os("SystemRoot").ok_or("Windows directory unavailable")?);
    if !windows.is_absolute() {
        return Err("Windows directory unavailable".into());
    }
    let ps = windows.join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let request = serde_json::json!({"mode":if changes.is_some(){"Apply"}else{"Probe"},"changes":changes.unwrap_or_default(),"mdm":mdm_status()});
    let request = request.to_string().replace(char::from(39), "''");
    let payload = crate::ps_exec::compact_command(&format!(
        "$PrivacyRequest='{}' | ConvertFrom-Json\n{}",
        request, SCRIPT
    ))?;
    let mut cmd = Command::new(&ps);
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &payload,
    ])
    .current_dir(windows.join("System32"))
    .env("PSModulePath", ps.with_file_name("Modules"))
    .creation_flags(0x0800_0000);
    let raw =
        crate::ps_exec::run_capture(cmd, Duration::from_secs(30)).map_err(|e| e.to_string())?;
    let raw = String::from_utf8_lossy(&raw);
    let packet = raw
        .lines()
        .find_map(|line| line.strip_prefix("WINDIAG_PRIVACY "))
        .ok_or("Windows did not return a policy result")?;
    serde_json::from_str(packet).map_err(|e| e.to_string())
}

fn start_restart() -> Result<(), String> {
    let windows =
        PathBuf::from(std::env::var_os("SystemRoot").ok_or("Windows directory unavailable")?);
    let status = Command::new(windows.join("System32/shutdown.exe"))
        .args(["/r", "/t", "0"])
        .current_dir(windows.join("System32"))
        .creation_flags(0x0800_0000)
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("shutdown.exe: {}", status.code().unwrap_or(-1)))
    }
}

impl Window {
    pub fn open(&mut self) {
        if self.open {
            return;
        }
        self.open = true;
        if self.rx.is_none() {
            self.snapshot = None;
            self.error = None;
        }
    }

    pub fn busy(&self) -> bool {
        self.rx.is_some()
    }

    pub(crate) fn changing(&self) -> bool {
        self.rx.is_some() && self.changing
    }

    fn dispatch(&mut self, ctx: &Context, changes: Option<Vec<Change>>) {
        let (tx, rx) = mpsc::channel();
        self.changing = changes.is_some();
        self.rx = Some(rx);
        self.error = None;
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(worker(changes));
            ctx.request_repaint();
        });
    }

    pub(crate) fn poll(&mut self) {
        let Some(rx) = &self.rx else { return };
        let result = match rx.try_recv() {
            Ok(v) => v,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("Windows policy worker exited".into()),
        };
        self.rx = None;
        match result {
            Ok(value) if value.status == "READY" => {
                self.input = value
                    .rows
                    .iter()
                    .map(|v| (v.id.clone(), v.state == "RESTRICTED"))
                    .collect();
                self.snapshot = Some(value);
            }
            Ok(value) => self.error = Some(value.error),
            Err(error) => self.error = Some(error),
        }
    }

    fn plan(&self) -> Vec<Change> {
        self.snapshot
            .as_ref()
            .into_iter()
            .flat_map(|s| &s.rows)
            .filter(|r| r.can_change && matches!(r.state.as_str(), "UNCONFIGURED" | "RESTRICTED"))
            .filter_map(|row| {
                let actual = row.state == "RESTRICTED";
                let selected = *self.input.get(&row.id).unwrap_or(&actual);
                (actual != selected && (selected || row.owned)).then(|| Change {
                    id: row.id.clone(),
                    from: row.state.clone(),
                    restrict: selected,
                })
            })
            .collect()
    }
}

fn button(
    ui: &mut Ui,
    id: &str,
    name: &str,
    icon: Option<Icon>,
    enabled: bool,
    accent: satin::Surface,
) -> bool {
    let width = (name.chars().count() as f32 * 8.2 + 42.).clamp(92., 275.);
    let (rect, _) = ui.allocate_exact_size(vec2(width, 34.), egui::Sense::hover());
    satin::button(ui, rect, ui.id().with(id), name, icon, enabled, accent, 14.).clicked()
}

impl Window {
    pub fn show(&mut self, ctx: &Context, ru: bool, blocked: bool) {
        self.poll();
        if !self.open {
            return;
        }
        if !cfg!(test) && self.snapshot.is_none() && self.error.is_none() && !self.busy() {
            self.dispatch(ctx, None);
        }
        use crate::ui::dialog;
        let size = dialog::fit(ctx.content_rect(), vec2(708., 496.));
        let light = ctx.theme() == egui::Theme::Light;
        let mut close = false;
        let mut run = None;
        let mut restart = false;
        let shown = dialog::modal(ctx, egui::Id::new("windows-privacy"), size, light).show(ctx, |ui| {
            let area = dialog::surface(ui, size);
            let header = egui::Rect::from_min_max(area.min, egui::pos2(area.right(), area.top() + 33.));
            let footer_height = if area.width() < 520. { 76. } else { 42. };
            let footer = egui::Rect::from_min_max(egui::pos2(area.left(), area.bottom() - footer_height), area.max);
            let body = egui::Rect::from_min_max(
                egui::pos2(area.left(), header.bottom() + 8.),
                egui::pos2(area.right(), footer.top() - 7.),
            );
            let mut top = dialog::region(ui, "privacy-heading", header);
            top.horizontal(|ui| {
                ui.heading(RichText::new(tr(ru, "Конфиденциальность Windows", "Windows privacy"))
                    .color(dialog::title_color(light)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    close = ui.add_enabled(!self.busy(), egui::Button::new("×")).clicked();
                });
            });
            let busy = self.busy();
            let enabled = !busy && !blocked && self.error.is_none();
            let mut content = dialog::region(ui, "privacy-body", body);
            egui::ScrollArea::vertical()
                .id_salt(if self.decision.is_some() { "privacy-preview" } else { "privacy-settings" })
                .auto_shrink([false, false])
                .show(&mut content, |ui| {
                    if let Some(error) = &self.error {
                        ui.strong(tr(ru, "Не удалось проверить политики Windows", "Could not verify Windows policies"));
                        ui.collapsing(tr(ru, "Подробнее", "Details"), |ui| { ui.label(error); });
                        return;
                    }
                    if busy || self.snapshot.is_none() {
                        ui.horizontal_wrapped(|ui| {
                            ui.spinner();
                            ui.label(if self.changing {
                                tr(ru, "Запись и повторное чтение выбранных политик…", "Writing and reading back selected policies…")
                            } else {
                                tr(ru, "Чтение политик Windows…", "Reading Windows policies…")
                            });
                        });
                    }
                    let Some(state) = &self.snapshot else { return; };
                    if let Some(decision) = &self.decision {
                        match decision {
                            Decision::Apply(plan) => {
                                ui.heading(tr(ru, "План изменений", "Changes to apply"));
                                for item in plan {
                                    let Some(row) = state.rows.iter().find(|row| row.id == item.id) else { continue; };
                                    ui.separator();
                                    ui.strong(setting(&row.id, ru).0);
                                    ui.label(format!("{} → {}", caption(&item.from, ru), proposed(item.restrict, ru)));
                                    ui.label(if item.restrict {
                                        setting(&row.id, ru).1
                                    } else {
                                        tr(ru, "Будет удалено значение WinDiag. Действие снова определяют Windows и другие политики.",
                                               "The WinDiag value will be removed. Windows and other policies determine behavior again.")
                                    });
                                    ui.label(restart_label(ru, state.reboot_required));
                                    egui::CollapsingHeader::new(tr(ru, "Механизм", "Mechanism"))
                                        .id_salt(("privacy-plan-mechanism", &item.id))
                                        .show(ui, |ui| {
                                        ui.label(&row.mechanism);
                                        ui.label(if item.restrict {
                                            tr(ru, "WinDiag сохранит исходное состояние перед записью.", "WinDiag will save the original state before writing.")
                                        } else {
                                            tr(ru, "Удаление только после проверки сохранённой записи и текущего значения.",
                                                   "Removal requires verification of the saved receipt and current value.")
                                        });
                                    });
                                }
                            }
                            Decision::Restart => {
                                ui.heading(tr(ru, "Перезагрузка Windows", "Restart Windows"));
                                ui.label(tr(ru, "Сохраните документы перед перезагрузкой Windows.",
                                    "Save open documents before restarting Windows."));
                            }
                        }
                        return;
                    }
                    if state.management != "LOCAL" && !state.management.is_empty() {
                        ui.strong(caption(&state.management, ru));
                    }
                    if state.mdm == "REGISTERED" && state.management != "MDM" {
                        ui.label(caption("MDM", ru));
                    }
                    for row in &state.rows {
                        let (name, effect) = setting(&row.id, ru);
                        let actual = row.state == "RESTRICTED";
                        let desired = self.input.entry(row.id.clone()).or_insert(actual);
                        ui.separator();
                        egui::CollapsingHeader::new(RichText::new(name).strong().size(16.))
                            .id_salt(("privacy-policy", &row.id))
                            .default_open(cfg!(test) && row.id == "diagnostics")
                            .show(ui, |ui| {
                                let scope = if row.scope == "USER" {
                                    tr(ru, "Пользователь", "User")
                                } else {
                                    tr(ru, "Компьютер", "Computer")
                                };
                                ui.label(effect);
                                ui.label(format!("{} · {} · {}", tr(ru, "Сейчас", "Current"), scope, caption(&row.state, ru)));
                                ui.label(format!("{} · {}", tr(ru, "Источник", "Source"),
                                    if row.origin == "WINDIAG" { tr(ru, "Подтверждённая запись WinDiag", "Verified WinDiag receipt") }
                                    else if row.origin == "UNKNOWN" || row.origin.is_empty() { tr(ru, "Происхождение не установлено", "Origin undetermined") }
                                    else { caption(&row.origin, ru) }));
                                if row.can_change {
                                    let mut requested = *desired != actual;
                                    let action = if row.owned {
                                        tr(ru, "Восстановить исходное состояние", "Restore original state")
                                    } else {
                                        tr(ru, "Применить ограничение", "Apply restriction")
                                    };
                                    if ui.add_enabled(enabled, egui::Checkbox::new(&mut requested, action)).changed() {
                                        *desired = actual != requested;
                                    }
                                    if requested {
                                        ui.label(format!("{} · {}", tr(ru, "Будет", "Proposed"), proposed(*desired, ru)));
                                    }
                                    ui.label(if row.owned {
                                        tr(ru, "Исходное состояние сохранено.", "Original state is saved.")
                                    } else {
                                        tr(ru, "После применения можно восстановить исходное состояние.", "The original state can be restored after applying.")
                                    });
                                } else {
                                    ui.label(caption(&row.reason, ru));
                                }
                                ui.label(restart_label(ru, state.reboot_required));
                                ui.collapsing(tr(ru, "Механизм и проверка", "Mechanism and verification"), |ui| {
                                    ui.label(&row.mechanism);
                                    if let Some(value) = row.dword {
                                        ui.monospace(format!("REG_DWORD = {value}"));
                                    }
                                    ui.label(tr(ru, "Запись проверяется повторным чтением. Поведение Windows проверяется отдельно.",
                                        "The write is verified by readback. Windows behavior is checked separately."));
                                });
                            });
                    }
                    for value in &state.results {
                        ui.label(format!("{} · {}", setting(&value.id, ru).0, caption(&value.result, ru)))
                            .on_hover_text(value.detail.as_deref().unwrap_or_default());
                    }
                    if let Some(verified) = state.after_boot_verified {
                        ui.label(if verified {
                            tr(ru, "После перезагрузки значения WinDiag подтверждены повторным чтением.",
                                   "WinDiag policy values were verified again after restart.")
                        } else {
                            tr(ru, "После перезагрузки часть значений отличается.", "Some policy values differ after restart.")
                        });
                    }
                });
            let mut actions = dialog::region(ui, "privacy-actions", footer);
            actions.horizontal_wrapped(|ui| {
                if self.decision.is_some() {
                    if button(ui, "privacy-confirm", tr(ru, "Подтвердить", "Confirm"), None, enabled, satin::ARCHIVE) {
                        match self.decision.take() {
                            Some(Decision::Apply(plan)) => run = Some(Some(plan)),
                            Some(Decision::Restart) => restart = true,
                            None => {}
                        }
                    }
                    if button(ui, "privacy-cancel", tr(ru, "Назад", "Back"), None, !busy, satin::TOOL) {
                        self.decision = None;
                    }
                    return;
                }
                let plan = self.plan();
                if button(ui, "privacy-apply", tr(ru, "Предпросмотр", "Preview"), Some(Icon::Check),
                          enabled && !plan.is_empty(), satin::BLUE) {
                    self.decision = Some(Decision::Apply(plan));
                }
                if button(ui, "privacy-refresh", tr(ru, "Обновить", "Refresh"), Some(Icon::Refresh), !busy, satin::TOOL) {
                    run = Some(None);
                }
                if self.snapshot.as_ref().is_some_and(|s| s.reboot_required)
                    && button(ui, "privacy-restart", tr(ru, "Перезагрузить Windows", "Restart Windows"),
                              None, enabled, satin::ARCHIVE)
                {
                    self.decision = Some(Decision::Restart);
                }
            });
        });
        if (close || shown.should_close()) && !self.busy() {
            self.open = false;
            self.decision = None;
        }
        if let Some(changes) = run
            && !cfg!(test)
        {
            self.dispatch(ctx, changes);
        }
        if restart && !cfg!(test) {
            let (tx, rx) = mpsc::channel();
            let snapshot = self.snapshot.clone().unwrap_or_default();
            let ctx = ctx.clone();
            self.rx = Some(rx);
            std::thread::spawn(move || {
                let _ = tx.send(start_restart().map(|()| snapshot));
                ctx.request_repaint();
            });
        }
    }
}

#[cfg(test)]
impl Window {
    pub fn seed_preview_qa(&mut self) {
        self.seed_qa(true);
        self.input.insert("diagnostics".into(), false);
        self.input.insert("tailored".into(), true);
        self.decision = Some(Decision::Apply(self.plan()));
    }

    pub fn seed_qa(&mut self, applied: bool) {
        self.open = true;
        let mut rows = Vec::new();
        for id in ["diagnostics", "advertising", "tailored", "tips", "feedback"] {
            let restricted = applied && matches!(id, "diagnostics" | "advertising");
            rows.push(Row {
                id: id.into(),
                scope: if id == "tailored" { "USER" } else { "MACHINE" }.into(),
                state: if restricted {
                    "RESTRICTED"
                } else {
                    "UNCONFIGURED"
                }
                .into(),
                reason: "AVAILABLE".into(),
                can_change: true,
                owned: restricted,
                origin: if restricted {
                    "WINDIAG"
                } else {
                    "UNCONFIGURED"
                }
                .into(),
                mechanism: format!("{} · REG_DWORD=1", id),
                ..Default::default()
            });
            self.input.insert(id.into(), restricted);
        }
        self.snapshot = Some(Snapshot {
            status: "READY".into(),
            rows,
            results: if applied {
                vec![ChangeResult {
                    id: "diagnostics".into(),
                    result: "APPLIED".into(),
                    detail: None,
                }]
            } else {
                vec![]
            },
            ..Default::default()
        });
    }
}

#[cfg(test)]
#[test]
fn privacy_plan_contains_only_selected_allowed_deltas() {
    let mut window = Window::default();
    window.seed_qa(true);
    assert!(window.plan().is_empty());
    window.input.insert("diagnostics".into(), false);
    let selected = window.plan();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].id, "diagnostics");
    assert!(!selected[0].restrict);
    window.input.insert("diagnostics".into(), true);
    window.input.insert("tailored".into(), true);
    assert_eq!(window.plan()[0].id, "tailored");
    window.snapshot.as_mut().unwrap().rows[2].can_change = false;
    assert!(window.plan().is_empty());
}

#[cfg(test)]
#[test]
#[ignore = "read-only Windows privacy probe"]
fn privacy_worker_runs_as_powershell_command() {
    let snapshot = worker(None).expect("collector must emit a parseable status");
    assert!(matches!(snapshot.status.as_str(), "READY" | "ERROR"));
    if snapshot.status == "READY" {
        assert_eq!(snapshot.rows.len(), 5);
    } else {
        assert!(!snapshot.error.trim().is_empty());
    }
    println!(
        "PRIVACY_READBACK={} rows={} management={} mdm={} origins={:?}",
        snapshot.status,
        snapshot.rows.len(),
        snapshot.management,
        snapshot.mdm,
        snapshot
            .rows
            .iter()
            .map(|v| (&v.id, &v.origin, &v.reason))
            .collect::<Vec<_>>()
    );
}
