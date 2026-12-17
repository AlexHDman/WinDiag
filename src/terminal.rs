//! Command editor is independent of the read-only transcript and PSReadLine.
use egui::{Key, Modifiers, RichText};
use std::{
    io::{BufRead, BufReader, Write},
    os::windows::process::CommandExt,
    path::PathBuf,
    sync::mpsc,
    time::Duration,
};
const LIMIT: usize = 4 * 1024 * 1024;
#[derive(Default)]
struct Replies {
    last: Option<String>,
    pending: Option<String>,
    truncated: bool,
}
fn bounded(dst: &mut String, s: &str) -> bool {
    dst.push_str(s);
    if dst.len() <= LIMIT {
        return false;
    }
    let cut = dst.ceil_char_boundary(dst.len() - LIMIT);
    dst.drain(..cut);
    true
}
fn plain(s: &str) -> String {
    static ANSI: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    ANSI.get_or_init(||regex::Regex::new(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|(?:\x1b\[|\x{009b})[0-?]*[ -/]*[@-~]|\x1b[@-_]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x{200b}\x{feff}]").unwrap())
 .replace_all(&s.replace("\r\n","\n").replace('\r',"\n"),"").into_owned()
}
fn layout_file() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    Some(
        PathBuf::from(std::env::var_os("LOCALAPPDATA")?)
            .join("EXPC")
            .join("WinStateDiag")
            .join("PowerShell-Geometry.json"),
    )
}
fn load_layout() -> Option<[f32; 4]> {
    let p = layout_file()?;
    if std::fs::metadata(&p).ok()?.len() > 256 {
        return None;
    }
    let a: [f32; 4] = serde_json::from_slice(&std::fs::read(p).ok()?).ok()?;
    a.iter()
        .all(|x| x.is_finite() && *x >= 0.0 && *x < 32768.0)
        .then_some(a)
}
fn window_size(area: egui::Vec2) -> egui::Vec2 {
    let height = (area.y - 64.).max(100.);
    egui::vec2(
        (height * 1.47).max(820.).min((area.x - 40.).max(100.)),
        height,
    )
}
pub(super) struct Terminal {
    send: mpsc::Sender<String>,
    recv: mpsc::Receiver<String>,
    cancel: PathBuf,
    output: String,
    transcript: Replies,
    toast: Option<(String, std::time::Instant)>,
    maximized: bool,
    layout: Option<[f32; 4]>,
    save_layout: bool,
    input: String,
    prompt: String,
    history: Vec<String>,
    cursor: usize,
    draft: String,
    busy: bool,
    dead: bool,
    focus: bool,
}
impl Terminal {
    #[cfg(test)]
    pub(super) fn fixture() -> (Self, mpsc::Sender<String>, mpsc::Receiver<String>) {
        let (send, commands) = mpsc::channel();
        let (events, recv) = mpsc::channel();
        (
            Self {
                send,
                recv,
                cancel: std::env::temp_dir().join(crate::repair::operation_id()),
                output: "".into(),
                input: String::new(),
                prompt: r"PowerShell 7 · C:\Windows\System32>".into(),
                history: vec![],
                cursor: 0,
                draft: String::new(),
                busy: false,
                dead: false,
                focus: true,
                transcript: Replies::default(),
                toast: None,
                maximized: false,
                layout: load_layout(),
                save_layout: false,
            },
            events,
            commands,
        )
    }

    #[cfg(test)]
    pub(super) fn sample(&mut self) {
        self.output = format!(
            "{} 1..3 | ForEach-Object {{ 'Строка ' + $_ }}\nСтрока 1\nСтрока 2\nСтрока 3",
            self.prompt
        );
        self.input = "Get-Date".into();
    }
    pub(super) fn open(path: PathBuf, ctx: egui::Context) -> Result<Self, String> {
        let cancel =
            std::env::temp_dir().join(format!("wd-{}.cancel", crate::repair::operation_id()));
        let mut cmd = std::process::Command::new(path);
        cmd.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
        ])
        .arg(crate::ps_exec::encoded_command(include_str!(
            "../scripts/InteractiveSession.ps1"
        )))
        .env("WSD_CONSOLE_CANCEL", &cancel)
        .current_dir(
            std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .ok_or("Windows")?
                .join("System32"),
        )
        .creation_flags(0x08000000)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
        let (send, commands) = mpsc::channel::<String>();
        let (events, recv) = mpsc::sync_channel(512);
        let marker = cancel.clone();
        std::thread::spawn(move || {
            let Ok(mut process) = crate::engine::ProcessGuard::spawn(cmd) else {
                return;
            };
            let child = process.child_mut();
            let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
                return;
            };
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if events.send(line).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
            });
            loop {
                match commands.recv_timeout(Duration::from_millis(100)) {
                    Ok(s) => {
                        if writeln!(stdin, "{s}").is_err() {
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    _ => {
                        if !matches!(child.try_wait(), Ok(None)) {
                            break;
                        }
                    }
                }
            }
            drop(stdin);
            for _ in 0..40 {
                if !matches!(child.try_wait(), Ok(None)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            drop(process);
            if marker.is_file() {
                let _ = std::fs::remove_file(marker);
            }
        });
        Ok(Self {
            send,
            recv,
            cancel,
            output: String::new(),
            input: String::new(),
            prompt: String::new(),
            history: vec![],
            cursor: 0,
            draft: String::new(),
            busy: true,
            dead: false,
            focus: true,
            transcript: Replies::default(),
            toast: None,
            maximized: false,
            layout: load_layout(),
            save_layout: false,
        })
    }
    fn append(&mut self, s: &str) {
        self.transcript.truncated |= bounded(&mut self.output, &format!("{}\n", plain(s)));
    }
    fn clear(&mut self) {
        self.output.clear();
        self.transcript = Replies::default();
        self.focus = true;
    }
    fn copy(&mut self, last: bool, ru: bool, write: impl FnOnce(&str) -> bool) {
        let tr = |r, e| if ru { r } else { e };
        let text = if last {
            self.transcript.last.as_deref().unwrap_or_default()
        } else {
            &self.output
        };
        let note = if last
            && self
                .transcript
                .last
                .as_ref()
                .is_some_and(|s| s.trim().is_empty())
        {
            tr("Команда не вернула данных", "Command returned no data")
        } else if text.trim().is_empty() {
            tr("Нет данных для копирования", "Nothing to copy")
        } else if !write(&text.replace('\n', "\r\n")) {
            tr("Буфер обмена недоступен", "Clipboard unavailable")
        } else if last {
            tr("Скопирован последний ответ", "Last response copied")
        } else {
            tr("Скопировано", "Copied")
        };
        self.toast = Some((note.into(), std::time::Instant::now()));
        self.focus = true;
    }
    fn toolbar(&mut self, ui: &mut egui::Ui, ru: bool) {
        use crate::ui::satin::{self as s, Icon};
        let tr = |a, b| if ru { a } else { b };
        for (i, (name, tip, icon, width)) in [
            (
                tr("Всё", "All"),
                tr(
                    "Скопировать весь диалог после последней очистки.",
                    "Copy the complete conversation since the last clear.",
                ),
                Icon::Copy,
                90.,
            ),
            (
                tr("Последний", "Last"),
                tr(
                    "Скопировать только результат последней выполненной команды.",
                    "Copy only the output of the last completed command.",
                ),
                Icon::Copy,
                146.,
            ),
            (
                tr("Очистить", "Clear"),
                tr(
                    "Очистить экран и историю вывода текущей консоли.",
                    "Clear the current console display and output history.",
                ),
                Icon::Broom,
                132.,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 32.), egui::Sense::hover());
            if s::button(
                ui,
                rect,
                ui.id().with(("terminal-actions", i)),
                name,
                Some(icon),
                i != 2 || !self.busy,
                s::TOOL,
                15.,
            )
            .on_hover_text(tip)
            .clicked()
            {
                if i == 2 {
                    self.clear()
                } else {
                    self.copy(i == 1, ru, |text| {
                        clipboard_win::set_clipboard_string(text).is_ok()
                    })
                }
            }
        }
        if ui
            .button(if self.maximized {
                tr("Восстановить", "Restore")
            } else {
                tr("Развернуть", "Maximize")
            })
            .clicked()
        {
            self.maximized = !self.maximized;
            self.focus = true;
        }
        if let Some((note, t)) = &self.toast
            && t.elapsed() < Duration::from_secs(3)
        {
            ui.colored_label(s::CYAN, note);
            ui.ctx().request_repaint_after(Duration::from_millis(300));
        }
    }
    fn poll(&mut self) {
        for _ in 0..512 {
            let line = match self.recv.try_recv() {
                Ok(x) => x,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(_) => {
                    self.dead = true;
                    self.busy = false;
                    break;
                }
            };
            if let Some((kind, raw)) = line.strip_prefix("WDPS:").and_then(|l| l.split_once(':'))
                && let Ok(s) = serde_json::from_str::<String>(raw)
            {
                match kind {
                    "ready" => {
                        if let Some(mut response) = self.transcript.pending.take() {
                            if response.ends_with('\n') {
                                response.pop();
                            }
                            self.transcript.last = Some(response);
                        }
                        self.prompt = plain(&s);
                        self.busy = false;
                        self.focus = true;
                    }
                    "edit" => self.input = s,
                    "out" => {
                        if let Some(response) = &mut self.transcript.pending {
                            self.transcript.truncated |=
                                bounded(response, &format!("{}\n", plain(&s)));
                        }
                        self.append(&s);
                    }
                    _ => self.append(&s),
                }
            } else {
                self.append(&line)
            }
        }
    }
    fn submit(&mut self, complete: bool, width: usize) {
        if self.busy || self.dead || self.input.trim().is_empty() {
            return;
        }
        if self.cancel.exists() && std::fs::remove_file(&self.cancel).is_err() {
            return;
        }
        if !complete
            && matches!(
                self.input.trim().to_ascii_lowercase().as_str(),
                "cls" | "clear-host" | "clear"
            )
        {
            self.clear();
            if self.history.len() >= 128 {
                self.history.remove(0);
            }
            self.history.push(std::mem::take(&mut self.input));
            self.cursor = self.history.len();
            self.draft.clear();
            return;
        }
        let line =
            serde_json::json!({"text":self.input,"width":width.clamp(40,300),"complete":complete});
        if self.send.send(line.to_string()).is_err() {
            self.dead = true;
            return;
        }
        self.busy = true;
        if !complete {
            self.transcript.pending = Some(String::new());
            self.append(&format!("{} {}", self.prompt, self.input));
            if self.history.len() >= 128 {
                self.history.remove(0);
            }
            self.history.push(std::mem::take(&mut self.input));
            self.cursor = self.history.len();
            self.draft.clear();
        }
    }
    fn move_history(&mut self, up: bool) {
        if self.cursor == self.history.len() {
            self.draft.clone_from(&self.input);
        }
        self.cursor = if up {
            self.cursor.saturating_sub(1)
        } else {
            (self.cursor + 1).min(self.history.len())
        };
        self.input
            .clone_from(self.history.get(self.cursor).unwrap_or(&self.draft));
    }
    pub(super) fn show(&mut self, ctx: &egui::Context, ru: bool) -> bool {
        self.poll();
        if self.busy {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
        let tr = |a, b| if ru { a } else { b };
        let mut open = true;
        let id = egui::Id::new("wd-command-editor");
        let mut close = false;
        let area = ctx.content_rect();
        let avail = (area.size() - egui::vec2(20., 54.)).max(egui::vec2(100., 100.));
        let size = window_size(area.size()).min(avail);
        let mut pos = area.center() - size * 0.5 - egui::vec2(0., 20.);
        let mut initial = size;
        if let Some([x, y, w, h]) = self.layout
            && x + w <= area.width()
            && y + h <= area.height()
            && w >= 480.
            && h >= 350.
        {
            pos = area.min + egui::vec2(x, y);
            initial = egui::vec2(w, h).min(avail);
        }
        let was_maximized = self.maximized;
        let win = egui::Window::new("PowerShell")
            .id(id.with(("terminal-148", self.maximized)))
            .constrain_to(area)
            .default_size(initial)
            .default_pos(pos)
            .max_size(avail)
            .open(&mut open)
            .collapsible(false);
        let win = if self.maximized {
            win.fixed_pos(area.min + egui::vec2(3., 3.))
                .fixed_size(avail)
        } else {
            win
        };
        let window = win.show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| self.toolbar(ui, ru));
            let mut focus = std::mem::take(&mut self.focus);
            let mut submit = false;
            let mut tab = false;
            let mut stop = false;
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(if self.dead {
                        tr("Сеанс закрыт", "Disconnected")
                    } else if self.busy {
                        tr("Выполнение…", "Running…")
                    } else {
                        tr("Готово", "Ready")
                    })
                    .color(crate::ui::satin::CYAN),
                );
                if self.busy {
                    ui.weak(tr(
                        "Последний — предыдущая завершённая команда",
                        "Last uses the previous completed command",
                    ));
                }
                if self.transcript.truncated {
                    ui.weak(tr("Сохранён конец вывода · 4 МиБ", "Retained tail · 4 MiB"));
                }
                if ui
                    .add_enabled(self.busy, egui::Button::new(tr("Стоп", "Stop")))
                    .clicked()
                {
                    stop = true;
                }
                if ui.button(tr("Закрыть", "Close")).clicked() {
                    close = true
                }
            });
            ui.separator();
            let h = ui.available_height();
            egui::ScrollArea::both()
                .id_salt("transcript")
                .max_height((h - 133.).max(44.))
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&self.output).monospace().size(15.))
                            .selectable(true)
                            .extend(),
                    );
                });
            ui.label(
                RichText::new(&self.prompt)
                    .monospace()
                    .color(crate::ui::satin::CYAN),
            );
            let width = ui.available_width();
            if ui.memory(|m| m.has_focus(id)) && !self.busy && !self.dead {
                let multi = self.input.contains('\n');
                ui.input_mut(|i| {
                    let pasted = i.events.iter().any(|e| matches!(e, egui::Event::Paste(_)));
                    let enter = i.consume_key(Modifiers::NONE, Key::Enter);
                    submit = enter && !pasted;
                    if !pasted {
                        tab = i.consume_key(Modifiers::NONE, Key::Tab);
                        if i.consume_key(Modifiers::CTRL, Key::L) {
                            self.clear();
                            focus = true
                        }
                        if !multi {
                            let up = i.consume_key(Modifiers::NONE, Key::ArrowUp);
                            if up || i.consume_key(Modifiers::NONE, Key::ArrowDown) {
                                self.move_history(up);
                                focus = true
                            }
                        }
                    }
                });
            }
            if self.busy
                && ui.input(|i| i.modifiers.ctrl && i.key_pressed(Key::C))
                && ctx.memory(|m| m.has_focus(id))
            {
                stop = true;
            }
            if stop {
                let _ = std::fs::write(&self.cancel, []);
            }
            ui.add_enabled_ui(!self.busy && !self.dead, |ui| {
                let mut ed = egui::TextEdit::multiline(&mut self.input)
                    .id(id)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(width)
                    .desired_rows(3)
                    .return_key(egui::KeyboardShortcut::new(Modifiers::SHIFT, Key::Enter))
                    .show(ui);
                if focus {
                    ed.response.request_focus();
                    let cursor = egui::text::CCursor::new(self.input.chars().count());
                    ed.state
                        .cursor
                        .set_char_range(Some(egui::text::CCursorRange::one(cursor)));
                    ed.state.store(ctx, id)
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.button(tr("Выполнить", "Run")).clicked() {
                        submit = true
                    }
                    ui.small(tr(
                        "Enter — выполнить · Shift+Enter — строка · ↑↓ — история · Tab · Ctrl+L",
                        "Enter — run · Shift+Enter — newline · ↑↓ — history · Tab · Ctrl+L",
                    ));
                });
            });
            if submit || tab {
                self.submit(tab, (width / 9.) as usize);
            }
            ui.min_rect().size()
        });
        if !was_maximized
            && let Some(w) = window
            && let Some(content) = w.inner
        {
            let delta = w.response.rect.min - area.min;
            let now = [delta.x.max(0.), delta.y.max(0.), content.x, content.y];
            if ctx.input(|i| i.pointer.primary_down()) && self.layout.is_none_or(|prev| prev != now)
            {
                self.save_layout = true;
            }
            self.layout = Some(now);
        }
        open && !close
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        if self.save_layout
            && let (Some(path), Some(rect)) = (layout_file(), self.layout)
            && let Ok(json) = serde_json::to_vec(&rect)
        {
            let _ = std::fs::write(path, json);
        }
        if self.busy && !self.dead {
            let _ = std::fs::write(&self.cancel, []);
        }
    }
}

#[test]
fn pasted_block_one_submission_and_history() {
    let (mut shell, events, commands) = Terminal::fixture();
    let ctx = egui::Context::default();
    crate::ui::fonts::install(&ctx);

    let draw = |term: &mut Terminal, events: Vec<egui::Event>| {
        let input = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut rendered = ctx.run_ui(input, |ui| {
            term.show(ui.ctx(), true);
        });
        rendered.textures_delta.clear();
    };
    draw(&mut shell, vec![]);
    draw(&mut shell, vec![]);
    let body = "Write-Output 'Привет'\n1..2 | ForEach-Object { $_ }";
    draw(&mut shell, vec![egui::Event::Paste(body.into())]);
    assert_eq!(shell.input, body);
    assert!(commands.try_recv().is_err());
    let enter = egui::Event::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    draw(&mut shell, vec![enter]);
    let line = commands.try_recv().unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&line).unwrap()["text"],
        body
    );
    assert!(commands.try_recv().is_err());
    events.send("WDPS:ready:\"PS>\"".into()).unwrap();
    shell.poll();
    shell.move_history(true);
    assert_eq!(shell.input, body);
    shell.move_history(false);
    assert!(shell.input.is_empty());
}

#[test]
fn transcript_boundaries_and_cleanup() {
    let (mut term, tx, rx) = Terminal::fixture();
    let send = |k: &str, s: &str| {
        tx.send(format!("WDPS:{k}:{}", serde_json::to_string(s).unwrap()))
            .unwrap()
    };
    let mut copied = String::new();
    for i in 1..=5 {
        term.input = format!("Get-Item {i}");
        term.submit(false, 100);
        rx.recv().unwrap();
        if i > 1 {
            term.copy(true, true, |t| {
                assert!(t.ends_with(&format!("строка {}", i - 1)));
                true
            });
        }
        send("out", "A   B");
        send("out", &format!("\x1b[32mстрока {i}\x1b[0m"));
        send("ready", "custom>");
        term.poll();
        term.copy(true, true, |t| {
            copied = t.into();
            true
        });
        assert_eq!(copied, format!("A   B\r\nстрока {i}"));
    }
    term.copy(false, true, |s| {
        (1..=5).all(|i| s.contains(&format!("Get-Item {i}")))
    });
    assert_eq!(term.toast.as_ref().unwrap().0, "Скопировано");
    term.input = "1 | Out-Null".into();
    term.submit(false, 80);
    rx.recv().unwrap();
    send("ready", "T>");
    term.poll();
    term.copy(true, true, |_| panic!("stale data"));
    assert!(term.toast.as_ref().unwrap().0.contains("не вернула"));
    term.input = "cls".into();
    term.submit(false, 80);
    assert!(
        term.output.is_empty()
            && term.transcript.last.is_none()
            && !term.busy
            && rx.try_recv().is_err()
    );
    assert_eq!(copied, "A   B\r\nстрока 5");
    term.move_history(true);
    assert_eq!(term.input, "cls");
    term.input = "throw 'oops'".into();
    term.submit(false, 80);
    rx.recv().unwrap();
    send("out", "oops");
    send("ready", "T>");
    send("out", "async");
    term.poll();
    assert_eq!(term.transcript.last.as_deref(), Some("oops"));
    term.copy(true, false, |_| false);
    assert_eq!(term.toast.as_ref().unwrap().0, "Clipboard unavailable");
}
#[test]
fn terminal_large_table_and_height() {
    let (mut t, tx, _rx) = Terminal::fixture();
    t.input = "1..10000".into();
    t.submit(false, 140);
    let table = "Имя   123    🚀\n".repeat(85000);
    tx.send(format!(
        "WDPS:out:{}",
        serde_json::to_string(&table).unwrap()
    ))
    .unwrap();
    tx.send("WDPS:ready:\"PS>\"".into()).unwrap();
    t.poll();
    assert_eq!(t.transcript.last.as_deref(), Some(table.as_str()));
    assert!(t.output.contains(&table));
    assert!(window_size(egui::vec2(1380., 1172.)).y > 1100.);
}

#[cfg(test)]
fn exercise_protocol_148(clipboard: bool) {
    fn wait_ready(t: &mut Terminal) {
        let started = std::time::Instant::now();
        while t.busy && started.elapsed() < Duration::from_secs(25) {
            t.poll();
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!t.busy && !t.dead, "protocol timeout");
    }
    fn execute(t: &mut Terminal, s: &str) -> String {
        t.input = s.into();
        t.submit(false, 120);
        wait_ready(t);
        t.transcript.last.clone().expect("command boundary")
    }
    fn copied(t: &mut Terminal, last: bool, clipboard: bool) -> String {
        let mut value = String::new();
        t.copy(last, true, |s| {
            value = s.into();
            !clipboard || clipboard_win::set_clipboard_string(s).is_ok()
        });
        if clipboard && !value.is_empty() {
            assert_eq!(value, clipboard_win::get_clipboard_string().unwrap())
        }
        value.replace("\r\n", "\n")
    }
    let catalog = crate::shell_ps::discover().unwrap();
    assert!(!catalog.is_empty());
    for mode in [0, 1, 2] {
        let Some(s) = crate::shell_ps::resolve_mode(&catalog, mode) else {
            eprintln!("mode {mode} unavailable");
            continue;
        };
        let mut t = Terminal::open(s.path.clone(), egui::Context::default()).unwrap();
        wait_ready(&mut t);
        let id = execute(&mut t, "$wdtest=567; Set-Location $env:SystemRoot; $PID");
        assert!(id.parse::<u32>().is_ok());
        for i in 1..=5 {
            let expected = format!("Строка {i}");
            assert_eq!(execute(&mut t, &format!("'Строка ' + {i}")), expected);
            assert_eq!(copied(&mut t, true, clipboard), expected);
        }
        let all = copied(&mut t, false, clipboard);
        assert_eq!(all, t.output);
        for i in 1..=5 {
            assert!(
                all.contains(&format!("Строка {i}")) && all.contains(&format!("'Строка ' + {i}"))
            );
        }
        let last = copied(&mut t, true, clipboard);
        t.clear();
        assert!(t.output.is_empty() && t.transcript.last.is_none());
        if clipboard {
            assert_eq!(clipboard_win::get_clipboard_string().unwrap(), last);
        }
        t.move_history(true);
        assert!(t.input.contains("+ 5"));
        assert_eq!(
            execute(
                &mut t,
                "$PID\n$wdtest\n((Get-Location).Path -eq $env:SystemRoot)"
            ),
            format!("{id}\n567\nTrue")
        );
        assert_eq!(copied(&mut t, true, clipboard), format!("{id}\n567\nTrue"));
        assert!(execute(&mut t, "Write-Error 'WD148Error'").contains("WD148Error"));
        assert!(copied(&mut t, true, clipboard).contains("WD148Error"));
        assert!(execute(&mut t, "$null").is_empty());
        assert!(copied(&mut t, true, clipboard).is_empty());
        let big = execute(&mut t, "1..1600 | ForEach-Object { 'тест № ' + $_ }");
        assert_eq!(big.lines().count(), 1600);
        assert_eq!(big, copied(&mut t, true, clipboard));
        assert!(copied(&mut t, false, clipboard).contains(&big));
        let table = execute(
            &mut t,
            "[PSCustomObject]@{Name='Проверка'; Number=148} | Format-Table",
        );
        assert_eq!(table, copied(&mut t, true, clipboard));
        assert!(table.contains("Проверка") && table.contains("  "));
        eprintln!(
            "mode {mode} {} clipboard={clipboard}, pid preserved, all/last/clear OK",
            s.label
        );
    }
}
#[cfg(all(test, feature = "development"))]
#[test]
#[ignore = "only dedicated Windows Sandbox, no clipboard forwarding"]
fn guest_148_clipboard() {
    assert!(crate::development::isolated_test_process());
    exercise_protocol_148(true);
}
#[test]
#[ignore = "explicit read-only local PowerShell child protocol test, no clipboard"]
fn native_148_shell_protocol() {
    exercise_protocol_148(false);
}
