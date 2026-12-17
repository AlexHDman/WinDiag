use super::*;
use egui::{Color32, TextEdit};
const BEGIN: &str = "# EXPC BEGIN | ";
const END: &str = "# EXPC END | ";
const OFF: &str = "# EXPC OFF | ";
#[derive(Default)]
pub(super) struct BlockEditor {
    pub(super) input: String,
    pub(super) show: bool,
    pub(super) hidden: BTreeSet<usize>,
    pub(super) name: String,
    description: String,
    collapsed: BTreeSet<String>,
    target: String,
    disabled: bool,
    undo: Vec<String>,
    redo: Vec<String>,
    selected: BTreeSet<usize>,
    go: Option<usize>,
    range: Option<(usize, usize)>,
    before: bool,
    pub(super) keep: usize,
    backup: Vec<PathBuf>,
    inline: Option<usize>,
    jump: Option<usize>,
}
impl BlockEditor {
    pub(super) fn remember(&mut self, old: String) {
        if self.undo.len() >= 20 {
            self.undo.remove(0);
        }
        self.undo.push(old);
        self.redo.clear();
        self.selected.clear();
        self.inline = None;
    }
}
pub(super) fn identity(path: &Path) -> io::Result<String> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let f = fs::File::open(path)?;
        let mut id = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut id) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if id.nNumberOfLinks != 1 {
            return Err(io::Error::other("Multiple hosts links"));
        }
        Ok(format!(
            "{}:{}:{}",
            id.dwVolumeSerialNumber, id.nFileIndexHigh, id.nFileIndexLow
        ))
    }
    #[cfg(not(windows))]
    {
        Ok(path.display().to_string())
    }
}
#[derive(Clone, Debug)]
struct Section {
    start: usize,
    end: usize,
    name: String,
    id: String,
}
fn sections(text: &str) -> Result<Vec<Section>, String> {
    let mut result = Vec::new();
    let mut opened: Option<Section> = None;
    let mut ids = BTreeSet::new();
    for (i, line) in text.lines().enumerate() {
        if let Some(name) = line.strip_prefix(BEGIN) {
            if opened.is_some() || name.trim().is_empty() {
                return Err("Invalid EXPC BEGIN".into());
            }
            opened = Some(Section {
                start: i,
                end: i,
                name: name.to_string(),
                id: name.to_string(),
            });
        } else if let Some(name) = line.strip_prefix(END) {
            let mut section = opened.take().ok_or("Unexpected EXPC END")?;
            if section.name != name || !ids.insert(section.id.clone()) {
                return Err("Ambiguous EXPC section".into());
            }
            section.end = i;
            result.push(section);
        } else if let Some(id) = line.strip_prefix("# EXPC ID | ")
            && let Some(s) = &mut opened
            && i == s.start + 1
        {
            s.id = id.into();
        }
    }
    if opened.is_some() {
        return Err("Missing EXPC END".into());
    }
    Ok(result)
}
fn eol(s: &str) -> &str {
    if s.contains("\r\n") || !s.contains('\n') {
        "\r\n"
    } else {
        "\n"
    }
}
fn toggle(line: &str, off: bool) -> String {
    if off && mapping(line).is_some_and(|m| m.0) {
        format!("{OFF}{line}")
    } else if !off {
        line.strip_prefix(OFF).unwrap_or(line).to_owned()
    } else {
        line.to_owned()
    }
}
fn import_lines(input: &str, disabled: bool, end: &str) -> Result<Vec<String>, String> {
    if input.len() > LIMIT as usize || input.contains('\0') {
        return Err("Invalid input size".into());
    }
    input
        .lines()
        .map(|l| {
            if l.starts_with("# EXPC ")
                || (!l.trim().is_empty()
                    && !l.trim_start().starts_with('#')
                    && mapping(l).is_none())
            {
                return Err("Invalid mapping or reserved EXPC marker".into());
            }
            Ok(format!(
                "{}{end}",
                if disabled { toggle(l, true) } else { l.into() }
            ))
        })
        .collect()
}
#[derive(Clone, Copy, PartialEq)]
enum Change {
    Create,
    Append,
    Replace,
    Rename,
    Up,
    Down,
    Disable,
    Enable,
    Remove,
}
fn change(text: &str, ed: &BlockEditor, action: Change) -> Result<(String, usize, usize), String> {
    let list = sections(text)?;
    let mut lines = text
        .split_inclusive('\n')
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let end = eol(text);
    let name = ed.name.trim();
    if matches!(action, Change::Create | Change::Rename)
        && (name.is_empty()
            || name.contains(['\r', '\n', '\0'])
            || list.iter().any(|s| s.name.eq_ignore_ascii_case(name)))
    {
        return Err("Invalid or duplicate section name".into());
    }
    let target = list.iter().position(|s| s.id == ed.target);
    let (start, n) = if action == Change::Create {
        let mut body = vec![
            format!("{BEGIN}{name}{end}"),
            format!("# EXPC ID | {}{end}", crate::repair::operation_id()),
            format!(
                "# Description: {}{end}",
                ed.description.replace(['\n', '\r'], " ")
            ),
            format!("# Created: {}{end}", crate::repair::timestamp()),
        ];
        body.extend(import_lines(&ed.input, ed.disabled, end)?);
        body.push(format!("{END}{name}{end}"));
        let at = if ed.before {
            target.map_or(0, |i| list[i].start)
        } else {
            target.map_or(lines.len(), |i| list[i].end + 1)
        };
        if at > 0 && !lines[at - 1].ends_with('\n') {
            lines[at - 1].push_str(end);
        }
        let n = body.len();
        lines.splice(at..at, body);
        (at, n)
    } else {
        let i = target.ok_or("Select section")?;
        let s = &list[i];
        let a = s.start;
        let b = s.end;
        match action {
            Change::Remove => {
                lines.drain(a..=b);
                (a, 0)
            }
            Change::Disable | Change::Enable => {
                for l in &mut lines[a + 1..b] {
                    *l = toggle(l, action == Change::Disable);
                }
                (a, b - a + 1)
            }
            Change::Rename => {
                lines[a] =
                    lines[a].replacen(&format!("{BEGIN}{}", s.name), &format!("{BEGIN}{name}"), 1);
                lines[b] =
                    lines[b].replacen(&format!("{END}{}", s.name), &format!("{END}{name}"), 1);
                if !lines[a + 1].starts_with("# EXPC ID | ") {
                    lines.insert(a + 1, format!("# EXPC ID | {}{end}", s.id));
                }
                (a, b - a + 1)
            }
            Change::Up | Change::Down => {
                let next = if action == Change::Up {
                    i.checked_sub(1)
                } else {
                    Some(i + 1)
                }
                .and_then(|p| list.get(p))
                .ok_or("Section boundary")?;
                let mut block: Vec<_> = lines.drain(a..=b).collect();
                if !block.last().unwrap().ends_with('\n') {
                    block.last_mut().unwrap().push_str(end);
                }
                let at = if next.start < a {
                    next.start
                } else {
                    next.end + 1 - block.len()
                };
                if at > 0 && !lines[at - 1].ends_with('\n') {
                    lines[at - 1].push_str(end);
                }
                lines.splice(at..at, block);
                (at, b - a + 1)
            }
            Change::Append | Change::Replace => {
                let body = import_lines(&ed.input, ed.disabled, end)?;
                let n = body.len();
                if n == 0 {
                    return Err("Empty import".into());
                }
                let mut at = b;
                if action == Change::Replace {
                    at = a + 1;
                    while at < b
                        && ["# EXPC ID | ", "# Description: ", "# Created: "]
                            .iter()
                            .any(|prefix| lines[at].starts_with(*prefix))
                    {
                        at += 1;
                    }
                }
                lines.splice(at..b, body);
                (at, n)
            }
            Change::Create => unreachable!(),
        }
    };
    let out = lines.concat();
    sections(&out)?;
    if out.len() > LIMIT as usize {
        return Err("Hosts size limit".into());
    }
    Ok((out, start, n))
}
// The picker can remain open while another process changes a backup.
pub(super) fn read_verified_copy(file: &Path) -> io::Result<Vec<u8>> {
    let checksum = file.with_extension("bak.sha256");
    for p in [file, checksum.as_path()] {
        if !p.symlink_metadata()?.is_file() {
            return Err(io::Error::other("Not a regular backup"));
        }
    }
    let bytes = fs::File::open(file).and_then(bounded)?;
    let expected = fs::File::open(checksum).and_then(bounded)?;
    if crate::content_hash::sha256(&bytes[..])?.as_bytes() != expected.as_slice() {
        return Err(io::Error::other("SHA256 mismatch"));
    }
    decode(&bytes)?;
    Ok(bytes)
}
pub(super) fn verified_backups(path: &Path) -> Vec<PathBuf> {
    let Some(dir) = path.parent() else {
        return vec![];
    };
    let mut files = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_type().is_ok_and(|t| t.is_file())
                && e.file_name()
                    .to_str()
                    .is_some_and(|s| s.starts_with("hosts.windiag-") && s.ends_with(".bak"))
        })
        .map(|e| e.path())
        .filter(|p| read_verified_copy(p).is_ok())
        .collect::<Vec<_>>();
    files.sort_by_key(|p| std::cmp::Reverse(fs::metadata(p).and_then(|m| m.modified()).ok()));
    files
}
impl Editor {
    pub(super) fn section_tools(&mut self, ui: &mut Ui, ru: bool, root: &Path) {
        let t = |a, b| tr(ru, a, b);
        let mut cmd = None;
        let ed = &mut self.editing;
        let list = sections(&self.draft).unwrap_or_else(|e| {
            ui.colored_label(Color32::LIGHT_RED, e);
            vec![]
        });
        ed.hidden.clear();
        for s in &list {
            if ed.collapsed.contains(&s.id) {
                ed.hidden.extend(s.start + 1..=s.end);
            }
        }
        if ed.keep == 0 {
            ed.keep = 20;
        }
        ui.horizontal_wrapped(|ui| {
            if ui.button(t("Вставить", "Paste")).clicked() {
                ed.show = true;
                let id = egui::Id::new("hosts-import");
                ui.memory_mut(|m| m.request_focus(id));
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
            }
            if ui.button(t("Добавить секцию", "Add section")).clicked() {
                ed.show = true;
            }
            if ui.button(t("Проверить", "Validate")).clicked() {
                self.state = match sections(&self.draft) {
                    Ok(v) => format!(
                        "{} · {} · {} {}",
                        t("Секции", "Sections"),
                        v.len(),
                        t("Не распознано", "Unrecognized"),
                        invalid(&self.draft)
                    ),
                    Err(e) => e,
                };
            }
            if ui
                .add_enabled(
                    !ed.undo.is_empty(),
                    egui::Button::new(t("Отменить", "Undo")),
                )
                .clicked()
            {
                ed.redo
                    .push(std::mem::replace(&mut self.draft, ed.undo.pop().unwrap()));
                self.preview = None;
                self.row = None;
                ed.selected.clear();
                ed.range = None;
            }
            if ui
                .add_enabled(
                    !ed.redo.is_empty(),
                    egui::Button::new(t("Повторить", "Redo")),
                )
                .clicked()
            {
                ed.undo
                    .push(std::mem::replace(&mut self.draft, ed.redo.pop().unwrap()));
                self.preview = None;
                self.row = None;
                ed.selected.clear();
                ed.range = None;
            }
            if ui.button(t("Восстановить", "Restore")).clicked()
                && let Some(p) = &self.path
            {
                ed.backup = verified_backups(p);
                if ed.backup.is_empty() {
                    self.state = t("Нет проверенных копий", "No verified backups").into();
                }
            }
            ui.add(
                egui::DragValue::new(&mut ed.keep)
                    .range(1..=100)
                    .prefix(t("Копий ", "Backups ")),
            );
            #[cfg(windows)]
            if ui
                .button("DNS")
                .on_hover_text(t("Очистить кэш DNS", "Flush DNS cache"))
                .clicked()
            {
                #[link(name = "dnsapi")]
                unsafe extern "system" {
                    fn DnsFlushResolverCache() -> i32;
                }
                let ok = unsafe { DnsFlushResolverCache() } != 0;
                self.state = format!("DNS · {}", if ok { "OK" } else { "FAILED" });
                self.journal = Some(format!("{} · {}", crate::repair::timestamp(), self.state));
            }
        });
        for file in &ed.backup {
            if ui
                .button(
                    file.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .as_ref(),
                )
                .clicked()
            {
                self.preview = None;
                match read_verified_copy(file) {
                    Ok(data) => self.preview = Some((data, true)),
                    Err(e) => {
                        self.state = format!(
                            "{} · {e}",
                            t("Копия не прошла проверку", "Backup verification failed")
                        )
                    }
                }
            }
        }
        ui.horizontal_wrapped(|ui| {
            for s in &list {
                if ui.selectable_label(ed.target == s.id, &s.name).clicked() {
                    ed.target = s.id.clone();
                    ed.go = Some(s.start);
                    ed.show = true;
                }
            }
            if ui.button(t("Без цели", "No target")).clicked() {
                ed.target.clear();
            }
        });
        if !ed.show {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            ui.add(
                TextEdit::singleline(&mut ed.name)
                    .hint_text(t("Название", "Name"))
                    .desired_width(185.),
            );
            ui.add(
                TextEdit::singleline(&mut ed.description)
                    .hint_text(t("Описание", "Description"))
                    .desired_width(220.),
            );
            ui.checkbox(&mut ed.disabled, t("Отключить", "Disabled"));
            ui.checkbox(&mut ed.before, t("Перед целью", "Before target"));
        });
        ScrollArea::vertical()
            .id_salt("import-draft")
            .max_height(100.)
            .show(ui, |ui| {
                ui.add(
                    TextEdit::multiline(&mut ed.input)
                        .id(egui::Id::new("hosts-import"))
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .char_limit(LIMIT as usize),
                )
            });
        let a = stats(&self.draft);
        let b = stats(&format!("{}\n{}", self.draft, ed.input));
        let c = stats(&ed.input);
        ui.label(format!(
            "{} {} · {} {} · {} {} · {} {} · {} {}",
            t("Новых", "New"),
            c.active
                .saturating_sub(b.duplicates.saturating_sub(a.duplicates)),
            t("Было", "Existing"),
            a.active,
            t("Дубли", "Duplicates"),
            b.duplicates.saturating_sub(a.duplicates),
            t("Несколько IP", "Multiple IPs"),
            b.multiple.saturating_sub(a.multiple),
            t("Ошибки", "Invalid"),
            invalid(&ed.input)
        ));
        ui.horizontal_wrapped(|ui| {
            if ui.button(t("Создать", "Create")).clicked() {
                cmd = Some(Change::Create);
            }
            if let Some(s) = list.iter().find(|s| s.id == ed.target) {
                for (label, op) in [
                    (t("Дополнить", "Append"), Change::Append),
                    (t("Заменить", "Replace"), Change::Replace),
                    (t("Переименовать", "Rename"), Change::Rename),
                    (t("Вверх", "Move up"), Change::Up),
                    (t("Вниз", "Move down"), Change::Down),
                    (t("Отключить", "Disable"), Change::Disable),
                    (t("Включить", "Enable"), Change::Enable),
                    (t("Удалить", "Remove"), Change::Remove),
                ] {
                    if ui.button(label).clicked() {
                        cmd = Some(op);
                    }
                }
                if ui.button("±").clicked() && !ed.collapsed.remove(&s.id) {
                    ed.collapsed.insert(s.id.clone());
                }
                if ui.button("TXT").clicked()
                    && let crate::win_dialog::SavePick::Path(path) = crate::win_dialog::save_as(
                        root,
                        "section.txt",
                        t("Сохранить секцию", "Save section"),
                    )
                {
                    let chunk = self
                        .draft
                        .split_inclusive('\n')
                        .skip(s.start)
                        .take(s.end - s.start + 1)
                        .collect::<String>();
                    if let Err(e) = write_new(&path, chunk.as_bytes()) {
                        self.state = e.to_string();
                    }
                }
            }
            if ui.button(t("Свернуть", "Collapse")).clicked() {
                ed.show = false;
            }
        });
        if let Some(op) = cmd {
            match change(&self.draft, ed, op) {
                Ok((out, start, n)) => {
                    ed.remember(std::mem::replace(&mut self.draft, out));
                    ed.range = Some((start, n));
                    ed.go = Some(start);
                    ed.collapsed.clear();
                    ed.show = false;
                    self.preview = None;
                    self.row = None;
                    self.search.clear();
                    self.sort = false;
                    ed.input.clear();
                    ed.name.clear();
                    self.state = format!(
                        "{} {}–{} · {}",
                        t("Строки", "Lines"),
                        start + 1,
                        start + n.max(1),
                        n
                    );
                }
                Err(e) => self.state = e,
            }
        }
    }
    pub(super) fn line_table(&mut self, ui: &mut Ui, ru: bool, rows: &[(usize, String)]) {
        let old = decode(&self.original).map(|x| x.1).unwrap_or_default();
        let base = old.lines().collect::<Vec<_>>();
        let mut seen = BTreeSet::new();
        let mut addresses = BTreeMap::<String, BTreeSet<IpAddr>>::new();
        let mut dup = BTreeSet::new();
        for (i, l) in self.draft.lines().enumerate() {
            if let Some((true, ip, names)) = mapping(l) {
                for name in names {
                    let k = name.trim_end_matches('.').to_lowercase();
                    if !seen.insert((k.clone(), ip)) {
                        dup.insert(i);
                    }
                    addresses.entry(k).or_default().insert(ip);
                }
            }
        }
        let changed = rows
            .iter()
            .filter(|(i, l)| base.get(*i).copied() != Some(l.as_str()))
            .map(|x| x.0)
            .collect::<Vec<_>>();
        let mut multi = None;
        let mut edit = None;
        ui.horizontal_wrapped(|ui| {
            for (label, next) in [
                (tr(ru, "Предыдущее изменение", "Previous change"), false),
                (tr(ru, "Следующее изменение", "Next change"), true),
            ] {
                if ui
                    .add_enabled(!changed.is_empty(), egui::Button::new(label))
                    .clicked()
                {
                    let i = self.editing.jump.unwrap_or(usize::MAX);
                    let k = if next {
                        changed.iter().find(|&&j| j > i).unwrap_or(&changed[0])
                    } else {
                        changed
                            .iter()
                            .rev()
                            .find(|&&j| j < i)
                            .unwrap_or(changed.last().unwrap())
                    };
                    self.editing.go = Some(*k);
                    self.editing.jump = Some(*k);
                }
            }
            if !self.editing.selected.is_empty() {
                for (name, off) in [
                    (tr(ru, "Отключить", "Disable"), true),
                    (tr(ru, "Включить", "Enable"), false),
                ] {
                    if ui.button(name).clicked() {
                        multi = Some(off);
                    }
                }
            }
        });
        let mut scroll = ScrollArea::both()
            .id_salt("hosts-lines")
            .max_height(214.)
            .auto_shrink([false, false]);
        if let Some(at) = self.editing.go.take()
            && let Some(pos) = rows.iter().position(|(i, _)| *i == at)
        {
            scroll =
                scroll.vertical_scroll_offset(pos as f32 * (22. + ui.spacing().item_spacing.y));
        }
        scroll.show_rows(ui, 22., rows.len(), |ui, range| {
            for (i, l) in &rows[range] {
                let color = if l.starts_with(BEGIN) || l.starts_with(END) {
                    Color32::LIGHT_BLUE
                } else if l.trim_start().starts_with('#') || l.trim().is_empty() {
                    Color32::GRAY
                } else if mapping(l).is_none() {
                    Color32::LIGHT_RED
                } else if dup.contains(i) {
                    Color32::from_rgb(190, 135, 255)
                } else if mapping(l).is_some_and(|(_, _, names)| {
                    names.iter().any(|n| {
                        addresses
                            .get(&n.to_lowercase())
                            .is_some_and(|v| v.len() > 1)
                    })
                }) {
                    Color32::from_rgb(255, 145, 54)
                } else if self
                    .editing
                    .range
                    .is_some_and(|(a, n)| *i >= a && *i < a + n)
                    || *i >= base.len()
                {
                    Color32::LIGHT_GREEN
                } else if base.get(*i) != Some(&l.as_str()) {
                    Color32::GOLD
                } else {
                    ui.visuals().text_color()
                };
                if self.editing.inline == Some(*i) {
                    let r = ui.add(
                        TextEdit::singleline(&mut self.line)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(580.),
                    );
                    if r.lost_focus() {
                        if ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && mapping(&self.line).is_some()
                        {
                            edit = Some(*i);
                        }
                        self.editing.inline = None;
                    } else {
                        r.request_focus();
                    }
                    continue;
                }
                let text = RichText::new(format!("| {:5}  {}", i + 1, l))
                    .monospace()
                    .color(color)
                    .background_color(color.gamma_multiply(0.09));
                let r = ui.add(
                    egui::Button::selectable(
                        self.editing.selected.contains(i) || self.row == Some(*i),
                        text,
                    )
                    .wrap_mode(egui::TextWrapMode::Extend),
                );
                if r.clicked() {
                    if !ui.input(|i| i.modifiers.ctrl) {
                        self.editing.selected.clear();
                    }
                    if !self.editing.selected.insert(*i) {
                        self.editing.selected.remove(i);
                    }
                    self.row = Some(*i);
                    self.line.clone_from(l);
                }
                if r.double_clicked() {
                    self.editing.inline = Some(*i);
                }
                r.context_menu(|ui| {
                    if ui.button(tr(ru, "Копировать", "Copy")).clicked() {
                        ui.ctx().copy_text(l.clone());
                        ui.close();
                    }
                });
            }
        });
        if let Some(off) = multi {
            self.draft = self
                .draft
                .split_inclusive('\n')
                .enumerate()
                .map(|(i, l)| {
                    if self.editing.selected.contains(&i) {
                        toggle(l, off)
                    } else {
                        l.into()
                    }
                })
                .collect();
        }
        if let Some(i) = edit {
            self.with_line(i, Some(&self.line.clone()));
        }
    }
}
fn invalid(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            !l.trim().is_empty() && !l.trim_start().starts_with('#') && mapping(l).is_none()
        })
        .count()
}
#[cfg(test)]
impl Editor {
    pub(crate) fn seed_sample(&mut self, scene: &str) {
        *self = Self::default();
        self.open = true;
        self.encoding = Some(Encoding::Utf8);
        self.state = "FIXTURE".into();
        self.draft="# Local test\r\n127.0.0.1 localhost alias\r\n::1 localhost\r\n127.0.0.1 alias\r\nbad entry\r\n".to_owned();
        self.original = self.draft.as_bytes().to_vec();
        self.editing.name = "Local Services".into();
        self.editing.input =
            "192.0.2.1 server.example\n192.0.2.2 storage.example\n# prior comment".into();
        self.editing.show = scene.ends_with("preview");
        if scene.ends_with("inserted") {
            let (value, start, n) = change(&self.draft, &self.editing, Change::Create).unwrap();
            self.draft = value;
            self.editing.range = Some((start, n));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sections_roundtrip_bulk_and_unmanaged() {
        for n in [1, 100, 1000, 10000] {
            let mut ed = BlockEditor {
                name: "Test".into(),
                input: "127.0.0.1 server.local alias\n".repeat(n) + "# 127.0.0.2 prior\n",
                ..Default::default()
            };
            let base = "# local\r\nbad\n";
            let (s, _, _) = change(base, &ed, Change::Create).unwrap();
            ed.target = sections(&s).unwrap()[0].id.clone();
            ed.name = "Renamed".into();
            let (r, _, _) = change(&s, &ed, Change::Rename).unwrap();
            assert_eq!(sections(&r).unwrap()[0].id, ed.target);
            let (d, _, _) = change(&r, &ed, Change::Disable).unwrap();
            assert_eq!(d.matches(OFF).count(), n);
            assert_eq!(change(&d, &ed, Change::Enable).unwrap().0, r);
            assert_eq!(change(&r, &ed, Change::Remove).unwrap().0, base);
        }
    }
    #[test]
    fn append_replace_and_move_keep_other_lines_and_ids() {
        let mut ed = BlockEditor {
            name: "A".into(),
            input: "::1 a.test".into(),
            ..Default::default()
        };
        let base = "# unmanaged\nmalformed\r\n";
        let (one, _, _) = change(base, &ed, Change::Create).unwrap();
        ed.name = "B".into();
        ed.input = "192.0.2.10 b.test".into();
        let (two, _, _) = change(&one, &ed, Change::Create).unwrap();
        ed.target = sections(&two).unwrap()[1].id.clone();
        let (up, _, _) = change(&two, &ed, Change::Up).unwrap();
        assert_eq!(change(&up, &ed, Change::Down).unwrap().0, two);
        ed.input = "::1 c.test".into();
        let (added, _, _) = change(&up, &ed, Change::Append).unwrap();
        assert!(added.contains("b.test") && added.contains("c.test"));
        let (replaced, _, _) = change(&added, &ed, Change::Replace).unwrap();
        assert_eq!(sections(&replaced).unwrap()[0].id, ed.target);
        assert!(
            !replaced.contains("b.test")
                && replaced.starts_with(base)
                && replaced.contains("a.test")
        );
        assert_eq!(change(&replaced, &ed, Change::Remove).unwrap().0, one);
    }
}
