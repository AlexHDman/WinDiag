//! Native hosts editor. A draft never changes the effective file.
use egui::{RichText, ScrollArea, Ui};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
};

const LIMIT: u64 = 512 * 1024;

fn tr<'a>(ru: bool, russian: &'a str, english: &'a str) -> &'a str {
    if ru { russian } else { english }
}

#[cfg(windows)]
fn effective_path() -> io::Result<PathBuf> {
    use windows_sys::Win32::System::Registry::*;
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let key = wide(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters");
    let name = wide("DataBasePath");
    let mut data = vec![0u16; 32768];
    let mut size = (data.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            std::ptr::null_mut(),
            data.as_mut_ptr().cast(),
            &mut size,
        )
    };
    let directory = match status {
        0 => {
            let end = data.iter().position(|ch| *ch == 0).unwrap_or(data.len());
            let value = String::from_utf16(&data[..end]).map_err(io::Error::other)?;
            PathBuf::from(value)
        }
        2 => super::windows_root()
            .ok_or_else(|| io::Error::other("Windows directory unavailable"))?
            .join(r"System32\drivers\etc"),
        other => return Err(io::Error::from_raw_os_error(other as i32)),
    };
    if !directory.is_absolute() || directory.as_os_str().to_string_lossy().contains('%') {
        return Err(io::Error::other("Invalid or unexpanded DataBasePath"));
    }
    Ok(directory.join("hosts"))
}

#[cfg(not(windows))]
fn effective_path() -> io::Result<PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows hosts unavailable",
    ))
}

fn bounded(mut file: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    (&mut file).take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::other("Hosts file exceeds 524288 B"));
    }
    Ok(bytes)
}

#[derive(Clone, Copy)]
enum Encoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
}

fn decode(bytes: &[u8]) -> io::Result<(Encoding, String)> {
    if let Some(raw) = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        return String::from_utf8(raw.to_vec())
            .map(|s| (Encoding::Utf8Bom, s))
            .map_err(io::Error::other);
    }
    let encoding = if bytes.starts_with(&[0xff, 0xfe]) {
        Encoding::Utf16Le
    } else if bytes.starts_with(&[0xfe, 0xff]) {
        Encoding::Utf16Be
    } else {
        return String::from_utf8(bytes.to_vec())
            .map(|s| (Encoding::Utf8, s))
            .map_err(io::Error::other);
    };
    let raw = &bytes[2..];
    if !raw.len().is_multiple_of(2) {
        return Err(io::Error::other("Truncated UTF-16 hosts file"));
    }
    let units: Vec<_> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|x| match encoding {
            Encoding::Utf16Le => u16::from_le_bytes([x[0], x[1]]),
            _ => u16::from_be_bytes([x[0], x[1]]),
        })
        .collect();
    String::from_utf16(&units)
        .map(|s| (encoding, s))
        .map_err(io::Error::other)
}

fn encode(text: &str, encoding: Encoding) -> Vec<u8> {
    match encoding {
        Encoding::Utf8 => text.as_bytes().to_vec(),
        Encoding::Utf8Bom => [&[0xef, 0xbb, 0xbf][..], text.as_bytes()].concat(),
        Encoding::Utf16Le | Encoding::Utf16Be => {
            let le = matches!(encoding, Encoding::Utf16Le);
            let mut bytes = if le {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for ch in text.encode_utf16() {
                bytes.extend(if le {
                    ch.to_le_bytes()
                } else {
                    ch.to_be_bytes()
                });
            }
            bytes
        }
    }
}

fn mapping(line: &str) -> Option<(bool, IpAddr, Vec<&str>)> {
    let line = line.trim_start();
    let (active, data) = line
        .strip_prefix('#')
        .map_or((true, line), |rest| (false, rest.trim_start()));
    let mut fields = data.split('#').next()?.split_whitespace();
    let ip = fields.next()?.parse().ok()?;
    let aliases: Vec<_> = fields.collect();
    if aliases.is_empty()
        || aliases
            .iter()
            .any(|name| name.chars().any(char::is_control))
    {
        return None;
    }
    Some((active, ip, aliases))
}

#[derive(Default)]
struct Stats {
    active: usize,
    commented: usize,
    duplicates: usize,
    multiple: usize,
}

fn stats(text: &str) -> Stats {
    let mut out = Stats::default();
    let mut seen = BTreeMap::<String, BTreeSet<IpAddr>>::new();
    for line in text.lines() {
        let Some((active, ip, names)) = mapping(line) else {
            continue;
        };
        for name in names {
            if active {
                out.active += 1;
                let addresses = seen
                    .entry(name.trim_end_matches('.').to_lowercase())
                    .or_default();
                if !addresses.insert(ip) {
                    out.duplicates += 1;
                }
            } else {
                out.commented += 1;
            }
        }
    }
    out.multiple = seen.values().filter(|set| set.len() > 1).count();
    out
}

pub(crate) fn evidence() -> crate::report_package::EvidenceFile {
    let data = match effective_path().and_then(fs::File::open).and_then(bounded) {
        Ok(bytes) if bytes.is_empty() => json!({"state":"EMPTY"}),
        Ok(bytes) => match decode(&bytes) {
            Ok((_, text)) => {
                let s = stats(&text);
                json!({"state":if text.is_empty() {"EMPTY"} else {"PRESENT"},
                    "active_aliases":s.active,"commented_aliases":s.commented,
                    "exact_duplicates":s.duplicates,"multi_address_names":s.multiple})
            }
            Err(_) => json!({"state":"UNSUPPORTED_ENCODING"}),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => json!({"state":"MISSING"}),
        Err(_) => json!({"state":"INACCESSIBLE"}),
    };
    crate::report_package::EvidenceFile::new("Hosts_Summary.json", data.to_string().into_bytes())
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().create_new(true).write(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(windows)]
fn replace(path: &Path, expected: &[u8], updated: &[u8]) -> io::Result<()> {
    use std::os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, ReplaceFileW,
    };
    static NEXT: AtomicU64 = AtomicU64::new(1);
    if path
        .ancestors()
        .any(|p| fs::symlink_metadata(p).map_or(true, |m| m.file_attributes() & 0x400 != 0))
    {
        return Err(io::Error::other("Reparse point is not editable"));
    }
    let lock = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(path)?;
    if bounded(&lock)? != expected {
        return Err(io::Error::other(
            "File was changed externally. Reload before saving.",
        ));
    }
    if updated == expected {
        return Ok(());
    }
    let id = format!(
        "{}.{}.{}.{}",
        crate::repair::timestamp().replace(':', "-"),
        std::process::id(),
        crate::repair::operation_id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let stage = path.with_extension(format!("windiag-{id}.tmp"));
    let backup = path.with_extension(format!("windiag-{id}.bak"));
    write_new(&stage, updated)?;
    let wide = |p: &Path| {
        p.as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>()
    };
    let replace_file = |source: &Path, original: &Path, backup: Option<&Path>| {
        let original = wide(original);
        let source = wide(source);
        let backup = backup.map(wide);
        let result = unsafe {
            ReplaceFileW(
                original.as_ptr(),
                source.as_ptr(),
                backup.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if result == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    };
    if let Err(error) = replace_file(&stage, path, Some(&backup)) {
        let _ = fs::remove_file(stage);
        return Err(error);
    }
    let original = bounded(fs::File::open(&backup)?)?;
    let now = bounded(fs::File::open(path)?)?;
    if original != expected || now != updated {
        // Only restore the captured bytes if our replacement is still on disk.
        // Persist a separate copy of the backup before any recovery move.
        if now == updated {
            let restore = backup.with_extension("restore");
            write_new(&restore, &original)?;
            replace_file(&restore, path, None)?;
        }
        return Err(io::Error::other(
            "Concurrent edit or failed verification; backup preserved.",
        ));
    }
    let hash = crate::content_hash::sha256(original.as_slice())?;
    write_new(&backup.with_extension("bak.sha256"), hash.as_bytes())?;
    Ok(())
}

#[cfg(not(windows))]
fn replace(_: &Path, _: &[u8], _: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows is required",
    ))
}

#[derive(Default)]
pub(crate) struct Editor {
    pub(crate) open: bool,
    editing: BlockEditor,
    seen_id: Option<String>,
    path: Option<PathBuf>,
    state: String,
    original: Vec<u8>,
    encoding: Option<Encoding>,
    draft: String,
    search: String,
    sort: bool,
    row: Option<usize>,
    line: String,
    preview: Option<(Vec<u8>, bool)>,
    undo: Option<(Vec<u8>, Vec<u8>)>,
    journal: Option<String>,
}

#[path = "hosts_blocks.rs"]
mod blocks;
use blocks::BlockEditor;

impl Editor {
    pub(crate) fn open_editor(&mut self) {
        if self.path.is_none()
            || self
                .encoding
                .is_none_or(|e| encode(&self.draft, e) == self.original)
        {
            self.reload();
        }
        self.open = true;
    }
    fn reload(&mut self) {
        let keep = self.editing.keep;
        self.editing = BlockEditor::default();
        self.editing.keep = keep;
        self.seen_id = None;
        self.preview = None;
        self.row = None;
        self.encoding = None;
        self.original.clear();
        self.draft.clear();
        match effective_path() {
            Ok(path) => {
                self.path = Some(path.clone());
                self.seen_id = blocks::identity(&path).ok();
                match fs::File::open(path).and_then(bounded) {
                    Ok(bytes) => match decode(&bytes) {
                        Ok((enc, text)) => {
                            self.state = if text.is_empty() { "EMPTY" } else { "PRESENT" }.into();
                            self.original = bytes;
                            self.encoding = Some(enc);
                            self.draft = text;
                        }
                        Err(err) => self.state = format!("UNSUPPORTED_ENCODING · {err}"),
                    },
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        self.state = "MISSING".into()
                    }
                    Err(error) => self.state = format!("INACCESSIBLE · {error}"),
                }
            }
            Err(error) => {
                self.path = None;
                self.state = format!("INACCESSIBLE · {error}");
            }
        }
    }

    pub(super) fn take_journal(&mut self) -> Option<String> {
        self.journal.take()
    }

    fn with_line(&mut self, index: usize, replacement: Option<&str>) {
        let mut lines: Vec<_> = self
            .draft
            .split_inclusive('\n')
            .map(str::to_owned)
            .collect();
        if let Some(line) = lines.get_mut(index) {
            if let Some(text) = replacement {
                let end = if line.ends_with("\r\n") {
                    "\r\n"
                } else if line.ends_with('\n') {
                    "\n"
                } else {
                    ""
                };
                *line = format!("{text}{end}");
            } else {
                lines.remove(index);
            }
        }
        self.draft = lines.concat();
    }

    fn add_line(&mut self) {
        let end = if self.draft.contains("\r\n") || !self.draft.contains('\n') {
            "\r\n"
        } else {
            "\n"
        };
        if !self.draft.is_empty() && !self.draft.ends_with('\n') {
            self.draft.push_str(end);
        }
        self.draft.push_str(&self.line);
        self.draft.push_str(end);
    }

    fn apply(&mut self, bytes: Vec<u8>, undo: bool) {
        let result = (|| {
            let path = self
                .path
                .as_ref()
                .ok_or_else(|| io::Error::other("Hosts path missing"))?;
            if self.seen_id.as_deref() != Some(blocks::identity(path)?.as_str()) {
                return Err(io::Error::other("Hosts identity changed; reload"));
            }
            if effective_path()? != *path {
                return Err(io::Error::other("DataBasePath changed; reload"));
            }
            let before = crate::content_hash::sha256(self.original.as_slice())?;
            let after = crate::content_hash::sha256(bytes.as_slice())?;
            let result = replace(path, &self.original, &bytes);
            self.journal = Some(format!(
                "Hosts · {} · {} · {before} → {after} · {}",
                crate::repair::timestamp(),
                if undo { "UNDO" } else { "APPLY" },
                if result.is_ok() { "VERIFIED" } else { "FAILED" }
            ));
            result
        })();
        if let Err(error) = result {
            self.state = error.to_string();
        } else {
            if let Some(path) = &self.path {
                for old in blocks::verified_backups(path)
                    .into_iter()
                    .skip(self.editing.keep.max(1))
                {
                    if fs::remove_file(&old).is_ok() {
                        let _ = fs::remove_file(old.with_extension("bak.sha256"));
                    }
                }
            }
            self.undo = if undo {
                None
            } else {
                Some((bytes, self.original.clone()))
            };
            self.reload();
        }
    }

    pub(super) fn view(&mut self, ui: &mut Ui, ru: bool, root: &Path, blocked: bool) {
        if ui.button(tr(ru, "Файл hosts", "Hosts file")).clicked() {
            self.open_editor();
        }
        if !self.open {
            return;
        }
        let mut open = self.open;
        super::ui::window(
            tr(ru, "Файл hosts", "Hosts file"),
            "maintenance_hosts",
            ui.ctx(),
        )
        .open(&mut open)
        .default_width(760.)
        .resizable(true)
        .vscroll(true)
        .show(ui.ctx(), |ui| self.body(ui, ru, root, blocked));
        self.open = open;
    }

    pub(crate) fn body(&mut self, ui: &mut Ui, ru: bool, root: &Path, blocked: bool) {
        if let Some(path) = &self.path {
            ui.label(path.display().to_string());
        }
        ui.label(&self.state);
        if ui.button(tr(ru, "Перечитать файл", "Reload")).clicked() {
            self.reload();
        }
        let Some(encoding) = self.encoding else {
            return;
        };
        self.section_tools(ui, ru, root);
        let start_draft = self.draft.clone();
        let draft_bytes = encode(&self.draft, encoding);
        if draft_bytes != self.original {
            ui.colored_label(
                egui::Color32::GOLD,
                tr(ru, "Есть несохранённые изменения", "Unsaved changes"),
            );
        }
        let s = stats(&self.draft);
        ui.label(format!(
            "{} {} · {} {} · {} {} · {} {}",
            tr(ru, "Активные", "Active"),
            s.active,
            tr(ru, "Отключённые", "Commented"),
            s.commented,
            tr(ru, "Точные дубли", "Exact duplicates"),
            s.duplicates,
            tr(
                ru,
                "Имена с несколькими адресами",
                "Names with multiple addresses"
            ),
            s.multiple
        ));
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.search).hint_text(tr(
                ru,
                "Поиск",
                "Search",
            )));
            ui.checkbox(&mut self.sort, tr(ru, "Сортировка списка", "Sort view"));
        });
        let query = self.search.to_lowercase();
        let mut rows: Vec<_> = self
            .draft
            .lines()
            .enumerate()
            .filter(|(i, s)| !self.editing.hidden.contains(i) && s.to_lowercase().contains(&query))
            .map(|(i, s)| (i, s.to_owned()))
            .collect();
        if self.sort {
            rows.sort_by_key(|(_, s)| s.to_lowercase());
        }
        self.line_table(ui, ru, &rows);
        ui.add(
            egui::TextEdit::singleline(&mut self.line)
                .hint_text("IPv4 / IPv6  hostname  alias  # comment"),
        );
        let valid = !self.line.contains(['\r', '\n', '\0']) && mapping(&self.line).is_some();
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(valid, egui::Button::new(tr(ru, "Добавить", "Add")))
                .clicked()
            {
                self.add_line();
            }
            if let Some(index) = self.row {
                if ui
                    .add_enabled(
                        valid,
                        egui::Button::new(tr(ru, "Изменить строку", "Edit line")),
                    )
                    .clicked()
                {
                    self.with_line(index, Some(&self.line.clone()));
                }
                let selected_line = self
                    .draft
                    .lines()
                    .nth(index)
                    .map(str::to_owned)
                    .unwrap_or_default();
                if let Some((active, _, _)) = mapping(&selected_line)
                    && ui
                        .button(if active {
                            tr(ru, "Отключить", "Disable")
                        } else {
                            tr(ru, "Включить", "Enable")
                        })
                        .clicked()
                {
                    let text = if active {
                        format!("#{}", selected_line)
                    } else {
                        let trimmed = selected_line.trim_start();
                        format!(
                            "{}{}",
                            &selected_line[..selected_line.len() - trimmed.len()],
                            &trimmed[1..]
                        )
                    };
                    self.with_line(index, Some(&text));
                    self.line = text;
                }
                if ui.button(tr(ru, "Удалить строку", "Delete line")).clicked() {
                    self.with_line(index, None);
                    self.row = None;
                }
            }
        });
        if self.draft != start_draft {
            self.editing.remember(start_draft);
            self.preview = None;
            return;
        }
        ui.horizontal_wrapped(|ui| {
            if ui.button(tr(ru, "Открыть TXT", "Open TXT")).clicked() {
                let templates = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("Hosts")))
                    .filter(|p| p.symlink_metadata().is_ok_and(|m| m.is_dir()));
                match crate::win_dialog::open_repair_file(
                    templates.as_deref().unwrap_or(root),
                    tr(ru, "Выберите hosts или текст", "Select hosts or text"),
                    false,
                    true,
                ) {
                    crate::win_dialog::SavePick::Path(path) => match fs::File::open(&path)
                        .and_then(bounded)
                        .and_then(|b| decode(&b))
                    {
                        Ok((_, text)) => {
                            if self.editing.name.is_empty() {
                                self.editing.name = path
                                    .file_stem()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                                    .into_owned();
                            }
                            self.editing.input = text;
                            self.editing.show = true;
                            self.preview = None;
                        }
                        Err(error) => self.state = error.to_string(),
                    },
                    crate::win_dialog::SavePick::Unavailable => {
                        self.state =
                            tr(ru, "Выбор файла недоступен", "File picker unavailable").into()
                    }
                    crate::win_dialog::SavePick::Cancelled => {}
                }
            }
            if ui.button(tr(ru, "Экспорт текста", "Export text")).clicked()
                && let crate::win_dialog::SavePick::Path(path) = crate::win_dialog::save_as(
                    root,
                    "hosts.txt",
                    tr(ru, "Экспорт hosts", "Export hosts"),
                )
                && let Err(error) = write_new(&path, &draft_bytes)
            {
                self.state = error.to_string();
            }
            if ui
                .add_enabled(
                    !blocked && draft_bytes != self.original,
                    egui::Button::new(tr(ru, "Сохранить…", "Save…")),
                )
                .clicked()
            {
                self.preview = Some((draft_bytes, false));
            }
            if let Some((after, before)) = &self.undo
                && ui
                    .add_enabled(
                        !blocked && *after == self.original,
                        egui::Button::new(tr(
                            ru,
                            "Отменить последнее изменение",
                            "Undo last change",
                        )),
                    )
                    .clicked()
            {
                self.preview = Some((before.clone(), true));
            }
        });
        if let Some((next, undo)) = &self.preview {
            let prev = decode(&self.original).map(|(_, s)| s).unwrap_or_default();
            let updated = decode(next).map(|(_, s)| s).unwrap_or_default();
            ui.separator();
            ui.label(
                RichText::new(tr(
                    ru,
                    "Точные изменения (CR и LF показаны явно)",
                    "Exact changes (CR and LF shown explicitly)",
                ))
                .strong(),
            );
            let old: Vec<_> = prev.split_inclusive('\n').collect();
            let new: Vec<_> = updated.split_inclusive('\n').collect();
            let first = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
            let last = old[first..]
                .iter()
                .rev()
                .zip(new[first..].iter().rev())
                .take_while(|(a, b)| a == b)
                .count();
            let diff: Vec<_> = old[first..old.len() - last]
                .iter()
                .map(|line| format!("- {line:?}"))
                .chain(
                    new[first..new.len() - last]
                        .iter()
                        .map(|line| format!("+ {line:?}")),
                )
                .collect();
            ScrollArea::vertical()
                .max_height(150.)
                .show_rows(ui, 20., diff.len(), |ui, range| {
                    for line in &diff[range] {
                        ui.monospace(line);
                    }
                });
            let action = (next.clone(), *undo);
            if ui
                .add_enabled(
                    !blocked && next.len() as u64 <= LIMIT && !diff.is_empty(),
                    egui::Button::new(tr(ru, "Применить к hosts", "Apply to hosts")),
                )
                .clicked()
            {
                self.preview = None;
                self.apply(action.0, action.1);
            }
            if ui
                .button(tr(ru, "Закрыть предпросмотр", "Cancel preview"))
                .clicked()
            {
                self.preview = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "# Comment текст\r\n127.0.0.1 sample.test another.test # inline\r\n::1 sample.test\n127.0.0.1 SAMPLE.TEST\r\n# 192.0.2.8 off.test\nmalformed text\r\n\r\n";

    #[test]
    fn preserves_unicode_encoding_and_mixed_lines_and_distinguishes_duplicates() {
        for encoding in [
            Encoding::Utf8,
            Encoding::Utf8Bom,
            Encoding::Utf16Le,
            Encoding::Utf16Be,
        ] {
            let input = encode(FIXTURE, encoding);
            let (actual, text) = decode(&input).unwrap();
            assert_eq!(encode(&text, actual), input);
            let summary = stats(&text);
            assert_eq!(
                (
                    summary.active,
                    summary.commented,
                    summary.duplicates,
                    summary.multiple
                ),
                (4, 1, 1, 1)
            );
        }
        let mut editor = Editor {
            draft: FIXTURE.into(),
            ..Default::default()
        };
        editor.with_line(2, Some("#::1 sample.test"));
        assert_eq!(
            editor.draft,
            FIXTURE.replace("::1 sample.test", "#::1 sample.test")
        );
    }

    #[cfg(all(windows, feature = "development"))]
    #[test]
    #[ignore = "Real hosts write restricted to the disposable Windows Sandbox"]
    fn disposable_guest_hosts_round_trip() {
        assert!(crate::development::isolated_test_process());
        let path = effective_path().unwrap();
        assert!(
            path.to_string_lossy()
                .eq_ignore_ascii_case(r"C:\Windows\System32\drivers\etc\hosts")
        );
        let original = fs::read(&path).unwrap();
        let mut edited = original.clone();
        edited.extend_from_slice(
            b"\r\n# QA fixture\r\n127.0.0.1 qa-only.invalid alias.invalid\r\n::1 ipv6.invalid\r\n",
        );
        replace(&path, &original, &edited).unwrap();
        let now = fs::read(&path).unwrap();
        let backup = blocks::verified_backups(&path)
            .into_iter()
            .any(|p| blocks::read_verified_copy(&p).ok().as_ref() == Some(&original));
        replace(&path, &edited, &original).unwrap();
        assert_eq!(now, edited);
        assert!(backup);
        assert_eq!(fs::read(&path).unwrap(), original);
    }
    #[cfg(windows)]
    #[test]
    fn isolated_file_noop_backup_replacement_undo_and_conflict() {
        let folder = std::env::temp_dir().join(format!(
            "wd-hosts-fixture-{}-{}",
            std::process::id(),
            crate::repair::operation_id()
        ));
        fs::create_dir(&folder).unwrap();
        let path = folder.join("hosts");
        let initial = encode(FIXTURE, Encoding::Utf16Le);
        let edited = encode(
            &FIXTURE.replace("off.test", "changed.test"),
            Encoding::Utf16Le,
        );
        write_new(&path, &initial).unwrap();
        replace(&path, &initial, &initial).unwrap();
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        replace(&path, &initial, &edited).unwrap();
        assert_eq!(fs::read(&path).unwrap(), edited);
        let backup = fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|ext| ext == "bak"))
            .unwrap();
        assert_eq!(blocks::read_verified_copy(&backup).unwrap(), initial);
        assert_eq!(blocks::verified_backups(&path), vec![backup.clone()]);
        fs::write(&backup, b"# replaced after selection").unwrap();
        assert!(blocks::read_verified_copy(&backup).is_err());
        assert!(blocks::verified_backups(&path).is_empty());
        assert_eq!(fs::read(&path).unwrap(), edited);
        replace(&path, &edited, &initial).unwrap();
        assert_eq!(fs::read(&path).unwrap(), initial);
        fs::write(&path, b"# External edit\r\n").unwrap();
        assert!(replace(&path, &initial, &edited).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"# External edit\r\n");
        for entry in fs::read_dir(&folder).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
        fs::remove_dir(folder).unwrap();
    }
}
