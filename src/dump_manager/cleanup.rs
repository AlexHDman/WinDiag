//! Explicit cleanup of analysed, old standalone Windows dump files. No glob deletion.
use super::{Manager, time, timeline::normalized_path, wer};
use crate::ui::{dialog, satin as s};
use egui::{Context, RichText};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Seek, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    sync::mpsc,
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FileDispositionInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW,
        SetFileInformationByHandle,
    },
};

#[derive(Clone, Debug, Eq, PartialEq)]
struct Identity {
    serial: u32,
    index: [u32; 2],
    bytes: u64,
    created: [u32; 2],
    changed: [u32; 2],
}

fn identity(file: &File, path: &Path) -> io::Result<Identity> {
    let handle = file.as_raw_handle() as HANDLE;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let meta = file.metadata()?;
    if !meta.is_file()
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.nNumberOfLinks != 1
    {
        return Err(io::Error::other("DMP must be a regular file with one link"));
    }
    let mut final_name = vec![0u16; 32_768];
    let n = unsafe {
        GetFinalPathNameByHandleW(handle, final_name.as_mut_ptr(), final_name.len() as u32, 0)
    } as usize;
    use std::os::windows::ffi::OsStringExt;
    if n == 0
        || n >= final_name.len()
        || normalized_path(&std::ffi::OsString::from_wide(&final_name[..n]).to_string_lossy())
            != normalized_path(&path.to_string_lossy())
    {
        return Err(io::Error::other("Final dump path changed"));
    }
    Ok(Identity {
        serial: info.dwVolumeSerialNumber,
        index: [info.nFileIndexHigh, info.nFileIndexLow],
        bytes: meta.len(),
        created: [
            info.ftCreationTime.dwHighDateTime,
            info.ftCreationTime.dwLowDateTime,
        ],
        changed: [
            info.ftLastWriteTime.dwHighDateTime,
            info.ftLastWriteTime.dwLowDateTime,
        ],
    })
}

fn standard_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(win) = crate::maintenance::windows_root() {
        roots.extend([win.join("Minidump"), win.join("LiveKernelReports")]);
    }
    if let Some(user) = crate::maintenance::active_local_appdata() {
        roots.push(user.join("CrashDumps"));
    }
    roots
}

fn validate_path(path: &Path, roots: &[PathBuf]) -> io::Result<()> {
    if !path
        .extension()
        .is_some_and(|x| x.eq_ignore_ascii_case("dmp"))
        || path.file_name().is_none_or(|n| {
            n.eq_ignore_ascii_case("MEMORY.DMP") || n.encode_wide().any(|c| c == b':' as u16)
        })
        || !roots.iter().any(|base| {
            let prefix = normalized_path(&base.to_string_lossy()) + "\\";
            normalized_path(&path.to_string_lossy()).starts_with(&prefix)
        })
    {
        return Err(io::Error::other("Outside the standard dump directories"));
    }
    super::validate_dump_path(path)
}

fn open_preview(path: &Path, roots: &[PathBuf]) -> io::Result<Identity> {
    validate_path(path, roots)?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(7)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    identity(&file, path)
}

fn lock_ancestors(folder: &Path) -> io::Result<Vec<File>> {
    wer::plain_directory(folder)?;
    let mut ancestors: Vec<_> = folder.ancestors().filter(|p| p.has_root()).collect();
    ancestors.reverse();
    ancestors
        .into_iter()
        .map(|p| {
            let f = OpenOptions::new()
                .read(true)
                .share_mode(3)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(p)?;
            let m = f.metadata()?;
            if !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::other("Directory identity changed"));
            }
            Ok(f)
        })
        .collect()
}

#[derive(Clone)]
struct Candidate {
    path: PathBuf,
    identity: Option<Identity>,
    age: Option<i64>,
    bytes: u64,
    description: String,
}

fn remove(
    candidate: &Candidate,
    roots: &[PathBuf],
    backup: Option<&Path>,
    i: usize,
) -> io::Result<u64> {
    let path = &candidate.path;
    let expected = candidate
        .identity
        .as_ref()
        .ok_or_else(|| io::Error::other("Protected file"))?;
    validate_path(path, roots)?;
    let _guard = lock_ancestors(
        path.parent()
            .ok_or_else(|| io::Error::other("Directory missing"))?,
    )?;
    let mut f = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if &identity(&f, path)? != expected {
        return Err(io::Error::other("Dump changed since preview"));
    }
    if let Some(backup) = backup {
        let _backup_guard = lock_ancestors(backup)?;
        let name = format!(
            "{:03}-{}",
            i + 1,
            path.file_name().unwrap_or_default().to_string_lossy()
        );
        let mut out = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(backup.join(name))?;
        if io::copy(&mut f, &mut out)? != expected.bytes {
            return Err(io::Error::other("Incomplete backup"));
        }
        out.sync_all()?;
        f.rewind()?;
        out.rewind()?;
        if crate::content_hash::sha256(&f)? != crate::content_hash::sha256(&out)? {
            return Err(io::Error::other("Backup SHA256 mismatch"));
        }
    }
    if &identity(&f, path)? != expected {
        return Err(io::Error::other("Dump changed during cleanup"));
    }
    let remove = FILE_DISPOSITION_INFO { DeleteFile: true };
    if unsafe {
        SetFileInformationByHandle(
            f.as_raw_handle() as HANDLE,
            FileDispositionInfo,
            (&remove as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    drop(f);
    Ok(expected.bytes)
}

struct Receipt {
    removed: usize,
    bytes: u64,
    lines: Vec<String>,
}

#[derive(Default)]
pub(super) struct Cleanup {
    pub open: bool,
    rows: Vec<Candidate>,
    selected: std::collections::BTreeSet<usize>,
    days: u16,
    before: String,
    confirm: bool,
    backup: bool,
    rx: Option<mpsc::Receiver<Receipt>>,
    receipt: Option<Receipt>,
}

impl Cleanup {
    pub fn running(&self) -> bool {
        self.rx.is_some()
    }
}

impl Manager {
    fn cleanup_preview(&mut self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let roots = standard_roots();
        let limit = if self.cleanup.days == 0 {
            time::unix(&format!("{}T00:00:00", self.cleanup.before.trim()))
        } else {
            Some(now - i64::from(self.cleanup.days) * 86400)
        };
        self.cleanup.selected.clear();
        self.cleanup.confirm = false;
        self.cleanup.rows =
            self.rows
                .iter()
                .enumerate()
                .map(|(i, row)| {
                    let path = PathBuf::from(&row.dump.path);
                    let analysed = self.facts.get(&i).filter(|f| {
                        f.status == "COMPLETED" && !self.unverified_attempts.contains(&i)
                    });
                    let epoch = analysed
                        .and_then(|f| f.date.as_deref())
                        .and_then(time::unix);
                    let latest = self
                        .groups
                        .iter()
                        .filter(|g| g.artifacts.contains(&i))
                        .any(|g| {
                            g.artifacts.iter().all(|j| {
                                self.facts
                                    .get(j)
                                    .and_then(|f| f.date.as_deref())
                                    .and_then(time::unix)
                                    <= epoch
                            })
                        });
                    let linked = self.incidents.iter().any(|e| {
                        e.artifacts.contains(&i) && e.epoch().is_some_and(|x| x >= now - 30 * 86400)
                    });
                    let reason = if !row.local {
                        "Imported / Импортирован"
                    } else if epoch.is_none() {
                        "Unverified crash date / Дата сбоя не подтверждена"
                    } else if epoch.zip(limit).is_none_or(|(at, end)| at >= end) {
                        "Outside age filter / Слишком новый"
                    } else if latest {
                        "Most recent in group / Последний в группе"
                    } else if linked {
                        "Recent incident / Недавний инцидент"
                    } else {
                        ""
                    };
                    let proposed = if reason.is_empty() {
                        open_preview(&path, &roots).map_err(|e| e.to_string())
                    } else {
                        Err(reason.into())
                    };
                    Candidate {
                        path,
                        age: epoch.map(|t| (now - t).max(0) / 86400),
                        bytes: row.dump.size,
                        description: proposed.as_ref().err().cloned().unwrap_or_default(),
                        identity: proposed.ok(),
                    }
                })
                .collect();
    }

    pub(super) fn open_cleanup(&mut self) {
        self.cleanup = Cleanup {
            open: true,
            days: 30,
            ..Default::default()
        };
        self.cleanup_preview();
    }

    pub(super) fn show_cleanup(&mut self, ctx: &Context, ru: bool, root: &Path, blocked: bool) {
        if !self.cleanup.open && !self.cleanup.running() {
            return;
        }
        let mut refresh = false;
        if let Some(rx) = &self.cleanup.rx {
            match rx.try_recv() {
                Ok(r) => {
                    refresh = r.removed > 0;
                    self.cleanup.receipt = Some(r);
                    self.cleanup.rx = None;
                    self.cleanup.selected.clear();
                    self.cleanup.rows.clear();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.cleanup.rx = None;
                    self.cleanup.receipt = Some(Receipt {
                        removed: 0,
                        bytes: 0,
                        lines: vec!["Cleanup worker stopped".into()],
                    });
                }
                _ => ctx.request_repaint_after(std::time::Duration::from_millis(150)),
            }
        }
        if refresh {
            self.scan_overview(ctx, None, true);
        }
        if !self.cleanup.open {
            return;
        }
        let tr = |a, b| if ru { a } else { b };
        let running = self.cleanup.running();
        let mut preview = false;
        let mut execute = false;
        let state = &mut self.cleanup;
        let chosen = state.selected.len();
        let bytes: u64 = state
            .selected
            .iter()
            .map(|i| state.rows[*i].identity.as_ref().map_or(0, |id| id.bytes))
            .sum();
        let light = ctx.theme() == egui::Theme::Light;
        let modal = egui::Modal::new(egui::Id::new("b6-dump-cleanup"))
            .frame(dialog::frame(light).inner_margin(14))
            .show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 56.).min(805.));
                ui.heading(tr("Очистить старые дампы", "Clean old dumps"));
                if let Some(r) = &state.receipt {
                    ui.strong(format!(
                        "{}: {} · {}: {} · {}: {}",
                        tr("Удалено", "Removed"),
                        r.removed,
                        tr("Пропущено", "Skipped"),
                        r.lines.len() - r.removed,
                        tr("Байт", "Bytes"),
                        r.bytes
                    ));
                }
                if !state.confirm && !running {
                    preview = ui
                        .horizontal_wrapped(|ui| {
                            let mut changed = false;
                            for days in [30, 60, 90] {
                                changed |= ui
                                    .selectable_value(
                                        &mut state.days,
                                        days,
                                        format!("{days} {}", tr("дней", "days")),
                                    )
                                    .changed();
                            }
                            changed |= ui
                                .selectable_value(&mut state.days, 0, tr("До даты", "Before date"))
                                .changed();
                            if state.days == 0 {
                                changed |= ui
                                    .add(
                                        egui::TextEdit::singleline(&mut state.before)
                                            .hint_text("YYYY-MM-DD")
                                            .desired_width(105.),
                                    )
                                    .changed();
                            }
                            changed || ui.button(tr("Предпросмотр", "Preview")).clicked()
                        })
                        .inner;
                }
                if running {
                    ui.spinner();
                }
                egui::ScrollArea::vertical()
                    .max_height((ctx.content_rect().height() - 235.).max(105.))
                    .show(ui, |ui| {
                        if let Some(r) = &state.receipt {
                            for row in &r.lines {
                                ui.label(row);
                            }
                        }
                        for (i, row) in state.rows.iter().enumerate() {
                            if state.confirm && !state.selected.contains(&i) {
                                continue;
                            }
                            let mut pick = state.selected.contains(&i);
                            if ui
                                .add_enabled(
                                    !state.confirm && !running && row.identity.is_some(),
                                    egui::Checkbox::new(&mut pick, row.path.display().to_string()),
                                )
                                .changed()
                            {
                                if pick {
                                    state.selected.insert(i);
                                } else {
                                    state.selected.remove(&i);
                                }
                            }
                            ui.label(format!(
                                "{} · {} {} · {}",
                                row.age.map_or_else(
                                    || "—".into(),
                                    |v| format!("{v} {}", tr("дней", "days"))
                                ),
                                row.bytes,
                                tr("байт", "bytes"),
                                row.description
                            ));
                        }
                    });
                ui.separator();
                ui.label(format!(
                    "{} {chosen} · {bytes} {}",
                    tr("Выбрано", "Selected"),
                    tr("байт", "bytes")
                ));
                if state.confirm {
                    ui.label(
                        RichText::new(tr(
                            "Выбранные файлы будут удалены без корзины.",
                            "The selected files will be permanently deleted.",
                        ))
                        .color(s::GOLD),
                    );
                    execute = ui
                        .add_enabled(
                            !blocked && !running && chosen > 0,
                            egui::Button::new(tr(
                                "Удалить выбранные файлы",
                                "Delete selected files",
                            )),
                        )
                        .clicked();
                    if ui.button(tr("Назад", "Back")).clicked() {
                        state.confirm = false;
                    }
                } else {
                    ui.checkbox(
                        &mut state.backup,
                        tr(
                            "Сохранить локальные копии и список",
                            "Keep local copies and the file list",
                        ),
                    );
                    if ui
                        .add_enabled(
                            !blocked && !running && chosen > 0,
                            egui::Button::new(tr(
                                "Проверить список удаления",
                                "Review deletion list",
                            )),
                        )
                        .clicked()
                    {
                        state.confirm = true;
                    }
                }
                ui.button(tr("Закрыть", "Close")).clicked()
            });
        if modal.inner || modal.should_close() {
            state.open = false;
            state.confirm = false;
        }
        if preview {
            self.cleanup_preview();
        }
        if execute && !cfg!(test) {
            let state = &mut self.cleanup;
            let files: Vec<_> = state
                .selected
                .iter()
                .map(|i| state.rows[*i].clone())
                .collect();
            let backup = state.backup.then(|| root.to_path_buf());
            let (tx, rx) = mpsc::channel();
            state.rx = Some(rx);
            state.confirm = false;
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let r = run(files, backup.as_deref());
                let _ = tx.send(r);
                ctx.request_repaint();
            });
        }
    }
}

fn run(files: Vec<Candidate>, backup: Option<&Path>) -> Receipt {
    let mut result = Receipt {
        removed: 0,
        bytes: 0,
        lines: Vec::new(),
    };
    let roots = standard_roots();
    let target = backup
        .map(|dir| -> io::Result<_> {
            wer::plain_directory(dir)?;
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_millis();
            let target = dir.join(format!("Dump-Cleanup-{stamp}"));
            fs::create_dir(&target)?;
            Ok(target)
        })
        .transpose();
    for (i, row) in files.iter().enumerate() {
        let outcome = match &target {
            Ok(dir) => remove(row, &roots, dir.as_deref(), i),
            Err(e) => Err(io::Error::other(format!("Backup unavailable: {e}"))),
        };
        match outcome {
            Ok(bytes) => {
                result.removed += 1;
                result.bytes += bytes;
                result
                    .lines
                    .push(format!("DELETED · {}", row.path.display()));
            }
            Err(e) => result
                .lines
                .push(format!("SKIPPED · {} · {e}", row.path.display())),
        }
    }
    if let Ok(Some(dir)) = target {
        if let Err(error) = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join("cleanup.txt"))
            .and_then(|mut f| {
                f.write_all(result.lines.join("\n").as_bytes())?;
                f.sync_all()
            })
        {
            result.lines.push(format!("Journal unavailable · {error}"));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cleanup_only_deletes_checked_unchanged_file_by_handle() {
        let root =
            std::env::temp_dir().join(format!("windiag-dump-cleanup-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let roots = [root.clone()];
        let good = root.join("first.dmp");
        let other = root.join("second.dmp");
        fs::write(&good, b"fake dump").unwrap();
        fs::write(&other, b"never remove").unwrap();
        let row = Candidate {
            path: good.clone(),
            identity: Some(open_preview(&good, &roots).unwrap()),
            age: Some(61),
            bytes: 9,
            description: String::new(),
        };
        let locked = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&good)
            .unwrap();
        assert!(remove(&row, &roots, None, 0).is_err());
        drop(locked);
        fs::write(&good, b"changed size").unwrap();
        assert!(remove(&row, &roots, None, 0).is_err());
        let mut row = row;
        row.identity = Some(open_preview(&good, &roots).unwrap());
        let link = root.join("hard.dmp");
        fs::hard_link(&good, &link).unwrap();
        assert!(remove(&row, &roots, None, 0).is_err());
        fs::remove_file(link).unwrap();
        assert!(remove(&row, &[], None, 0).is_err());
        let backup = root.join("backup");
        fs::create_dir(&backup).unwrap();
        assert_eq!(remove(&row, &roots, Some(&backup), 0).unwrap(), 12);
        assert!(!good.exists() && other.is_file());
        assert_eq!(
            fs::read(backup.join("001-first.dmp")).unwrap(),
            b"changed size"
        );
        fs::remove_file(other).unwrap();
        fs::remove_file(backup.join("001-first.dmp")).unwrap();
        fs::remove_dir(backup).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
