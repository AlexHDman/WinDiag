//! Windows startup inventory and individually reversible user shortcuts.
use crate::{report_package::EvidenceFile, ui::tokens::ACTIVE_DIAGNOSTICS_STROKE};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver},
    time::Duration,
};

const SCRIPT: &str = r#"
$ErrorActionPreference='Stop'
$r=[ordered]@{rows=@();user='';disabled='';limited=$false}
$names=@{}
function Candidate([string]$value) {
    $v=[Environment]::ExpandEnvironmentVariables($value.Trim())
    if($v -match '^"([^"]+)"'){return $Matches[1]}
    if($v -match '^([A-Za-z]:\\.*?\.(?:exe|cmd|bat|vbs|ps1|dll|lnk))(?=\s|$)'){return $Matches[1]}
    if($v.StartsWith('\\')){return $v.Split(' ')[0]}
    return ''
}
function AddRow([string]$kind,[string]$name,[string]$source,[string]$target,[string]$where) {
    if($r.rows.Count -ge 1000){$r.limited=$true;return}
    $state='unresolved';$publisher='';$signature='UNKNOWN';$allowed=$false
    if($target -match '^\\\\'){$state='offline_or_network'}
    elseif($target -match '^[A-Za-z]:\\'){
        try {
            $device=[IO.DriveInfo]::new($target.Substring(0,3))
            if($device.DriveType -in @('Network','Removable','CDRom') -or !$device.IsReady){
                $state='offline_or_network'
            }elseif(Test-Path -LiteralPath $target -PathType Leaf){
                $state='present'
                if($names.ContainsKey($target)){
                    $publisher=$names[$target][0];$signature=$names[$target][1]
                }else{
                    $fi=Get-Item -LiteralPath $target
                    if(($fi.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline)) -eq 0){
                        $publisher=[string]$fi.VersionInfo.CompanyName
                        if($names.Count -lt 24 -or $kind -in @('user_startup','user_disabled')){
                            try{$signature=[string](Get-AuthenticodeSignature -LiteralPath $target).Status}catch{}
                        }
                    }
                    $names[$target]=@($publisher,$signature)
                }
                $programs=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs'
                $allowed=$kind -in @('user_startup','user_disabled') -and $target.StartsWith($programs+'\',[StringComparison]::OrdinalIgnoreCase) -and
                    $signature -eq 'Valid' -and $publisher -match '^(Discord Inc\.?|Spotify AB|Slack Technologies, LLC|Zoom Video Communications, Inc\.|Adobe Inc\.|Valve Corp\.?)$'
            }else{$state='missing'}
        }catch{$state='inaccessible'}
    }
    $r.rows+=@([ordered]@{kind=$kind;name=$name;source=$source;target=$target;location=$where;publisher=$publisher;signature=$signature;state=$state;ordinary=$allowed})
}
foreach($hive in @('HKCU:','HKLM:')){
    foreach($suffix in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Run','SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                         'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')){
        $key="$hive\$suffix"
        try{
            if(Test-Path -LiteralPath $key){
                $rk=Get-Item -LiteralPath $key
                foreach($name in $rk.GetValueNames()){
                    $raw=$rk.GetValue($name)
                    if($raw -is [string]){ AddRow 'registry' $name $key (Candidate $raw) '' }
                }
            }
        }catch{$r.limited=$true}
    }
}
$r.user=[Environment]::GetFolderPath('Startup')
if($r.user){$r.disabled=Join-Path ([IO.Path]::GetDirectoryName($r.user)) 'WinDiag Disabled Startup'}
$shell=$null
try{$shell=New-Object -ComObject WScript.Shell}catch{$r.limited=$true}
function Links([string]$folder,[string]$kind,[bool]$nested) {
    if(!$shell -or !$folder){return}
    $todo=New-Object 'Collections.Generic.Queue[string]'
    $todo.Enqueue($folder);$seen=0
    while($todo.Count -gt 0){
        if($seen++ -ge 300){$r.limited=$true;break}
        $at=$todo.Dequeue()
        try{
            $meta=Get-Item -LiteralPath $at
            if(($meta.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){$r.limited=$true;continue}
            foreach($item in (Get-ChildItem -LiteralPath $at -ErrorAction Stop | Select-Object -First 420)){
                if($r.rows.Count -ge 1000){$r.limited=$true;return}
                if(($item.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline)) -ne 0){continue}
                if($item.PSIsContainer){
                    if($nested){$todo.Enqueue($item.FullName)}
                    continue
                }
                if($item.Extension -ne '.lnk'){continue}
                try { $link=$shell.CreateShortcut($item.FullName);AddRow $kind $item.BaseName $item.FullName ([string]$link.TargetPath) $at }
                catch { AddRow $kind $item.BaseName $item.FullName '' $at }
            }
        }catch{if($_.CategoryInfo.Category -ne 'ObjectNotFound'){$r.limited=$true}}
    }
}
Links $r.user 'user_startup' $false
Links $r.disabled 'user_disabled' $false
Links ([Environment]::GetFolderPath('CommonStartup')) 'common_startup' $false
Links ([Environment]::GetFolderPath('DesktopDirectory')) 'desktop' $false
Links ([Environment]::GetFolderPath('StartMenu')) 'start_menu' $true
Links ([Environment]::GetFolderPath('CommonStartMenu')) 'start_menu' $true
# EXTRA_FOLDER
try{
  foreach($task in (Get-ScheduledTask | Where-Object { @($_.Triggers | Where-Object { $_.CimClass.CimClassName -in @('MSFT_TaskLogonTrigger','MSFT_TaskBootTrigger') }).Count -gt 0 } | Select-Object -First 120)){
    foreach($action in ($task.Actions | Select-Object -First 2)){if($action.Execute){AddRow 'task' $task.TaskName $task.TaskPath (Candidate $action.Execute) ''}}
  }
}catch{$r.limited=$true}
'WSD_STARTUP '+($r|ConvertTo-Json -Depth 4 -Compress)
"#;

#[derive(Clone, Deserialize)]
struct Entry {
    kind: String,
    name: String,
    source: PathBuf,
    target: PathBuf,
    location: PathBuf,
    publisher: String,
    signature: String,
    state: String,
    ordinary: bool,
}
#[derive(Default, Deserialize)]
struct Inventory {
    rows: Vec<Entry>,
    user: PathBuf,
    disabled: PathBuf,
    limited: bool,
}
#[derive(Clone)]
struct Change {
    entry: Entry,
    source: PathBuf,
    target_dir: PathBuf,
    sha: String,
}
enum Msg {
    Scanned(Result<Inventory, String>),
    Changed(Result<(), String>),
}
#[derive(Default)]
pub(super) struct Tools {
    visible: bool,
    rx: Option<Receiver<Msg>>,
    data: Option<Inventory>,
    pending: Option<Change>,
    message: String,
    query: String,
    mode: usize,
    extra: Option<PathBuf>,
    evidence: Option<EvidenceFile>,
}
fn tr<'a>(ru: bool, a: &'a str, b: &'a str) -> &'a str {
    if ru { a } else { b }
}

impl Tools {
    pub fn open(&mut self, ctx: &egui::Context) {
        self.visible = true;
        if self.data.is_none() && self.rx.is_none() {
            self.scan(ctx);
        }
    }

    pub fn take_evidence(&mut self) -> Option<EvidenceFile> {
        self.evidence.take()
    }

    pub fn pump(&mut self) {
        let Some(rx) = &self.rx else {
            return;
        };
        match rx.try_recv() {
            Ok(Msg::Scanned(Ok(data))) => {
                let mut states: BTreeMap<&str, u32> = BTreeMap::new();
                for row in &data.rows {
                    *states.entry(&row.state).or_default() += 1;
                }
                self.evidence=Some(EvidenceFile::new("Startup_Diagnostics.json",
                    serde_json::json!({"status":if data.limited{"PARTIAL"}else{"COLLECTED"},"states":states,"entry_count":data.rows.len()}).to_string().into_bytes()));
                self.data = Some(data);
                self.rx = None;
            }
            Ok(Msg::Scanned(Err(error))) | Ok(Msg::Changed(Err(error))) => {
                self.message = error;
                self.rx = None;
            }
            Ok(Msg::Changed(Ok(()))) => {
                self.data = None;
                self.rx = None;
                self.message = "COMPLETED".into();
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.rx = None;
                self.message = "WORKER_ERROR".into();
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }

    fn scan(&mut self, ctx: &egui::Context) {
        if self.rx.is_some() {
            return;
        }
        let script = if let Some(p) = &self.extra {
            format!(
                "{}\n",
                SCRIPT.replace(
                    "# EXTRA_FOLDER",
                    &format!(
                        "Links '{}' 'chosen' $true",
                        p.display().to_string().replace('\'', "''")
                    )
                )
            )
        } else {
            SCRIPT.to_string()
        };
        let (tx, rx) = mpsc::channel();
        let ui = ctx.clone();
        self.rx = Some(rx);
        std::thread::spawn(move || {
            let result =
                crate::ps_exec::run_powershell("powershell.exe", &script, Duration::from_secs(50))
                    .map_err(|error| error.to_string())
                    .and_then(|output| {
                        crate::ps_exec::marked_line(&output, "WSD_STARTUP ")
                            .ok_or_else(|| "Windows did not return startup inventory".to_owned())
                            .and_then(|s| {
                                serde_json::from_str(s)
                                    .map_err(|_| "Invalid startup inventory".into())
                            })
                    });
            let _ = tx.send(Msg::Scanned(result));
            ui.request_repaint();
        });
    }

    pub fn view(&mut self, ctx: &egui::Context, ru: bool, conflicts: bool) {
        if !self.visible {
            return;
        }
        if self.rx.is_none() && self.data.is_none() && self.message == "COMPLETED" {
            self.scan(ctx);
        }
        let mut open = self.visible;
        let mut refresh = false;
        let mut pending = None;
        egui::Window::new(tr(ru, "Автозагрузка и ярлыки", "Startup and shortcuts"))
            .id(egui::Id::new("maintenance_startup"))
            .open(&mut open)
            .default_width(1020.)
            .default_height(630.)
            .frame(egui::Frame::window(&ctx.global_style()).stroke(ACTIVE_DIAGNOSTICS_STROKE))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (index, name) in [
                        tr(ru, "Все", "All"),
                        tr(ru, "Автозагрузка", "Startup"),
                        tr(ru, "Ярлыки", "Shortcuts"),
                        tr(ru, "Проблемы", "Issues"),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        ui.selectable_value(&mut self.mode, index, name);
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.query)
                            .hint_text(tr(ru, "Имя, издатель или путь", "Name, publisher or path"))
                            .desired_width(180.),
                    );
                    refresh = ui
                        .add_enabled(
                            self.rx.is_none(),
                            egui::Button::new(tr(ru, "Обновить", "Refresh")),
                        )
                        .clicked();
                    if ui
                        .add_enabled(
                            self.rx.is_none(),
                            egui::Button::new(tr(ru, "Каталог ярлыков…", "Shortcut folder…")),
                        )
                        .clicked()
                        && let crate::win_dialog::SavePick::Path(path) =
                            crate::win_dialog::open_folder(tr(
                                ru,
                                "Проверить ярлыки",
                                "Check shortcuts",
                            ))
                        && super::files::volume(&path).is_some()
                    {
                        self.extra = Some(path);
                        refresh = true;
                    }
                });
                if self.rx.is_some() {
                    ui.spinner();
                }
                if !self.message.is_empty() {
                    ui.label(&self.message);
                }
                let Some(data) = &self.data else {
                    return;
                };
                if data.limited {
                    ui.label(tr(ru, "Покрытие частичное", "Coverage is partial"));
                }
                let q = self.query.to_lowercase();
                let mut rows: Vec<_> = data
                    .rows
                    .iter()
                    .filter(|entry| {
                        let shortcut =
                            matches!(entry.kind.as_str(), "desktop" | "start_menu" | "chosen");
                        let visible = match self.mode {
                            1 => !shortcut,
                            2 => shortcut,
                            3 => entry.state != "present",
                            _ => true,
                        };
                        visible
                            && (q.is_empty()
                                || entry.name.to_lowercase().contains(&q)
                                || entry.publisher.to_lowercase().contains(&q)
                                || entry.target.to_string_lossy().to_lowercase().contains(&q))
                    })
                    .collect();
                rows.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                egui::ScrollArea::vertical().max_height(465.).show_rows(
                    ui,
                    32.,
                    rows.len(),
                    |ui, range| {
                        for i in range {
                            let entry = rows[i];
                            ui.horizontal(|ui| {
                                ui.add_sized([240., 24.], egui::Label::new(&entry.name).truncate())
                                    .on_hover_text(entry.source.display().to_string());
                                let label = match entry.state.as_str() {
                                    "present" => tr(ru, "Доступно", "Present"),
                                    "missing" => tr(ru, "Цель отсутствует", "Target missing"),
                                    "offline_or_network" => tr(
                                        ru,
                                        "Сеть или съёмный диск",
                                        "Network or removable drive",
                                    ),
                                    "inaccessible" => tr(ru, "Нет доступа", "Inaccessible"),
                                    _ => tr(ru, "Цель не определена", "Unresolved target"),
                                };
                                ui.label(label).on_hover_text(format!(
                                    "{}\n{}\n{}\n{}",
                                    entry.kind,
                                    entry.target.display(),
                                    entry.publisher,
                                    entry.signature
                                ));
                                if ui.small_button(tr(ru, "Папка", "Folder")).clicked()
                                    && !cfg!(test)
                                    && entry.state == "present"
                                {
                                    let _ = crate::engine::open_containing_folder(&entry.target);
                                }
                                let action = if entry.kind == "user_disabled" {
                                    tr(ru, "Включить…", "Enable…")
                                } else {
                                    tr(ru, "Отключить…", "Disable…")
                                };
                                if ui
                                    .add_enabled(
                                        entry.ordinary && self.rx.is_none() && !conflicts,
                                        egui::Button::new(action),
                                    )
                                    .clicked()
                                {
                                    pending = Some((
                                        entry.clone(),
                                        data.user.clone(),
                                        data.disabled.clone(),
                                    ));
                                }
                            });
                        }
                    },
                );
            });
        self.visible = open;
        if refresh {
            self.message.clear();
            self.scan(ctx);
        }
        if let Some((entry, user, disabled)) = pending {
            match plan(entry, &user, &disabled) {
                Ok(change) => self.pending = Some(change),
                Err(err) => self.message = err.to_string(),
            }
        }
        let mut apply = false;
        let mut cancel = false;
        if let Some(plan) = &self.pending {
            egui::Window::new(tr(ru, "Изменение автозагрузки", "Change startup"))
                .id(egui::Id::new("startup_confirmation"))
                .collapsible(false)
                .show(ctx, |ui| {
                    ui.label(&plan.entry.name);
                    ui.label(tr(
                        ru,
                        "Будет перемещён один ярлык текущего пользователя. Действие обратимо.",
                        "One current-user shortcut will be moved. The action is reversible.",
                    ));
                    cancel = ui.button(tr(ru, "Отмена", "Cancel")).clicked();
                    apply = ui
                        .add_enabled(
                            !conflicts && self.rx.is_none(),
                            egui::Button::new(tr(ru, "Подтвердить", "Confirm")),
                        )
                        .clicked();
                });
        }
        if cancel {
            self.pending = None;
        }
        if apply && let Some(change) = self.pending.take() {
            let (tx, rx) = mpsc::channel();
            let ui = ctx.clone();
            self.rx = Some(rx);
            std::thread::spawn(move || {
                let _ = tx.send(Msg::Changed(move_one(change).map_err(|e| e.to_string())));
                ui.request_repaint();
            });
        }
    }
}

fn plain(path: &Path, folder: bool) -> std::io::Result<()> {
    if super::files::volume(path).is_none() {
        return Err(std::io::Error::other("Non-local path"));
    }
    for (n, ancestor) in path.ancestors().filter(|p| p.has_root()).enumerate() {
        let m = fs::symlink_metadata(ancestor)?;
        if m.file_attributes() & (0x400 | 0x1000) != 0
            || if n == 0 {
                !m.is_dir() && folder || !m.is_file() && !folder
            } else {
                !m.is_dir()
            }
        {
            return Err(std::io::Error::other("Unverified shortcut path"));
        }
    }
    Ok(())
}
fn plan(entry: Entry, user: &Path, disabled: &Path) -> std::io::Result<Change> {
    if !entry.ordinary || user.parent() != disabled.parent() || user == disabled {
        return Err(std::io::Error::other("Unsupported startup item"));
    }
    let (source_dir, target_dir) = match entry.kind.as_str() {
        "user_startup" => (user, disabled),
        "user_disabled" => (disabled, user),
        _ => return Err(std::io::Error::other("Protected startup source")),
    };
    if entry.source.parent() != Some(source_dir)
        || entry.location != source_dir
        || !entry
            .source
            .extension()
            .is_some_and(|x| x.eq_ignore_ascii_case("lnk"))
    {
        return Err(std::io::Error::other(
            "Shortcut left its selected startup folder",
        ));
    }
    plain(&entry.source, false)?;
    let sha = crate::content_hash::sha256(File::open(&entry.source)?)?;
    Ok(Change {
        source: entry.source.clone(),
        entry,
        target_dir: target_dir.to_path_buf(),
        sha,
    })
}
fn move_one(change: Change) -> std::io::Result<()> {
    plain(&change.source, false)?;
    plain(
        change
            .target_dir
            .parent()
            .ok_or_else(|| std::io::Error::other("Startup destination has no parent"))?,
        true,
    )?;
    match fs::create_dir(&change.target_dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    plain(&change.target_dir, true)?;
    if crate::content_hash::sha256(File::open(&change.source)?)? != change.sha {
        return Err(std::io::Error::other("Shortcut changed after confirmation"));
    }
    let dest = change.target_dir.join(
        change
            .source
            .file_name()
            .ok_or_else(|| std::io::Error::other("Shortcut name unavailable"))?,
    );
    crate::report_package::rename_archive(&change.source, &dest, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_an_individual_current_user_shortcut_can_be_planned_and_reversed() {
        let root = std::env::temp_dir().join(format!("windiag-startup-{}", std::process::id()));
        let user = root.join("Startup");
        let disabled = root.join("Disabled");
        fs::create_dir_all(&user).unwrap();
        let source = user.join("Fixture.lnk");
        fs::write(&source, b"shortcut fixture").unwrap();
        let mut entry = Entry {
            kind: "registry".into(),
            source: source.clone(),
            location: user.clone(),
            ordinary: true,
            name: "Fixture".into(),
            target: PathBuf::new(),
            publisher: String::new(),
            signature: String::new(),
            state: "present".into(),
        };
        assert!(plan(entry.clone(), &user, &disabled).is_err());
        entry.kind = "user_startup".into();
        move_one(plan(entry.clone(), &user, &disabled).unwrap()).unwrap();
        assert!(!source.exists());
        entry.kind = "user_disabled".into();
        entry.location = disabled.clone();
        entry.source = disabled.join("Fixture.lnk");
        move_one(plan(entry, &user, &disabled).unwrap()).unwrap();
        assert_eq!(fs::read(source).unwrap(), b"shortcut fixture");
        fs::remove_dir_all(root).unwrap();
    }
}
