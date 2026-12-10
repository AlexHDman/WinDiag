//! Inventories and confirmed Windows-managed maintenance.
use super::files::{self, Control, Outcome, Progress};
use serde::Deserialize;
use std::{
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default, Deserialize)]
pub(super) struct Servicing {
    pub pending_restart: Option<bool>,
    pub delivery_total: Option<usize>,
    pub delivery_complete: Option<usize>,
    #[serde(default)]
    pub delivery_objects: Vec<DeliveryItem>,
    #[serde(default)]
    pub delivery_cleanup: bool,
}
pub(super) const READ_SERVICES: &str = r#"
$r=[ordered]@{pending_restart=$null;delivery_total=$null;delivery_complete=$null;delivery_objects=@();delivery_cleanup=$false}
try {
    $r.pending_restart=(Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' -ErrorAction Stop) -or
        (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -ErrorAction Stop)
} catch {}
try {
    $d=@(DeliveryOptimization\Get-DeliveryOptimizationStatus -ErrorAction Stop)
    $r.delivery_total=$d.Count
    $r.delivery_complete=@($d | Where-Object { $_.Status -eq 'Complete' }).Count
    $r.delivery_cleanup=$null -ne (Get-Command 'DeliveryOptimization\Delete-DeliveryOptimizationCache' -ErrorAction SilentlyContinue)
    $r.delivery_objects=@($d | Where-Object { $_.Status -eq 'Complete' -and ([string]$_.FileId) -match '^[A-Fa-f0-9-]{16,96}$' } |
        Select-Object -First 256 | ForEach-Object {
            [ordered]@{id=[string]$_.FileId;bytes=[uint64]$_.TotalBytes}
        })
} catch {}
'WSD_MAINT_SERVICING '+($r | ConvertTo-Json -Compress)
"#;
pub(super) fn servicing() -> Servicing {
    crate::ps_exec::run_powershell("powershell.exe", READ_SERVICES, Duration::from_secs(10))
        .ok()
        .and_then(|output| {
            crate::ps_exec::marked_line(&output, "WSD_MAINT_SERVICING ")
                .and_then(|line| serde_json::from_str(line).ok())
        })
        .unwrap_or_default()
}

pub(super) fn recycle(drive: &Path) -> Option<(u64, u64)> {
    let mut info = windows_sys::Win32::UI::Shell::SHQUERYRBINFO::default();
    info.cbSize = std::mem::size_of_val(&info) as u32;
    let wide: Vec<_> = drive.as_os_str().encode_wide().chain(Some(0)).collect();
    let result =
        unsafe { windows_sys::Win32::UI::Shell::SHQueryRecycleBinW(wide.as_ptr(), &mut info) };
    (result >= 0 && info.i64Size >= 0 && info.i64NumItems >= 0)
        .then_some((info.i64NumItems as u64, info.i64Size as u64))
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RecycleItem {
    stored: PathBuf,
    original: PathBuf,
    name: String,
    extension: String,
    bytes: u64,
    folder: bool,
    file_system: bool,
}

impl RecycleItem {
    pub(super) fn display_name(&self) -> String {
        self.original.join(&self.name).display().to_string()
    }
}

const READ_RECYCLE: &str = r#"
$ErrorActionPreference='Stop'
$bin=(New-Object -ComObject Shell.Application).NameSpace(10)
if($null -eq $bin){throw 'Recycle Bin inventory unavailable'}
$items=$bin.Items()
if($items.Count -gt 4096){throw 'Recycle Bin inventory exceeds limit'}
$rows=@(foreach($item in $items){
  [ordered]@{
    stored=[string]$item.Path
    original=[string]$item.ExtendedProperty('System.Recycle.DeletedFrom')
    name=[string]$item.Name
    extension=[string]$item.ExtendedProperty('System.FileExtension')
    bytes=[uint64]$item.Size
    folder=[bool]$item.IsFolder
    file_system=[bool]$item.IsFileSystem
  }
})
'WSD_RECYCLE '+(ConvertTo-Json -InputObject $rows -Depth 3 -Compress)
"#;

fn protected_recycled(item: &RecycleItem) -> bool {
    if item.folder || !item.file_system || !item.original.is_absolute() {
        return true;
    }
    let mut name = std::path::Path::new(&item.name).components();
    if !matches!(name.next(), Some(std::path::Component::Normal(_))) || name.next().is_some() {
        return true;
    }
    let ext = &item.extension;
    if ext.is_empty()
        || !ext.starts_with('.')
        || !ext[1..].bytes().all(|ch| ch.is_ascii_alphanumeric())
    {
        return true;
    }
    let title = item.original.join(&item.name);
    files::protected(&title)
        || files::protected(&item.original.join(format!("{}{}", item.name, ext)))
}

fn recycle_inventory(drive: &Path, count: u64, bytes: u64) -> Result<Vec<RecycleItem>, String> {
    let out =
        crate::ps_exec::run_powershell("powershell.exe", READ_RECYCLE, Duration::from_secs(10))
            .map_err(|_| "RECYCLE_UNAVAILABLE")?;
    let line = crate::ps_exec::marked_line(&out, "WSD_RECYCLE ").ok_or("RECYCLE_UNAVAILABLE")?;
    let rows: Vec<RecycleItem> = serde_json::from_str(line).map_err(|_| "RECYCLE_UNAVAILABLE")?;
    let bin = drive.join("$Recycle.Bin");
    let mut selected: Vec<_> = rows
        .into_iter()
        .filter(|item| {
            item.stored
                .components()
                .next()
                .is_some_and(|prefix| drive.components().next() == Some(prefix))
        })
        .collect();
    selected.sort_unstable();
    if selected.len() as u64 != count
        || selected.iter().map(|item| item.bytes).sum::<u64>() != bytes
        || selected
            .windows(2)
            .any(|pair| pair[0].stored == pair[1].stored)
        || selected.iter().any(|item| !item.stored.starts_with(&bin))
    {
        return Err("RECYCLE_UNAVAILABLE".into());
    }
    if selected.iter().any(protected_recycled) {
        return Err("RECYCLE_PROTECTED".into());
    }
    Ok(selected)
}

pub(super) fn prepare_recycle(drive: PathBuf) -> Result<Plan, String> {
    if !exact_local_drive(&drive) {
        return Err("RECYCLE_UNAVAILABLE".into());
    }
    let (count, bytes) = recycle(&drive).ok_or("RECYCLE_UNAVAILABLE")?;
    if count == 0 {
        return Err("RECYCLE_EMPTY".into());
    }
    let items = recycle_inventory(&drive, count, bytes)?;
    Ok(Plan::Recycle {
        drive,
        count,
        bytes,
        items,
    })
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(super) struct DeliveryItem {
    pub id: String,
    pub bytes: u64,
}

#[derive(Clone)]
pub(super) enum Plan {
    Recycle {
        drive: PathBuf,
        count: u64,
        bytes: u64,
        items: Vec<RecycleItem>,
    },
    Delivery {
        drive: PathBuf,
        items: Vec<DeliveryItem>,
    },
}
impl Plan {
    pub fn rule(&self) -> &'static str {
        match self {
            Self::Recycle { .. } => "recycle",
            Self::Delivery { .. } => "delivery-optimization",
        }
    }
    pub fn totals(&self) -> (u64, u64) {
        match self {
            Self::Recycle { count, bytes, .. } => (*count, *bytes),
            Self::Delivery { items, .. } => (
                items.len() as u64,
                items.iter().map(|x| x.bytes).fold(0, u64::saturating_add),
            ),
        }
    }
    fn drive(&self) -> &Path {
        match self {
            Self::Recycle { drive, .. } | Self::Delivery { drive, .. } => drive,
        }
    }
}
fn valid_id(id: &str) -> bool {
    (16..=96).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}
fn exact_local_drive(path: &Path) -> bool {
    files::volume(path).as_deref() == Some(path)
}

pub(super) fn run(plan: Plan, control: &Control, mut progress: impl FnMut(Progress)) -> Outcome {
    let start = Instant::now();
    let (total, bytes) = plan.totals();
    let mut outcome = Outcome {
        chosen_logical_bytes: bytes,
        ..Outcome::default()
    };
    if !exact_local_drive(plan.drive()) || !control.proceed() {
        outcome.skipped = total;
        outcome
            .errors
            .push("Local drive unavailable or operation cancelled".into());
        return outcome;
    }
    let before = files::free_bytes(plan.drive());
    match &plan {
        Plan::Recycle {
            drive,
            count,
            bytes,
            items,
        } => {
            if *count == 0
                || recycle_inventory(drive, *count, *bytes).as_ref() != Ok(items)
                || recycle(drive) != Some((*count, *bytes))
                || !control.proceed()
            {
                outcome.skipped = *count;
                outcome
                    .errors
                    .push("Recycle Bin inventory changed; scan again".into());
            } else {
                let wide: Vec<_> = drive.as_os_str().encode_wide().chain(Some(0)).collect();
                use windows_sys::Win32::UI::Shell::{
                    SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHEmptyRecycleBinW,
                };
                let result = unsafe {
                    SHEmptyRecycleBinW(
                        std::ptr::null_mut(),
                        wide.as_ptr(),
                        SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
                    )
                };
                if let Some((remaining, remaining_bytes)) = recycle(drive) {
                    outcome.removed = count.saturating_sub(remaining);
                    outcome.deleted_logical_bytes = bytes.saturating_sub(remaining_bytes);
                } else {
                    outcome
                        .errors
                        .push("Post-operation query unavailable".into());
                }
                outcome.skipped = count.saturating_sub(outcome.removed);
                if result != 0 {
                    outcome.errors.push(format!(
                        "SHEmptyRecycleBinW HRESULT 0x{:08X}",
                        result as u32
                    ));
                }
            }
        }
        Plan::Delivery { items, .. } => {
            for (index, item) in items.iter().enumerate() {
                if !control.proceed() {
                    outcome.stopped = true;
                    break;
                }
                match delivery_item(item) {
                    Ok(()) => {
                        outcome.removed += 1;
                        outcome.deleted_logical_bytes =
                            outcome.deleted_logical_bytes.saturating_add(item.bytes);
                    }
                    Err(err) => {
                        outcome.skipped += 1;
                        if outcome.errors.len() < 30 {
                            outcome.errors.push(err);
                        }
                    }
                }
                progress(Progress {
                    checked: index as u64 + 1,
                    found: outcome.removed,
                    bytes: outcome.deleted_logical_bytes,
                    elapsed: start.elapsed(),
                    action: "delivery-optimization".into(),
                });
            }
        }
    }
    if let Some((b, a)) = before.zip(files::free_bytes(plan.drive())) {
        let delta = (i128::from(a) - i128::from(b))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        outcome
            .volume_free_delta_bytes
            .insert(plan.drive().display().to_string(), delta);
    }
    outcome.elapsed_ms = start.elapsed().as_millis() as u64;
    outcome
}

fn delivery_script(item: &DeliveryItem) -> Option<String> {
    if !valid_id(&item.id) {
        return None;
    }
    Some(format!(
        r#"
$ErrorActionPreference='Stop'
$id='{id}'; $size=[uint64]{size}
$match=@(DeliveryOptimization\Get-DeliveryOptimizationStatus -ErrorAction Stop | Where-Object {{ $_.FileId -eq $id }})
if($match.Count -ne 1 -or $match[0].Status -ne 'Complete' -or [uint64]$match[0].TotalBytes -ne $size) {{
    'WSD_DELIVERY PREVIEW_CHANGED'
    return
}}
DeliveryOptimization\Delete-DeliveryOptimizationCache -FileId $id -Force -ErrorAction Stop
$after=@(DeliveryOptimization\Get-DeliveryOptimizationStatus -ErrorAction Stop | Where-Object {{ $_.FileId -eq $id }})
if($after.Count -eq 0) {{ 'WSD_DELIVERY VERIFIED_REMOVED' }}else{{'WSD_DELIVERY STILL_PRESENT'}}
"#,
        id = item.id,
        size = item.bytes
    ))
}

fn delivery_item(item: &DeliveryItem) -> Result<(), String> {
    let script = delivery_script(item).ok_or("Invalid Delivery Optimization file id")?;
    let text = crate::ps_exec::run_powershell("powershell.exe", &script, Duration::from_secs(20))
        .map_err(|error| error.to_string())?;
    match crate::ps_exec::marked_line(&text, "WSD_DELIVERY ") {
        Some("VERIFIED_REMOVED") => Ok(()),
        Some("PREVIEW_CHANGED") => Err("Delivery Optimization preview changed; scan again".into()),
        Some("STILL_PRESENT") => Err("Windows retained the cache item".into()),
        _ => Err("Delivery Optimization result unverified".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recycle_protection_uses_original_location_and_even_hidden_extensions() {
        let mut entry = RecycleItem {
            stored: r"C:\$Recycle.Binixture\$R0.txt".into(),
            original: r"C:\Temp".into(),
            name: "old".into(),
            extension: ".txt".into(),
            bytes: 1,
            folder: false,
            file_system: true,
        };
        assert!(!protected_recycled(&entry));
        entry.extension = ".zip".into();
        assert!(protected_recycled(&entry));
        entry.extension = ".txt".into();
        entry.original = r"C:\Reports".into();
        assert!(protected_recycled(&entry));
        entry.original = r"C:\Temp".into();
        entry.folder = true;
        assert!(protected_recycled(&entry));
    }

    #[test]
    fn delivery_requires_exact_id_preview_and_verifies_removal_without_pinned_files() {
        let good = DeliveryItem {
            id: "2d12a4f34c56c230".into(),
            bytes: 101,
        };
        let script = delivery_script(&good).unwrap();
        assert!(script.contains("Delete-DeliveryOptimizationCache -FileId $id -Force"));
        assert!(script.contains("PREVIEW_CHANGED") && script.contains("VERIFIED_REMOVED"));
        assert!(!script.contains("-IncludePinnedFiles"));
        assert!(
            delivery_script(&DeliveryItem {
                id: "111' -- invalid".into(),
                bytes: 0
            })
            .is_none()
        );
        assert!(!exact_local_drive(Path::new("")));
    }
}
