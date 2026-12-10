//! Short-lived broker permission bound to the signed-in process, command and
//! current Windows user. It is kept out of process arguments and report data.
use super::{Error, Owner, Result, hex, now, session, windows};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::PathBuf,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME},
    System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    },
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    action: String,
    parent: u32,
    started: u64,
    until: u64,
    epoch: [u8; 16],
}
const MAX: usize = 8192;
const TTL: u64 = 120;

pub(crate) fn issue_worker(action: &str) -> Result<String> {
    if !session() {
        return Err(Error::Unavailable);
    }
    let owner = Owner::load()?.ok_or(Error::NoOwner)?;
    let parent = std::process::id();
    let started = same_image_start(parent).ok_or(Error::Unavailable)?;
    let text = serde_json::to_vec(&Claim {
        action: action.to_owned(),
        parent,
        started,
        until: now().saturating_add(TTL),
        epoch: owner.verifier.epoch,
    })
    .map_err(|_| Error::Invalid)?;
    Ok(hex(&windows::seal(&text, false)?))
}

pub(crate) fn validate_worker(ticket: &str, action: &str, expected_parent: Option<u32>) -> bool {
    if ticket.len() > MAX || !ticket.is_ascii() || !ticket.len().is_multiple_of(2) {
        return false;
    }
    let encrypted: Option<Vec<u8>> = (0..ticket.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&ticket[i..i + 2], 16).ok())
        .collect();
    let Some(encrypted) = encrypted else {
        return false;
    };
    let Ok(raw) = windows::seal(&encrypted, true) else {
        return false;
    };
    let Ok(claim) = serde_json::from_slice::<Claim>(&raw) else {
        return false;
    };
    claim.action == action
        && claim.parent != std::process::id()
        && expected_parent.is_none_or(|p| p == claim.parent)
        && (now()..=now().saturating_add(TTL)).contains(&claim.until)
        && same_image_start(claim.parent) == Some(claim.started)
        && Owner::load()
            .ok()
            .flatten()
            .is_some_and(|owner| owner.verifier.epoch == claim.epoch)
}

fn same_image_start(id: u32) -> Option<u64> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) };
    if process.is_null() {
        return None;
    }
    let mut filename = vec![0u16; 32768];
    let mut size = filename.len() as u32;
    let mut created = FILETIME::default();
    let mut ended = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let ok = unsafe {
        let ok = QueryFullProcessImageNameW(process, 0, filename.as_mut_ptr(), &mut size) != 0
            && GetProcessTimes(process, &mut created, &mut ended, &mut kernel, &mut user) != 0;
        CloseHandle(process);
        ok
    };
    if !ok || ended.dwHighDateTime != 0 || ended.dwLowDateTime != 0 {
        return None;
    }
    let file = PathBuf::from(String::from_utf16(&filename[..size as usize]).ok()?);
    let same = file.canonicalize().ok()? == std::env::current_exe().ok()?.canonicalize().ok()?;
    same.then(|| u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

fn pending(id: &str) -> Option<PathBuf> {
    if id.is_empty()
        || id.len() > 160
        || !id
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
    {
        return None;
    }
    let root =
        PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("EXPC/WinStateDiag/AuthPending");
    Some(root.join(format!("{id}.permit")))
}
pub(crate) fn write_repair_permit(id: &str) -> Result<()> {
    let path = pending(id).ok_or(Error::Invalid)?;
    let ticket = issue_worker(&format!("repair:{id}"))?;
    fs::create_dir_all(path.parent().ok_or(Error::Invalid)?).map_err(|_| Error::Unavailable)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut file| file.write_all(ticket.as_bytes()))
        .map_err(|_| Error::Unavailable)
}
pub(crate) fn take_repair_permit(id: &str) -> bool {
    let Some(path) = pending(id) else {
        return false;
    };
    let Ok(file) = std::fs::File::open(&path) else {
        return false;
    };
    let mut ticket = String::new();
    let read = file
        .take((MAX + 1) as u64)
        .read_to_string(&mut ticket)
        .is_ok();
    let valid = read && validate_worker(&ticket, &format!("repair:{id}"), None);
    valid && fs::remove_file(path).is_ok()
}
