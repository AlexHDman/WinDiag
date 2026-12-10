use super::Published;
use crate::content_hash;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

const DIRECTORY: &str = ".md-sessions";

#[derive(Deserialize, Serialize)]
struct Receipt {
    name: String,
    session: String,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    candidate: Option<Published>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<Published>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outcome: Option<String>,
    #[serde(default)]
    interrupted: bool,
}

pub(super) struct Owner {
    _lock: File,
    path: PathBuf,
    name: String,
    session: String,
}

impl Owner {
    pub(super) fn new(root: &Path, path: &Path, session: &str) -> io::Result<Self> {
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| io::Error::other("Invalid report filename"))?;
        let dir = root.join(DIRECTORY);
        fs::create_dir_all(&dir)?;
        if !ordinary_directory(&dir) {
            return Err(io::Error::other("Invalid Markdown receipt directory"));
        }
        let key = content_hash::sha256(format!("{name}\0{session}").as_bytes())?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .create_new(true)
            .open(dir.join(format!("{key}.lock")))?;
        Ok(Self {
            _lock: lock,
            path: dir.join(format!("{key}.json")),
            name: name.to_owned(),
            session: session.to_owned(),
        })
    }

    // The atomic report rename, followed by a matching digest, is the commit point.
    // Persist both digests first so receipt failure cannot clobber a verified report.
    pub(super) fn prepare(
        &self,
        candidate: &Published,
        previous: Option<&Published>,
    ) -> io::Result<()> {
        let receipt = Receipt {
            name: self.name.clone(),
            session: self.session.clone(),
            sha256: candidate.hash.clone(),
            candidate: Some(candidate.clone()),
            previous: previous.cloned(),
            outcome: Some("PUBLISHED_IF_TARGET_MATCHES_SHA256".to_owned()),
            interrupted: false,
        };
        store_receipt(&self.path, &receipt)
    }
}

fn store_receipt(path: &Path, receipt: &Receipt) -> io::Result<()> {
    super::write_atomic(path, path.exists(), |file| {
        serde_json::to_writer(&mut *file, receipt)?;
        file.write_all(b"\n")
    })
}

fn ordinary_directory(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.is_dir() && m.file_attributes() & 0x400 == 0)
}
fn ordinary_file(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.file_attributes() & 0x400 == 0)
}
fn report_name(name: &str) -> Option<&Path> {
    let path = Path::new(name);
    let mut iter = path.components();
    (name.ends_with(".AI.md")
        && matches!(iter.next(), Some(Component::Normal(_)))
        && iter.next().is_none())
    .then_some(path)
}

/// Exclusive receipt access establishes that the report's owning writer is gone.
/// A file with changed contents or an inaccessible receipt remains untouched.
pub(crate) fn recover(root: &Path) -> usize {
    let receipts = root.join(DIRECTORY);
    if !ordinary_directory(&receipts) {
        return 0;
    }
    let Ok(entries) = fs::read_dir(receipts) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .filter(|entry| recover_one(root, &entry.path()).unwrap_or(false))
        .count()
}

fn recover_one(root: &Path, receipt: &Path) -> io::Result<bool> {
    if !ordinary_file(receipt) {
        return Ok(false);
    }
    let lock_path = receipt.with_extension("lock");
    let lock = if lock_path.exists() {
        if !ordinary_file(&lock_path) {
            return Ok(false);
        }
        let Ok(handle) = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(lock_path)
        else {
            return Ok(false);
        };
        Some(handle)
    } else {
        None
    };
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .share_mode(if lock.is_some() { 1 } else { 0 });
    let Ok(marker) = options.open(receipt) else {
        return Ok(false);
    };
    let mut text = String::new();
    (&marker).take(24_577).read_to_string(&mut text)?;
    let receipt_path = receipt;
    let mut receipt: Receipt = serde_json::from_str(&text)?;
    if receipt.interrupted {
        return Ok(false);
    }
    let Some(name) = report_name(&receipt.name) else {
        return Ok(false);
    };
    if receipt.sha256.len() != 64 || receipt.session.is_empty() {
        return Ok(false);
    }
    let path: PathBuf = root.join(name);
    if !ordinary_file(&path) {
        return Ok(false);
    }
    let mut input = File::open(&path)?;
    // The state marker is in the fixed, bounded session header. Closed reports
    // do not need to be hashed and read in full at every application startup.
    let mut prefix = Vec::new();
    (&mut input).take(16 * 1024).read_to_end(&mut prefix)?;
    let prefix = String::from_utf8_lossy(&prefix);
    let header = prefix.split("\n## 01.").next().unwrap_or("");
    if header.lines().any(|row| {
        matches!(
            row,
            "| Session State | FINALIZED |" | "| Session State | INTERRUPTED |"
        )
    }) {
        return Ok(false);
    }
    input.seek(SeekFrom::Start(0))?;
    let hash = content_hash::sha256(&mut input)?;
    if hash != receipt.sha256 && receipt.previous.as_ref().is_none_or(|old| old.hash != hash) {
        return Ok(false);
    }
    if receipt.candidate.is_some() && lock.is_some() {
        drop(marker);
        receipt.interrupted = true;
        store_receipt(receipt_path, &receipt)?;
        return Ok(true);
    }
    input.seek(SeekFrom::Start(0))?;
    let mut current = String::new();
    input.read_to_string(&mut current)?;
    drop(input);
    let header = current.split("\n## 01.").next().unwrap_or("");
    if !header.starts_with("# EXPC WinDiag Diagnostic Report")
        || !header
            .lines()
            .any(|line| line == format!("| Сессия | {} |", super::Cell(&receipt.session)))
        || !header.contains("| Session State | OPEN |")
    {
        return Ok(false);
    }
    let header = header.replacen(
        "| Session State | OPEN |",
        "| Session State | INTERRUPTED |",
        1,
    );
    let header_len = current.find("\n## 01.").unwrap_or(current.len());
    super::write_atomic(&path, true, |file| {
        file.write_all(header.as_bytes())?;
        writeln!(
            file,
            "\nПоследняя успешная запись сохранена. Активный экземпляр этого сеанса отсутствует."
        )?;
        file.write_all(&current.as_bytes()[header_len..])
    })?;
    drop(marker);
    Ok(true)
}
