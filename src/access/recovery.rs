use super::{Error, Owner, RETRY_DELAY_SECONDS, Result, Verifier};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(not(feature = "development"))]
const MARKER: &str = "WinDiag.owner-binding";
#[cfg(feature = "development")]
const MARKER: &str = "Development.owner-binding";

fn binding_path() -> Result<PathBuf> {
    let path = std::env::current_exe().map_err(|_| Error::Unavailable)?;
    Ok(path.parent().ok_or(Error::Unavailable)?.join(MARKER))
}
fn load(path: &Path) -> Result<Option<[u8; 16]>> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Storage(e.raw_os_error().unwrap_or(1) as u32)),
    };
    let mut bytes = Vec::new();
    (&mut file)
        .take(25)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Invalid)?;
    if bytes.len() != 24 || &bytes[..8] != b"EXPCOW31" {
        return Err(Error::Invalid);
    }
    let id: [u8; 16] = bytes[8..].try_into().map_err(|_| Error::Invalid)?;
    if id == [0; 16] {
        return Err(Error::Invalid);
    }
    Ok(Some(id))
}

pub(super) fn check_owner(binding: Option<[u8; 16]>, owner: &[u8; 16]) -> Result<()> {
    if binding.is_some_and(|id| id != *owner) {
        Err(Error::ImportedOwnerRequired)
    } else {
        Ok(())
    }
}
pub(super) fn marker() -> Result<Option<[u8; 16]>> {
    load(&binding_path()?)
}
pub(super) fn bind(owner: &[u8; 16]) -> Result<()> {
    bind_at(&binding_path()?, owner)
}
fn bind_at(path: &Path, owner: &[u8; 16]) -> Result<()> {
    let before = load(path)?;
    check_owner(before, owner)?;
    if before.is_some() {
        return Ok(());
    }
    let stage = path.with_extension(format!(
        "owner-binding-{}-{}.stage",
        std::process::id(),
        super::now()
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&stage)
        .map_err(|e| Error::Storage(e.raw_os_error().unwrap_or(1) as u32))?;
    let stored = file
        .write_all(b"EXPCOW31")
        .and_then(|()| file.write_all(owner))
        .and_then(|()| file.sync_all());
    drop(file);
    let result = stored.and_then(|()| crate::report_package::rename_archive(&stage, path, false));
    if let Err(e) = result {
        let _ = fs::remove_file(stage);
        return if e.kind() == std::io::ErrorKind::AlreadyExists {
            check_owner(load(path)?, owner)
        } else {
            Err(Error::Storage(e.raw_os_error().unwrap_or(1) as u32))
        };
    }
    Ok(())
}

pub(super) fn hash(owner: &[u8; 16], key: &[u8; 32]) -> Result<[u8; 32]> {
    let mut data = Zeroizing::new([0u8; 64]);
    data[..16].copy_from_slice(b"EXPC recovery 31");
    data[16..32].copy_from_slice(owner);
    data[32..].copy_from_slice(key);
    let digest = Zeroizing::new(
        crate::content_hash::sha256(data.as_slice()).map_err(|_| Error::Unavailable)?,
    );
    decode::<32>(&digest).ok_or(Error::Invalid)
}

fn decode<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let hex = hex.trim();
    if hex.len() != N * 2 || !hex.is_ascii() {
        return None;
    }
    let mut result = [0u8; N];
    for (i, v) in result.iter_mut().enumerate() {
        *v = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(result)
}

pub(super) fn replace_with_key(
    owner: &mut Owner,
    code: &str,
    password: &str,
    now: u64,
) -> Result<()> {
    if owner.retry_at > now {
        return Err(Error::Retry(owner.retry_at - now));
    }
    let stored = owner.recovery.ok_or(Error::RecoveryUnavailable)?;
    let valid = if let Some(key) = decode::<32>(code) {
        let key = Zeroizing::new(key);
        bool::from(stored.ct_eq(&hash(&owner.verifier.id, &key)?))
    } else {
        false
    };
    if !valid {
        owner.failures = owner.failures.saturating_add(1).min(5);
        if owner.failures == 5 {
            owner.retry_at = now.saturating_add(RETRY_DELAY_SECONDS);
        }
        return Err(Error::InvalidRecovery);
    }
    let replacement = Verifier::new(password, Some(owner.verifier.id))?;
    owner.verifier = replacement;
    owner.recovery = None;
    owner.failures = 0;
    owner.retry_at = 0;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::hex;
    #[test]
    fn marker_keeps_its_original_owner_when_copied_and_fails_closed() {
        let tmp = std::env::temp_dir().join(format!("windiag-kit-{}", std::process::id()));
        fs::create_dir(&tmp).unwrap();
        let original = tmp.join("before");
        let copied = tmp.join("after");
        bind_at(&original, &[4; 16]).unwrap();
        fs::copy(&original, &copied).unwrap();
        assert!(bind_at(&copied, &[5; 16]).is_err());
        assert_eq!(load(&copied).unwrap(), Some([4; 16]));
        fs::write(&copied, b"broken").unwrap();
        assert!(load(&copied).is_err());
        fs::remove_dir_all(tmp).unwrap();
    }
    #[test]
    fn backup_key_is_one_use_and_changes_the_trust_epoch() {
        let verifier = Verifier::new("Fixture old passphrase", None).unwrap();
        let key = [7; 32];
        let mut owner = Owner {
            recovery: Some(hash(&verifier.id, &key).unwrap()),
            verifier,
            failures: 0,
            retry_at: 0,
        };
        let epoch = owner.verifier.epoch;
        assert_eq!(
            replace_with_key(&mut owner, "wrong", "Fixture new passphrase", 20),
            Err(Error::InvalidRecovery)
        );
        replace_with_key(&mut owner, &hex(&key), "Fixture new passphrase", 21).unwrap();
        assert_ne!(owner.verifier.epoch, epoch);
        assert!(owner.verifier.matches("Fixture new passphrase").unwrap());
        assert_eq!(
            replace_with_key(&mut owner, &hex(&key), "Fixture another passphrase", 22),
            Err(Error::RecoveryUnavailable)
        );
    }
}
