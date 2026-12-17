//! Local EXPC owner gate. Password verification never goes through a shell,
//! environment variables, reports or process arguments.
mod recovery;
mod windows;
mod worker;
pub(crate) use worker::{issue_worker, take_repair_permit, validate_worker, write_repair_permit};
pub mod ui;

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, Read},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Private, installation-specific key for local records. Never include it in exports.
pub(crate) fn local_installation_id() -> Result<String> {
    String::from_utf8(windows::installation()?).map_err(|_| Error::Unavailable)
}

pub(crate) const DENIED: i32 = 77;
pub(crate) const PASSWORD_BYTES: usize = 1024;
const MIN_PASSWORD: usize = 12;
const RETRY_DELAY_SECONDS: u64 = 45;

static SESSION_AUTHORIZED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, PartialEq)]
pub enum Error {
    Invalid,
    Weak,
    Incorrect,
    Retry(u64),
    NoOwner,
    OwnerExists,
    ImportedOwnerRequired,
    RecoveryUnavailable,
    InvalidRecovery,
    Busy,
    Unavailable,
    Storage(u32),
    Platform(i32),
}
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn message(&self, ru: bool) -> String {
        let pair = match self {
            Self::Invalid => (
                "Повреждены данные авторизации.",
                "Authentication data is invalid.",
            ),
            Self::Weak => (
                "Нужно от 12 символов, до 1024 байт.",
                "Use at least 12 characters and at most 1024 bytes.",
            ),
            Self::Incorrect => ("Неверный пароль.", "Incorrect password."),
            Self::Retry(seconds) => {
                return if ru {
                    format!("Следующая попытка через {seconds} с.")
                } else {
                    format!("Retry in {seconds} s.")
                };
            }
            Self::NoOwner => (
                "Профиль владельца ещё не настроен.",
                "The owner profile has not been set up.",
            ),
            Self::OwnerExists => (
                "Профиль уже настроен. Введи действующий пароль.",
                "Enter the password for the existing owner profile.",
            ),
            Self::ImportedOwnerRequired => (
                "Для этого комплекта нужен исходный профиль владельца.",
                "This portable kit requires its original owner profile.",
            ),
            Self::RecoveryUnavailable => (
                "Резервный ключ не настроен. Служба восстановления EXPC не подключена.",
                "No backup key is enrolled. EXPC recovery service is unavailable.",
            ),
            Self::InvalidRecovery => (
                "Неверный или использованный резервный ключ.",
                "Invalid or already used backup key.",
            ),
            Self::Busy => (
                "Другая проверка входа ещё выполняется.",
                "Another sign-in check is running.",
            ),
            Self::Unavailable => (
                "Защищённое хранилище Windows недоступно.",
                "Windows protected storage is unavailable.",
            ),
            Self::Storage(code) => {
                return if ru {
                    format!("Хранилище Windows: ошибка {code}.")
                } else {
                    format!("Windows storage error {code}.")
                };
            }
            Self::Platform(code) => {
                return if ru {
                    format!("Ключ TPM: ошибка 0x{:08X}.", *code as u32)
                } else {
                    format!("TPM key error 0x{:08X}.", *code as u32)
                };
            }
        };
        if ru { pair.0.into() } else { pair.1.into() }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Verifier {
    schema: u8,
    id: [u8; 16],
    epoch: [u8; 16],
    salt: [u8; 16],
    hash: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    verifier: Verifier,
    failures: u8,
    retry_at: u64,
    #[serde(default)]
    recovery: Option<[u8; 32]>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    verifier: [u8; 16],
    epoch: [u8; 16],
    machine: Vec<u8>,
    platform: Option<windows::PlatformKey>,
}

#[derive(Clone, Copy)]
pub enum Account {
    Setup,
    Import,
    Password,
    Trusted,
}

impl Verifier {
    fn new(password: &str, previous_id: Option<[u8; 16]>) -> Result<Self> {
        if password.chars().count() < MIN_PASSWORD || password.len() > PASSWORD_BYTES {
            return Err(Error::Weak);
        }
        let salt = windows::random()?;
        let hash = derive(password, &salt)?;
        Ok(Self {
            schema: 1,
            id: if let Some(id) = previous_id {
                id
            } else {
                windows::random()?
            },
            epoch: windows::random()?,
            salt,
            hash: *hash,
        })
    }

    fn valid(&self) -> bool {
        self.schema == 1
            && self.id != [0; 16]
            && self.epoch != [0; 16]
            && self.salt != [0; 16]
            && self.hash != [0; 32]
    }

    fn matches(&self, password: &str) -> Result<bool> {
        if password.len() > PASSWORD_BYTES || !self.valid() {
            return Err(Error::Invalid);
        }
        Ok(bool::from(self.hash.ct_eq(&*derive(password, &self.salt)?)))
    }
}

fn derive(password: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|_| Error::Invalid)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = Zeroizing::new([0; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, &mut *output)
        .map_err(|_| Error::Invalid)?;
    Ok(output)
}

#[cfg(feature = "development")]
fn initialize_test_identity() -> Result<()> {
    windows::sync(|| {
        if Owner::load()?.is_none() {
            // Never provision a real password, trust credential or portable binding.
            Owner {
                verifier: Verifier {
                    schema: 1,
                    id: windows::random()?,
                    epoch: windows::random()?,
                    salt: windows::random()?,
                    hash: windows::random()?,
                },
                failures: 0,
                retry_at: 0,
                recovery: None,
            }
            .save()?;
        }
        Ok(())
    })
}
impl Owner {
    fn load() -> Result<Option<Self>> {
        let Some(bytes) = windows::owner()? else {
            return Ok(None);
        };
        let owner: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        if !owner.verifier.valid() || owner.failures > 5 {
            return Err(Error::Invalid);
        }
        Ok(Some(owner))
    }

    fn save(&self) -> Result<()> {
        windows::save_owner(&serde_json::to_vec(self).map_err(|_| Error::Invalid)?)
    }

    fn verify(&mut self, password: &str, now: u64) -> Result<()> {
        if self.retry_at > now {
            return Err(Error::Retry(self.retry_at.saturating_sub(now)));
        }
        if self.verifier.matches(password)? {
            self.failures = 0;
            self.retry_at = 0;
            return Ok(());
        }
        self.failures = self.failures.saturating_add(1).min(5);
        if self.failures == 5 {
            self.retry_at = now.saturating_add(RETRY_DELAY_SECONDS);
            return Err(Error::Retry(RETRY_DELAY_SECONDS));
        }
        Err(Error::Incorrect)
    }
}

impl Trust {
    fn load() -> Result<Option<Self>> {
        let Some(blob) = windows::trust()? else {
            return Ok(None);
        };
        if blob.is_empty() {
            return Ok(None);
        }
        let mut raw = windows::seal(&blob, true)?;
        let parsed = serde_json::from_slice(&raw).map_err(|_| Error::Invalid);
        raw.zeroize();
        parsed.map(Some)
    }

    fn binds(&self, owner: &Verifier, machine: &[u8]) -> bool {
        self.verifier == owner.id && self.epoch == owner.epoch && self.machine == machine
    }
    fn valid(&self, owner: &Verifier) -> bool {
        windows::installation().is_ok_and(|machine| self.binds(owner, &machine))
            && self.platform.as_ref().is_none_or(windows::prove_platform)
    }
}

pub fn session() -> bool {
    SESSION_AUTHORIZED.load(Ordering::Acquire)
}
pub fn mark_authorized() {
    SESSION_AUTHORIZED.store(true, Ordering::Release);
}

pub(crate) fn windows_build() -> Option<u32> {
    windows::build()
}

pub fn account(force_prompt: bool) -> Result<Account> {
    let bound = recovery::marker()?;
    let Some(owner) = Owner::load()? else {
        return Ok(if bound.is_some() {
            Account::Import
        } else {
            Account::Setup
        });
    };
    recovery::check_owner(bound, &owner.verifier.id)?;
    if !force_prompt
        && Trust::load()
            .ok()
            .flatten()
            .is_some_and(|token| token.valid(&owner.verifier))
    {
        if bound.is_none() {
            recovery::bind(&owner.verifier.id)?;
        }
        return Ok(Account::Trusted);
    }
    Ok(Account::Password)
}

pub fn trusted() -> bool {
    matches!(account(false), Ok(Account::Trusted))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn set_trust(owner: &Verifier) -> Result<()> {
    let old = Trust::load().ok().flatten();
    let token = Trust {
        verifier: owner.id,
        epoch: owner.epoch,
        machine: windows::installation()?,
        platform: windows::create_platform()?,
    };
    let raw = Zeroizing::new(serde_json::to_vec(&token).map_err(|_| Error::Invalid)?);
    let result = windows::seal(&raw, false).and_then(|sealed| windows::save_trust(&sealed));
    if result.is_ok() {
        windows::revoke_platform(old.as_ref().and_then(|value| value.platform.as_ref()));
    } else {
        windows::revoke_platform(token.platform.as_ref());
    }
    result
}

/// Return an optional trust failure separately: password authentication already succeeded.
pub fn authenticate(password: &str, remember: bool) -> Result<Option<Error>> {
    windows::sync(|| {
        let mut owner = Owner::load()?.ok_or(Error::NoOwner)?;
        recovery::check_owner(recovery::marker()?, &owner.verifier.id)?;
        let result = owner.verify(password, now());
        owner.save()?;
        result?;
        recovery::bind(&owner.verifier.id)?;
        Ok(remember.then(|| set_trust(&owner.verifier).err()).flatten())
    })
}

pub fn setup(password: &str, imported: Option<&Path>, remember: bool) -> Result<Option<Error>> {
    windows::sync(|| {
        if Owner::load()?.is_some() {
            return Err(Error::OwnerExists);
        }
        let bound = recovery::marker()?;
        if bound.is_some() && imported.is_none() {
            return Err(Error::ImportedOwnerRequired);
        }
        let verifier = if let Some(path) = imported {
            let file = std::fs::File::open(path).map_err(|_| Error::Unavailable)?;
            let mut bytes = Zeroizing::new(Vec::new());
            file.take(8193)
                .read_to_end(&mut bytes)
                .map_err(|_| Error::Unavailable)?;
            if bytes.len() > 8192 {
                return Err(Error::Invalid);
            }
            let value: Verifier = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
            recovery::check_owner(bound, &value.id)?;
            if !value.matches(password)? {
                return Err(Error::Incorrect);
            }
            value
        } else {
            Verifier::new(password, None)?
        };
        let owner = Owner {
            verifier,
            failures: 0,
            retry_at: 0,
            recovery: None,
        };
        owner.save()?;
        recovery::bind(&owner.verifier.id)?;
        Ok(remember.then(|| set_trust(&owner.verifier).err()).flatten())
    })
}

pub fn replace(current: &str, new_password: &str) -> Result<()> {
    windows::sync(|| {
        let mut owner = Owner::load()?.ok_or(Error::NoOwner)?;
        let result = owner.verify(current, now());
        owner.save()?;
        result?;
        owner.verifier = Verifier::new(new_password, Some(owner.verifier.id))?;
        owner.recovery = None;
        owner.save()?;
        revoke()
    })
}

pub fn export_owner(current: &str, target: &Path) -> Result<()> {
    use std::io::Write;
    windows::sync(|| {
        let mut owner = Owner::load()?.ok_or(Error::NoOwner)?;
        let result = owner.verify(current, now());
        owner.save()?;
        result?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target)
            .map_err(|e| Error::Storage(e.raw_os_error().unwrap_or(1) as u32))?;
        let raw = Zeroizing::new(serde_json::to_vec(&owner.verifier).map_err(|_| Error::Invalid)?);
        file.write_all(&raw)
            .and_then(|_| file.sync_all())
            .map_err(|e| Error::Storage(e.raw_os_error().unwrap_or(1) as u32))
    })
}

pub fn create_recovery_key(password: &str) -> Result<Zeroizing<String>> {
    windows::sync(|| {
        let mut owner = Owner::load()?.ok_or(Error::NoOwner)?;
        recovery::check_owner(recovery::marker()?, &owner.verifier.id)?;
        let ok = owner.verify(password, now());
        owner.save()?;
        ok?;
        let code = Zeroizing::new(windows::random::<32>()?);
        owner.recovery = Some(recovery::hash(&owner.verifier.id, &*code)?);
        owner.save()?;
        Ok(Zeroizing::new(hex(&*code)))
    })
}

pub fn recover_with_key(code: &str, password: &str) -> Result<()> {
    windows::sync(|| {
        let mut owner = Owner::load()?.ok_or(Error::NoOwner)?;
        recovery::check_owner(recovery::marker()?, &owner.verifier.id)?;
        let result = recovery::replace_with_key(&mut owner, code, password, now());
        owner.save()?;
        result?;
        revoke()
    })
}

pub fn revoke() -> Result<()> {
    let old = Trust::load().ok().flatten();
    windows::save_trust(&[])?;
    windows::revoke_platform(old.as_ref().and_then(|value| value.platform.as_ref()));
    Ok(())
}

pub fn cli_gate(password_in_stdin: bool) -> bool {
    if !password_in_stdin {
        return trusted();
    }
    let mut buffer = Zeroizing::new(Vec::new());
    if std::io::stdin()
        .lock()
        .take((PASSWORD_BYTES + 3) as u64)
        .read_until(b'\n', &mut buffer)
        .is_err()
    {
        return false;
    }
    while matches!(buffer.last(), Some(b'\r' | b'\n')) {
        buffer.pop();
    }
    std::str::from_utf8(&buffer)
        .ok()
        .is_some_and(|password| authenticate(password, false).is_ok())
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_uses_individual_salt_and_retry_after_five_errors() {
        let pass = "temporary local fixture";
        let first = Verifier::new(pass, None).unwrap();
        let second = Verifier::new(pass, None).unwrap();
        assert_ne!(first.hash, second.hash);
        let mut owner = Owner {
            verifier: first,
            failures: 4,
            retry_at: 0,
            recovery: None,
        };
        assert_eq!(owner.verify("wrong", 10), Err(Error::Retry(45)));
        assert_eq!(owner.verify(pass, 20), Err(Error::Retry(35)));
        assert_eq!(owner.verify(pass, 55), Ok(()));
        assert_eq!(owner.failures, 0);
    }

    #[test]
    fn dpapi_current_user_round_trip_and_tamper() {
        let test = windows::random::<32>().unwrap();
        let sealed = windows::seal(&test, false).unwrap();
        assert_ne!(sealed.as_slice(), test.as_slice());
        assert_eq!(windows::seal(&sealed, true).unwrap(), test);
        let mut foreign = sealed;
        let at = foreign.len() / 2;
        foreign[at] ^= 1;
        assert!(windows::seal(&foreign, true).is_err());
    }

    #[test]
    fn machine_binding_revoked_by_password_change_even_without_tpm() {
        let mut verifier = Verifier {
            schema: 1,
            id: [1; 16],
            epoch: [2; 16],
            salt: [3; 16],
            hash: [4; 32],
        };
        let token = Trust {
            verifier: verifier.id,
            epoch: verifier.epoch,
            machine: b"fixture-pc".to_vec(),
            platform: None,
        };
        assert!(token.binds(&verifier, b"fixture-pc"));
        assert!(!token.binds(&verifier, b"different-pc"));
        verifier.epoch = [3; 16];
        assert!(!token.binds(&verifier, b"fixture-pc"));
    }
}
