use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM, BCryptCloseAlgorithmProvider,
    BCryptDestroyKey, BCryptImportKeyPair, BCryptOpenAlgorithmProvider, BCryptVerifySignature,
};

const BUILTIN: &str = include_str!("../../embedded/Cleanup/rules.json");
const MAX_DATABASE: u64 = 512 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Text {
    pub ru: String,
    pub en: String,
}
impl Text {
    pub fn get(&self, ru: bool) -> &str {
        if ru { &self.ru } else { &self.en }
    }
    fn valid(&self, required: bool) -> bool {
        [&self.ru, &self.en].iter().all(|s| {
            (!required || !s.is_empty()) && s.len() <= 600 && !s.chars().any(char::is_control)
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Safe,
    Advanced,
    Expert,
    Protected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Files,
    Preview,
    Components,
    Delivery,
    Recycle,
    WindowsOld,
    Diagnostics,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Local,
    Roaming,
    Profile,
    Windows,
    Volume,
    Chrome,
    Edge,
    Opera,
    OperaGx,
    Yandex,
    Brave,
    Vivaldi,
    Firefox,
    FirefoxProfile,
}
impl Scope {
    pub fn chromium(self) -> Option<(&'static str, bool)> {
        Some(match self {
            Self::Chrome => ("Google/Chrome/User Data", false),
            Self::Edge => ("Microsoft/Edge/User Data", false),
            Self::Opera => ("Opera Software/Opera Stable", true),
            Self::OperaGx => ("Opera Software/Opera GX Stable", true),
            Self::Yandex => ("Yandex/YandexBrowser/User Data", false),
            Self::Brave => ("BraveSoftware/Brave-Browser/User Data", false),
            Self::Vivaldi => ("Vivaldi/User Data", false),
            _ => return None,
        })
    }

    pub fn blockers(self, app: &str) -> &'static [&'static str] {
        match self {
            Self::Chrome => &["chrome.exe"],
            Self::Edge => &["msedge.exe", "msedgewebview2.exe"],
            Self::Opera | Self::OperaGx => &["opera.exe", "opera_gx.exe"],
            Self::Yandex => &["browser.exe"],
            Self::Brave => &["brave.exe"],
            Self::Vivaldi => &["vivaldi.exe"],
            Self::Firefox | Self::FirefoxProfile => &["firefox.exe"],
            _ => match app {
                "Telegram Desktop" => &["telegram.exe"],
                "Discord" => &["discord.exe", "discordcanary.exe", "discordptb.exe"],
                "Microsoft Teams" => &["teams.exe", "ms-teams.exe"],
                "Steam" => &["steam.exe", "steamwebhelper.exe"],
                "Epic Games" => &["epicgameslauncher.exe", "epicwebhelper.exe"],
                "Windows" => &[
                    "msiexec.exe",
                    "setuphost.exe",
                    "trustedinstaller.exe",
                    "tiworker.exe",
                ],
                "Rust / Cargo" => &["cargo.exe", "rustc.exe"],
                "Python / pip" => &["python.exe", "pythonw.exe", "pip.exe"],
                "npm" => &["node.exe"],
                "NuGet" => &["nuget.exe", "dotnet.exe", "msbuild.exe"],
                _ => &[],
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub category: String,
    pub application: String,
    pub title: Text,
    pub description: Text,
    pub min_build: u32,
    pub max_build: Option<u32>,
    pub scope: Scope,
    pub relative: String,
    pub operation: Operation,
    objects: String,
    pub exclude: Vec<String>,
    pub min_age_days: u32,
    pub risk: Risk,
    pub selected_by_default: bool,
    pub warning: Text,
}
impl Rule {
    pub fn supports(&self, build: u32) -> bool {
        build >= self.min_build && self.max_build.is_none_or(|limit| build <= limit)
    }
    pub fn general_selection(&self) -> bool {
        self.operation == Operation::Files && self.risk == Risk::Safe
    }
    pub fn can_clean(&self) -> bool {
        self.operation == Operation::Files && self.risk <= Risk::Advanced
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    schema: u16,
    pub version: u32,
    pub rules: Vec<Rule>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    body: String,
    signature: String,
}
impl Database {
    pub fn bundled() -> Result<Self, String> {
        let db: Self = serde_json::from_str(BUILTIN).map_err(|e| e.to_string())?;
        db.validate()?;
        Ok(db)
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut ids = HashSet::new();
        if self.schema != 1 || self.version == 0 || !(1..=400).contains(&self.rules.len()) {
            return Err("Cleanup database: unsupported schema or size".into());
        }
        for rule in &self.rules {
            let allowed_categories = [
                "temporaries",
                "system_cache",
                "updates",
                "installers",
                "recycle",
                "windows_old",
                "privacy",
                "browsers",
                "applications",
                "development",
                "diagnostics",
            ];
            if !ids.insert(&rule.id)
                || !identifier(&rule.id)
                || !allowed_categories.contains(&rule.category.as_str())
                || rule.application.is_empty()
                || rule.application.len() > 80
                || rule.application.chars().any(char::is_control)
                || !rule.title.valid(true)
                || !rule.description.valid(true)
                || !rule.warning.valid(false)
                || rule.min_build < 10240
                || rule.max_build.is_some_and(|limit| limit < rule.min_build)
                || !(rule.relative.is_empty() || valid_relative(&rule.relative))
                || rule.relative.is_empty() && rule.operation == Operation::Files
                || rule.objects != "files"
                || rule.exclude.len() > 40
                || rule.exclude.iter().any(|value| !valid_segment(value))
                || rule.min_age_days > 3650
                || rule.selected_by_default && !rule.general_selection()
                || rule.operation == Operation::Files && rule.risk > Risk::Advanced
            {
                return Err("Cleanup database: invalid or duplicate rule".into());
            }
        }
        Ok(())
    }

    fn approved_scope(&self, candidate: &Self) -> bool {
        candidate.version > self.version
            && candidate.rules.iter().all(|rule| {
                self.rules.iter().any(|safe| {
                    rule.id == safe.id
                        && rule.category == safe.category
                        && rule.application == safe.application
                        && rule.scope == safe.scope
                        && rule.relative == safe.relative
                        && rule.operation == safe.operation
                        && rule.objects == safe.objects
                        && rule.min_build >= safe.min_build
                        && safe
                            .max_build
                            .is_none_or(|old| rule.max_build.is_some_and(|new| new <= old))
                        && rule.min_age_days >= safe.min_age_days
                        && rule.risk >= safe.risk
                        && (!rule.selected_by_default || safe.selected_by_default)
                        && safe.exclude.iter().all(|name| rule.exclude.contains(name))
                })
            })
    }

    pub fn signed_update(&self, bytes: &[u8], trusted_key: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_DATABASE {
            return Err("Cleanup database: update exceeds size limit".into());
        }
        let signed: Signed = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let signature =
            decode_hex(&signed.signature).ok_or("Invalid database signature encoding")?;
        if !verify_signature(signed.body.as_bytes(), &signature, trusted_key) {
            return Err("Cleanup database: signature not trusted".into());
        }
        let db: Self = serde_json::from_str(&signed.body).map_err(|e| e.to_string())?;
        db.validate()?;
        if !self.approved_scope(&db) {
            return Err("Cleanup database: version or protected rule scope changed".into());
        }
        Ok(db)
    }
}

pub fn active(user_root: &Path) -> (Result<Database, String>, Option<String>) {
    let Ok(base) = Database::bundled() else {
        return (Database::bundled(), None);
    };
    let dir = user_root.join("CleanupDatabase");
    let active = dir.join("active.signed.json");
    if !active.exists() {
        return (Ok(base), None);
    }
    let result = load_approved(&base, &active, &dir);
    match result {
        Ok(db) => (Ok(db), None),
        Err(reason) => {
            let previous = load_approved(&base, &dir.join("previous.signed.json"), &dir);
            (Ok(previous.unwrap_or(base)), Some(reason))
        }
    }
}

/// A local publisher key is provisioned separately by the owner. Passing an
/// untrusted JSON or replacing a key through the update dialog grants nothing.
pub fn install(user_root: &Path, source: Option<&Path>) -> Result<Database, String> {
    let dir = user_root.join("CleanupDatabase");
    let key = read_limited(&dir.join("trusted-p256.pub"), 72)?;
    let active = dir.join("active.signed.json");
    let previous = dir.join("previous.signed.json");
    let contents = read_limited(source.unwrap_or(&previous), MAX_DATABASE)?;
    let base = Database::bundled()?;
    let next = base.signed_update(&contents, &key)?;
    if source.is_some()
        && let Ok(saved) = read_limited(&active, MAX_DATABASE)
        && let Ok(last) = base.signed_update(&saved, &key)
    {
        if next.version <= last.version {
            return Err("The selected rule database is not newer".into());
        }
        replace_file(&previous, &saved)?;
    }
    replace_file(&active, &contents)?;
    Ok(next)
}
fn replace_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let staging = path.with_extension(format!("{}-{stamp}.stage", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging)
        .map_err(|e| e.to_string())?;
    let written = file.write_all(contents).and_then(|_| file.sync_all());
    drop(file);
    let published = written.and_then(|_| std::fs::rename(&staging, path));
    if published.is_err() {
        let _ = std::fs::remove_file(staging);
    }
    published.map_err(|e| e.to_string())
}

fn load_approved(base: &Database, path: &Path, directory: &Path) -> Result<Database, String> {
    let trusted_key = read_limited(&directory.join("trusted-p256.pub"), 72)?;
    base.signed_update(&read_limited(path, MAX_DATABASE)?, &trusted_key)
}

fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| e.to_string())?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("Input exceeds size limit".into());
    }
    Ok(bytes)
}

fn identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 80
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
}

pub fn valid_segment(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
        && !value.ends_with([' ', '.'])
        && !value.chars().any(char::is_control)
}

fn valid_relative(relative: &str) -> bool {
    relative.len() <= 300
        && relative.split('/').all(valid_segment)
        && PathBuf::from(relative)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() || !text.len().is_multiple_of(2) || text.len() > 256 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&text[offset..offset + 2], 16).ok())
        .collect()
}

fn verify_signature(body: &[u8], signature: &[u8], blob: &[u8]) -> bool {
    // A BCRYPT_ECCKEY_BLOB public P-256 key (ECS1, 32-byte coordinates).
    if signature.len() != 64 || blob.len() != 72 || &blob[..8] != b"ECS1\x20\0\0\0" {
        return false;
    }
    let Ok(hash) = crate::content_hash::sha256(body) else {
        return false;
    };
    let Some(digest) = decode_hex(&hash) else {
        return false;
    };
    let mut algorithm = std::ptr::null_mut();
    let mut key = std::ptr::null_mut();
    // SAFETY: CNG receives fixed-size byte buffers and initialized out-pointers.
    unsafe {
        if BCryptOpenAlgorithmProvider(
            &mut algorithm,
            BCRYPT_ECDSA_P256_ALGORITHM,
            std::ptr::null(),
            0,
        ) < 0
        {
            return false;
        }
        let imported = BCryptImportKeyPair(
            algorithm,
            std::ptr::null_mut(),
            BCRYPT_ECCPUBLIC_BLOB,
            &mut key,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        ) >= 0;
        let valid = imported
            && BCryptVerifySignature(
                key,
                std::ptr::null(),
                digest.as_ptr(),
                digest.len() as u32,
                signature.as_ptr(),
                signature.len() as u32,
                0,
            ) >= 0;
        if imported {
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(algorithm, 0);
        valid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_and_default_scope() {
        let base = Database::bundled().unwrap();
        assert_eq!(base.rules.len(), 104);
        assert!(
            base.rules
                .iter()
                .all(|r| !r.selected_by_default || r.general_selection())
        );
        assert!(
            !base
                .rules
                .iter()
                .any(|r| r.category == "diagnostics" && r.can_clean())
        );
    }

    #[test]
    fn unsafe_or_duplicate_rule_rejected() {
        let mut base = Database::bundled().unwrap();
        base.rules[0].relative = "../Documents".into();
        assert!(base.validate().is_err());
        let mut base = Database::bundled().unwrap();
        base.rules.push(base.rules[0].clone());
        assert!(base.validate().is_err());
    }

    #[test]
    fn verifies_p256_reference_signature_and_rejects_changed_body() {
        // RFC 6979, appendix A.2.5. Public point and signature for SHA-256("sample").
        let public_key = decode_hex(concat!(
            "4543533120000000",
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"
        ))
        .unwrap();
        let signature = decode_hex(concat!(
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"
        ))
        .unwrap();
        assert!(verify_signature(b"sample", &signature, &public_key));
        assert!(!verify_signature(b"sample ", &signature, &public_key));
    }

    #[test]
    fn no_scope_expansion_or_unsigned_update() {
        let base = Database::bundled().unwrap();
        let mut updated = base.clone();
        updated.version += 1;
        assert!(base.approved_scope(&updated));
        updated.rules[0].relative = "Documents".into();
        assert!(!base.approved_scope(&updated));
        let forged = serde_json::json!({
            "body":serde_json::to_string(&updated).unwrap(),
            "signature":"00".repeat(64),
        });
        assert!(
            base.signed_update(&serde_json::to_vec(&forged).unwrap(), &[0; 72])
                .is_err()
        );
    }
}
