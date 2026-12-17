use super::wer;
use serde::{Deserialize, Serialize};
use std::os::windows::fs::OpenOptionsExt;
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

const CACHE_FORMAT: &str = "CDB-1.43.0";
const MAX_TRANSCRIPT: u64 = 64 * 1024 * 1024;

pub(super) fn root() -> io::Result<PathBuf> {
    let profile = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("user profile is not available"))?;
    wer::plain_directory(&profile)?;
    let mut root = profile;
    for segment in [
        "EXPC",
        if cfg!(feature = "development") {
            "WinDiagDevelopment"
        } else {
            "WinStateDiag"
        },
        "IntelliBSOD",
    ] {
        root.push(segment);
        match fs::create_dir(&root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        wer::plain_directory(&root)?;
    }
    Ok(root)
}

fn preference_file() -> io::Result<PathBuf> {
    Ok(root()?.join("allow-microsoft-symbols"))
}

pub(super) fn load_network_preference() -> bool {
    let Ok(path) = preference_file() else {
        return false;
    };
    fs::symlink_metadata(&path).is_ok_and(|info| {
        use std::os::windows::fs::MetadataExt;
        info.is_file() && info.file_attributes() & 0x400 == 0 && info.len() == 0
    })
}

pub(super) fn save_network_preference(online: bool) -> io::Result<()> {
    let path = preference_file()?;
    if online {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && load_network_preference() => {
                Ok(())
            }
            Err(e) => Err(e),
        }
    } else {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

pub(crate) struct Debugger {
    pub program: String,
    pub hash: String,
    _verified_file: fs::File,
}
pub(crate) fn verified_debugger(path: &str) -> Option<Debugger> {
    verify_debugger(path).ok()
}

pub(super) fn verify_debugger(program: &str) -> Result<Debugger, String> {
    use std::path::{Component, Prefix};
    fn local(path: &Path) -> bool {
        path.is_absolute()
            && matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    }
    let path = Path::new(program);
    if !local(path) {
        return Err("UNTRUSTED: CDB path must be absolute and local".into());
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let alias = matches!(name.as_str(), "cdbx64.exe" | "cdbx86.exe" | "cdbarm64.exe");
    let target = if alias {
        alias_target(path, &name)?
    } else if name == "cdb.exe" {
        path.to_path_buf()
    } else {
        return Err("UNTRUSTED: unexpected CDB executable name".into());
    };
    let canonical = target.canonicalize().map_err(access_error)?;
    if !local(&canonical) {
        return Err("UNTRUSTED: CDB resolved outside a local drive".into());
    }
    let ordinary = canonical
        .to_str()
        .ok_or("UNTRUSTED: non-Unicode CDB path")?;
    let ordinary = ordinary.strip_prefix(r"\\?\").unwrap_or(ordinary);
    use std::io::Seek;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(ordinary)
        .map_err(access_error)?;
    verify_architecture(&file)?;
    file.rewind().map_err(access_error)?;
    // Restrict the executable and its sibling DLLs to installed debugger
    // locations. A valid signature on a copied EXE alone is insufficient.
    let script = format!(
        r"$p='{}'
$roots = @($env:ProgramFiles, [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'))
foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots')) {{
  $roots += (Get-ItemProperty -LiteralPath $key -Name KitsRoot10 -ErrorAction SilentlyContinue).KitsRoot10
}}
$trusted = $false
foreach ($root in $roots) {{
  if ($root -and $p.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {{ $trusted = $true; break }}
}}
if ($trusted) {{
  $s = Get-AuthenticodeSignature -LiteralPath $p
  $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($p)
  if ($s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match '(?:^|, *)O=Microsoft Corporation(?:,|$)' -and $v.OriginalFilename -ieq 'cdb.exe') {{ 'WINDBG_SIGNED' }}
}}",
        ordinary.replace('\'', "''")
    );
    let output = crate::ps_exec::run_powershell("powershell.exe", &script, Duration::from_secs(8))
        .map_err(|e| format!("UNTRUSTED: {e}"))?;
    if !output.lines().any(|line| line.trim() == "WINDBG_SIGNED") {
        return Err(
            "UNTRUSTED: Microsoft CDB signature or original file name could not be verified".into(),
        );
    }
    Ok(Debugger {
        program: if alias {
            program.into()
        } else {
            ordinary.into()
        },
        hash: crate::content_hash::sha256(&file).map_err(access_error)?,
        _verified_file: file,
    })
}

fn access_error(error: io::Error) -> String {
    let state = if error.kind() == io::ErrorKind::PermissionDenied {
        "ACCESS_DENIED"
    } else {
        "UNAVAILABLE"
    };
    format!("{state}: {error}")
}

fn verify_architecture(mut file: &fs::File) -> Result<(), String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut dos = [0; 64];
    file.read_exact(&mut dos).map_err(access_error)?;
    let offset = u32::from_le_bytes(dos[60..64].try_into().unwrap());
    if !dos.starts_with(b"MZ") || !(64..=1_048_576).contains(&offset) {
        return Err("UNTRUSTED: invalid PE header".into());
    }
    let mut pe = [0; 6];
    file.seek(SeekFrom::Start(u64::from(offset)))
        .map_err(access_error)?;
    file.read_exact(&mut pe).map_err(access_error)?;
    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    let compatible = match std::env::consts::ARCH {
        "x86_64" => machine == 0x8664,
        "aarch64" => machine == 0xaa64,
        "x86" => machine == 0x014c,
        _ => false,
    };
    if !pe.starts_with(b"PE\0\0") || !compatible {
        return Err(format!("INCOMPATIBLE: PE machine 0x{machine:04X}"));
    }
    Ok(())
}

fn alias_target(path: &Path, name: &str) -> Result<PathBuf, String> {
    use std::{
        ffi::c_void,
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    };
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn DeviceIoControl(
            handle: *mut c_void,
            code: u32,
            input: *mut c_void,
            input_len: u32,
            output: *mut c_void,
            output_len: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
    }
    const FAMILY: &str = "microsoft.windbg_8wekyb3d8bbwe";
    let aliases = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|p| p.join(r"Microsoft\WindowsApps"));
    if !aliases.as_deref().zip(path.parent()).is_some_and(|(a, b)| {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    }) {
        return Err("UNTRUSTED: alias is outside the current user's WindowsApps directory".into());
    }
    let file = fs::OpenOptions::new()
        .access_mode(0)
        .share_mode(7)
        .custom_flags(0x0020_0000)
        .open(path)
        .map_err(access_error)?;
    let mut data = [0_u8; 16_384];
    let mut length = 0;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            0x0009_00A8,
            std::ptr::null_mut(),
            0,
            data.as_mut_ptr().cast(),
            data.len() as u32,
            &mut length,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(access_error(io::Error::last_os_error()));
    }
    let data = &data[..length as usize];
    if data.len() < 12
        || data[..4] != 0x8000_001b_u32.to_le_bytes()
        || data[8..12] != 3_u32.to_le_bytes()
    {
        return Err("UNTRUSTED: unexpected application alias reparse data".into());
    }
    let units: Vec<_> = data[12..]
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    let mut fields = units.split(|&c| c == 0);
    let mut field = || {
        fields
            .next()
            .and_then(|f| String::from_utf16(f).ok())
            .unwrap_or_default()
    };
    let family = field();
    let application = field();
    let target = PathBuf::from(field());
    let app = name.trim_start_matches("cdb").trim_end_matches(".exe");
    let package = target
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|v| v.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let protected = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .is_some_and(|root| {
            target
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .is_some_and(|parent| {
                    parent
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&root.join("WindowsApps").to_string_lossy())
                })
        });
    if !family.eq_ignore_ascii_case(FAMILY)
        || !application.eq_ignore_ascii_case(&format!("{FAMILY}!Microsoft.WinDbg.Cdb{app}"))
        || !protected
        || !package.starts_with("microsoft.windbg_")
        || !package.ends_with("__8wekyb3d8bbwe")
        || !target
            .file_name()
            .is_some_and(|v| v.eq_ignore_ascii_case("cdb.exe"))
    {
        return Err("UNTRUSTED: alias does not identify the official Microsoft.WinDbg CDB".into());
    }
    Ok(target)
}

#[derive(Serialize, Deserialize)]
pub(super) struct Transcript {
    pub analysis: String,
    pub module: Option<(String, String)>,
}

pub(super) fn key(dump: &str, debugger: &Debugger, symbols: &Path, online: bool) -> Option<String> {
    let mut state = Vec::new();
    symbol_state(symbols, symbols, &mut state, 0).ok()?;
    state.sort_unstable();
    let key = (
        CACHE_FORMAT,
        &super::rules::database().version,
        dump,
        &debugger.hash,
        online,
        state,
    );
    crate::content_hash::sha256(serde_json::to_vec(&key).ok()?.as_slice()).ok()
}

fn symbol_state(
    root: &Path,
    folder: &Path,
    result: &mut Vec<(String, u64, u128)>,
    depth: u16,
) -> io::Result<()> {
    if depth > 24 || result.len() > 80_000 {
        return Err(io::Error::other("symbol cache inventory incomplete"));
    }
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound && root == folder => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let metadata = entry.metadata()?;
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            continue;
        }
        if metadata.is_dir() {
            symbol_state(root, &entry.path(), result, depth + 1)?;
        } else if metadata.is_file() {
            let relative = entry
                .path()
                .strip_prefix(root)
                .map_err(io::Error::other)?
                .to_string_lossy()
                .into_owned();
            let changed = metadata
                .modified()?
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos();
            result.push((relative, metadata.len(), changed));
        }
    }
    Ok(())
}

pub(super) fn get(key: &str) -> Option<(Transcript, PathBuf)> {
    let path = root().ok()?.join(format!("cache-{key}.json"));
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    use std::os::windows::fs::MetadataExt;
    if metadata.file_attributes() & 0x400 != 0 || metadata.len() > MAX_TRANSCRIPT {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_TRANSCRIPT + 1).read_to_end(&mut bytes).ok()?;
    let result = serde_json::from_slice(&bytes).ok()?;
    Some((result, path))
}

pub(super) fn store(key: Option<&str>, transcript: &Transcript) -> io::Result<PathBuf> {
    let root = root()?;
    let mut id = [0u8; 16];
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    // SAFETY: id is writable for exactly its size; the system RNG needs no handle.
    if unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            id.as_mut_ptr(),
            id.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } < 0
    {
        return Err(io::Error::other("private report name unavailable"));
    }
    let token: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let final_name = key.map_or_else(
        || format!("transcript-{token}.json"),
        |k| format!("cache-{k}.json"),
    );
    let path = root.join(final_name);
    let staged = root.join(format!("pending-{token}.json"));
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;
    serde_json::to_writer(&mut output, transcript).map_err(io::Error::other)?;
    output.flush()?;
    output.sync_all()?;
    drop(output);
    // Keep each transcript addressable even when a forced rerun replaces the cache entry.
    if key.is_some() {
        let archive = root.join(format!("transcript-{token}.json"));
        fs::copy(&staged, &archive)?;
        fs::rename(&staged, &path)?;
        Ok(archive)
    } else {
        fs::rename(&staged, &path)?;
        Ok(path)
    }
}

pub(super) fn raw_text(path: &Path) -> io::Result<String> {
    if path.parent() != Some(root()?.as_path()) {
        return Err(io::Error::other("transcript not in the private profile"));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    use std::os::windows::fs::MetadataExt;
    let meta = file.metadata()?;
    if meta.file_attributes() & 0x400 != 0 || meta.len() > MAX_TRANSCRIPT {
        return Err(io::Error::other("transcript coverage unavailable"));
    }
    let mut contents = Vec::new();
    file.take(MAX_TRANSCRIPT + 1).read_to_end(&mut contents)?;
    let transcript: Transcript = serde_json::from_slice(&contents).map_err(io::Error::other)?;
    let mut text = transcript.analysis;
    if let Some((_, module)) = transcript.module {
        text.push_str("\n\n--- LMVM ---\n");
        text.push_str(&module);
    }
    Ok(text)
}
