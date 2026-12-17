use super::{Error, Result};
use std::{ffi::c_void, ptr, time::Duration};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, LocalFree, WAIT_ABANDONED, WAIT_OBJECT_0},
    Security::Cryptography::{
        BCRYPT_ECCPUBLIC_BLOB, BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ECDSA_P256_ALGORITHM, NCRYPT_SILENT_FLAG,
        NCryptCreatePersistedKey, NCryptDeleteKey, NCryptExportKey, NCryptFinalizeKey,
        NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider, NCryptSignHash,
        NCryptVerifySignature,
    },
    System::{
        Registry::{
            HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY,
            REG_BINARY, REG_OPTION_NON_VOLATILE, RRF_RT_REG_BINARY, RRF_RT_REG_SZ,
            RRF_SUBKEY_WOW6464KEY, RegCloseKey, RegCreateKeyExW, RegGetValueW, RegSetValueExW,
        },
        Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
    },
};
use zeroize::Zeroize;

#[cfg(not(feature = "development"))]
const KEY: &str = r"SOFTWARE\EXPC\WinDiag";
#[cfg(feature = "development")]
const KEY: &str = r"SOFTWARE\EXPC\WinDiagDevelopment";
const MAX_SECRET: usize = 8192;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn read(hive: HKEY, subkey: &str, value: &str, kind: u32) -> Result<Option<Vec<u8>>> {
    let mut data = vec![0u8; MAX_SECRET];
    let mut len = data.len() as u32;
    let code = unsafe {
        RegGetValueW(
            hive,
            wide(subkey).as_ptr(),
            wide(value).as_ptr(),
            kind | RRF_SUBKEY_WOW6464KEY,
            ptr::null_mut(),
            data.as_mut_ptr().cast(),
            &mut len,
        )
    };
    match code {
        0 => {
            data.truncate(len as usize);
            Ok(Some(data))
        }
        ERROR_FILE_NOT_FOUND => Ok(None),
        code => Err(Error::Storage(code)),
    }
}

fn save(hive: HKEY, name: &str, data: &[u8]) -> Result<()> {
    if data.len() > MAX_SECRET {
        return Err(Error::Invalid);
    }
    let mut key = ptr::null_mut();
    let code = unsafe {
        RegCreateKeyExW(
            hive,
            wide(KEY).as_ptr(),
            0,
            ptr::null_mut(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
        )
    };
    if code != 0 {
        return Err(Error::Storage(code));
    }
    let set = unsafe {
        let r = RegSetValueExW(
            key,
            wide(name).as_ptr(),
            0,
            REG_BINARY,
            data.as_ptr(),
            data.len() as u32,
        );
        RegCloseKey(key);
        r
    };
    if set == 0 {
        Ok(())
    } else {
        Err(Error::Storage(set))
    }
}

pub(super) fn owner() -> Result<Option<Vec<u8>>> {
    read(HKEY_LOCAL_MACHINE, KEY, "OwnerVerifier", RRF_RT_REG_BINARY)
}
pub(super) fn save_owner(data: &[u8]) -> Result<()> {
    save(HKEY_LOCAL_MACHINE, "OwnerVerifier", data)
}
pub(super) fn trust() -> Result<Option<Vec<u8>>> {
    read(HKEY_CURRENT_USER, KEY, "LocalTrust", RRF_RT_REG_BINARY)
}
pub(super) fn save_trust(data: &[u8]) -> Result<()> {
    save(HKEY_CURRENT_USER, "LocalTrust", data)
}
pub(super) fn installation() -> Result<Vec<u8>> {
    let machine = read(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Cryptography",
        "MachineGuid",
        RRF_RT_REG_SZ,
    )?
    .ok_or(Error::Unavailable)?;
    let hash = crate::content_hash::sha256(machine.as_slice()).map_err(|_| Error::Unavailable)?;
    Ok(hash.into_bytes())
}

pub(super) fn sync<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    let handle = unsafe {
        CreateMutexW(
            ptr::null(),
            false.into(),
            wide(r"Global\EXPC.WinDiag.OwnerAuth").as_ptr(),
        )
    };
    if handle.is_null() {
        return Err(Error::Unavailable);
    }
    let wait = unsafe { WaitForSingleObject(handle, Duration::from_secs(10).as_millis() as u32) };
    let result = if matches!(wait, WAIT_OBJECT_0 | WAIT_ABANDONED) {
        let result = f();
        unsafe { ReleaseMutex(handle) };
        result
    } else {
        Err(Error::Busy)
    };
    unsafe { CloseHandle(handle) };
    result
}

pub(super) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut data = [0u8; N];
    if unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            data.as_mut_ptr(),
            N as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } < 0
    {
        Err(Error::Unavailable)
    } else {
        Ok(data)
    }
}

pub(super) fn seal(data: &[u8], open: bool) -> Result<Vec<u8>> {
    if data.is_empty() || data.len() > MAX_SECRET {
        return Err(Error::Invalid);
    }
    let entropy = b"EXPC.WinDiag.OwnerTrust.1";
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    };
    let scope = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // CRYPTPROTECT_LOCAL_MACHINE is deliberately never used.
    let ok = unsafe {
        if open {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &scope,
                ptr::null(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptProtectData(
                &input,
                ptr::null(),
                &scope,
                ptr::null(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(Error::Unavailable);
    }
    if output.pbData.is_null() {
        return Err(Error::Unavailable);
    }
    let bytes = unsafe { std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize) };
    let result = bytes.to_vec();
    bytes.zeroize();
    unsafe { LocalFree(output.pbData.cast::<c_void>()) };
    Ok(result)
}

struct Cng(usize);
impl Drop for Cng {
    fn drop(&mut self) {
        unsafe { NCryptFreeObject(self.0) };
    }
}
fn tpm() -> Option<Cng> {
    let mut handle = 0;
    (unsafe { NCryptOpenStorageProvider(&mut handle, MS_PLATFORM_CRYPTO_PROVIDER, 0) } == 0)
        .then_some(Cng(handle))
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PlatformKey {
    name: String,
    public: Vec<u8>,
}
fn public(key: &Cng) -> Result<Vec<u8>> {
    let mut buffer = [0u8; 72];
    let mut size = 0;
    let code = unsafe {
        NCryptExportKey(
            key.0,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            ptr::null(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut size,
            NCRYPT_SILENT_FLAG,
        )
    };
    if code == 0 && size == 72 {
        Ok(buffer.to_vec())
    } else {
        Err(Error::Platform(code))
    }
}

pub(super) fn create_platform() -> Result<Option<PlatformKey>> {
    let Some(provider) = tpm() else {
        return Ok(None);
    };
    let id = super::hex(&random::<16>()?);
    let name = format!("EXPC.WinDiag.Trust.{id}");
    let mut handle = 0;
    let code = unsafe {
        NCryptCreatePersistedKey(
            provider.0,
            &mut handle,
            NCRYPT_ECDSA_P256_ALGORITHM,
            wide(&name).as_ptr(),
            0,
            NCRYPT_SILENT_FLAG,
        )
    };
    // TPM absent (including VMs using the Microsoft provider without a TPM).
    if matches!(code as u32, 0x8028400f | 0x80280023 | 0x80090029) {
        return Ok(None);
    }
    if code != 0 {
        return Err(Error::Platform(code));
    }
    let key = Cng(handle);
    let code = unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) };
    if code != 0 {
        return Err(Error::Platform(code));
    }
    Ok(Some(PlatformKey {
        name,
        public: public(&key)?,
    }))
}

fn open_key(name: &str) -> Option<(Cng, Cng)> {
    if !name.starts_with("EXPC.WinDiag.Trust.")
        || name.len() != "EXPC.WinDiag.Trust.".len() + 32
        || !name["EXPC.WinDiag.Trust.".len()..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let provider = tpm()?;
    let mut handle = 0;
    if unsafe {
        NCryptOpenKey(
            provider.0,
            &mut handle,
            wide(name).as_ptr(),
            0,
            NCRYPT_SILENT_FLAG,
        )
    } != 0
    {
        return None;
    }
    Some((provider, Cng(handle)))
}

pub(super) fn prove_platform(binding: &PlatformKey) -> bool {
    let Some((_provider, key)) = open_key(&binding.name) else {
        return false;
    };
    if public(&key).as_deref() != Ok(binding.public.as_slice()) {
        return false;
    }
    let Ok(challenge) = random::<32>() else {
        return false;
    };
    let mut signature = [0u8; 64];
    let mut len = 0;
    unsafe {
        NCryptSignHash(
            key.0,
            ptr::null(),
            challenge.as_ptr(),
            challenge.len() as u32,
            signature.as_mut_ptr(),
            signature.len() as u32,
            &mut len,
            NCRYPT_SILENT_FLAG,
        ) == 0
            && len == signature.len() as u32
            && NCryptVerifySignature(
                key.0,
                ptr::null(),
                challenge.as_ptr(),
                challenge.len() as u32,
                signature.as_ptr(),
                len,
                NCRYPT_SILENT_FLAG,
            ) == 0
    }
}

pub(super) fn revoke_platform(binding: Option<&PlatformKey>) {
    if let Some(binding) = binding
        && let Some((_provider, key)) = open_key(&binding.name)
    {
        // NCryptDeleteKey consumes the handle only on success.
        if unsafe { NCryptDeleteKey(key.0, NCRYPT_SILENT_FLAG) } == 0 {
            std::mem::forget(key);
        }
    }
}

pub(crate) fn build() -> Option<u32> {
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlGetVersion(info: *mut OSVERSIONINFOW) -> i32;
    }
    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    (unsafe { RtlGetVersion(&mut info) } == 0).then_some(info.dwBuildNumber)
}
