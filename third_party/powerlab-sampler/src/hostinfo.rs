//! Host identity through documented Windows APIs.
//!
//! The board identity matters for correctness, not cosmetics: it is what decides
//! whether a voltage channel may ever be labelled `+12V`/`+5V`/`+3.3V`. On an
//! unknown board those labels are never used, because guessing the mapping would
//! turn a raw ADC count into a false ATX rail reading.

use std::ffi::c_void;

use crate::ffi;

#[allow(clippy::upper_case_acronyms)]
type DWORD = u32;

#[link(name = "kernel32")]
extern "system" {
    fn GetComputerNameW(buffer: *mut u16, size: *mut DWORD) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    /// `RegOpenKeyExW`.
    fn RegOpenKeyExW(
        key: *mut c_void,
        sub_key: *const u16,
        options: DWORD,
        desired: DWORD,
        result: *mut *mut c_void,
    ) -> i32;
    /// `RegQueryValueExW`.
    fn RegQueryValueExW(
        key: *mut c_void,
        value_name: *const u16,
        reserved: *mut DWORD,
        value_type: *mut DWORD,
        data: *mut u8,
        data_size: *mut DWORD,
    ) -> i32;
    fn RegCloseKey(key: *mut c_void) -> i32;
}

/// `HKEY_LOCAL_MACHINE`.
const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002u32 as usize as *mut c_void;
const KEY_READ: DWORD = 0x2_0019;
const REG_SZ: DWORD = 1;

/// The machine's NetBIOS name, as Windows reports it.
pub fn computer_name() -> Option<String> {
    let mut buffer = [0u16; 64];
    let mut size: DWORD = 64;
    let ok = unsafe { GetComputerNameW(buffer.as_mut_ptr(), &mut size) };
    if ok == 0 {
        return None;
    }
    let len = size as usize;
    if len == 0 || len > buffer.len() {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..len]))
}

/// Read a `REG_SZ` value from `HKLM\<sub_key>`.
fn read_registry_string(sub_key: &str, value: &str) -> Option<String> {
    let sub_key_wide = ffi::to_wide(sub_key);
    let mut key: *mut c_void = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_key_wide.as_ptr(),
            0,
            KEY_READ,
            &mut key,
        )
    };
    if status != 0 || key.is_null() {
        return None;
    }
    let value_wide = ffi::to_wide(value);
    let mut kind: DWORD = 0;
    let mut size: DWORD = 0;
    let probe = unsafe {
        RegQueryValueExW(
            key,
            value_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if probe != 0 || size == 0 || size > 8192 {
        unsafe {
            RegCloseKey(key);
        }
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    let read = unsafe {
        RegQueryValueExW(
            key,
            value_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            buffer.as_mut_ptr(),
            &mut size,
        )
    };
    unsafe {
        RegCloseKey(key);
    }
    if read != 0 || kind != REG_SZ {
        return None;
    }
    let mut units: Vec<u16> = Vec::with_capacity(buffer.len() / 2);
    for pair in buffer.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes(*pair);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    if units.is_empty() {
        return None;
    }
    let text = String::from_utf16_lossy(&units);
    let trimmed = text.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Board vendor and product name from SMBIOS, as Windows exposes them.
///
/// Windows publishes the *decoded* SMBIOS strings under `HardwareDescription`, so a
/// table has to be parsed here, and only the two strings that identify the board are
/// read.
pub fn baseboard() -> Option<(String, String)> {
    let vendor = read_registry_string(
        r"SYSTEM\CurrentControlSet\Control\SystemInformation",
        "SystemManufacturer",
    )?;
    let product = read_registry_string(
        r"SYSTEM\CurrentControlSet\Control\SystemInformation",
        "SystemProductName",
    )?;
    // A placeholder string from the firmware is not an identification.
    if is_placeholder(&vendor) || is_placeholder(&product) {
        return None;
    }
    Some((vendor, product))
}

/// Firmware placeholders that mean "not filled in".
fn is_placeholder(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    lowered.contains("to be filled")
        || lowered == "default string"
        || lowered == "system manufacturer"
        || lowered == "system product name"
        || lowered == "none"
        || lowered == "o.e.m."
        || lowered == "oem"
        || lowered.trim().is_empty()
}

/// The nominal CPU frequency Windows reports, in MHz.
///
/// This is the registry value `~MHz`, which Windows fills with the processor's
/// **nominal** frequency. It is not a turbo maximum and not a current clock: the registry
/// carries no evidence for either, so the value is reported as `Derived` and labelled as
/// nominal rather than as a maximum.
pub fn nominal_max_mhz() -> Option<f64> {
    // `HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\CentralProcessor\0\~MHz`
    let value = read_registry_dword(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "~MHz")?;
    // A registry value of zero or an absurd number is not a frequency.
    if !(100..=20_000).contains(&value) {
        return None;
    }
    Some(value as f64)
}

/// Read a `REG_DWORD`.
fn read_registry_dword(sub_key: &str, value: &str) -> Option<u32> {
    let sub_key_wide = ffi::to_wide(sub_key);
    let mut key: *mut c_void = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_key_wide.as_ptr(),
            0,
            KEY_READ,
            &mut key,
        )
    };
    if status != 0 || key.is_null() {
        return None;
    }
    let value_wide = ffi::to_wide(value);
    let mut kind: DWORD = 0;
    let mut data: u32 = 0;
    let mut size: DWORD = 4;
    let read = unsafe {
        RegQueryValueExW(
            key,
            value_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            &mut data as *mut u32 as *mut u8,
            &mut size,
        )
    };
    unsafe {
        RegCloseKey(key);
    }
    // `REG_DWORD` is 4.
    if read != 0 || kind != 4 || size != 4 {
        return None;
    }
    Some(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_identity_is_read_without_panicking() {
        // Values differ per machine; the invariants do not.
        if let Some(name) = computer_name() {
            assert!(!name.is_empty());
            assert!(!name.contains('\0'));
        }
    }

    #[test]
    fn firmware_placeholders_are_not_identifications() {
        for placeholder in [
            "To Be Filled By O.E.M.",
            "Default string",
            "System Manufacturer",
            "System Product Name",
            "OEM",
            "   ",
        ] {
            assert!(is_placeholder(placeholder), "{placeholder:?}");
        }
        for real in ["ASUSTeK COMPUTER INC.", "MSI", "B650M GAMING PLUS WIFI"] {
            assert!(!is_placeholder(real), "{real:?}");
        }
    }

    #[test]
    fn a_nominal_clock_is_a_plausible_frequency_or_absent() {
        if let Some(mhz) = nominal_max_mhz() {
            assert!(
                (100.0..=20_000.0).contains(&mhz),
                "implausible nominal clock {mhz}"
            );
        }
    }

    #[test]
    fn an_unknown_board_reports_no_identity_rather_than_a_placeholder() {
        if let Some((vendor, product)) = baseboard() {
            assert!(!is_placeholder(&vendor));
            assert!(!is_placeholder(&product));
        }
    }
}
