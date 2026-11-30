//! Hand-written Windows FFI for the sampler.
//!
//! Only what the sampler actually reads is declared here, and every declaration is
//! taken from the installed SDK headers. The sampler performs **read-only**
//! telemetry: there is no port I/O, no MSR access, no SMBus transaction, no
//! Super-I/O register write, and no driver install anywhere in this crate.
//!
//! Structure layouts are the part of FFI that silently corrupts when it is wrong,
//! so the sizes and offsets the sampler depends on are asserted in the tests at the
//! bottom of this file rather than trusted.

#![allow(non_snake_case, non_camel_case_types, dead_code)]
// The type names deliberately mirror the Windows SDK (HANDLE, DWORD,
// PDH_STATUS) so a declaration can be checked against the header by eye.
#![allow(clippy::upper_case_acronyms)]

use std::ffi::c_void;

pub type HANDLE = *mut c_void;
/// A PDH status code.
///
/// The Windows SDK declares `PDH_STATUS` as a **signed** `LONG`; this alias is unsigned
/// because every status in this module is compared and reported as a bit pattern
/// (`PDH_CSTATUS_INVALID_DATA` is `0xC0000BBA`, negative as `LONG`). The width and the bits
/// are identical on x64, so the ABI is unaffected — the signedness is documented here rather
/// than quietly dropped, which is what the independent review asked for.
pub type PDH_STATUS = u32;
pub type DWORD = u32;

/// `PDH_FMT_COUNTERVALUE` (PdhMsg.h) — 16 bytes.
///
/// The C definition has an explicit `LONG` pad after `CStatus` so the union lands at
/// offset 8. On x64 `#[repr(C)]` inserts that padding itself, because `f64` requires
/// 8-byte alignment; declaring it again would make the struct 20 bytes and shift
/// every following field.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PDH_FMT_COUNTERVALUE {
    pub CStatus: DWORD,
    pub doubleValue: f64,
}

/// `FILETIME` (Minwinbase.h) — two `DWORD`s, **4-byte alignment**.
///
/// This type is the reason the raw-counter layout is easy to get wrong: declaring the
/// stamp as an `i64` gives it 8-byte alignment, which moves it from offset 4 to offset
/// 8 while leaving the struct's total size at 40 and every field after it correct. Only
/// the stamp's own offset is wrong, and that stays invisible until a window length is
/// computed from it.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct FILETIME {
    pub dwLowDateTime: DWORD,
    pub dwHighDateTime: DWORD,
}

impl FILETIME {
    /// The stamp as 100 ns ticks since 1601-01-01, which is what PDH fills in.
    pub fn as_ticks(self) -> i64 {
        ((self.dwHighDateTime as i64) << 32) | self.dwLowDateTime as i64
    }
}

/// `PDH_RAW_COUNTER` (PdhMsg.h) — **40 bytes**, fields at 0 / 4 / 16 / 24 / 32.
///
/// The offsets are the SDK's, confirmed against an MSVC probe compiled with the
/// installed Windows SDK (`raw=40 timestamp=4 first=16 second=24 multi=32`). The gap
/// between the stamp (ends at 12) and `FirstValue` (starts at 16) is `LONGLONG`
/// alignment, not a declared pad.
///
/// Do not use `#[repr(C, packed(4))]` here: on Rust that lowers the alignment of the
/// 64-bit members to 1 and produces a 32-byte layout that does not match the SDK.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PDH_RAW_COUNTER {
    pub CStatus: DWORD,
    pub TimeStamp: FILETIME,
    pub FirstValue: i64,
    pub SecondValue: i64,
    pub MultiCount: DWORD,
}

/// `PDH_FMT_COUNTERVALUE_ITEM_W` (PdhMsg.h) — 24 bytes with 8-byte alignment.
#[repr(C)]
pub struct PDH_FMT_COUNTERVALUE_ITEM_W {
    pub szName: *mut u16,
    pub FmtValue: PDH_FMT_COUNTERVALUE,
}

/// `PDH_RAW_COUNTER_ITEM_W` (PdhMsg.h) — 48 bytes with 8-byte alignment: the name
/// pointer at 0, the raw counter at 8, so `MultiCount` lands at 40.
#[repr(C)]
pub struct PDH_RAW_COUNTER_ITEM_W {
    pub szName: *mut u16,
    pub RawValue: PDH_RAW_COUNTER,
}

/// `PDH_FMT_DOUBLE`.
pub const PDH_FMT_DOUBLE: DWORD = 0x0000_0200;
/// `PDH_FMT_NOSCALE` — never let PDH rescale a value we will divide ourselves.
pub const PDH_FMT_NOSCALE: DWORD = 0x0000_1000;

/// `PDH_MORE_DATA`.
pub const PDH_MORE_DATA: PDH_STATUS = 0x8000_07D2;
/// `PDH_NO_DATA` — the query has no data yet.
pub const PDH_NO_DATA: PDH_STATUS = 0x8000_07D5;
/// `PDH_CSTATUS_NO_OBJECT`.
pub const PDH_CSTATUS_NO_OBJECT: PDH_STATUS = 0xC000_0BB8;
/// `PDH_CSTATUS_NO_COUNTER`.
pub const PDH_CSTATUS_NO_COUNTER: PDH_STATUS = 0xC000_0BB9;
/// `PDH_CSTATUS_INVALID_DATA`.
pub const PDH_CSTATUS_INVALID_DATA: PDH_STATUS = 0xC000_0BBA;
/// `PDH_INVALID_HANDLE`.
pub const PDH_INVALID_HANDLE: PDH_STATUS = 0xC000_0BBC;
/// `PDH_CSTATUS_VALID_DATA` — the counter value is valid.
pub const PDH_CSTATUS_VALID_DATA: PDH_STATUS = 0x0000_0000;
/// `PDH_CSTATUS_NEW_DATA` — valid and fresh.
pub const PDH_CSTATUS_NEW_DATA: PDH_STATUS = 0x0000_0001;
/// `PDH_CSTATUS_NO_INSTANCE`.
pub const PDH_CSTATUS_NO_INSTANCE: PDH_STATUS = 0x8000_07D1;
/// `PDH_CSTATUS_NO_MACHINE`.
pub const PDH_CSTATUS_NO_MACHINE: PDH_STATUS = 0x8000_07D0;

#[link(name = "pdh")]
extern "system" {
    pub fn PdhOpenQueryW(
        data_source: *const u16,
        user_data: usize,
        query: *mut HANDLE,
    ) -> PDH_STATUS;
    pub fn PdhAddEnglishCounterW(
        query: HANDLE,
        counter_path: *const u16,
        user_data: usize,
        counter: *mut HANDLE,
    ) -> PDH_STATUS;
    pub fn PdhCollectQueryData(query: HANDLE) -> PDH_STATUS;
    pub fn PdhGetFormattedCounterValue(
        counter: HANDLE,
        format: DWORD,
        counter_type: *mut DWORD,
        value: *mut PDH_FMT_COUNTERVALUE,
    ) -> PDH_STATUS;
    pub fn PdhGetFormattedCounterArrayW(
        counter: HANDLE,
        format: DWORD,
        buffer_size: *mut DWORD,
        item_count: *mut DWORD,
        buffer: *mut PDH_FMT_COUNTERVALUE_ITEM_W,
    ) -> PDH_STATUS;
    pub fn PdhGetRawCounterArrayW(
        counter: HANDLE,
        buffer_size: *mut DWORD,
        item_count: *mut DWORD,
        buffer: *mut PDH_RAW_COUNTER_ITEM_W,
    ) -> PDH_STATUS;
    pub fn PdhCloseQuery(query: HANDLE) -> PDH_STATUS;
}

// NVML is **not** linked at build time.
//
// `#[link(name = "nvml")]` would need an import library that does not exist on a
// machine without an NVIDIA driver, so the sampler would fail to link here and to
// start there. The DLL is loaded at runtime instead (`LoadLibraryW` +
// `GetProcAddress`), so its absence is an ordinary "no NVIDIA provider" condition
// rather than a link or startup failure. PDH is a system DLL and is linked
// normally.

/// `nvmlReturn_t`.
pub type NVML_STATUS = i32;
pub const NVML_SUCCESS: NVML_STATUS = 0;

/// `nvmlUtilization_t`.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct NvmlUtilization {
    pub gpu: u32,
    pub memory: u32,
}

/// `nvmlMemory_t`.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct NvmlMemory {
    pub total: u64,
    pub free: u64,
    pub used: u64,
}

/// `NVML_TEMPERATURE_GPU`.
pub const NVML_TEMPERATURE_GPU: i32 = 0;
/// `NVML_CLOCK_SM`.
pub const NVML_CLOCK_SM: i32 = 1;
/// `NVML_CLOCK_MEM`.
pub const NVML_CLOCK_MEM: i32 = 2;

// LoadLibraryW / GetProcAddress, used to load NVML at runtime.
#[link(name = "kernel32")]
extern "system" {
    pub fn LoadLibraryExW(name: *const u16, file: HANDLE, flags: DWORD) -> HANDLE;
    pub fn LoadLibraryW(name: *const u16) -> *mut c_void;
    pub fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    pub fn FreeLibrary(module: *mut c_void) -> i32;
    pub fn GetStdHandle(std: DWORD) -> HANDLE;
    /// `PeekNamedPipe`: bytes already available on a pipe, without reading them.
    ///
    /// This is what makes the sampler's stop check **non-blocking**. Reading a pipe
    /// blocks while the write end is open, and the host keeps its write end open for
    /// the whole run, so a plain read stalls the sampler at the first check — before
    /// it has produced a single sample. Peeking answers "is a command waiting?"
    /// without waiting for one.
    pub fn PeekNamedPipe(
        pipe: HANDLE,
        buffer: *mut c_void,
        buffer_size: DWORD,
        bytes_read: *mut DWORD,
        total_available: *mut DWORD,
        bytes_left: *mut DWORD,
    ) -> i32;
}

/// `STD_INPUT_HANDLE`.
pub const STD_INPUT_HANDLE: DWORD = 0xFFFF_FFF6u32;

// ---------------------------------------------------------------------------
// Battery / power status
// ---------------------------------------------------------------------------

/// `SYSTEM_POWER_STATUS` (Winbase.h / WinNT.h).
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct SystemPowerStatus {
    pub ACLineStatus: u8,
    pub BatteryFlag: u8,
    pub BatteryLifePercent: u8,
    pub SystemStatusFlag: u8,
    pub BatteryLifeTime: u32,
    pub BatteryFullLifeTime: u32,
}

/// `BatteryFlag` bit: the battery is charging.
pub const BATTERY_FLAG_CHARGING: u8 = 0x08;
/// `BatteryFlag` bit: no battery in the system.
pub const BATTERY_FLAG_NO_BATTERY: u8 = 0x80;
/// `BatteryFlag` bit: the battery level is unknown.
pub const BATTERY_FLAG_UNKNOWN: u8 = 0xFF;
/// `BatteryLifePercent` sentinel: unknown.
pub const BATTERY_PERCENT_UNKNOWN: u8 = 255;

#[link(name = "kernel32")]
extern "system" {
    pub fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
    pub fn GetTickCount64() -> u64;
}

/// Decode a NUL-terminated UTF-16 buffer, truncating at the terminator.
///
/// A provider that forgot the terminator would otherwise produce a garbage tail, so
/// the whole buffer is never trusted blindly.
pub unsafe fn wide_to_string(ptr: *const u16, max_units: usize) -> Option<String> {
    if ptr.is_null() || max_units == 0 {
        return None;
    }
    let mut len = 0usize;
    while len < max_units {
        let unit = unsafe { *ptr.add(len) };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    if len == 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(slice))
}

/// Encode a Rust string as a NUL-terminated UTF-16 buffer for a `*W` API.
pub fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    /// These sizes are the whole reason this module exists; a wrong one reads
    /// adjacent memory as if it were a counter value.
    #[test]
    fn the_pdh_layouts_match_the_sdk() {
        assert_eq!(size_of::<PDH_FMT_COUNTERVALUE>(), 16);
        assert_eq!(size_of::<PDH_RAW_COUNTER>(), 40);
        assert_eq!(size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>(), 24);
        assert_eq!(size_of::<PDH_RAW_COUNTER_ITEM_W>(), 48);
        assert_eq!(size_of::<SystemPowerStatus>(), 12);
    }

    #[test]
    fn raw_counter_field_offsets_are_pinned() {
        assert_eq!(std::mem::offset_of!(PDH_RAW_COUNTER, CStatus), 0);
        // The stamp is a FILETIME with 4-byte alignment, so it sits at 4. An `i64`
        // here would land at 8 and silently misreport every window length.
        assert_eq!(std::mem::offset_of!(PDH_RAW_COUNTER, TimeStamp), 4);
        assert_eq!(std::mem::offset_of!(FILETIME, dwLowDateTime), 0);
        assert_eq!(std::mem::offset_of!(FILETIME, dwHighDateTime), 4);
        assert_eq!(std::mem::offset_of!(PDH_RAW_COUNTER, FirstValue), 16);
        assert_eq!(std::mem::offset_of!(PDH_RAW_COUNTER, SecondValue), 24);
        assert_eq!(std::mem::offset_of!(PDH_RAW_COUNTER, MultiCount), 32);
        // The named item carries the raw counter at 8, which puts MultiCount at 40
        // and makes the item 48 bytes.
        assert_eq!(std::mem::offset_of!(PDH_RAW_COUNTER_ITEM_W, RawValue), 8);
        assert_eq!(std::mem::offset_of!(PDH_FMT_COUNTERVALUE, doubleValue), 8);
        assert_eq!(
            std::mem::offset_of!(PDH_FMT_COUNTERVALUE_ITEM_W, FmtValue),
            8
        );
    }

    #[test]
    fn wide_strings_round_trip_and_respect_their_bound() {
        let wide = to_wide("Мощность");
        let decoded = unsafe { wide_to_string(wide.as_ptr(), wide.len()) };
        assert_eq!(decoded.as_deref(), Some("Мощность"));

        // Without a terminator inside the bound, the bound wins rather than reading
        // past the buffer.
        let unterminated: Vec<u16> = "abc".encode_utf16().collect();
        let decoded = unsafe { wide_to_string(unterminated.as_ptr(), 3) };
        assert_eq!(decoded.as_deref(), Some("abc"));

        assert_eq!(unsafe { wide_to_string(std::ptr::null(), 8) }, None);
    }

    #[test]
    fn a_zero_length_wide_buffer_is_not_a_string() {
        let empty = to_wide("");
        // Only the terminator is present.
        assert_eq!(unsafe { wide_to_string(empty.as_ptr(), empty.len()) }, None);
    }
}
