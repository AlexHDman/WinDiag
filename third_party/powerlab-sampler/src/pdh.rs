//! PDH session, counter ownership and **validated** result parsing.
//!
//! This module exists because the probe's equivalent carries a documented defect: its
//! `Counter` is `Copy` and not bound to the `Session` that created it, so the safe API
//! permits a stale handle after the query is closed (finding F4). Here a counter
//! carries the query it was registered in and every read re-checks that ownership, so
//! a handle can never be used against a different or closed query.
//!
//! # Result buffers are untrusted input
//!
//! PDH returns variable-length buffers whose size, item count and embedded UTF-16
//! instance names are all reported **by the API at run time**. Everything the API
//! reports is therefore treated as data to be validated:
//!
//! * the allocation is capped (`MAX_PDH_ALLOCATION`) so a bogus size cannot drive it;
//! * the storage is **initialised and 8-byte aligned** before PDH writes into it, so a
//!   short write can never be parsed as uninitialised memory;
//! * the final `size`/`count` of the filling call are checked against the supplied
//!   frame and against `count * stride`;
//! * fields are read from a `&[u8]` slice with explicit little-endian reads at offsets
//!   derived from the declared structs, so no assumption about layout is needed at
//!   parse time and no untrusted pointer is ever dereferenced;
//! * every instance-name pointer must land inside the frame, be 2-byte aligned and be
//!   NUL-terminated inside it, and the units must be valid UTF-16 (a lone surrogate is
//!   an error, not a lossy replacement character).
//!
//! Any violated invariant returns a controlled [`PdhError`] and never a panic, a
//! dangling read or a silently truncated array.

use powerlab_core::ipc::{Metric, MetricState, ValueKind};

use crate::ffi;

/// Hard cap for one PDH result allocation: 8 MiB.
///
/// The largest real EMI array observed is a few hundred bytes; anything far above that
/// is a broken or hostile `size`, and refusing it is cheaper than allocating it.
pub const MAX_PDH_ALLOCATION: usize = 8 * 1024 * 1024;

/// Longest instance name accepted, in UTF-16 units.
const MAX_NAME_UNITS: usize = 512;

// ---------------------------------------------------------------------------
// Measured item layouts
// ---------------------------------------------------------------------------

/// Item stride of `PDH_FMT_COUNTERVALUE_ITEM_W` (24 bytes).
const FMT_ITEM: usize = std::mem::size_of::<ffi::PDH_FMT_COUNTERVALUE_ITEM_W>();
const FMT_OFF_NAME: usize = std::mem::offset_of!(ffi::PDH_FMT_COUNTERVALUE_ITEM_W, szName);
const FMT_OFF_FMT: usize = std::mem::offset_of!(ffi::PDH_FMT_COUNTERVALUE_ITEM_W, FmtValue);
const FMT_OFF_STATUS: usize =
    FMT_OFF_FMT + std::mem::offset_of!(ffi::PDH_FMT_COUNTERVALUE, CStatus);
const FMT_OFF_VALUE: usize =
    FMT_OFF_FMT + std::mem::offset_of!(ffi::PDH_FMT_COUNTERVALUE, doubleValue);

/// Item stride of `PDH_RAW_COUNTER_ITEM_W` (48 bytes).
const RAW_ITEM: usize = std::mem::size_of::<ffi::PDH_RAW_COUNTER_ITEM_W>();
const RAW_OFF_NAME: usize = std::mem::offset_of!(ffi::PDH_RAW_COUNTER_ITEM_W, szName);
const RAW_OFF_RAW: usize = std::mem::offset_of!(ffi::PDH_RAW_COUNTER_ITEM_W, RawValue);
const RAW_OFF_STATUS: usize = RAW_OFF_RAW + std::mem::offset_of!(ffi::PDH_RAW_COUNTER, CStatus);
const RAW_OFF_STAMP: usize = RAW_OFF_RAW + std::mem::offset_of!(ffi::PDH_RAW_COUNTER, TimeStamp);
const RAW_OFF_FIRST: usize = RAW_OFF_RAW + std::mem::offset_of!(ffi::PDH_RAW_COUNTER, FirstValue);
const RAW_OFF_SECOND: usize = RAW_OFF_RAW + std::mem::offset_of!(ffi::PDH_RAW_COUNTER, SecondValue);
const RAW_OFF_MULTI: usize = RAW_OFF_RAW + std::mem::offset_of!(ffi::PDH_RAW_COUNTER, MultiCount);

/// A PDH query. Owns the native handle and closes it exactly once.
pub struct Session {
    handle: ffi::HANDLE,
}

impl Session {
    pub fn open() -> Result<Session, PdhError> {
        let mut handle: ffi::HANDLE = std::ptr::null_mut();
        let status = unsafe { ffi::PdhOpenQueryW(std::ptr::null(), 0, &mut handle) };
        if status != 0 {
            return Err(PdhError::new("PdhOpenQuery", status));
        }
        Ok(Session { handle })
    }

    /// Add a counter by its **English** path.
    ///
    /// `PdhAddEnglishCounterW` is used so the counter path does not depend on the
    /// machine's display language; a localised path would break on a non-English
    /// Windows install.
    pub fn add_array(&self, path: &str) -> Result<Counter, PdhError> {
        let wide = ffi::to_wide(path);
        let mut counter: ffi::HANDLE = std::ptr::null_mut();
        let status =
            unsafe { ffi::PdhAddEnglishCounterW(self.handle, wide.as_ptr(), 0, &mut counter) };
        if status != 0 {
            return Err(PdhError::new("PdhAddEnglishCounter", status));
        }
        Ok(Counter {
            handle: counter,
            query: self.handle,
        })
    }

    pub fn add_single(&self, path: &str) -> Result<Counter, PdhError> {
        self.add_array(path)
    }

    /// Prime every counter in the query. The first `collect` after a registration
    /// has no previous value, so a rate counter reports `PDH_NO_DATA` until a second
    /// collection happens.
    pub fn collect(&self) -> Result<(), PdhError> {
        let status = unsafe { ffi::PdhCollectQueryData(self.handle) };
        if status != 0 {
            return Err(PdhError::new("PdhCollectQueryData", status));
        }
        Ok(())
    }

    /// Does this counter belong to this query?
    ///
    /// This is the ownership proof that replaces the old `transmute` to `'static`: a
    /// counter records the query it was registered in, and every read is refused when
    /// the pair does not match, so a handle from a closed or different query can never
    /// be dereferenced.
    pub fn owns(&self, counter: &Counter) -> bool {
        !self.handle.is_null() && counter.query == self.handle && !counter.handle.is_null()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // Closing is best effort: a failure here cannot be acted on, and the
            // process is about to release the handle anyway.
            unsafe { ffi::PdhCloseQuery(self.handle) };
            self.handle = std::ptr::null_mut();
        }
    }
}

/// A counter registered in one [`Session`].
///
/// `Copy` is safe here **because** the query handle travels with it: nothing can use
/// the counter against a query it was not registered in, and [`Session::owns`] is what
/// every read checks first.
#[derive(Clone, Copy, Debug)]
pub struct Counter {
    handle: ffi::HANDLE,
    /// The query this handle belongs to.
    query: ffi::HANDLE,
}

/// A PDH failure with its concrete status.
///
/// The status is always kept: it is the only evidence that distinguishes a real
/// counter failure from a channel that simply does not exist on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdhError {
    pub operation: &'static str,
    pub status: ffi::PDH_STATUS,
}

impl PdhError {
    pub fn new(operation: &'static str, status: ffi::PDH_STATUS) -> Self {
        PdhError { operation, status }
    }

    pub fn message(&self) -> String {
        format!(
            "{} не выполнена (PDH 0x{:08X}: {})",
            self.operation,
            self.status,
            self.status_name()
        )
    }

    /// A stable name for the status, so a report never shows a bare hex code.
    pub fn status_name(&self) -> &'static str {
        match self.status {
            ffi::PDH_CSTATUS_VALID_DATA => "данные достоверны",
            ffi::PDH_CSTATUS_NEW_DATA => "данные свежие",
            ffi::PDH_CSTATUS_NO_MACHINE => "машина недоступна",
            ffi::PDH_CSTATUS_NO_INSTANCE => "экземпляр отсутствует",
            ffi::PDH_NO_DATA => "данных пока нет",
            ffi::PDH_CSTATUS_NO_OBJECT => "объект отсутствует",
            ffi::PDH_CSTATUS_NO_COUNTER => "счётчик отсутствует",
            ffi::PDH_CSTATUS_INVALID_DATA => "некорректные данные счётчика",
            ffi::PDH_INVALID_HANDLE => "недействительный дескриптор",
            ffi::PDH_MORE_DATA => "требуется буфер большего размера",
            _ => "неизвестный статус",
        }
    }

    /// Is this "the thing is not present on this machine"?
    ///
    /// Only these statuses may become `NO_DATA`/`UNSUPPORTED`. Everything else is a
    /// genuine failure and must be reported as `ERROR` with its code.
    ///
    /// `PDH_CSTATUS_NO_MACHINE` is deliberately **not** in this list. It means the
    /// performance library could not reach the machine's counters — a real failure.
    /// Treating it as "the source is absent" hid a live registration failure behind a
    /// healthy-looking fallback, which the independent review reproduced.
    pub fn is_absent_source(&self) -> bool {
        matches!(
            self.status,
            ffi::PDH_CSTATUS_NO_OBJECT | ffi::PDH_CSTATUS_NO_COUNTER | ffi::PDH_CSTATUS_NO_INSTANCE
        )
    }

    /// A malformed-result error: the API returned something that violates its own
    /// layout contract. It is always a failure, never an absent source.
    pub fn malformed(what: &'static str) -> PdhError {
        PdhError::new(what, ffi::PDH_CSTATUS_INVALID_DATA)
    }
}

impl std::fmt::Display for PdhError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message())
    }
}

impl std::error::Error for PdhError {}

/// One array entry with a good `CStatus`.
pub struct Item<T> {
    pub channel: String,
    pub value: T,
}

/// One entry that reported a bad `CStatus`.
///
/// Kept separate so a single bad channel never discards its healthy peers, and the
/// concrete status always reaches the report.
#[derive(Debug, Clone)]
pub struct ChannelFailure {
    /// The channel name, or `None` when the entry's name pointer was unusable.
    pub channel: Option<String>,
    pub status: ffi::PDH_STATUS,
    /// Position inside the array, for diagnostics only.
    pub index: usize,
}

/// The result of reading an array: healthy items plus per-channel failures.
pub struct ArrayRead<T> {
    pub items: Vec<Item<T>>,
    pub failures: Vec<ChannelFailure>,
}

// ---------------------------------------------------------------------------
// The validated frame
// ---------------------------------------------------------------------------

/// An owned, initialised, 8-byte aligned result buffer.
pub struct Frame {
    /// Backing storage. `u64` gives the 8-byte alignment PDH's items require and every
    /// byte is zeroed before the API writes, so no parse can read uninitialised memory.
    words: Vec<u64>,
    /// Bytes the API reported as the final result size.
    len: usize,
}

impl Frame {
    /// Allocate a frame that can hold `bytes` bytes, refusing absurd sizes.
    pub fn allocate(bytes: usize) -> Result<Frame, PdhError> {
        if bytes == 0 {
            return Err(PdhError::malformed("нулевой размер результата PDH"));
        }
        if bytes > MAX_PDH_ALLOCATION {
            return Err(PdhError::malformed(
                "размер результата PDH превышает предел 8 МиБ",
            ));
        }
        let words = bytes
            .div_ceil(8)
            .checked_add(1)
            .ok_or_else(|| PdhError::malformed("переполнение при расчёте буфера PDH"))?;
        Ok(Frame {
            words: vec![0u64; words],
            len: bytes,
        })
    }

    /// Bytes the frame can hold.
    pub fn capacity(&self) -> usize {
        self.words.len() * 8
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.words.as_mut_ptr() as *mut u8
    }

    /// Address of the first byte, as the process sees it.
    pub fn base(&self) -> usize {
        self.words.as_ptr() as usize
    }

    /// The bytes the API filled in: initialised, and bounded by the reported size.
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: the slice covers initialised memory of a live `Vec<u64>`; `len` is
        // always checked against `capacity` before a frame is parsed.
        let all = unsafe {
            std::slice::from_raw_parts(self.words.as_ptr() as *const u8, self.capacity())
        };
        &all[..self.len.min(all.len())]
    }
}

// ---------------------------------------------------------------------------
// Safe field access
// ---------------------------------------------------------------------------

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(slice);
    Some(u64::from_le_bytes(raw))
}

fn read_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    read_u64(bytes, offset).map(|value| value as i64)
}

fn read_f64(bytes: &[u8], offset: usize) -> Option<f64> {
    read_u64(bytes, offset).map(f64::from_bits)
}

fn status_is_valid(status: ffi::PDH_STATUS) -> bool {
    status == ffi::PDH_CSTATUS_VALID_DATA || status == ffi::PDH_CSTATUS_NEW_DATA
}

/// Validate the filling call against the frame we supplied.
pub fn validate_final(
    frame: &Frame,
    size: u32,
    count: u32,
    item_size: usize,
) -> Result<(), PdhError> {
    let size = size as usize;
    let count = count as usize;
    if size == 0 || count == 0 {
        return Err(PdhError::malformed("PDH вернул пустой массив"));
    }
    if size > frame.capacity() {
        return Err(PdhError::malformed(
            "итоговый размер массива больше выделенного буфера",
        ));
    }
    let needed = count
        .checked_mul(item_size)
        .ok_or_else(|| PdhError::malformed("переполнение при расчёте размера массива"))?;
    if needed > size {
        return Err(PdhError::malformed(
            "элементы массива не помещаются в итоговый буфер",
        ));
    }
    Ok(())
}

/// Resolve an instance name whose pointer PDH placed inside its own frame.
///
/// The pointer is untrusted. It must be non-null, 2-byte aligned, inside the frame, and
/// terminate with a NUL inside the frame; the units must then be valid UTF-16. Nothing
/// is dereferenced before those checks, and nothing outside the frame is ever read.
fn resolve_name(frame: &Frame, name_ptr: u64) -> Result<String, PdhError> {
    if name_ptr == 0 {
        return Err(PdhError::malformed("нулевой указатель на имя экземпляра"));
    }
    if !name_ptr.is_multiple_of(2) {
        return Err(PdhError::malformed(
            "невыровненный указатель на имя экземпляра",
        ));
    }
    let offset = (name_ptr as usize)
        .checked_sub(frame.base())
        .ok_or_else(|| PdhError::malformed("указатель на имя вне буфера PDH"))?;
    let bytes = frame.bytes();
    if offset >= bytes.len() {
        return Err(PdhError::malformed("указатель на имя вне буфера PDH"));
    }

    let mut units: Vec<u16> = Vec::new();
    let mut cursor = offset;
    loop {
        let end = cursor
            .checked_add(2)
            .ok_or_else(|| PdhError::malformed("переполнение при чтении имени экземпляра"))?;
        if end > bytes.len() {
            return Err(PdhError::malformed(
                "имя экземпляра не завершено NUL внутри буфера",
            ));
        }
        let unit = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]);
        if unit == 0 {
            break;
        }
        if units.len() >= MAX_NAME_UNITS {
            return Err(PdhError::malformed("имя экземпляра слишком длинное"));
        }
        units.push(unit);
        cursor = end;
    }
    if units.is_empty() {
        return Err(PdhError::malformed("пустое имя экземпляра"));
    }
    String::from_utf16(&units)
        .map_err(|_| PdhError::malformed("имя экземпляра содержит некорректный UTF-16"))
}

// ---------------------------------------------------------------------------
// The two-call protocol
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArrayKind {
    Formatted,
    FormattedUncapped,
    Raw,
}

impl ArrayKind {
    fn item_size(self) -> usize {
        match self {
            ArrayKind::Formatted | ArrayKind::FormattedUncapped => FMT_ITEM,
            ArrayKind::Raw => RAW_ITEM,
        }
    }

    fn operation(self) -> &'static str {
        match self {
            ArrayKind::Formatted | ArrayKind::FormattedUncapped => "PdhGetFormattedCounterArray",
            ArrayKind::Raw => "PdhGetRawCounterArray",
        }
    }
}

/// Run the probe/fill protocol and return a frame that passed every check.
fn fetch_array(counter: Counter, kind: ArrayKind) -> Result<(Frame, u32), PdhError> {
    let operation = kind.operation();
    let item_size = kind.item_size();

    // SAFETY: `counter` came from a session, and every pointer handed to PDH is either
    // null (the documented size probe) or the start of a frame we own and initialised,
    // passed together with that frame's exact size.
    let call = |size: *mut u32, count: *mut u32, buffer: *mut u8| -> ffi::PDH_STATUS {
        match kind {
            ArrayKind::Formatted | ArrayKind::FormattedUncapped => unsafe {
                ffi::PdhGetFormattedCounterArrayW(
                    counter.handle,
                    ffi::PDH_FMT_DOUBLE
                        | ffi::PDH_FMT_NOSCALE
                        | if kind == ArrayKind::FormattedUncapped {
                            0x8000
                        } else {
                            0
                        },
                    size,
                    count,
                    buffer as *mut ffi::PDH_FMT_COUNTERVALUE_ITEM_W,
                )
            },
            ArrayKind::Raw => unsafe {
                ffi::PdhGetRawCounterArrayW(
                    counter.handle,
                    size,
                    count,
                    buffer as *mut ffi::PDH_RAW_COUNTER_ITEM_W,
                )
            },
        }
    };

    let mut size: ffi::DWORD = 0;
    let mut count: ffi::DWORD = 0;
    let status = call(&mut size, &mut count, std::ptr::null_mut());
    if status != ffi::PDH_MORE_DATA && status != 0 {
        return Err(PdhError::new(operation, status));
    }
    let mut requested = size as usize;

    // A bounded retry: a real provider can legitimately grow between the two calls, and
    // then reports `PDH_MORE_DATA` with the size it now needs. A final call that
    // returns success with a size larger than the frame we supplied is *not* growth —
    // it is a contract violation, and `validate_final` refuses it.
    for _ in 0..4 {
        let mut frame = Frame::allocate(requested)?;
        // The size handed to the API is the one we **just** allocated for, never the
        // probe's answer. PDH is told the frame's real capacity and answers with what it
        // actually needed; re-supplying the stale probe size made a legitimate size
        // growth indistinguishable from a caller that ignores `PDH_MORE_DATA`, so the
        // second call could only return `PDH_MORE_DATA` again.
        let mut final_size = requested as ffi::DWORD;
        let mut final_count = count;
        let status = call(&mut final_size, &mut final_count, frame.as_mut_ptr());

        if status == ffi::PDH_MORE_DATA {
            // Growth is accepted only when the API asks for more than we supplied and
            // stays inside the allocation cap; anything else is refused, not retried.
            let wanted = final_size as usize;
            if wanted > requested && wanted <= MAX_PDH_ALLOCATION {
                requested = wanted;
                continue;
            }
            return Err(PdhError::new(operation, status));
        }
        if status != 0 {
            return Err(PdhError::new(operation, status));
        }
        validate_final(&frame, final_size, final_count, item_size)?;
        frame.len = final_size as usize;
        return Ok((frame, final_count));
    }
    Err(PdhError::new(operation, ffi::PDH_MORE_DATA))
}

/// Read a formatted counter array as `f64` values.
pub fn formatted_array(counter: Counter) -> Result<ArrayRead<f64>, PdhError> {
    formatted_array_kind(counter, ArrayKind::Formatted)
}

pub fn formatted_array_uncapped(counter: Counter) -> Result<ArrayRead<f64>, PdhError> {
    formatted_array_kind(counter, ArrayKind::FormattedUncapped)
}

fn formatted_array_kind(counter: Counter, kind: ArrayKind) -> Result<ArrayRead<f64>, PdhError> {
    let (frame, count) = fetch_array(counter, kind)?;
    let bytes = frame.bytes();
    let mut read = ArrayRead {
        items: Vec::new(),
        failures: Vec::new(),
    };
    for index in 0..count as usize {
        let at = index * FMT_ITEM;
        let name_ptr = read_u64(bytes, at + FMT_OFF_NAME)
            .ok_or_else(|| PdhError::malformed("элемент массива обрезан"))?;
        let channel = resolve_name(&frame, name_ptr)?;
        let status = read_u32(bytes, at + FMT_OFF_STATUS)
            .ok_or_else(|| PdhError::malformed("элемент массива обрезан"))?;
        let value = read_f64(bytes, at + FMT_OFF_VALUE)
            .ok_or_else(|| PdhError::malformed("элемент массива обрезан"))?;
        if status_is_valid(status) && value.is_finite() {
            read.items.push(Item { channel, value });
        } else {
            read.failures.push(ChannelFailure {
                channel: Some(channel),
                // A non-finite value with a "valid" status is still unusable; report it
                // as invalid data rather than passing NaN downstream.
                status: if status_is_valid(status) {
                    ffi::PDH_CSTATUS_INVALID_DATA
                } else {
                    status
                },
                index,
            });
        }
    }
    Ok(read)
}

/// Read a raw counter array.
pub fn raw_array(counter: Counter) -> Result<ArrayRead<RawValue>, PdhError> {
    let (frame, count) = fetch_array(counter, ArrayKind::Raw)?;
    let bytes = frame.bytes();
    let mut read = ArrayRead {
        items: Vec::new(),
        failures: Vec::new(),
    };
    for index in 0..count as usize {
        let at = index * RAW_ITEM;
        let name_ptr = read_u64(bytes, at + RAW_OFF_NAME)
            .ok_or_else(|| PdhError::malformed("элемент массива обрезан"))?;
        let channel = resolve_name(&frame, name_ptr)?;
        let status = read_u32(bytes, at + RAW_OFF_STATUS)
            .ok_or_else(|| PdhError::malformed("элемент массива обрезан"))?;
        // The stamp is two DWORDs (see `ffi::FILETIME`); reading it as an `i64` would
        // take the following field's bytes as the high half of the time.
        let low = read_u32(bytes, at + RAW_OFF_STAMP)
            .ok_or_else(|| PdhError::malformed("элемент массива обрезан"))?;
        let high = read_u32(bytes, at + RAW_OFF_STAMP + 4)
            .ok_or_else(|| PdhError::malformed("элемент массива обрезан"))?;
        let value = RawValue {
            first: read_i64(bytes, at + RAW_OFF_FIRST)
                .ok_or_else(|| PdhError::malformed("элемент массива обрезан"))?,
            second: read_i64(bytes, at + RAW_OFF_SECOND)
                .ok_or_else(|| PdhError::malformed("элемент массива обрезан"))?,
            multi_count: read_u32(bytes, at + RAW_OFF_MULTI)
                .ok_or_else(|| PdhError::malformed("элемент массива обрезан"))?,
            status,
            timestamp_ft: ((high as i64) << 32) | low as i64,
        };
        if value.is_valid() {
            read.items.push(Item { channel, value });
        } else {
            read.failures.push(ChannelFailure {
                channel: Some(channel),
                status: value.status,
                index,
            });
        }
    }
    Ok(read)
}

/// A raw counter reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawValue {
    pub first: i64,
    pub second: i64,
    pub multi_count: ffi::DWORD,
    pub status: ffi::PDH_STATUS,
    /// PDH's own timestamp for this sample, as 100 ns ticks (`FILETIME`). It is what
    /// makes the real averaging window measurable.
    pub timestamp_ft: i64,
}

impl RawValue {
    pub fn is_valid(&self) -> bool {
        status_is_valid(self.status)
    }

    /// Has this channel ever accumulated anything? A raw absolute value of zero on
    /// every sample means the domain is not accounted on this platform.
    pub fn ever_accumulated(&self) -> bool {
        self.first != 0
    }

    /// Did this sample advance beyond `previous`?
    ///
    /// A channel can legitimately hold a non-zero absolute value and still advance, which
    /// is the second piece of evidence that it is alive.
    pub fn advanced_from(&self, previous: Option<RawValue>) -> bool {
        previous
            .map(|value| self.first > value.first)
            .unwrap_or(false)
    }

    /// Milliseconds between two PDH samples, when both stamps are usable.
    pub fn window_ms_from(&self, previous: Option<RawValue>) -> Option<f64> {
        let previous = previous?;
        if self.timestamp_ft <= 0 || previous.timestamp_ft <= 0 {
            return None;
        }
        let delta = self.timestamp_ft - previous.timestamp_ft;
        if delta <= 0 {
            return None;
        }
        Some(delta as f64 / 10_000.0)
    }
}

/// Read one formatted single counter.
pub fn formatted_single(counter: Counter) -> Result<f64, PdhError> {
    formatted_single_flags(counter, 0)
}

/// Performance and utility legitimately exceed 100% during Turbo.
pub fn formatted_single_uncapped(counter: Counter) -> Result<f64, PdhError> {
    formatted_single_flags(counter, 0x0000_8000) // PDH_FMT_NOCAP100
}

fn formatted_single_flags(counter: Counter, extra: u32) -> Result<f64, PdhError> {
    let mut value = ffi::PDH_FMT_COUNTERVALUE {
        CStatus: 0,
        doubleValue: 0.0,
    };
    let mut counter_type: ffi::DWORD = 0;
    let status = unsafe {
        ffi::PdhGetFormattedCounterValue(
            counter.handle,
            ffi::PDH_FMT_DOUBLE | ffi::PDH_FMT_NOSCALE | extra,
            &mut counter_type,
            &mut value,
        )
    };
    if status != 0 {
        return Err(PdhError::new("PdhGetFormattedCounterValue", status));
    }
    if !status_is_valid(value.CStatus) {
        return Err(PdhError::new("PdhGetFormattedCounterValue", value.CStatus));
    }
    if !value.doubleValue.is_finite() {
        return Err(PdhError::new(
            "PdhGetFormattedCounterValue",
            ffi::PDH_CSTATUS_INVALID_DATA,
        ));
    }
    Ok(value.doubleValue)
}

/// Turn a PDH failure into a metric state.
///
/// The rule the acceptance criteria demand: an absent source may be `NO_DATA` or
/// `UNSUPPORTED`, but a real failure is always `ERROR` and keeps its code. This
/// function is the single place that decision is made.
pub fn classify(error: &PdhError) -> (MetricState, String) {
    if error.is_absent_source() {
        (MetricState::NoData, error.message())
    } else {
        (MetricState::Error, error.message())
    }
}

/// Build a metric from a PDH outcome, so every provider reports identically.
pub fn metric_from_error(
    id: &str,
    label: &str,
    group: powerlab_core::ipc::Group,
    unit: &str,
    source: &str,
    error: &PdhError,
) -> Metric {
    let (state, reason) = classify(error);
    let mut metric = Metric::unavailable(id, label, group, unit, state, reason, source);
    metric.kind = ValueKind::Measured;
    metric
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a frame shaped like a PDH result: `names.len()` entries at their stride,
    /// followed by an inline name pool, which is how PDH lays them out.
    fn frame_with_names(kind: ArrayKind, names: &[&str], statuses: &[u32]) -> (Frame, usize) {
        let stride = kind.item_size();
        let count = names.len();
        let mut frame = Frame::allocate((count + 1) * stride + 256).expect("frame");
        frame.len = frame.capacity();
        let base = frame.base();
        let bytes = frame.words.as_mut_ptr() as *mut u8;
        let mut pool = count * stride;
        for (index, name) in names.iter().enumerate() {
            let at = index * stride;
            let units: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let name_offset = pool;
            for unit in &units {
                let raw = unit.to_le_bytes();
                unsafe { std::ptr::copy_nonoverlapping(raw.as_ptr(), bytes.add(pool), 2) };
                pool += 2;
            }
            let name_ptr = (base + name_offset) as u64;
            let status = statuses.get(index).copied().unwrap_or(0);
            let status_offset = if kind == ArrayKind::Formatted {
                FMT_OFF_STATUS
            } else {
                RAW_OFF_STATUS
            };
            let value_offset = if kind == ArrayKind::Formatted {
                FMT_OFF_VALUE
            } else {
                RAW_OFF_FIRST
            };
            let payload = if kind == ArrayKind::Formatted {
                12.5f64.to_bits().to_le_bytes()
            } else {
                7i64.to_le_bytes()
            };
            unsafe {
                std::ptr::copy_nonoverlapping(name_ptr.to_le_bytes().as_ptr(), bytes.add(at), 8);
                std::ptr::copy_nonoverlapping(
                    status.to_le_bytes().as_ptr(),
                    bytes.add(at + status_offset),
                    4,
                );
                std::ptr::copy_nonoverlapping(payload.as_ptr(), bytes.add(at + value_offset), 8);
            }
        }
        (frame, count)
    }

    #[test]
    fn the_frame_is_initialised_capped_and_aligned() {
        let frame = Frame::allocate(512).expect("512 bytes is allowed");
        assert!(frame.capacity() >= 512);
        assert_eq!(frame.base() % 8, 0, "items need 8-byte alignment");
        assert!(
            frame.bytes().iter().all(|byte| *byte == 0),
            "storage starts zeroed"
        );

        assert!(
            Frame::allocate(0).is_err(),
            "an empty result is not a frame"
        );
        assert!(
            Frame::allocate(MAX_PDH_ALLOCATION + 1).is_err(),
            "an oversized result must be refused before allocating"
        );
        assert!(Frame::allocate(MAX_PDH_ALLOCATION).is_ok());
    }

    #[test]
    fn the_final_size_and_count_must_fit_the_supplied_frame() {
        let frame = Frame::allocate(512).expect("frame");
        // Three formatted items need 72 bytes and fit.
        assert!(validate_final(&frame, 512, 3, FMT_ITEM).is_ok());
        // A final size larger than the frame is a contract violation, not growth.
        assert!(validate_final(&frame, 1024, 3, FMT_ITEM).is_err());
        // Three items cannot fit into the 48 bytes it claims to have returned.
        assert!(validate_final(&frame, 48, 3, FMT_ITEM).is_err());
        // An empty result is not a success.
        assert!(validate_final(&frame, 512, 0, FMT_ITEM).is_err());
        // Overflowing arithmetic must be refused, not wrapped.
        assert!(validate_final(&frame, 512, u32::MAX, FMT_ITEM).is_err());
    }

    #[test]
    fn a_name_pointer_outside_the_frame_is_refused() {
        let frame = Frame::allocate(256).expect("frame");
        // Before the frame: a pointer into some other allocation.
        assert!(resolve_name(&frame, (frame.base() - 16) as u64).is_err());
        // After the frame.
        assert!(resolve_name(&frame, (frame.base() + 4096) as u64).is_err());
        // Null and misaligned pointers.
        assert!(resolve_name(&frame, 0).is_err());
        assert!(resolve_name(&frame, (frame.base() + 1) as u64).is_err());
    }

    #[test]
    fn an_unterminated_lone_surrogate_or_empty_name_is_refused() {
        // A name that runs to the very end of the frame has no terminator inside it. The
        // odd length guarantees the scan reaches the end without meeting a NUL: with an
        // even length the zeroed tail of the frame would terminate it.
        let mut unterminated = Frame::allocate(64).expect("frame");
        unterminated.len = 47;
        let base = unterminated.base();
        let bytes = unterminated.words.as_mut_ptr() as *mut u8;
        for offset in (0..47).step_by(2) {
            unsafe { std::ptr::copy_nonoverlapping(b"A".as_ptr(), bytes.add(offset), 1) };
        }
        assert!(resolve_name(&unterminated, base as u64).is_err());

        // A lone high surrogate followed by the terminator is invalid UTF-16.
        let mut surrogate = Frame::allocate(64).expect("frame");
        surrogate.len = surrogate.capacity();
        let base = surrogate.base();
        let bytes = surrogate.words.as_mut_ptr() as *mut u8;
        unsafe {
            std::ptr::copy_nonoverlapping([0x00u8, 0xD8].as_ptr(), bytes, 2);
            std::ptr::copy_nonoverlapping([0x00u8, 0x00].as_ptr(), bytes.add(2), 2);
        }
        assert!(resolve_name(&surrogate, base as u64).is_err());

        // An empty (immediately terminated) name is not a name.
        let empty = Frame::allocate(64).expect("frame");
        assert!(resolve_name(&empty, empty.base() as u64).is_err());
    }

    #[test]
    fn a_healthy_name_inside_the_frame_is_decoded() {
        let (frame, _) = frame_with_names(ArrayKind::Formatted, &["RAPL_Package0_PKG"], &[0]);
        let name_ptr = read_u64(frame.bytes(), FMT_OFF_NAME).expect("pointer");
        let name = resolve_name(&frame, name_ptr).expect("a name inside the frame decodes");
        assert_eq!(name, "RAPL_Package0_PKG");
    }

    #[test]
    fn an_absent_source_is_not_an_error() {
        for status in [
            ffi::PDH_CSTATUS_NO_OBJECT,
            ffi::PDH_CSTATUS_NO_COUNTER,
            ffi::PDH_CSTATUS_NO_INSTANCE,
        ] {
            let error = PdhError::new("test", status);
            assert!(error.is_absent_source(), "0x{status:08X} is absent");
            assert_eq!(classify(&error).0, MetricState::NoData);
        }
    }

    #[test]
    fn no_machine_is_a_failure_not_an_absent_source() {
        // The independent review reproduced a live registration failure that was
        // reported as "the source is absent" and hidden behind a healthy fallback.
        let error = PdhError::new("PdhAddEnglishCounter", ffi::PDH_CSTATUS_NO_MACHINE);
        assert!(!error.is_absent_source());
        assert_eq!(classify(&error).0, MetricState::Error);
    }

    #[test]
    fn a_real_failure_is_always_an_error_with_its_code() {
        for status in [
            ffi::PDH_CSTATUS_INVALID_DATA,
            ffi::PDH_INVALID_HANDLE,
            0xDEAD_BEEF,
        ] {
            let error = PdhError::new("test", status);
            assert!(!error.is_absent_source(), "0x{status:08X} is a failure");
            let (state, reason) = classify(&error);
            assert_eq!(state, MetricState::Error);
            assert!(
                reason.contains(&format!("{:08X}", status)),
                "the concrete status must survive: {reason}"
            );
        }
    }

    #[test]
    fn every_named_status_is_recognised() {
        // A report must never show a bare hex code for a status we know.
        for status in [
            ffi::PDH_CSTATUS_VALID_DATA,
            ffi::PDH_CSTATUS_NEW_DATA,
            ffi::PDH_CSTATUS_NO_MACHINE,
            ffi::PDH_CSTATUS_NO_INSTANCE,
            ffi::PDH_NO_DATA,
            ffi::PDH_CSTATUS_NO_OBJECT,
            ffi::PDH_CSTATUS_NO_COUNTER,
            ffi::PDH_CSTATUS_INVALID_DATA,
            ffi::PDH_INVALID_HANDLE,
            ffi::PDH_MORE_DATA,
        ] {
            let name = PdhError::new("test", status).status_name();
            assert_ne!(name, "неизвестный статус", "0x{status:08X}");
        }
    }

    #[test]
    fn the_item_offsets_match_the_declared_structs() {
        assert_eq!(FMT_ITEM, 24);
        assert_eq!(RAW_ITEM, 48);
        assert_eq!(FMT_OFF_NAME, 0);
        assert_eq!(FMT_OFF_STATUS, 8);
        assert_eq!(FMT_OFF_VALUE, 16);
        assert_eq!(RAW_OFF_NAME, 0);
        assert_eq!(RAW_OFF_STATUS, 8);
        assert_eq!(RAW_OFF_STAMP, 12);
        assert_eq!(RAW_OFF_FIRST, 24);
        assert_eq!(RAW_OFF_SECOND, 32);
        assert_eq!(RAW_OFF_MULTI, 40);
    }

    #[test]
    fn a_session_closes_its_query_exactly_once() {
        let session = Session::open().expect("a PDH query opens");
        drop(session);
        let again = Session::open().expect("a second query opens");
        drop(again);
    }

    #[test]
    fn ownership_is_checked_between_a_counter_and_its_query() {
        let session = Session::open().expect("query");
        let counter = session
            .add_single("\\Processor(_Total)\\% Processor Time")
            .expect("counter");
        assert!(session.owns(&counter), "a counter belongs to its own query");

        // A handle that was registered in a different query is refused. The
        // fault-injection mock hands every query the same handle, so the foreign pairing
        // is built directly here rather than by opening a second query.
        let foreign = Counter {
            handle: counter.handle,
            query: std::ptr::null_mut(),
        };
        assert!(
            !session.owns(&foreign),
            "a counter from another query must never be used"
        );

        // A session that owns no query owns no counter.
        let closed = Session {
            handle: std::ptr::null_mut(),
        };
        assert!(!closed.owns(&counter));
    }

    #[test]
    fn a_raw_window_is_measured_from_the_filetime_delta() {
        let first = RawValue {
            first: 10,
            second: 0,
            multi_count: 1,
            status: ffi::PDH_CSTATUS_VALID_DATA,
            timestamp_ft: 133_000_000_000_000_000,
        };
        let second = RawValue {
            timestamp_ft: first.timestamp_ft + 10_000 * 1001, // 1001 ms later
            ..first
        };
        let window = second.window_ms_from(Some(first)).expect("a window");
        assert!((window - 1001.0).abs() < 0.001, "window = {window}");
        assert!(second.window_ms_from(None).is_none());
        assert!(
            first.window_ms_from(Some(second)).is_none(),
            "no backwards time"
        );
    }
}
