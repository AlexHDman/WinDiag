//! System memory (RAM) usage from `GlobalMemoryStatusEx`.
//!
//! A documented, query-only kernel32 call that needs no privileges and touches no
//! hardware: it reports the commit-free physical memory Windows itself accounts for. It
//! restores the RAM used / available / load readings the controlled LHM set showed on the
//! same PC (LHM reads the same call), without LHM, PawnIO or any driver.
//!
//! A failed call is an `ERROR` with the Win32 code; nothing is substituted.

use powerlab_core::ipc::{Confidence, Group, Metric, MetricState, ValueKind};

const SOURCE: &str = "windows.GlobalMemoryStatusEx";

#[repr(C)]
#[derive(Default)]
struct MemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

// The documented layout is 64 bytes; `dwLength` must carry exactly this size.
const _: () = assert!(std::mem::size_of::<MemoryStatusEx>() == 64);

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
    fn GetLastError() -> u32;
}

/// What Windows reported, in bytes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MemoryReading {
    pub total: u64,
    pub available: u64,
    /// `dwMemoryLoad`, the percentage Windows itself reports.
    pub load_percent: u32,
}

#[cfg(windows)]
fn read() -> Result<MemoryReading, String> {
    let mut status = MemoryStatusEx {
        length: std::mem::size_of::<MemoryStatusEx>() as u32,
        ..Default::default()
    };
    if unsafe { GlobalMemoryStatusEx(&mut status) } == 0 {
        return Err(format!(
            "GlobalMemoryStatusEx не выполнена (Win32 {})",
            unsafe { GetLastError() }
        ));
    }
    Ok(MemoryReading {
        total: status.total_phys,
        available: status.avail_phys,
        load_percent: status.memory_load,
    })
}

#[cfg(not(windows))]
fn read() -> Result<MemoryReading, String> {
    Err("GlobalMemoryStatusEx доступна только в Windows".into())
}

const MIB: f64 = 1024.0 * 1024.0;

/// The three RAM metrics for one reading, or three `ERROR` metrics for a failed call.
pub fn metrics_from(reading: Result<MemoryReading, String>) -> Vec<Metric> {
    let reading = match reading {
        Ok(r) if r.total > 0 && r.available <= r.total && r.load_percent <= 100 => r,
        Ok(r) => {
            let reason = format!(
                "GlobalMemoryStatusEx вернула несогласованные значения: total={} available={} load={}; значения не подставляются",
                r.total, r.available, r.load_percent
            );
            return error_rows(&reason);
        }
        Err(reason) => return error_rows(&reason),
    };
    let used = reading.total - reading.available;
    let mut rows = Vec::with_capacity(3);
    for (id, label, bytes) in [
        ("ram.used", "Занятая память (RAM)", used),
        ("ram.available", "Доступная память (RAM)", reading.available),
    ] {
        let mut m = Metric::measured(id, label, Group::Memory, "MiB", bytes as f64 / MIB, SOURCE);
        m.raw_value = Some(bytes as f64);
        m.raw_unit = Some("bytes".into());
        m.confidence = Confidence::High;
        m.kind = if id == "ram.used" {
            ValueKind::Derived
        } else {
            ValueKind::Measured
        };
        m.notes.push(format!(
            "ullTotalPhys={} ullAvailPhys={}; used = total - available",
            reading.total, reading.available
        ));
        rows.push(m);
    }
    let mut load = Metric::measured(
        "ram.load",
        "Загрузка памяти (RAM)",
        Group::Memory,
        "%",
        f64::from(reading.load_percent),
        SOURCE,
    );
    load.raw_value = Some(f64::from(reading.load_percent));
    load.raw_unit = Some("%".into());
    load.confidence = Confidence::High;
    load.notes
        .push("dwMemoryLoad as reported by Windows (integer percent)".into());
    rows.push(load);
    rows
}

fn error_rows(reason: &str) -> Vec<Metric> {
    [
        ("ram.used", "Занятая память (RAM)", "MiB"),
        ("ram.available", "Доступная память (RAM)", "MiB"),
        ("ram.load", "Загрузка памяти (RAM)", "%"),
    ]
    .into_iter()
    .map(|(id, label, unit)| {
        Metric::unavailable(
            id,
            label,
            Group::Memory,
            unit,
            MetricState::Error,
            reason.to_string(),
            SOURCE,
        )
    })
    .collect()
}

/// Read the current RAM usage.
pub fn metrics() -> Vec<Metric> {
    metrics_from(read())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reading_becomes_used_available_and_load() {
        let rows = metrics_from(Ok(MemoryReading {
            total: 48 * 1024 * 1024 * 1024,
            available: 40 * 1024 * 1024 * 1024,
            load_percent: 17,
        }));
        let get = |id: &str| rows.iter().find(|m| m.id == id).expect(id).clone();
        assert_eq!(get("ram.used").value, Some(8.0 * 1024.0));
        assert_eq!(get("ram.available").value, Some(40.0 * 1024.0));
        assert_eq!(get("ram.load").value, Some(17.0));
        assert!(rows.iter().all(|m| m.state.has_value()));
    }

    #[test]
    fn a_failed_call_is_an_error_without_a_number() {
        let rows = metrics_from(Err("GlobalMemoryStatusEx не выполнена (Win32 87)".into()));
        assert_eq!(rows.len(), 3);
        assert!(rows
            .iter()
            .all(|m| m.state == MetricState::Error && m.value.is_none()));
        assert!(rows[0].reason.as_deref().unwrap_or("").contains("Win32 87"));
    }

    #[test]
    fn inconsistent_values_are_refused_not_clamped() {
        let rows = metrics_from(Ok(MemoryReading {
            total: 10,
            available: 20,
            load_percent: 5,
        }));
        assert!(rows.iter().all(|m| m.state == MetricState::Error));
    }
}
