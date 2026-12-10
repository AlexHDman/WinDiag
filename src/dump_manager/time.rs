//! Crash evidence clocks. Keep the original timestamp and its provenance.
use serde::Serialize;
use windows_sys::Win32::{
    Foundation::{FILETIME, SYSTEMTIME},
    System::Time::{SystemTimeToFileTime, TzSpecificLocalTimeToSystemTimeEx},
};

const TICKS_PER_SECOND: u64 = 10_000_000;
const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const MAX_UNIX: i64 = 253_402_300_799;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(super) struct Stamp {
    pub raw: String,
    pub source: &'static str,
    pub zone: Option<String>,
    pub precision: &'static str,
    pub unix_seconds: Option<i64>,
}

impl Stamp {
    pub fn new(raw: &str, source: &'static str) -> Self {
        let parts = parse(raw);
        Self {
            raw: raw.into(),
            source,
            zone: parts.as_ref().map(|(_, zone)| zone.clone()),
            precision: if raw.starts_with("filetime:") {
                "100 ns"
            } else if raw.starts_with("unix-ms:")
                || raw.strip_prefix("unix:").is_some_and(|n| n.len() >= 12)
                || raw.as_bytes().get(19) == Some(&b'.')
            {
                "subsecond"
            } else {
                "second"
            },
            unix_seconds: parts.map(|(unix, _)| unix),
        }
    }
}

pub(super) fn unix(raw: &str) -> Option<i64> {
    parse(raw).map(|(seconds, _)| seconds)
}

pub(super) fn ticks_to_unix(ticks: u64) -> Option<i64> {
    i64::try_from(ticks.checked_sub(UNIX_EPOCH_TICKS)? / TICKS_PER_SECOND)
        .ok()
        .filter(|n| *n <= MAX_UNIX)
}

pub(super) fn shown(raw: &str, ru: bool) -> String {
    let local = unix(raw).and_then(|epoch| crate::ui::sysinfo::local_time_of_unix(epoch as u64));
    if let Some(t) = local {
        return if ru {
            format!("{} {}", t.date_dmy(), t.hms())
        } else {
            format!("{:04}-{:02}-{:02} {}", t.year, t.month, t.day, t.hms())
        };
    }
    if raw.is_empty() {
        "—".into()
    } else {
        // Preserve unfamiliar debugger timestamps without inventing a time zone.
        raw.trim().into()
    }
}

fn parse(raw: &str) -> Option<(i64, String)> {
    let raw = raw.trim();
    if let Some(number) = raw.strip_prefix("filetime:") {
        return Some((ticks_to_unix(number.parse().ok()?)?, "UTC".into()));
    }
    if let Some(number) = raw
        .strip_prefix("unix-ms:")
        .or_else(|| raw.strip_prefix("unix:"))
    {
        let epoch: i64 = number.parse().ok()?;
        let seconds = if raw.starts_with("unix-ms:") || number.len() >= 12 {
            epoch / 1000
        } else {
            epoch
        };
        return (0..=MAX_UNIX)
            .contains(&seconds)
            .then(|| (seconds, "UTC".into()));
    }
    if matches!(raw.as_bytes().get(10), Some(b'T' | b' ')) && raw.as_bytes().get(4) == Some(&b'-') {
        let wall = calendar(
            raw.get(..4)?.parse().ok()?,
            raw.get(5..7)?.parse().ok()?,
            raw.get(8..10)?.parse().ok()?,
            raw.get(11..19)?,
        )?;
        let mut zone = raw.get(19..)?;
        if let Some(fraction) = zone.strip_prefix('.') {
            zone = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
            if zone.len() == fraction.len() {
                return None;
            }
        }
        return with_zone(wall, zone);
    }
    // CDB example: Fri Dec  4 18:28:30.450 2026 (UTC + 4:00)
    let (wall, zone) = raw.strip_suffix(')')?.rsplit_once(" (UTC")?;
    let mut fields = wall.split_whitespace();
    fields.next()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| Some(*m) == fields.clone().next())? as u16
        + 1;
    fields.next()?;
    let day = fields.next()?.parse().ok()?;
    let time = fields.next()?.split('.').next()?;
    let year = fields.next()?.parse().ok()?;
    let zone: String = zone.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    with_zone(
        calendar(year, month, day, time)?,
        if zone.is_empty() { "Z" } else { &zone },
    )
}

fn calendar(year: u16, month: u16, day: u16, clock: &str) -> Option<SYSTEMTIME> {
    let mut parts = clock.split(':');
    let system = SYSTEMTIME {
        wYear: year,
        wMonth: month,
        wDay: day,
        wHour: parts.next()?.parse().ok()?,
        wMinute: parts.next()?.parse().ok()?,
        wSecond: parts.next()?.parse().ok()?,
        ..Default::default()
    };
    parts.next().is_none().then_some(system)
}

fn with_zone(wall: SYSTEMTIME, zone: &str) -> Option<(i64, String)> {
    let mut file = FILETIME::default();
    let (utc, offset, source) = match zone {
        "" => {
            let mut utc = SYSTEMTIME::default();
            // SAFETY: Win32 converts the two valid SYSTEMTIME buffers using the host's zone.
            if unsafe { TzSpecificLocalTimeToSystemTimeEx(std::ptr::null(), &wall, &mut utc) } == 0
            {
                return None;
            }
            (
                utc,
                0,
                "Local Windows time (offset absent from original)".into(),
            )
        }
        "Z" | "z" => (wall, 0, "UTC".into()),
        _ => {
            let (sign, hhmm) = match zone.as_bytes().first()? {
                b'+' => (1, zone.get(1..)?),
                b'-' => (-1, zone.get(1..)?),
                _ => return None,
            };
            let (hours, minutes) = hhmm.split_once(':')?;
            let hours: i64 = hours.parse().ok()?;
            let minutes: i64 = minutes.parse().ok()?;
            if !(0..=23).contains(&hours) || !(0..=59).contains(&minutes) {
                return None;
            }
            (wall, sign * (hours * 3600 + minutes * 60), zone.into())
        }
    };
    // SAFETY: The input structure is initialized; FILETIME is an exclusive output.
    if unsafe { SystemTimeToFileTime(&utc, &mut file) } == 0 {
        return None;
    }
    let ticks = u64::from(file.dwLowDateTime) | (u64::from(file.dwHighDateTime) << 32);
    let seconds = ticks_to_unix(ticks)?.checked_sub(offset)?;
    (0..=MAX_UNIX)
        .contains(&seconds)
        .then_some((seconds, source))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_clocks_normalize_to_the_same_instant() {
        let example = "unix:1796394514";
        let iso = "2026-12-04T14:28:34.012Z";
        let offset = "2026-12-04T18:28:34+04:00";
        let debugger = "Fri Dec  4 18:28:34.450 2026 (UTC + 4:00)";
        let stamp = Stamp::new(debugger, "CDB session");
        assert_eq!(stamp.raw, debugger);
        assert_eq!(stamp.zone.as_deref(), Some("+4:00"));
        assert_eq!(stamp.unix_seconds, Some(1796394514));
        assert_eq!(unix(example), unix(iso));
        assert_eq!(unix("unix-ms:1796394514012"), unix(iso));
        assert_eq!(unix("filetime:134408681140120000"), unix(iso));
        assert_eq!(unix(offset), unix(debugger));
        assert_eq!(shown(example, true), shown(offset, true));
        assert!(!shown(example, true).starts_with("unix:"));
        assert_eq!(shown(example, true).len(), 19);
        assert_eq!(unix("2026-11-31T00:00:00Z"), None);
        assert_eq!(unix("2026-12-04T00:00:00.+04:00"), None);
        assert_eq!(unix("unix:9999999999999999999"), None);
    }
}
