//! Read only the documented stowed-exception headers in captured minidump memory.
//! No debugger extension, PDB, arbitrary memory scan, or original message is needed.
//! https://learn.microsoft.com/windows/win32/wer/stowed-exception-information-v2
use serde::Serialize;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) const CODE: u32 = 0xC000_027B;
const LIMIT_RECORDS: u64 = 32;
const LIMIT_RANGES: u64 = 131_072;

#[derive(Clone, Debug, Serialize)]
pub(super) struct Original {
    pub version: u8,
    pub hresult: String,
    pub form: u8,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct Evidence {
    pub state: &'static str,
    pub records: Vec<Original>,
}

type Region = (u64, u64, u64); // Virtual address, captured length, file offset.

fn read_at<const N: usize>(
    input: &mut (impl Read + Seek),
    file_len: u64,
    offset: u64,
) -> io::Result<[u8; N]> {
    if offset.checked_add(N as u64).is_none_or(|n| n > file_len) {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let mut bytes = [0; N];
    input.seek(SeekFrom::Start(offset))?;
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

fn le64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

fn regions(
    input: &mut (impl Read + Seek),
    file_len: u64,
    directory: (u32, u64, u64),
    stop: &AtomicBool,
    out: &mut Vec<Region>,
) -> io::Result<()> {
    let (kind, size, offset) = directory;
    let (descriptors, count, mut file) = if kind == 9 && size >= 16 {
        let header = read_at::<16>(input, file_len, offset)?;
        (offset + 16, le64(&header), le64(&header[8..]))
    } else if kind == 5 && size >= 4 {
        (
            offset + 4,
            u64::from(le32(&read_at::<4>(input, file_len, offset)?)),
            0,
        )
    } else {
        return Ok(());
    };
    if count > LIMIT_RANGES
        || count * 16 > size.saturating_sub(descriptors - offset)
        || (out.len() as u64).saturating_add(count) > LIMIT_RANGES
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    for index in 0..count {
        if stop.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let row = read_at::<16>(input, file_len, descriptors + index * 16)?;
        let (address, bytes) = (
            le64(&row),
            if kind == 9 {
                le64(&row[8..])
            } else {
                u64::from(le32(&row[8..]))
            },
        );
        let payload = if kind == 9 {
            let next = file.checked_add(bytes).ok_or(io::ErrorKind::InvalidData)?;
            let payload = file;
            file = next;
            payload
        } else {
            u64::from(le32(&row[12..]))
        };
        if bytes != 0
            && payload >= 32
            && payload
                .checked_add(bytes)
                .is_some_and(|end| end <= file_len)
            && address.checked_add(bytes).is_some()
        {
            out.push((address, bytes, payload));
        }
    }
    Ok(())
}

fn translate(regions: &[Region], address: u64, length: u64) -> Option<u64> {
    if address == 0 {
        return None;
    }
    let mut matches = regions.iter().filter_map(|&(start, len, offset)| {
        let displacement = address.checked_sub(start)?;
        (displacement.checked_add(length)? <= len).then(|| offset + displacement)
    });
    let candidate = matches.next()?;
    matches
        .all(|offset| offset == candidate)
        .then_some(candidate)
}

fn read_headers(
    input: &mut (impl Read + Seek),
    file_len: u64,
    pointer_bytes: u64,
    stop: &AtomicBool,
) -> io::Result<Evidence> {
    let header = read_at::<32>(input, file_len, 0)?;
    let streams = u64::from(le32(&header[8..]));
    let start = u64::from(le32(&header[12..]));
    if &header[..4] != b"MDMP" || !(1..=4096).contains(&streams) || start < 32 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut exception = None;
    let mut memory = Vec::new();
    for index in 0..streams {
        let row = read_at::<12>(input, file_len, start + index * 12)?;
        let descriptor = (
            le32(&row),
            u64::from(le32(&row[4..])),
            u64::from(le32(&row[8..])),
        );
        match descriptor {
            (6, size, offset) if size >= 56 => {
                let value = read_at::<56>(input, file_len, offset)?;
                if le32(&value[8..]) == CODE && le32(&value[32..]) >= 2 {
                    exception = Some((le64(&value[40..]), le64(&value[48..])));
                }
            }
            (5 | 9, _, _) => memory.push(descriptor),
            _ => {}
        }
    }
    let Some((array, total)) = exception else {
        return Ok(Evidence {
            state: "EXCEPTION_PARAMETERS_MISSING",
            records: vec![],
        });
    };
    if array == 0 || total == 0 {
        return Ok(Evidence {
            state: "EXCEPTION_PARAMETERS_MISSING",
            records: vec![],
        });
    }
    let mut ranges = Vec::new();
    for descriptor in memory {
        regions(input, file_len, descriptor, stop, &mut ranges)?;
    }
    let mut records = Vec::new();
    for i in 0..total.min(LIMIT_RECORDS) {
        let Some(address) = array
            .checked_add(i * pointer_bytes)
            .and_then(|pointer| translate(&ranges, pointer, pointer_bytes))
        else {
            continue;
        };
        let original = if pointer_bytes == 4 {
            u64::from(le32(&read_at::<4>(input, file_len, address)?))
        } else {
            le64(&read_at::<8>(input, file_len, address)?)
        };
        let Some(offset) = translate(&ranges, original, 16) else {
            continue;
        };
        let record = read_at::<16>(input, file_len, offset)?;
        let version = match le32(&record[4..]) {
            0x5345_3031 => 1, // Windows C literal SE01
            0x5345_3032 => 2, // Windows C literal SE02
            _ => continue,
        };
        let size = u64::from(le32(&record));
        let minimum = match (pointer_bytes, version) {
            (4, 1) => 32,
            (4, _) | (8, 1) => 40,
            _ => 56,
        };
        let form = (le32(&record[12..]) & 3) as u8;
        if (minimum..=512).contains(&size) && (1..=2).contains(&form) {
            records.push(Original {
                version,
                hresult: format!("0x{:08X}", le32(&record[8..])),
                form,
            });
        }
    }
    let state = if records.is_empty() {
        "ORIGINAL_MEMORY_NOT_CAPTURED_OR_INVALID"
    } else if records.len() as u64 != total {
        "PARTIAL_ORIGINAL_RECORDS"
    } else {
        "ORIGINAL_HRESULT_READ"
    };
    Ok(Evidence { state, records })
}

pub(super) fn read(
    input: &mut (impl Read + Seek),
    len: u64,
    machine: Option<u32>,
    stop: &AtomicBool,
) -> Evidence {
    let width = match machine {
        Some(0 | 5) => 4,
        Some(9 | 12) => 8,
        _ => {
            return Evidence {
                state: "PROCESSOR_ARCHITECTURE_UNKNOWN",
                records: vec![],
            };
        }
    };
    read_headers(input, len, width, stop).unwrap_or_else(|error| Evidence {
        state: if error.kind() == io::ErrorKind::Interrupted {
            "CANCELLED"
        } else {
            "MINIDUMP_MEMORY_STREAM_UNAVAILABLE"
        },
        records: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(capture: bool) -> Vec<u8> {
        let mut dump = vec![0_u8; 368];
        dump[..4].copy_from_slice(b"MDMP");
        for (offset, value) in [
            (8, 2),
            (12, 32),
            (32, 6),
            (36, 168),
            (40, 56),
            (44, 5),
            (48, 20),
            (52, 224),
            (64, CODE),
            (88, 2),
            (96, 0x1000),
            (104, 1),
            (224, 1),
            (228, 0x1000),
            (236, if capture { 112 } else { 8 }),
            (240, 256),
            (256, 0x1020),
            (288, 56),
            (296, 0x8007_0005),
            (300, 1),
        ] {
            dump[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        dump[292..296].copy_from_slice(&0x5345_3032_u32.to_le_bytes());
        dump
    }

    #[test]
    fn stowed_reads_documented_hresult_without_symbols_and_reports_absent_memory() {
        for capture in [true, false] {
            let bytes = fixture(capture);
            let result = read(
                &mut io::Cursor::new(&bytes),
                bytes.len() as u64,
                Some(9),
                &AtomicBool::new(false),
            );
            if capture {
                assert_eq!(result.state, "ORIGINAL_HRESULT_READ");
                assert_eq!(result.records[0].hresult, "0x80070005");
            } else {
                assert_eq!(result.state, "ORIGINAL_MEMORY_NOT_CAPTURED_OR_INVALID");
                assert!(result.records.is_empty());
            }
        }
    }
}
