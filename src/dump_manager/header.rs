//! Bounded reads of Windows dump metadata. No memory pages are loaded here.
use serde::Serialize;
use std::io::{self, Read, Seek, SeekFrom};

const MINIDUMP_VERSION: u16 = 0xa793;
const DIRECTORY_ENTRY: u64 = 12;
const MAX_STREAMS: u64 = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(super) struct Header {
    pub format: &'static str,
    pub dump_type: Option<u32>,
    pub machine: Option<u32>,
    pub os_build: Option<u32>,
    pub recorded_unix: Option<i64>,
    pub uptime_100ns: Option<u64>,
    pub bugcheck: Option<u32>,
    pub parameters: Option<[u64; 4]>,
    pub exception: Option<u32>,
}

impl Header {
    fn new(format: &'static str) -> Self {
        Self {
            format,
            dump_type: None,
            machine: None,
            os_build: None,
            recorded_unix: None,
            uptime_100ns: None,
            bugcheck: None,
            parameters: None,
            exception: None,
        }
    }

    pub fn user_mode(&self) -> bool {
        self.format == "USER_MINIDUMP"
    }
}

pub(super) fn read(input: &mut (impl Read + Seek), len: u64) -> io::Result<Header> {
    let mut first = [0; 32];
    input.read_exact(&mut first)?;
    match &first[..8] {
        b"PAGEDU64" => kernel(input, len, true),
        b"PAGEDUMP" => kernel(input, len, false),
        v if &v[..4] == b"MDMP" => minidump(input, len, &first),
        _ => Err(invalid("unrecognized Windows dump signature")),
    }
}

fn invalid(detail: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}

fn dword(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn qword(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn minidump(input: &mut (impl Read + Seek), len: u64, first: &[u8; 32]) -> io::Result<Header> {
    // MINIDUMP_HEADER, MINIDUMP_DIRECTORY and MINIDUMP_STREAM_TYPE (Microsoft Learn).
    if u16::from_le_bytes([first[4], first[5]]) != MINIDUMP_VERSION {
        return Err(invalid("unsupported MINIDUMP version"));
    }
    let streams = u64::from(dword(first, 8));
    let dir = u64::from(dword(first, 12));
    if !(1..=MAX_STREAMS).contains(&streams) || dir < 32 || dir + streams * DIRECTORY_ENTRY > len {
        return Err(invalid("invalid MINIDUMP stream directory"));
    }
    let mut header = Header::new("USER_MINIDUMP");
    let timestamp = dword(first, 20);
    header.recorded_unix = (timestamp != 0).then_some(i64::from(timestamp));
    for i in 0..streams {
        let mut entry = [0; DIRECTORY_ENTRY as usize];
        input.seek(SeekFrom::Start(dir + i * DIRECTORY_ENTRY))?;
        input.read_exact(&mut entry)?;
        let kind = dword(&entry, 0);
        let size = u64::from(dword(&entry, 4));
        let rva = u64::from(dword(&entry, 8));
        if size > 0 && (rva < 32 || rva + size > len) {
            return Err(invalid("MINIDUMP stream outside file"));
        }
        match kind {
            6 if size >= 168 => {
                let mut prefix = [0; 12];
                input.seek(SeekFrom::Start(rva))?;
                input.read_exact(&mut prefix)?;
                header.exception = Some(dword(&prefix, 8));
            }
            7 if size >= 56 => {
                let mut prefix = [0; 20];
                input.seek(SeekFrom::Start(rva))?;
                input.read_exact(&mut prefix)?;
                header.machine = Some(u32::from(u16::from_le_bytes([prefix[0], prefix[1]])));
                header.os_build = Some(dword(&prefix, 16));
            }
            _ => {}
        }
    }
    Ok(header)
}

fn kernel(input: &mut (impl Read + Seek), len: u64, is_64: bool) -> io::Result<Header> {
    // Header offsets cross-checked against the published Windows Volatility layouts.
    let size = if is_64 { 0x2000 } else { 0x1000 };
    if len < size {
        return Err(invalid("truncated Windows kernel dump header"));
    }
    let mut data = [0; 0x2000];
    input.seek(SeekFrom::Start(0))?;
    input.read_exact(&mut data[..size as usize])?;
    let mut header = Header::new(if is_64 {
        "KERNEL_DUMP_64"
    } else {
        "KERNEL_DUMP_32"
    });
    let (machine, code, ty) = if is_64 {
        (0x30, 0x38, 0xf98)
    } else {
        (0x20, 0x28, 0xf88)
    };
    header.machine = Some(dword(&data, machine));
    header.os_build = Some(dword(&data, 12));
    header.bugcheck = Some(dword(&data, code)).filter(|c| *c != 0);
    header.dump_type = Some(dword(&data, ty));
    header.parameters = header.bugcheck.map(|_| {
        std::array::from_fn(|i| {
            if is_64 {
                qword(&data, 0x40 + i * 8)
            } else {
                u64::from(dword(&data, 0x2c + i * 4))
            }
        })
    });
    if is_64 {
        header.recorded_unix = super::time::ticks_to_unix(qword(&data, 0xfa8));
        header.uptime_100ns = Some(qword(&data, 0x1030)).filter(|t| *t > 0);
    }
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_kernel_bugcheck_and_argument_positions_in_one_header() {
        let mut file = [0; 0x2000];
        file[..8].copy_from_slice(b"PAGEDU64");
        file[0x38..0x3c].copy_from_slice(&0x124_u32.to_le_bytes());
        file[0x48..0x50].copy_from_slice(&0x1234_u64.to_le_bytes());
        let hdr = read(&mut Cursor::new(&file), file.len() as u64).unwrap();
        assert_eq!(hdr.bugcheck, Some(0x124));
        assert_eq!(hdr.parameters, Some([0, 0x1234, 0, 0]));
        assert!(!hdr.user_mode());
        assert!(read(&mut Cursor::new(&file[..4096]), 4096).is_err());
    }

    #[test]
    fn user_dump_reads_exception_and_rejects_out_of_file_stream() {
        let mut file = vec![0; 44 + 168];
        file[..4].copy_from_slice(b"MDMP");
        file[4..6].copy_from_slice(&MINIDUMP_VERSION.to_le_bytes());
        file[8..12].copy_from_slice(&1_u32.to_le_bytes());
        file[12..16].copy_from_slice(&32_u32.to_le_bytes());
        file[32..36].copy_from_slice(&6_u32.to_le_bytes());
        file[36..40].copy_from_slice(&168_u32.to_le_bytes());
        file[40..44].copy_from_slice(&44_u32.to_le_bytes());
        file[52..56].copy_from_slice(&0xc0000005_u32.to_le_bytes());
        let hdr = read(&mut Cursor::new(&file), file.len() as u64).unwrap();
        assert_eq!(hdr.exception, Some(0xc0000005));
        assert_eq!(hdr.bugcheck, None);
        file[40..44].copy_from_slice(&45_u32.to_le_bytes());
        assert!(read(&mut Cursor::new(&file), file.len() as u64).is_err());
    }
}
