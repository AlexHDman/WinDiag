//! Read-only decoding of the documented CPER header and known section facts.
use serde::{Deserialize, Serialize};

const MEMORY: u128 = 0xa5bc1114_6f64_4ede_b863_3e83ed7c83b1;
const PCIE: u128 = 0xd995e954_bbc1_430f_ad91_b44dcb3c6f35;
const PROCESSOR: u128 = 0x9876ccad_47b4_4bdb_b65e_16f193c4f3db;
const X86: u128 = 0xdc3ea0b0_a144_4797_b95b_53fa242b6e1d;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct Record {
    pub severity: u32,
    pub sections: Vec<Section>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct Section {
    pub kind: String,
    pub severity: u32,
    pub validation: Option<u64>,
    pub values: Vec<(String, String)>,
}

fn bytes<const N: usize>(source: &[u8], at: usize) -> Option<[u8; N]> {
    source.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u16_at(src: &[u8], at: usize) -> Option<u16> {
    bytes(src, at).map(u16::from_le_bytes)
}

fn u32_at(src: &[u8], at: usize) -> Option<u32> {
    bytes(src, at).map(u32::from_le_bytes)
}

fn u64_at(src: &[u8], at: usize) -> Option<u64> {
    bytes(src, at).map(u64::from_le_bytes)
}

fn guid_at(src: &[u8], at: usize) -> Option<u128> {
    let guid: [u8; 16] = bytes(src, at)?;
    let hi = (u64::from(u32_at(&guid, 0)?) << 32)
        | (u64::from(u16_at(&guid, 4)?) << 16)
        | u64::from(u16_at(&guid, 6)?);
    Some((u128::from(hi) << 64) | u128::from(u64::from_be_bytes(bytes(&guid, 8)?)))
}

pub(super) fn decode(raw: &str) -> Option<Record> {
    let hex = raw.trim().trim_start_matches("0x");
    if hex.len() > 2 * 1024 * 1024 || !hex.is_ascii() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let raw: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<_, _>>()
        .ok()?;
    if raw.get(..4)? != b"CPER" || u32_at(&raw, 6)? != u32::MAX {
        return None;
    }
    let length = usize::try_from(u32_at(&raw, 20)?).ok()?;
    let source = raw.get(..length)?;
    let count = usize::from(u16_at(source, 10)?);
    let header_end = 128 + count * 72;
    if count == 0 || header_end > length {
        return None;
    }
    let mut sections = Vec::with_capacity(count);
    for descriptor in source[128..header_end].as_chunks::<72>().0 {
        let offset = usize::try_from(u32_at(descriptor, 0)?).ok()?;
        let size = usize::try_from(u32_at(descriptor, 4)?).ok()?;
        if offset < header_end || size == 0 {
            return None;
        }
        let body = source.get(offset..offset.checked_add(size)?)?;
        let guid = guid_at(descriptor, 16)?;
        let valid = u64_at(body, 0);
        let mut values = Vec::new();
        let kind = match guid {
            MEMORY => {
                let mask = valid?;
                for (bit, name, start) in [
                    (3, "Node", 32),
                    (4, "Card", 34),
                    (5, "Module", 36),
                    (6, "Bank", 38),
                    (7, "Device", 40),
                    (8, "Row", 42),
                    (9, "Column", 44),
                    (10, "Bit position", 46),
                ] {
                    if mask & (1 << bit) != 0 {
                        values.push((name.into(), u16_at(body, start)?.to_string()));
                    }
                }
                for (bit, name, start) in [(1, "Physical address", 16), (2, "Address mask", 24)] {
                    if mask & (1 << bit) != 0 {
                        values.push((name.into(), format!("0x{:016X}", u64_at(body, start)?)));
                    }
                }
                if mask & (1 << 14) != 0 {
                    values.push(("Memory error type".into(), body.get(72)?.to_string()));
                }
                "MEMORY".into()
            }
            PCIE => {
                if valid? & (1 << 3) != 0 {
                    let vendor = u16_at(body, 24)?;
                    let device = u16_at(body, 26)?;
                    let segment = u16_at(body, 33)?;
                    let [function, slot] = bytes(body, 31)?;
                    let bus = *body.get(35)?;
                    values.push((
                        "PCI vendor:device".into(),
                        format!("{vendor:04X}:{device:04X}"),
                    ));
                    values.push((
                        "PCI segment:bus:device.function".into(),
                        format!("{segment:04X}:{bus:02X}:{slot:02X}.{function:X}"),
                    ));
                }
                "PCIE".into()
            }
            PROCESSOR | X86 => "PROCESSOR".into(),
            _ => format!("UNKNOWN_SECTION_{guid:032X}"),
        };
        sections.push(Section {
            kind,
            severity: u32_at(descriptor, 48)?,
            validation: valid.filter(|_| matches!(guid, MEMORY | PCIE | PROCESSOR | X86)),
            values,
        });
    }
    Some(Record {
        severity: u32_at(source, 12)?,
        sections,
    })
}

#[cfg(test)]
pub(super) fn example_memory_hex(module_valid: bool) -> String {
    let mut raw = [0u8; 280];
    raw[0..4].copy_from_slice(b"CPER");
    raw[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
    raw[10..12].copy_from_slice(&1_u16.to_le_bytes());
    raw[12..16].copy_from_slice(&2_u32.to_le_bytes());
    raw[20..24].copy_from_slice(&280_u32.to_le_bytes());
    raw[128..132].copy_from_slice(&200_u32.to_le_bytes());
    raw[132..136].copy_from_slice(&80_u32.to_le_bytes());
    raw[144..160].copy_from_slice(&[
        0x14, 0x11, 0xbc, 0xa5, 0x64, 0x6f, 0xde, 0x4e, 0xb8, 0x63, 0x3e, 0x83, 0xed, 0x7c, 0x83,
        0xb1,
    ]);
    raw[200] = if module_valid { 1 << 5 } else { 0 };
    raw[236] = 7;
    raw.iter().map(|b| format!("{b:02X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_module_requires_the_valid_bit() {
        assert!(
            decode(&example_memory_hex(false)).unwrap().sections[0]
                .values
                .is_empty()
        );
        assert_eq!(
            decode(&example_memory_hex(true)).unwrap().sections[0].values,
            [("Module".into(), "7".into())]
        );
        assert!(decode(&example_memory_hex(true)[..450]).is_none());
    }
}
