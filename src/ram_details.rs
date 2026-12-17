//! Read-only DIMM identity from existing CIM rows and SMBIOS Type 17.
//! No SMBus reads, no serial numbers and no inferred chip manufacturer.
use crate::{deep_checks::json::Value, passport::memory_type_name, report_package::EvidenceFile};
use serde::Serialize;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Dimm {
    pub slot: String,
    pub module_manufacturer: Option<String>,
    pub manufacturer_raw: Option<String>,
    pub manufacturer_source: String,
    pub part_number: Option<String>,
    pub size_bytes: u64,
    pub memory_type: Option<&'static str>,
    pub configured_mt_s: Option<u32>,
    pub nominal_mt_s: Option<u32>,
    pub smbios_configured_mt_s: Option<u32>,
    pub smbios_nominal_mt_s: Option<u32>,
    pub form_factor: Option<&'static str>,
    pub data_width: Option<u16>,
    pub total_width: Option<u16>,
    pub chip_manufacturer: Option<String>,
    pub spd_xmp: Option<String>,
}

pub fn from_cim(input: Option<&Value>) -> Vec<Dimm> {
    let read = |row: &Value| {
        let field = |key| row.get(key).and_then(Value::as_str).and_then(clean);
        let number = |key| match row.get(key) {
            Some(Value::Num(v)) if *v > 0. && *v < (1u64 << 50) as f64 => Some(*v as u64),
            _ => None,
        };
        let raw = field("manufacturer");
        let name = raw.as_deref().and_then(manufacturer);
        Dimm {
            slot: field("slot").unwrap_or_default(),
            module_manufacturer: name,
            manufacturer_raw: raw,
            manufacturer_source: "Win32_PhysicalMemory (SMBIOS Type 17)".into(),
            part_number: field("part"),
            size_bytes: number("cap").unwrap_or(0),
            memory_type: number("type").and_then(|n| memory_type_name(n as i64)),
            configured_mt_s: number("speed").and_then(|n| u32::try_from(n).ok()),
            nominal_mt_s: number("rated").and_then(|n| u32::try_from(n).ok()),
            form_factor: match number("form") {
                Some(8) => Some("DIMM"),
                Some(12) => Some("SO-DIMM"),
                Some(9) => Some("TSOP"),
                Some(21) => Some("BGA"),
                _ => None,
            },
            data_width: number("width").filter(|n| *n <= 512).map(|n| n as u16),
            total_width: number("total_width")
                .filter(|n| *n <= 512 && number("width").is_some_and(|w| w <= *n))
                .map(|n| n as u16),
            ..Default::default()
        }
    };
    match input {
        Some(Value::Arr(v)) => v
            .iter()
            .map(read)
            .filter(|d| d.size_bytes > 0)
            .take(128)
            .collect(),
        Some(v @ Value::Obj(_)) => [read(v)].into_iter().filter(|d| d.size_bytes > 0).collect(),
        _ => vec![],
    }
}

fn clean(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty()
        || value.chars().any(char::is_control)
        || value.len() > 160
        || [
            "0",
            "0000",
            "FFFF",
            "0x0000",
            "0xFFFF",
            "Unknown",
            "Not Specified",
            "To Be Filled By O.E.M.",
        ]
        .iter()
        .any(|placeholder| value.eq_ignore_ascii_case(placeholder))
    {
        return None;
    }
    Some(value.into())
}

fn manufacturer(raw: &str) -> Option<String> {
    let code = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if code.len() == 4 && code.bytes().all(|b| b.is_ascii_hexdigit()) {
        let pair = u16::from_str_radix(code, 16).ok()?.to_be_bytes();
        return jep106(pair).map(str::to_owned);
    }
    clean(raw)
}

fn jep106([bank, code]: [u8; 2]) -> Option<&'static str> {
    // JEP106 is indexed by continuation count and the seven-bit ID.
    // Preserve unknown hex codes; a different bank is a different vendor.
    if code.count_ones() % 2 == 0 {
        return None;
    }
    Some(match (bank & 0x7f, code & 0x7f) {
        (11, 18) => "Kingbank Technology",
        (0, 44) => "Micron Technology",
        (0, 45) => "SK hynix",
        (0, 78) => "Samsung",
        (1, 24) => "Kingston Technology",
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Slots {
    pub occupied: usize,
    pub free: usize,
}

struct Type17 {
    array: u16,
    occupied: Option<bool>,
    form: u8,
    slot: String,
    size_bytes: u64,
    name: Option<String>,
    raw: Option<String>,
    part: Option<String>,
    nominal_mt_s: Option<u32>,
    configured_mt_s: Option<u32>,
}

// DSP0134 §7.18: Type 17 lists transfer speeds, with 0 and 0xFFFF as sentinels.
fn type17_rate(data: &[u8], field: usize, extended: usize) -> Option<u32> {
    let raw = u16::from_le_bytes(data.get(field..field + 2)?.try_into().ok()?);
    let rate = match raw {
        0 => return None,
        0xFFFF => {
            u32::from_le_bytes(data.get(extended..extended + 4)?.try_into().ok()?) & 0x7FFF_FFFF
        }
        n => u32::from(n),
    };
    (rate != 0).then_some(rate)
}

fn parse_memory(table: &[u8]) -> (Vec<Type17>, Option<Slots>) {
    use std::collections::{BTreeMap, BTreeSet};
    let mut remaining = table;
    let mut rows = vec![];
    let mut arrays = BTreeMap::new();
    let mut end_of_table = false;
    while remaining.len() >= 4 && rows.len() < 128 {
        let (kind, header) = (remaining[0], usize::from(remaining[1]));
        if kind == 127 && header >= 4 && remaining.len() >= header {
            end_of_table = true;
            break;
        }
        if header < 4 || remaining.len() < header {
            break;
        }
        let data = &remaining[..header];
        let strings = &remaining[header..];
        let Some(end) = strings.windows(2).position(|pair| pair == [0, 0]) else {
            break;
        };
        let string = |offset| {
            let index = usize::from(*data.get(offset)?).checked_sub(1)?;
            let s = strings[..end].split(|ch| *ch == 0).nth(index)?;
            std::str::from_utf8(s).ok().and_then(clean)
        };
        if kind == 16 && header >= 15 && data[5] == 3 {
            let handle = u16::from_le_bytes([data[2], data[3]]);
            let count = usize::from(u16::from_le_bytes([data[13], data[14]]));
            arrays.insert(handle, count);
        }
        if kind == 17
            && let Some(slot) = string(16)
            && let Some(bytes) = data.get(12..14)
        {
            let standard = u16::from_le_bytes([bytes[0], bytes[1]]);
            let size_bytes = match standard {
                0 | 0xffff => 0,
                0x7fff => data
                    .get(28..32)
                    .map(|b| {
                        u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & 0x7fff_ffff)
                            * 1024
                            * 1024
                    })
                    .unwrap_or(0),
                n if n & 0x8000 != 0 => u64::from(n & 0x7fff) * 1024,
                n => u64::from(n) * 1024 * 1024,
            };
            let id = data
                .get(44..46)
                .and_then(|b| (!matches!(b, [0, 0] | [255, 255])).then_some([b[0], b[1]]));
            let name = string(23)
                .as_deref()
                .and_then(manufacturer)
                .or_else(|| id.and_then(jep106).map(str::to_owned));
            rows.push(Type17 {
                array: u16::from_le_bytes([data[4], data[5]]),
                occupied: match standard {
                    0 => Some(false),
                    0xffff | 0x7fff if size_bytes == 0 => None,
                    _ if size_bytes > 0 => Some(true),
                    _ => None,
                },
                form: data.get(14).copied().unwrap_or(0),
                slot,
                size_bytes,
                name,
                raw: id.map(|[a, b]| format!("0x{a:02X}{b:02X}")),
                part: string(26),
                nominal_mt_s: type17_rate(data, 0x15, 0x54),
                configured_mt_s: type17_rate(data, 0x20, 0x58),
            });
        }
        remaining = &strings[end + 2..];
    }
    let mut seen = BTreeSet::new();
    let total: usize = arrays.values().copied().sum();
    let sockets: Vec<_> = rows
        .iter()
        .filter(|r| arrays.contains_key(&r.array))
        .collect();
    let physical_socket = |row: &Type17| {
        if matches!(row.form, 9 | 13) {
            return true;
        }
        // On MSI, the firmware uses FormFactor=Unknown for the empty A1/B1
        // sockets while still giving their DIMM locators and an explicit size of 0.
        // Require a populated, typed physical socket in the same array.
        row.occupied == Some(false)
            && row.form == 2
            && row.slot.to_ascii_uppercase().starts_with("DIMM")
            && sockets.iter().any(|peer| {
                peer.array == row.array
                    && peer.occupied == Some(true)
                    && matches!(peer.form, 9 | 13)
            })
    };
    let slots = (end_of_table
        && total > 0
        && total == sockets.len()
        && arrays.iter().all(|(handle, count)| {
            sockets.iter().filter(|r| r.array == *handle).count() == *count
        })
        && sockets.iter().all(|r| {
            physical_socket(r)
                && r.occupied.is_some()
                && seen.insert((r.array, r.slot.to_ascii_lowercase()))
        }))
    .then(|| {
        let occupied = sockets.iter().filter(|r| r.occupied == Some(true)).count();
        Slots {
            occupied,
            free: total - occupied,
        }
    });
    (rows, slots)
}

pub fn add_native_identity(dimms: &mut [Dimm]) -> Option<Slots> {
    use windows_sys::Win32::System::SystemInformation::GetSystemFirmwareTable;
    let provider = u32::from_be_bytes(*b"RSMB");
    let count = unsafe { GetSystemFirmwareTable(provider, 0, std::ptr::null_mut(), 0) };
    if !(8..=1024 * 1024).contains(&count) {
        return None;
    }
    let mut buffer = vec![0u8; count as usize];
    if unsafe { GetSystemFirmwareTable(provider, 0, buffer.as_mut_ptr().cast(), count) } != count {
        return None;
    }
    let declared = u32::from_le_bytes([buffer[4], buffer[5], buffer[6], buffer[7]]) as usize;
    let table = buffer.get(8..8 + declared)?;
    let (rows, slots) = parse_memory(table);
    merge(dimms, &rows);
    slots
}

fn merge(dimms: &mut [Dimm], rows: &[Type17]) {
    for dimm in dimms {
        let mut candidates = rows
            .iter()
            .filter(|r| r.slot.eq_ignore_ascii_case(&dimm.slot) && r.size_bytes == dimm.size_bytes);
        let Some(row) = candidates.next() else {
            continue;
        };
        if candidates.next().is_some() {
            continue;
        }
        dimm.smbios_nominal_mt_s = row.nominal_mt_s;
        dimm.smbios_configured_mt_s = row.configured_mt_s;
        if dimm.part_number.is_none() {
            dimm.part_number.clone_from(&row.part);
        }
        let native_form = match row.form {
            9 => Some("DIMM"),
            13 => Some("SO-DIMM"),
            11 => Some("Row of chips"),
            16 => Some("Die"),
            _ => None,
        };
        if let Some(form) = native_form {
            dimm.form_factor = match dimm.form_factor {
                None => Some(form),
                Some(cim) if cim == form => Some(form),
                Some(_) => None,
            };
        }
        if let Some(native) = &row.name {
            if dimm
                .module_manufacturer
                .as_ref()
                .is_some_and(|cim| !cim.eq_ignore_ascii_case(native))
            {
                dimm.module_manufacturer = None;
                dimm.manufacturer_source = "Conflicting CIM and raw SMBIOS identities".into();
                continue;
            }
            dimm.module_manufacturer = Some(native.clone());
            dimm.manufacturer_source = "Raw SMBIOS Type 17, matched by slot and capacity".into();
            if dimm.manufacturer_raw.is_none() {
                dimm.manufacturer_raw = row.raw.clone();
            }
        }
    }
}

fn conflicting_rates(dimm: &Dimm) -> bool {
    [
        dimm.configured_mt_s.zip(dimm.smbios_configured_mt_s),
        dimm.nominal_mt_s.zip(dimm.smbios_nominal_mt_s),
    ]
    .into_iter()
    .flatten()
    .any(|(cim, table)| cim != table)
}

pub fn caption(dimms: &[Dimm], original: &str, ru: bool) -> String {
    if dimms.is_empty() {
        return original.into();
    }
    let names = dimms
        .iter()
        .filter_map(|d| d.module_manufacturer.as_deref())
        .collect::<std::collections::BTreeSet<_>>();
    let maker = if names.len() > 1 {
        if ru {
            "Смешанный комплект"
        } else {
            "Mixed DIMMs"
        }
    } else if dimms.iter().all(|d| d.module_manufacturer.is_some()) {
        names.first().copied().unwrap_or("")
    } else {
        ""
    };
    if maker.is_empty() {
        return original.into();
    }
    let mut details = original.to_owned();
    if ru {
        details = details.replace(" GB", " ГБ");
    }
    format!("{maker} · {details}")
}

pub fn evidence(dimms: &[Dimm]) -> Option<EvidenceFile> {
    if dimms.is_empty() {
        return None;
    }
    let report = serde_json::json!({
        "format":"windiag.ram_details/1",
        "version":crate::APP_VERSION,
        "modules":dimms,
        "configured_source":"Win32_PhysicalMemory.ConfiguredClockSpeed / SMBIOS Type 17 (same firmware data)",
        "nominal_source":"Win32_PhysicalMemory.Speed / SMBIOS Type 17 maximum capable speed; profile unknown",
        "raw_smbios_source":"GetSystemFirmwareTable RSMB, matched by slot and capacity",
        "disagreement_slots":dimms.iter().filter(|d| conflicting_rates(d)).map(|d| &d.slot).collect::<Vec<_>>(),
        "xmp_expo_source":null,
        "live_dram_clock_mhz":null,
        "live_dram_data_rate_mt_s":null,
        "note":"Firmware-reported configured and maximum rates are separate. No independent SPD profile or live DRAM clock is inferred from the part number or from CIM.",
    });
    serde_json::to_vec_pretty(&report)
        .ok()
        .map(|bytes| EvidenceFile::new("RAM_Details.json", bytes))
}

pub const BUTTON_ID: &str = "memory_information";

fn rate(value: Option<u32>, ru: bool) -> String {
    value
        .map(|n| format!("{n} {}", if ru { "МТ/с" } else { "MT/s" }))
        .unwrap_or_else(|| unknown(ru).into())
}

fn unknown(ru: bool) -> &'static str {
    if ru {
        "Нет данных"
    } else {
        "Unavailable"
    }
}

fn unique<T: Copy + Ord>(values: impl Iterator<Item = Option<T>>) -> Option<T> {
    let mut values = values;
    let first = values.next().flatten()?;
    values.all(|value| value == Some(first)).then_some(first)
}

fn ecc_width(dimm: &Dimm, ru: bool) -> String {
    match dimm.data_width.zip(dimm.total_width) {
        Some((data, total)) if total > data => {
            format!("ECC · {total}/{data} {}", if ru { "бит" } else { "bits" })
        }
        Some((data, total)) if total == data => {
            format!("{total}/{data} {}", if ru { "бит" } else { "bits" })
        }
        _ => unknown(ru).into(),
    }
}

fn picture(ui: &mut egui::Ui, dimm: &Dimm, width: f32, ru: bool) {
    use crate::ui::satin as s;
    use egui::{Color32 as C, Stroke, StrokeKind, pos2, vec2};
    let (cell, _) = ui.allocate_exact_size(vec2(width, 136.), egui::Sense::hover());
    s::surface(ui.painter(), cell, 9, s::CARD);
    let long = dimm.form_factor == Some("DIMM");
    let short = dimm.form_factor == Some("SO-DIMM");
    let ddr5 = dimm.memory_type == Some("DDR5");
    let left = cell.left() + if short { 28. } else { 12. };
    let right = cell.right() - if short { 28. } else { 12. };
    let module =
        egui::Rect::from_min_max(pos2(left, cell.top() + 20.), pos2(right, cell.top() + 75.));
    let pcb = if ddr5 {
        C::from_rgb(25, 80, 99)
    } else {
        C::from_rgb(31, 109, 88)
    };
    let p = ui.painter();
    p.rect(
        module,
        4.,
        if long || short { pcb } else { s::TOOL.top },
        Stroke::new(1., s::INFO),
        StrokeKind::Inside,
    );
    if long || short {
        let chip_count = if short { 4 } else { 8 };
        let pitch = (module.width() - 14.) / chip_count as f32;
        for n in 0..chip_count {
            let chip = egui::Rect::from_min_size(
                pos2(module.left() + 8. + n as f32 * pitch, module.top() + 10.),
                vec2((pitch - 4.).max(4.), 23.),
            );
            p.rect(
                chip,
                2.,
                C::from_rgb(12, 25, 33),
                Stroke::new(0.7, s::MUTED),
                StrokeKind::Inside,
            );
        }
        let notch = module.left() + module.width() * if ddr5 { 0.59 } else { 0.48 };
        for n in 0..32 {
            let x = module.left() + 6. + (module.width() - 12.) * n as f32 / 31.;
            if (x - notch).abs() > 5. {
                p.line_segment(
                    [pos2(x, module.bottom() - 9.), pos2(x, module.bottom() - 2.)],
                    Stroke::new(1.5, s::GOLD),
                );
            }
        }
        p.rect_filled(
            egui::Rect::from_center_size(pos2(notch, module.bottom() - 2.), vec2(7., 7.)),
            1.,
            s::CARD.bottom,
        );
    } else {
        s::label(
            p,
            dimm.memory_type
                .unwrap_or(if ru { "Память" } else { "Memory" }),
            module,
            15.,
            crate::ui::tokens::typography::Weight::Semibold,
            s::TEXT,
            egui::Align::Center,
        );
    }
    let tr = |a, b| if ru { a } else { b };
    let maker = dimm
        .module_manufacturer
        .as_deref()
        .unwrap_or_else(|| unknown(ru));
    let slot = if dimm.slot.is_empty() {
        tr("Слот не указан", "Slot unavailable")
    } else {
        &dimm.slot
    };
    let capacity = crate::space_analysis::bytes(dimm.size_bytes, ru);
    s::label(
        p,
        maker,
        egui::Rect::from_min_max(
            pos2(cell.left() + 10., cell.top() + 82.),
            pos2(cell.right() - 10., cell.top() + 105.),
        ),
        14.,
        crate::ui::tokens::typography::Weight::Semibold,
        s::TEXT,
        egui::Align::Center,
    );
    s::label(
        p,
        &format!("{slot} · {capacity}"),
        egui::Rect::from_min_max(
            pos2(cell.left() + 10., cell.top() + 106.),
            pos2(cell.right() - 10., cell.bottom() - 5.),
        ),
        13.,
        crate::ui::tokens::typography::Weight::Regular,
        s::MUTED,
        egui::Align::Center,
    );
    ui.interact(
        cell,
        ui.id().with(("memory_module", slot)),
        egui::Sense::hover(),
    )
    .on_hover_text(format!("{maker}\n{slot} · {capacity}"));
}

fn table_cells(dimm: &Dimm, ru: bool) -> [String; 9] {
    let fallback = unknown(ru);
    [
        if dimm.slot.is_empty() {
            fallback
        } else {
            &dimm.slot
        }
        .into(),
        dimm.module_manufacturer
            .as_deref()
            .unwrap_or(fallback)
            .into(),
        dimm.part_number.as_deref().unwrap_or(fallback).into(),
        crate::space_analysis::bytes(dimm.size_bytes, ru),
        dimm.memory_type.unwrap_or(fallback).into(),
        dimm.form_factor.unwrap_or(fallback).into(),
        rate(dimm.nominal_mt_s, ru),
        rate(dimm.configured_mt_s, ru),
        ecc_width(dimm, ru),
    ]
}

pub fn show(
    ctx: &egui::Context,
    open: &mut bool,
    passport: Option<&crate::passport::Passport>,
    ru: bool,
) {
    if !*open {
        return;
    }
    use crate::ui::satin as s;
    let tr = |a, b| if ru { a } else { b };
    let dimms = passport.map_or(&[][..], |p| p.dimms.as_slice());
    let installed = dimms.iter().map(|d| d.size_bytes).sum::<u64>();
    let visible = passport.and_then(|p| p.ram_visible_bytes);
    let size = if installed > 0
        && visible.is_none_or(|n| installed.saturating_add(512 * 1024 * 1024) >= n)
    {
        crate::space_analysis::bytes(installed, ru)
    } else {
        visible
            .map(|n| {
                format!(
                    "{} · {}",
                    crate::space_analysis::bytes(n, ru),
                    tr("видно Windows", "visible to Windows")
                )
            })
            .unwrap_or_else(|| unknown(ru).into())
    };
    let generation = unique(dimms.iter().map(|d| d.memory_type)).unwrap_or_else(|| {
        if dimms
            .iter()
            .filter_map(|d| d.memory_type)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            > 1
        {
            tr("Смешанные типы", "Mixed types")
        } else {
            unknown(ru)
        }
    });
    let configured = rate(unique(dimms.iter().map(|d| d.configured_mt_s)), ru);
    let lpddr = generation.to_ascii_uppercase().contains("LPDDR");
    let sockets = passport
        .filter(|_| !lpddr)
        .and_then(|p| p.ram_slots)
        .map(|n| {
            let label = tr("Занято / свободно", "Occupied / free");
            format!("{label} · {} / {}", n.occupied, n.free)
        })
        .unwrap_or_else(|| tr("Слоты · нет достоверных данных", "Sockets · unavailable").into());
    let labels = [
        tr("Слот", "Slot"),
        tr("Производитель", "Manufacturer"),
        "Part Number",
        tr("Объём", "Capacity"),
        tr("Тип", "Type"),
        tr("Форм-фактор", "Form factor"),
        tr("Макс. SMBIOS", "SMBIOS max."),
        tr("Настроено", "Configured"),
        "ECC",
    ];
    let mut close = false;
    let light = ctx.theme() == egui::Theme::Light;
    let modal = egui::Modal::new(egui::Id::new("memory_information_window"))
        .frame(
            egui::Frame::new()
                .fill(if light { egui::Color32::from_rgb(245, 249, 252) } else { s::ROOT })
                .corner_radius(14)
                .stroke(egui::Stroke::new(1.5, s::INFO))
                .inner_margin(16),
        )
        .backdrop_color(egui::Color32::from_black_alpha(151))
        .show(ctx, |ui| {
            let whole = ctx.content_rect();
            let limit = match dimms.len() {
                0 => 480.,
                1..=2 => 850.,
                3 => 930.,
                _ => 1050.,
            };
            ui.set_width((whole.width() - 60.).clamp(230., limit));
            ui.style_mut()
                .text_styles
                .insert(egui::TextStyle::Body, egui::FontId::proportional(15.));
            ui.horizontal(|ui| {
                ui.heading(
                    egui::RichText::new(tr("Оперативная память", "Memory information"))
                        .color(crate::ui::dialog::title_color(light))
                        .size(22.)
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(37., 32.), egui::Sense::hover());
                    close = s::button(
                        ui,
                        rect,
                        ui.id().with("close"),
                        "×",
                        None,
                        true,
                        s::TOOL,
                        23.,
                    )
                    .on_hover_text(tr("Закрыть", "Close"))
                    .clicked();
                });
            });
            ui.label(format!("{size} · {generation} · {} {configured}", tr("Настроено", "Configured")));
            ui.label(&sockets);
            ui.horizontal_wrapped(|ui| {
                if lpddr {ui.label(tr("LPDDR · записи SMBIOS, физические слоты не подтверждены. XMP не применяется.","LPDDR · SMBIOS records, sockets unconfirmed. XMP not applicable."));}
                else {ui.label(tr("XMP/EXPO · чтение SPD недоступно", "XMP/EXPO · SPD unavailable"));}
                ui.label(tr("Фактическая частота · нет замера", "Live frequency · not measured"));
            });
            if dimms.iter().any(conflicting_rates) {
                let color = if light { egui::Color32::from_rgb(117, 71, 0) } else { s::GOLD };
                ui.colored_label(color, tr(
                    "CIM и таблица SMBIOS расходятся. Проверь настройки памяти BIOS и повтори чтение.",
                    "CIM and SMBIOS disagree. Check BIOS memory settings and read again.",
                ));
            }
            ui.add_space(6.);
            if dimms.is_empty() {
                ui.label(unknown(ru));
                return;
            }
            let (rect, _) = ui.allocate_exact_size(egui::vec2(218., 34.), egui::Sense::hover());
            if s::button(
                ui,
                rect,
                ui.id().with("copy"),
                tr("Скопировать характеристики", "Copy specifications"),
                Some(s::Icon::Copy),
                true,
                s::CONTROL,
                14.,
            )
            .clicked()
            {
                let mut copied = format!(
                    "{size} · {generation} · {configured}\n{sockets}\n{}\n",
                    labels.join("\t")
                );
                for dimm in dimms {
                    copied.push_str(&table_cells(dimm, ru).join("\t"));
                    copied.push('\n');
                }
                ctx.copy_text(copied);
            }
            egui::ScrollArea::vertical()
                .id_salt("memory_information_scroll")
                .max_height((whole.height() - 208.).max(80.))
                .show(ui, |ui| {
                    let wide = ui.available_width();
                    let columns = ((wide + 8.) / 224.).floor().clamp(1., 4.) as usize;
                    let cell_width = (wide - (columns - 1) as f32 * ui.spacing().item_spacing.x)
                        / columns as f32;
                    let cell_width = cell_width.min(275.);
                    for (index, row) in dimms.chunks(columns).enumerate() {
                        ui.push_id(index, |ui| {
                            ui.horizontal(|ui| {
                                for (column, dimm) in row.iter().enumerate() {
                                    ui.push_id(column, |ui| picture(ui, dimm, cell_width, ru));
                                }
                            });
                        });
                    }
                    ui.add_space(12.);
                    egui::ScrollArea::horizontal()
                        .id_salt("memory_information_table")
                        .show(ui, |ui| {
                            egui::Grid::new("memory_slot_table")
                                .striped(true)
                                .min_col_width(48.)
                                .show(ui, |ui| {
                                    for heading in labels {
                                        ui.strong(heading);
                                    }
                                    ui.end_row();
                                    for dimm in dimms {
                                        for value in table_cells(dimm, ru) {
                                            ui.label(value);
                                        }
                                        ui.end_row();
                                    }
                                });
                        });

                    egui::CollapsingHeader::new(tr(
                        "Источники и значения по слотам",
                        "Sources and values by slot",
                    ))
                    .show(ui, |ui| {
                        for dimm in dimms {
                            ui.label(format!("{} · {}", dimm.slot, dimm.manufacturer_source))
                                .on_hover_text(
                                    dimm.manufacturer_raw
                                        .as_deref()
                                        .unwrap_or_else(|| unknown(ru)),
                                );
                            ui.label(format!("Win32_PhysicalMemory · Speed {} · ConfiguredClockSpeed {}",
                                rate(dimm.nominal_mt_s, ru), rate(dimm.configured_mt_s, ru)));
                            ui.label(format!("SMBIOS Type 17 · Speed {} · Configured Memory Speed {}",
                                rate(dimm.smbios_nominal_mt_s, ru), rate(dimm.smbios_configured_mt_s, ru)));
                            ui.weak(tr("CIM использует те же данные прошивки.", "CIM uses the same firmware data."));
                            if let Some(value) = &dimm.spd_xmp {
                                ui.label(format!("SPD / XMP · {value}"));
                            }
                            if let Some(value) = &dimm.chip_manufacturer {
                                ui.label(value);
                            }
                        }
                    });
                });
        });
    if modal.should_close() || close {
        *open = false;
        ctx.memory_mut(|m| m.request_focus(egui::Id::new(BUTTON_ID)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decodes_exact_jedec_code_and_preserves_unknown_manufacturer() {
        assert_eq!(
            manufacturer("0x0B92").as_deref(),
            Some("Kingbank Technology")
        );
        assert_eq!(manufacturer("0x0A92"), None);
        assert_eq!(manufacturer("0x0B12"), None);
        assert_eq!(manufacturer("Samsung").as_deref(), Some("Samsung"));
    }

    #[test]
    fn two_native_slots_nominal_and_spd_are_distinct() {
        let value = crate::deep_checks::json::parse(r#"[{"cap":25769803776,"manufacturer":"0x0B92","slot":"DIMMA2","type":34,"speed":7667,"rated":5600},{"cap":25769803776,"manufacturer":"0x0B92","slot":"DIMMB2","type":34,"speed":7667,"rated":5600}]"#).unwrap();
        let dims = from_cim(Some(&value));
        assert_eq!(dims.len(), 2);
        assert_eq!(dims[0].nominal_mt_s, Some(5600));
        assert_eq!(dims[0].configured_mt_s, Some(7667));
        assert!(dims[0].chip_manufacturer.is_none() && dims[0].spd_xmp.is_none());
        assert!(
            caption(&dims, "48 GB DDR5-7667 (2×24 GB)", true)
                .starts_with("Kingbank Technology · 48 ГБ")
        );
        let file = evidence(&dims).unwrap();
        assert_eq!(file.name, "RAM_Details.json");
    }
}

#[cfg(test)]
mod socket_tests {
    use super::*;

    fn raw_slots(total: u8, occupied: &[bool], form: u8) -> Vec<u8> {
        let mut bytes = vec![16, 15, 23, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, total, 0, 0, 0];
        for (i, used) in occupied.iter().enumerate() {
            let mut entry = [0u8; 28];
            entry[0] = 17;
            entry[1] = 28;
            entry[4] = 23;
            entry[13] = if *used { 8 } else { 0 };
            entry[14] = if form == 17 {
                if *used { 9 } else { 2 }
            } else {
                form
            };
            entry[16] = 1;
            bytes.extend_from_slice(&entry);
            bytes.extend_from_slice(format!("DIMM{i}\0\0").as_bytes());
        }
        bytes.extend_from_slice(&[127, 4, 0xff, 0xff, 0, 0]);
        bytes
    }

    #[test]
    fn reports_verified_sockets_for_one_two_or_four_and_unknown_when_incomplete() {
        for occupied in [1, 2, 4] {
            let rows: Vec<_> = (0..4).map(|i| i < occupied).collect();
            let (_, slots) = parse_memory(&raw_slots(4, &rows, 9));
            assert_eq!(slots.unwrap().occupied, occupied);
            assert_eq!(slots.unwrap().free, 4 - occupied);
        }
        assert_eq!(parse_memory(&raw_slots(4, &[true; 2], 9)).1, None);
        let msi = parse_memory(&raw_slots(4, &[false, true, false, true], 17)).1;
        assert_eq!(
            msi,
            Some(Slots {
                occupied: 2,
                free: 2
            })
        );
        assert_eq!(parse_memory(&raw_slots(4, &[false; 4], 17)).1, None);
        assert_eq!(
            parse_memory(&raw_slots(2, &[true, false], 13))
                .1
                .unwrap()
                .free,
            1
        );
        assert_eq!(parse_memory(&raw_slots(2, &[true, true], 21)).1, None);
        let mut truncated = raw_slots(4, &[true; 4], 9);
        truncated.truncate(truncated.len() - 6);
        assert_eq!(parse_memory(&truncated).1, None);
    }

    #[test]
    fn mixed_ddr3_ecc_ddr4_sodimm_and_ddr5_do_not_invent_mem_fields() {
        let value = crate::deep_checks::json::parse(r#"[
            {"cap":8589934592,"manufacturer":"Kingston","slot":"Slot with an intentionally long motherboard label","part":"LONG-EXAMPLE-CERTIFIED-ECC-PART-NUMBER","type":24,"speed":1600,"rated":1866,"form":8,"width":64,"total_width":72},
            {"cap":8589934592,"type":26,"speed":3200,"form":12},
            {"cap":17179869184,"type":34,"speed":5600,"form":8,"width":64,"total_width":64},
            {"cap":8589934592,"type":35,"form":21}
        ]"#).unwrap();
        let dims = from_cim(Some(&value));
        assert_eq!(dims.len(), 4);
        assert_eq!(dims[0].memory_type, Some("DDR3"));
        assert!(ecc_width(&dims[0], false).contains("72"));
        assert_eq!(dims[1].form_factor, Some("SO-DIMM"));
        assert_eq!(dims[1].memory_type, Some("DDR4"));
        assert_eq!(dims[2].memory_type, Some("DDR5"));
        assert_eq!(dims[3].form_factor, Some("BGA"));
        assert!(dims[3].configured_mt_s.is_none());
        assert!(dims[1].module_manufacturer.is_none());
        assert_eq!(unique(dims.iter().map(|d| d.memory_type)), None);
        assert!(table_cells(&dims[0], true)[2].contains("CERTIFIED"));
    }

    #[test]
    fn type17_reads_configured_and_nominal_separately_with_extended_values() {
        let mut entry = [0u8; 0x5c];
        entry[0] = 17;
        entry[1] = entry.len() as u8;
        entry[12..14].copy_from_slice(&24576u16.to_le_bytes());
        entry[16] = 1;
        entry[26] = 2;
        entry[0x15..0x17].copy_from_slice(&8400u16.to_le_bytes());
        entry[0x20..0x22].copy_from_slice(&u16::MAX.to_le_bytes());
        entry[0x58..0x5c].copy_from_slice(&7667u32.to_le_bytes());
        let mut raw = entry.to_vec();
        raw.extend_from_slice(b"DIMMA2\0EXAMPLE-24\0\0");
        let (rows, _) = parse_memory(&raw);
        let mut dimms = vec![Dimm {
            slot: "DIMMA2".into(),
            size_bytes: 24 << 30,
            configured_mt_s: Some(8400),
            nominal_mt_s: Some(7667),
            ..Default::default()
        }];
        merge(&mut dimms, &rows);
        let d = &dimms[0];
        assert_eq!(d.smbios_nominal_mt_s, Some(8400));
        assert_eq!(d.smbios_configured_mt_s, Some(7667));
        assert_eq!(d.configured_mt_s, Some(8400));
        assert_eq!(d.part_number.as_deref(), Some("EXAMPLE-24"));
        assert!(d.spd_xmp.is_none());
        assert!(type17_rate(&entry[..0x54], 0x20, 0x58).is_none());
    }

    #[test]
    #[ignore = "read-only actual CIM and SMBIOS probe, no desktop interaction"]
    fn native_memory_component_138() {
        let passport = crate::passport::collect("powershell.exe").expect("CIM inventory");
        assert!(!passport.dimms.is_empty());
        println!(
            "Read-only native memory component: dimms={}, sockets={:?}",
            passport.dimms.len(),
            passport.ram_slots
        );
        for row in &passport.dimms {
            println!(
                "slot={} bytes={} maker={} part={} CIM(speed/configured)={:?}/{:?} SMBIOS(speed/configured)={:?}/{:?} SPD/XMP={:?}",
                row.slot,
                row.size_bytes,
                row.module_manufacturer.as_deref().unwrap_or("—"),
                row.part_number.as_deref().unwrap_or("—"),
                row.nominal_mt_s,
                row.configured_mt_s,
                row.smbios_nominal_mt_s,
                row.smbios_configured_mt_s,
                row.spd_xmp
            );
        }
    }
}
