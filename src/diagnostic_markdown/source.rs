use super::{Cell, Coverage, Finding, PrimaryEvidence, Projection, Status, raw_block};
use crate::report_package::EvidenceFile;
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fmt::Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Adapter {
    Passport,
    Memory,
    Drivers,
    Sensors,
    Events,
    IntelliBsod,
    Incidents,
    Checks,
    Record(usize),
    Binary,
}

fn classify(name: &str) -> Adapter {
    let path = name.to_ascii_lowercase();
    let file = path.rsplit('/').next().unwrap_or(&path);
    let ext = file.rsplit_once('.').map_or("", |(_, ext)| ext);
    if file.contains("_native_")
        && [".json", "_stdout.bin", "_stderr.bin"]
            .iter()
            .any(|suffix| file.ends_with(suffix))
    {
        return Adapter::Record(18);
    }
    if !matches!(
        ext,
        "json" | "txt" | "csv" | "log" | "xml" | "md" | "htm" | "html" | "ini"
    ) {
        return Adapter::Binary;
    }
    if path.starts_with("logs/servicing/")
        || path.starts_with("windowsservicinglogs")
        || file.starts_with("servicing_")
        || file.contains("_cbs")
        || file.contains("_dism_log")
    {
        return Adapter::Record(20);
    }
    if ["repair__sfc__", "repair__dism__", "repair__chkdsk__"]
        .iter()
        .any(|prefix| file.starts_with(prefix))
        || ((path.starts_with("repair/") || path.starts_with("repairhistory/"))
            && ["/sfc/", "/dism/", "/chkdsk/"]
                .iter()
                .any(|part| path.contains(part)))
    {
        return Adapter::Record(18);
    }
    if path.starts_with("repair/")
        || path.starts_with("repairhistory/")
        || path.starts_with("repair__")
        || file.starts_with("repairhistory")
        || file.starts_with("cleanup_")
        || file.starts_with("maintenance_")
    {
        return Adapter::Record(26);
    }
    if file.starts_with("hardware_sensors")
        || file.starts_with("sensor_snapshot")
        || file.contains("powerlab")
        || file.contains("sensorframe")
    {
        Adapter::Sensors
    } else if file.starts_with("hardware_") || file.starts_with("computer_passport") {
        Adapter::Passport
    } else if file.starts_with("ram_") || file.contains("spd") {
        Adapter::Memory
    } else if file.starts_with("driveraudit") || file.starts_with("driver_audit") {
        Adapter::Drivers
    } else if file.starts_with("events")
        || file.starts_with("event_")
        || file.starts_with("eventlog")
        || file.starts_with("raw_events")
    {
        Adapter::Events
    } else if file.starts_with("intellibsod") && ext == "json" {
        Adapter::IntelliBsod
    } else if file.starts_with("bsod")
        || file.starts_with("crashdump")
        || file.starts_with("minidump")
    {
        Adapter::Record(15)
    } else if file.starts_with("incidents_") && ext == "json" {
        Adapter::Incidents
    } else if file.starts_with("incident") || file.starts_with("freeze") {
        Adapter::Record(27)
    } else if file.starts_with("ssd_benchmark") || file.contains("benchmark_history") {
        Adapter::Record(11)
    } else if file.starts_with("ata_")
        || file.starts_with("nvme")
        || file.starts_with("ssd_")
        || file.starts_with("storage")
        || file.starts_with("winstatediagstorage")
    {
        Adapter::Record(10)
    } else if file == "hosts_summary.json" {
        Adapter::Record(27)
    } else if file.starts_with("expc_user_report") {
        Adapter::Record(29)
    } else if file.starts_with("expc_") && ext == "json" {
        Adapter::Checks
    } else if file == "manifest.json" {
        Adapter::Record(29)
    } else if file.starts_with("state_summary") || file.starts_with("session_execution") {
        Adapter::Record(3)
    } else if file.starts_with("application_")
        || file.starts_with("app_crash")
        || file.starts_with("app_hang")
        || file == "session_journal.txt"
    {
        Adapter::Record(17)
    } else {
        Adapter::Record(section_for_key(file).unwrap_or(29))
    }
}

fn section_for_key(key: &str) -> Option<usize> {
    let key = key.to_ascii_lowercase();
    Some(if key.contains("whea") {
        14
    } else if key.contains("bugcheck") || key.contains("bsod") {
        15
    } else if key.contains("kernel-power")
        || key.contains("kernel_power")
        || key.contains("shutdown")
        || key.contains("powerloss")
    {
        16
    } else if key.contains("winsxs")
        || key.contains("componentstore")
        || key.contains("component store")
    {
        21
    } else if key.contains("vss") || key.contains("volsnap") || key.contains("shadowcopy") {
        22
    } else if key.contains("windowsupdate")
        || key.contains("windows update")
        || key.contains("windows_update")
        || key.starts_with("wu_")
    {
        19
    } else if key.contains("sfc")
        || key.contains("chkdsk")
        || key.contains("integrity")
        || key.contains("dism")
    {
        18
    } else if key.contains("cbs") {
        20
    } else if key.contains("bios")
        || key.contains("baseboard")
        || key.contains("motherboard")
        || key == "board"
    {
        7
    } else if key.starts_with("cpu") || key.starts_with("processor") {
        6
    } else if key.starts_with("ram") || key.contains("memory") || key.starts_with("spd") {
        8
    } else if key.starts_with("gpu") || key.starts_with("display") || key.starts_with("video") {
        9
    } else if key.contains("smart") || key.starts_with("storage") || key.starts_with("disk") {
        10
    } else if key.contains("secureboot")
        || key.contains("secure boot")
        || key.contains("tpm")
        || key.contains("defender")
        || key.contains("bitlocker")
        || key.contains("cryptopro")
    {
        25
    } else if key.contains("network") || key.contains("netadapter") || key.contains("nic_") {
        24
    } else if key.contains("service")
        || key.starts_with("gpo")
        || key.contains("autostart")
        || key.contains("startup_")
    {
        23
    } else if key.contains("windows") || key == "os" || key.starts_with("os_") {
        5
    } else if key.contains("event") || key.contains("wer") {
        17
    } else {
        return None;
    })
}

pub(super) fn project(source: &EvidenceFile, seeds: &[String], session_id: &str) -> Projection {
    let adapter = classify(&source.name);
    let mut projection = Projection {
        adapter: match adapter {
            Adapter::Passport => "passport",
            Adapter::Memory => "dimm",
            Adapter::Drivers => "pnp",
            Adapter::Sensors => "sensor",
            Adapter::Events => "event",
            Adapter::IntelliBsod => "intellibsod",
            Adapter::Incidents => "incidents",
            Adapter::Checks => "check",
            Adapter::Record(_) => "evidence",
            Adapter::Binary => "binary",
        },
        ..Default::default()
    };
    if adapter == Adapter::Binary {
        projection.coverage = Coverage::Binary;
        return projection;
    }
    let name = source.name.to_ascii_lowercase();
    let native_stream = name.ends_with(".bin");
    let text = match crate::ai_export::analysis_decode(&source.bytes, &source.name) {
        Ok((text, encoding)) if !native_stream || is_console_text(&text) => {
            projection.encoding = encoding;
            text
        }
        _ => {
            projection.coverage = if native_stream {
                Coverage::Binary
            } else {
                Coverage::Unreadable
            };
            return projection;
        }
    };
    let expected_json = name.ends_with(".json");
    let parsed = expected_json && serde_json::from_str::<Value>(&text).is_ok();
    let (protected, redacted) =
        match crate::ai_export::report_mask(&text, seeds, parsed, session_id) {
            Ok(result) => result,
            Err(_) => {
                projection.coverage = Coverage::MaskFailed;
                return projection;
            }
        };
    projection.removed_fields = redacted;
    let language = if parsed { "json" } else { "text" };
    let section = default_section(adapter);
    if protected.trim().is_empty() && !expected_json {
        projection.items = Some(protected.lines().count());
        projection.coverage = Coverage::Empty;
    } else if expected_json && !parsed {
        projection.coverage = Coverage::InvalidJson;
        projection.items = Some(protected.lines().count());
        projection.block(
            section,
            "**PARTIAL** · JSON не разобран. Полный исходный текст приведён в §29.".to_owned(),
        );
    } else if let Some(value) = parsed
        .then(|| serde_json::from_str::<Value>(&protected).ok())
        .flatten()
    {
        projection.structured = true;
        if name.starts_with("repair_wsd-")
            && !name.contains(['/', '\\'])
            && name.ends_with(".json")
            && let (Some(check), Some(id), Some(at)) = (
                value["check"].as_str(),
                value["repair_id"].as_str(),
                value["completed_at"].as_str(),
            )
            && matches!(check, "SFC" | "DISM" | "CHKDSK")
            && name == format!("repair_{}.json", id.to_ascii_lowercase())
        {
            let verified = value["status"] == "SUCCESS_VERIFIED"
                && value["verified_result"] == "OK"
                && value["verification"]["exit_code"] == 0
                && value["reboot_required"] == false;
            projection.repair = Some((check.into(), at.into(), verified));
        }
        if name.ends_with("/repair-command.json") {
            projection.repair_started = value["started_at"].as_str().map(str::to_owned);
        }
        projection.items = Some(value.as_array().map_or(1, Vec::len));
        if name.starts_with("hardware_")
            && value["Ram"]["TotalBytes"].as_u64().is_some_and(|v| v > 0)
        {
            projection.measured.push(8);
        }
        if name.starts_with("hardware_sensors")
            && value["sensors"]
                .as_array()
                .is_some_and(|v| v.iter().any(|s| s["value"].is_number()))
        {
            projection.measured.push(12);
        }
        if name.starts_with("ssd_benchmark_")
            && value["schema"] == "winstatediag.ssd_benchmark/1"
            && value["read_mb_s"].is_number()
        {
            projection.measured.push(11);
        }
        if name == "storageanalysis.json"
            && value["disks"].as_array().is_some_and(|d| !d.is_empty())
        {
            projection.measured.push(10);
        }
        let root_status = Status::read(&value);
        projection.status = root_status;
        if root_status.is_issue() {
            projection.findings.push(Finding {
                section: default_section(adapter),
                status: root_status,
                label: value
                    .get("status")
                    .or_else(|| value.get("Status"))
                    .and_then(Value::as_str)
                    .unwrap_or("Диагностический результат")
                    .to_owned(),
                detail: detail(&value),
            });
        }
        if adapter == Adapter::Passport {
            projection.passport = passport_summary(&value);
        }
        if matches!(adapter, Adapter::Checks) {
            projection.source_times = (
                value
                    .get("StartedAt")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                value
                    .get("GeneratedAt")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            );
        }
        if source.name.eq_ignore_ascii_case("State_Summary.json") {
            projection.state_summary = Some(value_summary(&value));
        }
        match adapter {
            Adapter::Passport => passport(value, &mut projection),
            Adapter::Memory => {
                inventory(value, &mut projection, 8, "modules", "Модули памяти", DIMM)
            }
            Adapter::Drivers => inventory(
                value,
                &mut projection,
                13,
                "items",
                "Записи о драйверах и устройствах",
                DRIVER,
            ),
            Adapter::Sensors => {
                super::field::sensor_timing(&value, &mut projection);
                if let Some(channels) = value.get("channels").and_then(Value::as_array) {
                    projection.items = Some(channels.len());
                    projection.block(12, format!("Каналов снимка: {}. Метки, единицы, показания и устройство каждого канала приведены в §29.", channels.len()));
                    if value
                        .pointer("/sample_metadata/retention_limit_reached")
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        projection.coverage = Coverage::PartialSource;
                        projection.block(12, "Достигнут предел хранения каналов. Число отброшенных каналов неизвестно.".to_owned());
                    }
                } else {
                    inventory(
                        value,
                        &mut projection,
                        12,
                        "sensors",
                        "Измеренные каналы",
                        SENSOR,
                    );
                }
            }
            Adapter::Events => events(value, &mut projection),
            Adapter::IntelliBsod => intellibsod(value, &mut projection),
            Adapter::Incidents => incidents(value, &mut projection),
            Adapter::Checks => checks(value, &mut projection),
            Adapter::Record(_) if source.name.starts_with("Hosts_Summary") => {
                projection.block(27, format!("Файл hosts · {}", render_value(&value)));
            }
            Adapter::Record(section) => projection.block(
                section,
                "Все поля исходного JSON приведены в §29.".to_owned(),
            ),
            Adapter::Binary => unreachable!(),
        }
    } else if parsed {
        projection.coverage = Coverage::InvalidJson;
        projection.items = Some(protected.lines().count());
        projection.block(
            section,
            "**PARTIAL** · Структура защищённого JSON отличается. Полный текст приведён в §29."
                .to_owned(),
        );
    } else if !protected.trim().is_empty() {
        projection.items = Some(protected.lines().count());
        if section == 18 && source.name.to_ascii_lowercase().contains("sfc") {
            let semantic = crate::deep_checks::sfc_semantic_result(&text, false, None);
            let console = text.to_lowercase().replace('ё', "е");
            let verdict = match semantic {
                "INTEGRITY_VIOLATIONS"
                    if [
                        "successfully repaired them",
                        "успешно восстановила их",
                        "успешно их восстановила",
                    ]
                    .iter()
                    .any(|fragment| console.contains(fragment)) =>
                {
                    "REPAIRED"
                }
                "INTEGRITY_VIOLATIONS"
                    if [
                        "unable to fix some of them",
                        "could not repair some",
                        "не может восстановить некоторые",
                        "не удалось восстановить некоторые",
                    ]
                    .iter()
                    .any(|fragment| console.contains(fragment)) =>
                {
                    "NOT_REPAIRED"
                }
                other => other,
            };
            if !matches!(verdict, "UNKNOWN" | "NO_DATA") {
                projection.status = Status::parse(verdict);
                projection.block(
                    section,
                    format!("Заключение SFC из исходного вывода: **{verdict}**."),
                );
            }
        }
        projection.block(section, "Полный исходный текст приведён в §29.".to_owned());
    }
    projection.primary = Some(PrimaryEvidence {
        text: protected,
        language: if projection.coverage == Coverage::InvalidJson {
            "text"
        } else {
            language
        },
    });
    projection
}

fn is_console_text(text: &str) -> bool {
    let mut count = 0;
    let mut non_text = 0;
    for ch in text.chars() {
        count += 1;
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' | '\u{1b}') {
            non_text += 1;
        }
    }
    non_text == 0 || non_text * 100 < count
}

fn default_section(adapter: Adapter) -> usize {
    match adapter {
        Adapter::Passport => 4,
        Adapter::Memory => 8,
        Adapter::Sensors => 12,
        Adapter::Drivers => 13,
        Adapter::Events => 17,
        Adapter::IntelliBsod => 15,
        Adapter::Incidents => 16,
        Adapter::Checks => 5,
        Adapter::Record(i) => i,
        Adapter::Binary => 29,
    }
}

fn incidents(value: Value, out: &mut Projection) {
    let Some(shutdowns) = value.get("unexpected_shutdowns").and_then(Value::as_u64) else {
        out.coverage = Coverage::Schema;
        out.block(
            16,
            "**PARTIAL** · Счётчик выключений отсутствует в источнике инцидентов.".into(),
        );
        return;
    };
    let confirmed = value
        .get("incidents")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter(|row| row.get("bsod").and_then(Value::as_str) == Some("REGISTERED"))
                .count()
        });
    let bsod = confirmed.map_or_else(|| "не установлено".to_owned(), |count| count.to_string());
    out.block(16, format!(
        "Неожиданные выключения по реестру инцидентов: **{shutdowns}**. Зарегистрированные BSOD: **{bsod}**. Исходный документ и ссылки на источники — §29."
    ));
    out.block(15, format!(
        "Зарегистрированные BSOD по реестру инцидентов: **{bsod}**. Неожиданные выключения учитываются отдельно в §16."
    ));
}

fn intellibsod(value: Value, out: &mut Projection) {
    let text = |key| value.get(key).and_then(Value::as_str).unwrap_or("—");
    let number = |key| value.get(key).and_then(Value::as_u64).unwrap_or(0);
    if crate::dump_manager::report_version(text("schema")).is_none()
        || text("coverage") == "PARTIAL"
    {
        out.coverage = Coverage::PartialSource;
        out.status = Status::Partial;
    } else {
        out.status = Status::Info;
    }
    out.source_times = (
        value
            .get("observation_start")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        value
            .get("observation_end")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    );
    if value.get("schema").is_none() {
        out.block(
            15,
            "**PARTIAL** · Подготовка защищённого отчёта B6 не завершена.".into(),
        );
        return;
    }
    out.block(15, format!(
        "### IntelliBSOD {}\n\nФайлов: {}. Подтверждённых инцидентов и событий: {}. Заголовков прочитано: {}. CDB завершил: {}. Покрытие: **{}**.\n\nПериод журналов: {} → {}.\n\n{}",
        crate::dump_manager::report_version(text("schema")).unwrap_or("—"),
        number("files"),number("confirmed_incidents"),number("header_read"),
        number("debugger_completed"),Cell(text("coverage")),Cell(text("observation_start")),
        Cell(text("observation_end")),Cell(text("conclusion"))
    ));
    if let Some(counters) = value.get("overview_counters") {
        let count = |key| {
            counters
                .get(key)
                .and_then(Value::as_u64)
                .map_or_else(|| "—".into(), |n| n.to_string())
        };
        let covered = |key| {
            counters
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("—")
        };
        let partial = if counters.get("partial").and_then(Value::as_bool) == Some(false) {
            "COMPLETE"
        } else {
            out.coverage = Coverage::PartialSource;
            out.status = Status::Partial;
            "PARTIAL"
        };
        out.block(15, format!(
            "### Сводка B6

| Файлы дампов | Подтверждённые BSOD | Сбои приложений | Зависания приложений | Неожиданные выключения | Записи сводки |
| ---: | ---: | ---: | ---: | ---: | ---: |
| {} | {} | {} | {} | {} | {} |

Период наблюдения: {} → {}. Покрытие: **{partial}**.
",
            count("dump_files"), count("confirmed_bsods"), count("application_crashes"),
            count("application_hangs"), count("unexpected_shutdowns"), count("summary_records"),
            Cell(covered("observed_from")), Cell(covered("observed_to")),
        ));
    }
    if let Some(count) = value
        .pointer("/overview_counters/unexpected_shutdowns")
        .and_then(Value::as_u64)
        .filter(|count| *count > 0)
    {
        out.block(
            16,
            format!(
                "Неожиданные выключения по сводке B6: **{count}**. Причина по одному счётчику не установлена. Подтверждённые BSOD учитываются отдельно."
            ),
        );
    }
    if let Some(items) = value.get("incident_registry").and_then(Value::as_array) {
        let mut rows = BTreeMap::<usize, String>::new();
        for item in items {
            let field = |key| item.get(key).and_then(Value::as_str).unwrap_or("—");
            let section = match field("kind") {
                "HARDWARE_ERROR" => 14,
                "BSOD" | "LIVE_KERNEL_EVENT" => 15,
                "UNEXPECTED_SHUTDOWN" | "SYSTEM_HANG" => 16,
                _ => 17,
            };
            let table=rows.entry(section).or_insert_with(|| "### Реестр IntelliBSOD\n\n| Инцидент | Тип | Связь | Файлы |\n| --- | --- | --- | --- |\n".into());
            let ids = item
                .get("artifacts")
                .map(Value::to_string)
                .unwrap_or_default();
            let _ = writeln!(
                table,
                "| {} | {} | {} | {} |",
                Cell(field("id")),
                Cell(field("kind")),
                Cell(field("association")),
                Cell(&ids)
            );
        }
        for (section, table) in rows {
            out.block(section, table);
        }
        out.items = Some(items.len());
    }
    if let Some(reason) = value.get("diagnosis") {
        out.block(
            27,
            format!(
                "### Инженерное заключение\n\n{}",
                raw_block(&reason.to_string())
            ),
        );
    }
    if let Some(recurs) = value
        .get("recurrence")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    {
        out.block(
            27,
            format!(
                "### Повторяемость\n\n{}",
                raw_block(&serde_json::json!(recurs).to_string())
            ),
        );
    }
    if let Some(marker) = value.get("control_comparison").filter(|v| !v.is_null()) {
        out.block(
            26,
            format!(
                "### IntelliBSOD · До / После\n\n{}",
                raw_block(&marker.to_string())
            ),
        );
    }
    out.block(
        28,
        format!("IntelliBSOD · {}", Cell(text("recommendation"))),
    );
}

fn detail(value: &Value) -> String {
    ["Detail", "detail", "reason", "message", "description"]
        .iter()
        .find_map(|key| value.get(key).and_then(Value::as_str))
        .unwrap_or("")
        .to_owned()
}

fn value_summary(value: &Value) -> BTreeMap<String, String> {
    [
        "system",
        "hardware",
        "execution_status",
        "coverage_status",
        "findings_status",
        "repair_status",
        "reason",
    ]
    .into_iter()
    .filter_map(|key| {
        value
            .get(key)
            .and_then(Value::as_str)
            .map(|v| (key.to_owned(), v.to_owned()))
    })
    .collect()
}

fn passport_summary(value: &Value) -> BTreeMap<&'static str, String> {
    let mut summary: BTreeMap<_, _> = [
        (
            "Windows",
            "windows",
            "Os",
            &["Caption", "Name", "Version"][..],
        ),
        ("CPU", "cpu", "Cpu", &["Models", "Name"][..]),
        (
            "Плата",
            "board",
            "Motherboard",
            &["Product", "Model", "Name"][..],
        ),
        (
            "BIOS",
            "bios",
            "Bios",
            &["Version", "SMBIOSBIOSVersion"][..],
        ),
        ("RAM", "ram", "Ram", &["Total", "TotalGB"][..]),
        ("GPU", "gpu", "Gpu", &["Models", "Name", "Controllers"][..]),
    ]
    .into_iter()
    .filter_map(|(label, lower, upper, keys)| {
        let data = value.get(lower).or_else(|| value.get(upper))?;
        let item = keys.iter().find_map(|key| data.get(*key)).unwrap_or(data);
        let text = match item {
            Value::String(value) => value.clone(),
            Value::Number(value) => value.to_string(),
            Value::Array(values) => values
                .iter()
                .filter_map(|v| v.as_str().or_else(|| v.get("Name").and_then(Value::as_str)))
                .collect::<Vec<_>>()
                .join(", "),
            _ => return None,
        };
        (!text.is_empty()).then_some((label, text))
    })
    .collect();
    if let Some(system) = value.get("System")
        && let Some(edition) = system.get("WindowsEdition").and_then(Value::as_str)
    {
        let build = system
            .get("WindowsBuild")
            .and_then(Value::as_str)
            .unwrap_or_default();
        summary.insert("Windows", format!("{edition} {build}").trim().to_owned());
    }
    summary
}

fn passport(value: Value, out: &mut Projection) {
    if let Value::Object(fields) = value {
        let mut by_section: BTreeMap<usize, Map<String, Value>> = BTreeMap::new();
        for (key, value) in fields {
            let section = section_for_key(&key).unwrap_or(4);
            by_section.entry(section).or_default().insert(key, value);
        }
        for (section, fields) in by_section {
            out.block(section, render_value(&Value::Object(fields)));
        }
    } else {
        out.block(4, render_value(&value));
    }
}

type Columns = &'static [(&'static str, &'static str)];
const SENSOR: Columns = &[
    ("sensor_id", "ID"),
    ("sensor_name", "Датчик"),
    ("provider", "Источник"),
    ("hardware", "Устройство"),
    ("value", "Сейчас"),
    ("min", "Мин"),
    ("max", "Макс"),
    ("unit", "Ед."),
    ("timestamp", "Время"),
    ("samples", "Замеры"),
    ("avg", "Среднее"),
];
const DRIVER: Columns = &[
    ("label", "Устройство"),
    ("pnp_device_id", "ID устройства"),
    ("pnp_id", "ID инвентаря"),
    ("class", "Класс"),
    ("status", "Статус"),
    ("pnp_error_code", "Код PnP"),
    ("driver_version", "Драйвер"),
    ("driver_date", "Дата"),
    ("signed", "Подпись"),
];
const DIMM: Columns = &[
    ("slot", "Слот"),
    ("module_manufacturer", "Производитель"),
    ("part_number", "PartNumber"),
    ("memory_type", "Тип"),
    ("size_bytes", "Байт"),
    ("nominal_mt_s", "Номинал MT/s"),
    ("configured_mt_s", "Настроено по CIM MT/s"),
    ("smbios_nominal_mt_s", "Предел SMBIOS MT/s"),
    ("smbios_configured_mt_s", "Настроено по SMBIOS MT/s"),
    ("spd_xmp", "Профиль SPD/XMP/EXPO"),
    ("frequency_mhz", "Частота MHz"),
];

fn inventory(
    value: Value,
    out: &mut Projection,
    section: usize,
    key: &str,
    label: &str,
    columns: Columns,
) {
    let Value::Object(mut metadata) = value else {
        out.block(section, render_value(&value));
        return;
    };
    if section == 13 {
        let revision = metadata.remove("analysis");
        let classified = metadata.remove(key);
        let raw = metadata.remove("device_inventory");
        let has_complete_inventory = raw
            .as_ref()
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let Some(Value::Array(rows)) = (if has_complete_inventory {
            raw
        } else {
            classified.clone()
        }) else {
            out.coverage = Coverage::Schema;
            if let Some(value) = classified {
                out.block(section, render_value(&value));
            }
            out.block(section, render_value(&Value::Object(metadata)));
            return;
        };
        let collected = metadata
            .get("devices_scanned")
            .and_then(Value::as_u64)
            .unwrap_or(rows.len() as u64);
        let classified_count = classified
            .as_ref()
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let mut rows = rows;
        if let Some(Value::Object(analysis)) = &revision
            && let Some(Value::Array(assessments)) = analysis.get("devices")
        {
            for assessment in assessments {
                let Some(row) = assessment
                    .get("inventory_index")
                    .and_then(Value::as_u64)
                    .and_then(|i| rows.get_mut(i as usize))
                    .and_then(Value::as_object_mut)
                else {
                    continue;
                };
                for key in ["states", "origin", "severity"] {
                    if let Some(value) = assessment.get(key) {
                        row.insert(format!("device_{key}"), value.clone());
                    }
                }
            }
        }
        let mut details: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for (i, row) in classified
            .and_then(|items| items.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .enumerate()
        {
            let key = row
                .get("pnp_device_id")
                .or_else(|| row.get("pnp_id"))
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("unmapped-{i}"));
            details.entry(key).or_default().push(row);
        }
        if has_complete_inventory {
            for row in &mut rows {
                let identity = row
                    .get("pnp_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let mut classified = details.remove(identity).unwrap_or_default().into_iter();
                if let Some(fields) = row.as_object_mut() {
                    for (old, new) in [
                        ("name", "label"),
                        ("error_code", "pnp_error_code"),
                        ("version", "driver_version"),
                        ("date", "driver_date"),
                    ] {
                        if let Some(value) = fields.remove(old) {
                            fields.insert(new.to_owned(), value);
                        }
                    }
                    if let Some(Value::Object(detail)) = classified.next() {
                        for (key, value) in detail {
                            if fields.get(&key) != Some(&value) {
                                if fields.contains_key(&key) {
                                    fields.insert(format!("classification_{key}"), value);
                                } else {
                                    fields.insert(key, value);
                                }
                            }
                        }
                    }
                    let other: Vec<_> = classified.collect();
                    if !other.is_empty() {
                        fields.insert("additional_classifications".to_owned(), Value::Array(other));
                    }
                }
            }
        }
        let missing = collected.saturating_sub(rows.len() as u64) as usize;
        out.items = Some(
            (if classified_count == 0 {
                rows.len()
            } else {
                classified_count
            })
            .max(collected as usize),
        );
        out.unexplained = missing;
        if missing > 0 {
            out.coverage = Coverage::Schema;
        }
        let code = |row: &Value| row.get("pnp_error_code").and_then(Value::as_u64);
        let blocked = rows
            .iter()
            .filter(|row| matches!(code(row), Some(22)))
            .count();
        let no_driver = rows
            .iter()
            .filter(|row| matches!(code(row), Some(28)))
            .count();
        let unavailable = rows.iter().filter(|row| code(row).is_none()).count();
        let problems = rows
            .iter()
            .filter(|row| {
                matches!(
                    row.get("status").and_then(Value::as_str),
                    Some("PROBLEM" | "WARNING" | "INCOMPLETE")
                )
            })
            .count();
        out.block(section,format!("DevicesDiscovered: {collected} · DevicesChecked: {collected} · DevicesExported: {} · DevicesWithProblems: {problems} · DevicesWithoutDriver: {no_driver} · DevicesUnavailable: {unavailable} · Отключены (код 22): {blocked} · DevicesOmitted: {missing}{}.",
            rows.len(), if missing == 0 { "" } else { " · OmissionReason: первичный источник не содержит детализацию всех проверенных устройств" }));
        out.block(
            section,
            format!(
                "Записей DriverAudit / items: {classified_count}. devices_scanned: {collected}."
            ),
        );
        super::field::scanner_notes(&rows, out);
        if let Some(revision) = revision {
            driver_audit_sections(out, revision, &rows, &metadata);
        }
        out.block(section, render_table(label, &rows, columns));
        if has_complete_inventory && !details.is_empty() {
            out.block(
                section,
                render_value(&Value::Array(details.into_values().flatten().collect())),
            );
        }
    } else if let Some(rows) = metadata.remove(key) {
        if let Value::Array(rows) = rows {
            out.items = Some(rows.len());
            if section == 12 {
                let mut groups: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
                for row in rows {
                    groups.entry(sensor_group(&row)).or_default().push(row);
                }
                for (group, rows) in groups {
                    out.block(section, render_table(group, &rows, columns));
                }
            } else {
                out.block(section, render_table(label, &rows, columns));
            }
        } else {
            out.coverage = Coverage::Schema;
            out.block(section, render_value(&rows));
        }
    } else if section == 12 && metadata.get("readings").is_some() {
        inventory(
            Value::Object(metadata),
            out,
            section,
            "readings",
            label,
            columns,
        );
        return;
    }
    if !metadata.is_empty() {
        out.block(section, render_value(&Value::Object(metadata)));
    }
}

fn render_table(label: &str, rows: &[Value], fields: Columns) -> String {
    let mut body = format!("{label}: {}.\n\n", rows.len());
    if rows.is_empty() {
        return body;
    }
    let _ = write!(body, "| № |");
    for (_, title) in fields {
        let _ = write!(body, " {title} |");
    }
    body.push_str(" Дополнительные данные |\n| --- |");
    for _ in fields {
        body.push_str(" --- |");
    }
    body.push_str(" --- |\n");
    for (i, value) in rows.iter().enumerate() {
        let _ = write!(body, "| {} |", i + 1);
        for (key, _) in fields {
            let _ = write!(body, " {} |", Cell::from_value(value.get(key)));
        }
        let other = if let Some(obj) = value.as_object() {
            let fields = obj
                .iter()
                .filter(|(key, _)| !fields.iter().any(|(field, _)| key.as_str() == *field))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            Value::Object(fields)
        } else {
            value.clone()
        };
        let _ = writeln!(body, " {} |", Cell::from_value(Some(&other)));
    }
    body
}

fn checks(value: Value, out: &mut Projection) {
    let Value::Object(mut metadata) = value else {
        out.block(5, render_value(&value));
        return;
    };
    if let Some(checks) = metadata
        .remove("Checks")
        .or_else(|| metadata.remove("checks"))
    {
        if let Value::Array(checks) = checks {
            out.items = Some(checks.len());
            for check in checks {
                let label = check
                    .get("Check")
                    .or_else(|| check.get("check"))
                    .or_else(|| check.get("key"))
                    .and_then(Value::as_str)
                    .unwrap_or("Проверка без имени");
                let section = section_for_key(label).unwrap_or(5);
                let status = Status::read(&check);
                out.checks.push((label.to_owned(), status, section));
                if status.is_issue() {
                    out.findings.push(Finding {
                        section,
                        status,
                        label: label.to_owned(),
                        detail: detail(&check),
                    });
                }
                out.block(
                    section,
                    format!(
                        "Исходная проверка **{}** · {} · {} · первичные поля §29.",
                        Cell(label),
                        status.code(),
                        Cell(&detail(&check))
                    ),
                );
            }
        } else {
            out.coverage = Coverage::Schema;
            out.block(5, render_value(&checks));
        }
    }
    if let Some(defender) = metadata.remove("DefenderEvidence") {
        super::field::defender(&defender, out);
    }
    if let Some(Value::Array(stages)) = metadata.remove("Steps") {
        out.block(
            3,
            render_table(
                "Этапы Windows",
                &stages,
                &[
                    ("number", "№"),
                    ("title", "Этап"),
                    ("execution_status", "Состояние"),
                    ("started_at", "Начало"),
                    ("ended_at", "Конец"),
                    ("error", "Ошибка"),
                ],
            ),
        );
    }
    for (key, section) in [
        ("ApplicationEvents", 17),
        ("ApplicationGroups", 17),
        ("ServicingHistory", 20),
        ("VssEvidence", 22),
        ("A5DefenderStatus", 25),
        ("NtfsEvidence", 10),
    ] {
        if let Some(value) = metadata.remove(key) {
            let summary = match &value {
                Value::Array(rows) => format!("записей: {}", rows.len()),
                Value::Object(fields) => format!("полей верхнего уровня: {}", fields.len()),
                other => Cell::from_value(Some(other)),
            };
            out.block(
                section,
                format!("{key} · {summary} · полные первичные данные §29."),
            );
        }
    }
    if !metadata.is_empty() {
        passport(Value::Object(metadata), out);
    }
}

fn events(value: Value, out: &mut Projection) {
    let evidence = super::field::EventEvidence::read(&value);
    if evidence.query_limited() {
        out.coverage = Coverage::PartialSource;
        out.block(17, "Одна или несколько выборок ограничены или завершились ошибкой. Границы и признаки усечения — §29, history_coverage.".to_owned());
    }
    out.event_evidence = Some(evidence);
    let Value::Object(mut metadata) = value else {
        out.block(17, render_value(&value));
        return;
    };
    let raw_count = metadata
        .remove("raw_evidence")
        .and_then(|value| value.get("events").and_then(Value::as_array).map(Vec::len));
    if let Some(count) = raw_count {
        out.block(17, format!("Исходных событий raw_evidence.events: {count}. Полная последовательность с полями событий в §29."));
    }
    if let Some(records) = metadata
        .remove("events")
        .or_else(|| metadata.remove("items"))
        .or_else(|| metadata.remove("aggregates"))
    {
        if let Value::Array(records) = records {
            if metadata.contains_key("aggregate_count") {
                // Count all events represented by the collector's existing groups.
                out.aggregated = records
                    .iter()
                    .map(|row| {
                        row.get("count")
                            .and_then(Value::as_u64)
                            .and_then(|n| usize::try_from(n).ok())
                            .unwrap_or(1)
                    })
                    .fold(0, usize::saturating_add);
                out.items = Some(out.aggregated);
            } else {
                out.items = Some(records.len());
            }
            let mut sections: BTreeMap<usize, Vec<Value>> = BTreeMap::new();
            for mut event in records {
                if event.get("category").and_then(Value::as_str) == Some("planned_shutdown_history")
                {
                    out.block(17, format!(
                        "**{}** · {} · {} · {} → {}. Связи с первичными записями в §29 (shutdown_history).",
                        crate::events::SHUTDOWN_HISTORY_LABEL,
                        Cell::from_value(event.pointer("/key/Service")),
                        Cell::from_value(event.get("count")),
                        Cell::from_value(event.get("first_seen")),
                        Cell::from_value(event.get("last_seen"))
                    ));
                    continue;
                }
                let provider = event
                    .get("provider")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let id = event.get("event_id").and_then(Value::as_u64);
                let group = event.get("group").and_then(Value::as_str).unwrap_or("");
                let section = if provider.contains("whea") {
                    14
                } else if provider.contains("bugcheck")
                    || provider.contains("wer-systemerrorreporting") && id == Some(1001)
                {
                    15
                } else if provider.contains("kernel-power") && id == Some(41)
                    || provider.contains("eventlog") && id == Some(6008)
                {
                    16
                } else if provider.contains("windowsupdate") {
                    19
                } else if provider == "vss" || provider.contains("volsnap") {
                    22
                } else {
                    section_for_key(group).unwrap_or(17)
                };
                if section == 16
                    && let Some(value) = event
                        .get("data")
                        .and_then(Value::as_array)
                        .and_then(|fields| {
                            fields.iter().find(|v| {
                                v.get("name")
                                    .and_then(Value::as_str)
                                    .is_some_and(|n| n.eq_ignore_ascii_case("BugcheckCode"))
                            })
                        })
                        .and_then(|v| v.get("value"))
                        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
                    && let Some(fields) = event.as_object_mut()
                {
                    fields.insert(
                        "BugcheckCodeHex".to_owned(),
                        Value::String(format!("0x{value:08X}")),
                    );
                }
                sections.entry(section).or_default().push(event);
            }
            for (section, records) in sections {
                out.block(
                    section,
                    render_table(
                        "Записи событий",
                        &records,
                        &[
                            ("provider", "Поставщик"),
                            ("event_id", "ID"),
                            ("time", "Время"),
                            ("count", "Число событий"),
                            ("first_seen", "Первое"),
                            ("last_seen", "Последнее"),
                            ("level", "Уровень"),
                            ("message", "Сообщение"),
                        ],
                    ),
                );
            }
        } else {
            out.coverage = Coverage::Schema;
            out.block(17, render_value(&records));
        }
    }
    if let Some(raw_count) = raw_count {
        out.items = Some(raw_count);
        out.aggregated = 0;
    }
    if !metadata.is_empty() {
        out.block(17, render_value(&Value::Object(metadata)));
    }
}

fn driver_audit_sections(
    out: &mut Projection,
    mut revision: Value,
    devices: &[Value],
    metadata: &serde_json::Map<String, Value>,
) {
    let Some(analysis) = revision.as_object_mut() else {
        return;
    };
    analysis.remove("devices");
    let observations = analysis.remove("observations").unwrap_or_default();
    let findings = analysis.remove("findings").unwrap_or_default();
    let mut groups = BTreeMap::<String, Vec<Value>>::new();
    let mut recommendations = BTreeMap::<String, String>::new();
    if let Value::Array(rows) = findings {
        for mut row in rows {
            let key = row["category"].as_str().unwrap_or("SYSTEM").to_owned();
            if let (Some(rule), Some(text)) =
                (row["rule_id"].as_str(), row["recommendation"].as_str())
            {
                recommendations
                    .entry(rule.to_owned())
                    .or_insert_with(|| text.to_owned());
            }
            groups
                .entry(key)
                .or_default()
                .push(std::mem::take(&mut row));
        }
    }
    let mut block = |n: &str, title: &str, value: Value| {
        out.block(13, format!("### {n}. {title}\n\n{}", render_value(&value)));
    };
    let mut method = match observations {
        Value::Object(m) => m,
        _ => Default::default(),
    };
    let events = method.remove("events").unwrap_or_default();
    let services = method.remove("services").unwrap_or_default();
    let network = method.remove("references").unwrap_or_default();
    let av = method.remove("protection").unwrap_or_default();
    let crypto = method.remove("crypto").unwrap_or_default();

    let index = |predicate: fn(&Value) -> bool| {
        devices
            .iter()
            .enumerate()
            .filter(|(_, row)| predicate(row))
            .map(|(i, row)| {
                serde_json::json!({
                    "inventory_index": i,
                    "device": row["label"],
                    "states": row["device_states"],
                    "code": row["pnp_error_code"],
                })
            })
            .collect::<Vec<_>>()
    };
    block(
        "13.1",
        "Сводка драйверов",
        serde_json::json!({
            "devices": metadata.get("devices_scanned"),
            "overall": metadata.get("overall"),
            "scope": metadata.get("scope_counts"),
            "coverage": method,
            "software_findings_by_category": groups.iter().map(|(k,v)| (k,v.len())).collect::<BTreeMap<_,_>>(),
        }),
    );
    block(
        "13.2",
        "Устройства с ошибками",
        Value::Array(index(|r| r["device_severity"] == "PROBLEM")),
    );
    block(
        "13.3",
        "Совместимость и подписи",
        serde_json::json!({
            "package_inventory": metadata.get("package_inventory_status"),
            "related_devices": index(|r| r["device_states"].as_array().is_some_and(|a| a.iter().any(|v| matches!(
                v.as_str(), Some("GENERIC_DRIVER" | "SIGNATURE_PROBLEM" | "PACKAGE_CONFLICT" | "COMPATIBLE_ALTERNATIVE")
            )))),
            "inventory_fields": ["driver_version","inf","original_inf","hardware_ids","compatible_ids","signed","signer","image_signature"],
        }),
    );
    block(
        "13.4",
        "Программные конфликты",
        serde_json::json!({"findings": groups.remove("SYSTEM")}),
    );
    block(
        "13.5",
        "Криптопровайдеры",
        serde_json::json!({"registration": crypto, "findings": groups.remove("CRYPTO")}),
    );
    block(
        "13.6",
        "Защитное ПО",
        serde_json::json!({"protection": av, "findings": groups.remove("PROTECTION")}),
    );
    block(
        "13.7",
        "Сетевые фильтры",
        serde_json::json!({"bindings_and_filters": network, "findings": groups.remove("NETWORK")}),
    );
    block(
        "13.8",
        "Остаточные службы и драйверы",
        serde_json::json!({"services": services, "findings": groups.remove("RESIDUAL")}),
    );
    block(
        "13.9",
        "Корреляция событий",
        serde_json::json!({"evidence_index": "zero-based index in events", "events":events}),
    );
    block("13.10", "Рекомендации", serde_json::json!(recommendations));
}

fn render_value(value: &Value) -> String {
    raw_block(&serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string()))
}

fn sensor_group(row: &Value) -> &'static str {
    let field = |name| {
        row.get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    let kind = field("sensor_type");
    let category = field("category");
    let name = field("sensor_name");
    if kind.contains("fan") || name.contains("pump") {
        "Вентиляторы и помпы"
    } else if category.contains("battery") {
        "Батарея"
    } else if kind.contains("voltage") {
        "Напряжения"
    } else if kind.contains("power") || kind.contains("current") {
        "Мощность и токи"
    } else if name.contains("vrm") {
        "VRM"
    } else if category.contains("cpu") {
        "CPU"
    } else if category.contains("gpu") {
        "GPU"
    } else if category.contains("ram") || category.contains("memory") || name.contains("dimm") {
        "RAM"
    } else if category.contains("storage") || name.contains("nvme") {
        "Накопители"
    } else if category.contains("board") || category.contains("superio") {
        "Материнская плата"
    } else {
        "Прочие каналы"
    }
}
