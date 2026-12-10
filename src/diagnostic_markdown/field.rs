use super::{Cell, Note, Projection, operations::Operation};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

pub(super) fn defender(evidence: &Value, out: &mut Projection) {
    let threats = evidence.get("Threats").and_then(Value::as_array);
    let detections = evidence.get("Detections").and_then(Value::as_array);
    let mut summary = "История обнаружений Defender · полные записи в §29.\n\n| Угроза | Активна | Выполнение | Resources | Записи обнаружения | Успешное действие по данным Defender | Удаление |\n| --- | --- | --- | --- | ---: | ---: | --- |\n".to_owned();
    let Some(threats) = threats else {
        out.block(
            25,
            "История Defender доступна в §29. Инвентарь угроз не подтверждён.".to_owned(),
        );
        return;
    };
    for threat in threats {
        let id = threat.get("ThreatID").filter(|v| !v.is_null());
        let history: Vec<_> = detections
            .into_iter()
            .flatten()
            .filter(|detection| id.is_some() && detection.get("ThreatID") == id)
            .collect();
        let actions = history
            .iter()
            .filter(|detection| {
                detection.get("ActionSuccess").and_then(Value::as_bool) == Some(true)
            })
            .count();
        let removal = history.iter().any(|detection| {
            // Defender reports a cleaning action and success. An empty resource
            // list gives no evidence of which file was acted on.
            detection.get("ActionSuccess").and_then(Value::as_bool) == Some(true)
                && detection.get("CleaningActionID").and_then(Value::as_u64) == Some(3)
                && detection
                    .get("Resources")
                    .and_then(Value::as_array)
                    .is_some_and(|items| !items.is_empty())
        });
        let history_label = if threat.get("IsActive").and_then(Value::as_bool) == Some(false)
            && !history.is_empty()
        {
            " (историческое обнаружение)"
        } else {
            ""
        };
        use std::fmt::Write as _;
        let _ = writeln!(
            summary,
            "| {}{history_label} | {} | {} | {} | {} | {actions} | {} |",
            Cell::from_value(threat.get("ThreatName")),
            Cell::from_value(threat.get("IsActive")),
            Cell::from_value(threat.get("DidThreatExecute")),
            Cell::from_value(threat.get("Resources")),
            history.len(),
            if removal {
                "Действие удаления зарегистрировано Defender"
            } else {
                "Не подтверждено"
            }
        );
    }
    out.block(25, summary);
}

pub(super) fn scanner_notes(rows: &[Value], out: &mut Projection) {
    // The root ordinal is an enumerator value. USB may carry a masked serial
    // suffix, so only the hardware/interface prefix is used to locate rows.
    let identity = |row: &Value| {
        row.get("pnp_id")
            .or_else(|| row.get("pnp_device_id"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_uppercase()
    };
    let roots: Vec<_> = rows
        .iter()
        .filter(|row| identity(row) == r"ROOT\IMAGE\0000")
        .collect();
    let usb: Vec<_> = rows
        .iter()
        .filter(|row| {
            let id = identity(row);
            id.strip_prefix(r"USB\VID_04A9&PID_2759&MI_00")
                .is_some_and(|end| end.is_empty() || end.starts_with('\\'))
        })
        .collect();
    if roots.is_empty() && usb.is_empty() {
        return;
    }
    let mut text = "### Экземпляры Canon MF3010\n\n".to_owned();
    use std::fmt::Write as _;
    for (kind, candidates) in [("ROOT", roots.as_slice()), ("USB", usb.as_slice())] {
        for row in candidates {
            let _ = writeln!(
                text,
                "- {kind} · {} · код PnP {} · присутствие {}.",
                Cell(&identity(row)),
                Cell::from_value(row.get("pnp_error_code").or_else(|| row.get("error_code"))),
                Cell::from_value(row.get("present"))
            );
        }
    }
    let linked = if let ([root], [usb]) = (roots.as_slice(), usb.as_slice()) {
        let matches_nonempty = |keys: &[&str]| {
            keys.iter().any(|key| {
                root.get(*key)
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .is_some_and(|value| {
                        usb.get(*key)
                            .and_then(Value::as_str)
                            .is_some_and(|other| other.eq_ignore_ascii_case(value))
                    })
            })
        };
        let same_model = |row: &Value| {
            row.get("label")
                .or_else(|| row.get("name"))
                .and_then(Value::as_str)
                .is_some_and(|value| value.to_ascii_uppercase().contains("MF3010"))
        };
        let presence_known = [*root, *usb]
            .iter()
            .all(|row| row.get("present").and_then(Value::as_bool).is_some());
        let container = matches_nonempty(&["container_id", "ContainerID"]);
        let parent = matches_nonempty(&["parent", "parent_id", "Parent"]);
        if same_model(root) && same_model(usb) && presence_known && (container || parent) {
            Some(match (container, parent) {
                (true, true) => "совпали Container ID и родитель",
                (true, _) => "совпал Container ID",
                (_, true) => "совпал родитель",
                _ => unreachable!(),
            })
        } else {
            None
        }
    } else {
        None
    };
    if let Some(reason) = linked {
        let _ = writeln!(
            text,
            "\nВозможный дубликат: {reason}; модель и присутствие сверены. Состояния обоих экземпляров учитываются раздельно."
        );
    } else {
        text.push_str("\nСвязь экземпляров не подтверждена. Для подтверждения нужны модель, присутствие и совпавший Container ID или родитель.");
    }
    out.block(13, text);
}

pub(super) fn sensor_timing(metadata: &Value, out: &mut Projection) {
    let Some(sample) = metadata
        .get("sample_metadata")
        .or_else(|| metadata.get("hardware_metadata"))
    else {
        return;
    };
    let Some(series) = sample.get("series_timing") else {
        out.block(12, "Длительность серии и интервалы не установлены: источник не содержит границ валидных кадров. Метки имеющихся кадров — §29.".to_owned());
        return;
    };
    let show = |key| Cell::from_value(series.get(key));
    out.block(12, format!(
        "Серия PowerLab · валидных кадров: {} · с первого по последний: {} мс · интервал средний / мин. / макс.: {} / {} / {} мс · пауз более 1,5 шага: {} · кадров без валидных показаний: {}.",
        show("valid_frames"), show("elapsed_ms"), show("mean_interval_ms"), show("min_interval_ms"),
        show("max_interval_ms"), show("gaps"), show("invalid_frames")
    ));
}

#[derive(Default)]
pub(super) struct EventEvidence {
    records: BTreeMap<u64, BTreeSet<Record>>,
    without_identity: BTreeMap<u64, usize>,
    scope: BTreeMap<(String, String), Scope>,
    limited_query: bool,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct Record {
    computer: String,
    channel: String,
    provider: String,
    record_id: u64,
    time: String,
}

#[derive(Default)]
struct Scope {
    from: String,
    until: String,
    complete: bool,
}

impl EventEvidence {
    pub(super) fn query_limited(&self) -> bool {
        self.limited_query
    }

    pub(super) fn read(value: &Value) -> Self {
        let mut evidence = Self::default();
        for query in value
            .get("history_coverage")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let decoded;
            let query = if let Some(text) = query.as_str() {
                decoded = serde_json::from_str::<Value>(text).ok();
                let Some(query) = decoded.as_ref() else {
                    evidence.limited_query = true;
                    continue;
                };
                query
            } else {
                query
            };
            let field = |key| query.get(key).and_then(Value::as_str).unwrap_or_default();
            let channel = field("Log");
            let complete = query.get("Complete").and_then(Value::as_bool) == Some(true);
            evidence.limited_query |= !complete;
            if !channel.is_empty() {
                evidence.scope.insert(
                    (
                        channel.to_ascii_lowercase(),
                        field("Provider").to_ascii_lowercase(),
                    ),
                    Scope {
                        from: field("RequestedFrom").to_owned(),
                        until: field("RequestedTo").to_owned(),
                        complete,
                    },
                );
            }
        }
        let rows = value
            .pointer("/raw_evidence/events")
            .and_then(Value::as_array)
            .or_else(|| value.get("events").and_then(Value::as_array));
        for event in rows.into_iter().flatten() {
            let id = event
                .get("event_id")
                .and_then(Value::as_u64)
                .unwrap_or_default();
            let provider = event
                .get("provider")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let channel = event.get("log").and_then(Value::as_str).unwrap_or_default();
            let provider_key = provider.to_ascii_lowercase();
            if !((id == 3033 && provider_key == "microsoft-windows-codeintegrity")
                || (id == 2042 && provider_key.contains("windows firewall")))
            {
                continue;
            }
            let target = evidence.records.entry(id).or_default();
            match event_record(event, channel, provider) {
                Some(record) if !target.contains(&record) => {
                    target.insert(record);
                }
                _ => *evidence.without_identity.entry(id).or_default() += 1,
            }
        }
        evidence
    }
}

fn event_record(event: &Value, channel: &str, provider: &str) -> Option<Record> {
    let entries = event.get("data").and_then(Value::as_array);
    let field = |name| {
        entries?
            .iter()
            .find(|item| item.get("name").and_then(Value::as_str) == Some(name))
            .and_then(|item| item.get("value").and_then(Value::as_str))
    };
    let xml = field("RawXml")
        .and_then(|xml| xml.split_once("<System>").map(|(_, system)| system))
        .and_then(|xml| xml.split_once("</System>").map(|(system, _)| system));
    let tag = |name| {
        let (_, value) = xml?.split_once(&format!("<{name}>"))?;
        value
            .split_once(&format!("</{name}>"))
            .map(|(value, _)| value)
    };
    let xml_time = || {
        let (_, value) = xml?.split_once("SystemTime=")?;
        let quote = value.chars().next()?;
        if !matches!(quote, '\'' | '"') {
            return None;
        }
        value[1..].split_once(quote).map(|(time, _)| time)
    };
    let computer = event
        .get("computer")
        .and_then(Value::as_str)
        .or_else(|| field("Computer"))
        .or_else(|| tag("Computer"))?;
    let record_id = event.get("record_id").and_then(Value::as_u64).or_else(|| {
        field("RecordId")
            .or_else(|| tag("EventRecordID"))?
            .parse::<u64>()
            .ok()
    })?;
    let time = event
        .get("utc")
        .and_then(Value::as_str)
        .or_else(|| field("Utc"))
        .or_else(xml_time)?;
    if computer.is_empty()
        || channel.is_empty()
        || provider.is_empty()
        || record_id == 0
        || !time.ends_with('Z')
    {
        return None;
    }
    Some(Record {
        computer: computer.to_ascii_lowercase(),
        channel: channel.to_ascii_lowercase(),
        provider: provider.to_ascii_lowercase(),
        record_id,
        time: time.to_owned(),
    })
}

pub(super) fn compare_events(
    out: &mut impl Write,
    operations: &[Operation],
    notes: &[&Note],
) -> io::Result<()> {
    let snapshots: Vec<_> = operations
        .iter()
        .filter_map(|op| {
            let entry = notes
                .iter()
                .rev()
                .find(|note| note.operation == op.id && note.data.event_evidence.is_some())?;
            Some((op, entry.data.event_evidence.as_ref()?))
        })
        .collect();
    if snapshots.len() < 2 {
        return Ok(());
    }
    writeln!(out, "### Сопоставление первичных событий\n")?;
    writeln!(
        out,
        "| Операции | Event ID | Совпали | Новые | Выбыли из окна | Не установлено | Старый → новый, уникальных записей |\n| --- | ---: | ---: | ---: | ---: | ---: | --- |"
    )?;
    for pair in snapshots.windows(2) {
        let [(first, old), (second, new)] = pair else {
            continue;
        };
        for id in [3033, 2042] {
            let empty = BTreeSet::new();
            let a = old.records.get(&id).unwrap_or(&empty);
            let b = new.records.get(&id).unwrap_or(&empty);
            let same = a.intersection(b).count();
            let comparable = |record: &Record, matches: &BTreeSet<Record>| {
                matches.iter().any(|other| {
                    other.computer == record.computer
                        && other.channel == record.channel
                        && other.provider == record.provider
                }) && !matches.iter().any(|other| {
                    other.computer == record.computer
                        && other.channel == record.channel
                        && other.record_id == record.record_id
                        && other.time != record.time
                })
            };
            let stable_scope = |record: &Record| {
                let query = (record.channel.clone(), record.provider.clone());
                let all_providers = (record.channel.clone(), String::new());
                let previous = old
                    .scope
                    .get(&query)
                    .or_else(|| old.scope.get(&all_providers));
                let current = new
                    .scope
                    .get(&query)
                    .or_else(|| new.scope.get(&all_providers));
                previous.zip(current).is_some_and(|(old, new)| {
                    old.complete
                        && new.complete
                        && !old.from.is_empty()
                        && old.from <= new.from
                        && old.until <= new.until
                })
            };
            let shares_stream = |record: &Record| {
                a.intersection(b).any(|common| {
                    common.computer == record.computer
                        && common.channel == record.channel
                        && common.provider == record.provider
                })
            };
            let added = b
                .difference(a)
                .filter(|record| {
                    stable_scope(record)
                        && comparable(record, a)
                        && shares_stream(record)
                        && a.iter()
                            .filter(|earlier| {
                                earlier.channel == record.channel
                                    && earlier.computer == record.computer
                            })
                            .all(|earlier| {
                                earlier.record_id < record.record_id && earlier.time <= record.time
                            })
                })
                .count();
            let dropped = a
                .difference(b)
                .filter(|record| {
                    stable_scope(record)
                        && comparable(record, b)
                        && shares_stream(record)
                        && b.iter()
                            .filter(|later| {
                                later.channel == record.channel && later.computer == record.computer
                            })
                            .all(|later| {
                                later.record_id > record.record_id && later.time >= record.time
                            })
                })
                .count();
            let unknown = a.len() + b.len() - same * 2 - added - dropped
                + old.without_identity.get(&id).copied().unwrap_or_default()
                + new.without_identity.get(&id).copied().unwrap_or_default();
            let display = if a.is_empty() && b.is_empty() && unknown == 0 {
                "События этого источника не получены".to_owned()
            } else {
                format!("{} → {}", a.len(), b.len())
            };
            writeln!(
                out,
                "| {} → {} | {id} | {same} | {added} | {dropped} | {unknown} | {display} |",
                Cell(&first.id),
                Cell(&second.id)
            )?;
        }
    }
    writeln!(
        out,
        "\nСопоставление учитывает компьютер, канал, поставщика, Event ID, Record ID и UTC. При неполных границах, ротации или отсутствии Record ID вывод ограничен подтверждённым пересечением."
    )
}
