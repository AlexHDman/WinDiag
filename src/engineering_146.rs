//! Interpret a single session. Never mutate, discard or reassign the source bytes.
use super::{BTreeMap, BTreeSet, EvidenceFile, Write};
use serde_json::Value as V;
fn json(b: &[u8]) -> V {
    serde_json::from_slice(b.strip_prefix(&[239, 187, 191]).unwrap_or(b)).unwrap_or_default()
}
fn value(x: &V) -> String {
    match x {
        V::Null => "—".into(),
        V::String(s) => s.replace(['|', '\r', '\n'], " "),
        _ => x.to_string(),
    }
}
fn link(name: &str, ids: &BTreeMap<&str, String>) -> String {
    ids.get(name).map_or("—".into(), |s| format!("[{s}](#{s})"))
}
fn resolution(status: &str, r: &V, repaired: bool) -> &'static str {
    match status {
        "REBOOT_REQUIRED" | "RESTART_REQUIRED" => "RESTART_REQUIRED",
        "CANCELLED" | "TIMEOUT" | "INTERRUPTED" => "INTERRUPTED",
        "SUCCESS_VERIFIED"
            if repaired && r["verified_result"] == "OK" && r["verification"]["exit_code"] == 0 =>
        {
            "REPAIRED_VERIFIED"
        }
        _ if r["verified_result"] == "OK" && !repaired => "NO_VIOLATIONS",
        _ if r["verified_result"] == "ATTENTION" || status == "UNREPAIRED" => "UNREPAIRED",
        _ if repaired && r["repair"]["exit_code"] == 0 => "REPAIRED",
        _ => "RESULT_UNKNOWN",
    }
}
fn repaired_files(b: &[u8]) -> BTreeSet<String> {
    String::from_utf8_lossy(b)
        .lines()
        .filter_map(|l| {
            let (_, file) = l.split_once("[SR] Repairing file ")?;
            let (file, _) = file.split_once(" from store")?;
            Some(file.rsplit('\\').next()?.replace(['|', '<', '>'], "_"))
        })
        .collect()
}
// A session result and the per-machine history may reference the same repair.
// Only a matching ID and an ordered verification may establish resolution.
pub(super) fn current_sfc(files: &[EvidenceFile], ids: &BTreeMap<&str, String>) -> String {
    let mut text = String::new();
    let mut seen = BTreeSet::new();
    let paths: BTreeMap<_, _> = files
        .iter()
        .map(|f| (f.name.as_str(), &f.bytes[..]))
        .collect();
    for f in files
        .iter()
        .filter(|f| f.name.starts_with("Repair_") && f.name.ends_with(".json"))
    {
        let report = json(&f.bytes);
        if report["check"] != "SFC" {
            continue;
        }
        let Some(id) = report["repair_id"]
            .as_str()
            .filter(|id| !id.is_empty() && !id.contains(['\\', '/']))
        else {
            continue;
        };
        let prefix = format!("Repair/{id}/SFC/");
        let get = |name: &str| {
            paths
                .get(format!("{prefix}{name}").as_str())
                .copied()
                .unwrap_or_default()
        };
        if get("repair-command.json").is_empty() || !seen.insert(id.to_owned()) {
            continue;
        }
        let repaired = repaired_files(get("repair-CBS.log"));
        let command = json(get("repair-command.json"));
        let end = json(get("repair-completion.json"));
        let verify = json(get("verify-command.json"));
        let finish = json(get("verify-completion.json"));
        let times = [
            &command["started_at"],
            &end["ended_at"],
            &verify["started_at"],
            &finish["ended_at"],
        ];
        let verified = times
            .iter()
            .all(|v| v.as_str().is_some_and(|t| t.len() >= 19))
            && times.windows(2).all(|w| w[0].as_str() <= w[1].as_str())
            && end["exit_code"] == 0
            && finish["exit_code"] == 0
            && verify["mode"] == "verify";
        let mut result = resolution(
            report["status"].as_str().unwrap_or(""),
            &report,
            !repaired.is_empty(),
        );
        if result == "REPAIRED_VERIFIED" && !verified {
            result = "RESULT_UNKNOWN";
        }
        let _ = writeln!(
            text,
            "- CURRENT_OPERATION · SFC {id} · {} → {result} · {} · {} … {} · {}",
            value(&report["original_status"]),
            repaired.into_iter().collect::<Vec<_>>().join(", "),
            value(times[0]),
            value(times[3]),
            link(&f.name, ids)
        );
    }
    text
}
pub(super) fn history(files: &[EvidenceFile], ids: &BTreeMap<&str, String>) -> String {
    let paths: BTreeMap<_, _> = files
        .iter()
        .map(|f| (f.name.as_str(), &f.bytes[..]))
        .collect();
    let mut seen = BTreeSet::new();
    let mut text = String::new();
    for f in files
        .iter()
        .filter(|f| f.name.starts_with("RepairHistory/") && f.name.ends_with("/operation.json"))
    {
        let Some(dir) = f.name.strip_suffix("operation.json") else {
            continue;
        };
        let id = dir
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        if !seen.insert(id) {
            continue;
        }
        let op = json(&f.bytes);
        let get = |suffix: &str| {
            paths
                .get(format!("{dir}{suffix}").as_str())
                .copied()
                .unwrap_or_default()
        };
        let result = get("result.txt");
        let failed = !get("failure.txt").is_empty();
        let mut status = crate::repair_history::recovered_status(result, failed);
        let mut report = V::Null;
        let mut proof = f.name.as_str();
        let mut repaired = BTreeSet::new();
        for (name, b) in paths.range(dir..).take_while(|(n, _)| n.starts_with(dir)) {
            let leaf = &name[dir.len()..];
            if leaf.starts_with("result-") && leaf.ends_with(".json") {
                let v = json(b);
                if v["repair_id"].as_str().is_some_and(|x| {
                    x == id || x.strip_prefix(id).is_some_and(|tail| tail.starts_with('-'))
                }) {
                    report = v;
                    proof = name;
                }
            }
            if leaf.ends_with("SFC/repair-CBS.log") {
                repaired.extend(repaired_files(b));
            }
        }
        if status != "COMPLETED_UNVERIFIED"
            && let Some((name, _)) = paths.get_key_value(format!("{dir}result.txt").as_str())
        {
            proof = name;
        }
        let mut origin = "RECOVERED_OPERATION";
        if !matches!(status, "FAILED" | "TIMEOUT" | "CANCELLED")
            && let Some(code) = report["status"].as_str()
        {
            status = if code == "TOOL_LAUNCHED" {
                "STARTED"
            } else {
                code
            };
            origin = "HISTORICAL_REPAIR";
        }
        let check = op
            .get("kind")
            .or_else(|| op.get("check"))
            .unwrap_or(&op["operation"]);
        let outcome = if check == "SFC" {
            format!(
                "{} · {}",
                resolution(status, &report, !repaired.is_empty()),
                repaired.into_iter().collect::<Vec<_>>().join(", ")
            )
        } else if status == "STARTED" {
            "Запуск утилиты, результат обслуживания неизвестен".into()
        } else if String::from_utf8_lossy(result).contains("Истекло время анализа")
        {
            "TIMEOUT · незавершённая проверка".into()
        } else {
            value(&report["repair_status"])
        };
        let _ = writeln!(
            text,
            "| {id} | {} | {} | {status} | {outcome} | {} | {} | {origin} · {} |",
            value(&op["started_at"]),
            value(check),
            value(&report["verified_result"]),
            value(&report["reboot_required"]),
            link(proof, ids)
        );
    }
    if seen.is_empty() {
        return String::new();
    }
    format!(
        "\nHISTORICAL_REPAIR · {} операций по ID. История не меняет оценку текущей сессии.\n\n| ID | Начало | Команда | Выполнение | Результат | Проверка | Перезапуск | Источник |\n|---|---|---|---|---|---|---|---|\n{text}\n",
        seen.len()
    )
}
fn driver<'a>(x: &'a V, module: &str) -> Option<&'a V> {
    if x["image_path"]
        .as_str()
        .and_then(|p| p.rsplit('\\').next())
        .is_some_and(|s| s.eq_ignore_ascii_case(module))
    {
        return Some(x);
    }
    match x {
        V::Object(o) => o.values().find_map(|v| driver(v, module)),
        V::Array(a) => a.iter().find_map(|v| driver(v, module)),
        _ => None,
    }
}
fn candidates(text: &str) -> Vec<(String, String)> {
    let re=regex::Regex::new(r"(?i)Microsoft-Windows-WER-SystemErrorReporting\s+1019\s+(\d\d)\.(\d\d)\.(\d{4})\s+(\d\d:\d\d:\d\d)[^\r\n]{0,500}?\b([a-z0-9_-]+\.sys)\b").unwrap();
    re.captures_iter(text)
        .map(|m| {
            (
                format!("{}-{}-{}T{}", &m[3], &m[2], &m[1], &m[4]),
                m[5].to_owned(),
            )
        })
        .collect()
}
fn onboard_only(data: &[u8]) -> bool {
    json(data)["modules"].as_array().is_some_and(|rows| {
        !rows.is_empty()
            && rows.iter().all(|row| {
                row["memory_type"]
                    .as_str()
                    .is_some_and(|t| t.to_ascii_uppercase().starts_with("LPDDR"))
            })
    })
}

// Correct only generated legacy guidance. Raw files, links and measured rates stay intact.
pub(super) fn ram_guidance(files: &[EvidenceFile], text: &mut String) {
    if files
        .iter()
        .any(|f| f.name == "RAM_Details.json" && onboard_only(&f.bytes))
    {
        *text=text.replace("Целевой профиль не определён: проверь SPD/XMP в BIOS или предоставь SPD-дамп. Автоматических изменений нет.","Распаянная память LPDDR. Профиль XMP неприменим.")
            .replace("; XMP не определён; стабильность", "; XMP неприменим; стабильность")
            .replace("- XmpActive · UNKNOWN", "- XmpActive · NOT_APPLICABLE");
    }
}
#[test]
fn legacy_lpddr_guidance_requires_all_memory_records() {
    let old = "Целевой профиль не определён: проверь SPD/XMP в BIOS или предоставь SPD-дамп. Автоматических изменений нет.";
    for (other, applicable) in [("LPDDR4", false), ("DDR4", true), ("UNKNOWN", true)] {
        let raw=serde_json::json!({"modules":[{"memory_type":"LPDDR4"},{"memory_type":other}],"note":old}).to_string().into_bytes();
        let files = [EvidenceFile::new("RAM_Details.json", raw.clone())];
        let mut display = format!("{old} 4267 MT/s");
        ram_guidance(&files, &mut display);
        assert_eq!(display.contains("проверь SPD/XMP"), applicable);
        assert!(display.contains("4267 MT/s"));
        assert_eq!(files[0].bytes, raw);
    }
}

pub(super) fn overview(files: &[EvidenceFile], ids: &BTreeMap<&str, String>) -> String {
    let mut text = String::new();
    let mut wer = Vec::new();
    let mut drivers = V::Null;
    let mut seen = BTreeSet::new();
    for f in files {
        if f.name.starts_with("EXPC_") && f.name.ends_with(".txt") && !f.name.contains("Native") {
            for (t, m) in candidates(&String::from_utf8_lossy(&f.bytes)) {
                wer.push((t, m, link(&f.name, ids)));
            }
        } else if f.name.starts_with("DriverAudit_") && f.name.ends_with(".json") {
            drivers = json(&f.bytes);
        }
    }
    for f in files {
        let n = &f.name;
        if n.contains('/') || !n.ends_with(".json") {
            continue;
        }
        let source = link(n, ids);
        if n.starts_with("Hardware_Sensors_") {
            let v = json(&f.bytes);
            let t = &v["hardware_support"]["series_timing"];
            if let Some(ms) = t["elapsed_ms"].as_f64() {
                let _ = writeln!(
                    text,
                    "- Датчики · {:.3} с · валидных кадров {} · пропуски {} · границы Unix ms {} … {} · {source}",
                    ms / 1000.,
                    t["valid_frames"],
                    t["gaps"],
                    t["first_valid_unix_ms"],
                    t["last_valid_unix_ms"]
                );
            }
        } else if n.starts_with("Hardware_") {
            let v = json(&f.bytes);
            for row in crate::battery_snapshot::summaries(&v, true) {
                let _ = writeln!(text, "- {row} · {source}");
            }
        } else if n == "RAM_Details.json" && onboard_only(&f.bytes) {
            let _ = writeln!(
                text,
                "- LPDDR · записи SMBIOS не подтверждают физические слоты. XMP неприменим · {source}"
            );
        } else if n.starts_with("EXPC_") && !n.contains("Native") {
            let v = json(&f.bytes);
            let a = &v["VssEvidence"];
            if !a.is_null() {
                let _ = writeln!(
                    text,
                    "- VSS · хранилище {} · writers {} ({} failed) · службы и провайдеры {} · точки восстановления оцениваются отдельно · {source}",
                    a["Storage"]["Success"],
                    value(&a["Writers"]["Status"]),
                    value(&a["Writers"]["Failed"]),
                    value(&a["Platform"]["Status"])
                );
                for row in a["Storage"]["Rows"].as_array().into_iter().flatten() {
                    let _ = writeln!(
                        text,
                        "  - {} · копий {} · выделено {} GB · занято {} GB",
                        value(&row["Volume"]),
                        value(&row["Shadows"]),
                        value(&row["AllocatedGB"]),
                        value(&row["UsedGB"])
                    );
                }
            }
        } else if n.starts_with("Event_Evidence_") {
            let v = json(&f.bytes);
            for record in v["history_coverage"].as_array().into_iter().flatten() {
                let row = record
                    .as_str()
                    .map_or_else(|| record.clone(), |s| json(s.as_bytes()));
                let _ = writeln!(
                    text,
                    "- {} / {} · запрос {} … {} · доступно с {} · записей {} · запрос успешен {} · полное покрытие {} · {source}",
                    value(&row["Log"]),
                    value(&row["Provider"]),
                    value(&row["RequestedFrom"]),
                    value(&row["RequestedTo"]),
                    value(&row["OldestAvailable"]),
                    value(&row["Returned"]),
                    value(&row["QuerySucceeded"]),
                    value(&row["Complete"])
                );
            }
        } else if n == "IntelliBSOD.json" {
            let v = json(&f.bytes);
            for i in v["incident_registry"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|i| i["kind"] == "BSOD")
            {
                let Some(id) = i["id"].as_str().filter(|s| !s.is_empty()) else {
                    continue;
                };
                if !seen.insert(id.to_owned()) {
                    continue;
                }
                let _ = writeln!(
                    text,
                    "- BSOD · {id} · {} · дампы {} · привязка {} · {source}",
                    value(&i["signature"]["bugcheck"]),
                    i["artifacts"],
                    value(&i["association"])
                );
                for ev in i["evidence"].as_array().into_iter().flatten().filter(|v| {
                    v["event_id"] == 1001
                        && v["source"]
                            .as_str()
                            .is_some_and(|s| s.ends_with("WER-SystemErrorReporting"))
                }) {
                    let when = value(&ev["time"]["raw"]);
                    let msg = value(&ev["description"]);
                    let exception = msg
                        .split_once('[')
                        .and_then(|(_, t)| t.split(',').next()?.trim().parse::<u64>().ok())
                        .filter(|_| msg.contains("0000007E") || msg.contains("1000007E"))
                        .map_or(String::new(), |x| {
                            format!(" · exception 0x{:08X}", x as u32)
                        });
                    let _ = writeln!(text, "  - WER 1001 · {when} · {msg}{exception}");
                    for (timestamp, module, proof) in &wer {
                        if !when.starts_with(timestamp) {
                            continue;
                        }
                        let _ = writeln!(
                            text,
                            "  - WER 1019 · {module} · кандидат по времени, причинность не доказана · {proof}"
                        );
                        if let Some(d) = driver(&drivers, module) {
                            let _ = writeln!(
                                text,
                                "  - A5 · {} · {} · {} · INF {} / {}",
                                value(&d["name"]),
                                value(&d["version"]),
                                value(&d["service"]),
                                value(&d["inf"]),
                                value(&d["original_inf"])
                            );
                        }
                    }
                }
            }
        }
    }
    text.push('\n');
    text
}
#[test]
fn wer_requires_provider_and_timestamp() {
    let s = "Microsoft-Windows-WER-SystemErrorReporting 1019 01.05.2025 21:15:00 Possible driver: sample.sys";
    assert_eq!(
        candidates(s),
        vec![("2025-05-01T21:15:00".into(), "sample.sys".into())]
    );
    assert!(candidates(&s.replace("Microsoft-Windows-WER", "Other")).is_empty());
}
#[test]
fn historical_outcome_requires_verification() {
    let v = serde_json::json!({"verified_result":"OK","repair":{"exit_code":0},"verification":{"exit_code":0}});
    assert_eq!(
        resolution("SUCCESS_VERIFIED", &v, true),
        "REPAIRED_VERIFIED"
    );
    assert_eq!(resolution("SUCCESS_VERIFIED", &v, false), "NO_VIOLATIONS");
    assert_eq!(resolution("CANCELLED", &v, true), "INTERRUPTED");
}
