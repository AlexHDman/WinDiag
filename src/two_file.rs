//! Physical two-member package. Consumers still see the original logical file set.
use super::{EvidenceFile, safe_archive_name};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
const SCHEMA: &str = "windiag.evidence/1";
#[path = "engineering_146.rs"]
mod engineering;
fn hash(data: &[u8]) -> Result<String, String> {
    crate::content_hash::sha256(data).map_err(|e| e.to_string())
}
fn source_id(name: &str) -> Result<String, String> {
    Ok(format!("E-{}", &hash(name.as_bytes())?[..16]))
}

#[derive(Serialize, Deserialize)]
struct Record {
    id: String,
    path: String,
    sha256: String,
    bytes: usize,
    history: bool,
    sections: BTreeSet<String>,
}
#[derive(Serialize, Deserialize)]
struct Content {
    encoding: String,
    data: String,
}
#[derive(Serialize, Deserialize)]
struct Archive {
    schema: String,
    session_id: serde_json::Value,
    operation_id: serde_json::Value,
    ai_md_sha256: String,
    manifest_id: String,
    coverage: String,
    sources: Vec<Record>,
    contents: BTreeMap<String, Content>,
}
fn encode(data: &[u8]) -> Content {
    if let Ok(s) = std::str::from_utf8(data) {
        Content {
            encoding: "utf-8".into(),
            data: s.into(),
        }
    } else {
        let mut hex = String::with_capacity(data.len() * 2);
        for b in data {
            let _ = write!(hex, "{b:02x}");
        }
        Content {
            encoding: "hex".into(),
            data: hex,
        }
    }
}
fn decode(c: Content) -> Result<Vec<u8>, String> {
    match c.encoding.as_str() {
        "utf-8" => Ok(c.data.into_bytes()),
        "hex" if c.data.is_ascii() && c.data.len().is_multiple_of(2) => (0..c.data.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&c.data[i..i + 2], 16).map_err(|e| e.to_string()))
            .collect(),
        _ => Err("Unsupported evidence encoding".into()),
    }
}
pub(super) fn pack(entries: &[EvidenceFile]) -> Result<Vec<EvidenceFile>, String> {
    let ai = entries
        .iter()
        .find(|e| e.name == "AI.md")
        .ok_or("Missing AI.md")?;
    let text = std::str::from_utf8(&ai.bytes).map_err(|e| e.to_string())?;
    let manifest: serde_json::Value = serde_json::from_slice(
        &entries
            .iter()
            .find(|e| e.name == "manifest.json")
            .ok_or("Missing manifest")?
            .bytes,
    )
    .map_err(|e| e.to_string())?;
    let mut doc = Archive {
        schema: SCHEMA.into(),
        ai_md_sha256: hash(&ai.bytes)?,
        session_id: manifest["session"]["session_id"].clone(),
        operation_id: manifest["operation_id"].clone(),
        manifest_id: source_id("manifest.json")?,
        coverage: text
            .lines()
            .find_map(|l| l.strip_prefix("| Export State | "))
            .unwrap_or("UNKNOWN")
            .trim_end_matches(" |")
            .into(),
        sources: vec![],
        contents: BTreeMap::new(),
    };
    let mut seen = BTreeMap::new();
    for f in entries.iter().filter(|e| e.name != "AI.md") {
        if !safe_archive_name(&f.name)
            || f.name == "Evidence.json"
            || f.name.rsplit_once('.').is_some_and(|(_, ext)| {
                ["dmp", "mdmp", "hdmp", "dump"]
                    .iter()
                    .any(|kind| ext.eq_ignore_ascii_case(kind))
            })
            || f.bytes.starts_with(b"MDMP") && f.bytes.get(4..6) == Some(&[0x93, 0xa7])
            || f.bytes.starts_with(b"PAGEDU64")
            || f.bytes.starts_with(b"PAGEDUMP")
        {
            return Err("Unsupported evidence path".into());
        }
        let sha = hash(&f.bytes)?;
        if let Some(prev) = seen.insert(sha.clone(), &f.bytes) {
            if prev != &f.bytes {
                return Err("Evidence hash collision".into());
            }
        } else {
            doc.contents.insert(sha.clone(), encode(&f.bytes));
        }
        let id = source_id(&f.name)?;
        let sections = text
            .split("\n## ")
            .skip(1)
            .filter(|part| part.contains(&id))
            .filter_map(|part| part.get(..2).map(str::to_owned))
            .collect();
        doc.sources.push(Record {
            id,
            path: f.name.clone(),
            sha256: sha,
            bytes: f.bytes.len(),
            history: f.name.starts_with("RepairHistory/"),
            sections,
        });
    }
    Ok(vec![
        ai.clone(),
        EvidenceFile::new(
            "Evidence.json",
            serde_json::to_vec(&doc).map_err(|e| e.to_string())?,
        ),
    ])
}
pub(super) fn unpack(files: Vec<EvidenceFile>) -> Result<Vec<EvidenceFile>, String> {
    if files.len() != 2 {
        return Err("Unexpected evidence members".into());
    }
    let mut it = files.into_iter();
    let (a, b) = (it.next().unwrap(), it.next().unwrap());
    let (ai, data) = if a.name == "AI.md" { (a, b) } else { (b, a) };
    let doc: Archive = serde_json::from_slice(&data.bytes).map_err(|e| e.to_string())?;
    if doc.schema != SCHEMA
        || doc.ai_md_sha256 != hash(&ai.bytes)?
        || doc.manifest_id != source_id("manifest.json")?
        || doc.sources.len() > 65534
    {
        return Err("Invalid evidence envelope".into());
    }
    let mut blobs = BTreeMap::new();
    for (key, encoded) in doc.contents {
        let bytes = decode(encoded)?;
        if hash(&bytes)? != key {
            return Err("Invalid evidence digest".into());
        }
        blobs.insert(key, bytes);
    }
    let mut total = 0usize;
    let mut names = BTreeSet::new();
    let mut used = BTreeSet::new();
    let mut out = Vec::new();
    for r in doc.sources {
        let data = blobs.get(&r.sha256).ok_or("Missing source")?;
        total = total.saturating_add(data.len());
        if total > 512 * 1024 * 1024
            || !safe_archive_name(&r.path)
            || matches!(
                r.path.to_ascii_lowercase().as_str(),
                "ai.md" | "evidence.json"
            )
            || !names.insert(r.path.to_lowercase())
            || r.bytes != data.len()
            || source_id(&r.path)? != r.id
        {
            return Err("Invalid or excessive source".into());
        }
        used.insert(r.sha256);
        out.push(EvidenceFile::new(r.path, data.clone()));
    }
    if !names.contains("manifest.json") || used.len() != blobs.len() {
        return Err("Evidence registry mismatch".into());
    }
    out.push(ai);
    Ok(out)
}

// Keep the findings and projections. Move full raw inventories to the hashed registry.
pub(super) fn compact(
    entries: &[EvidenceFile],
    md: &[u8],
    status: &str,
) -> Result<Vec<u8>, String> {
    let original = std::str::from_utf8(md).map_err(|e| e.to_string())?;
    let mut parts = original.split("\n## ");
    let mut out = String::from(parts.next().unwrap_or_default());
    let mut ids = BTreeMap::new();
    for f in entries {
        ids.insert(f.name.as_str(), source_id(&f.name)?);
    }
    let _ = writeln!(
        out,
        "\n\nWinDiag {} · {}\n",
        crate::APP_VERSION,
        crate::manifest::build_identity()
    );
    let overview = engineering::overview(entries, &ids);
    let history = engineering::history(entries, &ids);
    let current_sfc = engineering::current_sfc(entries, &ids);
    for part in parts {
        let Some((title, body)) = part.split_once('\n') else {
            return Err("Invalid Markdown section".into());
        };
        if title.starts_with("29.") {
            break;
        }
        let _ = writeln!(out, "\n## {title}");
        super::storage_analysis::render(entries, title.get(..2).unwrap_or_default(), &mut out);
        if title.starts_with("11.") {
            storage_index(entries, &ids, &mut out);
        }
        if title.starts_with("01.") {
            out.push_str(&overview);
        }
        if title.starts_with("26.") {
            out.push_str(&current_sfc);
        }
        if title.starts_with("26.") && !history.is_empty() {
            out.push_str(&history);
        }
        let mut raw = String::new();
        let mut table = false;
        let mut driver_rows = 0;
        let mut indexed_history = false;
        for line in body.lines().chain(std::iter::once("")) {
            if line.starts_with("### ") && title.starts_with("26.") && !history.is_empty() {
                indexed_history = line
                    .split(" · ")
                    .any(|name| name.starts_with("RepairHistory/") && ids.contains_key(name));
            }
            if indexed_history {
                continue;
            }

            if let Some(s) = line.strip_prefix("    ") {
                raw.push_str(s);
                raw.push('\n');
                continue;
            }
            if !raw.is_empty() {
                if title.starts_with("26.")
                    && !history.is_empty()
                    && (raw.contains("repair_id")
                        || raw.contains("WSD_REPAIR_CENTER ")
                        || raw.contains("WSD_REPAIR_PROGRESS "))
                {
                    out.push_str("Исходная запись → Evidence.json, §29.\n");
                } else if title.starts_with("12.") {
                    out.push_str("Потоки измерений и метаданные каналов → Evidence.json, §29.\n");
                } else if let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) {
                    project(&mut out, &value, "");
                } else if raw.trim_start().starts_with('<') {
                    out.push_str("XML → Evidence.json (§29)\n");
                } else {
                    out.push_str(&raw);
                }
                raw.clear();
            }
            if !history.is_empty() && line.starts_with("| История ремонта и обслуживания | NOT_RUN")
            {
                let _ = writeln!(out, "{}", line.replacen("NOT_RUN", "HISTORICAL_REPAIR", 1));
                continue;
            }
            if !history.is_empty()
                && (line.starts_with("| Ремонт | NOT_RUN")
                    || line.starts_with("| Выполненные работы | NOT_RUN"))
            {
                let _ = writeln!(
                    out,
                    "{}",
                    line.replacen("NOT_RUN", "CURRENT_SESSION · NOT_RUN · история в §26", 1)
                );
                continue;
            }
            if line.starts_with("### ")
                && let Some(id) = line.split(" · ").find_map(|name| ids.get(name))
            {
                let _ = writeln!(out, "{line} · [{id}](#{id})");
                continue;
            }
            if line.starts_with("| № |") {
                table = true;
            } else if !line.starts_with('|') {
                table = false;
            }
            if table && title.starts_with("13.") {
                if line.starts_with("| ") && !line.starts_with("| №") && !line.starts_with("| ---")
                {
                    driver_rows += 1;
                }
                continue;
            }
            if table && title.starts_with("12.") {
                let cols = line.split(" | ").collect::<Vec<_>>();
                if cols.len() >= 12 {
                    let _ = writeln!(
                        out,
                        "{} | {} | {} | {} | {} | {} |",
                        cols[0], cols[2], cols[5], cols[6], cols[7], cols[8]
                    );
                    continue;
                }
            }
            if table
                && title.starts_with("17.")
                && let Some((short, _)) = line.rsplit_once(" | ")
            {
                let _ = writeln!(out, "{short} |");
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        if driver_rows > 0 {
            let _ = writeln!(
                out,
                "Инвентарь устройств ({driver_rows}) → Evidence.json, §29."
            );
        }
    }
    crash_index(entries, &ids, &mut out);

    engineering::ram_guidance(entries, &mut out);
    out.push_str("\n## 29. Индекс доказательств\n\nИсходные записи, дополнительные поля таблиц и полные журналы сохранены в Evidence.json. Ключ содержимого — SHA-256.\n\n");
    for (name, id) in &ids {
        let _ = writeln!(
            out,
            "- <a id=\"{id}\">{id}</a> · {}",
            name.replace(['<', '>', '\n', '\r'], "_")
        );
    }
    let _ = writeln!(
        out,
        "\n## 30. Целостность и покрытие\n\n{status} · {} источников. Ограничения — §03. Размер и SHA-256 каждого файла — Evidence.json → sources. Содержимое — contents.\n",
        ids.len()
    );
    super::storage_analysis::render(entries, "30", &mut out);
    Ok(out.into_bytes())
}
fn crash_index(entries: &[EvidenceFile], ids: &BTreeMap<&str, String>, out: &mut String) {
    use serde_json::{Value, json};
    // Project only the named fields of the latest reports, never a debugger transcript.
    let mut summary = json!({});
    let mut refs = Vec::new();
    for name in ["WinDbg_Readiness.json", "IntelliBSOD.json"] {
        let Some(f) = entries.iter().rev().find(|f| f.name.ends_with(name)) else {
            continue;
        };
        let Some(id) = ids.get(f.name.as_str()) else {
            continue;
        };
        let Ok(v) = serde_json::from_slice::<Value>(&f.bytes) else {
            continue;
        };
        refs.push(id.as_str());
        for key in [
            "analyzer",
            "crash_readiness",
            "update_checked",
            "windbg_latest",
            "symbols",
            "coverage",
            "files",
            "confirmed_incidents",
            "counts",
            "debugger_completed",
            "files_not_processed",
            "recommendation",
        ] {
            if !v[key].is_null() {
                summary[key] = v[key].clone();
            }
        }
        if name == "IntelliBSOD.json" {
            summary["confidence"] = v["diagnosis"]["confidence"].clone();
            summary["limitations"] = v["diagnosis"]["limitations"].clone();
            summary["repeated_groups"] = v["recurrence"].as_array().map(Vec::len).into();
            summary["correlated_groups"] = v["nearby_observations"]
                .as_object()
                .map(serde_json::Map::len)
                .into();
            if let Some(rows) = v["artifact_registry"].as_array() {
                for key in ["bugcheck", "module", "symbols", "status"] {
                    let mut counts = BTreeMap::<&str, usize>::new();
                    for row in rows {
                        if let Some(value) = row["facts"][key].as_str() {
                            *counts.entry(value).or_default() += 1;
                        }
                    }
                    summary["observed"][key] = json!(counts);
                }
            }
        }
    }
    if !refs.is_empty() {
        let _ = writeln!(
            out,
            "\n### Microsoft WinDbg · Crash dump readiness · IntelliBSOD 3.0 ({})\n\n```json\n{}\n```",
            refs.join(", "),
            summary
        );
    }
}

fn storage_index(entries: &[EvidenceFile], ids: &BTreeMap<&str, String>, out: &mut String) {
    use serde_json::Value;
    let mut rows = String::new();
    for f in entries.iter().filter(|f| f.name.ends_with(".json")) {
        let Some(id) = ids.get(f.name.as_str()) else {
            continue;
        };
        if !f.name.to_ascii_lowercase().contains("benchmark")
            && !f.name.contains("Storage_Inventory")
            && !f.name.contains("SSD_")
        {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&f.bytes) else {
            continue;
        };
        let field = |v: &Value, k: &str| match &v[k] {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.replace(['\r', '\n', '|', '<', '>'], " "),
            _ => "—".into(),
        };
        if !entries.iter().any(|f| f.name == "StorageAnalysis.json")
            && let Some(ds) = v.pointer("/inventory/disks").and_then(Value::as_array)
        {
            for d in ds {
                let _ = writeln!(
                    rows,
                    "- #{}, {} · {} · {} B · {} → {}",
                    field(d, "index"),
                    field(d, "model"),
                    field(d, "bus"),
                    field(d, "capacity_bytes"),
                    field(d, "health_state"),
                    id
                );
            }
        }
        match v["schema"].as_str() {
            Some("winstatediag.ssd_benchmark/1") => {
                let _ = writeln!(
                    rows,
                    "- #{} · {} · {} · sequential MB/s R {} W {} · {} s · {} passes · {} · °C {} → {} · {}",
                    field(&v, "physical_disk_index"),
                    field(&v, "model"),
                    field(&v, "run_role"),
                    field(&v, "read_mb_s"),
                    field(&v, "write_mb_s"),
                    field(&v, "duration_s"),
                    field(&v, "pass_count"),
                    field(&v, "stability"),
                    field(&v, "temperature_before_c"),
                    field(&v, "temperature_after_c"),
                    id
                );
            }
            Some("windiag.benchmark_attempt/1") => {
                let _ = writeln!(
                    rows,
                    "- #{} · {} · {} → {}",
                    field(&v, "physical_disk_index"),
                    field(&v, "status"),
                    field(&v, "reason"),
                    id
                );
            }
            _ => {}
        }
    }
    if !rows.is_empty() {
        let _ = writeln!(
            out,
            "\n### Накопители · краткие тесты / Storage · short tests\n\n{rows}"
        );
    }
}

fn project(out: &mut String, v: &serde_json::Value, key: &str) {
    match v {
        serde_json::Value::Object(m) => {
            for (name, v) in m {
                project(out, v, name)
            }
        }
        serde_json::Value::Array(a) => {
            if matches!(
                key,
                "events"
                    | "devices"
                    | "services"
                    | "samples"
                    | "sensors"
                    | "bindings_and_filters"
                    | "channels"
                    | "hardware_ids"
                    | "compatible_ids"
                    | "references"
                    | "raw_evidence"
                    | "readings"
                    | "history"
                    | "evidence"
                    | "processes"
            ) {
                let _ = writeln!(out, "- {key} · {} → §29", a.len());
            } else {
                for item in a {
                    project(out, item, key);
                }
            }
        }
        serde_json::Value::Null => {}
        _ => {
            let s = v
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string());
            if !s.is_empty() {
                let _ = writeln!(out, "- {key} · {s}");
            }
        }
    }
}

pub(super) fn anonymous(entries: &[EvidenceFile]) -> Result<Vec<EvidenceFile>, String> {
    let mut events = 0;
    let mut sensors = 0;
    let mut repairs = 0;
    for f in entries {
        if f.name.starts_with("RepairHistory/") {
            repairs += 1;
        }
        if f.name.starts_with("Event_Evidence_") && f.name.ends_with(".json") {
            let v: serde_json::Value =
                serde_json::from_slice(&f.bytes).map_err(|_| "Invalid events")?;
            events += v
                .pointer("/raw_evidence/events")
                .and_then(|v| v.as_array())
                .ok_or("Unknown event schema")?
                .len();
        }
        if f.name.starts_with("Hardware_Sensors") && f.name.ends_with(".json") {
            let v: serde_json::Value =
                serde_json::from_slice(&f.bytes).map_err(|_| "Invalid sensors")?;
            sensors += v["sensors"].as_array().map_or(0, Vec::len);
        }
    }
    let meta = serde_json::json!({"session":{"session_id":"SESSION-1"},"operation_id":"SUMMARY-1","privacy":"AGGREGATES_ONLY","redaction":"No original paths, payloads, identifiers or raw hashes retained","events":events,"sensor_rows":sensors,"repair_history_paths":repairs});
    let mut result = vec![EvidenceFile::new(
        "manifest.json",
        serde_json::to_vec(&meta).map_err(|e| e.to_string())?,
    )];
    let md = format!(
        "# WinDiag · Обезличенная сводка / Aggregate counts\n## 00. SESSION-1\n| Export State | PARTIAL |\n\nИсходники и идентификаторы исключены. Raw data omitted.\n\n- Events · {events}\n- Sensor rows · {sensors}\n- Repair paths · {repairs}\n"
    );
    let text = compact(&result, md.as_bytes(), "PARTIAL")?;
    result.push(EvidenceFile::new("AI.md", text));
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filtered_pair_excludes_secrets_names_and_binary() {
        let marker = "WD_SENSITIVE_TEST_001";
        let inputs = vec![
            EvidenceFile::new(
                format!("RepairHistory/{marker}.bin"),
                [&[255u8][..], marker.as_bytes()].concat(),
            ),
            EvidenceFile::new(
                "Event_Evidence_test.json",
                format!(r#"{{"raw_evidence":{{"events":[{{"token":"{marker}"}}]}}}}"#).into_bytes(),
            ),
        ];
        let export = anonymous(&inputs).unwrap();
        let pair = pack(&export).unwrap();
        for f in &pair {
            let text = String::from_utf8_lossy(&f.bytes);
            assert!(!text.contains(marker));
            assert!(!text.contains("57445f53454e534954495645"));
            assert!(!text.contains(&hash(&inputs[0].bytes).unwrap()));
        }
        let restored = unpack(pair).unwrap();
        assert_eq!(restored, export);
        assert!(String::from_utf8_lossy(&restored[1].bytes).contains("Events · 1"));
    }
    #[test]
    fn paired_export_rejects_tampering_and_recovers_non_text() {
        let mut e = vec![
            EvidenceFile::new(
                "manifest.json",
                br#"{"session":{"session_id":"s"}}"#.to_vec(),
            ),
            EvidenceFile::new("а.txt", vec![255, 1]),
            EvidenceFile::new("b.txt", vec![255, 1]),
        ];
        let text = compact(
            &e,
            b"# report\n## 00. Metadata\n| Export State | PARTIAL |\n## 29. Raw\nsecret",
            "PARTIAL",
        )
        .unwrap();
        assert!(!String::from_utf8_lossy(&text).contains("secret"));
        e.push(EvidenceFile::new("AI.md", text));
        for (path, payload) in [
            ("core.MDMP", "abc"),
            ("core.hdmp", "abc"),
            ("core.dmp", "abc"),
            ("unmarked.bin", "PAGEDU64..."),
        ] {
            let mut unsafe_files = e.clone();
            unsafe_files.push(EvidenceFile::new(path, payload.as_bytes().to_vec()));
            assert!(pack(&unsafe_files).is_err());
        }
        let mut pair = pack(&e).unwrap();
        assert_eq!(unpack(pair.clone()).unwrap(), e);
        let doc: Archive = serde_json::from_slice(&pair[1].bytes).unwrap();
        assert_eq!(doc.contents.len(), 2);
        pair[0].bytes.push(1);
        assert!(unpack(pair).is_err());
        let mut pair = pack(&e).unwrap();
        let mut doc: Archive = serde_json::from_slice(&pair[1].bytes).unwrap();
        doc.sources[1].path = "../dir".into();
        pair[1].bytes = serde_json::to_vec(&doc).unwrap();
        assert!(unpack(pair).is_err());
    }
}
