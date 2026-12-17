//! Derived session index. Keep originals intact: join only in the current session, never by capacity alone.
use super::EvidenceFile;
use serde_json::{Value as V, json};
use std::fmt::Write;
fn rows(v: &V) -> &[V] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn text(v: &V) -> &str {
    v.as_str().unwrap_or("")
}
fn value(v: &V) -> String {
    match v {
        V::String(s) => s.replace(['\r', '\n', '|', '<', '>'], " "),
        V::Number(n) => n.to_string(),
        _ => "—".into(),
    }
}
fn model(v: &V) -> String {
    text(v)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_uppercase()
}
fn number(v: &V) -> Option<u64> {
    v.as_u64().or_else(|| text(v).parse().ok())
}
fn same(d: &V, x: &V, inventory: &[V]) -> bool {
    let id = &d["identity_sha256"];
    if !id.is_null() && !x["identity_sha256"].is_null() && id != &x["identity_sha256"] {
        return false;
    }
    let (index, product, bus) = if x["disk"]["index"].is_number() {
        (&x["disk"]["index"], &x["disk"]["model"], &x["disk"]["bus"])
    } else {
        (
            &x["physical_disk_index"],
            &x["model"],
            if x["bus_type"].is_string() {
                &x["bus_type"]
            } else {
                &x["bus"]
            },
        )
    };
    let name = model(product);
    number(index).is_some()
        && number(index) == number(&d["index"])
        && !name.is_empty()
        && name == model(&d["model"])
        && (bus.is_null() || model(bus) == model(&d["bus"]))
        && (id.is_string() && id == &x["identity_sha256"]
            || inventory
                .iter()
                .filter(|q| model(&q["model"]) == name)
                .count()
                == 1)
}
fn classify(h: &V) -> u8 {
    if [
        "pending_sectors",
        "offline_uncorrectable",
        "reported_uncorrectable",
        "critical_warning",
        "media_and_data_integrity_errors",
    ]
    .iter()
    .any(|k| number(&h[*k]).is_some_and(|n| n > 0))
        || h["critical"] == true
        || matches!(text(&h["health"]), "FAIL" | "BAD" | "CRITICAL")
    {
        4
    } else if number(&h["reallocated_sectors"]).is_some_and(|n| n > 0)
        || number(&h["percentage_used"]).is_some_and(|n| n >= 100)
        || h["temperature_c"].as_f64().is_some_and(|n| n >= 70.)
    {
        3
    } else if number(&h["power_on_hours"])
        .or_else(|| number(&h["hours"]))
        .is_some_and(|n| n >= 50000)
        || number(&h["udma_crc_errors"]).is_some_and(|n| n > 0)
    {
        2
    } else if h["state"] == "OK" || h["status"] == "OK" || h["health"] == "OK" {
        1
    } else {
        0
    }
}
fn advice(r: u8) -> &'static str {
    match r {
        4 => "Сначала сохранить данные. Исключить нагрузку, проверить критические признаки.",
        3 => "Проверить резервную копию и причины расхождений. Отложить нагрузку.",
        2 => "Проверить резервную копию и динамику SMART. Возраст сам по себе не доказывает отказ.",
        1 => "Наблюдение по доступным показателям.",
        _ => "Недостаточно данных. Проверить SMART и идентификацию.",
    }
}
pub(super) fn build(
    files: &[EvidenceFile],
    session: &str,
    op: Option<&str>,
    at: &str,
) -> Option<EvidenceFile> {
    let mut src = Vec::new();
    let mut refs = Vec::new();
    for f in files {
        let lower = f.name.to_ascii_lowercase();
        if lower.contains("storagehistory")
            || lower.contains("storage_correlation")
            || lower.contains("disk_event")
            || lower.contains("ssd_benchmark_history")
        {
            refs.push(&f.name)
        }
        if !lower.ends_with(".json")
            || ![
                "storage_inventory",
                "storageobservation",
                "ata_smart",
                "nvme_health",
                "hardware_",
                "ssd_benchmark",
            ]
            .iter()
            .any(|p| lower.starts_with(p))
        {
            continue;
        }
        if let Ok(v) = serde_json::from_slice::<V>(&f.bytes) {
            src.push((&f.name, v))
        }
    }
    let (_, inv) = src
        .iter()
        .filter(|(_, v)| v["inventory"]["disks"].is_array())
        .max_by_key(|(_, v)| text(&v["inventory"]["captured_at"]))?;
    let inv = &inv["inventory"];
    let disks = rows(&inv["disks"]);
    let mut out = vec![];
    let mut all = vec![];
    for (name, x) in &src {
        if x["schema"] == "winstatediag.ssd_benchmark/1"
            || x["format"] == "winstatediag.nvme_health/1"
            || x["format"] == "windiag.storage_observation/1"
        {
            all.push((*name, x, &x["captured_at"]))
        }
        for a in rows(&x["disks"]) {
            if a["ata_smart"].is_object() {
                all.push((*name, a, &x["captured_at"]))
            }
        }
    }
    let mut unmatched = vec![];
    for (name, x, when) in &all {
        if disks.iter().filter(|d| same(d, x, disks)).count() != 1 {
            unmatched.push(json!({"source":name,"at":when,"reason":"NO_UNIQUE_MATCH"}))
        }
    }
    for d in disks {
        let mut record = d.clone();
        let mut warnings = vec![];
        let mut measurements = vec![];
        let mut performance = vec![];
        let mut evidence = vec![];
        let mut risk = 0u8;
        let mut media = model(&d["media"]);
        let mut health = d["health_state"].clone();
        for (name, file) in &src {
            let hw = rows(&file["Storage"]["Disks"]);
            let found = hw
                .iter()
                .filter(|r| {
                    !model(&r["Model"]).is_empty()
                        && model(&r["Model"]) == model(&d["model"])
                        && r["CapacityBytes"].is_number()
                        && r["CapacityBytes"] == d["capacity_bytes"]
                        && model(&r["BusType"]) == model(&d["bus"])
                })
                .collect::<Vec<_>>();
            if let [r] = found.as_slice()
                && disks
                    .iter()
                    .filter(|x| model(&x["model"]) == model(&d["model"]))
                    .count()
                    == 1
            {
                evidence.push(*name);
                let known = model(&r["MediaType"]);
                if matches!(known.as_str(), "HDD" | "SSD") {
                    if matches!(media.as_str(), "" | "UNKNOWN") {
                        media = known
                    } else if media != known {
                        warnings.push("MEDIA_CONFLICT");
                        media = "UNKNOWN".into()
                    }
                }
                if matches!(model(&health).as_str(), "" | "UNKNOWN") {
                    health = r["HealthStatus"].clone()
                }
                if text(&record["firmware"]).is_empty() {
                    record["firmware"] = r["Firmware"].clone()
                }
            } else if !found.is_empty() {
                warnings.push("AMBIGUOUS_HARDWARE")
            }
        }
        if media == "UNKNOWN" && model(&d["bus"]) == "NVME" {
            media = "SSD".into()
        }
        for (name, x, when) in &all {
            if !same(d, x, disks) || disks.iter().filter(|q| same(q, x, disks)).count() != 1 {
                continue;
            }
            if x["schema"] == "winstatediag.ssd_benchmark/1" {
                performance.push(json!({"source":name,"at":when,"read_mb_s":x["read_mb_s"],"write_mb_s":x["write_mb_s"],"scope":"SESSION","passes":x["pass_count"],"duration_s":x["duration_s"]}));
                continue;
            }
            let (kind, h) = if x["native"].is_object() {
                ("WinDiag", &x["native"])
            } else if x["ata_smart"].is_object() {
                ("ATA", &x["ata_smart"])
            } else {
                ("NVMe", &x["smart_health_log"])
            };
            let mut severity = classify(h).max(number(&x["severity"]).unwrap_or(0).min(4) as u8);
            if x["health_status"] == "CRITICAL" {
                severity = 4
            }
            risk = risk.max(severity);
            let t = if h["temperature_c"].is_number() {
                &h["temperature_c"]
            } else {
                &x["temperature"]["celsius"]
            };
            let hours = number(&h["power_on_hours"]).or_else(|| number(&h["hours"]));
            if t.is_null() {
                warnings.push("TEMPERATURE_UNAVAILABLE")
            }
            if rows(&h["attributes"])
                .iter()
                .chain(rows(&h["ata_attributes"]))
                .any(|a| a["threshold"].is_null())
            {
                warnings.push("INCOMPLETE_THRESHOLDS")
            }
            for r in rows(&x["external"]) {
                if r["status"] != "MATCH_MODEL_SERIAL" {
                    warnings.push("EXTERNAL_LIMITED")
                }
            }
            let attributes = rows(&h["attributes"])
                .iter()
                .chain(rows(&h["ata_attributes"]))
                .collect::<Vec<_>>();
            let attr = |id: u64| {
                attributes
                    .iter()
                    .copied()
                    .find(|a| number(&a["id"]) == Some(id))
            };
            let samsung = crate::ata_smart::evo250(text(&d["model"]));
            let bytes = crate::ata_smart::host_writes(
                text(&d["model"]),
                attr(241).and_then(|a| number(&a["raw"])),
            )
            .or_else(|| number(&h["written_bytes"]));
            let wear = attr(177)
                .filter(|_| samsung)
                .map(|a| json!({"id":177,"normalized":a["current"],"raw":a["raw"]}));
            let crc =
                number(&h["udma_crc_errors"]).or_else(|| number(&h["errors"]["INTERFACE_CRC"]));
            let delta = number(&x["deltas"]["INTERFACE_CRC"]);
            measurements.push(json!({"source":name,"at":when,"method":kind,"temperature_c":t,"hours":hours,"cycles":h["power_cycles"],"status":if !h["state"].is_null(){&h["state"]}else{&h["status"]},"severity":severity,"external":x["external"],"counter_deltas":x["deltas"],"comparison":x["comparison"],"comparison_inputs":x["comparison_inputs"],"previous_at":x["previous_at"],"metrics":{"reallocated":h["reallocated_sectors"],"pending":h["pending_sectors"],"uncorrectable":h["offline_uncorrectable"],"crc":crc,"crc_trend":crc.map(|n|crate::ata_smart::crc_message(n,delta,true)),"critical_warning":h["critical_warning"],"used_percent":number(&h["percentage_used"]).or_else(||number(&h["used_percent"])),"unsafe_shutdowns":h["unsafe_shutdowns"],"read_bytes":h["read_bytes"],"written_bytes":bytes,"wear_indicator":wear,"warranty_tbw":samsung.then_some(150),"warranty_written_percent":bytes.filter(|_|samsung).map(|n|n as f64 /1.5e12),"errors":h["errors"]}}));
        }
        measurements.sort_by(|a, b| text(&a["at"]).cmp(text(&b["at"])));
        if measurements.is_empty() {
            warnings.push("NO_VERIFIED_SMART")
        }
        if media == "UNKNOWN" {
            warnings.push("MEDIA_UNAVAILABLE")
        }
        let strong = d["identity_sha256"].is_string();
        if !strong {
            warnings.push("SESSION_ONLY_NO_DURABLE_ID")
        }
        warnings.sort_unstable();
        warnings.dedup();
        record["media"] = json!(media);
        record["health_state"] = health;
        let volumes = rows(&inv["volumes"])
            .iter()
            .filter(|v| {
                v["disk_index"].is_number()
                    && v["disk_index"] == d["index"]
                    && matches!(
                        text(&v["mapping"]),
                        "PARTITION_GUID" | "NATIVE_SINGLE_EXTENT"
                    )
            })
            .collect::<Vec<_>>();
        out.push(json!({"identity":record,"identity_confidence":if strong{"DEVICE_KEY"}else{"SESSION_ONLY"},"volumes":volumes,"hardware_sources":evidence,"observations":measurements,"performance":performance,"highest_observed_severity":risk,"recommendation":advice(risk),"limitations":warnings}));
    }
    let unmapped = rows(&inv["volumes"])
        .iter()
        .filter(|v| {
            !v["disk_index"].is_number()
                || !matches!(
                    text(&v["mapping"]),
                    "PARTITION_GUID" | "NATIVE_SINGLE_EXTENT"
                )
        })
        .collect::<Vec<_>>();
    let report = json!({"schema":"expc.windiag.storage-analysis/1","version":crate::APP_VERSION,"session_id":session,"operation_id":op,"captured_at":at,"inventory_at":inv["captured_at"],"disks":out,"unverified_volumes":unmapped,"unmatched":unmatched,"history_and_events":refs,"units":{"capacity_bytes":"B","temperature_c":"°C","hours":"h","read_mb_s":"MB/s","write_mb_s":"MB/s"}});
    Some(EvidenceFile::new(
        "StorageAnalysis.json",
        serde_json::to_vec(&report).ok()?,
    ))
}
pub(super) fn render(files: &[EvidenceFile], section: &str, out: &mut String) {
    if !matches!(section, "08" | "10" | "12" | "28" | "30") {
        return;
    }
    if matches!(section, "08" | "12") {
        for f in files
            .iter()
            .filter(|f| f.name.starts_with("Hardware_") && f.name.ends_with(".json"))
        {
            let Ok(v) = serde_json::from_slice::<V>(&f.bytes) else {
                continue;
            };
            if section == "08" && v["Ram"]["TotalBytes"].is_number() {
                let _ = writeln!(
                    out,
                    "RAM · {} B · модулей {}. Наличие SPD и истории диагностики оценивается отдельно.",
                    value(&v["Ram"]["TotalBytes"]),
                    rows(&v["Ram"]["Modules"]).len()
                );
            }
            if section == "12" && !rows(&v["sensors"]).is_empty() {
                let s = rows(&v["sensors"]);
                let n = s
                    .iter()
                    .filter(|r| r.to_string().to_lowercase().contains("temperature"))
                    .count();
                let _ = writeln!(
                    out,
                    "Датчики · {} записей, температура · {n}. Покрытие мощности оценивается отдельно.",
                    s.len()
                );
            }
        }
        return;
    }
    let Some(v) = files
        .iter()
        .find(|f| f.name == "StorageAnalysis.json")
        .and_then(|f| serde_json::from_slice::<V>(&f.bytes).ok())
    else {
        return;
    };
    if section == "30" {
        let _ = writeln!(
            out,
            "StorageAnalysis.json · дисков {} · без однозначного соответствия {} · непроверенные тома {}.",
            rows(&v["disks"]).len(),
            rows(&v["unmatched"]).len(),
            rows(&v["unverified_volumes"]).len()
        );
        return;
    }
    for drive in rows(&v["disks"]) {
        let id = &drive["identity"];
        let name = format!("#{} · {}", value(&id["index"]), value(&id["model"]));
        if section == "28" {
            if number(&drive["highest_observed_severity"]).unwrap_or(0) != 1 {
                let _ = writeln!(out, "- {name} — {}", value(&drive["recommendation"]));
            }
            continue;
        }
        let vols = rows(&drive["volumes"])
            .iter()
            .filter(|v| !text(&v["letter"]).trim().is_empty())
            .map(|v| value(&v["letter"]))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            out,
            "\n### {name} · {} / {} · {} B\nWindows · {} · {} · тома {} · StorageAnalysis.json",
            value(&id["media"]),
            value(&id["bus"]),
            value(&id["capacity_bytes"]),
            value(&id["health_state"]),
            value(&drive["identity_confidence"]),
            if vols.is_empty() { "—" } else { &vols }
        );
        for (i, v) in rows(&drive["volumes"])
            .iter()
            .enumerate()
            .filter(|(_, v)| text(&v["letter"]).trim().is_empty())
        {
            let _ = writeln!(
                out,
                "- Том без буквы · запись {} · {} · {}",
                i + 1,
                value(&v["filesystem"]),
                value(&v["mapping"])
            );
        }
        for x in rows(&drive["observations"]) {
            let m = &x["metrics"];
            if let Some(n) = number(&m["written_bytes"]) {
                let _ = writeln!(out, "- Записано {:.2} TB ({n} B)", n as f64 / 1e12);
                if let Some(p) = m["warranty_written_percent"].as_f64() {
                    let _ = writeln!(
                        out,
                        "  - {p:.2}% от 150 TBW по гарантии. Остаток ресурса из этого не определяется."
                    );
                }
            }
            if m["wear_indicator"].is_object() {
                let a = &m["wear_indicator"];
                let _ = writeln!(
                    out,
                    "- SMART 177 · нормализовано {} · RAW {}",
                    a["normalized"], a["raw"]
                );
            }
            if let Some(s) = m["crc_trend"].as_str() {
                let _ = writeln!(out, "- {s}");
            }
            let _ = writeln!(
                out,
                "- {} · {} · {} °C · {} ч · {} · {}",
                value(&x["at"]),
                value(&x["method"]),
                value(&x["temperature_c"]),
                value(&x["hours"]),
                value(&x["status"]),
                value(&x["source"])
            );
            for r in rows(&x["external"]) {
                let _ = writeln!(
                    out,
                    "  - {} · {} · {} · {}",
                    value(&r["source"]),
                    value(&r["mode"]),
                    value(&r["status"]),
                    r["metrics"]
                );
            }
            if !x["comparison"].is_null() {
                let _ = writeln!(out, "  - Сверка · {}", x["comparison"]);
            }
        }
        let _ = writeln!(
            out,
            "{} · {}",
            value(&drive["recommendation"]),
            drive["limitations"]
        );
    }
    for vol in rows(&v["unverified_volumes"]) {
        let _ = writeln!(
            out,
            "- {}: связь с диском не подтверждена ({})",
            value(&vol["letter"]),
            value(&vol["mapping"])
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file(name: &str, v: V) -> EvidenceFile {
        EvidenceFile::new(name, serde_json::to_vec(&v).unwrap())
    }
    #[test]
    fn storage149_dual_hdd_field_values_reconstruction() {
        let a = "WDC WD10JPVT-55A1YT0";
        let b = "WDC WD10SPZX-24Z10";
        let c = "Samsung SSD 980 PRO 500GB";
        let mut f = vec![
            file(
                "Storage_Inventory.json",
                json!({"inventory":{"captured_at":"2026-12-16","disks":[{"index":0,"model":a,"bus":"SATA","capacity_bytes":1000204886016u64,"media":"Unknown","health_state":"Unknown"},{"index":1,"model":b,"bus":"SATA","capacity_bytes":1000204886016u64,"media":"Unknown"},{"index":2,"model":c,"bus":"NVMe","media":"SSD","capacity_bytes":500107862016u64}],"volumes":[{"disk_index":null,"letter":"D","mapping":"PARTITION_UNVERIFIED"},{"disk_index":2,"letter":"C","mapping":"NATIVE_SINGLE_EXTENT"}]}}),
            ),
            file(
                "Hardware_qa.json",
                json!({"Storage":{"Disks":[{"Model":b,"BusType":"SATA","CapacityBytes":1000204886016u64,"HealthStatus":"Healthy","MediaType":"HDD"},{"Model":a,"BusType":"SATA","CapacityBytes":1000204886016u64,"HealthStatus":"Healthy","MediaType":"HDD"}]},"Ram":{"TotalBytes":34359738368u64}}),
            ),
            file(
                "Ata_Smart_qa.json",
                json!({"captured_at":"2026-12-16","disks":[{"physical_disk_index":0,"model":a,"bus":"SATA","ata_smart":{"state":"OK","power_on_hours":54081,"temperature_c":29,"power_cycles":4256,"pending_sectors":0}},{"physical_disk_index":1,"model":b,"bus":"SATA","ata_smart":{"state":"OK","power_on_hours":28841,"temperature_c":30,"power_cycles":908}}]}),
            ),
            file(
                "SSD_Benchmark_pre.json",
                json!({"schema":"winstatediag.ssd_benchmark/1","physical_disk_index":2,"model":c,"read_mb_s":6503.162,"write_mb_s":4587.769,"pass_count":4,"duration_s":1.298}),
            ),
            file(
                "Hardware_Sensors_qa.json",
                json!({"sensors":[{"type":"Temperature","name":"Core Max","value":65}]}),
            ),
        ];
        f.push(file("StorageObservation_qa.json",json!({"format":"windiag.storage_observation/1","disk":{"index":2,"model":c,"bus":"NVMe"},"native":{"used_percent":6,"read_bytes":12345}})));
        let index = build(&f, "fixture", None, "now").unwrap();
        let v: V = serde_json::from_slice(&index.bytes).unwrap();
        let ds = &v["disks"];
        assert_eq!(ds[0]["identity"]["media"], "HDD");
        assert_eq!(ds[1]["identity"]["health_state"], "Healthy");
        assert_eq!(ds[0]["highest_observed_severity"], 2);
        assert_eq!(ds[1]["observations"][0]["hours"], 28841);
        assert_eq!(ds[2]["performance"][0]["read_mb_s"], 6503.162);
        assert_eq!(ds[2]["observations"][0]["metrics"]["used_percent"], 6);
        assert_eq!(ds[2]["observations"][0]["metrics"]["read_bytes"], 12345);
        assert_eq!(v["unverified_volumes"][0]["letter"], "D");
        assert!(rows(&ds[0]["volumes"]).is_empty());
        assert_eq!(ds[2]["volumes"][0]["letter"], "C");
        f.push(index);
        let mut md = String::new();
        for s in ["08", "10", "12", "28", "30"] {
            render(&f, s, &mut md)
        }
        for required in [
            "54081",
            "28841",
            "резервную копию",
            "34359738368",
            "температура",
            "D:",
        ] {
            assert!(md.contains(required), "{required}")
        }
    }
    #[test]
    fn storage149_duplicates_and_index_reuse_do_not_transfer_health() {
        let d = json!({"model":"SAME","index":0,"identity_sha256":"new"});
        let a = json!({"model":"SAME","physical_disk_index":0});
        assert!(!same(&d, &a, &[d.clone(), d.clone()]));
        assert!(!same(
            &d,
            &json!({"model":"SAME","physical_disk_index":0,"identity_sha256":"old"}),
            std::slice::from_ref(&d)
        ));
    }
}

#[cfg(test)]
#[test]
#[ignore = "Private 1.49 archive with EVO 250GB supplied through WSD_MD_PRIVATE_REPLAY"]
fn storage150_field_index() {
    let path = std::path::PathBuf::from(std::env::var_os("WSD_MD_PRIVATE_REPLAY").unwrap());
    let input = super::read_zip(&path).unwrap();
    let index = build(&input, "replay", None, "replay").unwrap();
    let v: V = serde_json::from_slice(&index.bytes).unwrap();
    let drive = rows(&v["disks"])
        .iter()
        .find(|d| crate::ata_smart::evo250(text(&d["identity"]["model"])))
        .unwrap();
    let o = &drive["observations"][0];
    assert_eq!(o["temperature_c"], 33);
    assert_eq!(o["metrics"]["written_bytes"], 18338893428u64 * 512);
    assert_eq!(o["metrics"]["wear_indicator"]["normalized"], 97);
    assert_eq!(o["metrics"]["crc"], 3);
    let mut md = String::new();
    render(&[index], "10", &mut md);
    assert!(!md.contains("тома ,"));
    assert!(md.contains("9.39 TB") && md.contains("6.26%") && md.contains("CRC 3"));
    println!(
        "matched {} disks, SMART 177/199/241, temperature and volumes verified",
        rows(&v["disks"]).len()
    );
}
