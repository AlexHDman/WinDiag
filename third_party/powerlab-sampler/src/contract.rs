//! Public telemetry contract v1; the legacy worker IPC stays private.
use powerlab_core::{ipc::Metric, json::Json};
use std::path::PathBuf;
pub const SOURCES: [&str; 6] = [
    "pdh",
    "nvml",
    "battery",
    "facts",
    "battery-detail",
    "storage",
];
pub fn obj(fields: impl IntoIterator<Item = (&'static str, Json)>) -> Json {
    Json::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
}
pub fn get<'a>(v: &'a Json, k: &str) -> Option<&'a Json> {
    v.as_object()?.iter().find(|(n, _)| n == k).map(|(_, v)| v)
}
pub fn text(v: &str) -> Json {
    Json::str(v)
}
pub fn num(v: u64) -> Json {
    Json::int(v as i64)
}
#[derive(Debug)]
pub struct Request {
    pub count: u32,
    pub interval: u64,
    pub timeout: u64,
    pub providers: Vec<String>,
    pub cancel: Option<PathBuf>,
    pub faults: Vec<(String, String)>,
}
impl Request {
    pub fn parse(s: &str) -> Result<Self, String> {
        if s.len() > 65536 {
            return Err("request exceeds 64 KiB".into());
        }
        let v = Json::parse(s).map_err(|e| e.to_string())?;
        let fields = v.as_object().ok_or("request must be an object")?;
        for (k, _) in fields {
            if ![
                "schema_version",
                "samples",
                "interval_ms",
                "timeout_ms",
                "providers",
                "cancel_file",
                "validation",
                "faults",
            ]
            .contains(&k.as_str())
            {
                return Err(format!("unknown request field {k}"));
            }
        }
        if get(&v, "schema_version").and_then(Json::as_int) != Some(1) {
            return Err("unsupported schema_version".into());
        }
        let count = get(&v, "samples")
            .and_then(Json::as_int)
            .ok_or("samples required")?;
        let interval = get(&v, "interval_ms")
            .and_then(Json::as_int)
            .ok_or("interval_ms required")?;
        if !(1..=100000).contains(&count) || !(100..=60000).contains(&interval) {
            return Err("samples/interval outside safety limits".into());
        }
        let timeout = get(&v, "timeout_ms")
            .and_then(Json::as_int)
            .unwrap_or(count * interval + 60000);
        if !(500..=86400000).contains(&timeout) {
            return Err("timeout_ms outside safety limits".into());
        }
        let providers = match get(&v, "providers") {
            None => SOURCES.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            Some(a) => a
                .as_array()
                .ok_or("providers must be array")?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .ok_or("provider must be string")
                })
                .collect::<Result<Vec<_>, _>>()?,
        };
        if providers.is_empty() || providers.len() > 6 {
            return Err("1..6 providers required".into());
        }
        let mut unique = std::collections::BTreeSet::new();
        for p in &providers {
            if !SOURCES.contains(&p.as_str()) || !unique.insert(p) {
                return Err("unknown or duplicate provider".into());
            }
        }
        let cancel = match get(&v, "cancel_file") {
            None => None,
            Some(v) => {
                let path = PathBuf::from(v.as_str().ok_or("cancel_file must be string")?);
                if !path.is_absolute() {
                    return Err("cancel_file must be absolute".into());
                }
                Some(path)
            }
        };
        let faults = match get(&v, "faults") {
            None => vec![],
            Some(v) => v
                .as_object()
                .ok_or("faults must be an object")?
                .iter()
                .map(|(k, v)| {
                    Ok((
                        k.clone(),
                        v.as_str().ok_or("fault must be string")?.to_string(),
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?,
        };
        if !faults.is_empty() && get(&v, "validation") != Some(&Json::Bool(true)) {
            return Err("fault injection requires validation=true".into());
        }
        for (p, f) in &faults {
            if !providers.contains(p)
                || ![
                    "stall",
                    "never-hello",
                    "emi-registration",
                    "emi-absent",
                    "no-cpu",
                    "crash",
                    "malformed",
                ]
                .contains(&f.as_str())
            {
                return Err("unknown fault/source".into());
            }
        }
        Ok(Self {
            count: count as u32,
            interval: interval as u64,
            timeout: timeout as u64,
            providers,
            cancel,
            faults,
        })
    }
}
pub fn measurement(m: &Metric, observation: u64) -> Json {
    let state = if m.is_consistent() {
        m.state.as_str()
    } else {
        "ERROR"
    };
    let reason = if m.is_consistent() {
        m.reason.clone()
    } else {
        Some("inconsistent provider metric rejected".into())
    };
    let value = if m.is_consistent() { m.value } else { None };
    let raw = m.raw_value.map(Json::Float).unwrap_or(Json::Null);
    obj([
        ("sensor_id", text(m.sensor.as_deref().unwrap_or(&m.id))),
        ("metric_id", text(&m.id)),
        (
            "hardware_id",
            m.hardware.as_deref().map(text).unwrap_or(Json::Null),
        ),
        ("unit", text(&m.unit)),
        ("source", text(&m.source)),
        ("source_timestamp_ms", num(m.timestamp_ms)),
        ("observation_timestamp_ms", num(observation)),
        ("raw_value", raw),
        (
            "raw_unit",
            m.raw_unit.as_deref().map(text).unwrap_or(Json::Null),
        ),
        (
            "normalized_value",
            value.map(Json::Float).unwrap_or(Json::Null),
        ),
        ("availability", text(state)),
        ("confidence", text(m.confidence.as_str())),
        ("kind", text(m.kind.as_str())),
        ("reason", reason.as_deref().map(text).unwrap_or(Json::Null)),
        (
            "raw_evidence",
            Json::Array(m.notes.iter().map(|s| text(s)).collect()),
        ),
    ])
}
pub fn missing_catalog() -> Json {
    Json::Array(
        [
            (
                "cpu.package_temperature",
                "degC",
                "No permitted native CPU thermal source; ACPI zone is not CPU package",
            ),
            (
                "cpu.core_temperature",
                "degC",
                "No permitted per-core source",
            ),
            (
                "cpu.voltage",
                "V",
                "No verified Vcore source; VID is not Vcore",
            ),
            (
                "motherboard.temperature",
                "degC",
                "Super I/O polling disabled by read-only policy",
            ),
            (
                "motherboard.fan_speed",
                "RPM",
                "No query-only verified fan tachometer source; GPU fan percent is not RPM",
            ),
            (
                "motherboard.vrm_temperature",
                "degC",
                "No verified board sensor mapping",
            ),
            (
                "motherboard.rail_12v",
                "V",
                "No verified board profile/scaling; not PSU measurement",
            ),
            (
                "motherboard.rail_5v",
                "V",
                "No verified board profile/scaling; +3V Standby/AVSB are not +5VSB",
            ),
            (
                "motherboard.rail_3v3",
                "V",
                "No verified board profile/scaling",
            ),
            (
                "ram.temperature",
                "degC",
                "No permitted DIMM sensor access; no SMBus page writes",
            ),
            (
                "ram.xmp_active",
                "bool",
                "WinDiag owns RAM interpretation; SPD/XMP not inferred from SMBIOS speed",
            ),
            (
                "gpu.amd.metrics",
                "mixed",
                "ADL/ADLX adapter not validated; identity detection only",
            ),
            (
                "gpu.intel.metrics",
                "mixed",
                "Intel PMT/Level Zero adapter not validated; identity detection only",
            ),
            (
                "external.telemetry",
                "mixed",
                "No external SDK/driver bundled; explicit licensed adapter gate remains open",
            ),
        ]
        .into_iter()
        .map(|(id, unit, reason)| {
            obj([
                ("metric_id", text(id)),
                ("unit", text(unit)),
                ("availability", text("UNSUPPORTED")),
                ("normalized_value", Json::Null),
                ("reason", text(reason)),
            ])
        })
        .collect(),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use powerlab_core::ipc::{Group, MetricState};
    #[test]
    fn rejects_unsupported_and_duplicate_sources() {
        for p in [r#"["msr"]"#, r#"["pdh","pdh"]"#] {
            assert!(Request::parse(&format!(
                r#"{{"schema_version":1,"samples":3000,"interval_ms":100,"providers":{p}}}"#
            ))
            .is_err())
        }
    }
    #[test]
    fn rejects_invalid_request_and_fault_permissions() {
        for s in [
            r#"{"schema_version":2,"samples":1,"interval_ms":100}"#,
            r#"{"schema_version":1,"samples":0,"interval_ms":100}"#,
            r#"{"schema_version":1,"samples":2,"interval_ms":10}"#,
            r#"{"schema_version":1,"samples":2,"interval_ms":100,"faults":{"pdh":"stall"}}"#,
        ] {
            assert!(Request::parse(s).is_err())
        }
    }
    #[test]
    fn three_thousand_is_supported() {
        assert_eq!(
            Request::parse(r#"{"schema_version":1,"samples":3000,"interval_ms":100}"#)
                .unwrap()
                .count,
            3000
        )
    }
    #[test]
    fn missing_is_null_and_explained() {
        let m = Metric::unavailable(
            "x",
            "x",
            Group::Cpu,
            "V",
            MetricState::NoData,
            "no sensor",
            "native",
        );
        let j = measurement(&m, 20);
        assert_eq!(get(&j, "normalized_value"), Some(&Json::Null));
        assert_eq!(get(&j, "reason").and_then(Json::as_str), Some("no sensor"));
    }
    #[test]
    fn preserves_raw_units_and_source_time() {
        let mut m = Metric::measured("gpu.power", "p", Group::Gpu, "W", 12.3, "nvml");
        m.raw_value = Some(12300.0);
        m.raw_unit = Some("mW".into());
        m.timestamp_ms = 5;
        let j = measurement(&m, 40);
        assert_eq!(get(&j, "raw_value").and_then(Json::as_f64), Some(12300.0));
        assert_eq!(
            get(&j, "source_timestamp_ms").and_then(Json::as_int),
            Some(5)
        );
    }
    #[test]
    fn nan_constructor_fails_closed() {
        let m = Metric::measured("x", "x", Group::Cpu, "W", f64::NAN, "fault");
        assert_eq!(m.state, MetricState::Error);
        assert!(m.value.is_none());
    }
    #[test]
    fn unsupported_rails_never_have_values() {
        for row in missing_catalog().as_array().unwrap() {
            assert_eq!(get(row, "normalized_value"), Some(&Json::Null));
        }
    }
}
