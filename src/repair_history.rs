//! Durable local Repair evidence. No repair runs here; old records are read-only.
use crate::{
    deep_checks::json::{self, Value},
    repair::{self, Plan, Report},
    report_package::EvidenceFile,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}
pub fn roots() -> Vec<PathBuf> {
    vec![
        crate::app_paths::data_root(Path::new("")).join("Logs/Repair"),
        std::env::temp_dir().join("EXPC/WinStateDiag/Repair"),
    ]
}
fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut f = fs::File::create(path).map_err(|e| e.to_string())?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| e.to_string())
}
pub fn directory(primary: &Path, fallback: &Path) -> Result<(PathBuf, Option<String>), String> {
    fn create(p: &Path) -> Result<(), String> {
        fs::create_dir_all(p.parent().ok_or("missing parent")?)
            .and_then(|_| fs::create_dir(p))
            .map_err(|e| e.to_string())?;
        write(&p.join("journal-ready.txt"), b"Repair journal initialized")
    }
    match create(primary) {
        Ok(()) => Ok((primary.into(), None)),
        Err(e) => {
            create(fallback)
                .map_err(|f| format!("Основной журнал: {e}; резервный: {f}; ремонт не запущен"))?;
            Ok((
                fallback.into(),
                Some(format!(
                    "Ошибка основного журнала: {e}. Используется резервный журнал: {}",
                    fallback.display()
                )),
            ))
        }
    }
}
fn exe_hash() -> String {
    crate::manifest::binary_sha256().unwrap_or("UNKNOWN").into()
}

pub(crate) fn recovered_status(result: &[u8], failure: bool) -> &'static str {
    let raw = String::from_utf8_lossy(result);
    let status = raw.lines().rev().find_map(|line| {
        line.trim_start_matches('\u{feff}')
            .strip_prefix("WSD_REPAIR_CENTER ")
            .and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok())
    });
    match status
        .as_ref()
        .and_then(|v| v.get("Status"))
        .and_then(|v| v.as_str())
    {
        Some("CANCELLED") => "CANCELLED",
        Some("TIMEOUT") => "TIMEOUT",
        Some("FAILED") => "FAILED",
        Some("TOOL_LAUNCHED") if !failure => "STARTED",
        Some("REBOOT_REQUIRED") if !failure => "REBOOT_REQUIRED",
        _ if failure => "FAILED",
        _ => "COMPLETED_UNVERIFIED",
    }
}
pub fn start(dir: &Path, computer: &str, plan: &Plan, admin: bool) -> Result<(), String> {
    let q = json::string;
    let id = dir.file_name().unwrap_or_default().to_string_lossy();
    let text = format!(
        "{{\"repair_id\":{},\"computer\":{},\"started_at\":{},\"producer_version\":{},\"build_id\":{},\"exe_sha256\":{},\"check\":{},\"command\":{},\"verification_command\":{},\"initial_admin\":{},\"original_finding\":{},\"status\":\"STARTED\"}}",
        q(&id),
        q(computer),
        q(&repair::timestamp()),
        q(crate::APP_VERSION),
        q(env!("WSD_BUILD_ID")),
        q(&exe_hash()),
        q(plan.check.key()),
        q(&plan.command()),
        q(&plan.verification()),
        admin,
        plan.before
            .as_ref()
            .map_or_else(|| "null".into(), |o| q(&o.detail))
    );
    write(&dir.join("operation.json"), text.as_bytes())
}
pub fn finish(dir: &Path, reports: &mut [Report]) {
    for report in reports {
        let path = dir.join(format!("result-{}.json", report.id));
        if let Err(error) = write(&path, report.json().as_bytes()) {
            report
                .message
                .push_str(&format!(" Ошибка сохранения журнала: {error}."));
            #[cfg(not(test))]
            {
                let fallback = roots()[1].join(dir.file_name().unwrap_or_default());
                if let Err(e) = fs::create_dir_all(&fallback) {
                    report
                        .message
                        .push_str(&format!(" Резервный журнал недоступен: {e}."));
                } else {
                    for name in ["operation.json", "before-context.json"] {
                        if let Ok(b) = fs::read(dir.join(name)) {
                            let _ = write(&fallback.join(name), &b);
                        }
                    }
                    if let Err(e) = write(
                        &fallback.join(format!("result-{}.json", report.id)),
                        report.json().as_bytes(),
                    ) {
                        report
                            .message
                            .push_str(&format!(" Резервный журнал недоступен: {e}."));
                    }
                }
            }
        }
    }
}
/// Per-computer history is included in subsequent diagnostic ZIPs, without applying
/// historical verified results to the current checks. Read/permission errors remain explicit.
pub fn collect(roots: &[PathBuf], computer: &str) -> Vec<EvidenceFile> {
    let mut files = BTreeMap::<String, Vec<u8>>::new();
    let mut errors = Vec::new();
    let mut operations = 0;
    let mut terminal_ids = std::collections::BTreeSet::new();
    for root in roots {
        let entries = match fs::read_dir(root) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                errors.push(format!("{}: {e}", root.display()));
                continue;
            }
        };
        for entry in entries {
            let Ok(entry) = entry else {
                errors.push("Ошибка чтения каталога Repair".into());
                continue;
            };
            if !entry
                .file_type()
                .is_ok_and(|t| t.is_dir() && !t.is_symlink())
            {
                continue;
            }
            let dir = entry.path();
            let id = entry.file_name().to_string_lossy().into_owned();
            let context = fs::read_to_string(dir.join("operation.json"))
                .or_else(|_| fs::read_to_string(dir.join("before-context.json")));
            let Some(context) = context
                .ok()
                .and_then(|t| json::parse(t.trim_start_matches('\u{feff}')))
            else {
                errors.push(format!("{id}: метаданные Repair недоступны"));
                continue;
            };
            if !s(&context, "computer").eq_ignore_ascii_case(computer) {
                continue;
            }
            operations += 1;
            let mut pending = vec![dir.clone()];
            let mut terminal = false;
            while let Some(folder) = pending.pop() {
                let entries = match fs::read_dir(&folder) {
                    Ok(v) => v,
                    Err(e) => {
                        errors.push(format!("{id}: {e}"));
                        continue;
                    }
                };
                for e in entries {
                    let Ok(e) = e else {
                        errors.push(format!("{id}: ошибка записи каталога"));
                        continue;
                    };
                    let Ok(kind) = e.file_type() else { continue };
                    if kind.is_symlink() {
                        continue;
                    }
                    if kind.is_dir() {
                        pending.push(e.path());
                        continue;
                    }
                    if !kind.is_file() {
                        continue;
                    }
                    let path = e.path();
                    let relative = path
                        .strip_prefix(&dir)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    match fs::read(&path) {
                        Ok(bytes) => {
                            if relative.starts_with("result-")
                                && relative.ends_with(".json")
                                && let Some(v) = json::parse(&String::from_utf8_lossy(&bytes))
                                && !s(&v, "repair_id").is_empty()
                            {
                                terminal = true;
                                terminal_ids.insert(id.clone());
                                files.insert(
                                    format!("Repair_{}.json", s(&v, "repair_id")),
                                    bytes.clone(),
                                );
                            }
                            files.insert(format!("RepairHistory/{id}/{relative}"), bytes);
                        }
                        Err(e) => errors.push(format!("{id}/{relative}: {e}")),
                    }
                }
            }
            if !terminal {
                let result = files
                    .get(&format!("RepairHistory/{id}/result.txt"))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let failure = files
                    .get(&format!("RepairHistory/{id}/failure.txt"))
                    .is_some_and(|b| !b.is_empty());
                let status = recovered_status(result, failure);
                let unknown=serde_json::json!({"repair_id":id,"check":context.get("check").or_else(||context.get("kind")).and_then(|v|if let Value::Str(s)=v{Some(s.as_str())}else{None}),
                "status":status,"repair_status":"RESULT_UNKNOWN","origin":"RECOVERED_OPERATION","verification":"UNKNOWN","started_at":s(&context,"started_at"),"evidence":format!("RepairHistory/{id}/"),"message":if status=="COMPLETED_UNVERIFIED"{"Итог операции не сохранён"}else{"Восстановлено по журналу операции"}}).to_string();
                files.insert(format!("Repair_{id}_recovered.json"), unknown.into_bytes());
            }
        }
    }
    for id in terminal_ids {
        files.remove(&format!("Repair_{id}_recovered.json"));
    }
    if operations > 0 || !errors.is_empty() {
        files.insert(
            "RepairHistoryIndex.json".into(),
            format!(
                "{{\"operations\":{operations},\"errors\":[{}]}}",
                errors
                    .iter()
                    .map(|s| json::string(s))
                    .collect::<Vec<_>>()
                    .join(",")
            )
            .into_bytes(),
        );
    }
    files
        .into_iter()
        .map(|(n, b)| EvidenceFile::new(n, b))
        .collect()
}

#[test]
fn recovered_terminal_is_not_a_repair_claim() {
    assert_eq!(
        recovered_status(br#"WSD_REPAIR_CENTER {"Status":"FAILED"}"#, true),
        "FAILED"
    );
    assert_eq!(
        recovered_status(br#"WSD_REPAIR_CENTER {"Status":"TOOL_LAUNCHED"}"#, false),
        "STARTED"
    );
    assert_eq!(recovered_status(b"", false), "COMPLETED_UNVERIFIED");
}
