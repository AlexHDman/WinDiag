//! Repair workspace: immutable analysed plan, explicit authorization and one executor.
//! No operation is started by page navigation or diagnostic orchestration.
use crate::deep_checks::{
    self, DeepCheck,
    json::{self, Value},
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheFile {
    pub path: String,
    pub hash: String,
    pub identity: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installer {
    pub path: String,
    pub hash: String,
    pub product: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    Analyze,
    AnalyzeInstaller(String),
    AnalyzeProduct(String),
    MsiInstall(Installer),
    History,
    Compare(PathBuf, PathBuf),
    ThumbnailCleanup(Vec<CacheFile>),
    UpdateCache,
    UpdateCheck,
    UpdateSearch,
    VolumeInventory,
    CheckSystem(DeepCheck),
    CheckVolume(String),
    RepairVolume(String),
    ScheduleVolume(String),
    PreviousAnalysis,
    PreviousWindowsCleanup,
    VerifyPreviousWindows,
    MsiRepair(String),
    MsiRemove(String),
    ComponentAnalysis,
    ComponentCleanup,
    ComponentResetBase,
}
impl Operation {
    pub fn mutating(&self) -> bool {
        matches!(
            self,
            Self::UpdateCache
                | Self::MsiInstall(_)
                | Self::ThumbnailCleanup(_)
                | Self::RepairVolume(_)
                | Self::ScheduleVolume(_)
                | Self::PreviousWindowsCleanup
                | Self::MsiRepair(_)
                | Self::MsiRemove(_)
                | Self::ComponentCleanup
                | Self::ComponentResetBase
        )
    }
    pub fn label(&self) -> &str {
        match self {
            Self::Analyze => "Анализ",
            Self::AnalyzeInstaller(_) => "Проверка MSI-пакета",
            Self::AnalyzeProduct(_) => "Анализ ошибок выбранной программы",
            Self::MsiInstall(_) => "Установка выбранного MSI-пакета",
            Self::History => "История ремонта",
            Self::Compare(_, _) => "Сравнение диагностических отчётов",
            Self::ThumbnailCleanup(_) => "Очистка выбранных эскизов Windows",
            Self::UpdateCache => "Очистить кэш загрузок",
            Self::UpdateCheck => "Проверить Windows Update",
            Self::UpdateSearch => "Поиск обновлений Windows",
            Self::VolumeInventory => "Список томов",
            Self::CheckSystem(DeepCheck::Sfc) => "Проверка SFC",
            Self::CheckSystem(DeepCheck::Dism) => "Проверка DISM",
            Self::CheckSystem(DeepCheck::Chkdsk) => "Проверка CHKDSK",
            Self::PreviousAnalysis => "Оценка Windows.old",
            Self::PreviousWindowsCleanup => "Удалить предыдущую Windows",
            Self::VerifyPreviousWindows => "Проверить удаление Windows.old",
            Self::CheckVolume(_) => "Проверка тома",
            Self::RepairVolume(_) => "Исправление тома",
            Self::ScheduleVolume(_) => "Запланировать CHKDSK",
            Self::MsiRepair(_) => "Восстановление программы",
            Self::MsiRemove(_) => "Удаление программы",
            Self::ComponentAnalysis => "Анализ хранилища компонентов",
            Self::ComponentCleanup => "Очистить WinSxS",
            Self::ComponentResetBase => "Глубокая очистка WinSxS (ResetBase)",
        }
    }
    fn parameters(&self) -> (&str, &str) {
        match self {
            Self::Analyze => ("Analyze", ""),
            Self::AnalyzeInstaller(p) => ("AnalyzeInstaller", p),
            Self::AnalyzeProduct(p) => ("AnalyzeProduct", p),
            Self::MsiInstall(p) => ("MsiInstall", &p.path),
            Self::History => ("History", ""),
            Self::Compare(_, _) => ("Compare", ""),
            Self::ThumbnailCleanup(_) => ("ThumbnailCleanup", ""),
            Self::UpdateCache => ("UpdateCache", ""),
            Self::UpdateCheck => ("UpdateCheck", ""),
            Self::UpdateSearch => ("UpdateSearch", ""),
            Self::VolumeInventory => ("VolumeInventory", ""),
            Self::CheckSystem(DeepCheck::Sfc) => ("CheckSfc", ""),
            Self::CheckSystem(DeepCheck::Dism) => ("CheckDism", ""),
            Self::CheckSystem(DeepCheck::Chkdsk) => ("", ""),
            Self::PreviousAnalysis => ("PreviousAnalysis", ""),
            Self::PreviousWindowsCleanup => ("PreviousWindowsCleanup", ""),
            Self::VerifyPreviousWindows => ("VerifyPreviousWindows", ""),
            Self::CheckVolume(v) => ("CheckVolume", v),
            Self::RepairVolume(v) => ("RepairVolume", v),
            Self::ScheduleVolume(v) => ("ScheduleVolume", v),
            Self::MsiRepair(v) => ("MsiRepair", v),
            Self::MsiRemove(v) => ("MsiRemove", v),
            Self::ComponentAnalysis => ("ComponentAnalysis", ""),
            Self::ComponentCleanup => ("ComponentCleanup", ""),
            Self::ComponentResetBase => ("ComponentResetBase", ""),
        }
    }
    pub fn valid(&self) -> bool {
        match self {
            Self::AnalyzeInstaller(p)=>Path::new(p).is_absolute() && p.to_ascii_lowercase().ends_with(".msi") && !p.chars().any(|c|c.is_control() || c=='"'),
            Self::MsiInstall(p)=>Operation::AnalyzeInstaller(p.path.clone()).valid() && Operation::MsiRemove(p.product.clone()).valid() && p.hash.len()==64 && p.hash.bytes().all(|b|b.is_ascii_hexdigit()) && !p.publisher.is_empty(),Self::ThumbnailCleanup(files)=>!files.is_empty() && files.len()<=128 && files.iter().all(|f|Path::new(&f.path).is_absolute() && f.hash.len()==64 && f.hash.bytes().all(|b|b.is_ascii_hexdigit()) && !f.identity.is_empty()),Self::CheckVolume(v)|Self::RepairVolume(v)|Self::ScheduleVolume(v)=>v.len()==2 && v.as_bytes()[0].is_ascii_uppercase() && v.ends_with(':'),Self::MsiRepair(g)|Self::MsiRemove(g)|Self::AnalyzeProduct(g)=>regex::Regex::new(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$").unwrap().is_match(g),Self::CheckSystem(DeepCheck::Chkdsk)=>false,_=>true}
    }
    pub fn consequences(&self) -> &str {
        match self {
            Self::MsiInstall(_) => {
                "Будет установлен выбранный подписанный MSI-пакет. Установщик может выполнять собственные изменения системы. Подпись не гарантирует безопасность. Автоматическая перезагрузка запрещена."
            }
            Self::ThumbnailCleanup(_) => {
                "Будут удалены только выбранные базы эскизов. Windows создаст их повторно. Изменённые или используемые файлы и ссылки пропускаются; удаление необратимо."
            }
            Self::UpdateCache => {
                "Будет сохранён журнал ошибок и переименован только кэш загрузок Windows Update. Службы будут возвращены к исходному состоянию. Старые данные сохранятся. Политики и разрешения не меняются."
            }
            Self::RepairVolume(_) => {
                "CHKDSK /spotfix изменяет файловую систему. Сделай резервную копию. Если том занят, назначение проверки при загрузке потребует отдельного разрешения."
            }
            Self::ScheduleVolume(_) => {
                "Windows получит разрешение проверить и исправить выбранный том при загрузке. Это может занять длительное время. Сделай резервную копию и перезагрузи компьютер вручную."
            }
            Self::PreviousWindowsCleanup => {
                "Штатное удаление Windows.old лишит возможности отката к предыдущей Windows. Скопируй нужные файлы. В параметрах хранилища выбери только предыдущую установку Windows, затем проверь результат здесь."
            }
            Self::ComponentResetBase => {
                "DISM ResetBase делает удаление уже установленных пакетов обновлений невозможным. Сохрани резервную копию и подтверди глубокую очистку отдельно."
            }
            Self::MsiRepair(_) => {
                "Штатное восстановление выбранного MSI-продукта может запросить исходный установщик. Автоматическая перезагрузка запрещена."
            }
            Self::MsiRemove(_) => {
                "Будет штатно удалён только выбранный MSI-продукт. Его настройки и данные могут быть утрачены. Удаление драйверов и DriverStore не выполняется."
            }
            Self::ComponentCleanup => {
                "DISM StartComponentCleanup удаляет заменённые компоненты. ResetBase не используется. Возможность отката отдельных обновлений может сократиться."
            }
            _ => "Анализ и проверка не запрашивают исправление.",
        }
    }
}
#[derive(Clone, Debug)]
pub struct Plan {
    pub operation: Operation,
    pub identity: String,
    pub snapshot: String,
    pub created: Instant,
}
impl Plan {
    pub fn authorize(
        &self,
        confirmed: bool,
        current: &str,
        snapshot: &str,
        busy: bool,
    ) -> Result<(), String> {
        if !confirmed || !self.operation.valid() {
            return Err("План не подтверждён или недопустим".into());
        }
        if busy {
            return Err("Другая операция ещё выполняется".into());
        }
        if self.identity != current
            || self.snapshot != snapshot
            || self.created.elapsed() > Duration::from_secs(300)
        {
            return Err("План устарел: повтори анализ выбранного объекта".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub struct ResultRecord {
    pub directory: PathBuf,
    pub raw: String,
    pub error: Option<String>,
}
pub fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}
pub fn rows<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    match v.get(k) {
        Some(Value::Arr(a)) => a,
        _ => &[],
    }
}

#[derive(Clone, Debug, Default)]
pub struct OperationProgress {
    pub phase: String,
    pub percent: Option<f32>,
}

pub type LiveProgress = Arc<Mutex<OperationProgress>>;

pub fn number(value: &Value, key: &str) -> Option<f64> {
    match value.get(key)? {
        Value::Num(n) => Some(*n),
        Value::Str(s) => s.parse().ok(),
        _ => None,
    }
}

fn set_json(parts: &mut Vec<(String, Value)>, field: &str, value: &str) {
    let value = Value::Str(value.into());
    if let Some((_, existing)) = parts.iter_mut().find(|(k, _)| k == field) {
        *existing = value;
    } else {
        parts.push((field.into(), value));
    }
}

fn render_json(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Num(n) => n.to_string(),
        Value::Str(s) => json::string(s),
        Value::Arr(a) => format!(
            "[{}]",
            a.iter().map(render_json).collect::<Vec<_>>().join(",")
        ),
        Value::Obj(o) => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, v)| format!("{}:{}", json::string(k), render_json(v)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn payload(
    kind: &str,
    target: &str,
    directory: &Path,
    expected: &str,
    history_root: &Path,
) -> String {
    let quote = |s: &str| s.replace('\'', "''");
    format!(
        "{}\n$ExpectedJSON='{}'\n$Operation='{}'\n$Target='{}'\n$Evidence='{}'\n$HistoryRoot='{}'\n{}",
        crate::ps_exec::PS_PRELUDE,
        quote(expected),
        kind,
        quote(target),
        quote(&directory.to_string_lossy()),
        quote(&history_root.to_string_lossy()),
        include_str!("../embedded/WinStateDiag/RepairCenter.ps1")
            .trim_start_matches('\u{feff}')
            .replace(
                "__THUMBNAIL_B64__",
                &crate::ps_exec::encoded_command(include_str!(
                    "../embedded/WinStateDiag/ThumbnailCleanup.cs"
                ))
            )
    )
}

pub fn system_outcome(check: DeepCheck, data: &Value) -> Option<deep_checks::DeepCheckOutcome> {
    let out = data.get("Execution")?;
    let exit = number(out, "ExitCode")? as i32;
    let detail = field(out, "Output");
    Some(deep_checks::DeepCheckOutcome {
        check,
        result: if exit == 0 {
            deep_checks::classify_output(check, detail, Some(exit))
        } else {
            deep_checks::CheckResult::Error
        },
        detail: detail.into(),
        source: deep_checks::ResultSource::RepairVerification,
    })
}

fn normalize_result(op: &Operation, raw: String) -> Result<String, String> {
    let value = parse(&raw).ok_or("PowerShell не вернул структурированный результат")?;
    let reported = field(&value, "Status");
    use deep_checks::ChkdskFinding::{Clean, Failed, ProblemsFound, Repaired};
    use deep_checks::chkdsk_finding as check_disk;
    let status = match (op, reported) {
        (Operation::CheckSystem(check), "SYSTEM_CHECK") => {
            match system_outcome(*check, &value).map(|v| v.result) {
                Some(deep_checks::CheckResult::Ok) => "SYSTEM_CLEAN",
                Some(deep_checks::CheckResult::Attention) => "PROBLEMS_FOUND",
                Some(deep_checks::CheckResult::Error) => "FAILED",
                _ => "SYSTEM_UNKNOWN",
            }
        }
        (Operation::CheckVolume(_), "CHECK_COMPLETED" | "FAILED")
            if value.get("Repair").is_some() =>
        {
            match value
                .get("Repair")
                .and_then(|r| check_disk(field(r, "Output")))
            {
                Some(ProblemsFound) => "PROBLEMS_FOUND",
                Some(Clean) if reported == "CHECK_COMPLETED" => "DISK_CLEAN",
                Some(Failed) => "FAILED",
                _ if reported == "FAILED" => "FAILED",
                _ => "DISK_UNKNOWN",
            }
        }
        (Operation::RepairVolume(_) | Operation::ScheduleVolume(_), "COMPLETED_UNVERIFIED") => {
            match value.get("Verification") {
                Some(v)
                    if number(v, "ExitCode") == Some(0.)
                        && check_disk(field(v, "Output")) == Some(Clean) =>
                {
                    "REPAIR_VERIFIED"
                }
                Some(v) if check_disk(field(v, "Output")) == Some(ProblemsFound) => "PARTIAL",
                _ => "COMPLETED_UNVERIFIED",
            }
        }
        (_, "BOOT_CHECK_OBSERVED") => match check_disk(field(&value, "Output")) {
            Some(Clean) => "DISK_CLEAN",
            Some(Repaired) => "BOOT_REPAIRED",
            Some(ProblemsFound) => "PROBLEMS_FOUND",
            Some(Failed) => "FAILED",
            None => "BOOT_CHECK_OBSERVED",
        },
        _ => reported,
    };
    if status == reported {
        return Ok(raw);
    }
    let status = status.to_owned();
    if let Value::Obj(mut fields) = value {
        set_json(&mut fields, "Status", &status);
        return Ok(format!(
            "WSD_REPAIR_CENTER {}",
            render_json(&Value::Obj(fields))
        ));
    }
    Err("Некорректная структура результата".into())
}

fn read_bounded(path: &Path, max: u64) -> Option<String> {
    let m = std::fs::symlink_metadata(path).ok()?;
    (m.is_file() && !m.file_type().is_symlink() && m.len() <= max)
        .then(|| std::fs::read_to_string(path).ok())
        .flatten()
}

pub fn previous_window_snapshot(value: &Value) -> Option<String> {
    let previous = value.get("Previous")?;
    let path = field(previous, "Path");
    if path.is_empty() || !matches!(field(previous, "Status"), "OBSERVED" | "PARTIAL") {
        return None;
    }
    Some(format!(
        "{{\"BeforePath\":{},\"BeforeBytes\":{},\"BeforeFree\":{}}}",
        json::string(path),
        json::string(field(previous, "Bytes")),
        json::string(field(previous, "FreeBytes")),
    ))
}

fn native_history_result(dir: &Path) -> Option<String> {
    let mut records = std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_name().to_string_lossy().starts_with("result-")
                && entry.path().extension().is_some_and(|x| x == "json")
        })
        .collect::<Vec<_>>();
    records.sort_by_key(|entry| entry.file_name());
    // A combined repair shares a directory; keep both results readable.
    let records = records
        .into_iter()
        .filter_map(|e| read_bounded(&e.path(), 4 * 1024 * 1024))
        .filter_map(|s| json::parse(s.trim_start_matches('\u{feff}')))
        .collect::<Vec<_>>();
    let summary = records.last()?;
    let code = field(summary, "status");
    let any_failure = records
        .iter()
        .any(|v| !matches!(field(v, "status"), "SUCCESS_VERIFIED" | "REBOOT_REQUIRED"));
    let status = if records.len() > 1 && any_failure && code == "SUCCESS_VERIFIED" {
        "PARTIAL"
    } else {
        code
    };
    Some(format!(
        "WSD_REPAIR_CENTER {{\"Status\":{},\"Results\":{}}}",
        json::string(status),
        render_json(&Value::Arr(records))
    ))
}

/// History keeps the original schedule request alongside independent boot evidence.
pub(crate) fn load_history(root: &Path, identity: &str, cancel: &AtomicBool) -> ResultRecord {
    let mut dirs = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_type()
                .is_ok_and(|t| t.is_dir() && !t.is_symlink())
        })
        .collect::<Vec<_>>();
    dirs.sort_by_key(|entry| std::cmp::Reverse(entry.file_name()));
    let mut entries = Vec::new();
    let mut previous = String::new();
    let mut total = 0;
    let mut probes = 0;
    let mut boot_results = std::collections::HashSet::new();
    for entry in dirs.into_iter().take(1000) {
        if cancel.load(Ordering::SeqCst) {
            break;
        }
        let path = entry.path();
        let Some(metadata) = read_bounded(&path.join("operation.json"), 1024 * 1024) else {
            continue;
        };
        let metadata = metadata.trim_start_matches('\u{feff}');
        let Some(meta) = json::parse(metadata) else {
            continue;
        };
        if !field(&meta, "computer").eq_ignore_ascii_case(identity) {
            continue;
        }
        let mut detail = read_bounded(&path.join("result.txt"), 4 * 1024 * 1024)
            .or_else(|| native_history_result(&path))
            .unwrap_or_default();
        let mut boot_detail = String::new();
        if let Some(scope) = read_bounded(&path.join("schedule-request.json"), 16 * 1024) {
            boot_detail =
                read_bounded(&path.join("boot-result.txt"), 4 * 1024 * 1024).unwrap_or_default();
            if let Some(id) = parse(&boot_detail)
                .as_ref()
                .and_then(|v| number(v, "EventRecordId"))
                && !boot_results.insert(id as u64)
            {
                boot_detail = String::from(
                    r#"WSD_REPAIR_CENTER {"Status":"SCHEDULE_UNVERIFIED","Detail":"Событие уже связано с другой операцией"}"#,
                );
            }
            if boot_detail.is_empty() && probes < 8 {
                probes += 1;
                let result = run_process(
                    &payload("ProbeScheduled", "", &path, &scope, root),
                    cancel,
                    false,
                    None,
                )
                .and_then(|raw| normalize_result(&Operation::History, raw));
                match result {
                    Ok(raw) => {
                        let parsed = parse(&raw).unwrap_or(Value::Null);
                        if let Some(record_id) = number(&parsed, "EventRecordId") {
                            if !boot_results.insert(record_id as u64) {
                                boot_detail = String::from(
                                    r#"WSD_REPAIR_CENTER {"Status":"SCHEDULE_UNVERIFIED","Detail":"Событие уже связано с другой операцией"}"#,
                                );
                            } else {
                                let _ = std::fs::OpenOptions::new()
                                    .write(true)
                                    .create_new(true)
                                    .open(path.join("boot-result.txt"))
                                    .and_then(|mut file| {
                                        use std::io::Write;
                                        file.write_all(raw.as_bytes())?;
                                        file.sync_all()
                                    });
                            }
                        }
                        if boot_detail.is_empty() && field(&parsed, "Status") != "SCHEDULED" {
                            boot_detail = raw;
                        }
                    }
                    Err(e) => {
                        boot_detail = format!(
                            "WSD_REPAIR_CENTER {{\"Status\":\"SCHEDULE_UNVERIFIED\",\"Error\":{}}}",
                            json::string(&e)
                        )
                    }
                }
            }
        }
        if detail.is_empty() {
            detail = read_bounded(&path.join("failure.txt"), 64 * 1024).unwrap_or_default();
        }
        if previous.is_empty()
            && let Some(result) = parse(&detail)
        {
            if field(&meta, "kind") == "VerifyPreviousWindows"
                && field(&result, "Status") == "CLEANUP_VERIFIED"
            {
                previous = "null".into();
            } else if field(&result, "Status") == "AWAITING_WINDOWS_CLEANUP" {
                previous = previous_window_snapshot(&result).unwrap_or_default();
            }
        }
        let row = format!(
            "{{\"metadata\":{},\"detail\":{},\"boot_detail\":{},\"directory\":{}}}",
            metadata,
            json::string(&detail),
            json::string(&boot_detail),
            json::string(&path.to_string_lossy())
        );
        total += row.len();
        if total > 16 * 1024 * 1024 || entries.len() >= 100 {
            break;
        }
        entries.push(row);
    }
    ResultRecord {
        directory: root.into(),
        raw: format!(
            "WSD_REPAIR_CENTER {{\"Status\":\"HISTORY_LOADED\",\"Entries\":[{}],\"PreviousSnapshot\":{}}}",
            entries.join(","),
            json::string(if previous == "null" { "" } else { &previous })
        ),
        error: None,
    }
}

pub fn run(
    op: Operation,
    identity: String,
    root: PathBuf,
    dir: PathBuf,
    snapshot: String,
    cancel: Arc<AtomicBool>,
    progress: LiveProgress,
) -> ResultRecord {
    if let Operation::Compare(current, old) = &op {
        let detail = compare_archives(current, old, &identity)
            .unwrap_or_else(|e| format!("Недостаточно данных для сравнения: {e}"));
        return ResultRecord {
            directory: root,
            raw: format!(
                "WSD_REPAIR_CENTER {{\"Status\":\"COMPARISON\",\"Detail\":{}}}",
                json::string(&detail)
            ),
            error: None,
        };
    }
    if op == Operation::History {
        return load_history(&root, &identity, &cancel);
    }
    if op == Operation::VolumeInventory {
        let result = run_process(
            &payload("VolumeInventory", "", &root, "{}", &root),
            &cancel,
            false,
            None,
        );
        return match result {
            Ok(raw) => ResultRecord {
                directory: root,
                raw,
                error: None,
            },
            Err(error) => ResultRecord {
                directory: root,
                raw: String::new(),
                error: Some(error),
            },
        };
    }
    let execute = || -> Result<String, String> {
        if !op.valid() {
            return Err("Недопустимый объект".into());
        }
        std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
        std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
        let q = json::string;
        let record = format!(
            "{{\"computer\":{},\"operation\":{},\"kind\":{},\"confirmed\":{},\"producer_version\":{},\"started_at\":{}}}",
            q(&identity),
            q(op.label()),
            q(op.parameters().0),
            op.mutating(),
            q(crate::APP_VERSION),
            q(&crate::repair::timestamp())
        );
        let object_label = match &op {
            Operation::MsiRepair(id) | Operation::MsiRemove(id) | Operation::AnalyzeProduct(id) => {
                parse(&snapshot)
                    .and_then(|v| {
                        rows(&v, "Programs")
                            .iter()
                            .find(|p| field(p, "ProductCode") == id)
                            .map(|p| format!("{} · {}", field(p, "Name"), field(p, "Version")))
                    })
                    .unwrap_or_else(|| "Выбранная программа".into())
            }
            Operation::MsiInstall(p) => format!("{} · {}", p.name, p.version),
            _ => plan_target(&op),
        };
        let record = format!(
            "{},\"target\":{},\"object_label\":{}}}",
            record.trim_end_matches('}'),
            q(&plan_target(&op)),
            q(&object_label)
        );
        std::fs::write(dir.join("operation.json"), record)
            .map_err(|e| format!("Журнал недоступен; запуск запрещён: {e}"))?;
        if cancel.load(Ordering::SeqCst) {
            return Err("Отменено до запуска".into());
        }
        let (kind, target) = op.parameters();
        let expected=crate::repair_center::parse(&snapshot).map_or("{}".into(),|v|{let target=op.parameters().1;let key=if matches!(op,Operation::MsiRemove(_)|Operation::MsiRepair(_)){"Programs"}else{"Volumes"};let found=rows(&v,key).iter().find(|v|field(v,if key=="Programs"{"ProductCode"}else{"Drive"})==target);found.map_or("{}".into(),|v|format!("{{\"Name\":{},\"Version\":{},\"Publisher\":{},\"Context\":{},\"VolumeSerialNumber\":{}}}",json::string(field(v,"Name")),json::string(field(v,"Version")),json::string(field(v,"Publisher")),json::string(field(v,"Context")),json::string(field(v,"VolumeSerialNumber"))))});
        let expected = if let Operation::ThumbnailCleanup(files) = &op {
            format!(
                "[{}]",
                files
                    .iter()
                    .map(|f| format!(
                        "{{\"Path\":{},\"Hash\":{},\"Identity\":{}}}",
                        json::string(&f.path),
                        json::string(&f.hash),
                        json::string(&f.identity)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        } else {
            expected
        };
        let expected = if let Operation::MsiInstall(p) = &op {
            format!(
                "{{\"Hash\":{},\"ProductCode\":{},\"Name\":{},\"Publisher\":{},\"Version\":{}}}",
                json::string(&p.hash),
                json::string(&p.product),
                json::string(&p.name),
                json::string(&p.publisher),
                json::string(&p.version)
            )
        } else {
            expected
        };
        let expected = if op == Operation::VerifyPreviousWindows {
            snapshot.clone()
        } else {
            expected
        };
        let script = payload(kind, target, &dir, &expected, &root);
        let raw = match run_process(&script, &cancel, op.mutating(), Some(&progress)) {
            Ok(raw) => normalize_result(&op, raw)?,
            Err(error) if op == Operation::UpdateSearch => {
                let local = std::fs::read_to_string(dir.join("update-local.json"))
                    .ok()
                    .and_then(|s| json::parse(s.trim_start_matches('\u{feff}')));
                if let Some(Value::Obj(mut parts)) = local {
                    set_json(&mut parts, "Status", "PARTIAL");
                    set_json(
                        &mut parts,
                        "SearchStatus",
                        if cancel.load(Ordering::SeqCst) {
                            "CANCELLED"
                        } else {
                            "FAILED"
                        },
                    );
                    set_json(&mut parts, "SearchError", &error);
                    format!("WSD_REPAIR_CENTER {}", render_json(&Value::Obj(parts)))
                } else {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        };
        std::fs::write(dir.join("result.txt"), &raw)
            .map_err(|e| format!("Ошибка сохранения результата: {e}"))?;
        if let Some(value) = parse(&raw) {
            let id = dir.file_name().unwrap_or_default().to_string_lossy();
            let status = field(&value, "Status");
            let verification = match status {
                "REPAIR_VERIFIED" => "REPAIR_SUCCESS",
                "REBOOT_REQUIRED" | "SCHEDULED" => "REBOOT_REQUIRED",
                "FAILED" => "REPAIR_FAILED",
                _ => "RESULT_UNKNOWN",
            };
            let terminal = format!(
                "{{\"repair_id\":{},\"computer\":{},\"source\":\"REPAIR_CENTER\",\"check\":{},\"status\":{},\"repair_status\":{},\"completed_at\":{},\"raw_result\":{}}}",
                json::string(&id),
                json::string(&identity),
                json::string(op.parameters().0),
                json::string(status),
                json::string(verification),
                json::string(&crate::repair::timestamp()),
                json::string(&raw)
            );
            std::fs::write(dir.join(format!("result-{id}.json")), terminal)
                .map_err(|e| format!("Ошибка сохранения итоговой записи: {e}"))?;
        }
        Ok(raw)
    };
    match execute() {
        Ok(raw) => ResultRecord {
            directory: dir,
            raw,
            error: None,
        },
        Err(e) => {
            let _ = std::fs::write(dir.join("failure.txt"), &e);
            let code = if cancel.load(Ordering::SeqCst) {
                "CANCELLED"
            } else {
                "FAILED"
            };
            let raw = format!(
                "WSD_REPAIR_CENTER {{\"Status\":{},{}}}",
                json::string(code),
                format_args!("\"Error\":{}", json::string(&e))
            );
            let _ = std::fs::write(dir.join("result.txt"), &raw);
            ResultRecord {
                directory: dir,
                raw,
                error: Some(e),
            }
        }
    }
}
pub(crate) fn extra_record(
    root: &Path,
    identity: &str,
    operation: &str,
    target: &str,
    status: &str,
    detail: &str,
    (candidate_bytes, skipped): (Option<u64>, Option<u64>),
) -> ResultRecord {
    let q = json::string;
    let dir = root.join(crate::repair::operation_id());
    let mut sizes = String::new();
    for (key, value) in [("CandidateBytes", candidate_bytes), ("Skipped", skipped)] {
        if let Some(n) = value {
            sizes.push_str(&format!(",{}:{n}", q(key)));
        }
    }
    let raw = format!(
        "WSD_REPAIR_CENTER {{\"Status\":{},\"Detail\":{}{} }}",
        q(status),
        q(detail),
        sizes
    );
    let metadata = format!(
        "{{\"computer\":{},\"operation\":{},\"object_label\":{},\"target\":{},\"confirmed\":false,\"producer_version\":{},\"started_at\":{}}}",
        q(identity),
        q(operation),
        q(target),
        q(target),
        q(crate::APP_VERSION),
        q(&crate::repair::timestamp())
    );
    let written = std::fs::create_dir_all(root)
        .and_then(|()| std::fs::create_dir(&dir))
        .and_then(|()| std::fs::write(dir.join("result.txt"), &raw))
        .and_then(|()| std::fs::write(dir.join("operation.json"), metadata));
    ResultRecord {
        directory: dir,
        raw,
        error: written.err().map(|e| format!("Журнал недоступен: {e}")),
    }
}

pub fn parse(raw: &str) -> Option<Value> {
    crate::ps_exec::marked_line(raw, "WSD_REPAIR_CENTER ").and_then(json::parse)
}
pub fn history_files(dir: &Path) -> Vec<crate::report_package::EvidenceFile> {
    let Some(id) = dir.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let meta = e.file_type().ok()?;
            if !meta.is_file() || meta.is_symlink() {
                return None;
            }
            let data = std::fs::read(e.path()).ok()?;
            Some(crate::report_package::EvidenceFile::new(
                format!("RepairHistory/{id}/{}", e.file_name().to_string_lossy()),
                data,
            ))
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_identity_confirmation_and_busy_are_rejected() {
        let mut p = Plan {
            operation: Operation::MsiRemove("{12345678-1234-1234-1234-123456789ABC}".into()),
            identity: "A".into(),
            snapshot: "S".into(),
            created: Instant::now(),
        };
        assert!(p.authorize(true, "A", "S", false).is_ok());
        for (c, i, s, b) in [
            (false, "A", "S", false),
            (true, "B", "S", false),
            (true, "A", "changed", false),
            (true, "A", "S", true),
        ] {
            assert!(p.authorize(c, i, s, b).is_err())
        }
        p.created = Instant::now() - Duration::from_secs(301);
        assert!(p.authorize(true, "A", "S", false).is_err());
    }
    #[test]
    fn object_validation_never_accepts_commands() {
        for s in ["C: /r", "C:&whoami", "../x", "C:\\", ";", "{not-guid}"] {
            assert!(!Operation::RepairVolume(s.into()).valid());
            assert!(!Operation::MsiRemove(s.into()).valid());
        }
    }
}

pub fn compare_materials(
    current: &[(String, Vec<u8>)],
    old: &[(String, Vec<u8>)],
    computer: &str,
) -> Result<String, String> {
    fn document(files: &[(String, Vec<u8>)], name: &str) -> Option<Value> {
        files
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, b)| std::str::from_utf8(b).ok())
            .and_then(|s| json::parse(s.trim_start_matches('\u{feff}')))
    }
    let a = document(current, "manifest.json").ok_or("Нет текущего manifest")?;
    let b = document(old, "manifest.json").ok_or("Нет предыдущего manifest")?;
    if !field(&a, "computer_name").eq_ignore_ascii_case(computer)
        || !field(&b, "computer_name").eq_ignore_ascii_case(computer)
    {
        return Err("Отчёт относится к другому компьютеру".into());
    }
    let schema = field(&a, "schema_version");
    if schema.is_empty() || schema != field(&b, "schema_version") {
        return Err("Схемы manifest отсутствуют или различаются".into());
    }
    let identity = |files: &[(String, Vec<u8>)]| {
        files
            .iter()
            .filter(|(n, _)| n.starts_with("Hardware_") && n.ends_with(".json"))
            .rev()
            .find_map(|(_, b)| {
                let v = json::parse(std::str::from_utf8(b).ok()?.trim_start_matches('\u{feff}'))?;
                v.get("Ram")
                    .and_then(|r| r.get("Identity"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
    };
    let aid = identity(current).ok_or("Нет аппаратного идентификатора текущего отчёта")?;
    let bid = identity(old).ok_or("Нет аппаратного идентификатора предыдущего отчёта")?;
    if aid != bid {
        return Err("Аппаратный идентификатор изменился: возможна замена оборудования; улучшение не выводится".into());
    }
    let a = document(current, "State_Summary.json").ok_or("Нет текущего State_Summary")?;
    let b = document(old, "State_Summary.json").ok_or("Нет предыдущего State_Summary")?;
    let mut lines = Vec::new();
    for key in [
        "system",
        "hardware",
        "execution_status",
        "coverage_status",
        "repair_status",
    ] {
        let (a, b) = (field(&a, key), field(&b, key));
        lines.push(if a.is_empty() || b.is_empty() {
            format!("{key}: недостаточно данных")
        } else {
            format!("{key}: {b} → {a}")
        });
    }
    Ok(format!(
        "Принадлежность: имя компьютера, схема и аппаратный fingerprint совпали.\n{}\nЭто сравнение сохранённых статусов, без вывода причин и без подмены отсутствующих измерений нулём.",
        lines.join("\n")
    ))
}
fn compare_archives(current: &Path, old: &Path, computer: &str) -> Result<String, String> {
    let a = crate::ai_export::repair_comparison_materials(current)?;
    let b = crate::ai_export::repair_comparison_materials(old)?;
    compare_materials(&a, &b, computer)
}

#[cfg(test)]
mod comparison_tests {
    use super::*;
    fn materials(pc: &str, identity: &str) -> Vec<(String, Vec<u8>)> {
        vec![
            (
                "manifest.json".into(),
                format!(
                    "{{\"schema_version\":\"1.0\",\"computer_name\":{}}}",
                    json::string(pc)
                )
                .into_bytes(),
            ),
            (
                "Hardware_fixture.json".into(),
                format!("{{\"Ram\":{{\"Identity\":{}}}}}", json::string(identity)).into_bytes(),
            ),
            (
                "State_Summary.json".into(),
                br#"{"system":"ATTENTION","hardware":"PARTIAL"}"#.to_vec(),
            ),
        ]
    }
    #[test]
    fn comparison_never_accepts_other_machine_hardware_or_missing_measurements() {
        let a = materials("SYNTHETIC", "HW-A");
        let result = compare_materials(&a, &a, "SYNTHETIC").unwrap();
        assert!(result.contains("execution_status: недостаточно данных"));
        assert!(compare_materials(&a, &materials("OTHER", "HW-A"), "SYNTHETIC").is_err());
        assert!(compare_materials(&a, &materials("SYNTHETIC", "HW-B"), "SYNTHETIC").is_err());
        let mut missing = a.clone();
        missing.retain(|(n, _)| !n.starts_with("Hardware_"));
        assert!(compare_materials(&a, &missing, "SYNTHETIC").is_err());
        let mut schema = a.clone();
        schema[0].1 = br#"{"schema_version":"2.0","computer_name":"SYNTHETIC"}"#.to_vec();
        assert!(compare_materials(&a, &schema, "SYNTHETIC").is_err());
    }
}

pub fn status_label(code: &str) -> &str {
    match code {
        "ANALYZED" => "Анализ завершён",
        "PARTIAL" => "Выполнено частично; проверь пропуски",
        "COMPLETED_UNVERIFIED" => "Операция завершена; исправность не подтверждена",
        "HISTORY_LOADED" => "История загружена",
        "COMPARISON" => "Сравнение отчётов",
        "REMOVAL_VERIFIED" => "Удаление продукта подтверждено",
        "REBOOT_REQUIRED" => "Требуется ручная перезагрузка",
        "FAILED" => "Ошибка выполнения",
        "PRODUCT_ANALYZED" => {
            "Анализ выбранной программы завершён; отсутствие событий не доказывает исправность"
        }
        "INSTALLER_ANALYZED" => "Пакет проверен; установка не запускалась",
        "CLEANUP_COMPLETED" => "Очистка выбранных объектов завершена",
        "CHECK_COMPLETED" => "Проверка завершена; см. результат",
        "SYSTEM_CLEAN" | "DISK_CLEAN" => "Нарушений не найдено",
        "PROBLEMS_FOUND" => "Обнаружены нарушения",
        "SYSTEM_UNKNOWN" | "DISK_UNKNOWN" => "Результат проверки не подтверждён",
        "REPAIR_VERIFIED" => "Исправлено и проверено",
        "NEEDS_SCHEDULE" => "Том занят · можно запланировать проверку",
        "SCHEDULED" => "Запланировано · ожидается ручная перезагрузка",
        "SCHEDULE_UNVERIFIED" => "Результат проверки при загрузке не подтверждён",
        "BOOT_REPAIRED" => "CHKDSK при загрузке сообщил об исправлениях",
        "BOOT_CHECK_OBSERVED" => "Проверка при загрузке выполнена · результат не определён",
        "LOCAL_CHECKED" => "Локальная проверка завершена",
        "LOCAL_PARTIAL" => "Проверка Windows Update неполная",
        "UPDATE_SEARCHED" => "Поиск обновлений завершён",
        "CACHE_PRESERVED" => "Старый кэш сохранён; освобождено 0 байт",
        "NO_CACHE" => "Кэш загрузок отсутствует",
        "COMPONENT_ANALYZED" => "WinSxS: анализ завершён",
        "PREVIOUS_ANALYZED" => "Предыдущая Windows: оценка готова",
        "AWAITING_WINDOWS_CLEANUP" => "Ожидается удаление в параметрах Windows",
        "CLEANUP_VERIFIED" => "Удаление подтверждено",
        "SUCCESS_VERIFIED" => "Исправлено и проверено",
        "CANCELLED" => "Отменено",
        "BLOCKED" => "Запуск заблокирован",
        "VERIFICATION_FAILED" => "Выполнено; повторная проверка не завершена",
        "SPACE_COMPLETE" => "Анализ места завершён",
        "SPACE_PARTIAL" => "Анализ места неполный",
        "SPACE_CANCELLED" => "Анализ места отменён",
        "SPACE_ERROR" => "Ошибка анализа места",
        "TOOL_LAUNCHED" => "Запуск утилиты выполнен",
        "TOOL_LAUNCH_ERROR" => "Ошибка запуска утилиты",
        _ => "Результат не подтверждён",
    }
}

fn run_process(
    script: &str,
    cancel: &AtomicBool,
    mutating: bool,
    progress: Option<&LiveProgress>,
) -> Result<String, String> {
    use std::{
        io::{Read, Write},
        process::{Command, Stdio},
    };

    let mut command = Command::new("powershell.exe");
    let entry = "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false); & ([ScriptBlock]::Create([Console]::In.ReadToEnd()))";
    command
        .env_remove("PSModulePath")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
        ])
        .arg(crate::ps_exec::encoded_command(entry))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut guard = crate::engine::ProcessGuard::spawn(command).map_err(|e| e.to_string())?;
    let child = guard.child_mut();
    let stdout = child.stdout.take().ok_or("Нет канала результата")?;
    let stderr = child.stderr.take().ok_or("Нет канала ошибок")?;
    let progress = progress.cloned();
    let runner = std::thread::spawn(move || {
        let mut stdout = stdout;
        let mut bytes = Vec::new();
        let mut parsed = 0;
        let mut chunk = [0u8; 16384];
        loop {
            let n = stdout.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            let keep = n.min((16 * 1024 * 1024 + 1usize).saturating_sub(bytes.len()));
            bytes.extend_from_slice(&chunk[..keep]);
            if let Some(progress) = &progress
                && let Some(end) = chunk[..keep].iter().rposition(|&b| b == b'\n')
            {
                let end = bytes.len() - keep + end + 1;
                let text = String::from_utf8_lossy(&bytes[parsed..end]);
                for line in text
                    .lines()
                    .filter_map(|line| line.strip_prefix("WSD_REPAIR_PROGRESS "))
                {
                    if let Some(value) = json::parse(line.trim()) {
                        let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
                        if field(&value, "Phase") != p.phase {
                            p.percent = None;
                        }
                        p.phase = field(&value, "Phase").into();
                        if let Some(n) =
                            number(&value, "Percent").filter(|n| (0.0..=100.0).contains(n))
                        {
                            p.percent = Some(n as f32);
                        }
                    }
                }
                parsed = end;
            }
        }
        Ok::<_, std::io::Error>(bytes)
    });
    let err_reader = std::thread::spawn(move || {
        let mut stderr = stderr;
        let mut kept = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = stderr.read(&mut chunk) {
            if n == 0 {
                break;
            }
            let keep = n.min(65536usize.saturating_sub(kept.len()));
            kept.extend_from_slice(&chunk[..keep]);
        }
        String::from_utf8_lossy(&kept).trim().to_owned()
    });
    // A fixed entry point avoids the Windows process command-line limit (32,767 UTF-16 chars).
    let mut input = guard
        .child_mut()
        .stdin
        .take()
        .ok_or("Нет входного канала PowerShell")?;
    let sent = input.write_all(script.as_bytes());
    drop(input);
    let never = AtomicBool::new(false);
    let end = guard.wait_or_cancel(
        if mutating { &never } else { cancel },
        if mutating {
            None
        } else {
            Some(Duration::from_secs(300))
        },
    );
    drop(guard);
    let bytes = runner
        .join()
        .map_err(|_| "Чтение результата прервано")?
        .map_err(|e| e.to_string())?;
    let errors = err_reader.join().unwrap_or_default();
    let exit = end.map_err(|e| match e {
        crate::engine::WaitEnd::Cancelled => "Анализ отменён".into(),
        crate::engine::WaitEnd::TimedOut => "Истекло время анализа; результат неполный".into(),
        crate::engine::WaitEnd::Io(e) => e.to_string(),
    })?;
    if !exit.success() || sent.is_err() {
        return Err(format!("PowerShell: {exit}; {errors}"));
    }
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("Ответ превышает предел; исходные журналы сохранены".into());
    }
    let raw =
        String::from_utf8(bytes).map_err(|_| "Некорректная кодировка результата".to_owned())?;
    if !errors.is_empty() && parse(&raw).is_none() {
        return Err(errors);
    }
    Ok(raw)
}

#[cfg(test)]
mod process_tests {
    use super::*;
    #[test]
    fn read_worker_cancels_and_drains_oversized_output_without_deadlock() {
        if crate::ps_exec::test_host().is_none() {
            return;
        }
        let flag = Arc::new(AtomicBool::new(false));
        let signal = flag.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            signal.store(true, Ordering::SeqCst)
        });
        let started = Instant::now();
        assert!(
            run_process("Start-Sleep -Seconds 20", &flag, false, None)
                .unwrap_err()
                .contains("отменён")
        );
        t.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        let script = format!(
            "{}\\n[Console]::Write(('x' * (17*1024*1024)))",
            crate::ps_exec::PS_PRELUDE
        )
        .replace("\\n", "\n");
        assert!(
            run_process(&script, &AtomicBool::new(false), false, None)
                .unwrap_err()
                .contains("превышает")
        );
    }
}

pub fn plan_target(op: &Operation) -> String {
    match op {
        Operation::CheckVolume(v) | Operation::RepairVolume(v) | Operation::ScheduleVolume(v) => {
            v.clone()
        }
        Operation::MsiInstall(p) => format!("{} · {} · {}", p.name, p.product, p.path),
        Operation::MsiRepair(id) | Operation::MsiRemove(id) | Operation::AnalyzeProduct(id) => {
            id.clone()
        }
        Operation::ThumbnailCleanup(files) => format!("{} выбранных баз эскизов", files.len()),
        Operation::UpdateCache => {
            r"Windows\SoftwareDistribution\Download (старый кэш сохраняется)".into()
        }
        Operation::PreviousWindowsCleanup
        | Operation::VerifyPreviousWindows
        | Operation::PreviousAnalysis => "Windows.old".into(),
        Operation::ComponentResetBase => "WinSxS · ResetBase".into(),
        Operation::ComponentCleanup => {
            "Хранилище компонентов текущей Windows, без ResetBase".into()
        }
        _ => op.label().into(),
    }
}

#[cfg(test)]
mod completion_tests {
    use super::*;
    #[test]
    fn selected_product_analysis_is_readonly_and_guid_bound() {
        assert!(
            !Operation::AnalyzeProduct("{12345678-1234-1234-1234-123456789ABC}".into()).mutating()
        );
        for id in ["", "name", "*", "{123};Remove-Item"] {
            assert!(!Operation::AnalyzeProduct(id.into()).valid());
        }
    }
    #[test]
    fn explicit_plan_names_the_real_target() {
        assert_eq!(plan_target(&Operation::RepairVolume("D:".into())), "D:");
        assert!(plan_target(&Operation::UpdateCache).contains("Download"));
    }
}
