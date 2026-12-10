use super::{ApplicationEvidence, Kind, cache, time, timeline};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct Checkpoint {
    pub when: String,
    pub description: String,
    pub source: String,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct PeriodComparison {
    pub marker: String,
    pub seconds_each: i64,
    pub before_start: Option<i64>,
    pub after_end: Option<i64>,
    pub coverage: &'static str,
    pub before: Option<BTreeMap<Kind, usize>>,
    pub after: Option<BTreeMap<Kind, usize>>,
    pub signatures_returned: usize,
}

fn root() -> io::Result<std::path::PathBuf> {
    let id = crate::access::local_installation_id()
        .map_err(|_| io::Error::other("Windows installation identity unavailable"))?;
    let folder = cache::root()?.join(format!("checkpoints-{id}"));
    match fs::create_dir(&folder) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    super::wer::plain_directory(&folder)?;
    Ok(folder)
}

pub(super) fn history() -> Vec<Checkpoint> {
    let mut entries = Vec::new();
    if let Ok(paths) = root().and_then(fs::read_dir) {
        for entry in paths.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_file())
                && let Ok(marker) = read_marker(&entry.path())
            {
                entries.push(marker);
            }
        }
    }
    let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
    if !computer.is_empty() {
        for root in crate::repair_history::roots() {
            if super::wer::plain_directory(&root).is_err() {
                continue;
            }
            let Ok(folders) = fs::read_dir(root) else {
                continue;
            };
            for entry in folders.flatten() {
                if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let path = entry.path();
                if super::wer::plain_directory(&path).is_err() {
                    continue;
                }
                let Some(raw) = bounded_text(&path.join("operation.json")) else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    continue;
                };
                let field = |key| value.get(key).and_then(serde_json::Value::as_str);
                if field("computer").is_some_and(|name| name.eq_ignore_ascii_case(&computer))
                    && let Some(when) = field("started_at")
                    && time::unix(when).is_some()
                {
                    entries.push(Checkpoint {
                        when: when.into(),
                        description: field("check")
                            .unwrap_or("Repair")
                            .chars()
                            .take(80)
                            .collect(),
                        source: "REPAIR_STARTED_HISTORY".into(),
                    });
                }
            }
        }
    }
    entries.sort_by_key(|entry| std::cmp::Reverse(time::unix(&entry.when)));
    entries.dedup_by(|a, b| {
        a.when == b.when && a.description == b.description && a.source == b.source
    });
    entries
}

fn bounded_text(path: &Path) -> Option<String> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > (128 << 10) || meta.file_attributes() & 0x400 != 0 {
        return None;
    }
    let mut result = String::new();
    file.take((128 << 10) + 1)
        .read_to_string(&mut result)
        .ok()?;
    Some(result.trim_start_matches('\u{feff}').to_string())
}

fn read_marker(path: &Path) -> io::Result<Checkpoint> {
    let value = bounded_text(path).ok_or_else(|| io::Error::other("checkpoint unavailable"))?;
    let marker: Checkpoint = serde_json::from_str(&value).map_err(io::Error::other)?;
    if marker.source != "LOCAL_MARKER" || time::unix(&marker.when).is_none() {
        return Err(io::Error::other("checkpoint is invalid"));
    }
    Ok(marker)
}

pub(super) fn add(when: &str, description: &str) -> io::Result<Checkpoint> {
    let when = when.trim();
    let description = description.trim();
    if time::unix(when).is_none() || description.is_empty() || description.chars().count() > 240 {
        return Err(io::Error::other("date or description is invalid"));
    }
    let marker = Checkpoint {
        when: when.into(),
        description: description.into(),
        source: "LOCAL_MARKER".into(),
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let path = root()?.join(format!("{}-{stamp}.json", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    serde_json::to_writer(&mut file, &marker).map_err(io::Error::other)?;
    file.flush()?;
    file.sync_all()?;
    Ok(marker)
}

pub(super) fn compare(
    marker: &Checkpoint,
    incidents: &[timeline::CrashIncident],
    app: &ApplicationEvidence,
) -> PeriodComparison {
    let pivot = time::unix(&marker.when).unwrap_or(0);
    let start = time::unix(&app.observed_from);
    let end = time::unix(&app.observed_to);
    let threshold = time::unix(&app.log_cleared_at).unwrap_or(0);
    let seconds = start.zip(end).map_or(0, |(start, end)| {
        (pivot - start.max(threshold))
            .min(end - pivot)
            .clamp(0, 30 * 86400)
    });
    let verified = seconds > 0
        && marker.source == "LOCAL_MARKER"
        && app.state == "COLLECTED"
        && app.system_state == "COLLECTED";
    let mut result = PeriodComparison {
        marker: marker.when.clone(),
        seconds_each: seconds,
        before_start: (seconds > 0).then_some(pivot - seconds),
        after_end: (seconds > 0).then_some(pivot + seconds),
        coverage: if verified {
            "COMPARABLE_WINDOW"
        } else {
            "PARTIAL_OR_UNCONFIRMED"
        },
        before: None,
        after: None,
        signatures_returned: 0,
    };
    if !verified {
        return result;
    }
    let before: Vec<_> = incidents
        .iter()
        .filter(|e| {
            e.local
                && e.epoch()
                    .is_some_and(|date| (pivot - seconds..pivot).contains(&date))
        })
        .collect();
    let after: Vec<_> = incidents
        .iter()
        .filter(|e| {
            e.local
                && e.epoch()
                    .is_some_and(|date| (pivot..=pivot + seconds).contains(&date))
        })
        .collect();
    let source_ok = |key: &str| {
        app.auxiliary_state
            .get(key)
            .is_some_and(|s| matches!(s.as_str(), "COLLECTED" | "EMPTY" | "ABSENT"))
    };
    let covered = [
        (Kind::Kernel, source_ok("Shutdown and BugCheck")),
        (Kind::UnexpectedShutdown, source_ok("Shutdown and BugCheck")),
        (
            Kind::ApplicationCrash,
            source_ok("Application Error, Hang and WER"),
        ),
        (
            Kind::ApplicationHang,
            source_ok("Application Error, Hang and WER"),
        ),
        (Kind::HardwareError, source_ok("WHEA / CPER")),
        (
            Kind::LiveKernel,
            source_ok("Application Error, Hang and WER") && source_ok("Live kernel reports"),
        ),
    ];
    if covered.iter().any(|(_, ready)| !*ready) {
        result.coverage = "PARTIAL_PER_SOURCE";
    }
    let count = |subset: &[&timeline::CrashIncident]| {
        let mut out: BTreeMap<_, _> = covered
            .iter()
            .filter(|(_, ok)| *ok)
            .map(|(kind, _)| (*kind, 0))
            .collect();
        for incident in subset {
            if let Some(value) = out.get_mut(&incident.kind) {
                *value += 1;
            }
        }
        out
    };
    let signatures: std::collections::BTreeSet<_> =
        before.iter().filter_map(|e| e.signature.as_ref()).collect();
    result.signatures_returned = after
        .iter()
        .filter_map(|e| e.signature.as_ref())
        .filter(|s| signatures.contains(s))
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    result.before = Some(count(&before));
    result.after = Some(count(&after));
    result
}
