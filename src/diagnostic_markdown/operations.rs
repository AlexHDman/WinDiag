#[cfg(test)]
use super::EvidenceFile;
use super::{Cell, Note};
use serde::Serialize;
use std::io::{self, Write};

pub(super) const SHARED: &str = "SESSION";
const UNASSIGNED: &str = "UNASSIGNED";
pub(crate) const HISTORICAL_REPAIR: &str = "HISTORICAL_REPAIR";
pub(crate) const CURRENT_OPERATION: &str = "CURRENT_OPERATION";

#[derive(Serialize, PartialEq, Eq)]
pub(super) struct Operation {
    pub id: String,
    pub mode: &'static str,
    pub started: String,
    pub finished: Option<String>,
    pub state: &'static str,
    pub coverage: &'static str,
    provenance: &'static str,
}

impl Operation {
    pub fn started(id: String, mode: &'static str) -> Self {
        Self {
            id,
            mode,
            started: super::stamp(),
            finished: None,
            state: "RUNNING",
            coverage: "UNKNOWN",
            provenance: "LIVE_DISPATCH",
        }
    }

    pub fn close(&mut self, state: &'static str) {
        self.state = state;
        self.finished = Some(super::stamp());
    }
}

fn shared(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if [
        "storageobservation_",
        "storageanalysis.json",
        "storage_inventory",
        "ssd_benchmark_",
        "storage_correlation",
        "ram_details",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    matches!(
        name.to_ascii_lowercase().as_str(),
        "computer_passport.json"
            | "bios_identity.json"
            | "bios_update.txt"
            | "session_journal.txt"
            | "logs/session_journal.txt"
            | "manifest.json"
            | "startup_graphics.log"
            | "storagehistory_export.json"
            | "winstatediagstoragehistory.json"
            | "ssd_benchmark_history.log"
    )
}

pub(super) fn export_artifact(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".ai.md")
}

pub(super) fn live_scope<'a>(name: &str, operations: &'a [Operation]) -> &'a str {
    if shared(name) {
        return SHARED;
    }
    let lower = name.to_ascii_lowercase();
    let independent = [
        "sensor_snapshot",
        "ssd_benchmark",
        "repair",
        "maintenance",
        "cleanup",
        "intellibsod",
        "storagehistory",
        "winrepair",
    ];
    if independent.iter().any(|prefix| lower.starts_with(prefix)) {
        return UNASSIGNED;
    }
    operations
        .last()
        .filter(|op| op.state == "RUNNING" || super::rollup(name))
        .map_or(UNASSIGNED, |op| op.id.as_str())
}

#[cfg(test)]
pub(super) fn from_archive(files: &[EvidenceFile]) -> Vec<Operation> {
    use serde_json::Value;
    let mut operations = Vec::new();
    for file in files {
        if !file.name.starts_with("EXPC_") || !file.name.ends_with(".json") {
            continue;
        }
        let Ok(value) = serde_json::from_slice::<Value>(
            file.bytes
                .strip_prefix(&[0xEF, 0xBB, 0xBF])
                .unwrap_or(&file.bytes),
        ) else {
            continue;
        };
        let Some(started) = value
            .get("StartedAt")
            .and_then(Value::as_str)
            .filter(|s| legacy_minute(s).is_some())
        else {
            continue;
        };
        let finished = value
            .get("GeneratedAt")
            .and_then(Value::as_str)
            .filter(|s| legacy_minute(s).is_some());
        let state = match value.get("ExecutionStatus").and_then(Value::as_str) {
            Some("COMPLETED" | "COMPLETE" | "OK") if finished.is_some() => "COMPLETED",
            Some("ERROR" | "FAILED" | "COMPLETED_WITH_ERRORS") => "COLLECTION_ERROR",
            Some("CANCELLED") => "CANCELLED",
            _ => "UNKNOWN",
        };
        let mode = match value.get("Mode") {
            Some(mode)
                if mode.as_u64() == Some(1)
                    || matches!(mode.as_str(), Some("Standard" | "STANDARD")) =>
            {
                "STANDARD"
            }
            Some(mode)
                if mode.as_u64() == Some(2)
                    || matches!(mode.as_str(), Some("CustomDeepChecks" | "CUSTOM")) =>
            {
                "CUSTOM"
            }
            Some(mode)
                if mode.as_u64() == Some(3) || matches!(mode.as_str(), Some("Full" | "FULL")) =>
            {
                "FULL"
            }
            _ => "UNKNOWN",
        };
        let id = format!("archive:{started}");
        if !operations.iter().any(|op: &Operation| op.id == id) {
            operations.push(Operation {
                id,
                mode,
                started: started.to_owned(),
                finished: finished.map(str::to_owned),
                state,
                coverage: coverage(value.get("CoverageStatus").and_then(Value::as_str)),
                provenance: "ARCHIVE_EXPC_TIMESTAMP",
            });
        }
    }
    operations.sort_by(|first, second| first.started.cmp(&second.started));
    operations
}

#[cfg(test)]
fn legacy_minute(text: &str) -> Option<(String, String)> {
    let prefix = text.get(..16)?;
    let numbers = prefix.as_bytes();
    if !numbers.iter().enumerate().all(|(index, b)| match index {
        4 | 7 => *b == b'-',
        10 => *b == b'T' || *b == b' ',
        13 => *b == b':',
        _ => b.is_ascii_digit(),
    }) {
        return None;
    }
    Some((
        format!("{}.{}.{}", &prefix[8..10], &prefix[5..7], &prefix[2..4]),
        format!("{}-{}", &prefix[11..13], &prefix[14..16]),
    ))
}

#[cfg(test)]
pub(super) fn archived_scope(file: &EvidenceFile, operations: &[Operation]) -> String {
    if shared(&file.name) {
        return SHARED.to_owned();
    }
    let find_for = |minute: &(String, String)| {
        let (date, clock) = minute;
        let dotted = format!("{date}_{clock}");
        let dashed = dotted.replace('.', "-");
        file.name.contains(&dotted) || file.name.contains(&dashed)
    };
    let mut candidates = operations
        .iter()
        .filter(|op| legacy_minute(&op.started).as_ref().is_some_and(find_for));
    if let Some(operation) = candidates.next()
        && candidates.next().is_none()
        && !file
            .name
            .to_ascii_lowercase()
            .starts_with("hardware_sensors")
    {
        return operation.id.clone();
    }
    UNASSIGNED.to_owned()
}

pub(super) fn coverage(value: Option<&str>) -> &'static str {
    match value {
        Some("FULL" | "COMPLETE" | "COMPLETED") => "FULL",
        Some("LIMITED" | "PARTIAL" | "INCOMPLETE") => "LIMITED",
        Some("FAILED" | "ERROR" | "UNAVAILABLE") => "UNAVAILABLE",
        _ => "UNKNOWN",
    }
}

pub(super) fn render(
    out: &mut impl Write,
    operations: &[Operation],
    notes: &[&Note],
) -> io::Result<()> {
    writeln!(out, "### История операций\n")?;
    writeln!(
        out,
        "| Operation ID | Режим | Начало | Окончание | Состояние | Покрытие | Источников | Основание |\n| --- | --- | --- | --- | --- | --- | ---: | --- |"
    )?;
    for operation in operations {
        let count = notes
            .iter()
            .filter(|note| note.operation == operation.id)
            .count();
        writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {count} | {} |",
            Cell(&operation.id),
            Cell(operation.mode),
            Cell(&operation.started),
            Cell(operation.finished.as_deref().unwrap_or("—")),
            operation.state,
            operation.coverage,
            operation.provenance
        )?;
    }
    let shared = notes.iter().filter(|note| note.operation == SHARED).count();
    let historical = notes
        .iter()
        .filter(|note| note.operation == HISTORICAL_REPAIR)
        .count();
    let unassigned = notes
        .iter()
        .filter(|note| note.operation == UNASSIGNED)
        .count();
    writeln!(
        out,
        "\nОбщих источников сессии: {shared}. Источников истории ремонта: {historical}. Принадлежность операции не подтверждена: {unassigned}. Карта наблюдений — §30.\n"
    )
}

// Isolated replay only. Restore a single complete receipt from the 1.49
// archive. Never infer a FULL boundary from the time of the oldest event.
#[cfg(test)]
impl super::Report {
    pub(super) fn restore_dispatch(&mut self, files: &[EvidenceFile]) {
        let mut ops = from_archive(files);
        let [op] = ops.as_mut_slice() else {
            return;
        };
        if op.state != "COMPLETED" {
            return;
        }
        let Some(manifest) = files
            .iter()
            .find(|f| f.name == "manifest.json")
            .and_then(|f| serde_json::from_slice::<serde_json::Value>(&f.bytes).ok())
        else {
            return;
        };
        let Some(id) = manifest["operation_id"].as_str() else {
            return;
        };
        if !id.starts_with(&format!("{}:op-", self.session.session_id)) {
            return;
        }
        let Some(source) = files
            .iter()
            .find(|f| f.name == "AI.md")
            .and_then(|f| std::str::from_utf8(&f.bytes).ok())
        else {
            return;
        };
        let mut rows = source
            .lines()
            .map(|s| {
                s.trim()
                    .trim_matches('|')
                    .split('|')
                    .map(str::trim)
                    .collect::<Vec<_>>()
            })
            .filter(|r| {
                r.len() == 8
                    && r[0] == id
                    && r[1] == op.mode
                    && r[4] == "COMPLETED"
                    && r[7] == "LIVE_DISPATCH"
            });
        let Some(row) = rows.next() else {
            return;
        };
        if rows.next().is_some() {
            return;
        }
        let (Some(start), Some(end), Some(inner_start), Some(inner_end)) = (
            super::local_clock(row[2]),
            super::local_clock(row[3]),
            super::local_clock(&op.started),
            op.finished.as_deref().and_then(super::local_clock),
        ) else {
            return;
        };
        if !(start <= inner_start && inner_start <= inner_end && inner_end <= end) {
            return;
        }
        let scope = files
            .iter()
            .filter(|f| archived_scope(f, std::slice::from_ref(op)) == op.id)
            .map(|f| f.name.clone())
            .collect();
        op.id = id.into();
        op.started = row[2].into();
        op.finished = Some(row[3].into());
        op.provenance = "ARCHIVE_LIVE_DISPATCH";
        self.remember_contribution(scope, Some(id.into()));
        self.operations = ops;
        self.completed = true;
    }
}
