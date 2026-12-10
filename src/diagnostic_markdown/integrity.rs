//! Publication plan and on-disk validation for the engineering Markdown format.
use super::{Cell, Coverage, HEADINGS, Note, PrimaryEvidence, Published, Report, binary_purpose};
use crate::content_hash::{self, Sha256};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::Path,
};

pub(super) const END: &str = "<!-- EXPC_WINDIAG_REPORT_END -->";
const MAP: &str = "<!-- EXPC_WINDIAG_SOURCE_MAP -->";
const TABLE: &str = "| Source | Original size | SHA256 | Records available | Records exported | Export status | Reason for exclusions | Operation | Evidence |";
const SEPARATOR: &str = "| --- | ---: | --- | ---: | ---: | --- | --- | --- | --- |";

#[derive(Serialize)]
struct Source<'a> {
    id: usize,
    observation: u64,
    name: &'a str,
    operation: &'a str,
    original_sha256: &'a str,
    bytes: usize,
    encoding: &'a str,
    adapter: &'a str,
    sections: Vec<usize>,
    available: Option<usize>,
    exported: Option<usize>,
    omitted: Option<usize>,
    masked_fields: usize,
    status: &'static str,
    reason: &'static str,
    payload: Option<usize>,
}

#[derive(Serialize)]
struct Payload<'a> {
    id: usize,
    bytes: usize,
    sha256: String,
    language: &'a str,
    #[serde(skip)]
    evidence: &'a PrimaryEvidence,
}

pub(super) struct Plan<'a> {
    pub notes: Vec<&'a Note>,
    pub snapshot_id: String,
    pub timestamp: String,
    pub status: &'static str,
    applicable: usize,
    pub incomplete: usize,
    pub limited_run: bool,
    rows: Vec<Source<'a>>,
    table: Vec<String>,
    payloads: Vec<Payload<'a>>,
    manifest: String,
}

impl<'a> Plan<'a> {
    pub fn new(report: &'a Report, snapshot_id: String, timestamp: String) -> io::Result<Self> {
        let mut notes: Vec<_> = report
            .previous
            .iter()
            .chain(report.records.values())
            .collect();
        notes.sort_by_key(|n| (n.observation, &n.name));
        let applicable = notes
            .iter()
            .filter(|n| n.data.coverage.applicable())
            .count();
        let incomplete = notes.iter().filter(|n| n.data.coverage.is_loss()).count();
        let limited_run = report.problem
            || report.running_snapshot
            || report.operations.last().is_some_and(|op| {
                matches!(op.state, "RUNNING" | "CANCELLED" | "COLLECTION_ERROR")
                    || matches!(op.coverage, "LIMITED" | "UNAVAILABLE")
            });
        let status = if notes.is_empty() || incomplete > 0 || limited_run {
            "PARTIAL"
        } else {
            "FULL"
        };
        let mut seen = BTreeMap::new();
        let mut payloads = Vec::new();
        let mut rows = Vec::new();
        let mut table = Vec::new();
        for (index, note) in notes.iter().enumerate() {
            let data = &note.data;
            let mut duplicate = false;
            let payload = if let Some(primary) = &data.primary {
                let key = (
                    note.digest.as_str(),
                    primary.language,
                    primary.text.as_str(),
                );
                if let Some(id) = seen.get(&key) {
                    duplicate = true;
                    Some(*id)
                } else {
                    let id = payloads.len() + 1;
                    seen.insert(key, id);
                    payloads.push(Payload {
                        id,
                        bytes: primary.text.len(),
                        sha256: content_hash::sha256(primary.text.as_bytes())?,
                        language: primary.language,
                        evidence: primary,
                    });
                    Some(id)
                }
            } else {
                None
            };
            let status = data.integrity(duplicate);
            let reason = match status {
                "DEDUPLICATED" => {
                    "Исходные байты идентичны ранее приведённому блоку; тот же SHA256"
                }
                "REDACTED" => "Чувствительные значения скрыты; остальные поля сохранены",
                "BINARY_REFERENCE" => binary_purpose(&note.name),
                _ => data.coverage.label(),
            };
            let (available, exported, omitted) =
                data.accounted()
                    .map_or((None, None, None), |(total, direct, grouped, missing)| {
                        (Some(total), Some(direct + grouped), Some(missing))
                    });
            let display = |value: Option<usize>| value.map_or("—".into(), |n| n.to_string());
            let evidence_link =
                payload.map_or("—".into(), |id| format!("[§29:{id}](#wd-evidence-{id})"));
            table.push(format!(
                "| {} | {} | {} | {} | {} | {status} | {} · {} · {} | {} | {evidence_link} |",
                Cell(&note.name),
                note.bytes,
                note.digest,
                display(available),
                display(exported),
                Cell(reason),
                Cell(&data.encoding),
                data.adapter,
                Cell(&note.operation),
            ));
            rows.push(Source {
                id: index + 1,
                observation: note.observation,
                name: &note.name,
                operation: &note.operation,
                original_sha256: &note.digest,
                bytes: note.bytes,
                encoding: &data.encoding,
                adapter: data.adapter,
                sections: data.blocks.keys().copied().collect(),
                available,
                exported,
                omitted,
                masked_fields: data.removed_fields,
                status,
                reason,
                payload,
            });
        }
        let manifest = serde_json::to_string(&serde_json::json!({
            "schema": "windiag.ai.md/3",
            "session": report.session.session_id,
            "snapshot_id": snapshot_id,
            "captured_at": timestamp,
            "diagnostic_snapshot": report.diagnostic_snapshot,
            "operations": report.operations,
            "sources": rows,
            "payloads": payloads,
        }))?;
        Ok(Self {
            notes,
            snapshot_id,
            timestamp,
            status,
            applicable,
            incomplete,
            limited_run,
            rows,
            table,
            payloads,
            manifest,
        })
    }

    fn marker(payload: &Payload<'_>) -> String {
        format!(
            "<!-- EXPC_WINDIAG_PAYLOAD {} {} {} -->",
            payload.id, payload.bytes, payload.sha256
        )
    }

    pub fn attachments(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "### Полные первичные текстовые доказательства\n")?;
        let mut seen = std::collections::BTreeSet::new();
        for (row, note) in self.rows.iter().zip(&self.notes) {
            let Some(id) = row.payload else {
                continue;
            };
            if seen.insert(id) {
                let payload = &self.payloads[id - 1];
                writeln!(
                    out,
                    "\n<a id=\"wd-evidence-{id}\"></a>\n{}",
                    Self::marker(payload)
                )?;
                Self::source_heading(out, note)?;
                super::write_fenced(out, payload.evidence)?;
            } else {
                Self::source_heading(out, note)?;
                writeln!(
                    out,
                    "Идентичные исходные байты. Блок [§29:{id}](#wd-evidence-{id})."
                )?;
            }
        }
        Ok(())
    }

    fn source_heading(out: &mut impl Write, note: &Note) -> io::Result<()> {
        writeln!(
            out,
            "\n#### {} · наблюдение {}\n\nSHA256: {}\n",
            Cell(&note.name),
            note.observation,
            note.digest
        )
    }

    pub fn coverage(&self, out: &mut impl Write, phase: &str, manual_zip: bool) -> io::Result<()> {
        writeln!(out, "### Export Integrity\n")?;
        writeln!(
            out,
            "Export Integrity: **{phase}**. Источников: {}. Текстовых: {}. Неполных: {}.\n",
            self.rows.len(),
            self.applicable,
            self.incomplete
        )?;
        if phase == "FULL" {
            writeln!(out, "Export: **COMPLETE**.\n")?;
        }
        if self.limited_run {
            writeln!(
                out,
                "Операция ещё выполняется, прервана или имеет ограниченное покрытие. Состояния приведены в §03.\n"
            )?;
        }
        writeln!(
            out,
            "Технический ZIP {}. Карта включает каждое наблюдение.\n",
            if manual_zip {
                "формируется по запросу"
            } else {
                "хранит оригиналы"
            }
        )?;
        writeln!(out, "{TABLE}\n{SEPARATOR}")?;
        for row in &self.table {
            writeln!(out, "{row}")?;
        }
        for (row, note) in self.rows.iter().zip(&self.notes) {
            if note.data.coverage == Coverage::Binary {
                writeln!(
                    out,
                    "- {} · {} байт · SHA256 {} · {}",
                    Cell(row.name),
                    row.bytes,
                    row.original_sha256,
                    binary_purpose(row.name)
                )?;
            }
        }
        writeln!(
            out,
            "\n{MAP}\n\u{60}\u{60}\u{60}json\n{}\n\u{60}\u{60}\u{60}\n",
            self.manifest
        )
    }

    pub fn verify(&self, file: &File, phase: &str) -> io::Result<()> {
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut heading = 0;
        let mut payloads = BTreeMap::new();
        let mut seen_status = false;
        let mut seen_map = false;
        let mut seen_table = false;
        let mut seen_complete = false;
        while next(&mut reader, &mut line)? {
            let value = line.trim_end_matches('\n');
            if value.starts_with("## ") {
                let expected = HEADINGS
                    .get(heading)
                    .map(|title| format!("## {heading:02}. {title}"));
                if expected.as_deref() != Some(value) {
                    return Err(invalid("Unexpected or missing section"));
                }
                heading += 1;
            } else if value.starts_with("<!-- EXPC_WINDIAG_PAYLOAD ") {
                let id = value
                    .split_ascii_whitespace()
                    .nth(2)
                    .and_then(|v| v.parse::<usize>().ok())
                    .ok_or_else(|| invalid("Invalid primary payload identifier"))?;
                let payload = id
                    .checked_sub(1)
                    .and_then(|index| self.payloads.get(index))
                    .ok_or_else(|| invalid("Unknown primary payload"))?;
                if heading != 30
                    || value != Self::marker(payload)
                    || payloads.insert(id, ()).is_some()
                {
                    return Err(invalid("Unexpected primary payload"));
                }
                let note = self
                    .rows
                    .iter()
                    .zip(&self.notes)
                    .find_map(|(row, note)| (row.payload == Some(id)).then_some(*note))
                    .ok_or_else(|| invalid("Primary payload has no source"))?;
                let mut expected = Vec::new();
                Self::source_heading(&mut expected, note)?;
                expect_bytes(&mut reader, &expected)?;
                let fence = super::payload_fence(&payload.evidence.text);
                expect_bytes(
                    &mut reader,
                    format!("{fence}{}\n", payload.language).as_bytes(),
                )?;
                expect_bytes(&mut reader, payload.evidence.text.as_bytes())?;
                if !payload.evidence.text.ends_with('\n') {
                    expect_bytes(&mut reader, b"\n")?;
                }
                expect_bytes(&mut reader, format!("{fence}\n").as_bytes())?;
            } else if value == TABLE {
                if heading != 31 || seen_table {
                    return Err(invalid("Unexpected source table"));
                }
                seen_table = true;
                expect_bytes(&mut reader, format!("{SEPARATOR}\n").as_bytes())?;
                for row in &self.table {
                    expect_bytes(&mut reader, row.as_bytes())?;
                    expect_bytes(&mut reader, b"\n")?;
                }
            } else if value == MAP {
                if !seen_table || seen_map {
                    return Err(invalid("Unexpected source map"));
                }
                seen_map = true;
                expect_bytes(&mut reader, b"\x60\x60\x60json\n")?;
                expect_bytes(&mut reader, self.manifest.as_bytes())?;
                expect_bytes(&mut reader, b"\n\x60\x60\x60\n")?;
            } else if value.starts_with("Export Integrity: ") {
                if heading != 31
                    || seen_status
                    || !value.starts_with(&format!("Export Integrity: **{phase}**."))
                {
                    return Err(invalid("Incorrect integrity status"));
                }
                seen_status = true;
            } else if value == "Export: **COMPLETE**." {
                if phase != "FULL" || seen_complete || heading != 31 {
                    return Err(invalid("Unexpected COMPLETE status"));
                }
                seen_complete = true;
            } else if value == END {
                if !reader.fill_buf()?.is_empty() {
                    return Err(invalid("Data follows the completion marker"));
                }
                if heading == HEADINGS.len()
                    && seen_table
                    && seen_map
                    && seen_status
                    && payloads.len() == self.payloads.len()
                    && seen_complete == (phase == "FULL")
                {
                    return Ok(());
                }
                return Err(invalid("Document evidence or sections are incomplete"));
            }
        }
        Err(invalid("Missing final completion marker"))
    }
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn next(reader: &mut impl BufRead, line: &mut String) -> io::Result<bool> {
    line.clear();
    reader.read_line(line).map(|size| size != 0)
}

fn expect_bytes(reader: &mut impl Read, expected: &[u8]) -> io::Result<()> {
    let mut bytes = [0u8; 8192];
    for chunk in expected.chunks(bytes.len()) {
        reader.read_exact(&mut bytes[..chunk.len()])?;
        if chunk != &bytes[..chunk.len()] {
            return Err(invalid(
                "On-disk report does not match the expected evidence",
            ));
        }
    }
    Ok(())
}

pub(super) struct HashWriter {
    file: File,
    hash: Sha256,
}
impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.file.write(bytes)?;
        self.hash.update(&bytes[..written])?;
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub(super) fn stage(
    path: &Path,
    plan: &Plan<'_>,
    phase: &str,
    replace_stage: bool,
    render: impl FnOnce(&mut BufWriter<HashWriter>) -> io::Result<()>,
) -> io::Result<(File, Published)> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(!replace_stage)
        .truncate(replace_stage)
        .open(path)?;
    let mut writer = BufWriter::with_capacity(
        64 * 1024,
        HashWriter {
            file,
            hash: Sha256::new()?,
        },
    );
    render(&mut writer)?;
    writer.flush()?;
    let HashWriter { file, hash } = writer.into_inner().map_err(|e| e.into_error())?;
    file.sync_all()?;
    let bytes = file.metadata()?.len();
    drop(file);
    let expected_hash = hash.finish()?;
    // Keep a read handle open without FILE_SHARE_WRITE through the commit point.
    let file = protected_read(path)?;
    plan.verify(&file, phase)?;
    let hash = content_hash::sha256(protected_read(path)?)?;
    if hash != expected_hash {
        return Err(invalid("Report bytes changed after synchronization"));
    }
    Ok((
        file,
        Published {
            hash,
            bytes,
            sources: plan.rows.len(),
            incomplete: plan.incomplete,
            limit: plan.limited_run,
            status: phase.to_owned(),
            snapshot_id: plan.snapshot_id.clone(),
            captured_at: plan.timestamp.clone(),
        },
    ))
}

pub(super) fn protected_read(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ};
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(path)
}
