#[path = "app_reliability.rs"]
mod reliability_ui;
#[path = "app_repair.rs"]
mod repair_ui;
use crate::cryptopro;
use crate::deep_checks::{self, CheckResult, DeepCheck, DeepCheckOutcome};
use crate::details;
use crate::driver_audit::{self, AuditReport, Category, Severity};
use crate::engine::{
    self, DeepChecks, DiagnosticMode, EXPC_DEEP_FLAGS, EXPC_STEP_COUNT, EXPC_STEP_LABELS,
    EngineEvent, HardwareEvent, HardwareViewRequest, SessionRequest, Stage,
};
use crate::events;
use crate::i18n::{self, Language};
use crate::nvme_health;
use crate::report_package::{
    self, EvidenceFile, SessionIdentity, SessionPackage, SharedPackage, evidence_stamp,
    identity_date,
};
use crate::ssd_history::{self, HistoryEntry};
use crate::storage_benchmark::{self, DiagnosticProgress, StorageDiagnosticSummary};
use crate::storage_health;
use crate::storage_topology::{self, DiskCandidate};
use crate::ui::capture::ReferenceMode;
use crate::ui::dashboard::{self, Controls};
use crate::ui::tokens::{ACTIVE_DIAGNOSTICS_STROKE, CANVAS_H, CANVAS_W, color as c};
use crate::ui::vm::{
    Action, CryptoVm, DashboardVm, DeviceIcon, DiskEntryVm, DriverRow, DriversVm, JournalLine,
    MetaRow, ModuleRow, ModuleState, OperationVm, OverallVm, ResultVm, RowState, SsdVm,
    StageFinding, StageRow, StartVm, Tone,
};
use crate::ui::vm::{
    AnalysisProgressVm, CrashVm, GpoVm, InfoRow, InstallVm, Page, SensorCell, SensorChip,
    SensorMatrixRow, SensorRefRow, SensorsVm, StageMark, SystemStateVm, TestBlockVm, TestVm,
};
use crate::ui::{self, fixture, fonts, sysinfo};
use crate::{crash_dump, gpo_admx, incidents, passport, sensors};
use egui::RichText;
use egui::{Rect, vec2};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------
// Theme: only what the few real egui widgets (text fields, tooltips, the
// raw-passes window, scrollbars) need; all dashboard geometry and colour is
// painted from `ui::tokens`.
// ---------------------------------------------------------------------

pub(crate) fn apply_theme(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Dark);
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = c::BG_ROOT;
    visuals.window_fill = c::BG_CARD;
    visuals.window_stroke = ACTIVE_DIAGNOSTICS_STROKE;
    visuals.extreme_bg_color = c::BG_FIELD;
    visuals.faint_bg_color = c::BG_ROW;
    visuals.selection.bg_fill = c::BLUE_PRIMARY;
    visuals.selection.stroke = egui::Stroke::new(1.0, c::TEXT_PRIMARY);
    visuals.hyperlink_color = c::BLUE_ACCENT;
    visuals.override_text_color = Some(c::TEXT_PRIMARY);
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, c::BORDER_INNER);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, c::TEXT_SECONDARY);
    #[cfg(feature = "satin-soft")]
    crate::ui::soft::widgets(&mut visuals);
    ctx.set_visuals_of(egui::Theme::Dark, visuals);
}

// ---------------------------------------------------------------------
// Journal entries carry a local receive timestamp (UI-side only).
// ---------------------------------------------------------------------

struct JournalEntry {
    timestamp: String,
    message: String,
}

/// Remaining automatic retest delay, rounded up until the actual deadline.
fn retest_seconds_left(until: Instant, now: Instant) -> u64 {
    let left = until.saturating_duration_since(now);
    left.as_secs()
        .saturating_add(u64::from(left.subsec_nanos() > 0))
}

const JOURNAL_LIMIT: usize = 200;
/// Memory bound of the complete session journal. Far above any real
/// session; only past it are the oldest lines dropped (and counted).
const JOURNAL_SESSION_CAP: usize = 100_000;

/// v0.3.7: the one authoritative journal of this application session.
/// The dashboard shows a presentation window over it (`dashboard_lines`);
/// the full-journal viewer, Save and Copy use every line (`full_text`).
/// Clear and a new diagnostic run only move the dashboard window — the
/// session journal, and every report/evidence file on disk, stay intact.
#[derive(Default)]
struct SessionJournal {
    entries: Vec<JournalEntry>,
    /// First entry the dashboard card may show (moved by Clear/new run).
    view_start: usize,
    /// Oldest lines dropped past `JOURNAL_SESSION_CAP` (normally 0).
    dropped: usize,
}

impl SessionJournal {
    fn push(&mut self, message: String) {
        self.entries.push(JournalEntry {
            timestamp: sysinfo::local_time().hms(),
            message,
        });
        if self.entries.len() > JOURNAL_SESSION_CAP {
            // Drop in chunks so a capped journal stays O(1) amortised.
            let excess = self.entries.len() - JOURNAL_SESSION_CAP + JOURNAL_SESSION_CAP / 10;
            self.entries.drain(..excess);
            self.dropped += excess;
            self.view_start = self.view_start.saturating_sub(excess);
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn last(&self) -> Option<&JournalEntry> {
        self.entries.last()
    }

    #[cfg(test)]
    fn iter(&self) -> std::slice::Iter<'_, JournalEntry> {
        self.entries.iter()
    }

    /// Empties the dashboard card only; the session journal is kept.
    fn clear_view(&mut self) {
        self.view_start = self.entries.len();
    }

    /// The dashboard's presentation window: at most `JOURNAL_LIMIT` most
    /// recent lines since the last Clear / new run.
    fn dashboard_lines(&self) -> &[JournalEntry] {
        let visible = &self.entries[self.view_start.min(self.entries.len())..];
        &visible[visible.len().saturating_sub(JOURNAL_LIMIT)..]
    }

    /// Display line of one entry (timestamp + message, as on the card).
    fn line(entry: &JournalEntry) -> String {
        format!(
            "{}  {}",
            entry.timestamp,
            crate::user_log::display(&entry.message)
        )
    }

    fn technical_line(entry: &JournalEntry) -> String {
        format!("{}  {}", entry.timestamp, entry.message)
    }
    fn technical_text(&self) -> String {
        self.entries
            .iter()
            .map(Self::technical_line)
            .collect::<Vec<_>>()
            .join("\r\n")
            + "\r\n"
    }

    /// The complete session journal as text (Copy and Save use this).
    fn full_text(&self, d: &i18n::Dict) -> String {
        let mut out = String::new();
        if self.dropped > 0 {
            out.push_str(
                &d.journal_viewer_dropped_fmt
                    .replace("{count}", &self.dropped.to_string()),
            );
            out.push_str("\r\n");
        }
        for e in &self.entries {
            out.push_str(&Self::line(e));
            out.push_str("\r\n");
        }
        out
    }
}

fn push_journal(journal: &mut SessionJournal, message: String) {
    // P0 startup diagnostics: very long lines are what froze the old
    // elision; their length (never their text) goes to the startup log.
    let len = message.chars().count();
    if len >= 300 {
        crate::startup_stage(&format!(
            "long journal line: {len} chars ({})",
            message
                .split_whitespace()
                .next()
                .unwrap_or("")
                .chars()
                .take(12)
                .collect::<String>()
        ));
    }
    journal.push(message);
}

/// `WinDiag_Log_YYYY-MM-DD_HH-MM-SS.txt`
fn journal_log_file_name(t: sysinfo::LocalTime) -> String {
    format!(
        "WinDiag_Log_{:04}-{:02}-{:02}_{:02}-{:02}-{:02}.txt",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

/// Saved journals live in `<EXE>\Reports\Logs` — never inside a report
/// folder (whose files are exactly the ZIP's contents) and never loose in
/// the Reports root.
fn journal_logs_dir(reports_root: &Path) -> PathBuf {
    report_package::logs_dir(reports_root)
}

/// Writes the journal text as UTF-8 (with BOM, like the other TXT
/// evidence). Creates only the Logs folder; never deletes anything.
fn save_journal_text(dir: &Path, file_name: &str, text: &str) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(file_name);
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(text.as_bytes());
    std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

/// Outcome line of the journal viewer (localized when drawn, so a language
/// switch with the viewer open updates it too).
enum JournalViewerStatus {
    Saved(PathBuf),
    SaveFailed(String),
    Copied,
}

/// Export destination of a details window (one text, two targets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExportAction {
    Copy,
    Save,
}

/// Outcome line under a details window (localized when drawn).
#[derive(Debug)]
enum ExportStatus {
    Copied,
    Saved(PathBuf),
    Failed(String),
    /// v1.0: the user closed the Save As dialog.
    Cancelled,
}

impl ExportStatus {
    fn text(&self, d: &i18n::Dict) -> (String, egui::Color32) {
        match self {
            ExportStatus::Copied => (d.export_copied.to_string(), c::TEXT_PRIMARY),
            ExportStatus::Saved(p) => (
                format!("{}: {}", d.export_saved, p.display()),
                c::TEXT_PRIMARY,
            ),
            ExportStatus::Failed(e) => (format!("{}: {e}", d.export_save_failed), c::RED_ERROR),
            ExportStatus::Cancelled => (d.export_cancelled.to_string(), c::TEXT_SECONDARY),
        }
    }
}

/// v0.4.1 Driver Check summary header + action row. Returns (run again,
/// export action).
pub(crate) fn driver_summary_header(
    ui: &mut egui::Ui,
    d: &i18n::Dict,
    report: &AuditReport,
    status: Option<&(String, egui::Color32)>,
) -> (bool, Option<ExportAction>) {
    let s = details::driver_summary(report);
    let mut rerun = false;
    let mut export = None;
    details::card_frame().show(ui, |ui| {
        details::section_title(ui, d.driver_summary_title);
        ui.label(report.scope_summary());
        ui.label(report.context_summary());
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            details::counter_chip(
                ui,
                d.driver_sum_problems,
                &s.problems.to_string(),
                c::DRIVER_STATUS_PROBLEM_TEXT,
            );
            details::counter_chip(
                ui,
                d.driver_sum_warnings,
                &s.warnings.to_string(),
                c::YELLOW_WARNING,
            );
            details::counter_chip(ui, d.driver_sum_ok, &s.ok.to_string(), c::GREEN_SUCCESS);
            details::counter_chip(
                ui,
                d.driver_sum_devices,
                &s.devices.to_string(),
                c::TEXT_SUBTITLE,
            );
            details::counter_chip(
                ui,
                d.driver_sum_events,
                &s.events.to_string(),
                c::TEXT_SUBTITLE,
            );
            let info = details::counter_chip(ui, d.driver_sum_info, "i", c::BLUE_ACCENT);
            details::dark_tooltip(info, &[d.driver_info_tooltip, d.driver_info_tooltip_age]);
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            rerun = details::primary_button(ui, d.driver_action_rerun, true).clicked();
            ui.add_space(4.0);
            let has_issues = s.problems + s.warnings > 0;
            if details::secondary_button(ui, d.driver_copy_issues, true).clicked() {
                export = Some(ExportAction::Copy);
            }
            if details::secondary_button(ui, d.driver_save_issues, true).clicked() {
                export = Some(ExportAction::Save);
            }
            if !has_issues {
                ui.label(RichText::new(d.driver_issues_none).color(c::TEXT_MUTED));
            }
        });
        if let Some((text, color)) = status {
            ui.add(egui::Label::new(RichText::new(text).color(*color)).wrap());
        }
    });
    (rerun, export)
}

/// One step of the EXPC details window.
/// v0.4.5 Details windows are real OS windows (egui immediate viewports):
/// large, movable, resizable, allowed outside the main window, in the
/// WinStateDiag colours. Where the backend cannot open another native
/// window (and in unit tests) egui embeds the same content in a window
/// inside the dashboard. The OS close button clears `open`.
pub(crate) fn detail_window<R>(
    ctx: &egui::Context,
    key: &str,
    title: &str,
    size: [f32; 2],
    open: &mut bool,
    add: impl FnMut(&mut egui::Ui) -> R,
) -> Option<R> {
    let builder = egui::ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(size)
        .with_min_inner_size(if key == "ai_analysis" {
            [760.0, 640.0]
        } else {
            [420.0, 300.0]
        })
        .with_resizable(true);
    detail_window_configured(ctx, key, builder, open, add)
}

fn detail_window_configured<R>(
    ctx: &egui::Context,
    key: &str,
    builder: egui::ViewportBuilder,
    open: &mut bool,
    mut add: impl FnMut(&mut egui::Ui) -> R,
) -> Option<R> {
    let (out, close) =
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of(key), builder, |ui, class| {
            // Native viewports may run multiple layout passes (e.g. a
            // newly shown Grid requests discard). Render every pass:
            // consuming a FnOnce here leaves the final pass empty.
            details_text_scale(ui.style_mut());
            if class == egui::ViewportClass::EmbeddedWindow {
                return (Some(add(ui)), false);
            }
            let close = ui.ctx().input(|i| i.viewport().close_requested());
            let r = ui::paint::child_window_panel(ui, &mut add);
            (Some(r), close)
        });
    if close {
        *open = false;
    }
    out
}

/// v1.0 polish: Details windows read larger than the dashboard defaults
/// (body 15, small 13, monospace 13.5, buttons 15) — engineering windows
/// meant for reading, not glancing. Only the Details UI scope is changed.
pub(crate) fn details_text_scale(style: &mut egui::Style) {
    use egui::{FontFamily, FontId, TextStyle};
    for (ts, size, family) in [
        (TextStyle::Body, 15.0, FontFamily::Proportional),
        (TextStyle::Button, 15.0, FontFamily::Proportional),
        (TextStyle::Small, 13.0, FontFamily::Proportional),
        (TextStyle::Monospace, 13.5, FontFamily::Monospace),
        (TextStyle::Heading, 21.0, FontFamily::Proportional),
    ] {
        style.text_styles.insert(ts, FontId::new(size, family));
    }
    style.spacing.item_spacing = egui::vec2(8.0, 5.0);
}

/// v1.0 polish: Sensor Details summary — "Наименование | T°C | Volt | Watt"
/// in large type (real values only; missing = "Нет данных", not meaningful
/// = "—") and the "Эталон" panel with the references the app really has
/// (ATX bands, drive-reported thresholds, "динамический", "без фикс.
/// эталона"). Nothing is invented for display.
pub(crate) fn sensor_summary_block(ui: &mut egui::Ui, d: &i18n::Dict, svm: &SensorsVm) {
    use crate::ui::vm::SensorCell;
    let cell = |ui: &mut egui::Ui, v: &SensorCell| {
        let (text, col) = match v {
            SensorCell::Value { text, tone } => (text.clone(), crate::ui::pages::tone_color(*tone)),
            SensorCell::NoData => (d.sensors_no_data.to_string(), c::TEXT_MUTED),
            SensorCell::NotApplicable => ("—".to_string(), c::TEXT_MUTED),
        };
        ui.label(RichText::new(text).size(17.0).strong().color(col));
    };
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(d.sensors_title)
                .size(22.0)
                .strong()
                .color(c::TEXT_TITLE),
        );
        ui.label(
            RichText::new(d.sensors_header_units)
                .size(17.0)
                .color(c::TEXT_TITLE.gamma_multiply(0.7)),
        );
    });
    ui.add_space(6.0);
    let total = ui.available_width();
    let ref_w = (total * 0.30).clamp(230.0, 360.0);
    // Two framed panels: each frame adds 2 × 12 margin + 2 × 1 stroke.
    let left_w = (total - ref_w - 2.0 * 26.0 - 12.0).max(300.0);
    ui.horizontal_top(|ui| {
        egui::Frame::new()
            .fill(c::BG_CARD_INNER)
            .stroke(egui::Stroke::new(1.0, c::BORDER_INNER))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(left_w);
                if svm.matrix.is_empty() {
                    ui.label(
                        RichText::new(d.sensors_no_data)
                            .size(16.0)
                            .color(c::TEXT_MUTED),
                    );
                    return;
                }
                egui::Grid::new("wsd_sensor_summary_matrix")
                    .num_columns(4)
                    .striped(true)
                    .min_col_width((left_w - 3.0 * 22.0) / 5.0)
                    .spacing(vec2(22.0, 7.0))
                    .show(ui, |ui| {
                        for h in [d.sensors_col_name, "T°C", "Volt", "Watt"] {
                            ui.label(RichText::new(h).size(15.0).color(c::TEXT_MUTED));
                        }
                        ui.end_row();
                        for row in &svm.matrix {
                            ui.add_sized(
                                [left_w * 0.42, 0.0],
                                egui::Label::new(
                                    RichText::new(&row.label).size(17.0).color(c::TEXT_PRIMARY),
                                )
                                .wrap(),
                            )
                            .on_hover_text(&row.label);
                            cell(ui, &row.temp);
                            cell(ui, &row.volt);
                            cell(ui, &row.watt);
                            ui.end_row();
                        }
                    });
            });
        egui::Frame::new()
            .fill(c::BG_CARD_INNER)
            .stroke(egui::Stroke::new(1.0, c::TEXT_TITLE.gamma_multiply(0.45)))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ref_w);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(d.sensors_ref_title)
                            .size(17.0)
                            .strong()
                            .color(c::TEXT_TITLE),
                    );
                    ui.separator();
                    if svm.refs.is_empty() {
                        ui.label(RichText::new(d.sensors_no_data).color(c::TEXT_MUTED));
                    }
                    egui::Grid::new("wsd_sensor_summary_refs")
                        .num_columns(2)
                        .min_col_width(ref_w * 0.42)
                        .spacing(vec2(14.0, 6.0))
                        .show(ui, |ui| {
                            for r in &svm.refs {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&r.label).size(15.0).color(c::TEXT_SECONDARY),
                                    )
                                    .wrap(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&r.range).size(15.0).color(c::TEXT_PRIMARY),
                                    )
                                    .wrap(),
                                );
                                ui.end_row();
                            }
                        });
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(d.sensors_note).small().color(c::TEXT_MUTED),
                        )
                        .wrap(),
                    );
                });
            });
    });
    ui.add_space(8.0);
}

/// v1.0 polish: one row of the Disk Details performance table.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PerfRow {
    pub cells: [String; 7],
    /// Status colour; `None` = the test did not run.
    pub tone: Option<Tone>,
}

/// v1.0 polish: a framed Details section with a large cyan heading.
pub(crate) fn disk_section_frame(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(c::BG_CARD_INNER)
        .stroke(egui::Stroke::new(1.0, c::BORDER_INNER))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(title)
                    .size(18.0)
                    .strong()
                    .color(c::TEXT_TITLE),
            );
            ui.add_space(4.0);
            add(ui);
        });
    ui.add_space(8.0);
}

/// v1.0 polish: label / value rows split into two side-by-side tables
/// (first half left, second half right); wrapped values, no clipping.
pub(crate) fn two_column_tables(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + Copy + std::fmt::Debug,
    rows: &[(String, String)],
) {
    let keyed: Vec<&(String, String)> = rows.iter().filter(|(k, _)| !k.is_empty()).collect();
    let notes: Vec<&(String, String)> = rows.iter().filter(|(k, _)| k.is_empty()).collect();
    let half = keyed.len().div_ceil(2);
    let width = ((ui.available_width() - 16.0) / 2.0).max(220.0);
    ui.horizontal_top(|ui| {
        for (side, part) in [&keyed[..half], &keyed[half..]].iter().enumerate() {
            ui.vertical(|ui| {
                ui.set_width(width);
                egui::Grid::new((id, side))
                    .num_columns(2)
                    .striped(true)
                    .min_col_width(width * 0.38)
                    .max_col_width(width * 0.62)
                    .spacing(vec2(14.0, 6.0))
                    .show(ui, |ui| {
                        for (k, v) in part.iter() {
                            ui.add(
                                egui::Label::new(RichText::new(k).color(c::TEXT_SECONDARY)).wrap(),
                            );
                            ui.add(
                                egui::Label::new(RichText::new(v).color(c::TEXT_PRIMARY)).wrap(),
                            );
                            ui.end_row();
                        }
                    });
            });
        }
    });
    for (_, v) in notes {
        ui.add(egui::Label::new(RichText::new(v).small().color(c::TEXT_MUTED)).wrap());
    }
}

/// v1.0 polish: Test 1 / Test 2 performance table.
pub(crate) fn disk_performance_table(ui: &mut egui::Ui, d: &i18n::Dict, rows: &[PerfRow]) {
    ui.label(
        RichText::new(d.disk_det_performance_note)
            .small()
            .color(c::TEXT_MUTED),
    );
    egui::Grid::new("wsd_disk_perf_table")
        .num_columns(7)
        .striped(true)
        .spacing(vec2(18.0, 7.0))
        .show(ui, |ui| {
            for h in d.disk_det_perf_header {
                ui.label(RichText::new(h).strong().color(c::TEXT_TITLE));
            }
            ui.end_row();
            for r in rows {
                for (k, v) in r.cells.iter().enumerate() {
                    let col = match (k, r.tone) {
                        (6, Some(t)) => crate::ui::pages::tone_color(t),
                        (6, None) | (1..=5, None) => c::TEXT_MUTED,
                        (0, _) => c::TEXT_PRIMARY,
                        _ => c::TEXT_PRIMARY,
                    };
                    let text = RichText::new(v).color(col);
                    let text = if k == 6 && r.tone.is_some() {
                        text.strong()
                    } else {
                        text
                    };
                    // Short cells never wrap (a wrapped "ТЕСТ 1 — первый
                    // замер" broke per letter); a long reason may.
                    if k == 6 && r.tone.is_none() {
                        ui.add(egui::Label::new(text).wrap());
                    } else {
                        ui.add(egui::Label::new(text).extend());
                    }
                }
                ui.end_row();
            }
        });
}

/// v1.0 standard action of a Details window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DetailsAct {
    Copy,
    Save,
    OpenFolder,
    Close,
}

/// v1.0 standard Details action bar, left to right:
/// [Копировать] [Сохранить как...] ([Открыть папку отчёта]) [Закрыть].
/// Copy / Save act on the CURRENT module's text only.
pub(crate) fn details_action_bar(
    ui: &mut egui::Ui,
    d: &i18n::Dict,
    export_enabled: bool,
    folder: Option<bool>,
) -> Option<DetailsAct> {
    let mut act = None;
    ui.horizontal(|ui| {
        if details::secondary_button(ui, d.journal_viewer_copy, export_enabled).clicked() {
            act = Some(DetailsAct::Copy);
        }
        if details::secondary_button(ui, d.details_save_as, export_enabled).clicked() {
            act = Some(DetailsAct::Save);
        }
        if let Some(enabled) = folder
            && details::secondary_button(ui, d.details_open_folder, enabled).clicked()
        {
            act = Some(DetailsAct::OpenFolder);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if details::secondary_button(ui, d.journal_viewer_close, true).clicked() {
                act = Some(DetailsAct::Close);
            }
        });
    });
    act
}

pub(crate) fn expc_stage_card(
    ui: &mut egui::Ui,
    d: &i18n::Dict,
    det: &details::StageDetail,
    drive: &str,
    copy_command: &mut Option<String>,
) {
    let color = det.state.color();
    egui::Frame::new()
        .fill(c::BG_CARD_INNER)
        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{:02}", det.number))
                        .color(c::TEXT_SECONDARY)
                        .monospace(),
                );
                ui.label(
                    RichText::new(d.stage_short[det.number - 1])
                        .color(c::TEXT_PRIMARY)
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(d.expc_state_labels[det.state.index()])
                            .color(color)
                            .strong(),
                    );
                });
            });
            let ex = details::explain(det, d, drive);
            if let Some(e) = &ex.explanation {
                ui.add(egui::Label::new(RichText::new(e).color(c::TEXT_BODY)).wrap());
            }
            for f in &det.findings {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("{}: {f}", d.expc_result_label))
                            .color(c::TEXT_SECONDARY),
                    )
                    .wrap(),
                );
            }
            if let Some(cmd) = &ex.suggested_command {
                ui.add_space(2.0);
                ui.label(
                    RichText::new(d.expc_suggested_action)
                        .color(c::TEXT_TITLE)
                        .strong(),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(cmd).monospace().color(c::TEXT_PRIMARY));
                    // Copies the TEXT only; there is no run/repair action.
                    if ui.small_button(d.expc_copy_command).clicked() {
                        *copy_command = Some(cmd.clone());
                    }
                });
                ui.label(
                    RichText::new(d.expc_not_executed)
                        .color(c::TEXT_MUTED)
                        .italics(),
                );
            }
        });
    ui.add_space(4.0);
}

/// Default (opening) size of the journal viewer, in points.
const JOURNAL_VIEWER_SIZE: [f32; 2] = [540.0, 580.0];

/// Buttons of the journal viewer's bottom row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JournalViewerAction {
    Save,
    Copy,
    Close,
}

fn hms(total_secs: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        total_secs / 3600,
        (total_secs / 60) % 60,
        total_secs % 60
    )
}

// ---------------------------------------------------------------------
// SSD / NVMe presentation helpers
// ---------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StabilityLevel {
    Stable,
    Acceptable,
    Unstable,
}

fn stability_level(spread: f64) -> StabilityLevel {
    if spread <= 5.0 {
        StabilityLevel::Stable
    } else if spread <= 12.0 {
        StabilityLevel::Acceptable
    } else {
        StabilityLevel::Unstable
    }
}

/// v1.0: the one stability rule of the TXT / JSON evidence and the GUI.
const BENCH_STABILITY_RULE: &str = "STABLE <= 5 % spread, ACCEPT <= 12 %, UNSTABLE > 12 % (worse of read / write); stable = STABLE or ACCEPT";
/// How the benchmark bypasses the Windows file cache (facts of the engine).
const BENCH_IO_MODE: &str = "FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, OVERLAPPED QD4, dedicated temporary file: the Windows file cache is bypassed";
const BENCH_IO_MODE_RU: &str =
    "FILE_FLAG_NO_BUFFERING + WRITE_THROUGH, QD4 — кэш файловой системы Windows не используется";
const BENCH_SCOPE: &str = "536.87 MB x 4 passes: short burst within the drive's own cache (SLC / DRAM); not a sustained-write rate";
const BENCH_SCOPE_RU: &str = "536.87 MB × 4 прохода — короткий пиковый замер в пределах кэша накопителя (SLC / DRAM), не устойчивая скорость записи";

fn stability_text(level: StabilityLevel) -> &'static str {
    match level {
        StabilityLevel::Stable => "STABLE",
        StabilityLevel::Acceptable => "ACCEPT",
        StabilityLevel::Unstable => "UNSTABLE",
    }
}

fn stability_tone(level: StabilityLevel) -> Tone {
    match level {
        StabilityLevel::Stable => Tone::Success,
        StabilityLevel::Acceptable => Tone::Warning,
        StabilityLevel::Unstable => Tone::Error,
    }
}

/// Human-friendly block-size label for the SSD metadata row, e.g. `1 MiB`
/// or `256 KiB`. Purely presentational — the numeric byte value from the
/// real backend profile always drives it.
fn format_block_size(bytes: usize) -> String {
    crate::measure::display(bytes as u64, false)
}

// ---------------------------------------------------------------------
// Per-module status, derived from `RunState` -- purely presentational,
// does not change what the engine does or reports.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModuleStatus {
    Pending,
    Running,
    Done,
    Error,
}

fn expc_status(state: &RunState) -> ModuleStatus {
    match state {
        RunState::Idle => ModuleStatus::Pending,
        RunState::Running { stage, .. } => match stage {
            Stage::Preparing | Stage::SystemDiagnostics => ModuleStatus::Running,
            Stage::HardwareReport | Stage::DriverAudit | Stage::Packaging | Stage::Complete => {
                ModuleStatus::Done
            }
        },
        RunState::Done { .. } => ModuleStatus::Done,
        RunState::Failed { stage, .. } => match stage {
            Stage::Preparing | Stage::SystemDiagnostics => ModuleStatus::Error,
            Stage::HardwareReport | Stage::DriverAudit | Stage::Packaging | Stage::Complete => {
                ModuleStatus::Done
            }
        },
        // A stopped run is never shown as completed.
        RunState::Cancelled { stage, .. } => match stage {
            Stage::Preparing | Stage::SystemDiagnostics => ModuleStatus::Pending,
            Stage::HardwareReport | Stage::DriverAudit | Stage::Packaging | Stage::Complete => {
                ModuleStatus::Done
            }
        },
    }
}

fn hardware_status(state: &RunState) -> ModuleStatus {
    match state {
        RunState::Idle => ModuleStatus::Pending,
        RunState::Running { stage, .. } => match stage {
            Stage::Preparing | Stage::SystemDiagnostics => ModuleStatus::Pending,
            Stage::HardwareReport => ModuleStatus::Running,
            Stage::DriverAudit | Stage::Packaging | Stage::Complete => ModuleStatus::Done,
        },
        RunState::Done { .. } => ModuleStatus::Done,
        RunState::Failed { stage, .. } => match stage {
            Stage::Preparing | Stage::SystemDiagnostics => ModuleStatus::Pending,
            Stage::HardwareReport => ModuleStatus::Error,
            Stage::DriverAudit | Stage::Packaging | Stage::Complete => ModuleStatus::Done,
        },
        RunState::Cancelled { stage, .. } => match stage {
            Stage::Preparing | Stage::SystemDiagnostics | Stage::HardwareReport => {
                ModuleStatus::Pending
            }
            Stage::DriverAudit | Stage::Packaging | Stage::Complete => ModuleStatus::Done,
        },
    }
}

fn zip_status(state: &RunState) -> ModuleStatus {
    match state {
        RunState::Idle => ModuleStatus::Pending,
        RunState::Running { stage, .. } => match stage {
            Stage::Preparing
            | Stage::SystemDiagnostics
            | Stage::HardwareReport
            | Stage::DriverAudit => ModuleStatus::Pending,
            Stage::Packaging => ModuleStatus::Running,
            Stage::Complete => ModuleStatus::Done,
        },
        RunState::Done { .. } => ModuleStatus::Done,
        RunState::Failed { stage, .. } => match stage {
            Stage::Packaging => ModuleStatus::Error,
            Stage::Complete => ModuleStatus::Done,
            Stage::Preparing
            | Stage::SystemDiagnostics
            | Stage::HardwareReport
            | Stage::DriverAudit => ModuleStatus::Pending,
        },
        RunState::Cancelled { .. } => ModuleStatus::Pending,
    }
}

/// Friendly short path for displaying the report location.
fn display_report_path(path: &Path) -> String {
    let full = path.display().to_string();
    // Try to find "Reports\" and show from there
    if let Some(idx) = full.find("Reports\\") {
        return full[idx..].to_string();
    }
    if let Some(idx) = full.find("Reports/") {
        return full[idx..].to_string();
    }
    // Fall back to filename
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or(full)
}

// ---------------------------------------------------------------------
// EXPC sub-stage tracker — maps incoming WSD_PROGRESS events to a
// per-step state machine for the 14 EXPC pipeline steps.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubStageStatus {
    Pending,
    Running,
    Done,
    Skipped,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionDriverStage {
    Queued,
    Running,
    Complete,
    Partial,
    Failed,
}

/// Tracks the state of each of the 14 EXPC pipeline steps, their internal
/// progress (for SFC/DISM/CHKDSK), and computes weighted aggregate credit.
struct ExpcSubStageTracker {
    /// The last row includes the firmware step and the subsequent in-session A5 worker.
    session_drivers: Option<SessionDriverStage>,
    /// Per-step status
    status: [SubStageStatus; 14],
    /// Internal percent for determinate steps (SFC/DISM/CHKDSK), 0..100
    internal_pct: [u32; 14],
    /// Which step is currently active (0-indexed), None before first event
    active_index: Option<usize>,
    /// Last message received from PowerShell (retained for future use)
    #[allow(dead_code)]
    last_message: String,
    /// v0.4.4: when each step started and how long it took.
    started: [Option<Instant>; 14],
    durations: [Option<Duration>; 14],
    chkdsk_label: Option<String>,
    chkdsk_phase: Option<u8>,
}

impl Default for ExpcSubStageTracker {
    fn default() -> Self {
        Self {
            session_drivers: None,
            status: [SubStageStatus::Pending; 14],
            internal_pct: [0; 14],
            active_index: None,
            last_message: String::new(),
            started: [None; 14],
            durations: [None; 14],
            chkdsk_label: None,
            chkdsk_phase: None,
        }
    }
}

impl ExpcSubStageTracker {
    /// Feed a WSD_PROGRESS event to the state machine.
    /// `percent` is the overall 0..100 from PS1, `message` is the title/suffix text.
    fn update(&mut self, _percent: u32, message: &str) {
        self.last_message = message.to_string();

        // Detect which step this event belongs to by matching the title prefix
        // against EXPC_STEP_LABELS. The PS1 emits messages like:
        //   "Title"              → step started
        //   "Title — завершено"  → step done
        //   "Title — пропущено"  → step skipped
        //   "Title — ошибка"     → step failed
        //   "Label — NN%"        → intermediate deep-check progress (new)
        let mut matched_index: Option<usize> = None;
        for (i, label) in EXPC_STEP_LABELS.iter().enumerate() {
            if message.starts_with(label) {
                matched_index = Some(i);
                break;
            }
        }

        // Handle deep-check intermediate progress: "SFC /verifyonly — 45%"
        // These come from Invoke-NativeWithProgress with the Label, not the
        // Invoke-Step Title. Match by checking the internal label patterns.
        if matched_index.is_none() {
            if message.starts_with("SFC ") {
                matched_index = Some(10); // step 11
            } else if message.starts_with("DISM ") {
                matched_index = Some(11); // step 12
            } else if message.starts_with("CHKDSK ") {
                matched_index = Some(12); // step 13
            }
        }

        let Some(idx) = matched_index else {
            // Unknown event — just update the active step's internal progress
            // based on percent if we have one active.
            return;
        };

        if idx == 12 {
            let label = message.split(" — ").next().unwrap_or(message);
            let (label, phase) = label
                .rsplit_once(" [")
                .and_then(|(label, phase)| phase.strip_suffix(']').map(|phase| (label, phase)))
                .map_or((label, None), |(label, phase)| {
                    (label, phase.parse::<u8>().ok())
                });
            if phase.is_some() {
                self.chkdsk_phase = phase;
            }
            if let Some(drive) = label.split_whitespace().last().filter(|s| {
                let bytes = s.as_bytes();
                bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
            }) {
                self.chkdsk_label = Some(if label.contains("/scan") {
                    format!("CHKDSK /scan {drive}")
                } else {
                    format!("CHKDSK {drive}")
                });
            }
        }

        let terminal = if message.ends_with(" — пропущено") {
            // Older collectors also announced a start immediately before a skip.
            self.started[idx] = None;
            Some(SubStageStatus::Skipped)
        } else if message.ends_with(" — завершено") {
            Some(SubStageStatus::Done)
        } else if message.ends_with(" — ошибка") {
            Some(SubStageStatus::Error)
        } else {
            None
        };
        if let Some(status) = terminal {
            self.status[idx] = status;
            self.durations[idx] = self.started[idx].map(|t| t.elapsed());
            self.internal_pct[idx] = if status == SubStageStatus::Skipped {
                0
            } else {
                100
            };
            self.active_index =
                ((idx + 1)..self.status.len()).find(|&i| self.status[i] == SubStageStatus::Pending);
        } else {
            self.started[idx].get_or_insert_with(Instant::now);
            self.status[idx] = SubStageStatus::Running;
            self.internal_pct[idx] = message
                .rsplit_once(" — ")
                .and_then(|(_, suffix)| suffix.strip_suffix('%'))
                .and_then(|value| value.trim().parse::<u32>().ok())
                .unwrap_or(0)
                .min(100);
            self.active_index = Some(idx);
        }
    }

    fn reset(&mut self) {
        *self = Self::default();
    }
}

// ---------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------

enum RunState {
    Idle,
    Running {
        stage: Stage,
        step_done: u32,
        step_total: u32,
        stage_message: String,
        rx: Receiver<EngineEvent>,
    },
    Done {
        zip_path: PathBuf,
    },
    Failed {
        message: String,
        stage: Stage,
    },
    /// Stopped by the user (Stop button): startable again, never "done".
    Cancelled {
        stage: Stage,
        note: String,
    },
}

/// Hardware Report "Смотреть": hidden collection (progress window), then
/// the viewer; its evidence is persisted before the viewer opens.
enum HardwareViewState {
    Idle,
    Collecting {
        rx: Receiver<HardwareEvent>,
        started: Instant,
        saving: bool,
    },
    Viewer {
        rx: Receiver<HardwareEvent>,
    },
}

/// "Открыть отчёт" pulses only for a verified final report that the user
/// has not opened yet.
fn report_attention(report_exists: bool, opened: bool) -> bool {
    report_exists && !opened
}

/// v1.1 Startup Orchestration: who started a module's check. A PREFLIGHT
/// check runs automatically at launch (read-only, no session, no report)
/// and is never presented as the result of a full diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckOrigin {
    /// Automatic read-only check at launch.
    Preflight,
    /// The user's explicit re-check of this one module.
    Manual,
    /// Part of a full diagnostic session.
    Session,
}

impl CheckOrigin {
    pub(crate) fn code(self) -> &'static str {
        match self {
            CheckOrigin::Preflight => "PREFLIGHT",
            CheckOrigin::Manual => "MANUAL",
            CheckOrigin::Session => "SESSION",
        }
    }

    pub(crate) fn text(self, d: &i18n::Dict) -> &'static str {
        match self {
            CheckOrigin::Preflight => d.origin_preflight,
            CheckOrigin::Manual => d.origin_manual,
            CheckOrigin::Session => d.origin_session,
        }
    }
}

/// When and how a module's last result was produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckStamp {
    /// Local wall-clock time, `YYYY-MM-DD HH:MM:SS`.
    pub at: String,
    pub origin: CheckOrigin,
}

impl CheckStamp {
    pub(crate) fn now(origin: CheckOrigin) -> Self {
        let t = sysinfo::local_time();
        Self {
            at: format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                t.year, t.month, t.day, t.hour, t.minute, t.second
            ),
            origin,
        }
    }

    /// `HH:MM` for compact cards.
    pub(crate) fn clock(&self) -> &str {
        self.at.get(11..16).unwrap_or(&self.at)
    }

    /// «Предварительно · 10:42» — compact card caption.
    pub(crate) fn caption(&self, d: &i18n::Dict) -> String {
        let short = match self.origin {
            CheckOrigin::Preflight => d.origin_preflight_short,
            CheckOrigin::Manual => d.origin_manual_short,
            CheckOrigin::Session => d.origin_session_short,
        };
        format!("{short} · {}", self.clock())
    }

    /// «Предварительная проверка · 2026-10-13 10:42:05» — Details.
    pub(crate) fn full(&self, d: &i18n::Dict) -> String {
        format!("{} · {}", self.origin.text(d), self.at)
    }
}

/// v1.1: one line of the Driver Audit Details journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DriverHistoryEntry {
    pub stamp: CheckStamp,
    /// Localized one-line outcome (status, problems, warnings / error).
    pub outcome: String,
}

/// v1.1: appends one Driver Audit history line (bounded, every attempt)
/// and — for a SUCCESSFUL result only — records the time / origin of the
/// result now shown (a failed attempt never re-stamps the previous one).
fn record_check(
    history: &mut Vec<DriverHistoryEntry>,
    checked: &mut Option<CheckStamp>,
    stamp: CheckStamp,
    outcome: String,
    success: bool,
) {
    history.push(DriverHistoryEntry {
        stamp: stamp.clone(),
        outcome,
    });
    if history.len() > 200 {
        history.remove(0);
    }
    if success {
        *checked = Some(stamp);
    }
}

/// Driver Audit lifecycle: a read-only audit runs inside every diagnostic
/// session (for the report) or when the user starts it; never on launch.
enum DriverAuditState {
    /// Not run in this WinStateDiag session yet.
    Idle,
    Running(Receiver<Result<AuditReport, String>>),
    Done(Box<AuditReport>),
    Failed(String),
}

fn severity_tone(s: Severity) -> Tone {
    match s {
        Severity::Problem => Tone::Error,
        Severity::Warning => Tone::Warning,
        Severity::Ok => Tone::Success,
        Severity::Incomplete => Tone::Warning,
    }
}

fn device_icon(item: &driver_audit::AuditItem) -> DeviceIcon {
    match item.category {
        Category::Display => DeviceIcon::Gpu,
        Category::Chipset => DeviceIcon::Chip,
        Category::Audio => DeviceIcon::Audio,
        Category::Network if item.label.contains("Wi-Fi") => DeviceIcon::Wifi,
        Category::Network => DeviceIcon::Ethernet,
        Category::Storage => DeviceIcon::Storage,
        Category::KernelDriver => DeviceIcon::Kernel,
        Category::Other => DeviceIcon::Generic,
    }
}

/// Presentation-only: the Driver Audit's category labels ("Чипсет (Intel)",
/// "Аудио (Realtek)", "Сеть (Intel Wi-Fi)") in the UI language. Vendor and
/// device names are data and stay as reported; the audit itself is untouched.
fn localized_driver_label(d: &i18n::Dict, label: &str) -> String {
    for (ru, localized) in [
        ("Чипсет", d.driver_cat_chipset),
        ("Аудио", d.driver_cat_audio),
        ("Сеть", d.driver_cat_network),
    ] {
        if let Some(rest) = label.strip_prefix(ru) {
            if rest.is_empty() || rest.starts_with(' ') {
                return format!("{localized}{rest}");
            }
        }
    }
    label.to_string()
}

/// Compact Current Operation line for the status bar.
fn current_operation_status_text(
    d: &i18n::Dict,
    bench_running: bool,
    state: &RunState,
    op: &OperationVm,
) -> String {
    if bench_running && !matches!(state, RunState::Running { .. }) {
        return d.status_ssd_running.to_string();
    }
    match state {
        RunState::Running { .. } => {
            let mut s = format!("{}: {}", d.curop_title, op.name);
            if !op.subtitle.is_empty() {
                s.push_str(" — ");
                s.push_str(&op.subtitle);
            }
            if !op.percent_text.is_empty() {
                s.push_str("  ");
                s.push_str(&op.percent_text);
            }
            s
        }
        _ => op.name.clone(),
    }
}

fn driver_status_label(d: &i18n::Dict, s: Severity) -> &'static str {
    match s {
        Severity::Ok => d.driver_status_ok,
        Severity::Incomplete => d.state_partial,
        Severity::Warning => d.driver_status_warning,
        Severity::Problem => d.driver_status_problem,
    }
}

/// v1.1 RC: the audit verdict, with "incomplete data" instead of a bare OK
/// when the collection had gaps.
fn driver_verdict_label(d: &i18n::Dict, report: &AuditReport) -> &'static str {
    if report.is_incomplete_ok() {
        d.driver_status_incomplete
    } else {
        driver_status_label(d, report.combined_severity())
    }
}

/// Dashboard card content from a real audit report (never invented).
fn drivers_vm(report: &AuditReport, d: &i18n::Dict) -> DriversVm {
    let (items, more) =
        driver_audit::summary_rows(report, crate::ui::tokens::layout::DRIVER_ROWS_MAX - 1);
    let rows = items
        .iter()
        .map(|it| {
            let reason = it
                .primary_reason()
                .or_else(|| it.evidence.first())
                .map(|e| {
                    if e.count > 1 {
                        format!("{} (×{})", e.reason, e.count)
                    } else {
                        e.reason.clone()
                    }
                })
                .unwrap_or_else(|| d.driver_no_problem_reason.into());
            DriverRow {
                icon: device_icon(it),
                name: if it.device.trim().is_empty() || it.device == it.pnp_id {
                    let label = localized_driver_label(d, &it.label);
                    if label.trim().is_empty() || label == it.pnp_id {
                        d.driver_na.into()
                    } else {
                        label
                    }
                } else {
                    it.device.clone()
                },
                version: if !driver_audit::is_numeric_driver_version(&it.version) {
                    d.driver_na.into()
                } else {
                    it.version.clone()
                },
                tone: if it.status_code() != it.status.code() {
                    Tone::Idle
                } else {
                    severity_tone(it.status)
                },
                status_text: if it.status_code() != it.status.code() {
                    it.status_code()
                } else {
                    driver_status_label(d, it.status)
                }
                .into(),
                tooltip: format!(
                    "{}\n{}: {} {}\n{}",
                    it.device,
                    d.driver_driver_label,
                    if it.provider.is_empty() {
                        d.driver_na
                    } else {
                        &it.provider
                    },
                    it.date,
                    reason
                ),
            }
        })
        .collect();
    let problems = report.count(Severity::Problem);
    let warnings = report.count(Severity::Warning);
    let software = report.analysis.software_count();
    let software_alert = (software > 0 && report.combined_severity() > report.overall).then(|| {
        let ru = std::ptr::eq(d, &i18n::RU);
        (
            severity_tone(report.combined_severity()),
            if ru {
                format!("Программные конфликты: {software}")
            } else {
                format!("Software conflicts: {software}")
            },
            if ru {
                "Доказательства в подробностях A5".into()
            } else {
                "See evidence in A5 Details".into()
            },
        )
    });
    let alert = software_alert.or_else(|| match report.overall {
        Severity::Problem => Some((
            Tone::Error,
            if warnings > 0 {
                d.driver_alert_problems_and_warnings_fmt
                    .replace("{problems}", &problems.to_string())
                    .replace("{warnings}", &warnings.to_string())
            } else {
                d.driver_alert_problems_only_fmt
                    .replace("{problems}", &problems.to_string())
            },
            d.driver_alert_problem_note.to_string(),
        )),
        Severity::Warning => Some((
            Tone::Warning,
            d.driver_alert_warning_fmt
                .replace("{warnings}", &warnings.to_string()),
            d.driver_alert_warning_note.to_string(),
        )),
        Severity::Ok | Severity::Incomplete if report.is_incomplete_ok() => Some((
            Tone::Warning,
            d.driver_alert_incomplete_fmt
                .replace("{gaps}", &report.coverage_gaps().len().to_string()),
            d.driver_alert_incomplete_note.to_string(),
        )),
        Severity::Ok | Severity::Incomplete => None,
    });
    DriversVm::Done {
        overall: if report.is_incomplete_ok() {
            Tone::Warning
        } else {
            severity_tone(report.combined_severity())
        },
        rows,
        more,
        alert,
        audit_summary: Some(driver_v2_window::counts(report, std::ptr::eq(d, &i18n::RU))),
        ok_line: d
            .driver_ok_line_fmt
            .replace("{devices}", &report.devices_scanned.to_string()),
    }
}

fn start_driver_audit(cancel: Arc<AtomicBool>, progress: Arc<Mutex<String>>) -> DriverAuditState {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // One working folder per run: a cancelled run's cleanup never
        // touches the files of the next one.
        let run = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let work = std::env::temp_dir()
            .join("WinStateDiag")
            .join(format!("driver-audit-{}-{run}", std::process::id()));
        let sink = Arc::new(move |text: String| {
            if let Ok(mut p) = progress.lock() {
                *p = text;
            }
        });
        let result = lifecycle::measure(Log::Startup, "driver-audit", || {
            driver_audit::run_audit_with_progress(&work, &cancel, Some(sink))
        });
        let _ = std::fs::remove_dir_all(&work);
        let _ = tx.send(result);
    });
    DriverAuditState::Running(rx)
}

/// Driver Audit evidence (same files the in-session audit writes).
fn driver_audit_evidence(report: &AuditReport) -> Vec<EvidenceFile> {
    let t = sysinfo::local_time();
    // Same tag style as the in-session audit: DriverAudit_dd-MM-yy_HH-mm-ss.
    let stem = format!(
        "DriverAudit_{}_{:02}-{:02}-{:02}",
        identity_date(t),
        t.hour,
        t.minute,
        t.second
    );
    let mut txt = vec![0xEF, 0xBB, 0xBF];
    txt.extend_from_slice(driver_audit::to_text(report).as_bytes());
    vec![
        EvidenceFile::new(
            format!("{stem}.json"),
            driver_audit::to_json(report).into_bytes(),
        ),
        EvidenceFile::new(format!("{stem}.txt"), txt),
    ]
}

/// SSD benchmark evidence: the real measured result (TXT + JSON).
/// Human-readable disk identity for the TXT/JSON evidence (v0.3.6,
/// multi-SSD): the physical-disk identity string when one was captured,
/// otherwise an explicit "не определён" — never silently omitted, so that
/// several SSD results in one report/ZIP stay distinguishable by content.
fn disk_identity_label(physical_identity: Option<&str>) -> String {
    match physical_identity {
        Some(id) if !id.is_empty() => id.to_string(),
        _ => "не определён (физический диск не обнаружен)".to_string(),
    }
}

/// Label/value rows of the NVMe Health facts shown in the SSD Details
/// popup. Raw controller values only (temperatures converted from Kelvin,
/// data units shown in TB next to nothing else); anything not read is
/// "n/a" — never 0 — and no row carries a verdict.
fn nvme_health_rows(h: &nvme_health::NvmeHealth, d: &i18n::Dict) -> Vec<(String, String)> {
    use nvme_health::ProbeStatus;
    let na = || d.nvme_value_unknown.to_string();
    let status = match h.status {
        ProbeStatus::Ok => "OK".to_string(),
        ProbeStatus::Unsupported => d.nvme_status_unsupported.to_string(),
        ProbeStatus::AccessDenied => d.nvme_status_access_denied.to_string(),
        ProbeStatus::Error => d.nvme_status_error.to_string(),
    };
    let mut rows = vec![(d.nvme_status_label.to_string(), status)];
    // v1.0 ATA / SATA SMART facts (read-only; UNSUPPORTED is honest).
    if let Some(a) = &h.ata_smart {
        rows.extend(a.fact_lines());
    }
    let Some(s) = h.smart.as_ref() else {
        if let Some(detail) = &h.status_detail {
            rows.push((String::new(), detail.clone()));
        }
        return rows;
    };
    let tb = |units: u128| {
        nvme_health::data_units_to_bytes(units)
            .map(|b| format!("{:.2} {}", b as f64 / 1e12, d.nvme_tb_unit))
            .unwrap_or_else(na)
    };
    let flags = nvme_health::critical_warning_flags(s.critical_warning);
    let warning = if flags.is_empty() {
        s.critical_warning.to_string()
    } else {
        format!("0x{:02X} ({})", s.critical_warning, flags.join(", "))
    };
    rows.push((d.nvme_critical_warning.into(), warning));
    rows.push((
        d.nvme_temperature.into(),
        s.composite_temperature_c()
            .map(|t| format!("{t} °C"))
            .unwrap_or_else(na),
    ));
    let sensors = s.temperature_sensors_c();
    if !sensors.is_empty() {
        let list: Vec<String> = sensors
            .iter()
            .map(|(n, t)| format!("#{n} {t} °C"))
            .collect();
        rows.push((d.nvme_temp_sensors.into(), list.join(", ")));
    }
    rows.push((
        d.nvme_available_spare.into(),
        format!("{} %", s.available_spare_percent),
    ));
    rows.push((
        d.nvme_spare_threshold.into(),
        format!("{} %", s.available_spare_threshold_percent),
    ));
    rows.push((
        d.nvme_percentage_used.into(),
        format!("{} %", s.percentage_used),
    ));
    rows.push((d.nvme_data_read.into(), tb(s.data_units_read)));
    rows.push((d.nvme_data_written.into(), tb(s.data_units_written)));
    rows.push((d.nvme_power_cycles.into(), s.power_cycles.to_string()));
    rows.push((d.nvme_power_on_hours.into(), s.power_on_hours.to_string()));
    rows.push((
        d.nvme_unsafe_shutdowns.into(),
        s.unsafe_shutdowns.to_string(),
    ));
    rows.push((
        d.nvme_media_errors.into(),
        s.media_and_data_integrity_errors.to_string(),
    ));
    rows.push((
        d.nvme_error_log_entries.into(),
        s.error_information_log_entries.to_string(),
    ));
    let error_log = match (&h.error_log_status, &h.error_log) {
        (ProbeStatus::Ok, Some(list)) => d
            .nvme_error_log_read_fmt
            .replace("{n}", &list.len().to_string()),
        (ProbeStatus::Unsupported, _) => d.nvme_status_unsupported.to_string(),
        (ProbeStatus::AccessDenied, _) => d.nvme_status_access_denied.to_string(),
        _ => d.nvme_status_error.to_string(),
    };
    rows.push((d.nvme_error_log.into(), error_log));
    rows
}

fn section_title(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).strong().color(c::TEXT_SECONDARY));
}

/// The per-pass table of one benchmark run (Details window).
fn pass_grid(ui: &mut egui::Ui, id: &str, result: &StorageDiagnosticSummary) {
    egui::Grid::new(id)
        .striped(true)
        .spacing(vec2(12.0, 6.0))
        .show(ui, |ui| {
            for heading in [
                "PASS", "READ", "WRITE", "R IOPS", "W IOPS", "R LAT", "W LAT", "R TIME", "W TIME",
            ] {
                ui.label(
                    egui::RichText::new(heading)
                        .strong()
                        .color(c::TEXT_SECONDARY),
                );
            }
            ui.end_row();
            for pass in &result.raw_passes {
                ui.label(pass.pass_number.to_string());
                ui.label(format!(
                    "{:.1} MB/s",
                    pass.run.read.mb_per_second * 1.048576
                ));
                ui.label(format!(
                    "{:.1} MB/s",
                    pass.run.write.mb_per_second * 1.048576
                ));
                ui.label(format!("{:.0}", pass.run.read.iops));
                ui.label(format!("{:.0}", pass.run.write.iops));
                ui.label(format!(
                    "{:.3} ms",
                    pass.run.read.average_latency.as_secs_f64() * 1000.0
                ));
                ui.label(format!(
                    "{:.3} ms",
                    pass.run.write.average_latency.as_secs_f64() * 1000.0
                ));
                ui.label(format!("{:.3} s", pass.run.read.elapsed.as_secs_f64()));
                ui.label(format!("{:.3} s", pass.run.write.elapsed.as_secs_f64()));
                ui.end_row();
            }
        });
}

/// `YYYY-MM-DDTHH:MM:SS` local time (NVMe Health `captured_at`).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn local_iso(t: sysinfo::LocalTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

#[cfg(test)]
fn ssd_benchmark_evidence(
    result: &StorageDiagnosticSummary,
    test_dir: &Path,
    duration_seconds: f64,
    previous: Option<&HistoryEntry>,
    disk_label: String,
) -> Vec<EvidenceFile> {
    ssd_benchmark_evidence_for(
        result,
        test_dir,
        duration_seconds,
        previous,
        disk_label,
        None,
        RunRole::Initial,
        None,
    )
}

/// v0.4.2: which run of the benchmark workflow produced the evidence.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RunRole {
    Initial,
    AutomaticRetest,
}

impl RunRole {
    fn code(self) -> &'static str {
        match self {
            RunRole::Initial => "initial",
            RunRole::AutomaticRetest => "automatic_retest",
        }
    }
}

/// Benchmark evidence. Additive v0.4.2 JSON fields: `physical_disk_index`,
/// `model` (per-disk manifest grouping) and `run_role`; the automatic
/// retest gets its own `_retest` file so both runs are always kept.
/// v1.0 evidence of an INVALID run (physically impossible for the
/// transport): raw facts + reason, explicitly not a performance result.
fn invalid_benchmark_evidence(
    result: &StorageDiagnosticSummary,
    test_dir: &Path,
    duration_seconds: f64,
    disk: Option<&storage_topology::PhysicalDiskInfo>,
    reason: &str,
) -> Vec<EvidenceFile> {
    let t = sysinfo::local_time();
    let mb = |v: f64| v * 1.048_576;
    let q = crate::deep_checks::json::string;
    let json = format!(
        "{{\"schema\":\"winstatediag.ssd_benchmark/1\",\"validity\":\"INVALID\",\"verdict\":\"BENCHMARK INVALID / RESULT NOT TRUSTED\",\"invalid_reason\":{},\"captured_at\":{},\"physical_disk_index\":{},\"model\":{},\"bus_type\":{},\"transport_ceiling_mb_s\":{},\"test_dir\":{},\"duration_s\":{:.3},\"read_max_mb_s\":{:.3},\"write_max_mb_s\":{:.3},\"note\":\"not disk performance; excluded from history and stability\"}}",
        q(reason),
        q(&local_iso(t)),
        disk.map(|d| d.index.to_string())
            .unwrap_or_else(|| "null".into()),
        disk.map(|d| q(d.model.trim()))
            .unwrap_or_else(|| "null".into()),
        disk.map(|d| q(&d.bus_type))
            .unwrap_or_else(|| "null".into()),
        disk.and_then(|d| storage_benchmark::transport_ceiling_mb_s(&d.bus_type))
            .map(|c| format!("{c:.0}"))
            .unwrap_or_else(|| "null".into()),
        q(&test_dir.display().to_string()),
        duration_seconds,
        mb(result.read_max_mib_s),
        mb(result.write_max_mib_s),
    );
    vec![EvidenceFile::new(
        format!("SSD_Benchmark_{}_INVALID.json", evidence_stamp(t)),
        json.into_bytes(),
    )]
}

fn ssd_benchmark_evidence_for(
    result: &StorageDiagnosticSummary,
    test_dir: &Path,
    duration_seconds: f64,
    previous: Option<&HistoryEntry>,
    disk_label: String,
    disk: Option<&storage_topology::PhysicalDiskInfo>,
    role: RunRole,
    retest_of: Option<&str>,
) -> Vec<EvidenceFile> {
    let t = sysinfo::local_time();
    // v1.0: the retest is named after the STORED stem of the initial run it
    // confirms (`<initial>_retest`), so the pair can never be mismatched
    // with another same-minute run (`_02`).
    let stem = match (role, retest_of) {
        (RunRole::Initial, _) => format!("SSD_Benchmark_{}", evidence_stamp(t)),
        (RunRole::AutomaticRetest, Some(initial)) => {
            format!("{}_retest", initial.trim_end_matches(".json"))
        }
        (RunRole::AutomaticRetest, None) => {
            format!("SSD_Benchmark_{}_retest", evidence_stamp(t))
        }
    };
    let mb = |mib: f64| mib * 1.048576;
    let mut text = String::new();
    text.push_str("WinDiag — SSD / NVMe benchmark\r\n");
    text.push_str(&format!("Дата: {} {}\r\n", t.date_dmy(), t.hms()));
    text.push_str(&format!("Папка теста: {}\r\n", test_dir.display()));
    text.push_str(&format!("Диск: {disk_label}\r\n"));
    if role == RunRole::AutomaticRetest {
        text.push_str(
            "Замер: автоматический контрольный повтор после нестабильного первого замера\r\n",
        );
    }
    text.push_str(&format!(
        "Профиль: блок {} байт, QD{}, файл {} байт, проходов {}\r\n",
        result.profile.block_size,
        result.profile.queue_depth,
        result.profile.test_file_size,
        result.profile.pass_count
    ));
    text.push_str(&format!("Длительность: {duration_seconds:.1} с\r\n"));
    text.push_str(&format!("Режим I/O: {BENCH_IO_MODE_RU}\r\n"));
    text.push_str(&format!("Объём теста: {BENCH_SCOPE_RU}\r\n"));
    text.push_str(&format!(
        "READ: {:.1} MB/s (min {:.1}, max {:.1}, разброс {:.2}%)\r\n",
        mb(result.summary_read_mib_s),
        mb(result.read_min_mib_s),
        mb(result.read_max_mib_s),
        result.read_variation_percent
    ));
    text.push_str(&format!(
        "WRITE: {:.1} MB/s (min {:.1}, max {:.1}, разброс {:.2}%)\r\n",
        mb(result.summary_write_mib_s),
        mb(result.write_min_mib_s),
        mb(result.write_max_mib_s),
        result.write_variation_percent
    ));
    // One shared source of truth for the STABLE/ACCEPT/UNSTABLE thresholds
    // (`stability_level`), used identically by the GUI and by this TXT/JSON
    // evidence, so a spread like 10.38% is never ACCEPT in the GUI and
    // "unstable" in the report.
    let read_level = stability_level(result.read_variation_percent);
    let write_level = stability_level(result.write_variation_percent);
    let overall_level = read_level.max(write_level);
    text.push_str(&format!(
        "Стабильность: {} ({BENCH_STABILITY_RULE})\r\n",
        stability_text(overall_level)
    ));
    match previous {
        Some(p) => text.push_str(&format!(
            "Предыдущий совместимый замер: READ {:.1} MB/s, WRITE {:.1} MB/s\r\n",
            mb(p.read_mib_s),
            mb(p.write_mib_s)
        )),
        None => text.push_str("Предыдущий совместимый замер: нет\r\n"),
    }
    text.push_str("Проходы:\r\n");
    let mut passes = Vec::new();
    for pass in &result.raw_passes {
        text.push_str(&format!(
            "  #{}: READ {:.1} MB/s, WRITE {:.1} MB/s, R IOPS {:.0}, W IOPS {:.0}\r\n",
            pass.pass_number,
            mb(pass.run.read.mb_per_second),
            mb(pass.run.write.mb_per_second),
            pass.run.read.iops,
            pass.run.write.iops
        ));
        passes.push(format!(
            "{{\"pass\":{},\"read_mb_s\":{:.3},\"write_mb_s\":{:.3},\"read_iops\":{:.1},\"write_iops\":{:.1}}}",
            pass.pass_number,
            mb(pass.run.read.mb_per_second),
            mb(pass.run.write.mb_per_second),
            pass.run.read.iops,
            pass.run.write.iops
        ));
    }
    let json_str = |s: &str| {
        let mut out = String::from("\"");
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    };
    let json = format!(
        "{{\"schema\":\"winstatediag.ssd_benchmark/1\",\"run_role\":{},\"captured_at\":{},\"retest_of\":{},\"physical_disk_index\":{},\"model\":{},\"test_dir\":{},\"disk\":{},\"block_size\":{},\"queue_depth\":{},\"test_file_size\":{},\"pass_count\":{},\"duration_s\":{:.3},\"read_mb_s\":{:.3},\"write_mb_s\":{:.3},\"read_variation_percent\":{:.3},\"write_variation_percent\":{:.3},\"stability\":{},\"stable\":{},\"stability_rule\":{},\"io_mode\":{},\"test_scope\":{},\"passes\":[{}]}}",
        json_str(role.code()),
        json_str(&local_iso(t)),
        retest_of
            .map(|r| json_str(&format!("{}.json", r.trim_end_matches(".json"))))
            .unwrap_or_else(|| "null".into()),
        disk.map(|d| d.index.to_string())
            .unwrap_or_else(|| "null".into()),
        disk.map(|d| json_str(d.model.trim()))
            .unwrap_or_else(|| "null".into()),
        json_str(&test_dir.display().to_string()),
        json_str(&disk_label),
        result.profile.block_size,
        result.profile.queue_depth,
        result.profile.test_file_size,
        result.profile.pass_count,
        duration_seconds,
        mb(result.summary_read_mib_s),
        mb(result.summary_write_mib_s),
        result.read_variation_percent,
        result.write_variation_percent,
        json_str(stability_text(overall_level)),
        // v1.0: `stable` = the run is ACCEPTED as a measurement (STABLE or
        // ACCEPT), the same verdict as `stability` — never "ACCEPT" with
        // "stable": false.
        overall_level != StabilityLevel::Unstable,
        json_str(BENCH_STABILITY_RULE),
        json_str(BENCH_IO_MODE),
        json_str(BENCH_SCOPE),
        passes.join(",")
    );
    let json = if let (Some(d), Ok(mut value)) =
        (disk, serde_json::from_str::<serde_json::Value>(&json))
    {
        value["physical_id_sha256"] = serde_json::json!(full_tests::identifier(d));
        value["capacity_bytes"] = serde_json::json!(d.size_bytes);
        value["interface"] = serde_json::json!(d.bus_type);
        value["previous_comparable"]=serde_json::json!(previous.map(|r|serde_json::json!({"unix":r.timestamp_unix,"read_mib_s":r.read_mib_s,"write_mib_s":r.write_mib_s})));
        value.to_string()
    } else {
        json
    };
    let mut txt = vec![0xEF, 0xBB, 0xBF];
    txt.extend_from_slice(text.as_bytes());
    vec![
        EvidenceFile::new(format!("{stem}.txt"), txt),
        EvidenceFile::new(format!("{stem}.json"), json.into_bytes()),
    ]
}

/// The Hardware Report progress window (modal, no invented percentage).
pub(crate) fn draw_hardware_progress(
    ctx: &egui::Context,
    d: &i18n::Dict,
    status: &str,
    elapsed: &str,
) {
    let time = ctx.input(|i| i.time);
    egui::Modal::new(egui::Id::new("hardware_progress"))
        .frame(
            egui::Frame::window(&ctx.global_style())
                .fill(c::BG_CARD)
                .inner_margin(egui::Margin::same(22)),
        )
        .show(ctx, |ui| {
            ui.set_width(380.0);
            ui.label(
                egui::RichText::new(d.hw_progress_title)
                    .size(18.0)
                    .strong()
                    .color(c::TEXT_PRIMARY),
            );
            ui.add_space(10.0);
            ui.label(egui::RichText::new(status).color(c::TEXT_PRIMARY));
            ui.add_space(12.0);
            // Indeterminate activity bar: no invented percentage.
            let (bar, _) =
                ui.allocate_exact_size(vec2(ui.available_width(), 6.0), egui::Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(bar, egui::CornerRadius::same(3), c::BG_FIELD);
            let seg = bar.width() * 0.28;
            let phase = (time * 0.6).fract() as f32;
            let x0 = bar.left() - seg + (bar.width() + seg) * phase;
            let active = Rect::from_min_max(
                egui::pos2(x0.max(bar.left()), bar.top()),
                egui::pos2((x0 + seg).min(bar.right()), bar.bottom()),
            );
            if active.width() > 0.0 {
                painter.rect_filled(active, egui::CornerRadius::same(3), c::BLUE_PRIMARY);
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(d.hw_progress_please_wait).color(c::TEXT_SECONDARY));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(elapsed).color(c::TEXT_SECONDARY));
                });
            });
        });
}

/// Background CryptoPro work: read-only check or confirmed ReHash.
enum CryptoEvent {
    /// v1.1: the registry inventory of the same check (sent first).
    Inventory(cryptopro::Inventory),
    Checked(cryptopro::Detection, cryptopro::HashState),
    Rehashed(cryptopro::RehashOutcome),
}

/// v0.4.4 Crash Dump analyzer UI state.
#[derive(Default)]
struct CrashState {
    inventory: Option<Result<crash_dump::Inventory, String>>,
    /// v1.0 evidence fix: the SessionId whose scan collected `inventory`
    /// (a later analysis of the cached listing never re-labels it).
    inventory_session: Option<String>,
    /// v1.1: origin of the RUNNING scan, and of / time of the inventory.
    scan_origin: Option<CheckOrigin>,
    inventory_checked: Option<CheckStamp>,
    /// v1.1: a full diagnostic started while the preflight scan ran — a
    /// fresh session scan follows it (the preflight listing never joins
    /// a client report).
    rescan_for_session: bool,
    /// v1.1: the session package that asked for that fresh scan.
    rescan_package: Option<SharedPackage>,
    /// v1.1: the SessionId a running SESSION scan belongs to.
    scan_session: Option<String>,
    analyses: Vec<crash_dump::DumpAnalysis>,
    busy: CrashBusy,
    /// v1.0 live stage of the running analysis.
    progress: Option<AnalysisProgress>,
    /// v1.0 embedded installer.
    install: InstallState,
    install_error: Option<String>,
    /// v1.0 local install journal (Details).
    install_log: Vec<String>,
    #[cfg(test)]
    install_log_open: bool,
    #[cfg(test)]
    selected_dump: usize,
}

/// v1.0 real progress of the running analysis (stages from the debugger's
/// own output; no percentage).
#[derive(Clone, Debug)]
struct AnalysisProgress {
    stage: crash_dump::AnalysisStage,
    started: Instant,
    dump_index: usize,
    dump_total: usize,
    dump_name: String,
    symbols_downloading: bool,
}

/// v1.0 embedded WinDbg installer state.
#[derive(Clone, Debug, Default, PartialEq)]
enum InstallState {
    #[default]
    Idle,
    Running {
        stage: crash_dump::InstallStage,
        percent: Option<u8>,
    },
    /// winget reported success; the analyzer is being re-detected.
    Verifying,
    Succeeded,
    Failed(String),
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum CrashBusy {
    #[default]
    Idle,
    // Constructed by the Windows-only inventory collector.
    #[cfg_attr(not(windows), allow(dead_code))]
    Scanning,
    Analyzing,
}

/// One analyzed dump from the worker.
struct AnalyzedDump {
    dump: crash_dump::DumpFile,
    bugcheck: Option<crash_dump::BugcheckEvent>,
    status: crash_dump::AnalysisStatus,
    raw: String,
    /// v1.0 `lmvm` + installed-driver resolution of the implicated module.
    module_info: Option<crash_dump::ModuleInfo>,
    resolution: Option<crash_dump::DriverResolution>,
}

/// Messages of the crash worker thread.
#[cfg_attr(any(not(windows), test), allow(dead_code))]
enum CrashMsg {
    Inventory(Result<crash_dump::Inventory, String>),
    /// v1.0 real stage reached (index of the dump, total dumps, name).
    Stage(crash_dump::AnalysisStage, usize, usize, String),
    /// v1.0 the local symbol cache is growing (Microsoft symbol download).
    Symbols(bool),
    Analyzed(Vec<AnalyzedDump>),
}

/// v1.0 one physical disk of the read-only ATA SMART scan.
#[derive(Clone, Debug)]
struct AtaDisk {
    index: u32,
    physical_identity: String,
    captured_at: String,
    model: String,
    bus: String,
    smart: crate::ata_smart::AtaSmart,
}

/// Automatic read-only scan uses the protocol matching each discovered disk.
/// Failures remain per-disk evidence, never inferred healthy from inventory.
fn collect_automatic_nvme(
    disks: &[storage_topology::PhysicalDiskInfo],
    source: &dyn nvme_health::NvmeLogSource,
    captured_at: &str,
) -> Vec<nvme_health::NvmeHealth> {
    disks
        .iter()
        .filter(|d| d.bus_type.eq_ignore_ascii_case("NVMe"))
        .map(|d| nvme_health::collect(source, d, captured_at))
        .collect()
}

/// v1.0 messages of the hidden installer thread.
#[cfg_attr(not(windows), allow(dead_code))]
enum InstallMsg {
    Line(String),
    Done(crash_dump::InstallResult),
    Verified(crate::dump_manager::analyzer::AnalyzerCheck),
}

/// PowerShell host used by the Windows collectors.
#[cfg_attr(not(windows), allow(dead_code))]
const PS_HOST: &str = "powershell.exe";

/// Local symbol cache for headless dump analysis.
// Used by the analysis thread, which never runs under `cfg(test)`.
#[cfg_attr(any(not(windows), test), allow(dead_code))]
fn symbol_cache_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WinStateDiag")
        .join("Symbols")
}

/// Total size of the files under `dir` (symbol-download detection; read
/// only, bounded depth).
#[cfg_attr(any(not(windows), test), allow(dead_code))]
fn dir_size(dir: &Path) -> u64 {
    fn walk(p: &Path, depth: u32) -> u64 {
        let Ok(rd) = std::fs::read_dir(p) else {
            return 0;
        };
        rd.flatten()
            .map(|e| match e.metadata() {
                Ok(m) if m.is_dir() && depth < 4 => walk(&e.path(), depth + 1),
                Ok(m) => m.len(),
                Err(_) => 0,
            })
            .sum()
    }
    walk(dir, 0)
}

/// Short, safe idle between an UNSTABLE first run and its retest.
const RETEST_IDLE: Duration = Duration::from_secs(10);
/// Extra time the retest waits for the health read before failing closed.
const RETEST_HEALTH_WAIT: Duration = Duration::from_secs(45);

/// Messages of the background health/event probe (sent on Windows only).
#[cfg_attr(not(windows), allow(dead_code))]
enum ProbeMsg {
    Health(nvme_health::NvmeHealth),
    Events(String, storage_health::EventsInput),
}

/// One physical disk's storage correlation (first run, retest, health,
/// events). The first run is never discarded.
struct StorageAssessment {
    disk: Option<storage_topology::PhysicalDiskInfo>,
    first: StorageDiagnosticSummary,
    first_duration: f64,
    first_previous: Option<HistoryEntry>,
    second: Option<StorageDiagnosticSummary>,
    /// v1.0 duration of the automatic retest (Disk Details).
    second_duration: Option<f64>,
    retest: storage_health::RetestOutcome,
    benchmark_files: Vec<String>,
    health_file: Option<String>,
    events: storage_health::EventsInput,
    health_pending: bool,
    events_pending: bool,
    classification: Option<storage_health::Classification>,
    /// v1.0 item 18: session start (benchmark accepted).
    started_at: String,
    /// v1.0 Client Identity: the session package of THIS run; its health,
    /// correlation and storage history record belong to that session even
    /// when another benchmark / session starts before they complete.
    package: Option<SharedPackage>,
}

fn bench_facts(r: &StorageDiagnosticSummary) -> storage_health::BenchmarkFacts {
    let level =
        stability_level(r.read_variation_percent).max(stability_level(r.write_variation_percent));
    storage_health::BenchmarkFacts {
        stability: match level {
            StabilityLevel::Stable => storage_health::BenchStability::Stable,
            StabilityLevel::Acceptable => storage_health::BenchStability::Accept,
            StabilityLevel::Unstable => storage_health::BenchStability::Unstable,
        },
        read_variation_percent: r.read_variation_percent,
        write_variation_percent: r.write_variation_percent,
    }
}

/// Elapsed seconds as an "mm:ss" clock (live Test 1 / Test 2 timer).
fn clock_mm_ss(secs: u64) -> String {
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

/// "UNSTABLE (WRITE 18.40%)": a run's overall level and its worst spread.
fn test_vm(
    r: &StorageDiagnosticSummary,
    previous: Option<&HistoryEntry>,
    d: &i18n::Dict,
) -> TestVm {
    let mb = |mib: f64| format!("{:.0}", mib * 1.048576);
    let level =
        stability_level(r.read_variation_percent).max(stability_level(r.write_variation_percent));
    let pct = |v: Option<f64>| v.map(|x| format!("{x:+.1}%")).unwrap_or_else(|| "—".into());
    TestVm {
        read: mb(r.summary_read_mib_s),
        write: mb(r.summary_write_mib_s),
        stability: format!(
            "{} · R {:.1}% / W {:.1}%",
            stability_text(level),
            r.read_variation_percent,
            r.write_variation_percent
        ),
        tone: stability_tone(level),
        delta: previous.map(|p| {
            d.test_delta_fmt
                .replace(
                    "{r}",
                    &pct(ssd_history::delta_percent(
                        r.summary_read_mib_s,
                        p.read_mib_s,
                    )),
                )
                .replace(
                    "{w}",
                    &pct(ssd_history::delta_percent(
                        r.summary_write_mib_s,
                        p.write_mib_s,
                    )),
                )
        }),
    }
}

/// "UNSTABLE 18.4%": compact form for the dashboard note lines.
fn run_brief(r: &StorageDiagnosticSummary) -> String {
    let level =
        stability_level(r.read_variation_percent).max(stability_level(r.write_variation_percent));
    let v = r.read_variation_percent.max(r.write_variation_percent);
    format!("{} {v:.1}%", stability_text(level))
}

fn storage_tone(state: storage_health::StorageState) -> Tone {
    use storage_health::StorageState as S;
    match state {
        S::Ok | S::AnomalyNotConfirmed => Tone::Success,
        S::InsufficientData => Tone::Idle,
        S::BenchmarkAnomalyRetest | S::BenchmarkAnomalyCheck | S::StorageAttention => Tone::Warning,
        S::StorageProblem => Tone::Error,
    }
}

enum BenchmarkEvent {
    Temperatures(Option<f64>, Option<f64>),
    Progress(DiagnosticProgress),
    Finished(Result<StorageDiagnosticSummary, String>),
}

enum BenchmarkUiState {
    Idle,
    /// v0.4.2: the first run was UNSTABLE — a short idle before the ONE
    /// automatic confirmation retest. The first result is kept (it is what
    /// a cancel/skip returns to) and stays in evidence/history.
    RetestWaiting {
        identity: String,
        result: StorageDiagnosticSummary,
        until: Instant,
        /// Latest moment to wait for the health read before failing closed.
        deadline: Instant,
    },
    Running {
        progress: DiagnosticProgress,
        rx: Receiver<BenchmarkEvent>,
        cancel: Arc<AtomicBool>,
        started: Instant,
        /// Kept for disk-identity lookup once the run finishes (spec §17).
        test_dir: PathBuf,
        /// Physical-disk identity of the candidate selected when this run
        /// started (v0.3.6, multi-SSD) — `None` when no candidate could be
        /// enumerated, in which case history falls back to the older
        /// volume-serial identity (`ssd_history::disk_identity_for`).
        physical_identity: Option<String>,
        /// v0.4.5 latest measured MiB/s (live Test block values).
        live_write: Option<f64>,
        live_read: Option<f64>,
    },
    Done {
        result: StorageDiagnosticSummary,
        duration_seconds: f64,
        /// Most recent history entry compatible with this run (same disk,
        /// same profile) — `None` on the very first benchmark for this
        /// disk/profile combination. Never a fabricated value.
        previous: Option<HistoryEntry>,
    },
    Failed(String),
    Cancelled,
}
pub struct WinStateDiagApp {
    /// v1.0: crisp multi-size resource icon on every native window.
    window_icons: crate::win_icon::WindowIcons,
    startup_started: Option<Instant>,
    startup_files: Option<Receiver<std::io::Result<()>>>,
    exit_request: Option<ExitRequest>,
    package_status: PackageDisplay,
    client_name: String,
    saved_client_name: String,
    computer_name: String,
    mode: DiagnosticMode,
    deep_checks: DeepChecks,
    include_hardware: bool,
    state: RunState,
    journal: SessionJournal,
    bench_hold: Option<(String, Instant)>,
    /// v0.3.7 full-journal viewer window.
    journal_viewer_open: bool,
    markdown_view: Option<(PathBuf, String)>,
    journal_viewer_status: Option<JournalViewerStatus>,
    /// v0.4.0: SFC / DISM / CHKDSK results of the last EXPC run.
    deep_check_results: Vec<DeepCheckOutcome>,
    repair_ui: repair_ui::RepairUi,
    repair_center: RepairCenterState,
    about: crate::about::AboutUi,
    maintenance: crate::maintenance::Maintenance,
    smart_clean: crate::maintenance::Maintenance,
    dump_manager: crate::dump_manager::Manager,
    privacy_ui: crate::privacy::Window,
    terminal: Option<terminal::Terminal>,
    shell_rx: Option<Receiver<Result<Option<PathBuf>, crate::shell_ps::LaunchError>>>,
    shell_catalog: Option<Result<Vec<crate::shell_ps::Shell>, crate::shell_ps::LaunchError>>,
    shell_catalog_rx:
        Option<Receiver<Result<Vec<crate::shell_ps::Shell>, crate::shell_ps::LaunchError>>>,
    shell_mode: u8,
    shell_update: Option<Receiver<String>>,
    shell_status: String,
    shell_cancel: Option<std::path::PathBuf>,
    shell_options_open: bool,
    header_settings: bool,
    ram_details_open: bool,
    reliability_ui: reliability_ui::ReliabilityUi,
    /// v0.4.1: every EXPC check of the last run (details window).
    expc_checks: Vec<deep_checks::ExpcCheck>,
    expc_details_open: bool,
    expc_export_status: Option<ExportStatus>,
    /// v0.4.5 Copy/Save status of the per-stage Details window.
    stage_export_status: Option<ExportStatus>,
    /// v1.0 Copy / Save as status lines of the remaining Details windows.
    #[cfg(test)]
    crash_export_status: Option<ExportStatus>,
    disk_export_status: Option<ExportStatus>,
    gpo_export_status: Option<ExportStatus>,
    /// v0.4.5 Copy/Save status of the sensor Details window.
    sensors_export_status: Option<ExportStatus>,
    driver_export_status: Option<ExportStatus>,
    #[cfg(test)]
    driver_rerun_requests: usize,
    theme_ready: bool,
    benchmark_path: String,
    benchmark_state: BenchmarkUiState,
    /// Tracks per-step state for all 14 EXPC pipeline steps.
    live_check: live_check::Monitor,
    disk_plan: full_tests::Plan,
    bench_temperatures: (Option<f64>, Option<f64>),
    expc_tracker: ExpcSubStageTracker,
    /// When the current diagnostic session was started (for elapsed / ETA).
    session_started: Option<Instant>,
    /// Active run time at completion, cancellation or failure. Independent of session uptime.
    stopped_elapsed: Option<u64>,
    /// Smooth UI contract: on-screen values glide toward the real target.
    /// Windows edition + build for the status bar (read once).
    os_label: String,
    raw_passes_open: bool,
    /// The user opened the current report once (stops its attention pulse).
    report_opened: bool,
    ai_export: AiExportState,
    session_zip_job: Option<SessionZipJob>,
    ai_analysis: AiAnalysisState,
    client_report: ClientReportUi,
    powerlab_started: bool,
    hardware_support: HardwareSupportState,
    bios_ui: BiosUiState,
    #[cfg(test)]
    bios_test_body: Option<Result<String, String>>,
    /// `<EXE dir>\Reports`: the only place a final report may be opened from.
    reports_root: PathBuf,
    /// v1.0 item 18: identity of this app run's storage sessions.
    storage_session_id: String,
    /// The one cumulative report package of this running WinStateDiag.
    package: SharedPackage,
    /// Stop request of the running diagnostic (None when nothing runs).
    session_cancel: Option<Arc<AtomicBool>>,
    hardware: HardwareViewState,
    /// CryptoPro card: current state (None while a check/ReHash runs).
    crypto: Option<cryptopro::HashState>,
    crypto_detection: cryptopro::Detection,
    crypto_rx: Option<Receiver<CryptoEvent>>,
    /// v1.0: read-only startup inventory (presence / version / licence),
    /// registry only; the HASH check stays with the diagnostic.
    crypto_inventory: Option<cryptopro::Inventory>,
    /// v1.1: origin of the running / last CryptoPro check and its time.
    crypto_origin: CheckOrigin,
    crypto_checked: Option<CheckStamp>,
    /// v1.1: a full diagnostic started while the preflight check was still
    /// running — a fresh SESSION check follows it (never reused).
    crypto_recheck_for_session: bool,
    /// v1.1: the SessionId a running SESSION CryptoPro check belongs to.
    crypto_op_session: Option<String>,
    /// v1.1 CryptoPro Details window + ReHash confirmation dialog.
    crypto_details_open: bool,
    crypto_rehash_confirm: bool,
    crypto_export_status: Option<ExportStatus>,
    /// v1.1: the last ReHash outcome line (Details).
    crypto_last_rehash: Option<String>,
    driver_audit: DriverAuditState,
    driver_progress: Arc<Mutex<String>>,
    driver_last_error: Option<String>,
    /// v1.1: origin of the running / last Driver Audit and its time.
    driver_origin: CheckOrigin,
    driver_checked: Option<CheckStamp>,
    /// v1.1: this UI's Driver Audit history (Details journal; clearing it
    /// never touches Windows logs or saved reports).
    driver_history: Vec<DriverHistoryEntry>,
    driver_history_clear_confirm: bool,
    /// v1.1: the last good result while a re-check runs.
    driver_previous: Option<Box<AuditReport>>,
    /// v1.1: cancel flag of the running app-side Driver Audit.
    driver_cancel: Option<Arc<AtomicBool>>,
    /// v1.1: a cancelled audit whose worker has not finished yet.
    driver_draining: Option<Receiver<Result<AuditReport, String>>>,
    /// v1.1: when the launch preflight started (None = not started).
    preflight_started: Option<CheckStamp>,
    /// v1.1 Hardware Passport 2.0: the collector JSON (built in the UI
    /// language when drawn), window and export status.
    passport2_json: Option<String>,
    passport2_open: bool,
    passport2_status: Option<ExportStatus>,
    drivers_open: bool,
    driver_ui: driver_v2_window::State,
    /// v0.4.4: active page (Diagnostics / Hardware).
    page: Page,
    /// Crash Dump / BSOD analyzer state.
    crash: CrashState,
    crash_rx: Option<Receiver<CrashMsg>>,
    /// v1.0 read-only ATA SMART of every physical disk (HDDs included).
    ata_scan: Option<Vec<AtaDisk>>,
    drive_optimizer: crate::drive_optimizer::Window,
    drive_inventory_applied: Option<u64>,
    drive_inventory_receipts: Vec<SharedPackage>,
    ata_rx: Option<Receiver<(Vec<AtaDisk>, Vec<nvme_health::NvmeHealth>)>>,
    automatic_nvme: Vec<nvme_health::NvmeHealth>,
    ata_evidence_pending: bool,
    /// v1.0 aggregated event evidence of this session.
    event_evidence: Option<Result<(Vec<events::Aggregate>, Option<bool>), String>>,
    /// v1.0 hidden WinDbg installer output.
    install_rx: Option<Receiver<InstallMsg>>,
    crash_details_open: bool,
    /// After an explicit "install analyzer" click: (launched, last re-scan).
    /// The debugger is re-detected periodically for 10 minutes.
    crash_redetect: Option<(Instant, Instant)>,
    /// v1.20 shared PowerLab sensor stream (3 s sampling; session min/max).
    sensors: Option<sensors::Snapshot>,
    sensors_rx: Option<Receiver<sensors::Snapshot>>,
    /// v1.0 item 8: when the current sensor read started (real timer).
    sensors_started: Option<Instant>,
    /// v1.0 item 8: the last read failed (cleared by the next read).
    sensors_error: Option<String>,
    /// Write sensor evidence for the read in flight.
    sensor_reports: Vec<SensorEvidence>,
    sensors_details_open: bool,
    powerlab: crate::powerlab::Monitor,
    /// v0.4.5 compact computer passport (read-only CIM collector).
    passport: Option<Result<passport::Passport, String>>,
    passport_rx: Option<Receiver<Result<passport::Passport, String>>>,
    repaint: Option<egui::Context>,
    /// v0.4.5 text queued for the clipboard (copied on the next frame).
    clipboard_out: Option<String>,
    /// v0.4.5 per-stage Details window (0-based EXPC stage index).
    stage_details: Option<usize>,
    /// Group Policy / ADMX health.
    gpo: Option<Result<(gpo_admx::GpoInputs, gpo_admx::GpoResult), String>>,
    gpo_rx: Option<Receiver<Result<gpo_admx::GpoInputs, String>>>,
    gpo_details_open: bool,
    window_fitted: bool,
    window_position_attempts: u8,
    /// Physical SSD/NVMe disks WinStateDiag could enumerate on this machine
    /// (v0.3.6, multi-SSD). Empty when enumeration is unavailable (e.g. any
    /// non-Windows build, or a Windows machine where the probe failed) —
    /// never a fabricated single entry.
    ssd_candidates: Vec<DiskCandidate>,
    /// Index into `ssd_candidates` currently targeted by the benchmark.
    ssd_selected: usize,
    /// v1.0: the background launch enumeration of the disk selector.
    /// v0.3.6 §10 regression guard: per-physical-disk cache of this
    /// session's own last completed benchmark, keyed by the same
    /// `disk_identity` string used for on-disk history. Selecting a
    /// different physical disk WITHOUT rerunning the benchmark must
    /// immediately show that disk's own latest+previous READ/WRITE
    /// results — never another disk's, and never stale data — so
    /// `select_ssd_disk` restores from this cache instead of leaving the
    /// single shared `benchmark_state` pointed at whichever disk ran last.
    ssd_results:
        std::collections::HashMap<String, (StorageDiagnosticSummary, f64, Option<HistoryEntry>)>,
    /// Native NVMe Health (experimental, read-only): the latest health
    /// record per physical disk, keyed by the SAME
    /// `storage_topology::physical_disk_identity` the benchmark uses —
    /// never by drive letter. Facts only; no severity is derived from it.
    nvme_health: std::collections::HashMap<String, nvme_health::NvmeHealth>,
    /// Pending background health + storage-event read (started after a
    /// completed first benchmark run).
    nvme_rx: Option<Receiver<ProbeMsg>>,
    /// v0.4.2 storage correlation, per physical disk identity.
    assessments: std::collections::HashMap<String, StorageAssessment>,
    /// Identity whose automatic retest run is executing (one at most).
    retest_identity: Option<String>,
    /// Idle before the automatic retest (tests shorten it).
    retest_idle: Duration,
    /// Test seam: lets tests drive a "running" benchmark without I/O.
    #[cfg(test)]
    bench_test_tx: Option<std::sync::mpsc::Sender<BenchmarkEvent>>,
    /// Active UI language (v0.3.6 bilingual pass). Loaded once at startup
    /// from the portable-safe preference file next to the EXE; switching it
    /// live never rebuilds the window, only the next frame's `DashboardVm`.
    language: Language,
    /// Folder holding the portable language preference file (the EXE's
    /// folder in production; a temporary folder in tests).
    language_pref_dir: PathBuf,
    /// VISUAL_REFERENCE mode (`--visual-reference`), QA only.
    reference: Option<ReferenceMode>,
    /// v1.0 Client Identity: sessions opened by this process (SessionId
    /// suffix, unique within the second-resolution stamp + PID).
    session_seq: u32,
    /// Crash analyzer clicked before any inventory existed: the scan runs
    /// first and the analysis follows it.
    crash_analyze_after_scan: bool,
    /// v1.0 Client Identity: the session package each UI-thread module
    /// (sensors, gpo, ata, crash, events, drivers, storage) was started in.
    op_packages: std::collections::HashMap<&'static str, SharedPackage>,
    /// Last diagnostic input accepted by the report (package, evidence, execution).
    manifest_states: Option<(usize, u64, &'static str)>,
    manifest_states_dirty: bool,
    /// Test seam: every diagnostic collector start request, in order (unit
    /// tests never start the real collectors / subprocesses).
    #[cfg(test)]
    collector_requests: Vec<&'static str>,
    /// Test seam: (client, computer) of the last diagnostic engine request
    /// and its event sender (tests inject Cancelled / Finished).
    #[cfg(test)]
    test_session_request: Option<(String, String)>,
    #[cfg(test)]
    engine_test_tx: Option<Sender<EngineEvent>>,
}

/// `%SystemDrive%` (for the CHKDSK manual command text), `C:` if unset.
fn system_drive() -> String {
    std::env::var("SystemDrive")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "C:".into())
}

/// Folder of the portable EXE (the report destination lives under it).
fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn load_client_name(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("WinStateDiag.client"))
        .ok()
        .filter(|s| s.len() <= 4096 && !s.contains('\0'))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

impl Default for WinStateDiagApp {
    fn default() -> Self {
        Self::new(None)
    }
}

impl WinStateDiagApp {
    pub(crate) fn new(repaint: Option<egui::Context>) -> Self {
        let computer_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "UNKNOWN-PC".into());
        // v0.4.0: full build with the update revision (26200.xxxx) when
        // Windows reports it; the footer text is right-aligned and the left
        // text is clipped to the remaining room, so the layout is unchanged.
        let (product, build) = sysinfo::windows_edition_and_full_build();
        let os_label = if build.is_empty() {
            product
        } else {
            format!("{product}   {build}")
        };
        let executable_dir = exe_dir();
        let preference_dir = crate::app_paths::data_root(&executable_dir);
        let saved_client_name = load_client_name(&preference_dir);
        let mut app = Self {
            startup_started: None,
            startup_files: None,
            exit_request: None,
            package_status: PackageDisplay::default(),
            client_name: saved_client_name.clone(),
            saved_client_name,
            computer_name,
            mode: DiagnosticMode::Standard,
            deep_checks: DeepChecks::default(),
            include_hardware: true,
            state: RunState::Idle,
            journal: SessionJournal::default(),
            bench_hold: None,
            journal_viewer_open: false,
            markdown_view: None,
            journal_viewer_status: None,
            deep_check_results: Vec::new(),
            repair_ui: repair_ui::RepairUi::default(),
            repair_center: RepairCenterState::default(),
            about: crate::about::AboutUi::default(),
            maintenance: Default::default(),
            smart_clean: crate::maintenance::Maintenance::new_smart(),
            dump_manager: Default::default(),
            privacy_ui: Default::default(),
            terminal: None,
            shell_rx: None,
            shell_catalog: None,
            shell_catalog_rx: None,
            shell_mode: if cfg!(test) {
                0
            } else {
                match std::fs::read(preference_dir.join("shell-mode.txt")).as_deref() {
                    Ok(b"latest") => 2,
                    Ok(b"builtin") => 1,
                    _ => 0,
                }
            },
            shell_update: None,
            shell_status: String::new(),
            shell_cancel: None,
            shell_options_open: false,
            header_settings: false,
            ram_details_open: false,
            reliability_ui: reliability_ui::ReliabilityUi::default(),
            expc_checks: Vec::new(),
            expc_details_open: false,
            expc_export_status: None,
            stage_export_status: None,
            #[cfg(test)]
            crash_export_status: None,
            disk_export_status: None,
            gpo_export_status: None,
            sensors_export_status: None,
            driver_export_status: None,
            #[cfg(test)]
            driver_rerun_requests: 0,
            theme_ready: false,
            benchmark_path: std::env::temp_dir().display().to_string(),
            benchmark_state: BenchmarkUiState::Idle,
            live_check: Default::default(),
            disk_plan: Default::default(),
            bench_temperatures: (None, None),
            expc_tracker: ExpcSubStageTracker::default(),
            session_started: None,
            stopped_elapsed: None,
            os_label,
            raw_passes_open: false,
            report_opened: false,
            ai_export: AiExportState::default(),
            session_zip_job: None,
            ai_analysis: AiAnalysisState::default(),
            client_report: ClientReportUi::default(),
            powerlab_started: false,
            hardware_support: HardwareSupportState::default(),
            bios_ui: BiosUiState::default(),
            #[cfg(test)]
            bios_test_body: None,
            reports_root: exe_dir().join("Reports"),
            storage_session_id: {
                let t = sysinfo::local_time();
                crate::storage_history::new_session_id(&format!(
                    "{:04}{:02}{:02}-{:02}{:02}{:02}",
                    t.year, t.month, t.day, t.hour, t.minute, t.second
                ))
            },
            package: Arc::new(Mutex::new(SessionPackage::for_exe_dir(&exe_dir()))),
            session_cancel: None,
            hardware: HardwareViewState::Idle,
            crypto: None,
            crypto_detection: cryptopro::Detection::NotInstalled,
            crypto_rx: None,
            crypto_inventory: None,
            crypto_origin: CheckOrigin::Session,
            crypto_checked: None,
            crypto_recheck_for_session: false,
            crypto_op_session: None,
            crypto_details_open: false,
            crypto_rehash_confirm: false,
            crypto_export_status: None,
            crypto_last_rehash: None,
            driver_audit: DriverAuditState::Idle,
            driver_progress: Arc::new(Mutex::new(String::new())),
            driver_last_error: None,
            driver_origin: CheckOrigin::Session,
            driver_checked: None,
            driver_history: Vec::new(),
            driver_history_clear_confirm: false,
            driver_previous: None,
            driver_cancel: None,
            driver_draining: None,
            preflight_started: None,
            passport2_json: None,
            passport2_open: false,
            passport2_status: None,
            drivers_open: false,
            driver_ui: Default::default(),
            page: if std::env::var_os("WSD_OPEN_HARDWARE").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                Page::Hardware
            } else {
                Page::Diagnostics
            },
            crash: CrashState::default(),
            crash_rx: None,
            ata_scan: None,
            drive_optimizer: crate::drive_optimizer::Window::default(),
            drive_inventory_applied: None,
            drive_inventory_receipts: Vec::new(),
            ata_rx: None,
            automatic_nvme: Vec::new(),
            ata_evidence_pending: false,
            event_evidence: None,
            install_rx: None,
            crash_details_open: false,
            crash_redetect: None,
            sensors: None,
            sensors_rx: None,
            sensors_started: None,
            sensors_error: None,
            sensor_reports: Vec::new(),
            sensors_details_open: false,
            powerlab: crate::powerlab::Monitor::default(),
            passport: None,
            passport_rx: None,
            repaint,
            clipboard_out: None,
            stage_details: None,
            gpo: None,
            gpo_rx: None,
            gpo_details_open: false,
            window_fitted: false,
            window_position_attempts: 0,
            ssd_candidates: Vec::new(),
            ssd_selected: 0,
            ssd_results: std::collections::HashMap::new(),
            nvme_health: std::collections::HashMap::new(),
            nvme_rx: None,
            assessments: std::collections::HashMap::new(),
            retest_identity: None,
            retest_idle: RETEST_IDLE,
            #[cfg(test)]
            bench_test_tx: None,
            // Reading the preference is best-effort and must never block
            // startup: `i18n::load` itself falls back to `Language::Ru` on
            // any I/O error, missing file, or corrupted content.
            language: i18n::load_at_startup(&preference_dir, &executable_dir),
            language_pref_dir: preference_dir,
            reference: ReferenceMode::from_args(),
            session_seq: 0,
            crash_analyze_after_scan: false,
            op_packages: std::collections::HashMap::new(),
            manifest_states: None,
            manifest_states_dirty: false,
            #[cfg(test)]
            collector_requests: Vec::new(),
            #[cfg(test)]
            test_session_request: None,
            #[cfg(test)]
            engine_test_tx: None,
            window_icons: Default::default(),
        };
        if std::env::var_os("WSD_OPEN_HARDWARE").as_deref() == Some(std::ffi::OsStr::new("1")) {
            app.language = Language::Ru;
        }
        // v1.0 polish QA: `--visual-reference --lang en|ru`.
        match app.reference.as_ref().and_then(|r| r.lang.as_deref()) {
            Some("en") => app.language = Language::En,
            Some("ru") => app.language = Language::Ru,
            _ => {}
        }
        if app.reference.is_some() {
            app.client_name = fixture::CLIENT_NAME.into();
            app.computer_name = fixture::COMPUTER_NAME.into();
            app.benchmark_path = fixture::BENCHMARK_PATH.into();
            let scene = app
                .reference
                .as_ref()
                .map(|r| r.scene.clone())
                .unwrap_or_default();
            app.seed_qa_scene(&scene);
        }
        app
    }
}

impl WinStateDiagApp {
    /// One-off informational line in the journal (used by Safe Graphics
    /// Startup to say that the safe renderer is active).
    pub fn push_notice(&mut self, message: String) {
        push_journal(&mut self.journal, message);
    }

    fn is_running(&self) -> bool {
        matches!(self.state, RunState::Running { .. })
    }

    fn benchmark_is_running(&self) -> bool {
        matches!(
            self.benchmark_state,
            BenchmarkUiState::Running { .. } | BenchmarkUiState::RetestWaiting { .. }
        )
    }

    /// Physical disk currently targeted by the selector (v0.3.6), if any
    /// were enumerated.
    fn selected_ssd_candidate(&self) -> Option<&DiskCandidate> {
        self.ssd_candidates.get(self.ssd_selected)
    }

    /// Direct card click (v0.3.6 UI finalization): select exactly this
    /// physical SSD/NVMe and re-resolve `benchmark_path` from it. Never
    /// falls back to `C:` silently: a candidate with no writable volume is
    /// still selected (its card highlights, its info shows why it can't be
    /// benchmarked) but `benchmark_path` is left at its previous value and
    /// the journal records why — `start_benchmark` also refuses to run
    /// against a candidate with no resolvable target.
    fn select_ssd_disk(&mut self, index: usize) {
        if self.benchmark_is_running() || index >= self.ssd_candidates.len() {
            return;
        }
        self.ssd_selected = index;
        let mut new_identity = None;
        if let Some(candidate) = self.ssd_candidates.get(self.ssd_selected) {
            let physical_identity = storage_topology::physical_disk_identity(&candidate.disk);
            match storage_topology::benchmark_target_dir(candidate) {
                Ok(dir) => {
                    let identity = ssd_history::disk_identity_with_physical(
                        &dir,
                        Some(physical_identity.as_str()),
                    );
                    self.benchmark_path = dir.display().to_string();
                    new_identity = Some(identity);
                }
                Err(_) => {
                    // App-generated line in the UI language (the disk is
                    // named by its model, never by a guessed letter).
                    let disk = if candidate.disk.model.trim().is_empty() {
                        format!("PhysicalDrive{}", candidate.disk.index)
                    } else {
                        candidate.disk.model.trim().to_string()
                    };
                    let line = i18n::t(self.language)
                        .journal_ssd_no_writable_fmt
                        .replace("{disk}", &disk);
                    push_journal(&mut self.journal, line);
                }
            }
        }
        // v0.3.6 §10: switching to a disk WITHOUT rerunning the benchmark
        // must immediately show that physical disk's own latest+previous
        // READ/WRITE results when this session already benchmarked it, and
        // must never keep showing a different disk's stale "Done" screen
        // otherwise. Never touches state while a benchmark is running (the
        // early return above already guards that) and never invents data —
        // an un-benchmarked disk simply goes back to Idle.
        if !matches!(self.benchmark_state, BenchmarkUiState::Running { .. }) {
            match new_identity
                .as_deref()
                .and_then(|id| self.ssd_results.get(id))
            {
                Some((result, duration_seconds, previous)) => {
                    self.benchmark_state = BenchmarkUiState::Done {
                        result: result.clone(),
                        duration_seconds: *duration_seconds,
                        previous: previous.clone(),
                    };
                }
                None => {
                    self.benchmark_state = BenchmarkUiState::Idle;
                }
            }
        }
    }

    /// v1.0 Startup Idle: the disk selector (v0.3.6 physical SSD/NVMe
    /// cards) is filled off the UI thread at launch: in-process volume /
    /// device-property queries only — no subprocess, no SMART, nothing
    /// written (writability is not probed, see `LaunchTopologySource`).
    /// Windows-only, not in QA reference / not under test. On any other
    /// target this stays empty — never a fabricated single "C:" candidate.
    /// Installs enumerated disks, keeping the selected physical disk when it
    /// is still present (otherwise the default candidate).
    fn apply_disk_candidates(&mut self, candidates: Vec<DiskCandidate>) {
        let previous = self
            .selected_ssd_candidate()
            .map(|c| storage_topology::physical_disk_identity(&c.disk));
        self.ssd_candidates = candidates;
        self.ssd_selected = previous
            .and_then(|id| {
                self.ssd_candidates
                    .iter()
                    .position(|c| storage_topology::physical_disk_identity(&c.disk) == id)
            })
            .or_else(|| storage_topology::default_candidate_index(&self.ssd_candidates))
            .unwrap_or(0);
        if let Some(candidate) = self.ssd_candidates.get(self.ssd_selected) {
            if let Ok(dir) = storage_topology::benchmark_target_dir(candidate) {
                self.benchmark_path = dir.display().to_string();
            }
        }
    }

    fn start_benchmark(&mut self) {
        if self.disk_plan.busy()
            || self.drive_optimizer.running()
            || self.repair_busy()
            || self.repair_center.rx.is_some()
            || self.session_zip_job.is_some()
        {
            return;
        }
        // v1.0: the previous run's health / events probe still belongs to
        // that run (and its session): a new run would replace its pending
        // assessment, so it waits (the start control is disabled meanwhile).
        if self.benchmark_is_running() || self.is_running() || self.nvme_rx.is_some() {
            return;
        }
        if self.bench_blocked() {
            return;
        }
        self.begin_operation(false);
        // Benchmark, NVMe health, correlation and the automatic retest of
        // this run all belong to this session.
        self.claim_package("storage");
        if !cfg!(test) && self.selected_ssd_candidate().is_none() {
            let message = i18n::t(self.language).journal_ssd_target_unavailable;
            push_journal(&mut self.journal, message.to_owned());
            return;
        }
        // A user-started run is always an initial run.
        self.retest_identity = None;
        self.launch_benchmark();
    }

    /// Starts one benchmark run on the selected disk. Returns false when
    /// the target is not resolvable (nothing is started).
    fn bench_blocked(&mut self) -> bool {
        let Some(reason) = self.drive_optimizer.benchmark_hold(
            self.selected_ssd_candidate().map(|c| &c.disk),
            self.language == Language::Ru,
        ) else {
            self.bench_hold = None;
            return false;
        };
        let message = format!("B5 · {reason}");
        if !self
            .bench_hold
            .as_ref()
            .is_some_and(|(s, t)| s == &message && t.elapsed() < Duration::from_secs(30))
        {
            push_journal(&mut self.journal, message.clone());
            self.bench_hold = Some((message, Instant::now()));
        }
        true
    }
    fn launch_benchmark(&mut self) -> bool {
        if self.bench_blocked() {
            return false;
        }
        self.bench_temperatures = (None, None);
        // Never silently fall back to C: — if candidates were enumerated
        // but the selected one has no writable volume, refuse rather than
        // benchmarking whatever benchmark_path happened to still hold.
        if !self.ssd_candidates.is_empty()
            && self
                .selected_ssd_candidate()
                .map(|c| storage_topology::benchmark_target_dir(c).is_err())
                .unwrap_or(true)
        {
            let msg = i18n::t(self.language).journal_ssd_target_unavailable;
            push_journal(&mut self.journal, msg.to_string());
            return false;
        }
        // benchmark_path is still the single source of truth for where the
        // temp file goes (Action::SelectSsdDisk keeps it in sync with the
        // selected physical disk); we only read the physical identity here
        // so history stays keyed by disk, not by drive letter.
        let physical_identity = self
            .selected_ssd_candidate()
            .map(|c| storage_topology::physical_disk_identity(&c.disk));
        // v1.0 (SATA "2571–3065 MB/s" audit): the target directory and the
        // disk identity come from the SAME selected candidate. A stale UI
        // path could otherwise write to another volume (e.g. the NVMe C:)
        // while the result is attributed to the selected SATA disk.
        if let Some(c) = self.selected_ssd_candidate() {
            match storage_topology::benchmark_target_dir(c) {
                Ok(dir)
                    if c.volume
                        .as_ref()
                        .is_some_and(|v| v.physical_disk_index == c.disk.index) =>
                {
                    self.benchmark_path = dir.display().to_string();
                }
                _ => {
                    let msg = i18n::t(self.language).journal_ssd_target_unavailable;
                    push_journal(&mut self.journal, msg.to_string());
                    return false;
                }
            }
        }
        let path = PathBuf::from(self.benchmark_path.trim());
        let test_dir = path.clone();
        let selected = self.selected_ssd_candidate().cloned();
        let russian = self.language == Language::Ru;
        self.request_collector("ssd_benchmark");
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        // Tests drive the run through this sender instead (no disk I/O).
        #[cfg(test)]
        {
            self.bench_test_tx = Some(tx.clone());
        }
        if !cfg!(test) {
            let worker_cancel = Arc::clone(&cancel);
            std::thread::spawn(move || {
                let progress_tx = tx.clone();
                #[cfg(windows)]
                let verified = selected.as_ref().map_or_else(
                    || Err(storage_topology::TargetCheck::Unverified),
                    |candidate| {
                        storage_topology::windows_source::verify_benchmark_target(
                            candidate,
                            &path,
                            &worker_cancel,
                        )
                    },
                );
                #[cfg(not(windows))]
                let verified = {
                    let _ = &selected;
                    Ok::<Option<f64>, storage_topology::TargetCheck>(None)
                };
                let result = verified
                    .map_err(|reason| reason.text(russian).to_owned())
                    .and_then(|before| {
                        let run = storage_benchmark::run_diagnostic_summary_with_progress(
                            path,
                            &worker_cancel,
                            move |progress| {
                                let _ = progress_tx.send(BenchmarkEvent::Progress(progress));
                            },
                        )
                        .map_err(|error| error.to_string());
                        #[cfg(windows)]
                        let after = if let Some(c) = selected.as_ref().filter(|_| run.is_ok()) {
                            if !storage_topology::windows_source::still_same_target(c) {
                                return Err(storage_topology::TargetCheck::Changed
                                    .text(russian)
                                    .into());
                            }
                            crate::drive_optimizer::benchmark_health(&c.disk).and_then(|(_, t)| t)
                        } else {
                            None
                        };
                        #[cfg(not(windows))]
                        let after = None;
                        let _ = tx.send(BenchmarkEvent::Temperatures(before, after));
                        run
                    });
                let _ = tx.send(BenchmarkEvent::Finished(result));
            });
        }
        self.benchmark_state = BenchmarkUiState::Running {
            live_write: None,
            live_read: None,
            progress: DiagnosticProgress::Preparation,
            rx,
            cancel,
            started: Instant::now(),
            test_dir,
            physical_identity,
        };
        true
    }

    fn poll_benchmark(&mut self) {
        let mut next_state = None;
        let mut history_log: Option<String> = None;
        let mut finished: Option<(String, StorageDiagnosticSummary, f64, Option<HistoryEntry>)> =
            None;
        let mut finished_err = false;
        let mut was_cancelled = false;
        let role = if self.retest_identity.is_some() {
            RunRole::AutomaticRetest
        } else {
            RunRole::Initial
        };
        let disk = self.selected_ssd_candidate().map(|c| c.disk.clone());
        // v1.0: the stored stem of the initial run this retest confirms.
        let retest_of: Option<String> = self
            .retest_identity
            .as_ref()
            .and_then(|id| self.assessments.get(id))
            .and_then(|a| {
                a.benchmark_files
                    .iter()
                    .find(|n| n.ends_with(".json"))
                    .cloned()
            });
        let mut ssd_evidence: Option<Vec<EvidenceFile>> = None;
        let storage_package = self.package_of("storage");
        if let BenchmarkUiState::Running {
            progress,
            rx,
            cancel,
            started,
            test_dir,
            physical_identity,
            live_write,
            live_read,
        } = &mut self.benchmark_state
        {
            while let Ok(event) = rx.try_recv() {
                match event {
                    BenchmarkEvent::Temperatures(a, b) => self.bench_temperatures = (a, b),
                    BenchmarkEvent::Progress(DiagnosticProgress::Measured {
                        write_mib_s,
                        read_mib_s,
                        ..
                    }) => {
                        *live_write = Some(write_mib_s);
                        if read_mib_s.is_some() {
                            *live_read = read_mib_s;
                        }
                    }
                    BenchmarkEvent::Progress(value) => *progress = value,
                    BenchmarkEvent::Finished(Ok(result))
                        if disk
                            .as_ref()
                            .and_then(|d| {
                                storage_benchmark::implausible_reason(&d.bus_type, &result)
                            })
                            .is_some() =>
                    {
                        // v1.0: physically impossible for the detected
                        // transport → BENCHMARK INVALID / RESULT NOT TRUSTED.
                        // Never history, never a stability verdict, never
                        // "performance"; the raw facts stay in evidence.
                        let reason = disk
                            .as_ref()
                            .and_then(|d| {
                                storage_benchmark::implausible_reason(&d.bus_type, &result)
                            })
                            .unwrap_or_default();
                        let duration_seconds = started.elapsed().as_secs_f64();
                        ssd_evidence = Some(invalid_benchmark_evidence(
                            &result,
                            test_dir,
                            duration_seconds,
                            disk.as_ref(),
                            &reason,
                        ));
                        finished_err = true;
                        history_log = Some(format!(
                            "{}: {reason}",
                            i18n::t(self.language).ssd_benchmark_invalid
                        ));
                        next_state = Some(BenchmarkUiState::Failed(format!(
                            "{} — {reason}",
                            i18n::t(self.language).ssd_benchmark_invalid
                        )));
                    }
                    BenchmarkEvent::Finished(Ok(result)) => {
                        // Best-effort history bookkeeping: a storage or
                        // permission failure here never affects the result.
                        // v0.4.0: the persistent history is
                        // `Reports\History\` (application state); this PC's
                        // report folder of today keeps its session copy for
                        // the ZIP (restored from the ZIP first when the
                        // folder was already finalized). Comparison reads
                        // both, each run counted once. v0.4.2: the automatic
                        // retest is recorded exactly like the first run.
                        let reports_root = self.reports_root.clone();
                        let history_path = report_package::lock(&storage_package)
                            .open_for_update(
                                &self.client_name,
                                &self.computer_name,
                                &identity_date(sysinfo::local_time()),
                            )
                            .map(|id| id.report_dir.join(report_package::SSD_HISTORY_FILE));
                        let disk_identity = ssd_history::disk_identity_with_physical(
                            test_dir,
                            physical_identity.as_deref(),
                        );
                        let current_entry = HistoryEntry {
                            timestamp_unix: ssd_history::now_unix(),
                            disk_identity: disk_identity.clone(),
                            block_size: result.profile.block_size,
                            queue_depth: result.profile.queue_depth,
                            test_file_size: result.profile.test_file_size,
                            pass_count: result.profile.pass_count,
                            read_mib_s: result.summary_read_mib_s,
                            write_mib_s: result.summary_write_mib_s,
                        };
                        let existing_history = ssd_history::load_all_history(&reports_root);
                        let previous = ssd_history::find_previous_compatible(
                            &existing_history,
                            &current_entry,
                        );
                        let appended = history_path
                            .map_err(std::io::Error::other)
                            .and_then(|p| ssd_history::append_entry(&p, &current_entry))
                            .and_then(|_| {
                                ssd_history::merge_into(
                                    &ssd_history::canonical_history_path(&reports_root),
                                    std::slice::from_ref(&current_entry),
                                )
                            });
                        if let Err(err) = appended {
                            history_log = Some(
                                i18n::t(self.language)
                                    .journal_ssd_history_failed_fmt
                                    .replace("{error}", &err.to_string()),
                            );
                        }
                        let duration_seconds = started.elapsed().as_secs_f64();
                        ssd_evidence = Some(ssd_benchmark_evidence_for(
                            &result,
                            test_dir,
                            duration_seconds,
                            previous.as_ref(),
                            disk_identity_label(physical_identity.as_deref()),
                            disk.as_ref(),
                            role,
                            retest_of.as_deref(),
                        ));
                        // v0.3.6 §10: cache this disk's own result by its
                        // identity so selecting away and back (without a
                        // rerun) restores it instead of showing whichever
                        // disk's run happens to be the single shared state.
                        self.ssd_results.insert(
                            disk_identity.clone(),
                            (result.clone(), duration_seconds, previous.clone()),
                        );
                        finished = Some((
                            disk_identity,
                            result.clone(),
                            duration_seconds,
                            previous.clone(),
                        ));
                        next_state = Some(BenchmarkUiState::Done {
                            result,
                            duration_seconds,
                            previous,
                        });
                    }
                    BenchmarkEvent::Finished(Err(message)) => {
                        finished_err = true;
                        was_cancelled = cancel.load(Ordering::Relaxed);
                        next_state = Some(if was_cancelled {
                            BenchmarkUiState::Cancelled
                        } else {
                            BenchmarkUiState::Failed(message)
                        });
                    }
                }
            }
        }
        if let Some(state) = next_state {
            self.benchmark_state = state;
        }
        if let Some(line) = history_log {
            push_journal(&mut self.journal, line);
        }
        // The completed benchmark joins the session report automatically;
        // the assessment records the names it was STORED under.
        let mut names: Vec<String> = Vec::new();
        if let Some(mut files) = ssd_evidence {
            for f in files.iter_mut().filter(|f| f.name.ends_with(".json")) {
                if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&f.bytes) {
                    v["temperature_before_c"] = serde_json::json!(self.bench_temperatures.0);
                    v["temperature_after_c"] = serde_json::json!(self.bench_temperatures.1);
                    v["validated"] = serde_json::json!(!finished_err);
                    f.bytes = v.to_string().into_bytes();
                }
            }
            let module = i18n::t(self.language).ssd_module_name;
            names = self.contribute_evidence("storage", module, files);
        }
        if let Some((identity, result, duration, previous)) = finished {
            match self.retest_identity.take() {
                Some(id) => {
                    // The automatic retest finished: both runs are kept.
                    if let Some(a) = self.assessments.get_mut(&id) {
                        a.retest = storage_health::RetestOutcome::Completed(bench_facts(&result));
                        a.second = Some(result);
                        a.second_duration = Some(duration);
                        a.benchmark_files.extend(names);
                    }
                    self.finalize_assessment(&id);
                }
                None => self.begin_assessment(identity, result, duration, previous, names, disk),
            }
        } else if finished_err {
            if let Some(c) = self.selected_ssd_candidate().cloned() {
                let cause = match &self.benchmark_state {
                    BenchmarkUiState::Failed(s) => s.as_str(),
                    _ => "INTERRUPTED",
                }
                .to_string();
                self.log_attempt(
                    &self.package_of("storage"),
                    &c,
                    if was_cancelled { "CANCELLED" } else { "FAILED" },
                    &cause,
                );
            }
            if let Some(id) = self.retest_identity.take() {
                // A cancelled/failed retest never hides the first result.
                let outcome = if was_cancelled {
                    storage_health::RetestOutcome::Cancelled
                } else {
                    storage_health::RetestOutcome::Failed
                };
                self.end_retest(&id, outcome);
            }
        }
    }

    /// First run of a user-started benchmark: opens this disk's storage
    /// assessment, starts the read-only health/event probe and — when the
    /// run is UNSTABLE — schedules the ONE automatic confirmation retest.
    fn begin_assessment(
        &mut self,
        identity: String,
        result: StorageDiagnosticSummary,
        duration: f64,
        previous: Option<HistoryEntry>,
        files: Vec<String>,
        disk: Option<storage_topology::PhysicalDiskInfo>,
    ) {
        let probing = self.start_nvme_health_probe(&identity);
        let unstable = bench_facts(&result).stability == storage_health::BenchStability::Unstable;
        self.assessments.insert(
            identity.clone(),
            StorageAssessment {
                disk,
                first: result.clone(),
                first_duration: duration,
                first_previous: previous,
                second: None,
                second_duration: None,
                retest: if unstable {
                    storage_health::RetestOutcome::Pending
                } else {
                    storage_health::RetestOutcome::NotNeeded
                },
                benchmark_files: files,
                health_file: None,
                events: storage_health::EventsInput::NotCollected,
                health_pending: probing,
                events_pending: probing,
                classification: None,
                started_at: local_iso(sysinfo::local_time()),
                package: Some(self.package_of("storage")),
            },
        );
        if unstable {
            let now = Instant::now();
            let d = i18n::t(self.language);
            push_journal(
                &mut self.journal,
                d.journal_retest_scheduled_fmt
                    .replace("{s}", &self.retest_idle.as_secs().to_string()),
            );
            self.benchmark_state = BenchmarkUiState::RetestWaiting {
                identity: identity.clone(),
                result,
                until: now + self.retest_idle,
                deadline: now + self.retest_idle + RETEST_HEALTH_WAIT,
            };
        }
        self.finalize_assessment(&identity);
    }

    /// Drives the idle → retest step. Fails closed: no retest when the
    /// target is gone, the health read did not arrive in time, or the
    /// controller state makes more write testing inappropriate.
    fn poll_retest(&mut self) {
        let BenchmarkUiState::RetestWaiting {
            identity,
            until,
            deadline,
            ..
        } = &self.benchmark_state
        else {
            return;
        };
        let now = Instant::now();
        if now < *until {
            return;
        }
        let identity = identity.clone();
        let health_pending = self
            .assessments
            .get(&identity)
            .is_some_and(|a| a.health_pending);
        if health_pending && now < *deadline {
            return;
        }
        let skip = if health_pending {
            Some(storage_health::RetestSkip::HealthPending)
        } else if !storage_health::retest_allowed(self.nvme_health.get(&identity)) {
            Some(storage_health::RetestSkip::HealthForbidsWrites)
        } else if !self.retest_target_ok(&identity) {
            Some(storage_health::RetestSkip::TargetUnavailable)
        } else {
            None
        };
        if let Some(why) = skip {
            self.end_retest(&identity, storage_health::RetestOutcome::Skipped(why));
            return;
        }
        self.retest_identity = Some(identity.clone());
        if self.launch_benchmark() {
            let d = i18n::t(self.language);
            push_journal(&mut self.journal, d.journal_retest_started.to_string());
        } else {
            self.retest_identity = None;
            self.end_retest(
                &identity,
                storage_health::RetestOutcome::Skipped(
                    storage_health::RetestSkip::TargetUnavailable,
                ),
            );
        }
    }

    /// The retest target must still be the same, resolvable disk.
    fn retest_target_ok(&self, identity: &str) -> bool {
        let path_ok = Path::new(self.benchmark_path.trim()).is_dir();
        if self.ssd_candidates.is_empty() {
            return path_ok;
        }
        self.selected_ssd_candidate().is_some_and(|c| {
            storage_topology::physical_disk_identity(&c.disk) == identity
                && storage_topology::benchmark_target_dir(c).is_ok()
        }) && path_ok
    }

    /// Ends the retest phase without a second result: the first run is
    /// shown again (never hidden) and the outcome is recorded.
    fn end_retest(&mut self, identity: &str, outcome: storage_health::RetestOutcome) {
        let d = i18n::t(self.language);
        let line = storage_health::Finding::RetestNotRun(outcome.clone())
            .text(self.language == Language::Ru);
        if let Some(a) = self.assessments.get_mut(identity) {
            a.retest = outcome;
            self.benchmark_state = BenchmarkUiState::Done {
                result: a.first.clone(),
                duration_seconds: a.first_duration,
                previous: a.first_previous.clone(),
            };
            self.ssd_results.insert(
                identity.to_string(),
                (a.first.clone(), a.first_duration, a.first_previous.clone()),
            );
        } else {
            self.benchmark_state = BenchmarkUiState::Idle;
        }
        push_journal(&mut self.journal, format!("{}: {line}", d.ssd_module_name));
        self.finalize_assessment(identity);
    }

    /// Classifies a disk once every input is in (retest done/skipped,
    /// health and events read or failed) and records the evidence.
    fn finalize_assessment(&mut self, identity: &str) {
        let Some(a) = self.assessments.get(identity) else {
            return;
        };
        if a.classification.is_some()
            || a.health_pending
            || a.events_pending
            || a.retest == storage_health::RetestOutcome::Pending
        {
            return;
        }
        let now = sysinfo::local_time();
        let inputs = storage_health::StorageHealthInputs {
            physical_identity: identity.to_string(),
            disk_index: a.disk.as_ref().map(|d| d.index),
            benchmark: Some(bench_facts(&a.first)),
            retest: a.retest.clone(),
            nvme: self.nvme_health.get(identity).cloned(),
            events: a.events.clone(),
            assessed_at: local_iso(now),
        };
        let c = storage_health::classify(&inputs);
        let model = a
            .disk
            .as_ref()
            .map(|d| d.model.trim().to_string())
            .unwrap_or_default();
        // v1.0 items 15 + 18: session identity; delta against the latest
        // COMPLETED session of this disk (cancelled runs never anchor).
        let status = match inputs.retest {
            storage_health::RetestOutcome::Cancelled => {
                crate::storage_history::SessionStatus::Cancelled
            }
            storage_health::RetestOutcome::Failed => crate::storage_history::SessionStatus::Failed,
            _ => crate::storage_history::SessionStatus::Completed,
        };
        let smart_now = inputs.nvme.as_ref().and_then(|h| h.smart.as_ref());
        let run_session = self.storage_session_of(identity);
        let record = crate::storage_history::SessionRecord {
            session_id: run_session.clone(),
            physical_identity: identity.to_string(),
            start_time: a.started_at.clone(),
            end_time: inputs.assessed_at.clone(),
            status,
            producer_version: crate::APP_VERSION.to_string(),
            storage_state: c.state.code().to_string(),
            error_log_entries: smart_now
                .map(|s| s.error_information_log_entries.min(u64::MAX as u128) as u64),
            media_errors: smart_now
                .map(|s| s.media_and_data_integrity_errors.min(u64::MAX as u128) as u64),
        };
        let history_path = report_package::storage_history_path(&self.reports_root);
        // An unreadable / corrupt history is never treated as empty: no
        // delta is claimed and the file is not overwritten.
        let loaded = crate::storage_history::load(&report_package::storage_history_source(
            &self.reports_root,
        ));
        let error_log_delta = smart_now.map(|_| match &loaded {
            Ok(history) => crate::storage_history::delta_against_history(
                history,
                identity,
                &run_session,
                record.error_log_entries,
            ),
            Err(_) => crate::storage_history::ErrorLogDelta::HistoryUnavailable,
        });
        let history_error = match loaded {
            Ok(mut history) => {
                crate::storage_history::upsert(&mut history, record.clone());
                crate::storage_history::save_atomic(&history_path, &history)
                    .err()
                    .map(|e| format!("save failed: {e}"))
            }
            Err(e) => Some(format!("load failed (file kept unchanged): {e}")),
        };
        let json = storage_health::to_json_with(
            &inputs,
            &c,
            &model,
            a.health_file.as_deref(),
            &a.benchmark_files,
            &storage_health::CorrelationExtras {
                session: Some(record),
                error_log_delta: error_log_delta.clone(),
                history_error: history_error.clone(),
            },
        );
        if let Some(e) = &history_error {
            push_journal(
                &mut self.journal,
                if self.language == Language::Ru {
                    format!("История сессий накопителя: ошибка — {e}")
                } else {
                    format!("Storage session history: error — {e}")
                },
            );
        }
        if let Some(dl) = error_log_delta.as_ref() {
            push_journal(&mut self.journal, dl.text(self.language == Language::Ru));
        }
        let name = storage_health::evidence_file_name(&evidence_stamp(now), inputs.disk_index);
        let d = i18n::t(self.language);
        let disk = inputs
            .disk_index
            .map(|n| format!("PhysicalDrive{n}"))
            .unwrap_or_else(|| model.clone());
        push_journal(
            &mut self.journal,
            d.journal_storage_assessment_fmt
                .replace("{disk}", &disk)
                .replace("{state}", c.state.text(self.language == Language::Ru)),
        );
        if let Some(a) = self.assessments.get_mut(identity) {
            a.classification = Some(c);
        }
        let package = self.storage_package_of(identity);
        self.contribute_evidence_to(
            package,
            d.ssd_module_name,
            vec![EvidenceFile::new(name, json.into_bytes())],
        );
    }

    /// Native NVMe Health + storage events: reads the SMART / Health and
    /// Error Information log pages and the storage System events for the
    /// benchmarked physical disk on a background thread. Windows only,
    /// never in tests/QA reference mode; any failure becomes a status,
    /// never a crash. Returns whether a probe was started.
    fn start_nvme_health_probe(&mut self, identity: &str) -> bool {
        #[cfg(windows)]
        if self.reference.is_none() && !cfg!(test) && self.nvme_rx.is_none() {
            if let Some(candidate) = self.selected_ssd_candidate() {
                let disk = candidate.disk.clone();
                let identity = identity.to_string();
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let captured_at = local_iso(sysinfo::local_time());
                    let mut health = nvme_health::collect(
                        &nvme_health::windows_source::WindowsNvmeReader,
                        &disk,
                        &captured_at,
                    );
                    health.reliability = nvme_health::read_reliability(
                        "powershell.exe",
                        std::slice::from_ref(&disk),
                    )
                    .remove(&disk.index);
                    // v1.0 read-only ATA SMART (READ DATA / THRESHOLDS).
                    if nvme_health::is_ata_bus(&disk.bus_type) {
                        nvme_health::apply_ata(&mut health, crate::ata_smart::read(disk.index));
                    }
                    let _ = tx.send(ProbeMsg::Health(health));
                    let events = storage_health::collect_events("powershell.exe");
                    let _ = tx.send(ProbeMsg::Events(identity, events));
                });
                self.nvme_rx = Some(rx);
                return true;
            }
        }
        let _ = identity;
        false
    }

    fn poll_nvme_health(&mut self) {
        let Some(rx) = &self.nvme_rx else {
            return;
        };
        let mut msgs = Vec::new();
        let mut done = false;
        loop {
            match rx.try_recv() {
                Ok(m) => msgs.push(m),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    done = true;
                    break;
                }
            }
        }
        if done {
            self.nvme_rx = None;
            // A probe thread that ended early never leaves an assessment
            // waiting forever: missing inputs become "not collected".
            let open: Vec<String> = self
                .assessments
                .iter()
                .filter(|(_, a)| a.health_pending || a.events_pending)
                .map(|(k, _)| k.clone())
                .collect();
            for m in msgs.drain(..) {
                self.accept_probe_msg(m);
            }
            for id in open {
                if let Some(a) = self.assessments.get_mut(&id) {
                    a.health_pending = false;
                    a.events_pending = false;
                }
                self.finalize_assessment(&id);
            }
            return;
        }
        for m in msgs {
            self.accept_probe_msg(m);
        }
    }

    fn accept_probe_msg(&mut self, m: ProbeMsg) {
        match m {
            ProbeMsg::Health(h) => self.accept_nvme_health(h),
            ProbeMsg::Events(id, events) => self.accept_storage_events(&id, events),
        }
    }

    /// Stores a health record under its physical identity and adds its
    /// evidence (`NVMe_Health_<stamp>_PD<n>.json`) to the session package.
    fn accept_nvme_health(&mut self, health: nvme_health::NvmeHealth) {
        let name = nvme_health::evidence_file_name(
            &evidence_stamp(sysinfo::local_time()),
            health.disk_index,
        );
        let file = EvidenceFile::new(&name, nvme_health::to_json(&health).into_bytes());
        let d = i18n::t(self.language);
        push_journal(
            &mut self.journal,
            d.journal_nvme_health_fmt
                .replace("{disk}", &format!("PhysicalDrive{}", health.disk_index))
                .replace("{status}", health.status.as_str()),
        );
        let identity = health.physical_identity.clone();
        self.nvme_health.insert(identity.clone(), health);
        // v1.0: the correlation references the health file by its STORED
        // name (a same-day collision stores it as `_NN`).
        let package = self.storage_package_of(&identity);
        let stored = self
            .contribute_evidence_to(package, d.nvme_module_name, vec![file])
            .into_iter()
            .next()
            .unwrap_or(name);
        if let Some(a) = self.assessments.get_mut(&identity) {
            a.health_pending = false;
            a.health_file = Some(stored);
        }
        self.finalize_assessment(&identity);
    }

    fn accept_storage_events(&mut self, identity: &str, events: storage_health::EventsInput) {
        if let Some(a) = self.assessments.get_mut(identity) {
            a.events = events;
            a.events_pending = false;
        }
        self.finalize_assessment(identity);
    }

    /// Health record of the currently selected physical disk, if read.
    fn selected_nvme_health(&self) -> Option<&nvme_health::NvmeHealth> {
        let candidate = self.selected_ssd_candidate()?;
        self.nvme_health
            .get(&storage_topology::physical_disk_identity(&candidate.disk))
    }

    /// Storage assessment of the currently selected physical disk.
    fn selected_assessment(&self) -> Option<&StorageAssessment> {
        let candidate = self.selected_ssd_candidate()?;
        self.assessments
            .get(&storage_topology::physical_disk_identity(&candidate.disk))
    }

    /// v1.0 Client Identity: module `owner` starts work now; its evidence
    /// goes to THIS session's package even if a later operation opens
    /// another session before it completes.
    fn claim_package(&mut self, owner: &'static str) {
        self.op_packages.insert(owner, Arc::clone(&self.package));
    }

    /// The session package of the storage run of disk `identity` (the
    /// storage owner's when the run is unknown).
    fn storage_package_of(&self, identity: &str) -> SharedPackage {
        self.assessments
            .get(identity)
            .and_then(|a| a.package.clone())
            .unwrap_or_else(|| self.package_of("storage"))
    }

    /// The SessionId of the storage run of disk `identity`.
    fn storage_session_of(&self, identity: &str) -> String {
        report_package::lock(&self.storage_package_of(identity))
            .session()
            .map(|s| s.session_id.clone())
            .unwrap_or_else(|| self.storage_session_id.clone())
    }

    /// The package of `owner`'s current / last operation (the current
    /// session when it never claimed one).
    fn package_of(&self, owner: &'static str) -> SharedPackage {
        self.op_packages
            .get(owner)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.package))
    }

    /// Adds evidence of module `owner` to the package of the session that
    /// module was started in (UI-thread modules) and journals the outcome.
    /// Returns the names the files were STORED under (input order); on an
    /// error the requested names (nothing was renamed).
    fn contribute_evidence(
        &mut self,
        owner: &'static str,
        module: &str,
        files: Vec<EvidenceFile>,
    ) -> Vec<String> {
        let package = self.package_of(owner);
        self.contribute_evidence_to(package, module, files)
    }

    /// [`contribute_evidence`] into one given session package.
    fn contribute_evidence_to(
        &mut self,
        package: SharedPackage,
        module: &str,
        files: Vec<EvidenceFile>,
    ) -> Vec<String> {
        let date = identity_date(sysinfo::local_time());
        let current = Arc::ptr_eq(&package, &self.package);
        let created = report_package::lock(&package).final_zip().is_none();
        let requested: Vec<String> = files.iter().map(|f| f.name.clone()).collect();
        // v1.1 RC: only the current session's package takes the current
        // states; an earlier session keeps the states it was given.
        if current {
            let (sys_state, hw_state) = self.state_codes();
            let mut pkg = report_package::lock(&package);
            pkg.set_state_reasons(self.state_reasons());
            pkg.set_states(&sys_state, &hw_state);
        }
        let scope = match module {
            "RepairHistory" => Some(crate::diagnostic_markdown::HISTORICAL_REPAIR.to_owned()),
            "Repair" => Some(crate::diagnostic_markdown::CURRENT_OPERATION.to_owned()),
            _ => None,
        };
        let result = report_package::lock(&package).contribute_with_markdown_scope(
            &self.client_name,
            &self.computer_name,
            &date,
            files,
            scope,
        );
        match result {
            Ok((zip, stored)) => {
                if created && current {
                    self.report_opened = false;
                }
                let line = i18n::t(self.language)
                    .journal_module_added_fmt
                    .replace("{module}", module)
                    .replace("{path}", &display_report_path(&zip));
                push_journal(&mut self.journal, line);
                stored
            }
            Err(err) => {
                push_journal(&mut self.journal, format!("[ERROR] {module}: {err}"));
                requested
            }
        }
    }

    /// v1.0 Client Identity: fixes the session of the operation the user
    /// starts now. A full diagnostic always opens a NEW session (unique
    /// SessionId; Client / Computer frozen from the input fields now). A
    /// separate module opens one only when none is bound yet or Client /
    /// Computer changed since — a stale identity is never reused; while a
    /// diagnostic is running, modules join that running session.
    fn persist_client_name(&mut self) {
        let value = self.client_name.trim().to_owned();
        if value == self.saved_client_name {
            return;
        }
        // Only explicit input is persisted; neither reports nor hardware are
        // consulted. Persist clearing too, so an old client cannot reappear.
        let result = crate::lifecycle::measure(
            crate::lifecycle::Log::Startup,
            "save-client-setting",
            || write_client_name(&self.language_pref_dir, &value),
        );
        if result.is_ok() {
            self.saved_client_name = value;
        }
        if let Err(err) = result {
            push_journal(
                &mut self.journal,
                format!("[ERROR] Client setting not saved; restart may lose the change: {err}"),
            );
        }
    }

    fn begin_operation(&mut self, full_diagnostic: bool) {
        #[cfg(not(test))]
        self.persist_client_name();
        let (unchanged, has_markdown) = {
            let package = report_package::lock(&self.package);
            (
                package
                    .session()
                    .is_some_and(|s| s.same_identity(&self.client_name, &self.computer_name)),
                package.markdown_path().is_some(),
            )
        };
        let mode = match self.mode {
            DiagnosticMode::Standard => "STANDARD",
            DiagnosticMode::CustomDeepChecks => "CUSTOM",
            DiagnosticMode::Full => "FULL",
        };
        if unchanged && full_diagnostic && has_markdown {
            self.seal_sensor_session();
            report_package::lock(&self.package).begin_markdown_run(mode);
            self.report_opened = false;
            return;
        }
        if !full_diagnostic && (self.is_running() || unchanged) {
            return;
        }
        self.session_seq += 1;
        let t = sysinfo::local_time();
        let stamp = format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            t.year, t.month, t.day, t.hour, t.minute, t.second
        );
        let session = SessionIdentity::new(
            &format!(
                "{}-{:02}",
                crate::storage_history::new_session_id(&stamp),
                self.session_seq
            ),
            &self.client_name,
            &self.computer_name,
        );
        let successor = {
            let mut package = report_package::lock(&self.package);
            if package.is_fresh() {
                package.bind_session(session.clone());
                None
            } else {
                Some(package.successor(session.clone()))
            }
        };
        if let Some(next) = successor {
            self.seal_sensor_session();
            // Operations still running keep their own (previous) package.
            self.package = Arc::new(Mutex::new(next));
            // The finished diagnostic shown so far belongs to the previous
            // session: its result / Open report must not stand for this one.
            if !self.is_running() {
                self.reset_run_view();
            }
        }
        // Storage history / correlation records carry the same SessionId.
        if crate::access::session() {
            {
                let mut package = report_package::lock(&self.package);
                if let Err(error) = package.start_markdown(&identity_date(t)) {
                    push_journal(&mut self.journal, format!("[ERROR] Markdown: {error}"));
                } else if full_diagnostic {
                    package.begin_markdown_run(mode);
                }
            }
            self.record_passport_markdown();
        }
        self.storage_session_id = session.session_id.clone();
        self.report_opened = false;
        let line = i18n::t(self.language)
            .journal_session_started_fmt
            .replace("{session}", &session.session_id)
            .replace(
                "{client}",
                if session.client.is_empty() {
                    "—"
                } else {
                    &session.client
                },
            )
            .replace("{computer}", &session.computer);
        push_journal(&mut self.journal, line);
        #[cfg(not(test))]
        if full_diagnostic {
            let history = crate::repair_history::collect(
                &crate::repair_history::roots(),
                &self.computer_name,
            );
            if let Some(index) = history.iter().find(|f| f.name == "RepairHistoryIndex.json") {
                if let Some(v) = deep_checks::json::parse(&String::from_utf8_lossy(&index.bytes)) {
                    if let Some(deep_checks::json::Value::Arr(errors)) = v.get("errors") {
                        if !errors.is_empty() {
                            let detail = format!(
                                "Не полностью прочитана история восстановления: {} ошибок; см. RepairHistoryIndex.json",
                                errors.len()
                            );
                            self.repair_ui.evidence_error = Some(detail.clone());
                            push_journal(&mut self.journal, detail);
                        }
                    }
                }
            }
            if !history.is_empty() {
                self.contribute_evidence_to(Arc::clone(&self.package), "RepairHistory", history);
            }
        }
        self.persist_bios_to(Arc::clone(&self.package));
    }

    /// Every diagnostic collector start goes through here (test seam; the
    /// collectors themselves never run under unit tests).
    fn request_collector(&mut self, name: &'static str) {
        #[cfg(test)]
        self.collector_requests.push(name);
        let _ = name;
    }

    /// Back to the idle diagnostic view (Reset; a new session).
    fn reset_run_view(&mut self) {
        if self.repair_busy() || self.repair_center.rx.is_some() || self.reliability_ui.rx.is_some()
        {
            return;
        }
        self.repair_ui = repair_ui::RepairUi::default();
        self.repair_center.history_requested = false;
        self.state = RunState::Idle;
        self.expc_tracker.reset();
        self.deep_check_results.clear();
        self.expc_checks.clear();
        self.session_started = None;
    }

    /// The identity of the current session (bound by `begin_operation`).
    fn session_identity(&self) -> Option<SessionIdentity> {
        report_package::lock(&self.package).session().cloned()
    }

    fn start_diagnostics(&mut self) {
        if self.disk_plan.busy() || self.disk_plan.open {
            return;
        }
        if self.repair_busy()
            || self.repair_center.rx.is_some()
            || self.reliability_ui.rx.is_some()
            || self.session_zip_job.is_some()
        {
            return;
        }
        self.repair_ui.verified.clear();
        self.repair_ui.reports.clear();
        self.repair_ui.pending = None;
        self.repair_center.history_requested = false;
        if self.is_running() || self.benchmark_is_running() {
            return;
        }
        let exe_dir = exe_dir();

        self.reports_root = exe_dir.join("Reports");
        // New run: the dashboard card starts empty; the session journal
        // (full viewer / Save / Copy) keeps every earlier line.
        self.journal.clear_view();
        // v1.1: the session's engine runs its own Driver Audit — never a
        // second one in parallel.
        self.cancel_app_driver_audit();
        self.begin_operation(true);
        self.prepare_disk_plan();
        let session = self
            .session_identity()
            .unwrap_or_else(|| SessionIdentity::new("", &self.client_name, &self.computer_name));
        let cancel = Arc::new(AtomicBool::new(false));
        self.session_cancel = Some(Arc::clone(&cancel));
        let req = SessionRequest {
            client_name: session.client.clone(),
            computer_name: session.computer.clone(),
            mode: self.mode,
            deep_checks: self.deep_checks,
            include_hardware: self.include_hardware,
            cancel,
            package: Arc::clone(&self.package),
        };

        let (tx, rx): (Sender<EngineEvent>, Receiver<EngineEvent>) = std::sync::mpsc::channel();
        self.request_collector("expc_session");
        // Unit tests record the request only (no engine, no PowerShell).
        #[cfg(not(test))]
        std::thread::spawn(move || engine::run_session(req, tx));
        #[cfg(test)]
        {
            let _ = engine::run_session;
            self.test_session_request = Some((req.client_name.clone(), req.computer_name.clone()));
            self.engine_test_tx = Some(tx);
        }

        self.live_check = Default::default();
        self.expc_tracker.reset();
        self.expc_tracker.session_drivers = Some(SessionDriverStage::Queued);
        self.deep_check_results.clear();
        self.expc_checks.clear();
        self.session_started = Some(Instant::now());
        self.stopped_elapsed = None;
        self.state = RunState::Running {
            stage: Stage::Preparing,
            step_done: 0,
            step_total: 100,
            stage_message: "Подготовка EXPC Diagnostic".into(),
            rx,
        };
        // v0.4.4 auxiliary read-only modules (not EXPC stages): Group Policy
        // / ADMX health and a fresh crash inventory join this session.
        self.start_gpo_check();
        self.start_crash_scan();
        self.start_sensor_read(true);
        self.request_collector("events");
        // v1.0: a fresh ATA SMART scan joins this session's report.
        self.ata_evidence_pending = true;
        self.start_ata_scan();
        // v1.0 Startup Idle: the checks that used to run at launch run
        // here, for this session (the engine runs its own Driver Audit).
        self.start_crypto_check();
        self.start_passport();
    }

    /// Aggregates the raw events and adds `Event_Evidence_<stamp>.json`.
    fn accept_events(&mut self, res: Result<events::SessionEvidence, String>) {
        match res {
            Ok(evidence) => {
                let now = sysinfo::local_time();
                let events::SessionEvidence {
                    raw,
                    groups: aggs,
                    wu_historical: wu,
                    collected_at,
                } = evidence;
                let summary = events::to_json(&aggs, wu, &collected_at);
                let json = format!(
                    "{},\"raw_evidence\":{}}}",
                    summary
                        .trim_end()
                        .strip_suffix('}')
                        .expect("event JSON object"),
                    events::raw_json(&raw)
                );
                let name = format!("{}{}.json", events::EVIDENCE_PREFIX, evidence_stamp(now));
                self.event_evidence = Some(Ok((aggs, wu)));
                let d = i18n::t(self.language);
                self.contribute_evidence(
                    "events",
                    d.module_event_evidence,
                    vec![EvidenceFile::new(&name, json.into_bytes())],
                );
            }
            Err(e) => self.event_evidence = Some(Err(e)),
        }
    }

    /// v1.0 aggregated event lines that belong to EXPC stage `i` only.
    fn stage_event_lines(&self, i: usize) -> Vec<String> {
        let Some(Ok((aggs, wu))) = &self.event_evidence else {
            return Vec::new();
        };
        // v1.0: unique actionable groups first (primary metric), then the
        // raw aggregates (secondary evidence, scope in Event_Evidence JSON).
        let mut out: Vec<String> = events::actionable(aggs)
            .iter()
            .filter(|g| g.stage == i)
            .map(|g| {
                format!(
                    "Группа · [{}] {} · {} → {}",
                    g.class.code(),
                    g.title,
                    g.first_seen.replace('T', " "),
                    g.last_seen.replace('T', " ")
                )
            })
            .collect();
        out.extend(
            aggs.iter()
                .filter(|a| {
                    a.group
                        .is_some_and(|g| g != events::Group::Other && g.stage() == i)
                        && a.shutdown_history.is_empty()
                })
                .map(|a| format!("Events · {}", events::aggregate_line(a))),
        );
        if matches!(i, 2 | 3 | 4 | 6 | 7) {
            for a in aggs
                .iter()
                .filter(|a| a.provider == "WinStateDiag.HistoryCoverage")
            {
                out.extend(a.latest.iter().map(|text| {
                    format!("Охват журнала; отсутствие событий не доказывает устранение: {text}")
                }));
            }
        }
        if i == 3
            && let Some(hist) = wu
        {
            out.push(format!(
                "Events · WindowsUpdateClient #20: {}",
                if *hist {
                    "historical failure (a later update installed successfully)"
                } else {
                    "no successful install after the newest failure"
                }
            ));
        }
        out
    }

    fn poll_engine(&mut self) {
        // Drain whatever is currently available without blocking the UI
        // thread; multiple events per frame are fine, we only redraw once.
        let mut next_state: Option<RunState> = None;
        let mut deep: Option<Vec<DeepCheckOutcome>> = None;
        let mut events = None;
        if let RunState::Running {
            stage,
            step_done,
            step_total,
            stage_message,
            rx,
        } = &mut self.state
        {
            while let Ok(event) = rx.try_recv() {
                match event {
                    EngineEvent::Stage(s) => {
                        if matches!(s, Stage::DriverAudit) {
                            self.expc_tracker.session_drivers = Some(SessionDriverStage::Running);
                        }
                        if let Ok(mut p) = self.driver_progress.lock() {
                            *p = match s {
                                Stage::Preparing
                                | Stage::SystemDiagnostics
                                | Stage::HardwareReport => {
                                    "A5 в очереди после основных этапов и оборудования".into()
                                }
                                Stage::DriverAudit => "A5: запуск сбора драйверов".into(),
                                _ => p.clone(),
                            };
                        }
                        *stage = s;
                    }
                    EngineEvent::ExpcProgress { percent, message } => {
                        *step_done = (*step_done).max(percent.min(100));
                        *step_total = 100;
                        self.expc_tracker.update(percent, &message);
                        self.live_check.track(&self.expc_tracker);
                        if self.live_check.stop
                            && self.live_check.index.is_some_and(|i| {
                                self.expc_tracker.status[i] != SubStageStatus::Running
                            })
                            && let Some(c) = &self.session_cancel
                        {
                            c.store(true, Ordering::SeqCst);
                        }
                        *stage_message = message;
                    }
                    EngineEvent::Log(line) => {
                        if let Some(payload) = line.strip_prefix("WSD_A9|") {
                            self.live_check.feed(payload, &self.expc_tracker);
                            continue;
                        }
                        if let Some(progress) = line.strip_prefix("A5_PROGRESS|") {
                            if let Ok(mut p) = self.driver_progress.lock() {
                                *p = progress.to_owned();
                            }
                        }
                        push_journal(&mut self.journal, line);
                    }
                    EngineEvent::DeepChecks(outcomes) => deep = Some(outcomes),
                    EngineEvent::ExpcChecks(checks) => self.expc_checks = checks,
                    EngineEvent::Events(evidence) => events = Some(evidence),
                    EngineEvent::DriverAudit(result) => {
                        self.expc_tracker.session_drivers = Some(match &result {
                            Ok(report) if report.coverage_gaps().is_empty() => {
                                SessionDriverStage::Complete
                            }
                            Ok(_) => SessionDriverStage::Partial,
                            Err(_) => SessionDriverStage::Failed,
                        });
                        // Keep the earlier result if the in-session run failed.
                        let d = i18n::t(self.language);
                        let stamp = CheckStamp::now(CheckOrigin::Session);
                        match result {
                            Ok(report) => {
                                let summary = d
                                    .driver_journal_summary_fmt
                                    .replace("{status}", driver_verdict_label(d, &report))
                                    .replace(
                                        "{problems}",
                                        &report.count(Severity::Problem).to_string(),
                                    )
                                    .replace(
                                        "{warnings}",
                                        &report.count(Severity::Warning).to_string(),
                                    );
                                let summary = format!("{summary}; {}", report.scope_summary());
                                // v1.1: the session's own audit supersedes a
                                // preflight / manual result still running.
                                self.driver_origin = CheckOrigin::Session;
                                self.driver_previous = None;
                                record_check(
                                    &mut self.driver_history,
                                    &mut self.driver_checked,
                                    stamp,
                                    summary,
                                    true,
                                );
                                self.driver_last_error = None;
                                self.driver_ui.new_scan();
                                self.driver_audit = DriverAuditState::Done(report);
                            }
                            Err(err) => {
                                self.driver_last_error = Some(err.clone());
                                record_check(
                                    &mut self.driver_history,
                                    &mut self.driver_checked,
                                    stamp,
                                    format!("{}: {err}", d.driver_status_error),
                                    false,
                                );
                                if !matches!(self.driver_audit, DriverAuditState::Done(_)) {
                                    self.driver_audit = DriverAuditState::Failed(err);
                                }
                            }
                        }
                    }
                    EngineEvent::Finished(Ok(zip_path)) => {
                        // The engine returns the FINAL verified ZIP under
                        // Reports\; anything else is rejected, never shown.
                        self.report_opened = false;
                        next_state = Some(
                            match if report_package::lock(&self.package)
                                .pending_publication(&zip_path)
                            {
                                Ok(zip_path)
                            } else {
                                engine::verify_final_report(&zip_path, &self.reports_root)
                            } {
                                Ok(final_zip) => RunState::Done {
                                    zip_path: final_zip,
                                },
                                Err(message) => RunState::Failed {
                                    message,
                                    stage: stage.clone(),
                                },
                            },
                        );
                    }
                    EngineEvent::Cancelled { zip_path, note } => {
                        if zip_path.is_some() {
                            self.report_opened = false;
                        }
                        push_journal(
                            &mut self.journal,
                            i18n::t(self.language).journal_diag_stopped_by_user.into(),
                        );
                        push_journal(
                            &mut self.journal,
                            if note.starts_with("[ERROR]") {
                                note.clone()
                            } else {
                                format!("[INFO] {note}")
                            },
                        );
                        next_state = Some(RunState::Cancelled {
                            stage: stage.clone(),
                            note,
                        });
                    }
                    EngineEvent::Finished(Err(message)) => {
                        // Mark the currently active EXPC sub-stage as Error
                        if let Some(idx) = self.expc_tracker.active_index
                            && self.expc_tracker.status[idx] == SubStageStatus::Running
                        {
                            self.expc_tracker.status[idx] = SubStageStatus::Error;
                        }
                        next_state = Some(RunState::Failed {
                            message,
                            stage: stage.clone(),
                        });
                    }
                }
            }
        }
        if let Some(evidence) = events {
            self.accept_events(evidence);
        }
        if let Some(outcomes) = deep {
            self.apply_deep_checks(outcomes);
        }
        if let Some(state) = next_state {
            self.stopped_elapsed = self.session_started.map(|s| s.elapsed().as_secs());
            self.session_cancel = None;
            self.state = state;
        }
    }

    /// Stores the deep-check results and explains each one in the journal
    /// (ATTENTION also names the manual repair command — as text only;
    /// WinStateDiag never runs it).
    fn apply_deep_checks(&mut self, outcomes: Vec<DeepCheckOutcome>) {
        let d = i18n::t(self.language);
        for o in &outcomes {
            let prefix = match o.result {
                CheckResult::Skipped => continue,
                CheckResult::Attention => "[WARN] ",
                CheckResult::Error => "[ERROR] ",
                _ => "",
            };
            let line = format!(
                "{prefix}{}",
                deep_checks::describe(o, &d.deep_check_findings)
            );
            push_journal(&mut self.journal, line);
            if o.result == CheckResult::Attention {
                let line = d
                    .deep_check_manual_command_fmt
                    .replace("{check}", o.check.key())
                    .replace("{command}", &o.check.manual_command(&system_drive()));
                push_journal(&mut self.journal, line);
            }
        }
        self.deep_check_results = outcomes;
    }

    /// Deep-check result of EXPC step `index` (0-based), if any.
    fn deep_check_at(&self, index: usize) -> Option<&DeepCheckOutcome> {
        let check = DeepCheck::of_step_index(index)?;
        self.repair_ui
            .verified
            .iter()
            .find(|o| o.check == check)
            .or_else(|| self.deep_check_results.iter().find(|o| o.check == check))
    }

    /// v0.4.0 fail-safe report cleanup point: nothing is running, the last
    /// diagnostic run did not fail or get stopped, and a verified package
    /// rebuild is waiting. `finalize` itself re-verifies the ZIP and keeps
    /// every file on any doubt.
    fn report_work_busy(&self) -> bool {
        self.drive_optimizer.running() || self.other_report_work_busy()
    }

    fn other_report_work_busy(&self) -> bool {
        self.disk_plan.busy()
            || self.session_zip_job.is_some()
            || self.repair_busy()
            || self.repair_center.rx.is_some()
            || self.reliability_ui.rx.is_some()
            || self.is_running()
            || self.benchmark_is_running()
            || self.nvme_rx.is_some()
            || (self.ata_rx.is_some() && self.ata_evidence_pending)
            || !matches!(self.hardware, HardwareViewState::Idle)
            || matches!(self.driver_audit, DriverAuditState::Running(_))
            || self.gpo_rx.is_some()
            || (self.sensors_rx.is_some() && !self.sensor_reports.is_empty())
            || self.crash.busy == CrashBusy::Analyzing
    }

    fn report_busy(&self) -> bool {
        self.report_work_busy()
            || !self.drive_inventory_receipts.is_empty()
            || self.sensor_reports.iter().any(|request| !request.saved)
    }

    /// Refresh only on new diagnostic evidence or an execution transition.
    /// B3 live frames and exporter notifications do not change either input.
    fn sync_manifest_states(&mut self) {
        let Some(package) = report_package::try_lock(&self.package) else {
            return;
        };
        let execution = match &self.state {
            RunState::Idle => "IDLE",
            RunState::Running { .. } => "RUNNING",
            RunState::Done { .. }
            | RunState::Failed {
                stage: Stage::Packaging,
                ..
            } => "COMPLETED",
            RunState::Cancelled { .. } => "CANCELLED",
            RunState::Failed { .. } => "ERROR",
        };
        let now = Some((
            Arc::as_ptr(&self.package) as usize,
            package.evidence_revision(),
            execution,
        ));
        if self.manifest_states == now && !self.manifest_states_dirty {
            return;
        }
        // The aggregate may consult the package; do not hold its lock here.
        let revision = package.evidence_revision();
        drop(package);
        if self.report_busy() {
            self.manifest_states_dirty = true;
            return;
        }
        let (system, hardware) = self.state_codes();
        let reasons = self.state_reasons();
        let Some(mut package) = report_package::try_lock(&self.package) else {
            return;
        };
        // A contributor may have completed while state was being calculated.
        if revision != package.evidence_revision() {
            return;
        }
        self.manifest_states = now;
        self.manifest_states_dirty = false;
        package.set_state_reasons(reasons);
        package.set_execution_override(match execution {
            "ERROR" | "CANCELLED" => Some(execution),
            "COMPLETED" if matches!(self.state, RunState::Failed { .. }) => Some(execution),
            _ => None,
        });
        if !cfg!(test) && !package.is_fresh() {
            drop(package);
            self.queue_manifest_refresh(system, hardware, revision);
            return;
        }
        let result = lifecycle::measure(Log::Startup, "report-manifest-refresh", || {
            package.refresh_states(&system, &hardware)
        });
        if let Err(err) = result {
            push_journal(&mut self.journal, format!("[ERROR] manifest: {err}"));
        }
    }

    fn finalize_report_if_idle(&mut self) {
        let current_failed = matches!(
            self.state,
            RunState::Failed { .. } | RunState::Cancelled { .. }
        );
        if current_failed {
            self.sensor_reports
                .retain(|request| !Arc::ptr_eq(&request.package, &self.package));
        }
        if self.report_work_busy() {
            return;
        }
        let mut sensor_packages: Vec<SharedPackage> = Vec::new();
        for request in self.sensor_reports.iter().filter(|request| !request.saved) {
            if !sensor_packages
                .iter()
                .any(|p| Arc::ptr_eq(p, &request.package))
            {
                sensor_packages.push(Arc::clone(&request.package));
            }
        }
        let had_sensor_requests = !sensor_packages.is_empty();
        for package in sensor_packages {
            self.prepare_sensor_package(&package);
        }
        if had_sensor_requests {
            self.sync_manifest_states();
            if self.session_zip_job.is_some() {
                return;
            }
        }
        // v1.0: the current session and any earlier session a module still
        // completed into (each package once).
        let mut packages: Vec<SharedPackage> = vec![Arc::clone(&self.package)];
        let pinned = self.assessments.values().filter_map(|a| a.package.as_ref());
        for p in self
            .op_packages
            .values()
            .chain(pinned)
            .chain(self.sensor_reports.iter().map(|r| &r.package))
        {
            if !packages.iter().any(|q| Arc::ptr_eq(p, q)) {
                packages.push(Arc::clone(p));
            }
        }
        for shared in packages {
            let current = Arc::ptr_eq(&shared, &self.package);
            if (current && current_failed) || !self.prepare_sensor_package(&shared) {
                continue;
            }
            let Some(mut package) = report_package::try_lock(&shared) else {
                continue;
            };
            if !package.needs_finalize() {
                self.sensor_reports
                    .retain(|r| !Arc::ptr_eq(&r.package, &shared));
                continue;
            }
            let finalize_started = std::time::Instant::now();
            let journal = if current {
                Some(
                    self.journal
                        .entries
                        .iter()
                        .map(SessionJournal::technical_line)
                        .collect(),
                )
            } else {
                self.sensor_reports
                    .iter()
                    .find(|r| Arc::ptr_eq(&r.package, &shared))
                    .and_then(|r| r.sealed_journal.clone())
            };
            if !cfg!(test) && package.markdown_path().is_some() {
                drop(package);
                self.queue_session_finalization(shared, journal);
                return;
            }
            let Some(ticket) = package.reserve_finalization() else {
                continue;
            };
            let result = package.run_finalization(ticket, journal.as_deref());
            drop(package);
            self.sensor_reports
                .retain(|r| !Arc::ptr_eq(&r.package, &shared));
            if !current {
                continue;
            }
            push_journal(
                &mut self.journal,
                format!(
                    "[timing] Final journal snapshot, ZIP verification/publication and cleanup: {} ms; success={}",
                    finalize_started.elapsed().as_millis(),
                    result.is_ok()
                ),
            );
            let d = i18n::t(self.language);
            match result {
                Ok(true) => push_journal(&mut self.journal, d.journal_report_finalized.to_string()),
                Ok(false) => {}
                Err(err) => {
                    let message = d
                        .journal_report_finalize_failed_fmt
                        .replace("{error}", &err);
                    push_journal(&mut self.journal, format!("[ERROR] {message}"));
                    // Packaging failure remains separate from diagnostic execution.
                }
            }
        }
    }

    /// Stop button: graceful request; the engine stops before the next
    /// stage and terminates only its own running process tree.
    fn request_stop(&mut self) {
        if self.repair_busy() {
            self.repair_ui.cancel.store(true, Ordering::SeqCst);
            return;
        }
        if !self.is_running() {
            return;
        }
        // v1.1: the stopped session no longer waits for its own checks.
        if self
            .live_check
            .index
            .is_some_and(|i| self.expc_tracker.status[i] == SubStageStatus::Running)
        {
            self.live_check.stop = true;
            return;
        }
        self.crash.rescan_for_session = false;
        self.crash.rescan_package = None;
        self.crypto_recheck_for_session = false;
        if let Some(cancel) = &self.session_cancel {
            if !cancel.swap(true, Ordering::SeqCst) {
                let msg = i18n::t(self.language).journal_stopping.to_string();
                push_journal(&mut self.journal, msg);
            }
        }
    }

    fn stop_enabled(&self) -> bool {
        self.is_running()
            && self
                .session_cancel
                .as_ref()
                .is_some_and(|c| !c.load(Ordering::SeqCst))
    }

    // -----------------------------------------------------------------
    // Hardware Report "Смотреть"
    // -----------------------------------------------------------------

    fn start_hardware_view(&mut self) {
        if !matches!(self.hardware, HardwareViewState::Idle) {
            let msg = i18n::t(self.language).journal_hw_already_open.to_string();
            push_journal(&mut self.journal, msg);
            return;
        }
        self.begin_operation(false);
        // v1.0 Startup Idle: the Hardware page's passport and ATA SMART
        // rows are read on this explicit action (or with the diagnostic).
        self.start_passport();
        self.ata_evidence_pending = true;
        self.start_ata_scan();
        let now = sysinfo::local_time();
        let date = identity_date(now);
        // The session destination is resolved once and passed to the
        // viewer ("Открыть папку отчёта"); never a temporary folder.
        let identity = report_package::lock(&self.package).resolve(
            &self.client_name,
            &self.computer_name,
            &date,
        );
        if let Err(err) = identity {
            push_journal(&mut self.journal, format!("[ERROR] {err}"));
            return;
        }
        let req = HardwareViewRequest {
            client_name: self.client_name.clone(),
            computer_name: self.computer_name.clone(),
            date,
            report_dir: self.reports_root.clone(),
            package: Arc::clone(&self.package),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        self.request_collector("hardware_view");
        #[cfg(not(test))]
        std::thread::spawn(move || engine::run_hardware_view(req, tx));
        #[cfg(test)]
        let _ = (engine::run_hardware_view, req, tx);
        let d = i18n::t(self.language);
        push_journal(
            &mut self.journal,
            format!("{}: {}", d.module_name_hardware, d.hw_progress_collecting),
        );
        self.hardware = HardwareViewState::Collecting {
            rx,
            started: Instant::now(),
            saving: false,
        };
    }

    fn poll_hardware(&mut self) {
        let mut events = Vec::new();
        match &self.hardware {
            HardwareViewState::Idle => return,
            HardwareViewState::Collecting { rx, .. } | HardwareViewState::Viewer { rx } => {
                while let Ok(event) = rx.try_recv() {
                    events.push(event);
                }
            }
        }
        for event in events {
            self.apply_hardware_event(event);
        }
    }

    fn apply_hardware_event(&mut self, event: HardwareEvent) {
        match event {
            HardwareEvent::Saving => {
                if let HardwareViewState::Collecting { saving, .. } = &mut self.hardware {
                    *saving = true;
                }
            }
            HardwareEvent::Persisted(result) => {
                let what = i18n::t(self.language).hw_journal_saved;
                self.journal_hardware_result(what, result);
                let state = std::mem::replace(&mut self.hardware, HardwareViewState::Idle);
                self.hardware = match state {
                    HardwareViewState::Collecting { rx, .. } | HardwareViewState::Viewer { rx } => {
                        HardwareViewState::Viewer { rx }
                    }
                    HardwareViewState::Idle => HardwareViewState::Idle,
                };
            }
            HardwareEvent::Refreshed(result) => {
                let what = i18n::t(self.language).hw_journal_refreshed;
                self.journal_hardware_result(what, result);
            }
            // v1.1 Hardware Passport 2.0: the native single-page window.
            HardwareEvent::Passport(json) => {
                self.passport2_json = Some(json);
                self.passport2_open = true;
                self.passport2_status = None;
            }
            HardwareEvent::Failed(err) => {
                let hw = i18n::t(self.language).module_name_hardware;
                push_journal(&mut self.journal, format!("[ERROR] {hw}: {err}"));
                self.hardware = HardwareViewState::Idle;
            }
            HardwareEvent::Closed => self.hardware = HardwareViewState::Idle,
        }
    }

    fn journal_hardware_result(&mut self, what: &str, result: Result<PathBuf, String>) {
        let hw = i18n::t(self.language).module_name_hardware;
        match result {
            Ok(zip) => {
                push_journal(
                    &mut self.journal,
                    format!("{hw} {what}: {}", display_report_path(&zip)),
                );
            }
            Err(err) => push_journal(&mut self.journal, format!("[ERROR] {hw}: {err}")),
        }
    }

    /// Small modal while the hidden collection runs (no console window).
    fn hardware_progress_window(&mut self, ctx: &egui::Context) {
        let HardwareViewState::Collecting {
            started, saving, ..
        } = &self.hardware
        else {
            return;
        };
        let d = i18n::t(self.language);
        let status = if *saving {
            d.hw_progress_saving
        } else {
            d.hw_progress_collecting
        };
        let elapsed = hms(started.elapsed().as_secs());
        draw_hardware_progress(ctx, d, status, &elapsed);
        ctx.request_repaint();
    }

    // -----------------------------------------------------------------
    // CryptoPro (read-only check; ReHash only after confirmation)
    // -----------------------------------------------------------------

    /// The CryptoPro check that runs now: the user's ⟳ outside a session,
    /// the session's own check during a diagnostic.
    fn start_crypto_check(&mut self) {
        let origin = if self.is_running() {
            CheckOrigin::Session
        } else {
            CheckOrigin::Manual
        };
        self.start_crypto_check_as(origin);
    }

    /// v1.1: one fresh READ-ONLY CryptoPro check: the registry inventory
    /// (presence, version, licence key) and the `cpverify -rv` HASH state.
    /// Never ReHash, never two at once; the previous result is cleared so a
    /// stale state is never shown as current.
    fn start_crypto_check_as(&mut self, origin: CheckOrigin) {
        self.request_collector("cryptopro");
        if self.crypto_rx.is_some() {
            // v1.1: whatever runs now (preflight, ⟳, a ReHash or the check
            // of an EARLIER session), this session gets its own fresh check
            // right after it.
            if origin == CheckOrigin::Session
                && (self.crypto_origin != CheckOrigin::Session
                    || self.crypto_op_session != self.current_session_id())
            {
                self.crypto_recheck_for_session = true;
            }
            return;
        }
        self.crypto_origin = origin;
        self.crypto_op_session = if origin == CheckOrigin::Session {
            self.current_session_id()
        } else {
            None
        };
        self.crypto_export_status = None;
        if self.reference.is_some() {
            return;
        }
        // A fresh check never shows the previous result as current.
        self.crypto = None;
        self.crypto_inventory = None;
        if cfg!(test) {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let inv = cryptopro::inventory(&cryptopro::SystemRegistry);
            let installed = inv.installed();
            let _ = tx.send(CryptoEvent::Inventory(inv));
            let det = cryptopro::detect_consistent(
                &cryptopro::program_files_roots(),
                cryptopro::install_location(&cryptopro::SystemRegistry),
                installed,
            );
            let runner = cryptopro::HiddenRunner {
                timeout: Duration::from_secs(120),
            };
            let state = cryptopro::check(&det, &runner);
            let _ = tx.send(CryptoEvent::Checked(det, state));
        });
        self.crypto_rx = Some(rx);
    }

    /// v1.1 UI contract: «CSP 5.0.13800» / «CSP не установлен» / «CSP: не
    /// проверено» for the card (registry inventory, read-only).
    fn crypto_csp_line(&self) -> (String, Tone) {
        let d = i18n::t(self.language);
        match self.crypto_inventory.as_ref().map(|i| i.product.as_ref()) {
            Some(Some(p)) => (
                d.crypto_card_csp_fmt.replace(
                    "{version}",
                    if p.version.is_empty() {
                        "?"
                    } else {
                        &p.version
                    },
                ),
                Tone::Success,
            ),
            Some(None) => (d.crypto_card_csp_absent.to_string(), Tone::Idle),
            None => (d.crypto_card_csp_unknown.to_string(), Tone::Idle),
        }
    }

    /// v1.1: ReHash is offered only from NO HASH and never while a check or
    /// another ReHash runs.
    fn crypto_rehash_allowed(&self) -> bool {
        self.crypto_rx.is_none() && self.crypto.as_ref().is_some_and(|s| s.rehash_available())
    }

    /// Runs the ReHash after the user confirmed it (only from NO HASH).
    fn start_crypto_rehash(&mut self) {
        let Some(current) = self.crypto.clone() else {
            return;
        };
        if !current.rehash_available() || self.crypto_rx.is_some() {
            return;
        }
        let det = self.crypto_detection.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        self.crypto_origin = CheckOrigin::Manual;
        // Unit tests never run cpverify: the request is recorded only.
        if cfg!(test) {
            self.request_collector("cryptopro_rehash");
            std::mem::forget(tx);
            self.crypto = None;
            self.crypto_rx = Some(rx);
            return;
        }
        std::thread::spawn(move || {
            let runner = cryptopro::HiddenRunner {
                timeout: Duration::from_secs(900),
            };
            let outcome = cryptopro::rehash(&det, &current, &runner);
            let _ = tx.send(CryptoEvent::Rehashed(outcome));
        });
        self.crypto = None;
        self.crypto_rx = Some(rx);
    }

    fn poll_crypto(&mut self) {
        loop {
            let Some(rx) = &self.crypto_rx else {
                return;
            };
            let event = match rx.try_recv() {
                Ok(event) => event,
                Err(std::sync::mpsc::TryRecvError::Empty) => return,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    crate::startup_stage("CryptoPro worker ended without a result");
                    self.crypto_rx = None;
                    return;
                }
            };
            crate::startup_stage(match &event {
                CryptoEvent::Inventory(_) => "CryptoPro: inventory received",
                _ => "CryptoPro: check / ReHash result received",
            });
            match event {
                CryptoEvent::Inventory(inv) => {
                    for line in inv.journal() {
                        push_journal(&mut self.journal, line);
                    }
                    self.crypto_inventory = Some(inv);
                }
                CryptoEvent::Checked(det, state) => {
                    self.crypto_rx = None;
                    for line in cryptopro::journal_for(&state) {
                        push_journal(&mut self.journal, line);
                    }
                    self.crypto_detection = det;
                    self.crypto = Some(state);
                    self.crypto_checked = Some(CheckStamp::now(self.crypto_origin));
                    // v1.1: a diagnostic started during this check gets its
                    // own fresh session check (also when it already ended;
                    // Stop / close cancel the request).
                    if std::mem::take(&mut self.crypto_recheck_for_session) {
                        self.start_crypto_check_as(CheckOrigin::Session);
                    }
                    return;
                }
                CryptoEvent::Rehashed(outcome) => {
                    self.crypto_rx = None;
                    self.crypto_last_rehash = outcome.journal.last().cloned();
                    for line in outcome.journal {
                        push_journal(&mut self.journal, line);
                    }
                    self.crypto = Some(outcome.state);
                    self.crypto_checked = Some(CheckStamp::now(CheckOrigin::Manual));
                    if std::mem::take(&mut self.crypto_recheck_for_session) {
                        self.start_crypto_check_as(CheckOrigin::Session);
                    }
                    return;
                }
            }
        }
    }

    fn crypto_vm(&self) -> CryptoVm {
        match &self.crypto {
            None if self.crypto_rx.is_some() => CryptoVm::Checking,
            // v1.0: the startup inventory proved CryptoPro CSP is absent.
            None if self
                .crypto_inventory
                .as_ref()
                .is_some_and(|i| !i.installed()) =>
            {
                CryptoVm::NotInstalled
            }
            // v1.0 Startup Idle: the HASH is checked with the diagnostic.
            None => CryptoVm::NotChecked,
            Some(cryptopro::HashState::HashOk) => CryptoVm::HashOk,
            Some(cryptopro::HashState::NoHash) => CryptoVm::NoHash,
            Some(cryptopro::HashState::NotInstalled) => CryptoVm::NotInstalled,
            Some(cryptopro::HashState::CheckError(_)) => CryptoVm::CheckError,
        }
    }

    fn poll_driver_audit(&mut self) {
        if let Some(rx) = &self.driver_draining
            && !matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty))
        {
            // The cancelled audit's worker has finished (result discarded).
            self.driver_draining = None;
        }
        let DriverAuditState::Running(rx) = &self.driver_audit else {
            return;
        };
        let Ok(result) = rx.try_recv() else {
            return;
        };
        crate::startup_stage(&match &result {
            Ok(r) => format!(
                "Driver Audit result: {} items, {} devices, {} collection gaps",
                r.items.len(),
                r.devices_scanned,
                r.coverage_gaps().len()
            ),
            Err(e) => format!(
                "Driver Audit failed ({} chars of error text)",
                e.chars().count()
            ),
        });
        let origin = self.driver_origin;
        let stamp = CheckStamp::now(origin);
        let d = i18n::t(self.language);
        match result {
            Ok(report) => {
                let summary = d
                    .driver_journal_summary_fmt
                    .replace("{status}", driver_verdict_label(d, &report))
                    .replace("{problems}", &report.count(Severity::Problem).to_string())
                    .replace("{warnings}", &report.count(Severity::Warning).to_string());
                let summary = format!("{summary}; {}", report.scope_summary());
                push_journal(
                    &mut self.journal,
                    if origin == CheckOrigin::Preflight {
                        format!("{} — {summary}", d.origin_preflight)
                    } else {
                        summary.clone()
                    },
                );
                // v1.1: a PREFLIGHT audit belongs to no report (it is never
                // offered, so it can never join a later client session).
                // Other runs join their session report as soon as one
                // exists (a launch alone never creates a report folder).
                if origin != CheckOrigin::Preflight {
                    let files = driver_audit_evidence(&report);
                    let offered = report_package::lock(&self.package_of("drivers")).offer(files);
                    match offered {
                        Ok(Some(zip)) => push_journal(
                            &mut self.journal,
                            d.driver_journal_added_fmt
                                .replace("{path}", &display_report_path(&zip)),
                        ),
                        Ok(None) => {}
                        Err(err) => push_journal(
                            &mut self.journal,
                            format!("[ERROR] Проверка драйверов: {err}"),
                        ),
                    }
                }
                self.record_driver_check(stamp, summary, true);
                self.driver_previous = None;
                self.driver_last_error = None;
                self.driver_ui.new_scan();
                self.driver_audit = DriverAuditState::Done(Box::new(report));
            }
            Err(err) => {
                push_journal(&mut self.journal, format!("[WARN] {err}"));
                self.driver_last_error = Some(err.clone());
                self.record_driver_check(stamp, format!("{}: {err}", d.driver_status_error), false);
                // A failed re-check never hides the last good result.
                self.driver_audit = match self.driver_previous.take() {
                    Some(previous) => DriverAuditState::Done(previous),
                    None => DriverAuditState::Failed(err),
                };
            }
        }
    }

    /// v1.1: time / origin of the latest Driver Audit result and one line
    /// in this UI's Driver Audit history.
    fn record_driver_check(&mut self, stamp: CheckStamp, outcome: String, success: bool) {
        record_check(
            &mut self.driver_history,
            &mut self.driver_checked,
            stamp,
            outcome,
            success,
        );
    }

    // -----------------------------------------------------------------
    // v1.1 Startup Orchestration (automatic read-only preflight)
    // -----------------------------------------------------------------

    /// v1.1: the automatic read-only checks at launch, in the background:
    /// CryptoPro (inventory + HASH check, never ReHash), and
    /// the crash / dump discovery with WinDbg / cdb detection (never
    /// `!analyze`, never symbols). No session, report or ZIP is created and
    /// no preflight result joins a client report; every result carries its
    /// origin and time. A collector that is already busy is not doubled.
    fn start_preflight(&mut self) {
        if self.reference.is_some() || self.preflight_started.is_some() {
            return;
        }
        self.preflight_started = Some(CheckStamp::now(CheckOrigin::Preflight));
        self.start_passport();
        crate::startup_stage(
            "preflight: passport, CryptoPro and crash inventory; Driver Audit waits for user",
        );
        // B. CryptoPro: registry inventory + read-only HASH check.
        self.start_crypto_check_as(CheckOrigin::Preflight);
        // C + D. WinDbg / cdb detection and the crash / dump discovery are
        // one read-only inventory scan (no debugger execution).
        self.start_crash_scan_as(CheckOrigin::Preflight);
    }

    /// Real target fraction for the overall ring (backend-derived).
    fn overall_target(&self) -> f32 {
        match &self.state {
            RunState::Idle => 0.0,
            RunState::Done { .. } => 1.0,
            RunState::Running { stage, .. }
            | RunState::Failed { stage, .. }
            | RunState::Cancelled { stage, .. } => engine::session_fraction(
                stage,
                self.expc_tracker
                    .status
                    .iter()
                    .enumerate()
                    .map(|(i, s)| match s {
                        SubStageStatus::Done | SubStageStatus::Skipped | SubStageStatus::Error => {
                            1.0
                        }
                        SubStageStatus::Running => {
                            self.expc_tracker.internal_pct[i].min(99) as f32 / 100.0
                        }
                        _ => 0.0,
                    })
                    .sum(),
                14.0,
                self.include_hardware,
            ),
        }
    }

    /// Builds the presentation view-model from real application state.
    fn build_vm(&mut self, _dt: f32, time: f64) -> DashboardVm {
        if let Some(error) = self.refresh_package_display() {
            push_journal(&mut self.journal, format!("[ERROR] Markdown: {error}"));
        }
        let running = self.is_running();
        let bench_running = self.benchmark_is_running();
        let d = i18n::t(self.language);

        // ---- Stages ----
        // v0.4.4 stage table: results/findings from the EXPC evidence.
        let stage_details = self.expc_stage_details();
        let consistency_inputs = (
            self.audit_view()
                .map(|r| significant_system_evidence(&r))
                .unwrap_or(0),
            match &self.crash.inventory {
                Some(Ok(inv)) => inv.bugchecks.len(),
                _ => 0,
            },
        );
        let step_count = EXPC_STEP_COUNT as usize;
        let ru = self.language == Language::Ru;
        let mut stages = Vec::with_capacity(step_count);
        for i in 0..step_count {
            let status = self.expc_tracker.status[i];
            let ipct = self.expc_tracker.internal_pct[i].min(99);
            let driver_phase = (i == step_count - 1 && status == SubStageStatus::Done)
                .then_some(self.expc_tracker.session_drivers)
                .flatten();
            let (mut state, mut fraction, mut right) = match (&self.state, status) {
                (RunState::Idle, _) => (RowState::Pending, None, d.stage_waiting.to_string()),
                (RunState::Cancelled { .. }, SubStageStatus::Running) => (
                    RowState::Pending,
                    None,
                    d.overall_status_stopped.to_string(),
                ),
                (_, SubStageStatus::Pending) => (RowState::Pending, None, d.stage_waiting.into()),
                (_, SubStageStatus::Running) => {
                    if EXPC_DEEP_FLAGS[i] && ipct > 0 {
                        (
                            RowState::Running,
                            Some(ipct as f32 / 100.0),
                            format!("{ipct}%"),
                        )
                    } else {
                        (RowState::Running, None, String::new())
                    }
                }
                (_, SubStageStatus::Done) => (RowState::Done, Some(1.0), "100%".into()),
                (_, SubStageStatus::Skipped) => (RowState::Skipped, None, d.stage_skipped.into()),
                (_, SubStageStatus::Error) => (RowState::Error, None, d.stage_error.into()),
            };
            if let Some(phase) = driver_phase {
                (state, fraction, right) = match (&self.state, phase) {
                    (_, SessionDriverStage::Complete) => (state, fraction, right),
                    (_, SessionDriverStage::Partial) => {
                        (RowState::Partial, None, d.state_partial.into())
                    }
                    (_, SessionDriverStage::Failed) => {
                        (RowState::Error, None, d.stage_error.into())
                    }
                    (RunState::Cancelled { .. }, _) => {
                        (RowState::Pending, None, d.overall_status_stopped.into())
                    }
                    (RunState::Failed { .. }, _) => (RowState::Error, None, d.stage_error.into()),
                    (_, SessionDriverStage::Queued) => (
                        RowState::Running,
                        None,
                        rpt(ru, "A5 в очереди", "A5 queued").into(),
                    ),
                    (_, SessionDriverStage::Running) => (
                        RowState::Running,
                        None,
                        rpt(ru, "Проверка A5", "Checking A5").into(),
                    ),
                };
            }
            // v0.4.0: a completed deep check also shows what it found
            // (icon + hover explanation); "100%" keeps meaning "completed".
            let outcome = (state == RowState::Done)
                .then(|| self.deep_check_at(i))
                .flatten();
            let finding = outcome.and_then(|o| match o.result {
                CheckResult::Ok => Some(StageFinding::Ok),
                CheckResult::Attention => Some(StageFinding::Attention),
                CheckResult::Error => Some(StageFinding::Error),
                CheckResult::Unknown => Some(StageFinding::Unknown),
                CheckResult::Skipped => None,
            });
            let mut full_label = EXPC_STEP_LABELS[i].to_string();
            if let Some(o) = outcome {
                full_label.push('\n');
                full_label.push_str(&deep_checks::describe(o, &d.deep_check_findings));
                if o.result == CheckResult::Attention && o.check != DeepCheck::Chkdsk {
                    full_label.push('\n');
                    full_label.push_str(
                        &d.deep_check_manual_command_fmt
                            .replace("{check}", o.check.key())
                            .replace("{command}", &o.check.manual_command(&system_drive())),
                    );
                }
            }
            let detail = stage_details.get(i);
            let (sys_events, bugchecks) = consistency_inputs;
            let result = match driver_phase {
                Some(SessionDriverStage::Queued | SessionDriverStage::Running) => None,
                Some(SessionDriverStage::Partial) => Some(details::StageState::Unknown),
                Some(SessionDriverStage::Failed) => Some(details::StageState::Attention),
                _ => detail.map(|e| e.state).filter(|st| {
                    !matches!(
                        st,
                        details::StageState::Waiting | details::StageState::Running
                    )
                }),
            };
            let ntfs_finding = self.deep_check_at(i).and_then(|o| o.finding_class());
            let result_text = if result.is_some() {
                let ru = self.language == i18n::Language::Ru;
                ntfs_finding
                    .and_then(|f| {
                        f.current_label(ru).or_else(|| {
                            (f == crate::deep_checks::ChkdskFinding::Repaired)
                                .then_some(d.chkdsk_repaired_label)
                        })
                    })
                    .map(str::to_owned)
                    .or_else(|| result.map(|st| d.expc_state_labels[st.index()].to_owned()))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let mut short_finding = detail
                .and_then(|e| e.findings.first().cloned())
                .unwrap_or_default();
            // v1.0 cross-module consistency (no silent contradiction).
            if let Some(note) = consistency_note(
                i,
                result == Some(details::StageState::Ok),
                sys_events,
                bugchecks,
                d,
            ) {
                short_finding = note;
            }
            let duration = self.expc_tracker.durations[i]
                .or_else(|| {
                    (state == RowState::Running)
                        .then(|| self.expc_tracker.started[i].map(|t| t.elapsed()))
                        .flatten()
                })
                .map(|t| {
                    let s = t.as_secs();
                    if s >= 60 {
                        format!("{}:{:02}", s / 60, s % 60)
                    } else {
                        format!("{s} s")
                    }
                })
                .unwrap_or_default();
            let mut row_label = (i == 12)
                .then(|| self.expc_tracker.chkdsk_label.clone())
                .flatten()
                .unwrap_or_else(|| d.stage_short[i].to_string());
            if self.live_check.index == Some(i) && state == RowState::Running {
                let val = self
                    .live_check
                    .shown()
                    .or_else(|| (ipct > 0 && self.live_check.target.is_empty()).then_some(ipct));
                fraction = val.map(|v| v as f32 / 100.);
                right = val.map(|v| format!("{v}%")).unwrap_or_else(|| "…".into());
                let mut title = ["SFC", "DISM", "CHKDSK"][i - 10].to_string();
                if let Some(ph) = self.live_check.phase {
                    title.push_str(&format!(" · {} {ph}", if ru { "Этап" } else { "Phase" }));
                }
                row_label = if self.live_check.target.is_empty() {
                    ["SFC /verifyonly", "DISM /ScanHealth", "CHKDSK"][i - 10].to_string()
                } else {
                    self.live_check.target.clone()
                };
                short_finding = if self.live_check.phase.is_some() {
                    title
                } else if ru {
                    "Проверка".into()
                } else {
                    "Checking".into()
                };
                let eta = self.expc_tracker.started[i]
                    .and_then(|s| self.live_check.eta(s.elapsed().as_secs_f64()))
                    .map(|s| format!(" · ≈ {}", hms(s)))
                    .unwrap_or_default();
                full_label = format!("{row_label} · {short_finding} · {right} · {duration}{eta}");
            }
            stages.push(StageRow {
                number: i + 1,
                label: row_label,
                full_label,
                state,
                fraction,
                right_text: right,
                active: running
                    && state == RowState::Running
                    && (self.expc_tracker.active_index == Some(i)
                        || driver_phase == Some(SessionDriverStage::Running)),
                started: self.expc_tracker.started[i].is_some()
                    && !matches!(self.state, RunState::Idle),
                finding,
                result,
                result_text,
                short_finding,
                duration,
                repair_available: self.deep_check_at(i).is_some_and(crate::repair::eligible)
                    && !self.report_busy()
                    && !self
                        .repair_ui
                        .reports
                        .iter()
                        .rev()
                        .find(|r| r.plan.check.step_index() == i)
                        .is_some_and(|r| r.reboot),
            });
        }

        for report in &self.repair_ui.reports {
            if let Some(row) = stages.get_mut(report.plan.check.step_index()) {
                let ok =
                    report.status == "SUCCESS_VERIFIED" && report.verified == Some(CheckResult::Ok);
                let caption = repair_ui::repair_caption(report, ru);
                row.started = true;
                row.state = if ok {
                    RowState::Done
                } else {
                    RowState::Partial
                };
                row.result = Some(if ok {
                    details::StageState::Ok
                } else {
                    details::StageState::Attention
                });
                row.finding = Some(if ok {
                    StageFinding::Ok
                } else {
                    StageFinding::Attention
                });
                row.result_text = caption.into();
                row.short_finding = caption.into();
                row.right_text = if ok { "100%".into() } else { "—".into() };
                row.fraction = ok.then_some(1.);
                row.full_label = format!(
                    "{} · {}\\n{}",
                    report.plan.command(),
                    caption,
                    report.message
                );
            }
        }
        if self.repair_busy() {
            let progress = self
                .repair_ui
                .progress
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(index) = progress.check.map(|c| c.step_index()).or_else(|| {
                self.repair_ui
                    .active
                    .as_ref()
                    .map(|(_, p)| p.check.step_index())
            }) && let Some(row) = stages.get_mut(index)
            {
                row.state = RowState::Running;
                row.active = true;
                row.started = true;
                row.result = None;
                row.finding = None;
                row.fraction = progress.percent.map(|v| v.clamp(0., 100.) / 100.);
                row.right_text = progress
                    .percent
                    .map(|v| format!("{:.0} %", v.clamp(0., 100.)))
                    .unwrap_or_else(|| d.stage_running.into());
                row.full_label = self.repair_ui.description(&progress, ru);
                row.duration = hms(self.repair_ui.started.map_or(0, |s| s.elapsed().as_secs()));
                let mut cmd = row
                    .full_label
                    .split(" · ")
                    .next()
                    .unwrap_or_default()
                    .replace("/Online /Cleanup-Image ", "");
                if let Some(i) = cmd.find(" /Source:") {
                    cmd.truncate(i);
                }
                row.label = cmd;
                row.short_finding = row
                    .full_label
                    .split(" · ")
                    .nth(1)
                    .unwrap_or(d.stage_running)
                    .into();
                row.repair_available = false;
            }
        }
        // ---- Overall ring + time ----
        let target = self.overall_target();
        let execution_incomplete = matches!(
            self.expc_tracker.session_drivers,
            Some(
                SessionDriverStage::Queued
                    | SessionDriverStage::Running
                    | SessionDriverStage::Partial
                    | SessionDriverStage::Failed
            )
        ) || self.expc_tracker.status.contains(&SubStageStatus::Error);
        let displayed = if matches!(self.state, RunState::Done { .. }) && !execution_incomplete {
            target
        } else {
            target.min(0.99)
        };
        let (status_text, tone) = match &self.state {
            RunState::Idle => (d.overall_status_waiting, Tone::Idle),
            RunState::Running { .. } => (d.overall_status_running, Tone::Running),
            RunState::Done { .. } => self.done_verdict(d),
            RunState::Failed { .. } => (d.stage_error, Tone::Error),
            RunState::Cancelled { .. } => (d.overall_status_stopped, Tone::Warning),
        };
        let elapsed_secs = match (&self.state, self.stopped_elapsed) {
            (
                RunState::Done { .. } | RunState::Failed { .. } | RunState::Cancelled { .. },
                Some(frozen),
            ) => frozen,
            _ => self
                .session_started
                .map(|s| s.elapsed().as_secs())
                .unwrap_or(0),
        };
        let elapsed = if self.session_started.is_some() && !matches!(self.state, RunState::Idle) {
            hms(elapsed_secs)
        } else {
            "00:00:00".to_string()
        };
        let eta = match &self.state {
            RunState::Running { .. } if target > 0.05 && elapsed_secs > 5 => {
                rpt(ru, "Время завершения неизвестно", "Completion time unknown").into()
            }
            RunState::Running { .. } => d.overall_eta_calculating.to_string(),
            RunState::Done { .. } => "00:00:00".to_string(),
            _ => "—".to_string(),
        };
        let module = |label: &str, st: ModuleStatus| ModuleRow {
            label: label.to_string(),
            state: match st {
                ModuleStatus::Pending => ModuleState::Pending,
                ModuleStatus::Running => ModuleState::Running,
                ModuleStatus::Done => ModuleState::Done,
                ModuleStatus::Error => ModuleState::Error,
            },
            status_text: match st {
                ModuleStatus::Pending => d.module_status_waiting,
                ModuleStatus::Running => d.module_status_running,
                ModuleStatus::Done => d.module_status_done,
                ModuleStatus::Error => d.stage_error,
            }
            .to_string(),
        };
        let mut hw_row = module(d.module_name_hardware, hardware_status(&self.state));
        if !self.include_hardware {
            hw_row.state = ModuleState::NotSelected;
            hw_row.status_text = d.module_status_not_selected.into();
        }
        let package_error = self.package_status.error;
        let finished = matches!(self.state, RunState::Done { .. });
        let checks = self.diag_checks();
        let failed_check = checks
            .iter()
            .any(|c| matches!(c.status.as_str(), "ERROR" | "FAILED" | "SERVICE_ERROR"));
        let unavailable = checks.iter().any(|c| {
            matches!(
                c.status.as_str(),
                "UNKNOWN" | "INCOMPLETE" | "NOT TESTED" | "UNSUPPORTED"
            )
        });
        let (system, hardware) = self.state_codes();
        let findings = crate::diag_state::findings_status(&system, &hardware) == "ATTENTION";
        let detail = if package_error {
            "Подробности в журнале · доступен повторный экспорт"
        } else if finished && failed_check {
            "Некоторые проверки не удались · подробности в этапах"
        } else if finished && findings {
            "Обнаружены замечания · см. результаты проверок"
        } else if finished && self.mode == DiagnosticMode::Standard {
            "Режим: Основная · глубокие проверки не выбирались"
        } else if finished && unavailable {
            "Часть данных недоступна или не поддерживается · см. этапы"
        } else if finished {
            "Выбранные проверки завершены · результаты в таблице этапов"
        } else {
            "Текущий этап и результаты показаны ниже"
        };
        let overall = OverallVm {
            fraction: displayed,
            percent_text: if execution_incomplete && finished {
                "—".into()
            } else {
                format!("{:.0}%", (displayed * 100.0).clamp(0.0, 100.0))
            },
            status_text: if package_error {
                rpt(
                    self.language == Language::Ru,
                    "Ошибка формирования отчёта",
                    "Report creation error",
                )
                .into()
            } else if finished
                && !execution_incomplete
                && tone != Tone::Error
                && status_text != d.overall_status_done_partial
            {
                d.curop_done_name.into()
            } else {
                status_text.to_string()
            },
            detail: crate::locale::text(self.language == Language::Ru, detail).into_owned(),
            retry_export: (package_error || matches!(self.state, RunState::Failed { .. }))
                && !self.report_busy(),
            tone: if package_error { Tone::Error } else { tone },
            elapsed,
            eta,
            modules: vec![
                module(d.module_name_expc, expc_status(&self.state)),
                hw_row,
                module(
                    d.module_name_zip,
                    if package_error {
                        ModuleStatus::Error
                    } else {
                        zip_status(&self.state)
                    },
                ),
            ],
        };

        // ---- Current operation ----
        let operation = match &self.state {
            RunState::Idle => OperationVm {
                name: d.curop_waiting_name.into(),
                subtitle: d.curop_waiting_subtitle.into(),
                fraction: Some(0.0),
                percent_text: String::new(),
                indeterminate: false,
                tone: Tone::Idle,
            },
            RunState::Running { stage, .. } => {
                let active = self.expc_tracker.active_index;
                match (stage, active) {
                    (Stage::SystemDiagnostics, Some(idx)) => {
                        let ipct = self.expc_tracker.internal_pct[idx].min(99);
                        let determinate = EXPC_DEEP_FLAGS[idx] && ipct > 0;
                        OperationVm {
                            name: d.stage_short[idx].into(),
                            subtitle: d.stage_description[idx].into(),
                            fraction: determinate.then_some(ipct as f32 / 100.0),
                            percent_text: if determinate {
                                format!("{ipct}%")
                            } else {
                                String::new()
                            },
                            indeterminate: !determinate,
                            tone: Tone::Running,
                        }
                    }
                    _ => {
                        let name = match stage {
                            Stage::Preparing => d.curop_stage_preparing,
                            Stage::SystemDiagnostics => d.module_name_expc,
                            Stage::HardwareReport => d.module_name_hardware,
                            Stage::DriverAudit => d.driver_title,
                            Stage::Packaging => d.curop_stage_packaging,
                            Stage::Complete => d.curop_stage_complete,
                        };
                        // The engine's stage label is bilingual ("English /
                        // Russian"): show the half matching the UI language.
                        let label = engine::stage_label(stage);
                        let half = match self.language {
                            Language::Ru => 1,
                            Language::En => 0,
                        };
                        let subtitle = label.split(" / ").nth(half).unwrap_or(label);
                        OperationVm {
                            name: name.into(),
                            subtitle: if matches!(stage, Stage::DriverAudit) {
                                self.driver_progress
                                    .try_lock()
                                    .map(|progress| {
                                        if ru {
                                            crate::user_log::progress(&progress)
                                        } else {
                                            progress.clone()
                                        }
                                    })
                                    .unwrap_or_else(|_| subtitle.into())
                            } else {
                                subtitle.into()
                            },
                            fraction: None,
                            percent_text: String::new(),
                            indeterminate: true,
                            tone: Tone::Running,
                        }
                    }
                }
            }
            RunState::Done { zip_path } => OperationVm {
                name: d.curop_done_name.into(),
                subtitle: {
                    let (system, hardware) = self.state_codes();
                    if package_error {
                        "Диагностика завершена; отчёт не подтверждён. Повторный экспорт — в A8."
                            .into()
                    } else {
                        format!(
                            "{} · {}",
                            crate::diag_state::user_summary(
                                &system,
                                &hardware,
                                &self.state_reasons()
                            ),
                            display_report_path(zip_path)
                        )
                    }
                },
                fraction: (!execution_incomplete).then_some(1.0),
                percent_text: if execution_incomplete {
                    String::new()
                } else {
                    "100%".into()
                },
                indeterminate: false,
                tone: self.done_verdict(d).1,
            },
            RunState::Cancelled { note, .. } => OperationVm {
                name: d.curop_stopped_name.into(),
                subtitle: note.clone(),
                fraction: None,
                percent_text: String::new(),
                indeterminate: false,
                tone: Tone::Warning,
            },
            RunState::Failed { message, .. } => OperationVm {
                name: d.curop_failed_name.into(),
                subtitle: message.lines().next().unwrap_or_default().to_string(),
                fraction: None,
                percent_text: String::new(),
                indeterminate: false,
                tone: Tone::Error,
            },
        };

        // ---- SSD / NVMe ----
        let ssd = match &self.benchmark_state {
            BenchmarkUiState::Idle => SsdVm::Idle,
            BenchmarkUiState::Cancelled => SsdVm::Cancelled,
            BenchmarkUiState::Failed(msg) => SsdVm::Failed(msg.clone()),
            BenchmarkUiState::RetestWaiting { until, result, .. } => {
                let left = retest_seconds_left(*until, Instant::now());
                let waiting = d.ssd_retest_waiting_fmt.replace("{s}", &left.to_string());
                let first_previous = self
                    .retest_identity
                    .as_ref()
                    .and_then(|id| self.assessments.get(id))
                    .and_then(|a| a.first_previous.as_ref());
                SsdVm::Running {
                    fraction: 0.0,
                    status: waiting.clone(),
                    elapsed: String::new(),
                    note: Some([
                        d.ssd_retest_note_fmt.replace("{first}", &run_brief(result)),
                        d.ssd_unstable_rule_note.to_string(),
                    ]),
                    blocks: [
                        TestBlockVm::Done(test_vm(result, first_previous, d)),
                        TestBlockVm::Waiting(Some(waiting)),
                    ],
                    retest: true,
                }
            }
            BenchmarkUiState::Running {
                progress,
                started,
                live_write,
                live_read,
                ..
            } => {
                let (fraction, status) = match progress {
                    DiagnosticProgress::Preparation => (0.03, d.ssd_preparing_file.to_string()),
                    DiagnosticProgress::PassWrite { pass, total } => (
                        ((*pass - 1) * 2 + 1) as f32 / (*total * 2) as f32,
                        format!("{} {pass}/{total}: WRITE", d.ssd_pass_word),
                    ),
                    DiagnosticProgress::PassRead { pass, total } => (
                        ((*pass - 1) * 2 + 2) as f32 / (*total * 2) as f32,
                        format!("{} {pass}/{total}: READ", d.ssd_pass_word),
                    ),
                    DiagnosticProgress::Complete => (1.0, d.ssd_finishing.to_string()),
                    // Never stored as `progress` (poll keeps the pass).
                    DiagnosticProgress::Measured { .. } => (0.5, String::new()),
                };
                // The automatic retest says so (with the kept first run)
                // in the note lines; the status line stays the pass.
                let note = self
                    .retest_identity
                    .as_ref()
                    .and_then(|id| self.assessments.get(id))
                    .map(|a| {
                        [
                            d.ssd_retest_note_fmt
                                .replace("{first}", &run_brief(&a.first)),
                            d.ssd_unstable_rule_note.to_string(),
                        ]
                    });
                let assessment = self
                    .retest_identity
                    .as_ref()
                    .and_then(|id| self.assessments.get(id));
                let mb = |mib: &Option<f64>| mib.map(|v| format!("{:.0}", v * 1.048576));
                let active = TestBlockVm::Active {
                    read: mb(live_read),
                    write: mb(live_write),
                    elapsed: clock_mm_ss(started.elapsed().as_secs()),
                };
                let (blocks, retest) = match assessment {
                    Some(a) => (
                        [
                            TestBlockVm::Done(test_vm(&a.first, a.first_previous.as_ref(), d)),
                            active,
                        ],
                        true,
                    ),
                    None => ([active, TestBlockVm::Waiting(None)], false),
                };
                SsdVm::Running {
                    fraction,
                    status,
                    elapsed: format!("{:.1} s", started.elapsed().as_secs_f64()),
                    note,
                    blocks,
                    retest,
                }
            }
            BenchmarkUiState::Done {
                result,
                duration_seconds,
                previous,
            } => {
                // MiB/s (internal) -> MB/s (user-facing): x 1.048576.
                let mb = |mib: f64| format!("{:.0}", mib * 1.048576);
                let read_level = stability_level(result.read_variation_percent);
                let write_level = stability_level(result.write_variation_percent);
                let overall = read_level.max(write_level);
                // v0.4.2: the storage correlation decides the status colour
                // (never a raw counter); the first UNSTABLE run of a retest
                // stays visible in the note.
                let assessment = self.selected_assessment();
                let ru = self.language == Language::Ru;
                let status = assessment
                    .and_then(|a| a.classification.as_ref())
                    .map(|c| (c.state.short(ru).to_string(), storage_tone(c.state)));
                let note = assessment
                    .filter(|a| a.retest != storage_health::RetestOutcome::NotNeeded)
                    .map(|a| {
                        let second = match (&a.second, &a.retest) {
                            (Some(r), _) => run_brief(r),
                            (None, storage_health::RetestOutcome::Pending) => {
                                d.ssd_retest_pending.to_string()
                            }
                            _ => d.ssd_retest_not_run.to_string(),
                        };
                        [
                            d.ssd_runs_note_fmt
                                .replace("{first}", &run_brief(&a.first))
                                .replace("{second}", &second),
                            d.ssd_unstable_rule_note.to_string(),
                        ]
                    });
                // v0.4.4 Test 1 / Test 2: the first run and, when one ran,
                // the automatic retest (both kept).
                let tests = match assessment.and_then(|a| a.second.as_ref().map(|_| a)) {
                    Some(a) => [
                        Some(test_vm(&a.first, a.first_previous.as_ref(), d)),
                        Some(test_vm(result, previous.as_ref(), d)),
                    ],
                    None => [Some(test_vm(result, previous.as_ref(), d)), None],
                };
                SsdVm::Done {
                    tests,
                    status,
                    note,
                    read_current: mb(result.summary_read_mib_s),
                    read_previous: previous.as_ref().map(|p| mb(p.read_mib_s)),
                    read_delta: previous.as_ref().and_then(|p| {
                        ssd_history::delta_percent(result.summary_read_mib_s, p.read_mib_s)
                    }),
                    write_current: mb(result.summary_write_mib_s),
                    write_previous: previous.as_ref().map(|p| mb(p.write_mib_s)),
                    write_delta: previous.as_ref().and_then(|p| {
                        ssd_history::delta_percent(result.summary_write_mib_s, p.write_mib_s)
                    }),
                    meta: vec![
                        MetaRow {
                            label: d.ssd_profile_label.into(),
                            value: format!(
                                "{}  QD{}  ×{}",
                                format_block_size(result.profile.block_size),
                                result.profile.queue_depth,
                                result.profile.pass_count
                            ),
                            value_tone: Tone::Idle,
                            dot: false,
                        },
                        MetaRow {
                            label: d.ssd_passes_label.into(),
                            value: result.profile.pass_count.to_string(),
                            value_tone: Tone::Idle,
                            dot: false,
                        },
                        MetaRow {
                            label: d.ssd_duration_label.into(),
                            value: hms(duration_seconds.round() as u64),
                            value_tone: Tone::Idle,
                            dot: false,
                        },
                        MetaRow {
                            label: d.ssd_read_spread_label.into(),
                            value: format!(
                                "{:.2}% ({})",
                                result.read_variation_percent,
                                stability_text(read_level)
                            ),
                            value_tone: stability_tone(read_level),
                            dot: false,
                        },
                        MetaRow {
                            label: d.ssd_write_spread_label.into(),
                            value: format!(
                                "{:.2}% ({})",
                                result.write_variation_percent,
                                stability_text(write_level)
                            ),
                            value_tone: stability_tone(write_level),
                            dot: false,
                        },
                        MetaRow {
                            label: d.ssd_stability_label.into(),
                            value: stability_text(overall).into(),
                            value_tone: stability_tone(overall),
                            dot: true,
                        },
                    ],
                }
            }
        };

        // The session package is the report, whichever module created it.
        let (package_zip, markdown, unpacked_report, publishing) = self
            .package
            .try_lock()
            .map(|package| {
                (
                    package.final_zip(),
                    package.markdown_path().map(Path::to_path_buf),
                    package.has_unpacked_report(),
                    package.needs_finalize(),
                )
            })
            .unwrap_or_default();
        let result = match (&self.state, markdown.as_ref().or(package_zip.as_ref())) {
            (RunState::Running { .. }, _) => ResultVm::Running,
            (RunState::Done { .. }, _) if publishing => ResultVm::Running,
            (RunState::Done { zip_path }, display) => ResultVm::Done {
                path_display: display_report_path(display.unwrap_or(zip_path)),
                attention: report_attention(
                    display.unwrap_or(zip_path).is_file(),
                    self.report_opened,
                ),
            },
            (RunState::Failed { message, .. }, _) => ResultVm::Failed {
                message: message.clone(),
            },
            (RunState::Idle | RunState::Cancelled { .. }, Some(zip)) => ResultVm::Done {
                path_display: display_report_path(zip),
                attention: report_attention(zip.is_file(), self.report_opened),
            },
            (RunState::Idle | RunState::Cancelled { .. }, None) => ResultVm::Idle,
        };
        let start = match &self.state {
            RunState::Idle | RunState::Failed { .. } | RunState::Cancelled { .. } => {
                StartVm::Start {
                    enabled: !bench_running,
                }
            }
            RunState::Running { .. } => StartVm::Running,
            RunState::Done { .. } => StartVm::NewDiagnostic,
        };
        let journal = self
            .journal
            .dashboard_lines()
            .iter()
            .map(|e| JournalLine {
                timestamp: e.timestamp.clone(),
                message: crate::user_log::display(&e.message),
                dim: e.message.starts_with("[stderr]"),
            })
            .collect();
        // The status bar carries the compact Current Operation (the master
        // has no separate card for it): the running step with its detail
        // and percentage, otherwise the operation's final/idle state.
        let status_left = self
            .startup_stage_caption()
            .map(str::to_owned)
            .unwrap_or_else(|| {
                current_operation_status_text(d, bench_running, &self.state, &operation)
            });
        let status_left = stages
            .iter()
            .find(|r| r.active && (11..=13).contains(&r.number))
            .map(|r| {
                format!(
                    "{} · {} · {} · {}",
                    r.label, r.short_finding, r.right_text, r.duration
                )
            })
            .unwrap_or(status_left);
        let now = sysinfo::local_time();
        let drivers = match &self.driver_audit {
            _ if self.driver_last_error.is_some()
                && !matches!(self.driver_audit, DriverAuditState::Running(_)) =>
            {
                DriversVm::Unavailable(self.driver_last_error.clone().unwrap())
            }
            DriverAuditState::Running(_) => DriversVm::Running,
            DriverAuditState::Done(_) => match self.audit_view() {
                Some(view) => drivers_vm(&view, d),
                None => DriversVm::Running,
            },
            DriverAuditState::Failed(msg) => DriversVm::Unavailable(msg.clone()),
            DriverAuditState::Idle
                if matches!(
                    self.state,
                    RunState::Running {
                        stage: Stage::Preparing
                            | Stage::SystemDiagnostics
                            | Stage::HardwareReport
                            | Stage::DriverAudit,
                        ..
                    }
                ) =>
            {
                DriversVm::Running
            }
            DriverAuditState::Idle => DriversVm::NotRun,
        };
        DashboardVm {
            bios: self.bios_view(),
            ai_export_enabled: !self.report_busy() && self.ai_export.rx.is_none(),
            markdown_ready: markdown.is_some(),
            session_zip_ready: !self.report_busy() && (unpacked_report || package_zip.is_some()),
            session_zip_busy: self.session_zip_job.is_some(),
            ai_export_busy: self.ai_export.rx.is_some(),
            drivers_fraction: self
                .driver_progress
                .lock()
                .ok()
                .and_then(|stage| driver_audit::progress_fraction(&stage)),
            drivers_progress: self
                .driver_progress
                .lock()
                .map(|p| {
                    if p.is_empty() || self.language != Language::Ru {
                        p.clone()
                    } else {
                        crate::user_log::progress(&p)
                    }
                })
                .unwrap_or_default(),
            controls_enabled: !running,
            stop_enabled: self.stop_enabled(),
            crypto: self.crypto_vm(),
            crypto_caption: self
                .crypto_checked
                .as_ref()
                .filter(|_| self.crypto_rx.is_none())
                .map(|s| s.caption(i18n::t(self.language))),
            crypto_recheck_enabled: self.crypto_rx.is_none(),
            crypto_csp: self.crypto_csp_line().0,
            crypto_csp_tone: self.crypto_csp_line().1,
            crypto_rehash_enabled: self.crypto_rehash_allowed(),
            drivers_caption: self
                .driver_checked
                .as_ref()
                .map(|s| s.caption(i18n::t(self.language))),
            drivers_check_enabled: !matches!(self.driver_audit, DriverAuditState::Running(_))
                && self.driver_draining.is_none()
                && !self.is_running(),
            computer_name: self.computer_name.clone(),
            stages,
            overall,
            operation,
            ssd,
            // A storage run is complete only after its health / events
            // probe: no new run (or disk switch) before that.
            ssd_controls_enabled: !running && !bench_running && self.nvme_rx.is_none(),
            ssd_disks: self
                .ssd_candidates
                .iter()
                .map(|c| {
                    use storage_topology::TargetCheck;
                    let ru = self.language == Language::Ru;
                    let letter = storage_topology::drive_letter_text(c);
                    let free_bytes = self
                        .drive_optimizer
                        .benchmark_free_bytes(c.disk.index, &letter);
                    let block_reason = if c.volume.is_none() {
                        Some(d.ssd_state_no_target)
                    } else if c.disk.serial.is_empty() {
                        Some(TargetCheck::Unverified.text(ru))
                    } else if c.volume.as_ref().is_some_and(|v| !v.writable) {
                        Some(TargetCheck::NotWritable.text(ru))
                    } else if free_bytes
                        .is_some_and(|free| free < storage_benchmark::DIAGNOSTIC_REQUIRED_BYTES)
                    {
                        Some(TargetCheck::InsufficientSpace.text(ru))
                    } else {
                        None
                    };
                    DiskEntryVm {
                        drive_letter: letter,
                        model: if c.disk.model.trim().is_empty() {
                            format!("PhysicalDrive{}", c.disk.index)
                        } else {
                            c.disk.model.trim().to_string()
                        },
                        volume_label: storage_topology::volume_label_text(c),
                        capacity: storage_topology::capacity_text(&c.disk),
                        interface: storage_topology::interface_text(&c.disk),
                        serial: storage_topology::serial_text(&c.disk).map(|serial| {
                            let len = serial.chars().count();
                            let suffix = serial
                                .chars()
                                .skip(len.saturating_sub(4))
                                .collect::<String>();
                            if len > 4 {
                                format!("••••{suffix}")
                            } else {
                                "••••".into()
                            }
                        }),
                        free_bytes,
                        block_reason,
                        is_system: c.is_system,
                        has_target: block_reason.is_none(),
                    }
                })
                .collect(),
            ssd_selected: self.ssd_selected,
            drivers,
            result,
            start,
            journal,
            journal_follow_tail: true,
            status_left,
            status_right: vec![
                self.os_label.clone(),
                self.computer_name.clone(),
                format!("{}   {}", now.date_dmy(), now.hm()),
            ],
            time,
            animate: true,
            lang: self.language,
            page: self.page,
            shell_hint: self.shell_hint(),
            crash: self.crash_vm(),
            sensors: self.sensors_vm(),
            gpo: self.gpo_vm(),
            system_state: self.system_state_vm(),
            smart: self.smart_rows(),
            drives: self.drive_optimizer.panel(self.language == Language::Ru),
            passport: self.passport_rows(),
        }
    }

    fn open_admin_shell(&mut self) {
        if self.terminal.is_none() {
            self.open_shell_mode(false);
        }
    }
    fn open_shell_mode(&mut self, install_requested: bool) {
        if cfg!(test) || self.shell_rx.is_some() || !crate::access::session() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let repaint = self.repaint.clone();
        self.shell_rx = Some(rx);
        let mode = self.shell_mode;
        let placement = crate::shell_ps::capture_placement();
        let (notify, status) = std::sync::mpsc::channel();
        self.shell_update = Some(status);
        self.shell_status.clear();
        let cancel =
            std::env::temp_dir().join(format!("{}.pwsh-stop", crate::repair::operation_id()));
        self.shell_cancel = (mode == 2 && install_requested).then(|| cancel.clone());
        std::thread::spawn(move || {
            let choice = if mode == 2 && install_requested {
                crate::shell_ps::update_stable(notify, &cancel)
            } else {
                crate::shell_ps::discover().and_then(|catalog| {
                    crate::shell_ps::resolve_mode(&catalog, mode)
                        .map(|s| s.path.clone())
                        .ok_or(crate::shell_ps::LaunchError::Missing)
                })
            };
            let _ = tx.send(choice.and_then(|path| {
                if crate::repair::elevated() {
                    Ok(Some(path))
                } else {
                    crate::shell_ps::launch(Some(&path), placement).map(|()| None)
                }
            }));
            if let Some(ctx) = repaint {
                ctx.request_repaint();
            }
        });
    }

    fn shell_hint(&self) -> Option<String> {
        let ru = self.language == Language::Ru;
        match self.shell_catalog.as_ref()? {
            Ok(catalog) => Some(
                crate::shell_ps::resolve_mode(catalog, self.shell_mode)
                    .map(|entry| format!("{}\n{}", entry.label, entry.path.display()))
                    .unwrap_or_else(|| {
                        crate::shell_ps::LaunchError::SelectionUnavailable.message(ru)
                    }),
            ),
            Err(error) => Some(error.message(ru)),
        }
    }

    fn request_shell_catalog(&mut self) {
        if cfg!(test) || self.shell_catalog_rx.is_some() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let repaint = self.repaint.clone();
        self.shell_catalog_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(crate::shell_ps::discover());
            if let Some(ctx) = repaint {
                ctx.request_repaint();
            }
        });
    }

    fn shell_options(&mut self, ctx: &egui::Context) {
        if !self.shell_options_open {
            return;
        }
        use crate::ui::satin as s;
        let ru = self.language == Language::Ru;
        let tr = |a, b| if ru { a } else { b };
        let mut set = None;
        let modal = egui::Modal::new(egui::Id::new("shell_version_options"))
            .frame(
                egui::Frame::new()
                    .fill(s::ROOT)
                    .stroke(egui::Stroke::new(1.5, s::INFO))
                    .corner_radius(14)
                    .inner_margin(16),
            )
            .backdrop_color(egui::Color32::from_black_alpha(155))
            .show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 56.).clamp(244., 610.));
                ui.heading(
                    egui::RichText::new(tr(
                        "PowerShell от администратора",
                        "Administrator PowerShell",
                    ))
                    .color(s::CYAN),
                );
                ui.add_space(8.);
                let options=[tr("Авто","Auto"),tr("5.1 встроенная","Built-in 5.1"),tr("Последняя","Latest")];
                let busy=self.shell_rx.is_some();
                ui.add_enabled_ui(!busy,|ui|{
                    let w=(ui.available_width()-2.*ui.spacing().item_spacing.x)/3.;
                    ui.horizontal_wrapped(|ui|{
                        for (i,caption) in options.iter().enumerate(){
                            let on=i==self.shell_mode as usize;
                            let t=ctx.animate_bool(ui.id().with(("shell",i)),on);
                            let fill=egui::Color32::from_rgb((18.+78.*t) as u8,(48.+9.*t) as u8,(73.+89.*t) as u8);
                            let r=ui.add_sized([w.max(98.),36.],egui::Button::new(egui::RichText::new(*caption).color(egui::Color32::WHITE)).fill(fill).stroke(egui::Stroke::new(1.,if on{s::CYAN}else{s::MUTED})));
                            if r.has_focus(){
                                let next=if ui.input(|i|i.key_pressed(egui::Key::ArrowRight)){Some((i+1)%3)}else if ui.input(|i|i.key_pressed(egui::Key::ArrowLeft)){Some((i+2)%3)}else{None};
                                if let Some(j)=next{ui.data_mut(|d|d.insert_temp(egui::Id::new("ps-next"),j));}
                            }
                            if ui.data(|d|d.get_temp::<usize>(egui::Id::new("ps-next")))==Some(i){r.request_focus();ui.data_mut(|d|d.remove::<usize>(egui::Id::new("ps-next")));}
                            if r.clicked(){set=Some(i as u8);}
                        }
                    });
                });
                if let Some(hint)=self.shell_hint(){ui.label(hint);}else{ui.label(tr("Проверяются установки…","Checking installations…"));}
                ui.small(tr("«Последняя» проверит и при необходимости установит стабильную версию Microsoft PowerShell.","Latest checks and installs the stable Microsoft release if needed."));
                if busy {
                    if let Some(v)=self.shell_status.strip_prefix("DOWNLOAD ").and_then(|v|v.trim_end_matches('%').parse::<u8>().ok()){
                        ui.add(egui::ProgressBar::new((v.min(100) as f32)/100.).show_percentage());
                    }
                    if let Some(stop)=self.shell_cancel.as_ref() && (self.shell_status=="CHECK" || self.shell_status.starts_with("DOWNLOAD ") || self.shell_status=="VERIFY") && ui.button(tr("Отменить","Cancel")).clicked(){
                        if let Err(error)=std::fs::write(stop,b"cancel"){self.shell_status=error.to_string();}else{self.shell_status=tr("Остановка…","Stopping…").to_owned();}
                    }
                    ui.spinner();ui.label(match self.shell_status.as_str(){"CHECK"=>tr("Проверка стабильного выпуска…","Checking stable release…"),"WINGET"=>tr("Установка через WinGet…","Installing via WinGet…"),"INSTALL"=>tr("Установка MSI…","Installing MSI…"),"VERIFY"=>tr("Проверка издателя и SHA256…","Verifying publisher and SHA256…"),_=>self.shell_status.as_str()});ctx.request_repaint_after(Duration::from_millis(200));}
            });
        let chosen = set.is_some_and(|m| m != 2);
        if let Some(mode) = set {
            self.shell_mode = mode;
            if !cfg!(test) {
                let _ = std::fs::write(
                    self.language_pref_dir.join("shell-mode.txt"),
                    ["auto", "builtin", "latest"][mode as usize],
                );
            }
            self.open_shell_mode(mode == 2);
        }
        if modal.should_close() || chosen {
            self.shell_options_open = false;
            ctx.memory_mut(|memory| memory.request_focus(egui::Id::new("shell_version_button")));
        }
    }

    fn poll_admin_shell(&mut self) {
        let mut fallback_notice = None;
        if let Some(rx) = &self.shell_update {
            for state in rx.try_iter() {
                if let Some(pair) = state.strip_prefix("MSI_FALLBACK ") {
                    let ru = self.language == Language::Ru;
                    fallback_notice = Some(if ru {
                        format!("PowerShell · MSI / последний выпуск: {pair}")
                    } else {
                        format!("PowerShell · MSI / latest release: {pair}")
                    });
                }
                self.shell_status = state;
            }
        }
        if let Some(note) = fallback_notice {
            self.push_notice(note);
        }
        if self.shell_catalog_rx.is_none() && self.shell_catalog.is_none() {
            self.request_shell_catalog();
        }
        if let Some(rx) = &self.shell_catalog_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.shell_catalog = Some(result);
                    self.shell_catalog_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.shell_catalog = Some(Err(crate::shell_ps::LaunchError::Missing));
                    self.shell_catalog_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &self.shell_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.shell_rx = None;
                    self.shell_update = None;
                    self.shell_cancel = None;
                    if let Ok(Some(path)) = &result
                        && let Some(ctx) = self.repaint.clone()
                        && crate::access::session()
                    {
                        match terminal::Terminal::open(path.clone(), ctx) {
                            Ok(t) => self.terminal = Some(t),
                            Err(e) => self.push_notice(e),
                        }
                    }
                    if result.is_ok() {
                        self.shell_options_open = false;
                        self.request_shell_catalog();
                    }
                    if let Err(error) = result {
                        self.push_notice(error.message(self.language == Language::Ru));
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => self.shell_rx = None,
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
    }

    fn cleanup_mutating(&self) -> bool {
        self.maintenance.mutating() || self.smart_clean.mutating()
    }

    fn maintenance_page(&mut self, ui: &mut egui::Ui, full: Rect) {
        let root = self.language_pref_dir.clone();
        self.maintenance
            .launch(root.clone(), self.reports_root.clone(), ui.ctx());
        let conflicts = self.is_running()
            || self.report_busy()
            || self.repair_busy()
            || self.repair_center.rx.is_some()
            || self.repair_center.plan.is_some()
            || self.reliability_ui.rx.is_some()
            || self.crash_rx.is_some()
            || self.dump_manager.busy()
            || self.benchmark_is_running();
        let has_incidents = self
            .crash
            .inventory
            .as_ref()
            .and_then(|v| v.as_ref().ok())
            .is_some_and(|v| !v.bugchecks.is_empty() || !v.incidents.is_empty());
        let rect = Rect::from_min_max(
            full.min + vec2(12., ui::satin::HEADER_HEIGHT + 14.),
            full.max - vec2(12., 8.),
        );
        let native = self.maintenance.view(
            ui,
            rect,
            self.language == Language::Ru,
            &root,
            conflicts,
            has_incidents,
        );
        if let Some(operation) = native
            && !conflicts
        {
            self.page = Page::Repair;
            if operation.mutating() {
                self.stage_center_plan(operation);
            } else {
                self.start_repair_center(operation);
            }
        }
        if let Some(entry) = self.maintenance.take_hosts_journal() {
            push_journal(&mut self.journal, entry);
        }
        if let Some(files) = self.maintenance.take_evidence()
            && !files.is_empty()
        {
            self.begin_operation(false);
            self.claim_package("maintenance");
            self.contribute_evidence("maintenance", "Обслуживание", files);
        }
    }

    fn apply(&mut self, action: Action) {
        if (self.drive_optimizer.running() || self.drive_optimizer.observing())
            && matches!(
                action,
                Action::Start
                    | Action::Reset
                    | Action::BenchmarkStart
                    | Action::RequestRepair(_)
                    | Action::RequestWindowsRepair
            )
        {
            return;
        }
        if self.cleanup_mutating()
            && matches!(
                action,
                Action::Start
                    | Action::Reset
                    | Action::AnalyzeDumps
                    | Action::ManageDumps
                    | Action::RequestRepair(_)
                    | Action::RequestWindowsRepair
                    | Action::BenchmarkStart
            )
        {
            return;
        }
        if self.repair_center.rx.is_some()
            && !matches!(
                action,
                Action::SetPage(_)
                    | Action::SetLanguage(_)
                    | Action::About
                    | Action::OpenJournal
                    | Action::OpenReport
                    | Action::OpenFolder
                    | Action::ShowRawPasses
                    | Action::ShowDrivers
                    | Action::ShowExpcDetails
                    | Action::ShowCrashDetails
                    | Action::ShowSensorDetails
                    | Action::ShowGpoDetails
                    | Action::ShowStageDetails(_)
                    | Action::CopyClientInfo
                    | Action::ShowCryptoDetails
            )
        {
            return;
        }

        if (self.repair_busy()
            || self.repair_center.rx.is_some()
            || self.reliability_ui.rx.is_some())
            && matches!(
                action,
                Action::Start
                    | Action::Reset
                    | Action::BenchmarkStart
                    | Action::CheckDrivers
                    | Action::CryptoRehashRequest
                    | Action::CryptoRehashConfirmed
            )
        {
            return;
        }
        match action {
            Action::About => self.about.open = true,
            Action::OpenSettings => self.header_settings = true,
            Action::OpenAccess => self.about.open_access(),
            Action::OpenPowerShell => self.open_admin_shell(),
            Action::OpenPowerShellOptions => {
                if crate::access::session() {
                    self.shell_options_open = true;
                    self.request_shell_catalog();
                }
            }
            Action::ShowRamDetails => self.ram_details_open = true,
            Action::OpenDriveOptimizer => {
                self.drive_optimizer.open(&self.language_pref_dir);
            }
            Action::OpenDrive(index) => self
                .drive_optimizer
                .open_device(&self.language_pref_dir, index),
            Action::RefreshDrives => {
                self.drive_optimizer
                    .ensure_inventory(&self.language_pref_dir);
                self.drive_optimizer.refresh(true);
            }
            Action::ManageDumps => self.dump_manager.open = true,
            Action::OpenCrashIncident(id) => self.dump_manager.open_incident(&id),
            Action::RefreshCrashOverview => {
                if !cfg!(test)
                    && !matches!(
                        self.crash.install,
                        InstallState::Running { .. } | InstallState::Verifying
                    )
                    && let Some(ctx) = self.repaint.as_ref()
                {
                    self.dump_manager.scan_overview(ctx, None, true);
                }
            }
            Action::RequestRepair(index) => self.request_repair(index),
            Action::RequestWindowsRepair => self.request_windows_repair(),
            Action::Start => self.start_diagnostics(),
            Action::Reset => self.reset_run_view(),
            Action::RetryExport => {
                if !self.report_busy() {
                    if matches!(self.state, RunState::Failed { .. }) {
                        report_package::lock(&self.package).set_execution_override(Some(
                            if matches!(
                                self.state,
                                RunState::Failed {
                                    stage: Stage::Packaging,
                                    ..
                                }
                            ) {
                                "COMPLETED"
                            } else {
                                "ERROR"
                            },
                        ));
                    }
                    let result = report_package::lock(&self.package).retry_export();
                    if result.is_ok()
                        && matches!(
                            self.state,
                            RunState::Failed {
                                stage: Stage::Packaging,
                                ..
                            }
                        )
                    {
                        let zip = report_package::lock(&self.package).final_zip();
                        if let Some(zip_path) = zip {
                            self.state = RunState::Done { zip_path };
                        }
                    }
                    push_journal(
                        &mut self.journal,
                        match result {
                            Ok(_) => {
                                "ZIP проверен и сохранён. Диагностика повторно не запускалась."
                                    .into()
                            }
                            Err(e) => format!("[ERROR] Повторный экспорт: {e}"),
                        },
                    );
                }
            }
            Action::CheckBios => self.start_bios_check(),
            Action::OpenBiosSupport => self.open_bios_support(),
            Action::ExportAi => self.request_ai_export(false),
            Action::SelectAiArchive => self.request_ai_export(true),
            Action::OpenAiAnalysis => self.open_ai_analysis(),
            Action::CreatePoster(light) => {
                self.client_report.light = light;
                self.request_poster();
            }
            Action::OpenCpuBenchmark => {
                self.client_report.benchmark.open();
                self.client_report.benchmark_open = true;
            }
            Action::CopyPassportRow(index) => {
                if let Some(row) = self.build_vm(0., 0.).passport.get(index) {
                    self.clipboard_out = Some(row.value.clone());
                }
            }
            Action::OpenReport
                if self
                    .package
                    .try_lock()
                    .is_ok_and(|p| p.markdown_path().is_some()) =>
            {
                self.apply(Action::OpenMarkdown);
            }
            Action::OpenReport => self.open_final_report(&engine::open_report),
            Action::ExportReportZip => self.export_current_zip(),
            Action::ShareCounts => self.share_diagnostic_counts(),
            Action::SnapshotMarkdown => self.request_markdown_snapshot(None),
            Action::OpenFolder => {
                let md = self
                    .package
                    .try_lock()
                    .ok()
                    .and_then(|package| package.markdown_path().map(Path::to_path_buf));
                if let Some(md) = md {
                    if let Err(error) = engine::open_containing_folder(&md) {
                        self.push_notice(error);
                    }
                } else {
                    self.open_final_report_folder(&engine::open_report_folder);
                }
            }
            Action::OpenMarkdown | Action::SaveMarkdown => {
                let md = self
                    .package
                    .try_lock()
                    .ok()
                    .and_then(|package| package.markdown_path().map(Path::to_path_buf));
                if let Some(md) = md {
                    if matches!(action, Action::OpenMarkdown) {
                        if std::fs::metadata(&md).is_ok_and(|meta| meta.len() > 4 * 1024 * 1024)
                            && !cfg!(test)
                        {
                            if let Err(error) = engine::open_report(&md) {
                                self.push_notice(error);
                            }
                            return;
                        }
                        match Self::read_markdown_view(&md) {
                            Ok(text) => self.markdown_view = Some((md, text)),
                            Err(error) => self.push_notice(error.to_string()),
                        }
                    } else {
                        let title = if self.language == Language::Ru {
                            "Сохранить копию Markdown"
                        } else {
                            "Save a Markdown copy"
                        };
                        let name = md
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("WinDiag.AI.md");
                        if let crate::win_dialog::SavePick::Path(target) =
                            crate::win_dialog::save_as(&self.reports_root, name, title)
                        {
                            self.request_markdown_snapshot(Some(target));
                        }
                    }
                }
            }
            Action::BenchmarkStart => self.start_benchmark(),
            Action::BenchmarkCancel => {
                if let BenchmarkUiState::Running { cancel, .. } = &self.benchmark_state {
                    cancel.store(true, Ordering::Relaxed);
                } else if let BenchmarkUiState::RetestWaiting { identity, .. } =
                    &self.benchmark_state
                {
                    // Stop during the idle: no retest, first result kept.
                    let id = identity.clone();
                    self.end_retest(&id, storage_health::RetestOutcome::Cancelled);
                }
            }
            Action::Stop => self.request_stop(),
            // RC6: an explicit operator click authorizes ReHash. Never automatic.
            Action::CryptoRehashRequest => {
                if self.crypto_rehash_allowed() {
                    self.crypto_rehash_confirm = false;
                    self.start_crypto_rehash();
                }
            }
            Action::CryptoRehashConfirmed => {
                self.crypto_rehash_confirm = false;
                if self.crypto_rehash_allowed() {
                    self.start_crypto_rehash();
                }
            }
            Action::CryptoRehashCancelled => self.crypto_rehash_confirm = false,
            Action::CryptoRecheck => {
                if self.crypto_rx.is_none() {
                    self.start_crypto_check();
                }
            }
            Action::ShowCryptoDetails => self.crypto_details_open = true,
            Action::CheckDrivers => self.request_driver_audit(),
            Action::SelectSsdDisk(index) => self.select_ssd_disk(index),
            Action::SetLanguage(lang) => {
                if self.language != lang {
                    self.language = lang;
                    // Best-effort: a read-only portable medium must never
                    // block the switch itself, which is why `save` never
                    // returns an error to propagate.
                    i18n::save(&self.language_pref_dir, lang);
                }
            }
            Action::ViewHardware => self.start_hardware_view(),
            // Clear empties the dashboard card only. It never touches the
            // session journal's files or any report/evidence on disk.
            Action::ClearLog => self.journal.clear_view(),
            Action::OpenJournal => self.journal_viewer_open = true,
            Action::ShowRawPasses => self.raw_passes_open = true,
            Action::ShowDrivers => self.drivers_open = true,
            Action::ShowExpcDetails => self.expc_details_open = true,
            // v0.4.4: page switch only changes what is drawn; every module
            // state (selected disk, benchmark, audit, crash) is untouched.
            Action::SetPage(page) => {
                if page == Page::Hardware && self.page != page && self.reference.is_none() {
                    self.connect_powerlab_aida(false);
                }
                self.page = page;
            }
            Action::AnalyzeDumps => self.start_crash_analysis(),
            Action::ShowCrashDetails => self.dump_manager.open = true,
            Action::ShowAnalyzerLog => self.dump_manager.open_center_analyzer(),
            // v1.0: the hidden install is observed to its end and re-detects
            // the analyzer itself (no blind periodic re-scans).
            Action::CheckAnalyzer => {
                if let Some(ctx) = self.repaint.as_ref() {
                    self.dump_manager.check_analyzer(ctx, None)
                }
            }
            Action::UpdateAnalyzer => {
                self.start_analyzer_installer(crate::dump_manager::delivery::Op::Update);
                self.dump_manager.open_center_analyzer();
            }
            Action::InstallAnalyzer => {
                self.install_analyzer();
                self.dump_manager.open_center_analyzer();
            }
            Action::RestoreAnalyzer => {
                self.restore_analyzer();
                self.dump_manager.open_center_analyzer();
            }
            // v1.0: an explicit module run (its own session when Client /
            // Computer changed, see `begin_operation`).
            Action::InstallPawnIo => self.request_pawnio_install(),
            Action::ShowPawnIoLog => self.hardware_support.log_open = true,
            Action::RefreshSensors => {
                self.begin_operation(false);
                self.request_collector("sensors");
                self.request_sensor_evidence(if self.powerlab.running() {
                    self.powerlab.generation()
                } else {
                    self.powerlab.next_generation()
                });
                if self.reference.is_none() {
                    self.powerlab.sample_immediately();
                }
            }
            Action::OpenPowerLab => {
                self.powerlab.passport_batteries = self
                    .passport2_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .map(|v| crate::battery_snapshot::summaries(&v, self.language == Language::Ru))
                    .unwrap_or_default();
                self.powerlab.open_window();
                self.connect_powerlab_aida(true);
            }
            Action::ConnectAida => {
                self.connect_powerlab_aida(true);
                if self.reference.is_none() {
                    self.powerlab.begin_aida_refresh();
                }
            }
            Action::ChooseAidaExecutable => self.choose_aida_executable(),
            Action::ShowSensorDetails => self.sensors_details_open = true,
            Action::RunGpoCheck => {
                self.begin_operation(false);
                self.start_gpo_check();
            }
            Action::ShowGpoDetails => self.gpo_details_open = true,
            Action::CopyClientInfo => {
                self.clipboard_out = Some(passport::client_clipboard_text(
                    &self.client_name,
                    &self.computer_name,
                    self.language == Language::Ru,
                ));
            }
            Action::ShowStageDetails(i) => {
                if self.repair_busy()
                    && self
                        .repair_ui
                        .progress
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .check
                        .is_some_and(|c| c.step_index() == i)
                {
                    self.repair_ui.detail = true;
                    return;
                }
                if self.live_check.index == Some(i)
                    && self.expc_tracker.status[i] == SubStageStatus::Running
                {
                    self.live_check.show_output();
                    self.live_check.minimized = false;
                    return;
                }
                if self.stage_details != Some(i) {
                    self.stage_export_status = None;
                }
                self.stage_details = Some(i);
            }
        }
    }

    /// Final verified report of the completed session (never a temporary
    /// or packaging path; no fallback).
    fn final_report(&self) -> Result<PathBuf, String> {
        match &self.state {
            RunState::Done { zip_path } => {
                if report_package::lock(&self.package).pending_publication(zip_path) {
                    return Err(i18n::t(self.language).report_not_ready_error.to_string());
                }
                engine::verify_final_report(zip_path, &self.reports_root)
            }
            _ => match report_package::lock(&self.package).final_zip() {
                Some(zip) => engine::verify_final_report(&zip, &self.reports_root),
                None => Err(i18n::t(self.language).report_not_ready_error.to_string()),
            },
        }
    }

    fn open_final_report(&mut self, opener: &dyn Fn(&Path) -> Result<(), String>) {
        // The attention pulse stops after the first attempt; the button stays.
        self.report_opened = true;
        match self.final_report() {
            Ok(path) => {
                if let Err(err) = opener(&path) {
                    push_journal(&mut self.journal, format!("[ERROR] {err}"));
                }
            }
            Err(err) => push_journal(&mut self.journal, format!("[ERROR] {err}")),
        }
    }

    /// v1.0 "Открыть папку отчёта" of a Details window (same final-report
    /// rules as the dashboard button; no Explorer launch under tests).
    fn open_report_folder_from_details(&mut self) {
        if cfg!(test) {
            self.open_final_report_folder(&|_| Ok(()));
        } else {
            self.open_final_report_folder(&engine::open_report_folder);
        }
    }

    fn open_final_report_folder(&mut self, opener: &dyn Fn(&Path) -> Result<(), String>) {
        match self.final_report() {
            Ok(path) => {
                if let Err(err) = opener(&path) {
                    push_journal(&mut self.journal, format!("[ERROR] {err}"));
                }
            }
            Err(err) => push_journal(&mut self.journal, format!("[ERROR] {err}")),
        }
    }

    /// Normal mode: scale the reference canvas uniformly to the window
    /// (hierarchy and proportions preserved; below the minimum scale the
    /// canvas scrolls instead of shrinking further).
    pub(crate) fn preserve_restored_window_position(&mut self) {
        self.window_position_attempts = 3;
    }

    fn fit_scale(&mut self, ctx: &egui::Context) {
        if self.window_fitted && self.window_position_attempts < 3 {
            self.window_position_attempts += 1;
            if crate::window_placement::place_own_active_window() {
                self.window_position_attempts = 3;
            }
        }
        let native = ctx.native_pixels_per_point().unwrap_or(1.0);
        if !self.window_fitted {
            self.window_fitted = true;
            if let Some(monitor) = ctx.input(|i| i.viewport().monitor_size) {
                let design = vec2(CANVAS_W, CANVAS_H) / native;
                let k = (0.94 * monitor.x / design.x)
                    .min(0.88 * monitor.y / design.y)
                    .min(1.0);
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(design * k));
            }
        }
        let physical = ctx.content_rect().size() * ctx.pixels_per_point();
        let target_ppp =
            ui::fit_pixels_per_point(physical.x, physical.y).max(ui::MIN_PIXELS_PER_POINT);
        let zoom = if matches!(self.page, Page::Repair | Page::Maintenance) {
            1.
        } else {
            target_ppp / native
        };
        if (ctx.zoom_factor() - zoom).abs() > 0.002 {
            ctx.set_zoom_factor(zoom);
            ctx.request_repaint();
        }
    }

    /// Full Driver Audit: every audited driver with status, reasons and the
    /// concrete evidence (the same data as the report).
    fn drivers_window(&mut self, ctx: &egui::Context) {
        if !self.drivers_open {
            return;
        }
        let mut open = self.drivers_open;
        let mut driver_ui = std::mem::take(&mut self.driver_ui);
        let ru = self.language == Language::Ru;
        let mut cancel_local = false;
        let mut rerun = false;
        let mut close_drivers = false;
        let mut export: Option<ExportAction> = None;
        let d = i18n::t(self.language);
        let export_status = self.driver_export_status.as_ref().map(|s| s.text(d));
        let view = self.audit_view();
        // v1.1: the check history (this UI only) and the last-check line.
        let history = self.driver_history.clone();
        let confirm_clear = self.driver_history_clear_confirm;
        let has_report = view.is_some();
        let last_check = self.driver_checked.as_ref().map(|s| {
            d.driver_last_check_fmt
                .replace("{origin}", s.origin.text(d))
                .replace("{time}", &s.at)
        });
        let recheck_failed = history
            .last()
            .is_some_and(|e| e.outcome.starts_with(d.driver_status_error))
            && matches!(self.driver_audit, DriverAuditState::Done(_));
        let mut history_act: Option<v11::HistoryAct> = None;
        detail_window(
            ctx,
            "wsd_driver_details",
            d.driver_details_title,
            [980.0, 760.0],
            &mut open,
            |ui| {
                if let Some(line) = &last_check {
                    ui.label(RichText::new(line).color(c::TEXT_MUTED));
                }
                if recheck_failed {
                    ui.label(RichText::new(d.driver_recheck_failed).color(c::YELLOW_WARNING));
                }
                match &self.driver_audit {
                    DriverAuditState::Idle => {
                        ui.label(if self.is_running() {
                            "A5 ожидает очереди после основных этапов и оборудования"
                        } else {
                            d.driver_not_run
                        });
                        rerun |= ui.button(d.driver_popup_run).clicked();
                        history_act =
                            v11::driver_history_section(ui, d, &history, confirm_clear, has_report)
                                .or(history_act);
                    }
                    DriverAuditState::Running(_) => {
                        ui.label(d.driver_popup_running);
                        let stage = self
                            .driver_progress
                            .lock()
                            .map(|p| p.clone())
                            .unwrap_or_default();
                        if !stage.is_empty() {
                            ui.label(if ru {
                                crate::user_log::progress(&stage)
                            } else {
                                stage.clone()
                            });
                        }
                        let (rect, _) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), 8.0),
                            egui::Sense::hover(),
                        );
                        crate::ui::spectrum::paint(
                            ui,
                            rect,
                            driver_audit::progress_fraction(&stage),
                            c::BLUE_ACCENT,
                        );
                        ui.ctx()
                            .request_repaint_after(std::time::Duration::from_millis(120));
                        cancel_local |= details::secondary_button(
                            ui,
                            if ru { "Остановить" } else { "Stop" },
                            self.driver_cancel
                                .as_ref()
                                .is_some_and(|flag| !flag.load(Ordering::Relaxed)),
                        )
                        .clicked();
                        history_act =
                            v11::driver_history_section(ui, d, &history, confirm_clear, has_report)
                                .or(history_act);
                    }
                    DriverAuditState::Failed(msg) => {
                        ui.colored_label(c::RED_ERROR, msg);
                        rerun |= ui.button(d.driver_popup_retry).clicked();
                        history_act =
                            v11::driver_history_section(ui, d, &history, confirm_clear, has_report)
                                .or(history_act);
                    }
                    DriverAuditState::Done(base) => {
                        let report: &AuditReport = view.as_deref().unwrap_or(base);
                        if !report.analysis.devices.is_empty()
                            || !report.analysis.observations.coverage.is_empty()
                            || !report.analysis.findings.is_empty()
                        {
                            driver_v2_window::tabs(ui, &mut driver_ui.section, ru);
                            let max_height = (ui.available_height() - 82.0).max(110.0);
                            if driver_ui.section == driver_v2_window::Section::Devices {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(ui.available_width(), max_height),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        if driver_ui.card_open() {
                                            egui::ScrollArea::vertical()
                                                .id_salt("wsd_a5_device_card")
                                                .auto_shrink([false, false])
                                                .max_height(max_height)
                                                .show(ui, |ui| {
                                                    driver_v2_window::content(
                                                        ui,
                                                        &mut driver_ui,
                                                        report,
                                                        ru,
                                                    )
                                                });
                                        } else {
                                            driver_v2_window::content(
                                                ui,
                                                &mut driver_ui,
                                                report,
                                                ru,
                                            );
                                        }
                                    },
                                );
                            } else {
                                egui::ScrollArea::vertical()
                                    .id_salt("wsd_a5_sections")
                                    .auto_shrink([false, false])
                                    .max_height(max_height)
                                    .show(ui, |ui| {
                                        driver_v2_window::content(ui, &mut driver_ui, report, ru);
                                        if driver_ui.section == driver_v2_window::Section::Journal {
                                            history_act = v11::driver_history_section(
                                                ui,
                                                d,
                                                &history,
                                                confirm_clear,
                                                has_report,
                                            )
                                            .or(history_act);
                                        }
                                    });
                            }
                            ui.separator();
                            ui.horizontal_wrapped(|ui| {
                                if details::secondary_button(
                                    ui,
                                    if ru { "Журнал" } else { "Journal" },
                                    true,
                                )
                                .clicked()
                                {
                                    driver_ui.section = driver_v2_window::Section::Journal;
                                }
                                rerun |= details::secondary_button(
                                    ui,
                                    d.driver_popup_retry,
                                    !self.is_running() && self.driver_draining.is_none(),
                                )
                                .clicked();
                                if details::primary_button(
                                    ui,
                                    if ru { "Сохранить" } else { "Save" },
                                    true,
                                )
                                .clicked()
                                {
                                    history_act = Some(v11::HistoryAct::SaveReport);
                                }
                                close_drivers |=
                                    details::secondary_button(ui, d.pp_close, true).clicked();
                            });
                            if let Some((text, color)) = &export_status {
                                ui.colored_label(*color, text);
                            }
                            return;
                        }
                        // v0.4.1 summary header: application UI, not a log line
                        // (no date/time); the rule text lives in the Info tip.
                        let (header_rerun, header_export) =
                            driver_summary_header(ui, d, report, export_status.as_ref());
                        rerun |= header_rerun;
                        export = header_export.or(export);
                        ui.add_space(4.0);
                        ui.separator();
                        egui::ScrollArea::vertical()
                            .id_salt("wsd_driver_details_scroll")
                            .auto_shrink([false, false])
                            .max_height((ui.available_height() - 50.0).max(120.0))
                            .show(ui, |ui| {
                                for (n, it) in report
                                    .items
                                    .iter()
                                    .filter(|it| !driver_audit::generic_absent(it))
                                    .enumerate()
                                {
                                    let col = if it.status_code() != it.status.code() {
                                        c::TEXT_MUTED
                                    } else {
                                        match it.status {
                                            Severity::Problem => c::RED_ERROR,
                                            Severity::Warning => c::YELLOW_WARNING,
                                            Severity::Ok => c::GREEN_SUCCESS,
                                            Severity::Incomplete => c::YELLOW_WARNING,
                                        }
                                    };
                                    egui::CollapsingHeader::new(
                                        egui::RichText::new(format!(
                                            "[{}]  {}  —  {}",
                                            if it.status_code() != it.status.code() {
                                                it.status_code()
                                            } else {
                                                driver_status_label(d, it.status)
                                            },
                                            localized_driver_label(d, &it.label),
                                            if !driver_audit::is_numeric_driver_version(&it.version)
                                            {
                                                d.driver_na
                                            } else {
                                                &it.version
                                            }
                                        ))
                                        .color(col),
                                    )
                                    .id_salt(("drv", n))
                                    .default_open(it.status != Severity::Ok)
                                    .show(ui, |ui| {
                                        ui.label(
                                            d.driver_popup_device_fmt
                                                .replace("{device}", &it.device),
                                        );
                                        ui.label(
                                            d.driver_popup_provider_fmt
                                                .replace(
                                                    "{provider}",
                                                    if it.provider.is_empty() {
                                                        d.driver_na
                                                    } else {
                                                        &it.provider
                                                    },
                                                )
                                                .replace(
                                                    "{date}",
                                                    if it.date.is_empty() {
                                                        d.driver_na
                                                    } else {
                                                        &it.date
                                                    },
                                                )
                                                .replace(
                                                    "{inf}",
                                                    if it.inf.is_empty() {
                                                        d.driver_na
                                                    } else {
                                                        &it.inf
                                                    },
                                                )
                                                .replace(
                                                    "{service}",
                                                    if it.service.is_empty() {
                                                        d.driver_na
                                                    } else {
                                                        &it.service
                                                    },
                                                ),
                                        );
                                        if !it.pnp_id.is_empty() {
                                            ui.label(
                                                egui::RichText::new(&it.pnp_id)
                                                    .color(c::TEXT_MUTED),
                                            );
                                        }
                                        for e in &it.evidence {
                                            ui.label(format!(
                                                "• {} [{}{}]{}{}",
                                                e.reason,
                                                e.source,
                                                e.event_id
                                                    .map(|i| d
                                                        .driver_popup_event_fmt
                                                        .replace("{event_id}", &i.to_string()))
                                                    .unwrap_or_default(),
                                                if e.count > 1 {
                                                    format!(" ×{}", e.count)
                                                } else {
                                                    String::new()
                                                },
                                                if e.last_seen.is_empty() {
                                                    String::new()
                                                } else {
                                                    d.driver_popup_last_seen_fmt
                                                        .replace("{last_seen}", &e.last_seen)
                                                }
                                            ));
                                        }
                                    });
                                }
                                // Engineering detail only: inactive-by-design drivers
                                // (never counted, never on the card or in the TXT).
                                if !report.expected_inactive.is_empty() {
                                    ui.separator();
                                    for e in &report.expected_inactive {
                                        ui.label(
                                            egui::RichText::new(format!("[INFO] {}", e.reason))
                                                .color(c::TEXT_MUTED),
                                        );
                                    }
                                }
                                if !report.software_findings.is_empty() {
                                    ui.separator();
                                    ui.label(
                                        egui::RichText::new(d.driver_software_findings_title)
                                            .strong()
                                            .color(c::YELLOW_WARNING),
                                    );
                                    for e in &report.software_findings {
                                        ui.label(format!(
                                            "• {} [{}{}] ×{} · {} … {}",
                                            e.reason,
                                            e.source,
                                            e.event_id
                                                .map(|i| format!(" #{i}"))
                                                .unwrap_or_default(),
                                            e.count,
                                            e.first_seen.replace('T', " "),
                                            e.last_seen.replace('T', " ")
                                        ));
                                    }
                                }
                                if !report.unattributed.is_empty() {
                                    ui.separator();
                                    ui.label(
                                        egui::RichText::new(d.driver_popup_unattributed_note)
                                            .color(c::TEXT_MUTED),
                                    );
                                    for e in &report.unattributed {
                                        ui.label(format!(
                                            "• {} [{}] ×{}",
                                            e.reason, e.source, e.count
                                        ));
                                    }
                                }
                                if !report.errors.is_empty() {
                                    ui.separator();
                                    for e in &report.errors {
                                        ui.colored_label(
                                            c::YELLOW_WARNING,
                                            d.driver_popup_collection_error_fmt
                                                .replace("{error}", e),
                                        );
                                    }
                                }
                                ui.add_space(8.0);
                                history_act = v11::driver_history_section(
                                    ui,
                                    d,
                                    &history,
                                    confirm_clear,
                                    has_report,
                                )
                                .or(history_act);
                            });
                        // v1.0 standard action bar (this module's text only).
                        ui.separator();
                        match details_action_bar(ui, d, true, None) {
                            Some(DetailsAct::Copy) => export = Some(ExportAction::Copy),
                            Some(DetailsAct::Save) => export = Some(ExportAction::Save),
                            Some(DetailsAct::Close) => close_drivers = true,
                            _ => {}
                        }
                    }
                }
            },
        );
        if close_drivers {
            open = false;
        }
        self.drivers_open = open;
        self.driver_ui = driver_ui;
        if cancel_local && let Some(flag) = &self.driver_cancel {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(act) = history_act {
            self.apply_history_act(ctx, act);
        }
        if let Some(action) = export {
            self.driver_issues_export(ctx, action);
        }
        if rerun {
            self.request_driver_audit();
        }
    }

    /// Run / re-run of the Driver Audit («Проверка» on the card or in its
    /// Details window): a separate module run in its own correctly
    /// identified session (nothing else is started; never two at once).
    fn request_driver_audit(&mut self) {
        // v1.1: never two audits — not while one runs, and not during a
        // full diagnostic (its engine runs the session's own audit).
        if matches!(self.driver_audit, DriverAuditState::Running(_))
            || self.driver_draining.is_some()
            || self.is_running()
        {
            return;
        }
        self.driver_export_status = None;
        self.driver_ui.new_scan();
        self.driver_progress = Arc::new(Mutex::new(String::new()));
        self.begin_operation(false);
        self.claim_package("drivers");
        self.driver_origin = CheckOrigin::Manual;
        self.request_collector("driver_audit");
        // Unit tests never start the collector.
        #[cfg(not(test))]
        {
            let cancel = self.new_driver_cancel();
            let previous = std::mem::replace(
                &mut self.driver_audit,
                start_driver_audit(cancel, Arc::clone(&self.driver_progress)),
            );
            self.keep_previous_driver_result(previous);
        }
        #[cfg(test)]
        {
            let _ = start_driver_audit;
            self.driver_rerun_requests += 1;
        }
    }

    /// v1.1: the SessionId of the current session package (if bound).
    fn current_session_id(&self) -> Option<String> {
        self.session_identity().map(|s| s.session_id)
    }

    /// v1.1: the user pressed Stop and the engine has not ended yet.
    fn session_stopping(&self) -> bool {
        self.session_cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::SeqCst))
    }

    /// v1.1: a fresh cancel flag for the app-side Driver Audit run.
    fn new_driver_cancel(&mut self) -> Arc<AtomicBool> {
        let cancel = Arc::new(AtomicBool::new(false));
        self.driver_cancel = Some(Arc::clone(&cancel));
        cancel
    }

    /// v1.1: a full diagnostic starts: an app-side Driver Audit (preflight
    /// or manual) still running is cancelled — its process tree ends — so
    /// the engine's session audit is the only one. The last good result
    /// stays on the card until the session's audit replaces it.
    fn cancel_app_driver_audit(&mut self) {
        if !matches!(self.driver_audit, DriverAuditState::Running(_)) {
            return;
        }
        if let Some(cancel) = self.driver_cancel.take() {
            cancel.store(true, Ordering::SeqCst);
        }
        let restored = match self.driver_previous.take() {
            Some(previous) => DriverAuditState::Done(previous),
            None => DriverAuditState::Idle,
        };
        // The cancelled worker is drained until its process really ended;
        // no new app-side audit starts before that.
        if let DriverAuditState::Running(rx) = std::mem::replace(&mut self.driver_audit, restored) {
            self.driver_draining = Some(rx);
        }
        let d = i18n::t(self.language);
        push_journal(
            &mut self.journal,
            d.driver_cancelled_for_session.to_string(),
        );
    }

    /// v1.1: the result shown before a re-check stays available until the
    /// re-check SUCCEEDS (a failed re-check never replaces it).
    #[cfg_attr(test, allow(dead_code))]
    fn keep_previous_driver_result(&mut self, previous: DriverAuditState) {
        if let DriverAuditState::Done(report) = previous {
            self.driver_previous = Some(report);
        }
    }

    /// The canonical Driver Check issues text of the current audit.
    fn driver_issues_text(&self) -> Option<String> {
        let report = self.audit_view()?;
        let d = i18n::t(self.language);
        Some(details::driver_issues_text(&report, d, &|l| {
            localized_driver_label(d, l)
        }))
    }

    /// Copy issues / Save issues: one text, two destinations. Save goes to
    /// `Reports\Logs` (never a ZIP-only report folder); failures are shown
    /// and journaled, never fatal.
    fn driver_issues_export(&mut self, ctx: &egui::Context, action: ExportAction) {
        let Some(text) = self.driver_issues_text() else {
            return;
        };
        self.driver_export_status = Some(self.export_text(ctx, action, "DriverIssues", &text));
    }

    fn export_text(
        &mut self,
        ctx: &egui::Context,
        action: ExportAction,
        kind: &str,
        text: &str,
    ) -> ExportStatus {
        let d = i18n::t(self.language);
        match action {
            ExportAction::Copy => {
                ctx.copy_text(text.to_string());
                ExportStatus::Copied
            }
            ExportAction::Save => {
                let name = details::export_file_name(kind, sysinfo::local_time());
                let dir = journal_logs_dir(&self.reports_root);
                // v1.0: standard Windows Save As dialog; only THIS module's
                // text is written. Without a dialog (tests, no comdlg32) the
                // file goes to the session logs folder as before.
                let picked = crate::win_dialog::save_as(&dir, &name, d.details_save_as);
                let saved = match picked {
                    crate::win_dialog::SavePick::Cancelled => return ExportStatus::Cancelled,
                    crate::win_dialog::SavePick::Path(path) => {
                        crate::win_dialog::write_text(&path, text)
                    }
                    crate::win_dialog::SavePick::Unavailable => {
                        save_journal_text(&dir, &name, text)
                    }
                };
                match saved {
                    Ok(path) => {
                        let line = format!("{}: {}", d.export_saved, path.display());
                        push_journal(&mut self.journal, line);
                        ExportStatus::Saved(path)
                    }
                    Err(err) => {
                        let line = format!("[ERROR] {}: {err}", d.export_save_failed);
                        push_journal(&mut self.journal, line);
                        ExportStatus::Failed(err)
                    }
                }
            }
        }
    }

    /// Per-step execution state for the EXPC details window.
    fn expc_step_progress(&self) -> Vec<details::StepProgress> {
        use details::StepProgress as P;
        self.expc_tracker
            .status
            .iter()
            .map(|s| match (&self.state, s) {
                (RunState::Idle, _) => P::Waiting,
                (RunState::Cancelled { .. }, SubStageStatus::Running) => P::Waiting,
                (_, SubStageStatus::Pending) => P::Waiting,
                (_, SubStageStatus::Running) => P::Running,
                (_, SubStageStatus::Done) => P::Done,
                (_, SubStageStatus::Skipped) => P::Skipped,
                (_, SubStageStatus::Error) => P::Failed,
            })
            .collect()
    }

    fn expc_stage_details(&self) -> Vec<details::StageDetail> {
        // EXPC evidence (its JSON/TXT) exists once the run left the EXPC
        // stage; before that, completed steps show "result pending".
        let evidence_ready = !self.expc_checks.is_empty()
            || !self.deep_check_results.is_empty()
            || !self.is_running();
        let effective: Vec<_> = DeepCheck::ALL
            .iter()
            .filter_map(|c| self.deep_check_at(c.step_index()).cloned())
            .collect();
        details::build_stage_details(
            &self.expc_step_progress(),
            evidence_ready,
            &self.diag_checks(),
            &effective,
        )
    }

    /// v0.4.5: evidence lines of ONE EXPC stage — its EXPC check records
    /// (key, status, detail) plus the stage's own read-only sources (07:
    /// unexpected shutdowns / BugCheck / dumps / incidents; 14: Driver
    /// Audit). Never another stage's data.
    fn stage_evidence_lines(&self, i: usize) -> Vec<String> {
        let mut out: Vec<String> = self
            .expc_checks
            .iter()
            .filter(|c| details::step_of_key(&c.key) == Some(i))
            .map(|c| {
                if c.detail.is_empty() {
                    format!("EXPC · {} · {}", c.key, c.status)
                } else {
                    format!("EXPC · {} · {} · {}", c.key, c.status, c.detail)
                }
            })
            .collect();
        if let Some(o) = self
            .deep_check_results
            .iter()
            .find(|o| DeepCheck::of_step_index(i) == Some(o.check))
        {
            out.push(format!(
                "{} · {} · {}",
                o.check.key(),
                o.effective_result().as_str(),
                o.detail
            ));
            // v1.0: CHKDSK execution vs finding are separate facts.
            if let Some(f) = o.finding_class() {
                out.push(format!("{} · finding_class={}", o.check.key(), f.code()));
            }
        }
        // v1.0 cross-module consistency note of this stage.
        let ok = self
            .expc_stage_details()
            .get(i)
            .is_some_and(|det| det.state == details::StageState::Ok);
        let sys_events = self
            .audit_view()
            .map(|r| significant_system_evidence(&r))
            .unwrap_or(0);
        let bugchecks = match &self.crash.inventory {
            Some(Ok(inv)) => inv.bugchecks.len(),
            _ => 0,
        };
        if let Some(note) = consistency_note(i, ok, sys_events, bugchecks, i18n::t(self.language)) {
            out.push(format!("Consistency · {note}"));
        }
        // v1.0 aggregated event evidence of THIS stage only (04 System,
        // 05 VSS / Volsnap, 03 kernel CI, 08 applications / user-mode CI /
        // SideBySide).
        out.extend(self.stage_event_lines(i));
        match i {
            6 => out.extend(self.crash_stage_evidence()),
            13 => {
                if let Some(r) = self.audit_view() {
                    let count = |s: Severity| r.count(s);
                    out.push(format!(
                        "Driver Audit · {} · PROBLEM {} · WARNING {} · OK {} · devices {} · window {}",
                        r.verdict_code(),
                        count(Severity::Problem),
                        count(Severity::Warning),
                        count(Severity::Ok),
                        r.devices_scanned,
                        r.window_text()
                    ));
                }
            }
            _ => {}
        }
        out
    }

    /// Session journal lines that belong to stage `i` (its EXPC title, its
    /// short name or its deep-check label), newest last, at most 12.
    fn stage_journal_lines(&self, i: usize) -> Vec<String> {
        let d = i18n::t(self.language);
        let mut needles: Vec<String> = vec![
            EXPC_STEP_LABELS[i].to_string(),
            d.stage_short[i].to_string(),
            format!("{:02}/14", i + 1),
        ];
        if let Some(k) = DeepCheck::of_step_index(i) {
            needles.push(format!("{} ", k.key()));
        }
        let lines: Vec<String> = self
            .journal
            .entries
            .iter()
            .filter(|e| {
                needles
                    .iter()
                    .any(|n| !n.trim().is_empty() && e.message.contains(n.as_str()))
            })
            .map(SessionJournal::line)
            .collect();
        let start = lines.len().saturating_sub(12);
        lines[start..].to_vec()
    }

    /// Plain-text export of one stage window (Copy / Save).
    fn stage_details_text(&self, i: usize) -> String {
        let d = i18n::t(self.language);
        let entries = self.expc_stage_details();
        let mut o = String::new();
        let title = d
            .stage_window_title_fmt
            .replace("{n}", &format!("{:02}", i + 1))
            .replace("{name}", d.stage_short[i]);
        o.push_str(&format!("WinDiag — {title}\r\n"));
        o.push_str(&format!(
            "{}: {}\r\n",
            d.stage_scope_label, d.stage_scope[i]
        ));
        if let Some(det) = entries.get(i) {
            o.push_str(&format!(
                "{}: {}\r\n",
                d.stage_status_label,
                d.expc_state_labels[det.state.index()]
            ));
            if let Some(t) = self.expc_tracker.durations[i] {
                o.push_str(&format!(
                    "{}: {} s\r\n",
                    d.stage_duration_label,
                    t.as_secs()
                ));
            }
            let ex = details::explain(det, d, &system_drive());
            if let Some(e) = &ex.explanation {
                o.push_str(&format!("{e}\r\n"));
            }
            for f in &det.findings {
                o.push_str(&format!("{}: {f}\r\n", d.expc_result_label));
            }
            if let Some(cmd) = &ex.suggested_command {
                o.push_str(&format!(
                    "{}: {cmd} ({})\r\n",
                    d.expc_suggested_action, d.expc_not_executed
                ));
            }
        }
        o.push_str(&format!("\r\n{}:\r\n", d.stage_evidence_label));
        let ev = self.stage_evidence_lines(i);
        if ev.is_empty() {
            o.push_str(&format!("  {}\r\n", d.stage_no_evidence));
        }
        for l in ev {
            o.push_str(&format!("  {l}\r\n"));
        }
        o.push_str(&format!("\r\n{}:\r\n", d.stage_journal_label));
        for l in self.stage_journal_lines(i) {
            o.push_str(&format!("  {l}\r\n"));
        }
        o
    }

    /// v0.4.5 Details of ONE EXPC stage (row button). Status, result,
    /// evidence and the stage's own journal lines; Copy / Save / Close.
    fn stage_details_window(&mut self, ctx: &egui::Context) {
        let Some(i) = self.stage_details.filter(|i| *i < 14) else {
            return;
        };
        let d = i18n::t(self.language);
        let entries = self.expc_stage_details();
        let Some(det) = entries.get(i).cloned() else {
            self.stage_details = None;
            return;
        };
        let evidence = self.stage_evidence_lines(i);
        let journal = self.stage_journal_lines(i);
        let duration = self.expc_tracker.durations[i].map(|t| {
            let s = t.as_secs();
            format!("{:02}:{:02}", s / 60, s % 60)
        });
        let drive = system_drive();
        let status = self.stage_export_status.as_ref().map(|s| s.text(d));
        let title = d
            .stage_window_title_fmt
            .replace("{n}", &format!("{:02}", i + 1))
            .replace("{name}", d.stage_short[i]);
        let mut open = true;
        let mut close = false;
        let mut action: Option<ExportAction> = None;
        let mut copy_command: Option<String> = None;
        let not_run = det.state == details::StageState::Waiting;
        let folder_ok = self.final_report().is_ok();
        let mut open_folder = false;
        let mut reliability = false;
        detail_window(
            ctx,
            "wsd_stage_details",
            &title,
            [940.0, 780.0],
            &mut open,
            |ui| {
                ui.label(
                    RichText::new(&title)
                        .strong()
                        .size(17.0)
                        .color(c::TEXT_TITLE),
                );
                ui.label(
                    RichText::new(format!("{}: {}", d.stage_scope_label, d.stage_scope[i]))
                        .color(c::TEXT_SECONDARY),
                );
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{}:", d.stage_status_label))
                            .color(c::TEXT_SECONDARY),
                    );
                    ui.label(
                        RichText::new(d.expc_state_labels[det.state.index()])
                            .strong()
                            .color(det.state.color()),
                    );
                    if let Some(t) = &duration {
                        ui.label(
                            RichText::new(format!("· {}: {t}", d.stage_duration_label))
                                .color(c::TEXT_SECONDARY),
                        );
                    }
                });
                if matches!(i, 4 | 10 | 11) {
                    reliability = ui.button("VSS / WinSxS — анализ и настройка").clicked();
                }
                ui.add_space(6.0);
                let footer = if status.is_some() { 70.0 } else { 46.0 };
                egui::ScrollArea::vertical()
                    .id_salt("wsd_stage_details_scroll")
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - footer).max(80.0))
                    .show(ui, |ui| {
                        if not_run {
                            ui.label(RichText::new(d.stage_not_run).color(c::TEXT_MUTED));
                        } else {
                            expc_stage_card(ui, d, &det, &drive, &mut copy_command);
                        }
                        ui.add_space(8.0);
                        details::section_title(ui, d.stage_evidence_label);
                        if evidence.is_empty() {
                            ui.label(RichText::new(d.stage_no_evidence).color(c::TEXT_MUTED));
                        }
                        for l in &evidence {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(l).monospace().size(12.5).color(c::TEXT_BODY),
                                )
                                .wrap(),
                            );
                        }
                        ui.add_space(8.0);
                        details::section_title(ui, d.stage_journal_label);
                        if journal.is_empty() {
                            ui.label(RichText::new(d.stage_journal_empty).color(c::TEXT_MUTED));
                        }
                        for l in &journal {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(l)
                                        .monospace()
                                        .size(12.0)
                                        .color(c::TEXT_SECONDARY),
                                )
                                .wrap(),
                            );
                        }
                    });
                ui.separator();
                if let Some((text, color)) = &status {
                    ui.add(egui::Label::new(RichText::new(text).color(*color)).wrap());
                }
                match details_action_bar(ui, d, !not_run, Some(folder_ok)) {
                    Some(DetailsAct::Copy) => action = Some(ExportAction::Copy),
                    Some(DetailsAct::Save) => action = Some(ExportAction::Save),
                    Some(DetailsAct::OpenFolder) => open_folder = true,
                    Some(DetailsAct::Close) => close = true,
                    None => {}
                }
            },
        );
        if reliability {
            self.reliability_ui.open = true;
            self.reliability_ui.allow_quota = self.vss_quota_allowed();
            if let Ok(path) = self.final_report() {
                self.reliability_ui.current = path.display().to_string();
            }
        }
        if open_folder {
            self.open_report_folder_from_details();
        }
        if let Some(cmd) = copy_command {
            ctx.copy_text(cmd);
            self.stage_export_status = Some(ExportStatus::Copied);
        }
        if let Some(action) = action {
            let text = self.stage_details_text(i);
            let kind = format!("EXPC_Stage_{:02}", i + 1);
            self.stage_export_status = Some(self.export_text(ctx, action, &kind, &text));
        }
        if !open || close {
            self.stage_details = None;
            self.stage_export_status = None;
        }
    }

    /// v0.4.1: EXPC diagnostic results — explanation of the 14 steps
    /// (dashboard = status, this window = explanation, ZIP = evidence).
    fn expc_details_window(&mut self, ctx: &egui::Context) {
        if !self.expc_details_open {
            return;
        }
        let d = i18n::t(self.language);
        let entries = self.expc_stage_details();
        let never_ran = matches!(self.state, RunState::Idle)
            && entries
                .iter()
                .all(|e| e.state == details::StageState::Waiting);
        let counts = details::expc_counts(&entries);
        let drive = system_drive();
        let status = self.expc_export_status.as_ref().map(|s| s.text(d));
        let mut open = true;
        let mut action: Option<ExportAction> = None;
        let mut close = false;
        let mut copy_command: Option<String> = None;
        let folder_ok = self.final_report().is_ok();
        let mut open_folder = false;
        detail_window(
            ctx,
            "wsd_expc_details",
            d.expc_details_title,
            [1000.0, 820.0],
            &mut open,
            |ui| {
                details::section_title(ui, d.expc_details_summary);
                ui.horizontal_wrapped(|ui| {
                    details::counter_chip(
                        ui,
                        d.expc_sum_problems,
                        &counts.problems.to_string(),
                        c::DRIVER_STATUS_PROBLEM_TEXT,
                    );
                    details::counter_chip(
                        ui,
                        d.expc_sum_attention,
                        &counts.attention.to_string(),
                        c::YELLOW_WARNING,
                    );
                    details::counter_chip(
                        ui,
                        d.expc_sum_ok,
                        &counts.ok.to_string(),
                        c::GREEN_SUCCESS,
                    );
                    details::counter_chip(
                        ui,
                        d.expc_sum_info,
                        &counts.info.to_string(),
                        c::BLUE_STATUS,
                    );
                    details::counter_chip(
                        ui,
                        d.expc_sum_skipped,
                        &counts.skipped.to_string(),
                        c::TEXT_MUTED,
                    );
                    if counts.other > 0 {
                        details::counter_chip(
                            ui,
                            d.expc_sum_other,
                            &counts.other.to_string(),
                            c::TEXT_SECONDARY,
                        );
                    }
                });
                ui.add_space(6.0);
                let footer = if status.is_some() { 70.0 } else { 46.0 };
                egui::ScrollArea::vertical()
                    .id_salt("wsd_expc_details_scroll")
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - footer).max(80.0))
                    .show(ui, |ui| {
                        if never_ran {
                            ui.label(RichText::new(d.expc_not_started).color(c::TEXT_MUTED));
                            return;
                        }
                        for det in details::findings_first(&entries) {
                            expc_stage_card(ui, d, det, &drive, &mut copy_command);
                        }
                    });
                ui.separator();
                if let Some((text, color)) = &status {
                    ui.add(egui::Label::new(RichText::new(text).color(*color)).wrap());
                }
                match details_action_bar(ui, d, !never_ran, Some(folder_ok)) {
                    Some(DetailsAct::Copy) => action = Some(ExportAction::Copy),
                    Some(DetailsAct::Save) => action = Some(ExportAction::Save),
                    Some(DetailsAct::OpenFolder) => open_folder = true,
                    Some(DetailsAct::Close) => close = true,
                    None => {}
                }
            },
        );
        if open_folder {
            self.open_report_folder_from_details();
        }
        if let Some(cmd) = copy_command {
            ctx.copy_text(cmd);
            self.expc_export_status = Some(ExportStatus::Copied);
        }
        if let Some(action) = action {
            let text = details::expc_details_text(&entries, d, &drive);
            self.expc_export_status = Some(self.export_text(ctx, action, "EXPC_Results", &text));
        }
        if !open || close {
            self.expc_details_open = false;
            self.expc_export_status = None;
        }
    }

    /// v1.0 Disk Benchmark Details: a large resizable engineering window
    /// for the selected PHYSICAL disk — identity, Test 1 / Test 2, their
    /// comparison, SMART / NVMe health, the final storage assessment and
    /// the last benchmark runs of this disk. Copy / Save as / folder / Close.
    fn raw_passes_window(&mut self, ctx: &egui::Context) {
        if !self.raw_passes_open {
            return;
        }
        let BenchmarkUiState::Done { result, .. } = &self.benchmark_state else {
            self.raw_passes_open = false;
            return;
        };
        let result = result.clone();
        let d = i18n::t(self.language);
        let sections = self.disk_details_sections(&result);
        let text = disk_details_text(&self.disk_details_title(), &sections);
        let title = self.disk_details_title();
        let status = self.disk_export_status.as_ref().map(|s| s.text(d));
        let folder_ok = self.final_report().is_ok();
        let assessment = self.selected_assessment();
        let first = assessment.map(|a| a.first.clone());
        let perf = self.disk_performance_rows(&result);
        let mut open = true;
        let mut act: Option<DetailsAct> = None;
        detail_window(
            ctx,
            "wsd_disk_details",
            &title,
            [1060.0, 860.0],
            &mut open,
            |ui| {
                ui.label(
                    RichText::new(&title)
                        .strong()
                        .size(22.0)
                        .color(c::TEXT_TITLE),
                );
                ui.label(RichText::new(d.disk_det_subtitle).color(c::TEXT_SECONDARY));
                ui.add_space(4.0);
                let footer = if status.is_some() { 76.0 } else { 50.0 };
                egui::ScrollArea::vertical()
                    .id_salt("wsd_disk_details_scroll")
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - footer).max(120.0))
                    .show(ui, |ui| {
                        let mut perf_done = false;
                        for (n, (head, rows)) in sections.iter().enumerate() {
                            // v1.0 polish: identity and controller data as
                            // two side-by-side tables; Test 1 / Test 2 as one
                            // performance table. Same facts as Copy / Save.
                            let is_test =
                                head.starts_with(d.test1_title) || head.starts_with(d.test2_title);
                            if is_test {
                                if !perf_done {
                                    perf_done = true;
                                    disk_section_frame(ui, d.disk_det_performance, |ui| {
                                        disk_performance_table(ui, d, &perf);
                                    });
                                }
                                continue;
                            }
                            if n == 0 || head == d.nvme_health_title {
                                disk_section_frame(ui, head, |ui| {
                                    two_column_tables(ui, ("wsd_disk_2col", n), rows);
                                });
                                continue;
                            }
                            disk_section_frame(ui, head, |ui| {
                                egui::Grid::new(("wsd_disk_sec", n))
                                    .num_columns(2)
                                    .striped(true)
                                    .spacing(vec2(16.0, 4.0))
                                    .show(ui, |ui| {
                                        for (k, v) in rows {
                                            if k.is_empty() {
                                                ui.label("");
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(v).color(c::TEXT_SECONDARY),
                                                    )
                                                    .wrap(),
                                                );
                                            } else {
                                                ui.label(RichText::new(k).color(c::TEXT_SECONDARY));
                                                ui.add(egui::Label::new(v).wrap());
                                            }
                                            ui.end_row();
                                        }
                                    });
                            });
                        }
                        // Raw passes of both runs (kept for engineers).
                        egui::CollapsingHeader::new(d.ssd_raw_passes_title)
                            .id_salt("wsd_disk_raw_passes")
                            .show(ui, |ui| {
                                if let Some(f) = &first {
                                    section_title(ui, d.test1_title);
                                    pass_grid(ui, "benchmark_first_run_passes", f);
                                }
                                section_title(ui, d.ssd_disk_details_current);
                                pass_grid(ui, "benchmark_raw_passes", &result);
                            });
                    });
                ui.separator();
                if let Some((t, col)) = &status {
                    ui.add(egui::Label::new(RichText::new(t).color(*col)).wrap());
                }
                act = details_action_bar(ui, d, true, Some(folder_ok)).or(act);
            },
        );
        match act {
            Some(DetailsAct::Copy) => {
                self.disk_export_status =
                    Some(self.export_text(ctx, ExportAction::Copy, "Disk_Benchmark", &text))
            }
            Some(DetailsAct::Save) => {
                self.disk_export_status =
                    Some(self.export_text(ctx, ExportAction::Save, "Disk_Benchmark", &text))
            }
            Some(DetailsAct::OpenFolder) => self.open_report_folder_from_details(),
            Some(DetailsAct::Close) => open = false,
            None => {}
        }
        if !open {
            self.disk_export_status = None;
        }
        self.raw_passes_open = open;
    }

    /// v1.0 polish: the performance table rows (Test 1, Test 2) — label,
    /// Read, Write, read / write spread, duration, status and its tone.
    /// Test 2 that did not run reads "—" with the real reason.
    fn disk_performance_rows(&self, current: &StorageDiagnosticSummary) -> Vec<PerfRow> {
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        let mb = |mib: f64| format!("{:.0}", mib * 1.048576);
        let row = |label: String, r: &StorageDiagnosticSummary, dur: Option<f64>| {
            let level = stability_level(r.read_variation_percent)
                .max(stability_level(r.write_variation_percent));
            PerfRow {
                cells: [
                    label,
                    mb(r.summary_read_mib_s),
                    mb(r.summary_write_mib_s),
                    format!("{:.2} %", r.read_variation_percent),
                    format!("{:.2} %", r.write_variation_percent),
                    dur.map(|s| format!("{s:.1}")).unwrap_or_else(|| "—".into()),
                    stability_text(level).to_string(),
                ],
                tone: Some(stability_tone(level)),
            }
        };
        let assessment = self.selected_assessment();
        let mut out = Vec::new();
        match assessment {
            Some(a) => {
                out.push(row(
                    format!("{} — {}", d.test1_title, d.disk_det_initial),
                    &a.first,
                    Some(a.first_duration),
                ));
                match &a.second {
                    Some(r2) => out.push(row(d.test2_title.to_string(), r2, a.second_duration)),
                    None => {
                        let why = match &a.retest {
                            storage_health::RetestOutcome::NotNeeded => d.test2_none.to_string(),
                            other => storage_health::Finding::RetestNotRun(other.clone()).text(ru),
                        };
                        out.push(PerfRow {
                            cells: [
                                d.test2_title.to_string(),
                                "—".into(),
                                "—".into(),
                                "—".into(),
                                "—".into(),
                                "—".into(),
                                why,
                            ],
                            tone: None,
                        });
                    }
                }
            }
            None => out.push(row(
                format!("{} — {}", d.test1_title, d.disk_det_initial),
                current,
                None,
            )),
        }
        out
    }

    fn disk_details_title(&self) -> String {
        let d = i18n::t(self.language);
        let model = self
            .selected_ssd_candidate()
            .map(|c| c.disk.model.trim().to_string())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "—".into());
        format!("{} — {model}", d.disk_details_title)
    }

    /// v1.0 Disk Details content as (section, rows); shared by the window
    /// and the Copy / Save as text so both always say the same thing.
    fn disk_details_sections(
        &self,
        current: &StorageDiagnosticSummary,
    ) -> Vec<(String, Vec<(String, String)>)> {
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        let mb = |mib: f64| format!("{:.0} MB/s", mib * 1.048576);
        let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
        // Identity.
        let mut id_rows = Vec::new();
        if let Some(cand) = self.selected_ssd_candidate() {
            let disk = &cand.disk;
            id_rows.push((d.disk_det_model.into(), disk.model.trim().to_string()));
            id_rows.push((
                d.disk_det_physical.into(),
                format!("PhysicalDrive{}", disk.index),
            ));
            id_rows.push((
                d.disk_det_volume.into(),
                match &cand.volume {
                    Some(v) => format!(
                        "{}{}{}",
                        v.mount_point.trim_end_matches('\\'),
                        if v.label.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", v.label)
                        },
                        if cand.is_system {
                            format!(" · {}", d.disk_det_system)
                        } else {
                            String::new()
                        }
                    ),
                    None => "—".into(),
                },
            ));
            id_rows.push((d.disk_det_interface.into(), disk.bus_type.clone()));
            id_rows.push((
                d.disk_det_capacity.into(),
                storage_topology::capacity_text(disk),
            ));
        }
        out.push((d.disk_det_identity.into(), id_rows));
        let assessment = self.selected_assessment();
        let test_rows = |r: &StorageDiagnosticSummary, dur: Option<f64>| {
            let level = stability_level(r.read_variation_percent)
                .max(stability_level(r.write_variation_percent));
            vec![
                ("Read".to_string(), mb(r.summary_read_mib_s)),
                ("Write".to_string(), mb(r.summary_write_mib_s)),
                (
                    d.disk_det_read_spread.into(),
                    format!("{:.2}%", r.read_variation_percent),
                ),
                (
                    d.disk_det_write_spread.into(),
                    format!("{:.2}%", r.write_variation_percent),
                ),
                (
                    d.disk_det_duration.into(),
                    dur.map(|s| format!("{s:.1} s"))
                        .unwrap_or_else(|| "—".into()),
                ),
                (d.disk_det_status.into(), stability_text(level).to_string()),
            ]
        };
        let (t1, t1_dur, t2, t2_dur) = match assessment {
            Some(a) => (
                a.first.clone(),
                Some(a.first_duration),
                a.second.clone(),
                a.second_duration,
            ),
            None => (current.clone(), None, None, None),
        };
        out.push((
            format!("{} — {}", d.test1_title, d.disk_det_initial),
            test_rows(&t1, t1_dur),
        ));
        match &t2 {
            Some(r2) => {
                out.push((
                    format!("{} — {}", d.test2_title, d.test_retest_label),
                    test_rows(r2, t2_dur),
                ));
                let pct = |a: f64, b: f64| {
                    if a > 0.0 {
                        format!("{:+.1}%", (b - a) / a * 100.0)
                    } else {
                        "—".into()
                    }
                };
                let interp = assessment
                    .and_then(|a| a.classification.as_ref())
                    .map(|c| c.state.text(ru).to_string())
                    .unwrap_or_else(|| "—".into());
                out.push((
                    d.disk_det_comparison.into(),
                    vec![
                        (
                            d.disk_det_delta_read.into(),
                            pct(t1.summary_read_mib_s, r2.summary_read_mib_s),
                        ),
                        (
                            d.disk_det_delta_write.into(),
                            pct(t1.summary_write_mib_s, r2.summary_write_mib_s),
                        ),
                        (d.disk_det_interpretation.into(), interp),
                    ],
                ));
            }
            None => {
                let why = assessment
                    .map(|a| match &a.retest {
                        storage_health::RetestOutcome::NotNeeded => d.test2_none.to_string(),
                        other => storage_health::Finding::RetestNotRun(other.clone()).text(ru),
                    })
                    .unwrap_or_else(|| d.test2_none.to_string());
                out.push((d.test2_title.to_string(), vec![(String::new(), why)]));
            }
        }
        // SMART / NVMe health (facts, uncoloured).
        let mut health_rows = Vec::new();
        if let Some(h) = self.selected_nvme_health() {
            for (k, v) in nvme_health_rows(h, d) {
                health_rows.push((k, v));
            }
            health_rows.push((String::new(), d.nvme_health_note.to_string()));
        } else {
            health_rows.push((String::new(), d.disk_det_no_health.to_string()));
        }
        out.push((d.nvme_health_title.into(), health_rows));
        // Final storage assessment.
        let mut final_rows = Vec::new();
        match assessment.and_then(|a| a.classification.as_ref()) {
            Some(c) => {
                final_rows.push((d.disk_det_state.into(), c.state.text(ru).to_string()));
                for f in &c.findings {
                    final_rows.push((String::new(), format!("• {}", f.text(ru))));
                }
            }
            None => final_rows.push((String::new(), d.disk_det_assessment_pending.into())),
        }
        out.push((d.storage_assessment_title.into(), final_rows));
        // History: last 5 runs of THIS physical disk.
        let identity = self
            .selected_ssd_candidate()
            .map(|c| storage_topology::physical_disk_identity(&c.disk));
        let mut hist: Vec<HistoryEntry> = ssd_history::load_all_history(&self.reports_root)
            .into_iter()
            .filter(|h| identity.as_deref() == Some(h.disk_identity.as_str()))
            .collect();
        hist.sort_by_key(|h| std::cmp::Reverse(h.timestamp_unix));
        hist.dedup_by_key(|h| h.timestamp_unix);
        let mut hist_rows: Vec<(String, String)> = hist
            .iter()
            .take(5)
            .map(|h| {
                (
                    crate::ui::sysinfo::local_time_of_unix(h.timestamp_unix)
                        .map(|t| format!("{} {}", t.date_dmy(), t.hms()))
                        .unwrap_or_else(|| h.timestamp_unix.to_string()),
                    format!(
                        "R {} · W {} · QD{} · {} × {}",
                        mb(h.read_mib_s),
                        mb(h.write_mib_s),
                        h.queue_depth,
                        h.pass_count,
                        crate::measure::display(h.test_file_size as u64, false)
                    ),
                )
            })
            .collect();
        if hist_rows.is_empty() {
            hist_rows.push((String::new(), d.disk_det_no_history.into()));
        }
        out.push((d.disk_det_history.into(), hist_rows));
        out
    }

    /// One journal viewer button. Copy goes through egui's clipboard
    /// output (eframe hands it to the Windows clipboard); Close only hides
    /// the viewer; Save writes a new file. None of them clears anything.
    fn journal_viewer_act(&mut self, ctx: &egui::Context, action: JournalViewerAction) {
        let d = i18n::t(self.language);
        match action {
            JournalViewerAction::Save => {
                let name = journal_log_file_name(sysinfo::local_time());
                let dir = journal_logs_dir(&self.reports_root);
                let status = match save_journal_text(&dir, &name, &self.journal.technical_text()) {
                    Ok(path) => {
                        let line = format!("{}: {}", d.journal_viewer_saved, path.display());
                        push_journal(&mut self.journal, line);
                        JournalViewerStatus::Saved(path)
                    }
                    Err(err) => {
                        let line = format!("[ERROR] {}: {err}", d.journal_viewer_save_failed);
                        push_journal(&mut self.journal, line);
                        JournalViewerStatus::SaveFailed(err)
                    }
                };
                self.journal_viewer_status = Some(status);
            }
            JournalViewerAction::Copy => {
                ctx.copy_text(self.journal.full_text(d));
                self.journal_viewer_status = Some(JournalViewerStatus::Copied);
            }
            JournalViewerAction::Close => {
                self.journal_viewer_open = false;
                self.journal_viewer_status = None;
            }
        }
    }

    /// v0.3.7: the complete session journal in its own resizable window
    /// (in-app; no external program). Rows are laid out lazily, so long
    /// journals stay smooth; lines are never truncated (horizontal scroll).
    fn journal_window(&mut self, ctx: &egui::Context) {
        if !self.journal_viewer_open {
            return;
        }
        let d = i18n::t(self.language);
        let mut open = true;
        let mut clicked: Option<JournalViewerAction> = None;
        let screen = ctx.content_rect();
        let status = self.journal_viewer_status.as_ref().map(|s| match s {
            JournalViewerStatus::Saved(path) => (
                format!("{}: {}", d.journal_viewer_saved, path.display()),
                c::TEXT_PRIMARY,
            ),
            JournalViewerStatus::SaveFailed(err) => (
                format!("{}: {err}", d.journal_viewer_save_failed),
                c::RED_ERROR,
            ),
            JournalViewerStatus::Copied => (d.journal_viewer_copied.to_string(), c::TEXT_PRIMARY),
        });
        let journal = &self.journal;
        egui::Window::new(d.journal_viewer_title)
            // Fixed id: the title changes with RU/EN, the window does not.
            .id(egui::Id::new("wsd_journal_viewer"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .constrain(true)
            // v0.4.0: compact by default (≈540×580), opened over the right
            // side of the dashboard; still movable/resizable and modeless.
            .default_size(vec2(
                JOURNAL_VIEWER_SIZE[0].min(screen.width()),
                JOURNAL_VIEWER_SIZE[1].min(screen.height()),
            ))
            .default_pos(egui::pos2(
                (screen.right() - JOURNAL_VIEWER_SIZE[0] - 32.0).max(screen.left()),
                screen.top() + 72.0,
            ))
            .min_size(vec2(360.0, 240.0))
            .show(ctx, |ui| {
                let footer = if status.is_some() { 64.0 } else { 40.0 };
                let dropped = usize::from(journal.dropped > 0);
                let rows = journal.len() + dropped;
                let row_h = ui.text_style_height(&egui::TextStyle::Monospace);
                egui::ScrollArea::both()
                    .id_salt("wsd_journal_viewer_scroll")
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - footer).max(60.0))
                    .stick_to_bottom(true)
                    .show_rows(ui, row_h, rows.max(1), |ui, range| {
                        if rows == 0 {
                            ui.label(egui::RichText::new(d.journal_empty).monospace());
                            return;
                        }
                        for i in range {
                            let text = if i < dropped {
                                d.journal_viewer_dropped_fmt
                                    .replace("{count}", &journal.dropped.to_string())
                            } else {
                                // One row per entry: embedded line breaks are
                                // shown as spaces (Save/Copy keep them as-is).
                                SessionJournal::line(&journal.entries[i - dropped])
                                    .replace(['\r', '\n'], " ")
                            };
                            ui.add(
                                egui::Label::new(egui::RichText::new(text).monospace())
                                    .selectable(true)
                                    .extend(),
                            );
                        }
                    });
                ui.separator();
                if let Some((text, color)) = &status {
                    ui.add(egui::Label::new(egui::RichText::new(text).color(*color)).wrap());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // Right-to-left: shown as [Save] [Copy] [Close].
                    if ui.button(d.journal_viewer_close).clicked() {
                        clicked = Some(JournalViewerAction::Close);
                    }
                    if ui.button(d.journal_viewer_copy).clicked() {
                        clicked = Some(JournalViewerAction::Copy);
                    }
                    if ui.button(d.journal_viewer_save).clicked() {
                        clicked = Some(JournalViewerAction::Save);
                    }
                });
            });
        if !open {
            clicked = Some(JournalViewerAction::Close);
        }
        if let Some(action) = clicked {
            self.journal_viewer_act(ctx, action);
        }
    }
}

/// v0.4.4: two pages, Crash Dump analyzer, Power Diagnostics, Group Policy
/// / ADMX health. Every collector is read-only and runs in the background;
/// a failure is shown as a status, never a crash.
impl WinStateDiagApp {
    fn audit_report(&self) -> Option<&AuditReport> {
        match &self.driver_audit {
            DriverAuditState::Done(r) => Some(r),
            _ => None,
        }
    }

    /// v1.1: the Driver Audit result a REPORT may use — never a launch
    /// preflight result (that one is shown on the card only).
    fn report_audit(&self) -> Option<&AuditReport> {
        self.audit_report().filter(|_| {
            !self
                .driver_checked
                .as_ref()
                .is_some_and(|s| s.origin == CheckOrigin::Preflight)
        })
    }

    /// v1.1: the crash inventory a REPORT may use — never the launch
    /// preflight listing.
    fn report_inventory(&self) -> Option<&crash_dump::Inventory> {
        match &self.crash.inventory {
            Some(Ok(inv))
                if !self
                    .crash
                    .inventory_checked
                    .as_ref()
                    .is_some_and(|s| s.origin == CheckOrigin::Preflight) =>
            {
                Some(inv)
            }
            _ => None,
        }
    }

    /// v1.0 the Driver Audit as SHOWN: the base audit plus the dump-driven
    /// items for a probable third-party kernel module named by a crash dump
    /// (outside the normal audit scope when needed). Base audit unchanged.
    fn audit_view(&self) -> Option<std::borrow::Cow<'_, AuditReport>> {
        let base = self.audit_report()?;
        if self
            .crash
            .analyses
            .iter()
            .any(|a| a.third_party_module().is_some())
        {
            Some(std::borrow::Cow::Owned(crash_dump::extend_audit(
                base,
                &self.crash.analyses,
                self.language == Language::Ru,
            )))
        } else {
            Some(std::borrow::Cow::Borrowed(base))
        }
    }

    // ---- start-up / triggers ------------------------------------------

    /// v1.0 read-only ATA SMART of every physical disk (SMART READ DATA /
    /// READ THRESHOLDS only). NVMe / bridges / RAID report UNSUPPORTED.
    fn start_ata_scan(&mut self) {
        self.request_collector("ata_smart");
        if self.ata_rx.is_none() {
            self.claim_package("ata");
        }
        if !cfg!(test) && self.reference.is_none() {
            let package = self.package_of("ata");
            if !self
                .drive_inventory_receipts
                .iter()
                .any(|pending| Arc::ptr_eq(pending, &package))
            {
                self.drive_inventory_receipts.push(package);
            }
            self.drive_optimizer
                .ensure_inventory(&self.language_pref_dir);
        }
        #[cfg(windows)]
        if self.reference.is_none() && !cfg!(test) && self.ata_rx.is_none() {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                use storage_topology::TopologySource;
                let src = storage_topology::windows_source::WindowsTopologySource;
                let disks =
                    lifecycle::measure(Log::Startup, "storage-wmi", || src.physical_disks());
                let captured_at = local_iso(sysinfo::local_time());
                let mut nvme = lifecycle::measure(Log::Startup, "nvme-smart", || {
                    collect_automatic_nvme(
                        &disks,
                        &nvme_health::windows_source::WindowsNvmeReader,
                        &captured_at,
                    )
                });
                let requested = disks
                    .iter()
                    .filter(|d| d.bus_type == "NVMe")
                    .cloned()
                    .collect::<Vec<_>>();
                let mut windows = nvme_health::read_reliability("powershell.exe", &requested);
                for health in &mut nvme {
                    health.reliability = windows.remove(&health.disk_index);
                }
                let list: Vec<AtaDisk> = disks
                    .into_iter()
                    .filter(|d| nvme_health::is_ata_bus(&d.bus_type))
                    .map(|d| AtaDisk {
                        physical_identity: storage_topology::physical_disk_identity(&d),
                        captured_at: captured_at.clone(),
                        smart: lifecycle::measure(Log::Startup, "ata-smart", || {
                            crate::ata_smart::read(d.index)
                        }),
                        index: d.index,
                        model: d.model.trim().to_string(),
                        bus: d.bus_type.clone(),
                    })
                    .collect();
                let _ = tx.send((list, nvme));
            });
            self.ata_rx = Some(rx);
        }
    }

    fn poll_ata_scan(&mut self) {
        let Some(rx) = &self.ata_rx else {
            return;
        };
        match rx.try_recv() {
            Ok((list, nvme)) => {
                self.ata_rx = None;
                for health in &nvme {
                    if let Some((windows, direct)) = nvme_health::wear_disagreement(health) {
                        push_journal(
                            &mut self.journal,
                            format!(
                                "Storage · Disk {} · MSFT wear reported {windows}% · NVMe SMART {direct}%",
                                health.disk_index
                            ),
                        );
                    }
                    self.nvme_health
                        .insert(health.physical_identity.clone(), health.clone());
                }
                self.automatic_nvme = nvme;
                self.accept_ata_scan(list);
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => self.ata_rx = None,
        }
    }

    fn accept_ata_scan(&mut self, list: Vec<AtaDisk>) {
        self.ata_scan = Some(list);
        if self.ata_evidence_pending {
            self.ata_evidence_pending = false;
            self.contribute_ata_evidence();
        }
    }

    /// `Ata_Smart_<stamp>.json`: every ATA disk with its SMART facts.
    fn contribute_ata_evidence(&mut self) {
        let Some(list) = &self.ata_scan else {
            return;
        };
        let items: Vec<String> = list
            .iter()
            .map(|a| {
                format!(
                    "    {{\"physical_disk_index\": {}, \"model\": {}, \"bus\": {}, \"ata_smart\": {}}}",
                    a.index,
                    crate::deep_checks::json::string(&a.model),
                    crate::deep_checks::json::string(&a.bus),
                    crate::ata_smart::to_model_json(&a.smart,&a.model)
                )
            })
            .collect();
        let now = sysinfo::local_time();
        let json = format!(
            "{{\n  \"format\": \"winstatediag.ata_smart/1\",\n  \"status\": \"COLLECTED\",\n  \"captured_at\": {},\n  \"note\": \"Read-only SMART READ DATA / READ THRESHOLDS. UNSUPPORTED means the driver path does not pass SMART through, not a disk failure.\",\n  \"disks\": [\n{}\n  ]\n}}\n",
            crate::deep_checks::json::string(&local_iso(now)),
            items.join(",\n")
        );
        let name = format!("Ata_Smart_{}.json", evidence_stamp(now));
        let d = i18n::t(self.language);
        let mut files = vec![EvidenceFile::new(&name, json.into_bytes())];
        for health in &self.automatic_nvme {
            files.push(EvidenceFile::new(
                nvme_health::evidence_file_name(&evidence_stamp(now), health.disk_index),
                nvme_health::to_json(health).into_bytes(),
            ));
        }
        self.contribute_evidence("ata", d.nvme_module_name, files);
    }

    /// v0.4.5: Windows / CPU / RAM / board passport (display only).
    fn start_passport(&mut self) {
        if self.reference.is_some() || self.passport_rx.is_some() {
            return;
        }
        self.bios_ui.reset_request();
        // A new read must not present an earlier diagnostic snapshot as LIVE.
        self.passport = None;
        self.request_collector("passport");
        #[cfg(windows)]
        if self.reference.is_none() && !cfg!(test) && self.passport_rx.is_none() {
            let (tx, rx) = std::sync::mpsc::channel();
            let repaint = self.repaint.clone();
            std::thread::spawn(move || {
                let result = lifecycle::measure(Log::Startup, "passport-powershell-cim", || {
                    passport::collect(PS_HOST)
                });
                crate::startup_stage("passport: background result ready");
                if tx.send(result).is_ok()
                    && let Some(ctx) = repaint
                {
                    ctx.request_repaint_of(egui::ViewportId::ROOT);
                }
            });
            self.passport_rx = Some(rx);
        }
    }

    fn read_markdown_view(path: &Path) -> std::io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn draw_markdown_view(&mut self, ctx: &egui::Context) {
        let Some((path, text)) = &self.markdown_view else {
            return;
        };
        let ru = self.language == Language::Ru;
        let mut open = true;
        let mut refresh = false;
        egui::Window::new(if ru {
            "Диагностический Markdown"
        } else {
            "Diagnostic Markdown"
        })
        .id(egui::Id::new("md_report_view"))
        .open(&mut open)
        .default_width(800.)
        .default_height(590.)
        .frame(
            egui::Frame::window(&ctx.global_style())
                .stroke(crate::ui::tokens::ACTIVE_DIAGNOSTICS_STROKE),
        )
        .show(ctx, |ui| {
            let file = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("WinDiag.AI.md");
            ui.heading(file);
            ui.horizontal(|ui| {
                refresh = ui.button(if ru { "Обновить" } else { "Refresh" }).clicked();
                if ui
                    .button(if ru {
                        "Открыть файл"
                    } else {
                        "Open file"
                    })
                    .clicked()
                    && !cfg!(test)
                {
                    let _ = engine::open_report(path);
                }
            });
            let lines: Vec<_> = text.lines().collect();
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .show_rows(ui, 22., lines.len(), |ui, range| {
                    for i in range {
                        let line = lines[i];
                        if let Some(heading) =
                            line.strip_prefix("## ").or_else(|| line.strip_prefix("# "))
                        {
                            ui.label(egui::RichText::new(heading).strong().color(ui::satin::CYAN));
                        } else {
                            ui.monospace(line);
                        }
                    }
                });
        });
        if !open {
            self.markdown_view = None;
        } else if refresh {
            let path = path.clone();
            match Self::read_markdown_view(&path) {
                Ok(text) => self.markdown_view = Some((path, text)),
                Err(error) => self.push_notice(error.to_string()),
            }
        }
    }

    fn record_passport_markdown(&mut self) {
        if let Some(Ok(passport)) = &self.passport {
            report_package::lock(&self.package).record_passport_markdown(passport);
        }
    }

    fn poll_passport(&mut self) {
        let Some(rx) = &self.passport_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(res) => {
                self.passport_rx = None;
                self.passport = Some(res);
                crate::startup_stage("passport: result applied");
                self.record_passport_markdown();
                self.persist_bios_to(Arc::clone(&self.package));
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.passport_rx = None;
                self.passport = Some(Err("passport worker ended without a result".into()));
            }
        }
    }

    /// Stage 07 sources: crash inventory counts (unexpected shutdowns /
    /// BugCheck / dumps) and the freeze/hang incidents.
    fn crash_stage_evidence(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(Ok(inv)) = &self.crash.inventory {
            out.push(crash_dump::counts_line(inv));
            for b in inv.bugchecks.iter().take(5) {
                out.push(format!(
                    "BugCheck 0x{:08X} · {} · {}",
                    b.code,
                    b.time,
                    match b.source {
                        crash_dump::BugcheckSource::Wer1001 => "WER 1001",
                        crash_dump::BugcheckSource::KernelPower41 => "Kernel-Power 41",
                    }
                ));
            }
            for inc in inv.incidents.iter().take(5) {
                out.push(crash_dump::incident_line(inc));
            }
        }
        out
    }

    fn passport_rows(&self) -> Vec<InfoRow> {
        let d = i18n::t(self.language);
        let labels = [
            d.passport_windows,
            d.passport_cpu,
            d.passport_ram,
            d.passport_board,
            d.passport_bios,
        ];
        let ru = self.language == Language::Ru;
        match &self.passport {
            // Still collecting: the card shows its own placeholder.
            None if self.passport_rx.is_some() => Vec::new(),
            Some(Ok(p)) => labels
                .into_iter()
                .zip([
                    p.windows.clone(),
                    p.cpu.clone(),
                    p.ram_text(ru),
                    p.board.clone(),
                    self.bios_display(p),
                ])
                .map(|(l, v)| {
                    let v = if v.is_empty() {
                        d.passport_no_data
                    } else {
                        v.as_str()
                    };
                    InfoRow::new(l, v, Tone::Idle)
                })
                .collect(),
            _ => {
                // No collector result: the OS line is still known locally.
                let (product, build) = sysinfo::windows_edition_and_full_build();
                let os = format!("{product} ({build})");
                labels
                    .into_iter()
                    .enumerate()
                    .map(|(i, l)| {
                        InfoRow::new(
                            l,
                            if i == 0 {
                                os.as_str()
                            } else {
                                d.passport_no_data
                            },
                            Tone::Idle,
                        )
                    })
                    .collect()
            }
        }
    }

    fn start_crash_scan(&mut self) {
        let origin = if self.is_running() {
            CheckOrigin::Session
        } else {
            CheckOrigin::Manual
        };
        self.start_crash_scan_as(origin);
    }

    /// v1.1: the read-only crash inventory scan (BugChecks, shutdowns,
    /// dumps, LiveKernelReports, WinDbg / cdb detection) for `origin`.
    /// Never two scans at once: a session that finds the PREFLIGHT scan
    /// running gets its own fresh scan right after it.
    fn start_crash_scan_as(&mut self, origin: CheckOrigin) {
        self.request_collector("crash_scan");
        if self.crash_rx.is_some() {
            // A session gets its own scan after a preflight / manual scan or
            // the scan of an EARLIER session that is still running.
            if origin == CheckOrigin::Session
                && (self.crash.scan_origin != Some(CheckOrigin::Session)
                    || self.crash.scan_session != self.current_session_id())
            {
                self.crash.rescan_for_session = true;
                self.crash.rescan_package = Some(Arc::clone(&self.package));
            }
            return;
        }
        // A preflight scan belongs to no session package.
        if origin != CheckOrigin::Preflight {
            self.claim_package("crash");
        }
        self.crash.scan_origin = Some(origin);
        self.crash.scan_session = if origin == CheckOrigin::Session {
            self.current_session_id()
        } else {
            None
        };
        #[cfg(windows)]
        if self.reference.is_none() && !cfg!(test) && self.crash_rx.is_none() {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(CrashMsg::Inventory(crash_dump::collect_inventory(PS_HOST)));
            });
            self.crash_rx = Some(rx);
            self.crash.busy = CrashBusy::Scanning;
        }
    }

    /// The analyzer's "Analyze" click (explicit): fixes the session, then
    /// analyzes — or, without an inventory yet (v1.0 Startup Idle: none is
    /// read at launch), scans first and the analysis follows the scan in
    /// that same session.
    fn start_crash_analysis(&mut self) {
        if self.crash.busy != CrashBusy::Idle
            || self.crash_rx.is_some()
            || self.dump_manager.busy()
            || self.cleanup_mutating()
        {
            return;
        }
        self.begin_operation(false);
        // v1.1: a preflight inventory is never analyzed into a report — the
        // explicit analysis scans again for its own session first.
        let preflight = self
            .crash
            .inventory_checked
            .as_ref()
            .is_some_and(|s| s.origin == CheckOrigin::Preflight);
        if !matches!(self.crash.inventory, Some(Ok(_))) || preflight {
            self.crash_analyze_after_scan = true;
            self.start_crash_scan_as(CheckOrigin::Manual);
            return;
        }
        self.claim_package("crash");
        self.run_crash_analysis();
    }

    /// Analyzes the inventory's queue for the session that owns "crash"
    /// (never re-reads the input fields: a continuation after the scan
    /// stays in the session the click opened).
    fn run_crash_analysis(&mut self) {
        let Some(Ok(inv)) = &self.crash.inventory else {
            return;
        };
        let cdb = match self.dump_manager.analyzer_check() {
            Some(crate::dump_manager::analyzer::AnalyzerCheck::Ready { path, .. }) => path,
            Some(_) => return,
            None => {
                let crash_dump::DebuggerStatus::Installed { cdb } = &inv.debugger else {
                    return;
                };
                cdb
            }
        };
        if self.crash_rx.is_some() {
            return;
        }
        let queue: Vec<(crash_dump::DumpFile, Option<crash_dump::BugcheckEvent>)> = inv
            .analysis_queue()
            .into_iter()
            .map(|dmp| (dmp.clone(), inv.bugcheck_for(dmp).cloned()))
            .collect();
        if queue.is_empty() {
            return;
        }
        let cdb = cdb.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let total = queue.len();
        self.crash.progress = Some(AnalysisProgress {
            stage: crash_dump::AnalysisStage::PrepareDump,
            started: Instant::now(),
            dump_index: 0,
            dump_total: total,
            dump_name: queue[0].0.name.clone(),
            symbols_downloading: false,
        });
        #[cfg(not(test))]
        std::thread::spawn(move || {
            let cache = symbol_cache_dir();
            let Some(debugger) = crate::dump_manager::verified_debugger(&cdb) else {
                let list = queue
                    .into_iter()
                    .map(|(dump, bugcheck)| AnalyzedDump {
                        dump,
                        bugcheck,
                        status: crash_dump::AnalysisStatus::Failed(
                            "Microsoft CDB signature or path could not be verified".into(),
                        ),
                        raw: String::new(),
                        module_info: None,
                        resolution: None,
                    })
                    .collect();
                let _ = tx.send(CrashMsg::Analyzed(list));
                return;
            };
            let cdb = debugger.program;
            let mut out: Vec<AnalyzedDump> = Vec::new();
            for (i, (dmp, bc)) in queue.into_iter().enumerate() {
                let stage = |s| CrashMsg::Stage(s, i, total, dmp.name.clone());
                let _ = tx.send(stage(crash_dump::AnalysisStage::PrepareDump));
                // The debugger reads the original in place. ZIP contains analysis only.
                // Symbol download watcher: the cache growing = Microsoft
                // symbols are being downloaded right now (real signal).
                let watching = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
                {
                    let watching = std::sync::Arc::clone(&watching);
                    let tx = tx.clone();
                    let cache = cache.clone();
                    std::thread::spawn(move || {
                        let mut last = dir_size(&cache);
                        let mut was = false;
                        while watching.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_millis(1500));
                            let now = dir_size(&cache);
                            let growing = now > last;
                            last = now;
                            if growing != was {
                                was = growing;
                                let _ = tx.send(CrashMsg::Symbols(growing));
                            }
                        }
                        if was {
                            let _ = tx.send(CrashMsg::Symbols(false));
                        }
                    });
                }
                let line_tx = tx.clone();
                let name = dmp.name.clone();
                let mut best = crash_dump::AnalysisStage::PrepareDump;
                let (status, raw) = crash_dump::run_analysis_observed(
                    &cdb,
                    &dmp.path,
                    &cache,
                    Duration::from_secs(crash_dump::ANALYSIS_TIMEOUT_SECS),
                    move |line| {
                        if let Some(s) = crash_dump::stage_of_cdb_line(line)
                            && s > best
                        {
                            best = s;
                            let _ = line_tx.send(CrashMsg::Stage(s, i, total, name.clone()));
                        }
                    },
                );
                watching.store(false, Ordering::Relaxed);
                // v1.0 dump-driven correlation: lmvm + installed driver.
                let _ = tx.send(stage(crash_dump::AnalysisStage::CorrelateDriverAudit));
                let third_party = crash_dump::DumpAnalysis::build(
                    dmp.clone(),
                    None,
                    status.clone(),
                    raw.clone(),
                    None,
                )
                .third_party_module();
                let (module_info, resolution) = match &third_party {
                    Some(m) => (
                        crash_dump::run_lmvm(&cdb, &dmp.path, &cache, m, Duration::from_secs(180)),
                        Some(crash_dump::resolve_driver(PS_HOST, m)),
                    ),
                    None => (None, None),
                };
                let _ = tx.send(stage(crash_dump::AnalysisStage::BuildReport));
                let _ = crate::dump_manager::preserve_transcript(&raw, module_info.as_ref());
                out.push(AnalyzedDump {
                    dump: dmp,
                    bugcheck: bc,
                    status,
                    raw,
                    module_info,
                    resolution,
                });
            }
            let _ = tx.send(CrashMsg::Analyzed(out));
        });
        #[cfg(test)]
        {
            let _ = (cdb, queue, tx);
        }
        self.crash_rx = Some(rx);
        self.crash.busy = CrashBusy::Analyzing;
    }

    fn poll_crash(&mut self) {
        self.poll_install();
        let Some(rx) = &self.crash_rx else {
            return;
        };
        let mut msgs = Vec::new();
        let mut disconnected = false;
        loop {
            match rx.try_recv() {
                Ok(m) => msgs.push(m),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        if !msgs.is_empty() {
            crate::startup_stage(&format!("crash scan: {} message(s) received", msgs.len()));
        }
        for msg in msgs {
            self.accept_crash_msg(msg);
        }
        if disconnected && self.crash_rx.is_some() {
            self.crash_rx = None;
            self.crash.busy = CrashBusy::Idle;
            self.crash.progress = None;
        }
        // "Analyze" clicked before any inventory: once the scan's channel is
        // fully handled, analyze (when there is something to analyze and an
        // analyzer). Never inside the message loop above: its cleanup would
        // drop the NEW analysis channel.
        // v1.1: the session's own scan after a preflight scan it found.
        if self.crash_rx.is_none() && std::mem::take(&mut self.crash.rescan_for_session) {
            // The scan belongs to the session that asked for it, even when
            // that diagnostic has finished meanwhile.
            let package = self.crash.rescan_package.take();
            self.start_crash_scan_as(CheckOrigin::Session);
            if let Some(package) = package {
                self.op_packages.insert("crash", package);
            }
        }
        if self.crash_rx.is_none() && self.crash.inventory.is_some() {
            if std::mem::take(&mut self.crash_analyze_after_scan)
                && matches!(self.crash.inventory, Some(Ok(_)))
            {
                self.run_crash_analysis();
            }
        }
    }

    fn accept_crash_msg(&mut self, msg: CrashMsg) {
        // Final results end the worker; progress messages do not.
        if matches!(msg, CrashMsg::Inventory(_) | CrashMsg::Analyzed(_)) {
            self.crash_rx = None;
            self.crash.busy = CrashBusy::Idle;
            self.crash.progress = None;
        }
        match msg {
            CrashMsg::Stage(stage, i, total, name) => {
                if let Some(p) = &mut self.crash.progress {
                    if i != p.dump_index || stage > p.stage {
                        p.stage = stage;
                    }
                    p.dump_index = i;
                    p.dump_total = total;
                    p.dump_name = name;
                }
            }
            CrashMsg::Symbols(on) => {
                if let Some(p) = &mut self.crash.progress {
                    p.symbols_downloading = on;
                }
            }
            CrashMsg::Inventory(inv) => {
                let origin = self.crash.scan_origin.take().unwrap_or(CheckOrigin::Manual);
                self.crash.inventory = Some(inv);
                self.crash.inventory_checked = Some(CheckStamp::now(origin));
                // The scan reports into the package it claimed at start; a
                // preflight listing was observed by no session.
                self.crash.inventory_session = if origin == CheckOrigin::Preflight {
                    None
                } else {
                    report_package::lock(&self.package_of("crash"))
                        .session()
                        .map(|s| s.session_id.clone())
                };
                if origin == CheckOrigin::Preflight && self.is_running() && !self.session_stopping()
                {
                    // A diagnostic started meanwhile (and not stopped): its
                    // report gets a fresh listing (after this channel).
                    self.crash.rescan_for_session = true;
                    self.crash.rescan_package = Some(Arc::clone(&self.package));
                }
                // The scan started with a diagnostic run joins its report
                // (also when it finishes after the run); a preflight listing
                // never does.
                if origin == CheckOrigin::Session
                    || (self.is_running() && origin != CheckOrigin::Preflight)
                {
                    self.contribute_incidents();
                }
            }
            CrashMsg::Analyzed(list) => self.accept_crash_analyses(list),
        }
    }

    /// v0.4.5 freeze / hang incident evidence (`Incidents_<stamp>.json`):
    /// every incident with its conservative verdict and correlated events.
    fn contribute_incidents(&mut self) {
        let Some(Ok(inv)) = &self.crash.inventory else {
            return;
        };
        let verdicts = crash_dump::incident_verdicts(inv, &self.crash.analyses);
        // The session that OBSERVED the listing (its scan), not the session
        // a later analysis of the cached inventory reports into.
        let json = incidents::to_json_in_session(
            &verdicts,
            inv.unexpected_shutdowns.max(inv.incidents.len()),
            &inv.live_kernel_reports,
            self.crash.inventory_session.as_deref(),
        );
        let d = i18n::t(self.language);
        if let Some((_, v)) = verdicts.first() {
            push_journal(
                &mut self.journal,
                format!(
                    "{}: {}",
                    d.module_incidents,
                    v.headline_localized(self.language == Language::Ru)
                ),
            );
        }
        let name = format!(
            "{}{}.json",
            incidents::EVIDENCE_PREFIX,
            evidence_stamp(sysinfo::local_time())
        );
        self.contribute_evidence(
            "crash",
            d.module_incidents,
            vec![EvidenceFile::new(&name, json.into_bytes())],
        );
    }

    /// Builds the analyses (correlated with the current Driver Audit) and
    /// adds the original dumps, raw outputs and summaries to the report.
    fn accept_crash_analyses(&mut self, list: Vec<AnalyzedDump>) {
        let stamp = evidence_stamp(sysinfo::local_time());
        let mut files = Vec::new();
        let mut analyses = Vec::new();
        for (n, item) in list.into_iter().enumerate() {
            let AnalyzedDump {
                dump: dmp,
                bugcheck: bc,
                status,
                raw,
                module_info,
                resolution,
            } = item;
            // Confidence uses the BASE Driver Audit only: the dump-driven
            // item derived from this very dump never corroborates it.
            // v1.1: a preflight audit never corroborates report evidence.
            let a = crash_dump::DumpAnalysis::build(dmp, bc, status, raw, self.report_audit())
                .with_module(module_info, resolution);
            let (txt, js, _) = crash_dump::evidence_names(&stamp, n + 1, &a.dump.name);
            files.push(crate::dump_manager::protected_evidence(
                &txt,
                {
                    let details = a.explain(true);
                    [
                        details.happened,
                        details.cause,
                        details.confidence,
                        details.next,
                    ]
                    .into_iter()
                    .chain(details.facts)
                    .chain(details.limits)
                    .collect::<Vec<_>>()
                    .join("\n")
                },
                false,
            ));
            files.push(crate::dump_manager::protected_evidence(
                &js,
                crash_dump::summary_json(&a, None, &txt),
                true,
            ));
            analyses.push(a);
        }
        let d = i18n::t(self.language);
        if let Some(latest) = analyses.first() {
            push_journal(
                &mut self.journal,
                d.journal_crash_done_fmt
                    .replace("{n}", &analyses.len().to_string())
                    .replace("{conf}", latest.confidence.code()),
            );
        }
        self.crash.analyses = analyses;
        if !files.is_empty() {
            self.contribute_evidence("crash", d.module_crash, files);
            // v1.0.1: Incidents.json is re-issued with the dump cause of
            // the same boot (it was written before the analysis existed).
            self.contribute_incidents();
        }
    }

    /// v1.0 embedded installer: ONLY after the explicit click, the official
    /// `winget install --id Microsoft.WinDbg` runs hidden (no console
    /// window), its output is captured line by line into real stages and the
    /// local install journal; afterwards the analyzer is re-detected. UAC,
    /// when Windows asks for it, is the normal system prompt (never hidden
    /// or bypassed).
    fn install_analyzer(&mut self) {
        self.start_analyzer_installer(crate::dump_manager::delivery::Op::Install);
    }
    fn restore_analyzer(&mut self) {
        use crate::dump_manager::{analyzer::AnalyzerCheck, delivery::Op};
        if matches!(
            self.dump_manager.analyzer_check(),
            Some(AnalyzerCheck::Damaged { .. } | AnalyzerCheck::Unavailable(_))
        ) {
            self.start_analyzer_installer(Op::Repair);
        }
    }
    fn start_analyzer_installer(&mut self, op: crate::dump_manager::delivery::Op) {
        use crate::dump_manager::{analyzer::AnalyzerCheck, delivery::Op};
        if op == Op::Update && !self.dump_manager.has_update() {
            return;
        }
        if self.cleanup_mutating()
            || self.dump_manager.busy()
            || self.crash.busy != CrashBusy::Idle
            || matches!(
                self.crash.install,
                InstallState::Running { .. } | InstallState::Verifying
            )
            || (op == Op::Install
                && matches!(
                    self.dump_manager.analyzer_check(),
                    Some(AnalyzerCheck::Ready { .. })
                )
                && crate::dump_manager::analyzer::package().is_none_or(|p| p.0))
        {
            return;
        }
        let d = i18n::t(self.language);
        self.crash.install = InstallState::Running {
            stage: crash_dump::InstallStage::Preparing,
            percent: None,
        };
        self.crash.install_error = None;
        self.crash.install_log.clear();
        self.crash
            .install_log
            .push(format!("winget {}", op.args().join(" ")));
        let cancel = self.dump_manager.begin_setup(op);
        push_journal(&mut self.journal, d.journal_crash_install.to_string());
        #[cfg(windows)]
        if !cfg!(test) {
            let (tx, rx) = std::sync::mpsc::channel();
            let repaint = self.repaint.clone();
            std::thread::spawn(move || {
                let line_tx = tx.clone();
                let line_repaint = repaint.clone();
                let result = crate::dump_manager::delivery::deliver(op, cancel, move |l| {
                    if line_tx.send(InstallMsg::Line(l.to_string())).is_ok()
                        && let Some(ctx) = &line_repaint
                    {
                        ctx.request_repaint();
                    }
                });
                if tx.send(InstallMsg::Done(result)).is_ok() {
                    if let Some(ctx) = &repaint {
                        ctx.request_repaint();
                    }
                    let _ = tx.send(InstallMsg::Verified(
                        crate::dump_manager::analyzer::reprobe(),
                    ));
                }
                if let Some(ctx) = &repaint {
                    ctx.request_repaint();
                }
            });
            self.install_rx = Some(rx);
        }
    }

    fn poll_install(&mut self) {
        let Some(rx) = &self.install_rx else {
            return;
        };
        let mut msgs = Vec::new();
        let mut gone = false;
        loop {
            match rx.try_recv() {
                Ok(m) => msgs.push(m),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    gone = true;
                    break;
                }
            }
        }
        for m in msgs {
            self.accept_install_msg(m);
        }
        if gone {
            self.install_rx = None;
            if matches!(
                self.crash.install,
                InstallState::Running { .. } | InstallState::Verifying
            ) {
                self.crash.install =
                    InstallState::Failed("The installer or CDB check ended unexpectedly".into());
            }
        }
    }

    fn accept_install_msg(&mut self, msg: InstallMsg) {
        let d = i18n::t(self.language);
        match msg {
            InstallMsg::Line(line) => {
                self.dump_manager.setup_line(&line);
                let (stage, pct) = crash_dump::install_progress_of_line(&line);
                if let InstallState::Running { stage: s, percent } = &mut self.crash.install {
                    if let Some(st) = stage
                        && st > *s
                    {
                        *s = st;
                        *percent = None;
                    }
                    if *s == crash_dump::InstallStage::Downloading && pct.is_some() {
                        *percent = pct;
                    }
                }
                if self.crash.install_log.len() < 400 {
                    self.crash.install_log.push(line);
                }
            }
            InstallMsg::Done(result) => {
                self.dump_manager.setup_line(&result.exit_text);
                push_journal(
                    &mut self.journal,
                    format!("Debugger · Microsoft.WinDbg · {}", result.exit_text),
                );
                self.crash
                    .install_log
                    .push(format!("result: {}", result.exit_text));
                self.crash.install_error = (!result.success).then_some(result.exit_text);
                self.crash.install = InstallState::Verifying;
            }
            InstallMsg::Verified(check) => {
                use crate::dump_manager::analyzer::AnalyzerCheck;
                self.install_rx = None;
                let problem = match &check {
                    AnalyzerCheck::Ready { version, .. } => {
                        push_journal(
                            &mut self.journal,
                            format!("Debugger · Microsoft CDB {version} · verified · exit 0"),
                        );
                        self.crash
                            .install_log
                            .push(format!("cdb -version: {version} (exit 0)"));
                        None
                    }
                    AnalyzerCheck::Missing => Some(d.windbg_not_found.to_owned()),
                    AnalyzerCheck::Damaged { reason, .. } | AnalyzerCheck::Unavailable(reason) => {
                        Some(reason.clone())
                    }
                };
                self.dump_manager.apply_analyzer_check(check);
                let install_error = self.crash.install_error.take();
                let problem =
                    problem.or_else(|| self.dump_manager.setup_problem(install_error.as_deref()));
                self.crash.install = match problem {
                    None => InstallState::Succeeded,
                    Some(problem) => {
                        let reason = install_error
                            .map_or_else(|| problem.clone(), |exit| format!("{exit} · {problem}"));
                        push_journal(
                            &mut self.journal,
                            d.journal_crash_install_failed_fmt
                                .replace("{error}", &reason),
                        );
                        self.crash.install_log.push(format!("CDB: {problem}"));
                        InstallState::Failed(reason)
                    }
                };
            }
        }
    }

    /// Re-detects the debugger after an explicit install click (the official
    /// winget install runs in its own visible window, so its end is not
    /// observable): one inventory re-scan every 20 s for up to 10 minutes,
    /// stopping as soon as the debugger is found.
    fn poll_crash_redetect(&mut self) {
        let Some((launched, last)) = self.crash_redetect else {
            return;
        };
        let installed = matches!(
            &self.crash.inventory,
            Some(Ok(crash_dump::Inventory {
                debugger: crash_dump::DebuggerStatus::Installed { .. },
                ..
            }))
        );
        if installed || launched.elapsed() > Duration::from_secs(600) {
            self.crash_redetect = None;
            return;
        }
        if self.crash_rx.is_none() && last.elapsed() >= Duration::from_secs(20) {
            self.crash_redetect = Some((launched, Instant::now()));
            self.start_crash_scan();
        }
    }

    /// v1.0 item 8: READ indicator state (Idle / Reading + elapsed / Error).
    fn sensor_read_vm(&self) -> crate::ui::vm::SensorReadVm {
        use crate::ui::vm::SensorReadVm;
        if self.sensors_rx.is_some() {
            return SensorReadVm::Reading {
                elapsed_s: self
                    .sensors_started
                    .map(|t| t.elapsed().as_secs())
                    .unwrap_or(0),
            };
        }
        if self.powerlab_started && self.powerlab.waiting() {
            return SensorReadVm::Reading {
                elapsed_s: self.powerlab.startup_elapsed(),
            };
        }
        if let Some(message) = self.powerlab.error() {
            return SensorReadVm::Error {
                message: message.into(),
            };
        }
        match &self.sensors_error {
            Some(m) => SensorReadVm::Error { message: m.clone() },
            None => SensorReadVm::Idle,
        }
    }

    /// The sensor read ended: success clears the indicator, a lost worker
    /// or a snapshot where every provider failed is an ERROR state.
    #[cfg(test)]
    fn finish_sensor_read(&mut self, snap: Option<&sensors::Snapshot>) {
        self.sensors_started = None;
        self.sensors_error = match snap {
            None => Some("sensor reader ended without a result".into()),
            Some(s) => s.failure_reason(),
        };
    }

    #[cfg(test)]
    fn poll_sensors(&mut self) {
        let Some(rx) = &self.sensors_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(snap) => {
                self.sensors_rx = None;
                self.finish_sensor_read(Some(&snap));
                self.sensors = Some(snap.clone());
                if let Some(index) = self.sensor_reports.iter().position(|r| !r.saved) {
                    self.save_sensor_package(index, snap);
                }
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.sensors_rx = None;
                self.finish_sensor_read(None);
                let snapshot = sensors::Snapshot {
                    captured_at: local_iso(sysinfo::local_time()),
                    providers: vec![sensors::ProviderReport {
                        provider: sensors::Provider::CollectorRuntime,
                        state: sensors::ProviderState::ProviderError,
                        detail: self.sensors_error.clone().unwrap_or_default(),
                    }],
                    ..Default::default()
                };
                self.accept_sensors(snapshot.clone());
                if let Some(index) = self.sensor_reports.iter().position(|r| !r.saved) {
                    self.save_sensor_package(index, snapshot);
                }
            }
        }
    }

    /// The sensor snapshot plus the storage temperatures WinStateDiag
    /// already holds (NVMe Health — the authoritative disk temperature —
    /// and the SATA Storage Reliability counters), so no contradictory
    /// duplicate SSD temperature is shown.
    /// Drive-reported (warning, critical) temperature of the disk named by
    /// a sensor label (NVMe Identify WCTEMP / CCTEMP); (None, None) when the
    /// drive reports none.
    fn disk_temp_thresholds(&self, label: &str) -> (Option<f64>, Option<f64>) {
        let base = match label.rsplit_once(" #") {
            Some((b, n)) if n.chars().all(|c| c.is_ascii_digit()) => b,
            _ => label,
        };
        let key = sensors::disk_key(base);
        self.nvme_health
            .values()
            .find(|h| sensors::disk_key(&h.model) == key)
            .map(|h| (h.temp_warning_c, h.temp_critical_c))
            .unwrap_or((None, None))
    }

    fn sensors_with_storage(&self) -> Option<sensors::Snapshot> {
        self.sensors
            .clone()
            .map(|snapshot| self.add_storage_temperatures(snapshot))
    }

    fn add_storage_temperatures(&self, mut snap: sensors::Snapshot) -> sensors::Snapshot {
        let mut keys: Vec<&String> = self.nvme_health.keys().collect();
        keys.sort();
        for k in keys {
            let h = &self.nvme_health[k];
            let reading = |provider, value: f64, id: String| sensors::Sensor {
                provider,
                hw_id: format!("disk/{}", h.disk_index),
                hw_name: h.model.clone(),
                category: sensors::HwCategory::Storage,
                sensor_id: id,
                name: "Temperature".into(),
                kind: sensors::SensorKind::Temperature,
                value,
                min: value,
                max: value,
                samples: 1,
                critical_consecutive: 0,
                confidence: if provider == sensors::Provider::NvmeHealth {
                    sensors::Confidence::High
                } else {
                    sensors::Confidence::Medium
                },
                timestamp: h.captured_at.clone(),
            };
            if let Some(t) = h.smart.as_ref().and_then(|s| s.composite_temperature_c())
                && sensors::plausible(sensors::SensorKind::Temperature, f64::from(t))
            {
                snap.sensors.push(reading(
                    sensors::Provider::NvmeHealth,
                    f64::from(t),
                    format!("nvme/{}/composite", h.disk_index),
                ));
            }
            if let Some(t) = h.reliability.as_ref().and_then(|r| r.temperature_c)
                && sensors::plausible(sensors::SensorKind::Temperature, t)
            {
                snap.sensors.push(reading(
                    sensors::Provider::StorageReliability,
                    t,
                    format!("storrel/{}", h.disk_index),
                ));
            }
        }
        // v1.0: SATA disks (HDDs too) from the read-only ATA SMART scan, so
        // every physical disk is an expected row of the sensor matrix.
        for a in self.ata_scan.iter().flatten() {
            if let Some(t) = a.smart.temperature_c() {
                let v = f64::from(t);
                snap.sensors.push(sensors::Sensor {
                    provider: sensors::Provider::AtaSmart,
                    hw_id: format!("disk/{}", a.index),
                    hw_name: a.model.clone(),
                    category: sensors::HwCategory::Storage,
                    sensor_id: format!("ata/{}/194", a.index),
                    name: "Temperature".into(),
                    kind: sensors::SensorKind::Temperature,
                    value: v,
                    min: v,
                    max: v,
                    samples: 1,
                    critical_consecutive: 0,
                    confidence: sensors::Confidence::High,
                    timestamp: snap.captured_at.clone(),
                });
            }
        }
        snap
    }

    fn start_gpo_check(&mut self) {
        self.request_collector("gpo");
        if self.gpo_rx.is_none() {
            self.claim_package("gpo");
        }
        #[cfg(windows)]
        if self.reference.is_none() && !cfg!(test) && self.gpo_rx.is_none() {
            let reference_dir = crate::app_paths::data_root(&exe_dir()).join("Reference");
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(gpo_admx::collect(PS_HOST, &reference_dir));
            });
            self.gpo_rx = Some(rx);
        }
    }

    fn poll_gpo(&mut self) {
        let Some(rx) = &self.gpo_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(res) => {
                self.gpo_rx = None;
                self.accept_gpo(res);
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => self.gpo_rx = None,
        }
    }

    fn accept_gpo(&mut self, res: Result<gpo_admx::GpoInputs, String>) {
        let d = i18n::t(self.language);
        match res {
            Ok(inputs) => {
                let result = gpo_admx::classify(&inputs);
                let stamp = evidence_stamp(sysinfo::local_time());
                let json = gpo_admx::to_json(&inputs, &result);
                let txt = gpo_text(&inputs, &result);
                push_journal(
                    &mut self.journal,
                    d.journal_gpo_fmt.replace("{status}", result.status.code()),
                );
                self.contribute_evidence(
                    "gpo",
                    d.module_gpo,
                    vec![
                        EvidenceFile::new(
                            gpo_admx::evidence_name(&stamp, "json"),
                            json.into_bytes(),
                        ),
                        EvidenceFile::new(gpo_admx::evidence_name(&stamp, "txt"), txt),
                    ],
                );
                self.gpo = Some(Ok((inputs, result)));
            }
            Err(e) => self.gpo = Some(Err(e)),
        }
    }

    // ---- view models ----------------------------------------------------

    fn crash_vm(&self) -> CrashVm {
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        let busy = self.crash.busy != CrashBusy::Idle
            || self.dump_manager.busy()
            || matches!(
                self.crash.install,
                InstallState::Running { .. } | InstallState::Verifying
            );
        let (headline, tone) = match (&self.crash.busy, &self.crash.inventory) {
            (CrashBusy::Scanning, _) => (d.crash_scanning.to_string(), Tone::Running),
            (CrashBusy::Analyzing, _) => (d.crash_analyzing.to_string(), Tone::Running),
            (_, None) => (d.crash_not_scanned.to_string(), Tone::Idle),
            (_, Some(Err(_))) => (d.crash_scan_failed.to_string(), Tone::Warning),
            // v0.4.5: one consistent wording — a BSOD is only claimed with
            // a BugCheck; an unexpected shutdown alone says so.
            (_, Some(Ok(inv))) => match inv.state() {
                crash_dump::CrashState::NoCrashes if inv.unexpected_shutdowns > 0 => {
                    (d.crash_unexpected_only.to_string(), Tone::Warning)
                }
                // v1.1 RC: nothing found but a source was unreadable —
                // "no dumps / no events" is not "no crashes".
                crash_dump::CrashState::NoCrashes if inv.is_incomplete_none() => {
                    (d.crash_incomplete.to_string(), Tone::Warning)
                }
                crash_dump::CrashState::NoCrashes => (d.crash_none.to_string(), Tone::Success),
                crash_dump::CrashState::BugcheckNoDump => {
                    (d.crash_no_dump.to_string(), Tone::Warning)
                }
                crash_dump::CrashState::DumpsFound => (
                    d.crash_found_fmt.replace(
                        "{status}",
                        &self
                            .crash
                            .analyses
                            .first()
                            .map(|a| {
                                if a.explain(ru).confirmed {
                                    hardware_ui_text(ru, "Сбой подтверждён", "Crash confirmed")
                                        .into()
                                } else {
                                    hardware_ui_text(ru, "Анализ неполный", "Analysis incomplete")
                                        .into()
                                }
                            })
                            .unwrap_or_else(|| d.crash_analysis_pending.to_string()),
                    ),
                    Tone::Warning,
                ),
            },
        };
        let mut debugger = match &self.crash.inventory {
            Some(Ok(inv)) => inv.debugger.clone(),
            Some(Err(e)) => crash_dump::DebuggerStatus::Error(e.clone()),
            None => crash_dump::DebuggerStatus::NotInstalled,
        };
        // v1.1 WinDbg status: installed + backend ready / not found / needs
        // a check — never "not installed" before any detection ran.
        if let Some(current) = self.dump_manager.debugger_status() {
            debugger = current.clone();
        }
        let inventory_known = matches!(self.crash.inventory, Some(Ok(_)));
        let mut rows = Vec::new();
        match self.crash.analyses.first() {
            Some(a) => {
                let result = a.explain(ru);
                rows.push(InfoRow::new("", result.happened, Tone::Warning));
                rows.push(InfoRow::new("", result.cause, Tone::Idle));
                rows.push(InfoRow::new(
                    "",
                    format!(
                        "{} · {}",
                        hardware_ui_text(ru, "Уверенность в причине", "Cause confidence"),
                        result.confidence
                    ),
                    Tone::Idle,
                ));
                rows.push(InfoRow::new("", result.next, Tone::Idle));
            }
            None => {
                if let Some(Ok(inv)) = &self.crash.inventory {
                    if let Some(b) = inv.bugchecks.first() {
                        rows.push(InfoRow::new(
                            d.crash_row_bugcheck,
                            format!("0x{:08X} · {}", b.code, b.time.replace('T', " ")),
                            Tone::Warning,
                        ));
                    }
                    if let Some(dmp) = inv.dumps.first() {
                        rows.push(InfoRow::new(
                            d.crash_row_dump,
                            format!("{} · {}", dmp.name, dmp.modified.replace('T', " ")),
                            Tone::Idle,
                        ));
                    }
                }
                rows.push(InfoRow::new("", d.crash_no_analysis, Tone::Idle));
            }
        }
        if self.crash.analyses.is_empty()
            && let Some(Ok(inv)) = &self.crash.inventory
            && let Some((_, v)) = crash_dump::incident_verdicts(inv, &self.crash.analyses).first()
        {
            rows.push(InfoRow::new(
                d.crash_row_incident,
                v.headline_localized(ru),
                if v.hang_confirmed || v.bsod_registered {
                    Tone::Warning
                } else {
                    Tone::Idle
                },
            ));
        }
        // v1.0 item 40: the same counters as Details / export / evidence.
        let counts = match &self.crash.inventory {
            Some(Ok(inv)) => {
                let c = crate::crash_report::Counters::of(inv);
                let line = d
                    .crash_counts_fmt
                    .replace("{s}", &c.unexpected_shutdowns.to_string())
                    .replace("{b}", &c.bugchecks.to_string())
                    .replace("{d}", &c.dumps.to_string());
                // v1.1: every result says when / how it was produced.
                match &self.crash.inventory_checked {
                    Some(stamp) => format!("{line} · {}", stamp.caption(d)),
                    None => line,
                }
            }
            _ => String::new(),
        };
        CrashVm {
            windbg: self.dump_manager.compact_status(ru),
            newer: self.dump_manager.has_update(),
            overview: self.dump_manager.counters(),
            recent: self.dump_manager.recent_incidents(ru),
            headline,
            tone,
            counts,
            analyzer: self.analyzer_button_vm(),
            busy,
            // v1.0 Startup Idle: before any inventory the click scans first.
            can_analyze: self.crash.inventory.is_none()
                || (matches!(debugger, crash_dump::DebuggerStatus::Installed { .. })
                    && matches!(&self.crash.inventory, Some(Ok(inv)) if !inv.analysis_queue().is_empty())),
            has_details: inventory_known || !self.crash.analyses.is_empty(),
            rows,
            analysis: self.analysis_progress_vm(),
            outcome: crash_dump::analysis_outcome(&self.crash.analyses)
                .filter(|_| self.crash.busy == CrashBusy::Idle)
                .map(|o| match o {
                    crash_dump::AnalysisOutcome::Completed => {
                        (d.crash_outcome_ok.to_string(), Tone::Success)
                    }
                    crash_dump::AnalysisOutcome::CompletedIncomplete => {
                        (d.crash_outcome_incomplete.to_string(), Tone::Warning)
                    }
                    crash_dump::AnalysisOutcome::Failed => {
                        (d.crash_outcome_failed.to_string(), Tone::Error)
                    }
                }),
            install: self.install_vm(),
        }
    }

    /// v1.0 running analysis: real stages (done / active / pending), the
    /// elapsed time and the symbol-download note. No percentage.
    fn analysis_progress_vm(&self) -> Option<AnalysisProgressVm> {
        let p = self.crash.progress.as_ref()?;
        if self.crash.busy != CrashBusy::Analyzing {
            return None;
        }
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        let stages = crash_dump::AnalysisStage::ALL
            .iter()
            .map(|s| {
                let mark = match s.cmp(&p.stage) {
                    std::cmp::Ordering::Less => StageMark::Done,
                    std::cmp::Ordering::Equal => StageMark::Active,
                    std::cmp::Ordering::Greater => StageMark::Pending,
                };
                (s.text(ru).to_string(), mark)
            })
            .collect();
        let secs = p.started.elapsed().as_secs();
        Some(AnalysisProgressVm {
            stages,
            elapsed: format!("{:02}:{:02}", secs / 60, secs % 60),
            note: p
                .symbols_downloading
                .then(|| d.crash_symbols_download.to_string()),
            dump_label: d
                .crash_dump_of_fmt
                .replace("{i}", &(p.dump_index + 1).to_string())
                .replace("{n}", &p.dump_total.to_string())
                .replace("{name}", &p.dump_name),
        })
    }

    /// v1.0 embedded installer status (above the install button).
    fn analyzer_button_vm(&self) -> crate::ui::vm::AnalyzerButtonVm {
        use crate::{dump_manager::analyzer::AnalyzerCheck, ui::vm::AnalyzerButtonVm as Button};
        let ru = self.language == Language::Ru;
        match &self.crash.install {
            InstallState::Running { stage, percent } => {
                return Button::Progress {
                    label: stage.text(ru).to_owned(),
                    percent: *percent,
                };
            }
            InstallState::Verifying => {
                return Button::Progress {
                    label: hardware_ui_text(ru, "Проверка CDB…", "Checking CDB…").into(),
                    percent: None,
                };
            }
            InstallState::Failed(reason)
                if !matches!(
                    self.dump_manager.analyzer_check(),
                    Some(AnalyzerCheck::Ready { .. })
                ) =>
            {
                return Button::Failed(reason.clone());
            }
            _ => {}
        }
        match self.dump_manager.analyzer_check() {
            Some(AnalyzerCheck::Ready { .. }) => Button::Ready,
            Some(AnalyzerCheck::Missing) => Button::Missing,
            Some(AnalyzerCheck::Damaged { reason, .. }) => Button::Damaged(reason.clone()),
            Some(AnalyzerCheck::Unavailable(reason)) => Button::Unavailable(reason.clone()),
            None => Button::Check,
        }
    }

    fn install_vm(&self) -> Option<InstallVm> {
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        let lines = |current: Option<crash_dump::InstallStage>, all_done: bool| {
            [
                crash_dump::InstallStage::Preparing,
                crash_dump::InstallStage::Downloading,
                crash_dump::InstallStage::Installing,
                crash_dump::InstallStage::Verifying,
            ]
            .iter()
            .map(|s| {
                let mark = if all_done {
                    StageMark::Done
                } else {
                    match current.map(|c| s.cmp(&c)) {
                        Some(std::cmp::Ordering::Less) => StageMark::Done,
                        Some(std::cmp::Ordering::Equal) => StageMark::Active,
                        _ => StageMark::Pending,
                    }
                };
                (s.text(ru).to_string(), mark)
            })
            .collect::<Vec<_>>()
        };
        let vm = |lines, percent, running, failed, succeeded, status: String| InstallVm {
            title: d.install_title.to_string(),
            lines,
            percent,
            running,
            failed,
            succeeded,
            status,
        };
        // v1.0 item 41: an installed, usable analyzer is shown as such
        // whatever an earlier install attempt reported.
        let usable = matches!(
            self.dump_manager.analyzer_check(),
            Some(crate::dump_manager::analyzer::AnalyzerCheck::Ready { .. })
        );
        if usable && matches!(self.crash.install, InstallState::Failed(_)) {
            return Some(vm(
                lines(None, true),
                None,
                false,
                false,
                true,
                d.install_installed.to_string(),
            ));
        }
        match &self.crash.install {
            InstallState::Idle => None,
            InstallState::Running { stage, percent } => Some(vm(
                lines(Some(*stage), false),
                *percent,
                true,
                false,
                false,
                String::new(),
            )),
            InstallState::Verifying => Some(vm(
                lines(Some(crash_dump::InstallStage::Verifying), false),
                None,
                true,
                false,
                false,
                String::new(),
            )),
            InstallState::Succeeded => Some(vm(
                lines(None, true),
                None,
                false,
                false,
                true,
                d.install_installed.to_string(),
            )),
            InstallState::Failed(e) => Some(vm(
                Vec::new(),
                None,
                false,
                true,
                false,
                format!("{} ({e})", d.install_failed),
            )),
        }
    }

    fn sensors_vm(&self) -> SensorsVm {
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        let busy = self.sensors_rx.is_some() || (self.powerlab_started && self.powerlab.waiting());
        let aida = self
            .powerlab
            .aida_status()
            .map(|(status, reason)| b3_aida_vm(status, reason, ru));
        let Some(snap) = self.sensors_with_storage() else {
            return SensorsVm {
                aida,
                highlights: self.powerlab.b3_highlights(),
                cooling: Vec::new(),
                board_voltages: Vec::new(),
                dimm_temperatures: Vec::new(),
                matrix: Vec::new(),
                refs: Vec::new(),
                temps: Vec::new(),
                rails: Vec::new(),
                power_state: if busy {
                    d.sensors_reading
                } else {
                    d.sensors_not_read
                }
                .into(),
                power_tone: if busy { Tone::Running } else { Tone::Idle },
                power_message: String::new(),
                power: Vec::new(),
                fans: Vec::new(),
                status_line: String::new(),
                busy,
                has_data: false,
                read: self.sensor_read_vm(),
                hardware: self.hardware_support_vm(),
            };
        };
        let sum = sensors::summarize(&snap.sensors);
        let level_tone = |l: sensors::ReadingLevel| match l {
            sensors::ReadingLevel::Unknown => Tone::Idle,
            sensors::ReadingLevel::Normal => Tone::Success,
            sensors::ReadingLevel::Near => Tone::Warning,
            sensors::ReadingLevel::Critical => Tone::Error,
        };
        // v0.4.5: CPU (core average), GPU, hotspot, board, PCH, RAM, disks —
        // never per-core values. References only where reliably known.
        let temps = sum
            .temps
            .iter()
            .filter(|c| sensors::on_dashboard(&c.role))
            .map(|c| {
                let (level, reference) = match &c.role {
                    sensors::Role::DiskTemp(_) => {
                        let (w, cr) = self.disk_temp_thresholds(&c.label);
                        (
                            sensors::disk_temp_level(c.value, w, cr),
                            sensors::disk_reference(w, cr)
                                .unwrap_or_else(|| d.sensors_ref_none.to_string()),
                        )
                    }
                    _ => (
                        sensors::ReadingLevel::Unknown,
                        d.sensors_ref_none.to_string(),
                    ),
                };
                SensorChip::new(
                    sensor_label(&c.role, &c.label, d),
                    format!("{:.0}°C", c.value),
                    level_tone(level),
                )
                .with_ref(reference)
            })
            .collect();
        let mut rails: Vec<SensorChip> = sum
            .rails
            .iter()
            .map(|(rail, c, st)| {
                SensorChip::new(
                    rail.label(),
                    format!("{:.2} V", c.value),
                    level_tone(sensors::rail_level(*st)),
                )
                .with_ref(sensors::rail_reference(*rail))
            })
            .collect();
        rails.extend(sum.dynamic_voltages.iter().take(3).map(|c| {
            SensorChip::new(
                sensor_label(&c.role, &c.label, d),
                format!("{:.3} V", c.value),
                Tone::Idle,
            )
            .with_ref(self.sensor_reference(c, d))
        }));
        let power = sum
            .power
            .iter()
            .filter(|c| sensors::on_dashboard(&c.role))
            .map(|c| {
                SensorChip::new(
                    sensor_label(&c.role, &c.label, d),
                    sensors::power_text(c.value),
                    Tone::Idle,
                )
                .with_ref(d.sensors_ref_none)
            })
            .collect();
        let fans = sum
            .fans
            .iter()
            .filter(|c| sensors::on_dashboard(&c.role))
            .map(|c| {
                SensorChip::new(
                    sensor_label(&c.role, &c.label, d),
                    format!("{:.0} RPM", c.value),
                    Tone::Idle,
                )
            })
            .collect();
        let ps = sum.power_status();
        let mut status = vec![snap.state().code().to_string()];
        if let Some(p) = snap.main_provider() {
            status.push(p.short().to_string());
        }
        if let Some(r) = snap.providers.iter().find(|r| {
            r.provider == sensors::Provider::LhmInternal
                && r.state != sensors::ProviderState::Available
        }) {
            status.push(format!("LHM: {}", r.state.code()));
        }
        if !sum.mismatches.is_empty() {
            status.push(d.sensors_mismatch.to_string());
        }
        let (mut matrix, refs) =
            sensor_matrix(&sum, &|label: &str| self.disk_temp_thresholds(label), d);
        let mut cooling_sensors: Vec<_> = snap
            .sensors
            .iter()
            .filter(|sensor| sensor.kind == sensors::SensorKind::Fan)
            .collect();
        cooling_sensors.sort_by_key(|sensor| {
            (
                sensor.provider != sensors::Provider::Aida64,
                sensor.category == sensors::HwCategory::Gpu,
            )
        });
        let cooling: Vec<_> = cooling_sensors
            .into_iter()
            .map(|sensor| b3_reading(sensor, ru))
            .collect();
        let board_voltages = snap
            .sensors
            .iter()
            .filter(|sensor| {
                sensor.kind == sensors::SensorKind::Voltage
                    && sensor.category == sensors::HwCategory::Motherboard
                    && crate::power::Rail::from_sensor_name(&sensor.name).is_none()
            })
            .map(|sensor| b3_reading(sensor, ru))
            .collect();
        let dimm_temperatures = snap
            .sensors
            .iter()
            .filter(|sensor| {
                sensor.kind == sensors::SensorKind::Temperature
                    && sensor.category == sensors::HwCategory::Memory
            })
            .map(|sensor| b3_reading(sensor, ru))
            .collect();
        let aida_b3 = append_aida_b3(&snap, &mut matrix);
        self.powerlab.append_stale_b3(&mut matrix, ru);
        SensorsVm {
            aida,
            highlights: self.powerlab.b3_highlights(),
            board_voltages,
            dimm_temperatures,
            has_data: !sum.is_empty() || aida_b3 || !cooling.is_empty(),
            cooling,
            matrix,
            refs,
            temps,
            rails,
            power_state: if self.powerlab.owns_reader() {
                rpt(ru, "Опрос выполняется", "Sampling")
            } else {
                rpt(ru, "Последняя выборка", "Last sample")
            }
            .into(),
            power_tone: if ps == sensors::PowerStatus::Critical {
                Tone::Error
            } else if self.powerlab.owns_reader() {
                Tone::Running
            } else {
                Tone::Idle
            },
            power_message: if ps == sensors::PowerStatus::Critical {
                ps.message(ru).into()
            } else {
                self.powerlab
                    .last_sample_caption(ru)
                    .unwrap_or_else(|| snap.captured_at.clone())
            },
            power,
            fans,
            status_line: status.join(" · "),
            busy,
            read: self.sensor_read_vm(),
            hardware: self.hardware_support_vm(),
        }
    }

    fn gpo_vm(&self) -> GpoVm {
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        let busy = self.gpo_rx.is_some();
        match &self.gpo {
            None => GpoVm {
                status: if busy { d.gpo_running } else { d.gpo_not_run }.to_string(),
                tone: if busy { Tone::Running } else { Tone::Idle },
                rows: Vec::new(),
                busy,
                has_result: false,
            },
            // v1.1 UI contract: a failed check is ERROR (red) or ACCESS
            // DENIED (amber) with its reason — never NO DATA, never OK.
            Some(Err(e)) => {
                let denied = gpo_access_denied(e);
                GpoVm {
                    status: format!(
                        "{}: {}",
                        if denied {
                            d.gpo_access_denied
                        } else {
                            d.gpo_error
                        },
                        e.lines().next().unwrap_or_default()
                    ),
                    tone: if denied { Tone::Warning } else { Tone::Error },
                    rows: vec![InfoRow::new("", e.clone(), Tone::Idle)],
                    busy,
                    has_result: false,
                }
            }
            Some(Ok((i, r))) => {
                let store = i.central.as_ref().filter(|c| c.exists).unwrap_or(&i.local);
                let lang = if i.ui_language.is_empty() {
                    "en-US"
                } else {
                    &i.ui_language
                };
                let central = if !i.domain_joined {
                    d.gpo_standalone.to_string()
                } else if !i.sysvol_reachable {
                    d.gpo_unreachable.to_string()
                } else if i.central.as_ref().is_some_and(|c| c.exists) {
                    d.gpo_found.to_string()
                } else {
                    d.gpo_not_found.to_string()
                };
                let tone_of = |s: gpo_admx::GpoStatus| gpo_status_tone(s);
                let tone = tone_of(r.status);
                // v1.0: Central Store and the LOCAL store are two verdicts;
                // a standalone PC is "not applicable" for the Central Store
                // but its local PolicyDefinitions health is still shown.
                // v1.1 UI contract: «НЕ ПРИМЕНИМО» is amber, never a green
                // OK — the local-store verdict stays in the text only.
                let (status, tone) = if i.domain_joined {
                    (r.status.text(ru).to_string(), tone)
                } else {
                    (
                        format!(
                            "{} · {}: {}",
                            r.status.text(ru),
                            d.gpo_local_short,
                            r.local_status.text(ru)
                        ),
                        match tone_of(r.local_status) {
                            Tone::Error => Tone::Error,
                            _ => Tone::Warning,
                        },
                    )
                };
                GpoVm {
                    status,
                    tone,
                    rows: vec![
                        InfoRow::new(
                            d.gpo_domain,
                            if i.domain.is_empty() {
                                "—".to_string()
                            } else {
                                i.domain.to_uppercase()
                            },
                            Tone::Idle,
                        ),
                        InfoRow::new(d.gpo_central, central, Tone::Idle),
                        InfoRow::new(
                            d.gpo_windows,
                            format!(
                                "{} ({})",
                                if i.windows_release.is_empty() {
                                    "?"
                                } else {
                                    &i.windows_release
                                },
                                i.windows_build
                            ),
                            Tone::Idle,
                        ),
                        InfoRow::new(d.gpo_templates, r.status.text(ru), tone),
                        InfoRow::new(d.gpo_admx, store.admx.len().to_string(), Tone::Idle),
                        InfoRow::new(
                            d.gpo_missing_adml,
                            if store.exists {
                                store.missing_adml(lang).len().to_string()
                            } else {
                                "—".into()
                            },
                            Tone::Idle,
                        ),
                    ],
                    busy,
                    has_result: true,
                }
            }
        }
    }

    fn system_state_vm(&self) -> SystemStateVm {
        let d = i18n::t(self.language);
        let hardware = self.system_state_vm_hardware_only();
        self.system_state_vm_with(d, hardware)
    }

    fn system_state_vm_hardware_only(&self) -> InfoRow {
        let d = i18n::t(self.language);
        let (hw, partial) = self.hardware_state();
        let hw_text = |t: Option<Tone>| match t {
            Some(Tone::Error) => d.state_critical,
            Some(Tone::Warning) => d.state_attention,
            Some(Tone::Success) => d.state_ok,
            _ => d.state_no_data,
        };
        if partial {
            return InfoRow::new(d.hw_state_label, d.state_partial, Tone::Idle);
        }
        InfoRow::new(d.hw_state_label, hw_text(hw), hw.unwrap_or(Tone::Idle))
    }

    /// v1.1 RC: worst hardware tone plus "partial": an OK is only an OK when
    /// every listed physical disk has a health verdict (SATA SMART / NVMe
    /// health); a rail reading or one healthy disk never stands in for an
    /// unread disk. ATTENTION / CRITICAL stand on their own evidence.
    fn hardware_state(&self) -> (Option<Tone>, bool) {
        let hw = self.hardware_worst_tone();
        let disks = self.smart_disk_rows();
        let sensors_covered = self.sensors_error.is_none()
            && self.sensors.as_ref().is_some_and(|s| {
                s.state() == sensors::ProviderState::Available
                    && s.sensors.iter().any(|v| {
                        v.category == sensors::HwCategory::Cpu
                            && v.kind == sensors::SensorKind::Temperature
                    })
            });
        let uncovered = !sensors_covered
            || self.sensors.as_ref().is_some_and(|s| {
                matches!(
                    sensors::summarize(&s.sensors).power_status(),
                    sensors::PowerStatus::CheckSensor
                )
            })
            || disks.is_empty()
            || disks
                .iter()
                .any(|(_, _, t)| matches!(t, Tone::Idle | Tone::Running));
        (hw, hw == Some(Tone::Success) && uncovered)
    }

    fn hardware_worst_tone(&self) -> Option<Tone> {
        // Hardware: sensors + storage correlation (never "computer healthy").
        let mut hw: Option<Tone> = None;
        let mut worst = |t: Tone| {
            let rank = |t: Tone| match t {
                Tone::Error => 3,
                Tone::Warning => 2,
                Tone::Success => 1,
                _ => 0,
            };
            if hw.is_none_or(|h| rank(t) > rank(h)) {
                hw = Some(t);
            }
        };
        // Only trusted rail readings count; CHECK SENSOR is not a finding.
        // v1.1 RC: after a failed re-read the previous snapshot is stale and
        // never keeps backing the hardware state.
        if let Some(snap) = self
            .sensors
            .as_ref()
            .filter(|_| self.sensors_error.is_none())
        {
            match sensors::summarize(&snap.sensors).power_status() {
                sensors::PowerStatus::Excellent => worst(Tone::Success),
                sensors::PowerStatus::Attention => worst(Tone::Warning),
                sensors::PowerStatus::Critical => worst(Tone::Error),
                sensors::PowerStatus::CheckSensor | sensors::PowerStatus::NoData => {}
            }
        }
        // v1.0: SATA SMART verdicts (the drive's own threshold / sector
        // counters; UNSUPPORTED is not a finding).
        for a in self.ata_scan.iter().flatten() {
            match a.smart.health() {
                "SMART: OK" => worst(Tone::Success),
                "SMART: THRESHOLD EXCEEDED" => worst(Tone::Error),
                h if h.starts_with("SMART: ATTENTION") => worst(Tone::Warning),
                _ => {}
            }
        }
        for a in self.assessments.values() {
            if let Some(c) = &a.classification {
                worst(match c.state {
                    storage_health::StorageState::StorageProblem => Tone::Error,
                    storage_health::StorageState::StorageAttention
                    | storage_health::StorageState::BenchmarkAnomalyCheck
                    | storage_health::StorageState::BenchmarkAnomalyRetest => Tone::Warning,
                    storage_health::StorageState::InsufficientData => Tone::Idle,
                    _ => Tone::Success,
                });
            }
        }
        // v1.1 RC: the NVMe health verdict shown in the SMART card counts
        // too (otherwise the card says OK while the state says NO DATA).
        for cand in &self.ssd_candidates {
            if nvme_health::is_ata_bus(&cand.disk.bus_type) {
                continue;
            }
            let id = storage_topology::physical_disk_identity(&cand.disk);
            if let Some(h) = self.nvme_health.get(&id) {
                match nvme_health::health_source_status(h).1 {
                    "OK" => worst(Tone::Success),
                    "ATTENTION" => worst(Tone::Warning),
                    "PROBLEM" => worst(Tone::Error),
                    _ => {}
                }
            }
        }
        hw
    }

    fn system_state_vm_with(&self, d: &i18n::Dict, hardware: InfoRow) -> SystemStateVm {
        // System: confirmed BSOD / unexpected shutdowns / hangs / driver
        // problems are never hidden behind a hardware "OK".
        let (code, _) = self.state_codes();
        let system = match code.as_str() {
            "ATTENTION_BSOD" => {
                let n = match &self.crash.inventory {
                    Some(Ok(inv)) => inv.bugchecks.len(),
                    _ => 0,
                };
                InfoRow::new(
                    d.sys_state_label,
                    d.sys_bsod_fmt.replace("{n}", &n.to_string()),
                    Tone::Warning,
                )
            }
            "ATTENTION_HANG" => InfoRow::new(d.sys_state_label, d.sys_hang, Tone::Warning),
            "ATTENTION_UNEXPECTED_SHUTDOWN" => {
                InfoRow::new(d.sys_state_label, d.sys_unexpected_shutdown, Tone::Warning)
            }
            "ATTENTION_DRIVER_PROBLEM" => {
                InfoRow::new(d.sys_state_label, d.sys_driver_problem, Tone::Warning)
            }
            "ATTENTION_DIAG" => InfoRow::new(
                d.sys_state_label,
                if self.language == Language::Ru {
                    "DIAG: выявлены проблемы"
                } else {
                    "DIAG: findings detected"
                },
                Tone::Warning,
            ),
            "HISTORICAL" => InfoRow::new(
                d.sys_state_label,
                if self.language == Language::Ru {
                    "Исторические события / контекст"
                } else {
                    "Historical events / context"
                },
                Tone::Idle,
            ),
            "OK" => InfoRow::new(d.sys_state_label, d.state_ok, Tone::Success),
            "PARTIAL" => InfoRow::new(d.sys_state_label, d.state_partial, Tone::Idle),
            _ => InfoRow::new(d.sys_state_label, d.state_no_data, Tone::Idle),
        };
        SystemStateVm {
            hardware,
            system,
            note: format!(
                "{}\n{}",
                d.system_state_note,
                self.state_reasons().join("\n")
            ),
        }
    }

    /// v1.1 UI contract: the finished-run ring is never green by default;
    /// it follows the same system / hardware state codes as the manifest
    /// (CRITICAL → red, ATTENTION → amber, PARTIAL / NO DATA → amber
    /// «неполные данные»; OK → green). Hardware counts only when selected.
    pub(crate) fn done_verdict(&self, d: &i18n::Dict) -> (&'static str, Tone) {
        if self.package_status.error
            || report_package::try_lock(&self.package)
                .is_some_and(|p| p.packaging_error().is_some())
        {
            return (
                if self.language == Language::Ru {
                    "Диагностика завершена; ошибка отчёта"
                } else {
                    "Diagnostics completed; report error"
                },
                Tone::Error,
            );
        }
        let (system, hardware) = self.state_codes();
        if matches!(
            crate::diag_state::repair_status(&self.state_reasons()),
            "REPAIR_FAILED" | "VERIFICATION_FAILED" | "REPAIR_BLOCKED"
        ) {
            return (
                if self.language == Language::Ru {
                    "Ошибка восстановления"
                } else {
                    "Repair needs attention"
                },
                Tone::Error,
            );
        }
        if matches!(
            crate::diag_state::execution_status(&system, &hardware, &self.state_reasons()),
            "ERROR" | "COMPLETED_WITH_ERRORS"
        ) {
            return (
                if self.language == Language::Ru {
                    "Ошибка диагностики"
                } else {
                    "Completed with execution errors"
                },
                Tone::Error,
            );
        }
        let hw = |codes: &[&str]| self.include_hardware && codes.contains(&hardware.as_str());
        if hw(&["CRITICAL"]) {
            (d.overall_status_done_problem, Tone::Error)
        } else if system.starts_with("ATTENTION") || hw(&["ATTENTION"]) {
            (d.overall_status_done_attention, Tone::Warning)
        } else if system != "OK" || hw(&["PARTIAL", "NO_DATA"]) {
            (d.overall_status_done_partial, Tone::Warning)
        } else {
            (d.overall_status_done, Tone::Success)
        }
    }

    /// v1.1 RC: Driver Audit finished for this report without gaps and the
    /// event evidence (when it ran) did not fail.
    fn system_basis_complete(&self) -> bool {
        let audit_ok = self.report_audit().is_some()
            && self
                .audit_view()
                .is_some_and(|r| r.coverage_gaps().is_empty());
        let events_ok = !matches!(self.event_evidence, Some(Err(_)))
            && !matches!(&self.event_evidence, Some(Ok((a, _))) if a.iter().any(|g| g.provider == "WinStateDiag.CollectionError"));
        audit_ok && events_ok && self.driver_last_error.is_none()
    }

    /// v1.0 machine-readable (system, hardware) state codes — two separate
    /// concepts: "Hardware state: OK" never means "computer healthy".
    fn diag_checks(&self) -> Vec<deep_checks::ExpcCheck> {
        let mut checks = self.expc_checks.clone();
        if let Some(error) = &self.driver_last_error {
            checks.push(deep_checks::ExpcCheck {
                key: "A5 collector".into(),
                status: "ERROR".into(),
                detail: error.clone(),
            });
        }
        // A completed A5 process can still contain failed collection queries.
        // Keep these separate from PnP findings, but expose the execution failure.
        if let Some(audit) = self.report_audit() {
            checks.extend(audit.errors.iter().map(|error| deep_checks::ExpcCheck {
                key: "A5 collection".into(),
                status: "ERROR".into(),
                detail: error.clone(),
            }));
        }
        for o in &self.repair_ui.verified {
            checks.retain(|c| !c.key.eq_ignore_ascii_case(o.check.key()));
            checks.push(deep_checks::ExpcCheck {
                key: o.check.key().into(),
                status: o.result.as_str().into(),
                detail: o.detail.clone(),
            });
        }
        for check in DeepCheck::ALL {
            if let Some(r) = self
                .repair_ui
                .reports
                .iter()
                .rev()
                .find(|r| r.plan.check == check)
            {
                checks.push(deep_checks::ExpcCheck {
                    key: format!("Ремонт {}", check.key()),
                    status: r.repair_status().into(),
                    detail: format!("{}: {}", r.status, r.message),
                });
            }
        }
        if let Some(error) = &self.repair_ui.evidence_error {
            checks.push(deep_checks::ExpcCheck {
                key: "Сведения о ремонте".into(),
                status: "ERROR".into(),
                detail: error.clone(),
            });
        }
        for outcome in &self.deep_check_results {
            if !checks
                .iter()
                .any(|c| c.key.eq_ignore_ascii_case(outcome.check.key()))
            {
                checks.push(deep_checks::ExpcCheck {
                    key: outcome.check.key().into(),
                    status: outcome.result.as_str().into(),
                    detail: outcome.detail.clone(),
                });
            }
        }
        checks
    }

    fn state_codes(&self) -> (String, String) {
        // v1.1: the manifest states of a client report never come from the
        // launch preflight (its results are display-only).
        let inv = self.report_inventory();
        let now = local_iso(sysinfo::local_time());
        let recent = |t: &str| crate::diag_state::recent(t, &now);
        let hang = inv.is_some_and(|inv| {
            crash_dump::incident_verdicts(inv, &self.crash.analyses)
                .iter()
                .any(|(i, v)| v.hang_confirmed && recent(&i.logged))
        });
        let driver_problem = self.report_audit().is_some()
            && self
                .audit_view()
                .is_some_and(|r| r.overall == Severity::Problem);
        let system = match inv {
            Some(inv) if inv.bugchecks.iter().any(|b| recent(&b.time)) => "ATTENTION_BSOD",
            _ if hang => "ATTENTION_HANG",
            Some(inv)
                if inv.unexpected_shutdowns > 0
                    && (inv.incidents.is_empty()
                        || inv.incidents.iter().any(|i| recent(&i.logged))) =>
            {
                "ATTENTION_UNEXPECTED_SHUTDOWN"
            }
            _ if driver_problem => "ATTENTION_DRIVER_PROBLEM",
            _ if self.report_audit().is_some()
                && self.audit_view().is_some_and(|a| {
                    a.overall == Severity::Warning
                        || a.software_findings
                            .iter()
                            .any(|e| e.severity >= Severity::Warning)
                }) =>
            {
                "ATTENTION_DIAG"
            }
            Some(inv)
                if (!inv.bugchecks.is_empty() || inv.unexpected_shutdowns > 0)
                    && self.system_basis_complete() =>
            {
                "HISTORICAL"
            }
            // v1.1 RC: "OK" needs a complete basis — a readable crash
            // inventory, a finished Driver Audit without collection gaps and
            // no failed event-evidence read; otherwise PARTIAL.
            Some(inv) if !inv.is_incomplete_none() && self.system_basis_complete() => "OK",
            Some(_) => "PARTIAL",
            None => "NO_DATA",
        };
        let hw = {
            let d = i18n::t(Language::En);
            let _ = d;
            match self.hardware_state() {
                (Some(Tone::Error), _) => "CRITICAL",
                (Some(Tone::Warning), _) => "ATTENTION",
                (Some(Tone::Success), true) => "PARTIAL",
                (Some(Tone::Success), false) => "OK",
                _ => "NO_DATA",
            }
        };
        (
            crate::diag_state::aggregate(system, &self.diag_checks()).code,
            hw.to_string(),
        )
    }

    fn state_reasons(&self) -> Vec<String> {
        let mut reasons = crate::diag_state::aggregate("OK", &self.diag_checks()).reasons;
        if let Some(inv) = self.report_inventory() {
            for b in &inv.bugchecks {
                reasons.push(format!(
                    "BSOD [{}]: {}",
                    if crate::diag_state::recent(&b.time, &local_iso(sysinfo::local_time())) {
                        "RECENT"
                    } else {
                        "HISTORICAL_OR_UNDATED"
                    },
                    b.time
                ));
            }
            if inv.unexpected_shutdowns > 0 {
                reasons.push(format!("SHUTDOWN [RECORDED; see event timestamps]: {} зарегистрированных событий; причина не установлена", inv.unexpected_shutdowns));
            }
            if !inv.notes.is_empty() {
                reasons.push(format!("CRASH [COVERAGE]: {}", inv.notes.join("; ")));
            }
        } else {
            reasons.push("CRASH [COVERAGE]: inventory unavailable".into());
        }
        if let Some(a) = self.audit_view().filter(|_| self.report_audit().is_some()) {
            reasons.push(format!(
                "A5 [{}]: {} records",
                a.verdict_code(),
                a.devices_scanned
            ));
            reasons.extend(
                a.coverage_gaps()
                    .into_iter()
                    .map(|s| format!("A5 [COVERAGE]: {s}")),
            );
            reasons.push(a.context_summary());
            for i in a.items.iter().filter(|i| !driver_audit::generic_absent(i)) {
                for e in &i.evidence {
                    reasons.push(format!(
                        "A5 [{}]: {}: {}",
                        if e.severity == Severity::Ok && i.status_code() != "OK" {
                            i.status_code()
                        } else {
                            e.severity.code()
                        },
                        i.device,
                        e.reason
                    ));
                }
            }
            for e in a
                .software_findings
                .iter()
                .chain(&a.unattributed)
                .chain(&a.expected_inactive)
            {
                reasons.push(format!(
                    "A5 [{}]: {}: {}",
                    e.severity.code(),
                    e.source,
                    e.reason
                ));
            }
        } else {
            reasons.push("A5 [COVERAGE]: audit unavailable".into());
        }
        if let Some(Ok((groups, _))) = &self.event_evidence {
            reasons.extend(
                groups
                    .iter()
                    .filter(|g| g.provider == "WinStateDiag.CollectionError")
                    .flat_map(|g| g.latest.iter().map(|m| format!("EVENTS [COVERAGE]: {m}"))),
            );
        }
        if let Some(s) = self.sensors_with_storage() {
            if !s.sensors.iter().any(|v| {
                v.category == sensors::HwCategory::Cpu && v.kind == sensors::SensorKind::Temperature
            }) {
                reasons.push("CPU TEMPERATURE [COVERAGE]: нет измерения".into());
            }
            reasons.push(format!(
                "SENSORS [{}]: {} readings",
                s.state().code(),
                s.sensors.len()
            ));
            for p in &s.providers {
                if p.state != sensors::ProviderState::Available {
                    reasons.push(format!(
                        "SENSORS [COVERAGE]: {} {} {}",
                        p.provider.code(),
                        p.state.code(),
                        p.detail
                    ));
                }
            }
        } else {
            reasons.push("SENSORS [COVERAGE]: no readings".into());
        }
        for (name, value, tone) in self.smart_disk_rows() {
            reasons.push(format!("STORAGE [{tone:?}]: {name}: {value}"));
        }
        if let Some(s) = self.sensors.as_ref() {
            for (rail, c, status) in sensors::summarize(&s.sensors).rails {
                if status != sensors::PowerStatus::Excellent {
                    reasons.push(format!("SENSOR [{}]: {} value={} min={} max={} confidence={:?}; repeated current critical={}",status.code(),rail.label(),c.value,c.min,c.max,c.confidence,c.critical_confirmed));
                }
            }
        }
        reasons
    }

    /// v1.0 item 11: SMART / NVMe block — one row PER PHYSICAL DISK
    /// ("Samsung … · NVMe · OK · 48°C", "TOSHIBA … #2 · SATA · OK"), never
    /// a bus/provider category as if it were a disk; then the selected NVMe
    /// disk's facts. Still reading → "Чтение…".
    fn smart_rows(&self) -> Vec<InfoRow> {
        let d = i18n::t(self.language);
        let disks = self.smart_disk_rows();
        // Same model twice → "#1" / "#2" (physical disks, not categories).
        let names: Vec<String> = disks.iter().map(|x| x.0.clone()).collect();
        let mut rows: Vec<InfoRow> = Vec::new();
        for (k, (name, value, tone)) in disks.into_iter().enumerate() {
            let total = names.iter().filter(|n| **n == name).count();
            let label = if total > 1 {
                let nth = names[..k].iter().filter(|n| **n == name).count() + 1;
                format!("{name} #{nth}")
            } else {
                name
            };
            rows.push(InfoRow::new(label, value, tone));
        }
        if rows.is_empty() {
            rows.push(InfoRow::new("", d.smart_no_disk, Tone::Idle));
        }
        rows.extend(self.selected_smart_rows());
        rows
    }

    /// v1.1 RC: one (name, value, tone) per physical disk — the SAME list
    /// feeds the SMART card and the hardware-state coverage check.
    fn smart_disk_rows(&self) -> Vec<(String, String, Tone)> {
        let d = i18n::t(self.language);
        let mut disks: Vec<(String, String, Tone)> = Vec::new();
        // NVMe disks (SSD candidates): their NVMe health record.
        for cand in &self.ssd_candidates {
            if nvme_health::is_ata_bus(&cand.disk.bus_type) {
                continue; // listed below from the ATA scan of every disk
            }
            let id = storage_topology::physical_disk_identity(&cand.disk);
            let (value, tone) = match self.nvme_health.get(&id) {
                Some(h) => {
                    let (_, status) = nvme_health::health_source_status(h);
                    let temp = nvme_health::temperature_provenance(h)
                        .map(|(c, _)| format!(" · {c:.0}°C"))
                        .unwrap_or_default();
                    let tone = match status {
                        "OK" => Tone::Success,
                        "ATTENTION" => Tone::Warning,
                        "PROBLEM" => Tone::Error,
                        _ => Tone::Idle,
                    };
                    (format!("{} · {status}{temp}", cand.disk.bus_type), tone)
                }
                None if self.assessments.get(&id).is_some_and(|a| a.health_pending) => (
                    format!("{} · {}", cand.disk.bus_type, d.smart_reading),
                    Tone::Running,
                ),
                None => (
                    format!("{} · {}", cand.disk.bus_type, d.smart_not_read),
                    Tone::Idle,
                ),
            };
            disks.push((sensors::disk_short(&cand.disk.model), value, tone));
        }
        // ATA / SATA disks (HDDs too) with their read-only SMART.
        match &self.ata_scan {
            Some(list) => {
                for a in list {
                    let health = a.smart.health().trim_start_matches("SMART: ").to_string();
                    let tone = match a.smart.health() {
                        "SMART: OK" => Tone::Success,
                        "SMART: THRESHOLD EXCEEDED" => Tone::Error,
                        h if h.starts_with("SMART: ATTENTION") => Tone::Warning,
                        _ => Tone::Idle,
                    };
                    let temp = a
                        .smart
                        .temperature_c()
                        .map(|t| format!(" · {t}°C"))
                        .unwrap_or_default();
                    disks.push((
                        sensors::disk_short(&a.model),
                        format!("{} · {health}{temp}", a.bus),
                        tone,
                    ));
                }
            }
            None if self.ata_rx.is_some() => disks.push((
                d.smart_sata_disks.to_string(),
                d.smart_reading.to_string(),
                Tone::Running,
            )),
            None => {}
        }
        disks
    }

    /// Facts of the selected NVMe disk (no verdict colours). The per-disk
    /// status line itself is in `smart_rows`.
    fn selected_smart_rows(&self) -> Vec<InfoRow> {
        let d = i18n::t(self.language);
        let Some(s) = self.selected_nvme_health().and_then(|h| h.smart.as_ref()) else {
            return Vec::new();
        };
        vec![
            InfoRow::new(
                d.nvme_critical_warning,
                s.critical_warning.to_string(),
                Tone::Idle,
            ),
            InfoRow::new(
                d.nvme_percentage_used,
                format!(
                    "{} % · {} {} % / {} %",
                    s.percentage_used,
                    d.nvme_available_spare,
                    s.available_spare_percent,
                    s.available_spare_threshold_percent
                ),
                Tone::Idle,
            ),
            InfoRow::new(
                d.nvme_media_errors,
                format!(
                    "{} · {} {}",
                    s.media_and_data_integrity_errors,
                    d.nvme_error_log_entries,
                    s.error_information_log_entries
                ),
                Tone::Idle,
            ),
        ]
    }

    // ---- detail windows ---------------------------------------------------

    #[cfg(test)]
    fn crash_details_window(&mut self, ctx: &egui::Context) {
        if !self.crash_details_open {
            return;
        }
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        let mut open = true;
        let status = self.crash_export_status.as_ref().map(|s| s.text(d));
        let text = self.crash_details_text();
        let folder_ok = self.final_report().is_ok();
        let mut act: Option<DetailsAct> = None;
        detail_window(
            ctx,
            "wsd_crash_details",
            d.crash_details_title,
            [1040.0, 820.0],
            &mut open,
            |ui| {
                let footer = if status.is_some() { 76.0 } else { 50.0 };
                egui::ScrollArea::vertical()
                    .id_salt("wsd_crash_details_scroll")
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - footer).max(120.0))
                    .show(ui, |ui| {
                        if !self.crash.analyses.is_empty() {
                            self.crash_explanation_ui(ui);
                            return;
                        }
                        if let Some(Ok(inv)) = &self.crash.inventory {
                            let report = crate::crash_report::build(inv, &self.crash.analyses, ru);
                            let verdicts = crash_dump::incident_verdicts(inv, &self.crash.analyses);
                            let timeline = crate::deep_checks::json::parse(&incidents::to_json(
                                &verdicts,
                                inv.unexpected_shutdowns,
                                &inv.live_kernel_reports,
                            ));
                            details::section_title(
                                ui,
                                if ru {
                                    "Краткий итог"
                                } else {
                                    "Summary"
                                },
                            );
                            ui.add(egui::Label::new(&report.state).wrap());
                            details::section_title(
                                ui,
                                if ru {
                                    "Найденные события"
                                } else {
                                    "Observed events"
                                },
                            );
                            ui.label(report.counters.line(ru));
                            details::section_title(
                                ui,
                                if ru {
                                    "Последний подтверждённый инцидент"
                                } else {
                                    "Last confirmed incident"
                                },
                            );
                            let last = timeline
                                .as_ref()
                                .and_then(|v| v.get("last_confirmed_incident"));
                            let field = |k| {
                                last.and_then(|v| v.get(k))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                            };
                            if field("timestamp").is_empty() {
                                ui.label(if ru {
                                    "Нет подтверждённой записи в доступной временной шкале"
                                } else {
                                    "No confirmed record in the available timeline"
                                });
                            } else {
                                ui.label(format!("{} · {}", field("timestamp"), field("kind")));
                            }
                            details::section_title(ui, if ru { "История" } else { "History" });
                            for row in &report.incidents {
                                ui.add(
                                    egui::Label::new(format!(
                                        "{} · {} · {}",
                                        row.time, row.kind, row.code
                                    ))
                                    .wrap(),
                                );
                            }
                            if report.incidents.is_empty() {
                                ui.label(d.crash_incident_none);
                            }
                            details::section_title(ui, "LiveKernelReports");
                            for r in &inv.live_kernel_reports {
                                ui.add(
                                    egui::Label::new(format!(
                                        "{} · {} · {} B",
                                        r.name, r.time, r.size
                                    ))
                                    .wrap(),
                                );
                            }
                            if inv.live_kernel_reports.is_empty() {
                                ui.label(if ru {
                                    "Файлы LiveKernelReports не найдены"
                                } else {
                                    "No LiveKernelReports files found"
                                });
                            }
                        }
                        egui::CollapsingHeader::new(if ru {
                            "Технические детали"
                        } else {
                            "Technical details"
                        })
                        .id_salt("wsd_crash_all_technical")
                        .default_open(false)
                        .show(ui, |ui| {
                            // v1.0 item 38: СОСТОЯНИЕ → ЧТО ОБНАРУЖЕНО →
                            // ИНЦИДЕНТЫ → ВЕРОЯТНАЯ ПРИЧИНА → ЧТО ПРОВЕРИТЬ,
                            // then the detailed dump analysis (raw collapsed).
                            if let Some(Ok(inv)) = &self.crash.inventory {
                                let r = crate::crash_report::build(inv, &self.crash.analyses, ru);
                                let level_col = match r.level {
                                    crate::crash_report::Level::Ok => c::GREEN_SUCCESS,
                                    crate::crash_report::Level::Info => c::TEXT_TITLE,
                                    crate::crash_report::Level::Attention => c::YELLOW_WARNING,
                                    crate::crash_report::Level::Problem => c::RED_ERROR,
                                };
                                details::section_title(ui, d.crash_sec_state);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&r.state)
                                            .strong()
                                            .size(15.0)
                                            .color(level_col),
                                    )
                                    .wrap(),
                                );
                                ui.label(
                                    RichText::new(crate::crash_report::debugger_line(
                                        &inv.debugger,
                                        ru,
                                    ))
                                    .color(c::TEXT_SECONDARY),
                                );
                                // v1.0 item 42: the analyzer install mini-journal
                                // (4–6 lines) right under the state; the full
                                // installer output stays collapsed at the end.
                                if !self.crash.install_log.is_empty() {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(d.install_log_title)
                                            .strong()
                                            .color(c::TEXT_TITLE),
                                    );
                                    for l in self.install_journal_lines() {
                                        ui.add(
                                            egui::Label::new(RichText::new(l).color(c::TEXT_BODY))
                                                .wrap(),
                                        );
                                    }
                                }
                                ui.add_space(6.0);
                                details::section_title(ui, d.crash_sec_found);
                                ui.label(
                                    RichText::new(format!("• {}", r.counters.line(ru)))
                                        .color(c::TEXT_SECONDARY),
                                );
                                for l in &r.found {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("• {l}")).color(c::TEXT_BODY),
                                        )
                                        .wrap(),
                                    );
                                }
                                ui.add_space(6.0);
                                details::section_title(ui, d.crash_sec_incidents);
                                if r.incidents.is_empty() {
                                    ui.label(
                                        RichText::new(d.crash_incident_none).color(c::TEXT_MUTED),
                                    );
                                } else {
                                    egui::Grid::new("wsd_crash_incident_table")
                                        .num_columns(5)
                                        .spacing(vec2(16.0, 4.0))
                                        .striped(true)
                                        .show(ui, |ui| {
                                            for h in d.crash_incident_header {
                                                ui.label(
                                                    RichText::new(h).strong().color(c::TEXT_TITLE),
                                                );
                                            }
                                            ui.end_row();
                                            for i in &r.incidents {
                                                for v in
                                                    [&i.time, &i.kind, &i.code, &i.dump, &i.cause]
                                                {
                                                    ui.label(RichText::new(v).color(c::TEXT_BODY));
                                                }
                                                ui.end_row();
                                            }
                                        });
                                }
                                ui.add_space(6.0);
                                details::section_title(ui, d.crash_sec_cause);
                                for l in &r.cause {
                                    ui.add(
                                        egui::Label::new(RichText::new(l).color(c::TEXT_PRIMARY))
                                            .wrap(),
                                    );
                                }
                                if !r.why.is_empty() {
                                    ui.add_space(6.0);
                                    details::section_title(ui, d.crash_sec_why);
                                    for l in &r.why {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("• {l}")).color(c::TEXT_BODY),
                                            )
                                            .wrap(),
                                        );
                                    }
                                }
                                ui.add_space(6.0);
                                details::section_title(ui, d.crash_sec_check);
                                for l in &r.checks {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("• {l}")).color(c::TEXT_PRIMARY),
                                        )
                                        .wrap(),
                                    );
                                }
                                ui.separator();
                            }
                            // v1.0 polish: the WinDbg technical data (per dump:
                            // fields, STACK_TEXT, lmvm, resolution, raw output)
                            // is one expandable section, closed by default.
                            if !self.crash.analyses.is_empty() {
                                egui::CollapsingHeader::new(
                                    RichText::new(d.crash_sec_dumps)
                                        .size(17.0)
                                        .strong()
                                        .color(c::TEXT_TITLE),
                                )
                                .id_salt("wsd_crash_windbg_technical")
                                .default_open(false)
                                .show(ui, |ui| {
                                    for (n, a) in self.crash.analyses.iter().enumerate() {
                                        details::section_title(
                                            ui,
                                            &format!(
                                                "{} — {} — {}",
                                                a.dump.name,
                                                a.status.code(),
                                                a.confidence.label(ru)
                                            ),
                                        );
                                        egui::Grid::new(("wsd_crash_kv", n))
                                            .num_columns(2)
                                            .spacing(vec2(14.0, 4.0))
                                            .striped(true)
                                            .show(ui, |ui| {
                                                for (k, v) in crash_analysis_rows(a, d, ru) {
                                                    ui.label(
                                                        RichText::new(k).color(c::TEXT_SECONDARY),
                                                    );
                                                    ui.add(egui::Label::new(v).wrap());
                                                    ui.end_row();
                                                }
                                            });
                                        if !a.parsed.stack_text.is_empty() {
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new("STACK_TEXT").color(c::TEXT_TITLE),
                                            );
                                            for line in &a.parsed.stack_text {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(line)
                                                            .monospace()
                                                            .size(11.5)
                                                            .color(c::TEXT_BODY),
                                                    )
                                                    .wrap(),
                                                );
                                            }
                                        }
                                        if let Some(m) = &a.module_info {
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new(format!("lmvm {}", m.module))
                                                    .color(c::TEXT_TITLE),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(
                                                        crash_dump::without_debugger_noise(&m.raw),
                                                    )
                                                    .monospace()
                                                    .size(11.5),
                                                )
                                                .wrap(),
                                            );
                                        }
                                        if let Some(r) = &a.resolution {
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new(d.crash_resolution_title)
                                                    .color(c::TEXT_TITLE),
                                            );
                                            for l in crash_dump::resolution_lines(r, ru) {
                                                ui.label(RichText::new(l).color(c::TEXT_BODY));
                                            }
                                        }
                                        if !a.linked.is_empty() {
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new(d.crash_row_driver)
                                                    .color(c::TEXT_TITLE),
                                            );
                                            for l in &a.linked {
                                                ui.label(format!(
                                                    "→ [{}] {} — {} ×{} {}",
                                                    l.status.code(),
                                                    l.device,
                                                    l.kind.code(),
                                                    l.count.max(1),
                                                    l.text
                                                ));
                                            }
                                        }
                                        if a.memory_test_recommended {
                                            ui.label(
                                                RichText::new(d.crash_memory_hint)
                                                    .color(c::YELLOW_WARNING),
                                            );
                                        }
                                        egui::CollapsingHeader::new(d.crash_raw_title)
                                            .id_salt(("wsd_crash_raw", n))
                                            .show(ui, |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&a.raw_output)
                                                            .monospace()
                                                            .size(11.0),
                                                    )
                                                    .wrap(),
                                                );
                                            });
                                        ui.separator();
                                    }
                                });
                            }
                            if let Some(Ok(inv)) = &self.crash.inventory {
                                // v0.4.5 freeze / hang incident timelines.
                                details::section_title(ui, d.crash_incidents_title);
                                let verdicts =
                                    crash_dump::incident_verdicts(inv, &self.crash.analyses);
                                if verdicts.is_empty() {
                                    ui.label(
                                        RichText::new(d.crash_incident_none).color(c::TEXT_MUTED),
                                    );
                                }
                                for (inc, v) in &verdicts {
                                    ui.label(
                                        RichText::new(v.headline_localized(ru)).strong().color(
                                            if v.hang_confirmed || v.bsod_registered {
                                                c::YELLOW_WARNING
                                            } else {
                                                c::TEXT_TITLE
                                            },
                                        ),
                                    );
                                    ui.label(
                                        RichText::new(crash_dump::incident_line(inc))
                                            .color(c::TEXT_SECONDARY),
                                    );
                                    for sig in &v.signals {
                                        ui.label(
                                            RichText::new(format!("  - {sig}"))
                                                .monospace()
                                                .size(12.0),
                                        );
                                    }
                                    if !inc.events.is_empty() {
                                        egui::CollapsingHeader::new(format!(
                                            "{} ({})",
                                            d.crash_incident_events,
                                            inc.events.len()
                                        ))
                                        .id_salt(("wsd_incident", &inc.logged))
                                        .show(ui, |ui| {
                                            for e in &inc.events {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(format!(
                                                            "{} · {} · {} #{} · {}",
                                                            e.time.replace('T', " "),
                                                            e.log,
                                                            e.provider,
                                                            e.id,
                                                            e.message
                                                        ))
                                                        .monospace()
                                                        .size(11.5),
                                                    )
                                                    .wrap(),
                                                );
                                            }
                                        });
                                    }
                                    ui.add_space(4.0);
                                }
                                if !inv.live_kernel_reports.is_empty() {
                                    ui.label(
                                        RichText::new(format!(
                                            "LiveKernelReports: {}",
                                            inv.live_kernel_reports
                                                .iter()
                                                .take(8)
                                                .map(|r| format!(
                                                    "{}\\{} ({}, {} B)",
                                                    r.folder,
                                                    r.name,
                                                    r.time.replace('T', " "),
                                                    r.size
                                                ))
                                                .collect::<Vec<_>>()
                                                .join(" · ")
                                        ))
                                        .color(c::TEXT_SECONDARY),
                                    );
                                }
                                ui.separator();
                            }
                            if !self.crash.install_log.is_empty() {
                                // v1.0 item 42: 4–6 line mini-journal; the raw
                                // installer output stays collapsed below it.
                                egui::CollapsingHeader::new(d.install_raw_title)
                                    .id_salt("wsd_install_raw")
                                    .show(ui, |ui| {
                                        for l in &self.crash.install_log {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(l)
                                                        .monospace()
                                                        .size(11.5)
                                                        .color(c::TEXT_BODY),
                                                )
                                                .wrap(),
                                            );
                                        }
                                    });
                                ui.label(
                                    RichText::new(format!(
                                        "{} · {}",
                                        d.install_note,
                                        crash_dump::WINDBG_DOWNLOAD_URL
                                    ))
                                    .small()
                                    .color(c::TEXT_MUTED),
                                );
                                ui.separator();
                            }
                            ui.label(
                                RichText::new(d.crash_heuristic_note)
                                    .small()
                                    .color(c::TEXT_MUTED),
                            );
                        });
                        if let Some(Ok(inv)) = &self.crash.inventory {
                            details::section_title(
                                ui,
                                if ru {
                                    "Рекомендации"
                                } else {
                                    "Recommendations"
                                },
                            );
                            for check in
                                crate::crash_report::build(inv, &self.crash.analyses, ru).checks
                            {
                                ui.add(egui::Label::new(check).wrap());
                            }
                        }
                    });
                ui.separator();
                if let Some((t, col)) = &status {
                    ui.add(egui::Label::new(RichText::new(t).color(*col)).wrap());
                }
                act = details_action_bar(ui, d, !text.trim().is_empty(), Some(folder_ok)).or(act);
            },
        );
        match act {
            Some(DetailsAct::Copy) => {
                self.crash_export_status =
                    Some(self.export_text(ctx, ExportAction::Copy, "CrashDump_Details", &text))
            }
            Some(DetailsAct::Save) => {
                self.crash_export_status =
                    Some(self.export_text(ctx, ExportAction::Save, "CrashDump_Details", &text))
            }
            Some(DetailsAct::OpenFolder) => self.open_report_folder_from_details(),
            Some(DetailsAct::Close) => open = false,
            None => {}
        }
        if !open {
            self.crash_export_status = None;
        }
        self.crash_details_open = open;
    }

    /// v1.0 plain-text export of the crash Details (Copy / Save as): this
    /// module only.
    #[cfg(test)]
    fn crash_details_text(&self) -> String {
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        let mut o = format!("WinDiag — {}\r\n", d.crash_details_title);
        // v1.1 RC: a failed scan keeps its diagnostic reason in the export.
        if let Some(Err(e)) = &self.crash.inventory {
            o.push_str(&format!("{}: {e}\r\n", d.crash_scan_failed));
        }
        if let Some(Ok(inv)) = &self.crash.inventory {
            // v1.0 item 49: the same sections as the window, same counters.
            let r = crate::crash_report::build(inv, &self.crash.analyses, ru);
            o.push_str(&crate::crash_report::to_text(&r, ru));
            o.push_str(&format!(
                "{}\r\n\r\n",
                crate::crash_report::debugger_line(&inv.debugger, ru)
            ));
            o.push_str(&format!(
                "{} · {}\r\n",
                crash_dump::counts_line(inv),
                inv.debugger.code()
            ));
            for b in &inv.bugchecks {
                o.push_str(&format!(
                    "BugCheck 0x{:08X} · {} · {:?}\r\n",
                    b.code,
                    b.time.replace('T', " "),
                    b.source
                ));
            }
            for (inc, v) in crash_dump::incident_verdicts(inv, &self.crash.analyses) {
                o.push_str(&format!(
                    "{} · {}\r\n",
                    crash_dump::incident_line(&inc),
                    v.headline_localized(ru)
                ));
            }
        }
        for a in &self.crash.analyses {
            o.push_str("\r\n------------------------------------------------------------\r\n");
            let summary = a.explain(ru);
            for line in [
                summary.happened,
                summary.cause,
                summary.confidence,
                summary.next,
            ]
            .into_iter()
            .chain(summary.facts)
            .chain(summary.limits)
            {
                o.push_str(&line);
                o.push_str("\r\n");
            }
            for (k, v) in crash_analysis_rows(a, d, ru) {
                o.push_str(&format!("{k}: {v}\r\n"));
            }
            if !a.parsed.stack_text.is_empty() {
                o.push_str("STACK_TEXT:\r\n");
                for l in &a.parsed.stack_text {
                    o.push_str(&format!("  {l}\r\n"));
                }
            }
            if let Some(m) = &a.module_info {
                // v1.1: debugger service noise stays in the raw evidence
                // only (the RAW section below keeps every original line).
                o.push_str(&format!(
                    "lmvm {}:\r\n{}\r\n",
                    m.module,
                    crash_dump::without_debugger_noise(&m.raw)
                ));
            }
            if let Some(r) = &a.resolution {
                for l in crash_dump::resolution_lines(r, ru) {
                    o.push_str(&format!("{l}\r\n"));
                }
            }
            for l in &a.linked {
                o.push_str(&format!(
                    "Driver Audit: [{}] {} — {} ×{} {}\r\n",
                    l.status.code(),
                    l.device,
                    l.kind.code(),
                    l.count.max(1),
                    l.text
                ));
            }
        }
        if !self.crash.install_log.is_empty() {
            o.push_str(&format!("\r\n{}:\r\n", d.install_log_title));
            for l in self.install_journal_lines() {
                o.push_str(&format!("  {l}\r\n"));
            }
            o.push_str(&format!("{}:\r\n", d.install_raw_title));
            for l in &self.crash.install_log {
                o.push_str(&format!("  {l}\r\n"));
            }
        }
        o.push_str(&format!("\r\n{}\r\n", d.crash_heuristic_note));
        o
    }

    /// v1.0 item 42: the 4–6 line installer mini-journal; the debugger
    /// state is added only once the install was re-detected.
    #[cfg(test)]
    fn install_journal_lines(&self) -> Vec<String> {
        let after = matches!(
            self.crash.install,
            InstallState::Succeeded | InstallState::Failed(_)
        )
        .then(|| self.dump_manager.debugger_status())
        .flatten();
        crate::crash_report::install_journal(
            &self.crash.install_log,
            after,
            self.language == Language::Ru,
        )
    }

    /// v0.4.5 Hardware Sensors details: the full technical table in the
    /// WinStateDiag card style (TEMPERATURE / VOLTAGE / POWER / FANS,
    /// providers, source mismatches). Min/Max are session sample values.
    fn sensors_details_window(&mut self, ctx: &egui::Context) {
        if !self.sensors_details_open {
            return;
        }
        let Some(snap) = self.sensors_with_storage() else {
            self.sensors_details_open = false;
            return;
        };
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        if ctx.input(|i| i.viewport().minimized != Some(true)) {
            self.powerlab.trace_view("details_ui", ru);
        }
        let sample_caption = self.powerlab.last_sample_caption(ru);
        let sum = sensors::summarize(&snap.sensors);
        let mut open = true;
        let mut close = false;
        let mut action: Option<ExportAction> = None;
        let export_status = self.sensors_export_status.as_ref().map(|s| s.text(d));
        let svm = self.sensors_vm();
        let dashboard_status = svm.status_line.clone();
        let head = |ui: &mut egui::Ui, text: &str| {
            ui.add_space(8.0);
            ui.label(RichText::new(text).size(15.0).strong().color(c::TEXT_TITLE));
            ui.add_space(2.0);
        };
        let conf_color = |cf: sensors::Confidence| match cf {
            sensors::Confidence::High => c::GREEN_SUCCESS,
            sensors::Confidence::Medium => c::TEXT_PRIMARY,
            sensors::Confidence::Low | sensors::Confidence::Unknown => c::YELLOW_WARNING,
        };
        let header = |ui: &mut egui::Ui, status_col: bool| {
            let mut cols = vec![
                d.sensors_col_sensor,
                d.sensors_col_current,
                d.sensors_col_min,
                d.sensors_col_max,
                d.sensors_col_unit,
            ];
            if status_col {
                cols.push(d.sensors_col_status);
            }
            cols.extend([
                d.sensors_ref_title,
                d.sensors_col_source,
                d.sensors_col_conf,
            ]);
            for h in cols {
                ui.label(RichText::new(h).small().color(c::TEXT_MUTED));
            }
            ui.end_row();
        };
        let row = |ui: &mut egui::Ui,
                   cn: &sensors::Canonical,
                   status: Option<(String, egui::Color32)>| {
            let digits = match cn.kind {
                sensors::SensorKind::Voltage => 3,
                sensors::SensorKind::Power => 1,
                _ => 0,
            };
            let v = |x: f64| format!("{x:.digits$}");
            ui.label(RichText::new(sensor_label(&cn.role, &cn.label, d)).color(c::TEXT_PRIMARY));
            ui.label(RichText::new(v(cn.value)).strong().color(c::TEXT_PRIMARY));
            ui.label(RichText::new(v(cn.min)).color(c::TEXT_SECONDARY));
            ui.label(RichText::new(v(cn.max)).color(c::TEXT_SECONDARY));
            ui.label(RichText::new(cn.kind.unit()).color(c::TEXT_SECONDARY));
            if let Some((st, col)) = status {
                ui.label(RichText::new(st).color(col));
            }
            ui.label(RichText::new(self.sensor_reference(cn, d)).color(c::TEXT_SECONDARY));
            ui.label(RichText::new(cn.provider.short()).color(c::TEXT_SECONDARY));
            ui.label(RichText::new(cn.confidence.code()).color(conf_color(cn.confidence)));
            ui.end_row();
        };
        detail_window(
            ctx,
            "wsd_sensors_details",
            d.sensors_details_title,
            [1100.0, 820.0],
            &mut open,
            |ui| {
                ui.label(
                    RichText::new(format!(
                        "{} · {} · {} × {} ms · {}",
                        snap.state().code(),
                        snap.captured_at.replace('T', " "),
                        snap.samples,
                        snap.interval_ms,
                        snap.main_provider()
                            .map(sensors::Provider::code)
                            .unwrap_or("—")
                    ))
                    .color(c::TEXT_SECONDARY),
                );
                if let Some(caption) = &sample_caption {
                    ui.label(caption);
                }
                let footer = if export_status.is_some() { 70.0 } else { 46.0 };
                // v1.0 polish: the large T°C / Volt / Watt summary table
                // (same rows as the dashboard, "Нет данных" kept) with the
                // real reference panel beside it, in its own scroll region
                // (never more than ~55 % of the window, never clipped); the
                // detailed tables with sources, timestamps and confidence
                // scroll below it.
                egui::ScrollArea::vertical()
                    .id_salt("wsd_sensors_summary_scroll")
                    .auto_shrink([false, true])
                    .max_height(((ui.available_height() - footer) * 0.55).max(120.0))
                    .show(ui, |ui| sensor_summary_block(ui, d, &svm));
                egui::ScrollArea::vertical()
                    .id_salt("wsd_sensors_scroll")
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - footer).max(80.0))
                    .show(ui, |ui| {
                        if self.powerlab.samples() > 0 {
                            self.powerlab.sensor_groups(ui, ru);
                            self.powerlab.source_details(ui, ru);
                        }
                        if !sum.temps.is_empty() {
                            head(ui, d.sensors_sec_temperature);
                            egui::Grid::new("sens_t")
                                .striped(true)
                                .spacing([18.0, 4.0])
                                .show(ui, |ui| {
                                    header(ui, false);
                                    for cn in &sum.temps {
                                        row(ui, cn, None);
                                    }
                                });
                        }
                        if !sum.rails.is_empty() || !sum.dynamic_voltages.is_empty() {
                            head(ui, d.sensors_sec_voltage);
                            egui::Grid::new("sens_v")
                                .striped(true)
                                .spacing([18.0, 4.0])
                                .show(ui, |ui| {
                                    header(ui, true);
                                    for (_, cn, st) in &sum.rails {
                                        let col = match st {
                                            sensors::PowerStatus::Excellent => c::GREEN_SUCCESS,
                                            sensors::PowerStatus::Critical => c::RED_ERROR,
                                            sensors::PowerStatus::NoData => c::TEXT_MUTED,
                                            _ => c::YELLOW_WARNING,
                                        };
                                        row(ui, cn, Some((st.text(ru).to_string(), col)));
                                    }
                                    for cn in &sum.dynamic_voltages {
                                        row(ui, cn, Some(("—".into(), c::TEXT_MUTED)));
                                    }
                                });
                            ui.label(
                                RichText::new(d.sensors_dynamic_note)
                                    .small()
                                    .color(c::TEXT_MUTED),
                            );
                            let ps = sum.power_status();
                            if ps != sensors::PowerStatus::NoData {
                                ui.label(RichText::new(ps.message(ru)).color(c::TEXT_SECONDARY));
                            }
                        }
                        if !sum.power.is_empty() {
                            head(ui, d.sensors_sec_power);
                            egui::Grid::new("sens_p")
                                .striped(true)
                                .spacing([18.0, 4.0])
                                .show(ui, |ui| {
                                    header(ui, false);
                                    for cn in &sum.power {
                                        row(ui, cn, None);
                                    }
                                });
                        }
                        if !sum.fans.is_empty() {
                            head(ui, d.sensors_sec_fans);
                            egui::Grid::new("sens_f")
                                .striped(true)
                                .spacing([18.0, 4.0])
                                .show(ui, |ui| {
                                    header(ui, false);
                                    for cn in &sum.fans {
                                        row(ui, cn, None);
                                    }
                                });
                        }
                        if !sum.mismatches.is_empty() {
                            head(ui, d.sensors_mismatch);
                            for m in &sum.mismatches {
                                ui.label(
                                    RichText::new(format!(
                                        "{:?}: {:.2} {} ({}) / {:.2} {} ({})",
                                        m.role,
                                        m.canonical.1,
                                        m.unit,
                                        m.canonical.0.short(),
                                        m.other.1,
                                        m.unit,
                                        m.other.0.short()
                                    ))
                                    .color(c::YELLOW_WARNING),
                                );
                            }
                        }
                        // v1.0 CPU load context of the sampling window.
                        head(ui, d.sensors_sec_cpu_context);
                        match &snap.process_context {
                            Some(pc) => {
                                ui.label(
                                    RichText::new(format!(
                                        "{}: {:.0}% · {} · {} CPU",
                                        d.sensors_cpu_load,
                                        pc.system_cpu_percent,
                                        pc.timestamp.replace('T', " "),
                                        pc.logical_processors
                                    ))
                                    .color(if pc.high_load {
                                        c::YELLOW_WARNING
                                    } else {
                                        c::TEXT_SECONDARY
                                    }),
                                );
                                for t in &pc.top {
                                    ui.label(
                                        RichText::new(format!(
                                            "  {:<28} PID {:>6}  {:>5.1}%",
                                            t.name, t.pid, t.cpu_percent
                                        ))
                                        .monospace()
                                        .color(c::TEXT_BODY),
                                    );
                                }
                                ui.label(
                                    RichText::new(d.sensors_cpu_note)
                                        .small()
                                        .color(c::TEXT_MUTED),
                                );
                            }
                            None => {
                                ui.label(RichText::new(d.sensors_cpu_none).color(c::TEXT_MUTED));
                            }
                        }
                        head(ui, d.sensors_sec_providers);
                        // v0.4.5: the provider / layer state lives here, not on
                        // the dashboard.
                        if !dashboard_status.is_empty() {
                            ui.label(
                                RichText::new(&dashboard_status)
                                    .monospace()
                                    .color(c::TEXT_SECONDARY),
                            );
                        }
                        for p in &snap.providers {
                            ui.label(
                                RichText::new(format!(
                                    "{} — {} — {}",
                                    p.provider.code(),
                                    p.state.code(),
                                    p.detail
                                ))
                                .color(c::TEXT_SECONDARY),
                            );
                        }
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(d.sensors_session_note)
                                .small()
                                .color(c::TEXT_MUTED),
                        );
                        ui.label(RichText::new(d.sensors_note).small().color(c::TEXT_MUTED));
                    });
                ui.separator();
                if let Some((text, color)) = &export_status {
                    ui.add(egui::Label::new(RichText::new(text).color(*color)).wrap());
                }
                match details_action_bar(ui, d, true, None) {
                    Some(DetailsAct::Copy) => action = Some(ExportAction::Copy),
                    Some(DetailsAct::Save) => action = Some(ExportAction::Save),
                    Some(DetailsAct::Close) => close = true,
                    _ => {}
                }
            },
        );
        if let Some(action) = action {
            let text = self.sensors_details_text(&snap);
            self.sensors_export_status =
                Some(self.export_text(ctx, action, "Hardware_Sensors_Details", &text));
        }
        if !open || close {
            self.sensors_details_open = false;
            self.sensors_export_status = None;
        }
    }

    /// Reference column of one sensor (dashboard and Details): ATX band,
    /// drive-reported NVMe thresholds, "динамический", else "без фикс.
    /// эталона" — never an invented limit.
    fn sensor_reference(&self, cn: &sensors::Canonical, d: &i18n::Dict) -> String {
        match &cn.role {
            sensors::Role::AtxRail(r) => sensors::rail_reference(*r),
            sensors::Role::DynamicVoltage(_) => d.sensors_ref_dynamic.into(),
            sensors::Role::DiskTemp(_) => {
                let (w, c) = self.disk_temp_thresholds(&cn.label);
                sensors::disk_reference(w, c).unwrap_or_else(|| d.sensors_ref_none.into())
            }
            _ if cn.kind == sensors::SensorKind::Fan => "—".into(),
            _ => d.sensors_ref_none.into(),
        }
    }

    /// Plain-text export of the sensor Details window.
    fn sensors_details_text(&self, snap: &sensors::Snapshot) -> String {
        let d = i18n::t(self.language);
        let sum = sensors::summarize(&snap.sensors);
        let mut o = format!(
            "WinDiag — {}\r\n{} · {} · {} × {} ms\r\n",
            d.sensors_details_title,
            snap.state().code(),
            snap.captured_at.replace('T', " "),
            snap.samples,
            snap.interval_ms
        );
        if let Some(meta) = &snap.hardware_metadata {
            o.push_str(&format!(
                "\r\nHardware source / identity / provenance:\r\n{meta}\r\n"
            ));
        }
        if !self.hardware_support.raw.is_empty() {
            o.push_str(&format!(
                "\r\nHardware dependency operation:\r\n{}\r\n",
                self.hardware_support.raw
            ));
        }
        if !self.hardware_support.install_raw.is_empty()
            && self.hardware_support.install_raw != self.hardware_support.raw
        {
            o.push_str(&format!(
                "PawnIO install journal: {}\n",
                self.hardware_support.install_raw
            ));
        }
        if let Some(pc) = &snap.process_context {
            o.push_str(&format!(
                "\r\n{}\r\n  {}: {:.0}% ({})\r\n",
                d.sensors_sec_cpu_context,
                d.sensors_cpu_load,
                pc.system_cpu_percent,
                pc.timestamp.replace('T', " ")
            ));
            for t in &pc.top {
                o.push_str(&format!(
                    "  {:<28} PID {:>6} {:>5.1}%\r\n",
                    t.name, t.pid, t.cpu_percent
                ));
            }
        }
        let mut section = |title: &str, list: Vec<&sensors::Canonical>| {
            if list.is_empty() {
                return;
            }
            o.push_str(&format!("\r\n{title}\r\n"));
            for cn in list {
                o.push_str(&format!(
                    "  {:<28} {:>9.3} {:>9.3} {:>9.3} {:<4} | {} | {} | {}\r\n",
                    sensor_label(&cn.role, &cn.label, d),
                    cn.value,
                    cn.min,
                    cn.max,
                    cn.kind.unit(),
                    self.sensor_reference(cn, d),
                    cn.provider.short(),
                    cn.confidence.code()
                ));
            }
        };
        section(d.sensors_sec_temperature, sum.temps.iter().collect());
        section(
            d.sensors_sec_voltage,
            sum.rails
                .iter()
                .map(|(_, c, _)| c)
                .chain(sum.dynamic_voltages.iter())
                .collect(),
        );
        section(d.sensors_sec_power, sum.power.iter().collect());
        section(d.sensors_sec_fans, sum.fans.iter().collect());
        o.push_str(&format!("\r\n{}\r\n", d.sensors_sec_providers));
        for p in &snap.providers {
            o.push_str(&format!(
                "  {} — {} — {}\r\n",
                p.provider.code(),
                p.state.code(),
                p.detail
            ));
        }
        o.push_str(&format!(
            "\r\n{}\r\n{}\r\n",
            d.sensors_session_note, d.sensors_note
        ));
        o
    }

    fn gpo_details_window(&mut self, ctx: &egui::Context) {
        if !self.gpo_details_open {
            return;
        }
        let d = i18n::t(self.language);
        let ru = self.language == Language::Ru;
        let mut open = true;
        let status = self.gpo_export_status.as_ref().map(|s| s.text(d));
        let text = match &self.gpo {
            Some(Ok((i, r))) => String::from_utf8_lossy(&gpo_text(i, r))
                .trim_start_matches('\u{feff}')
                .to_string(),
            _ => String::new(),
        };
        let mut act: Option<DetailsAct> = None;
        detail_window(
            ctx,
            "wsd_gpo_details",
            d.gpo_details_title,
            [900.0, 680.0],
            &mut open,
            |ui| {
                let footer = if status.is_some() { 76.0 } else { 50.0 };
                egui::ScrollArea::vertical()
                    .id_salt("wsd_gpo_details_scroll")
                    .auto_shrink([false, false])
                    .max_height((ui.available_height() - footer).max(120.0))
                    .show(ui, |ui| match &self.gpo {
                        Some(Ok((i, r))) => {
                            ui.label(
                                RichText::new(format!("Central Store: {}", r.status.text(ru)))
                                    .strong()
                                    .color(c::TEXT_TITLE),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{}: {}",
                                    d.gpo_local_store,
                                    r.local_status.text(ru)
                                ))
                                .strong()
                                .color(c::TEXT_TITLE),
                            );
                            for f in &r.local_findings {
                                ui.label(format!("• {f}"));
                            }
                            ui.separator();
                            ui.label(format!(
                                "{}: {}",
                                d.gpo_domain,
                                if i.domain.is_empty() {
                                    "—"
                                } else {
                                    &i.domain
                                }
                            ));
                            ui.label(format!(
                                "{}: {} · {} ADMX",
                                d.gpo_local_store,
                                i.local.path,
                                i.local.admx.len()
                            ));
                            if let Some(cs) = &i.central {
                                ui.label(format!(
                                    "{}: {} · {} ADMX",
                                    d.gpo_central,
                                    if cs.exists {
                                        d.gpo_found
                                    } else {
                                        d.gpo_not_found
                                    },
                                    cs.admx.len()
                                ));
                            }
                            ui.separator();
                            ui.label(RichText::new(d.gpo_findings).strong());
                            for f in r
                                .mismatch_findings
                                .iter()
                                .chain(&r.version_findings)
                                .chain(&r.info)
                            {
                                ui.label(format!("• {f}"));
                            }
                            if !r.missing_adml.is_empty() {
                                ui.label(format!(
                                    "{}: {}",
                                    d.gpo_missing_adml,
                                    r.missing_adml
                                        .iter()
                                        .take(20)
                                        .cloned()
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ));
                            }
                            ui.separator();
                            ui.label(
                                RichText::new(d.gpo_reference_note)
                                    .small()
                                    .color(c::TEXT_MUTED),
                            );
                            ui.label(
                                RichText::new(gpo_admx::MS_26H2_REFERENCE)
                                    .small()
                                    .color(c::TEXT_SECONDARY),
                            );
                            ui.label(
                                RichText::new(d.gpo_readonly_note)
                                    .small()
                                    .color(c::TEXT_MUTED),
                            );
                        }
                        Some(Err(e)) => {
                            ui.label(e);
                        }
                        None => {
                            ui.label(d.gpo_not_run);
                        }
                    });
                ui.separator();
                if let Some((t, col)) = &status {
                    ui.add(egui::Label::new(RichText::new(t).color(*col)).wrap());
                }
                act = details_action_bar(ui, d, !text.is_empty(), None).or(act);
            },
        );
        match act {
            Some(DetailsAct::Copy) => {
                self.gpo_export_status =
                    Some(self.export_text(ctx, ExportAction::Copy, "GroupPolicy_ADMX", &text))
            }
            Some(DetailsAct::Save) => {
                self.gpo_export_status =
                    Some(self.export_text(ctx, ExportAction::Save, "GroupPolicy_ADMX", &text))
            }
            Some(DetailsAct::Close) => open = false,
            Some(DetailsAct::OpenFolder) | None => {}
        }
        if !open {
            self.gpo_export_status = None;
        }
        self.gpo_details_open = open;
    }
}

/// Readable TXT companion of the Group Policy evidence (UTF-8 BOM, CRLF).
/// v1.0 main sensor view: the 4-column matrix (Наименование | T°C | Volt |
/// Watt) and the "Эталон" reference table, from the canonical summary.
///
/// Every EXPECTED row is always present — CPU, motherboard, PCH, RAM, GPU,
/// GPU hotspot, each disk with a temperature, +12V / +5V / +3.3V — and a
/// value that should exist but was not read is `NoData` ("Нет данных"),
/// never a hidden row and never a misleading 0. Cells that make no sense for
/// a row are `NotApplicable` ("—"). Only the number is coloured: rails by
/// their ATX band, disks by the drive-reported thresholds; everything
/// without a reliable reference stays neutral.
fn b3_aida_vm(
    status: crate::powerlab::AidaStatus,
    reason: &str,
    ru: bool,
) -> crate::ui::vm::AidaSensorVm {
    use crate::powerlab::AidaStatus::*;
    let (text, help) = match status {
        Idle | Starting => (rpt(ru, "Подключение AIDA64…", "Connecting AIDA64…"), ""),
        Reading => (rpt(ru, "AIDA64 подключена", "AIDA64 connected"), ""),
        Missing | LaunchFailed => (rpt(ru, "Указать EXE AIDA64", "Choose AIDA64 EXE"), ""),
        Exited => (
            rpt(ru, "AIDA64 не запущена", "AIDA64 is not running"),
            rpt(
                ru,
                "Нажми AIDA64 для запуска из C8.",
                "Click AIDA64 to start the executable configured in C8.",
            ),
        ),
        NoMapping => (
            rpt(
                ru,
                "Включи общую память AIDA64",
                "Enable AIDA64 shared memory",
            ),
            rpt(
                ru,
                "AIDA64 → Настройки → Мониторинг аппаратуры → Внешние приложения → Использовать совместную память.",
                "AIDA64 → Preferences → Hardware Monitoring → External Applications → Enable shared memory.",
            ),
        ),
        NoSensors => (
            rpt(ru, "Выбери датчики в AIDA64", "Select sensors in AIDA64"),
            rpt(
                ru,
                "AIDA64 → Настройки → Мониторинг аппаратуры → Внешние приложения. Выбери датчики с доступными показаниями.",
                "AIDA64 → Preferences → Hardware Monitoring → External Applications. Select sensors with available readings.",
            ),
        ),
        ReadFailed => (
            rpt(
                ru,
                "Проверь общую память AIDA64",
                "Check AIDA64 shared memory",
            ),
            rpt(
                ru,
                "Проверь настройки общей памяти AIDA64 и нажми «Обновить».",
                "Check AIDA64 shared memory settings and click Refresh.",
            ),
        ),
    };
    crate::ui::vm::AidaSensorVm {
        text,
        tooltip: [help, reason]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        connected: status == Reading,
        choose_exe: matches!(status, Missing | LaunchFailed),
    }
}

fn b3_reading(sensor: &sensors::Sensor, ru: bool) -> crate::ui::vm::SensorReadingVm {
    use sensors::{Provider, SensorKind};
    let name = if ru && sensor.provider == Provider::Aida64 && sensor.kind == SensorKind::Fan {
        match sensor.name.strip_prefix("Chassis #") {
            Some(number) => format!("Корпусной вентилятор №{number}"),
            None if sensor.name == "Water Pump" => "Помпа".into(),
            _ => sensor.name.clone(),
        }
    } else {
        sensor.name.clone()
    };
    let value = match sensor.kind {
        SensorKind::Fan => format!("{:.0} {}", sensor.value, rpt(ru, "об/мин", "RPM")),
        SensorKind::Voltage => format!("{:.3} {}", sensor.value, rpt(ru, "В", "V")),
        SensorKind::Temperature => format!("{:.1} °C", sensor.value),
        _ => powerlab_core::ipc::format_value(sensor.value, sensor.kind.unit()),
    };
    crate::ui::vm::SensorReadingVm {
        label: format!("{name} · {}", sensor.provider.short()),
        value,
        origin: format!(
            "{} · {}\n{}\n{} / {}\n{}",
            sensor.name,
            sensor.kind.unit(),
            sensor.provider.code(),
            sensor.hw_id,
            sensor.sensor_id,
            sensor.timestamp
        ),
    }
}

fn append_aida_b3(snap: &sensors::Snapshot, rows: &mut Vec<SensorMatrixRow>) -> bool {
    use sensors::{Provider, SensorKind};
    let mut visible = false;
    for sensor in snap
        .sensors
        .iter()
        .filter(|s| s.provider == Provider::Aida64)
    {
        let na = SensorCell::NotApplicable;
        let (temp, volt, watt) = match (sensor.kind, sensor.sensor_id.as_str()) {
            (SensorKind::Voltage, "V33V" | "VP5V" | "VP12V" | "V5VSB" | "V3VSB") => (
                na.clone(),
                SensorCell::value(format!("{:.2} V", sensor.value), Tone::Idle),
                na,
            ),
            (SensorKind::Power, "PCPUPKG" | "PPSU" | "PGPU1" | "PGPU2" | "PIGPU") => (
                na.clone(),
                na,
                SensorCell::value(sensors::power_text(sensor.value), Tone::Idle),
            ),
            (SensorKind::Temperature, "TMOBO" | "TCHIP" | "TPCH") => (
                SensorCell::value(format!("{:.0}°C", sensor.value), Tone::Idle),
                na.clone(),
                na,
            ),
            _ => continue,
        };
        rows.push(SensorMatrixRow {
            label: format!("{} · AIDA64", sensor.name),
            temp,
            volt,
            watt,
        });
        visible = true;
    }
    visible
}

pub(crate) fn sensor_matrix(
    sum: &sensors::Summary,
    disk_thresholds: &dyn Fn(&str) -> (Option<f64>, Option<f64>),
    d: &i18n::Dict,
) -> (Vec<SensorMatrixRow>, Vec<SensorRefRow>) {
    use sensors::Role;
    let level_tone = |l: sensors::ReadingLevel| match l {
        sensors::ReadingLevel::Unknown => Tone::Idle,
        sensors::ReadingLevel::Normal => Tone::Success,
        sensors::ReadingLevel::Near => Tone::Warning,
        sensors::ReadingLevel::Critical => Tone::Error,
    };
    let temp_of = |role: &Role| sum.temps.iter().find(|c| &c.role == role);
    let temp_cell = |c: Option<&sensors::Canonical>| match c {
        Some(c) => SensorCell::value(format!("{:.0}°C", c.value), Tone::Idle),
        None => SensorCell::NoData,
    };
    let dyn_volt = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| {
                sum.dynamic_voltages
                    .iter()
                    .find(|c| c.role == Role::DynamicVoltage((*n).to_string()))
            })
            .map(|c| SensorCell::value(format!("{:.3} V", c.value), Tone::Idle))
            .unwrap_or(SensorCell::NoData)
    };
    // Keep a confirmed measured zero; negative/missing power is unavailable.
    let watt = |role: Role| {
        sum.power
            .iter()
            .find(|c| c.role == role && c.value >= 0.0)
            .map(|c| SensorCell::value(sensors::power_text(c.value), Tone::Idle))
            .unwrap_or(SensorCell::NoData)
    };
    let row = |label: &str, temp, volt, watt| SensorMatrixRow {
        label: label.to_string(),
        temp,
        volt,
        watt,
    };
    let na = || SensorCell::NotApplicable;
    let cpu_temp = temp_of(&Role::CpuCoreAverage).or_else(|| temp_of(&Role::CpuPackage));
    let mut rows = vec![
        row(
            d.sensors_lbl_cpu,
            temp_cell(cpu_temp),
            dyn_volt(&["CPU Vcore", "CPU VID"]),
            watt(Role::CpuPackagePower),
        ),
        row(
            d.sensors_lbl_board,
            temp_cell(temp_of(&Role::BoardTemp)),
            na(),
            na(),
        ),
        row(
            d.sensors_lbl_pch,
            temp_cell(temp_of(&Role::ChipsetTemp)),
            na(),
            na(),
        ),
        row(
            d.sensors_lbl_ram,
            temp_cell(temp_of(&Role::RamTemp)),
            na(),
            na(),
        ),
    ];
    let mut devices = std::collections::BTreeMap::new();
    for c in sum
        .temps
        .iter()
        .chain(&sum.power)
        .chain(&sum.dynamic_voltages)
        .filter(|c| {
            matches!(
                c.role,
                Role::GpuTemp
                    | Role::GpuHotspot
                    | Role::GpuMemory
                    | Role::GpuPower
                    | Role::Gpu12vhpwrPower
                    | Role::GpuPciePower
            ) || matches!(&c.role,Role::DynamicVoltage(n) if n == "GPU Core")
        })
    {
        if let Some(o) = &c.origin {
            devices
                .entry((c.provider, o.hardware_id.clone()))
                .or_insert_with(|| o.hardware_name.clone());
        }
    }
    if devices.is_empty() {
        rows.push(row(
            d.sensors_lbl_gpu,
            SensorCell::NoData,
            SensorCell::NoData,
            SensorCell::NoData,
        ));
        rows.push(row(d.sensors_lbl_hotspot, SensorCell::NoData, na(), na()));
    }
    for ((provider, id), name) in &devices {
        let same = |c: &&sensors::Canonical| {
            c.provider == *provider && c.origin.as_ref().is_some_and(|o| o.hardware_id == *id)
        };
        let t = sum
            .temps
            .iter()
            .filter(same)
            .find(|c| c.role == Role::GpuTemp);
        let v = sum
            .dynamic_voltages
            .iter()
            .filter(same)
            .find(|c| matches!(&c.role,Role::DynamicVoltage(n) if n=="GPU Core"));
        let w = sum
            .power
            .iter()
            .filter(same)
            .find(|c| c.role == Role::GpuPower);
        let label = format!("{} · {}", name, provider.short());
        rows.push(row(
            &label,
            temp_cell(t),
            v.map(|c| SensorCell::value(format!("{:.3} V", c.value), Tone::Idle))
                .unwrap_or(SensorCell::NoData),
            w.map(|c| SensorCell::value(sensors::power_text(c.value), Tone::Idle))
                .unwrap_or(SensorCell::NoData),
        ));
        if let Some(h) = sum
            .temps
            .iter()
            .filter(same)
            .find(|c| c.role == Role::GpuHotspot)
        {
            rows.push(row(
                &format!("{} · {}", name, d.sensors_lbl_hotspot),
                temp_cell(Some(h)),
                na(),
                na(),
            ));
        }
    }
    // Fixed ATX rails: always expected (Нет данных without a sensor). Keep
    // them after CPU/GPU/RAM so the summary follows the page's visual order.
    for rail in [
        crate::power::Rail::V12,
        crate::power::Rail::V5,
        crate::power::Rail::V3_3,
    ] {
        let volt = sum
            .rails
            .iter()
            .find(|(r, _, _)| *r == rail)
            .map(|(_, c, st)| {
                SensorCell::value(
                    format!("{:.2} V", c.value),
                    level_tone(sensors::rail_level(*st)),
                )
            })
            .unwrap_or(SensorCell::NoData);
        rows.push(row(rail.label(), na(), volt, na()));
    }
    if let Some((_, c, st)) = sum
        .rails
        .iter()
        .find(|(r, _, _)| *r == crate::power::Rail::V5Sb)
    {
        rows.push(row(
            crate::power::Rail::V5Sb.label(),
            na(),
            SensorCell::value(
                format!("{:.2} V", c.value),
                level_tone(sensors::rail_level(*st)),
            ),
            na(),
        ));
    }
    let mut refs: Vec<SensorRefRow> = Vec::new();
    // Each physical disk keeps its own row (same model twice: "#1", "#2").
    for c in sum
        .temps
        .iter()
        .filter(|c| matches!(c.role, Role::DiskTemp(_)))
    {
        let (w, cr) = disk_thresholds(&c.label);
        let label = sensors::disk_compact(&sensor_label(&c.role, &c.label, d));
        rows.push(row(
            &label,
            SensorCell::value(
                format!("{:.0}°C", c.value),
                level_tone(sensors::disk_temp_level(c.value, w, cr)),
            ),
            na(),
            na(),
        ));
        if let Some(range) = sensors::disk_reference(w, cr) {
            refs.push(SensorRefRow { label, range });
        }
    }
    let mut fixed: Vec<SensorRefRow> = [
        crate::power::Rail::V12,
        crate::power::Rail::V5,
        crate::power::Rail::V3_3,
    ]
    .into_iter()
    .map(|r| SensorRefRow {
        label: r.label().to_string(),
        range: sensors::rail_reference(r),
    })
    .collect();
    fixed.extend(refs);
    fixed.push(SensorRefRow {
        label: "Vcore / VID".into(),
        range: d.sensors_ref_dynamic.into(),
    });
    fixed.push(SensorRefRow {
        label: "GPU Core".into(),
        range: d.sensors_ref_dynamic.into(),
    });
    fixed.push(SensorRefRow {
        label: d.sensors_ref_cpu_gpu_temp.into(),
        range: d.sensors_ref_none.into(),
    });
    (rows, fixed)
}

/// v1.0 cross-module consistency: an EXPC stage that says OK must not
/// contradict another module that accepted significant evidence for the
/// same domain — stage 04 (System events) vs Driver Audit's significant
/// System-log evidence, stage 07 (shutdowns / BSOD) vs BugChecks found by
/// the crash inventory. Returns the qualification line, if any.
pub(crate) fn consistency_note(
    stage: usize,
    stage_ok: bool,
    significant_system_events: usize,
    bugchecks: usize,
    d: &i18n::Dict,
) -> Option<String> {
    if !stage_ok {
        return None;
    }
    match stage {
        3 if significant_system_events > 0 => Some(
            d.consistency_driver_events_fmt
                .replace("{n}", &significant_system_events.to_string()),
        ),
        6 if bugchecks > 0 => Some(d.consistency_bsod.to_string()),
        _ => None,
    }
}

/// Driver Audit evidence that came from the System log and that the audit
/// counts as significant (WARNING / PROBLEM).
pub(crate) fn significant_system_evidence(report: &AuditReport) -> usize {
    report
        .items
        .iter()
        .flat_map(|it| it.evidence.iter())
        .filter(|e| e.source.starts_with("System") && e.severity >= Severity::Warning)
        .count()
}

/// v1.0 plain-text export of the Disk Details (this disk only).
fn disk_details_text(title: &str, sections: &[(String, Vec<(String, String)>)]) -> String {
    let mut o = format!("WinDiag — {title}\r\n");
    for (head, rows) in sections {
        o.push_str(&format!("\r\n{head}\r\n"));
        for (k, v) in rows {
            if k.is_empty() {
                o.push_str(&format!("  {v}\r\n"));
            } else {
                o.push_str(&format!("  {k}: {v}\r\n"));
            }
        }
    }
    o
}

/// v1.0 key facts of one analyzed dump (Details grid and text export).
#[cfg(test)]
fn crash_analysis_rows(
    a: &crash_dump::DumpAnalysis,
    d: &i18n::Dict,
    ru: bool,
) -> Vec<(String, String)> {
    let opt = |v: &Option<String>| v.clone().unwrap_or_else(|| "—".into());
    let mut rows = vec![
        (
            "BugCheck".to_string(),
            format!(
                "{} {}",
                a.bugcheck_code()
                    .map(|c| format!("0x{c:08X}"))
                    .unwrap_or_else(|| "—".into()),
                a.parsed.bugcheck_name.clone().unwrap_or_default()
            ),
        ),
        (
            d.crash_row_dump.to_string(),
            format!("{} · {}", a.dump.name, a.dump.modified.replace('T', " ")),
        ),
        ("FAILURE_BUCKET_ID".into(), opt(&a.parsed.failure_bucket_id)),
        ("MODULE_NAME".into(), opt(&a.parsed.module_name)),
        ("IMAGE_NAME".into(), opt(&a.parsed.image_name)),
        ("PROCESS_NAME".into(), process_name_text(a, ru)),
        (
            d.crash_row_module.to_string(),
            a.probable_module()
                .unwrap_or_else(|| d.crash_not_determined.into()),
        ),
        (d.crash_row_confidence.to_string(), a.confidence.label(ru)),
        (
            "Symbols".into(),
            a.parsed.symbol_status().code().to_string(),
        ),
        ("Analysis".into(), a.status.code().to_string()),
    ];
    if let Some(m) = &a.module_info {
        let ver = [&m.file_version, &m.product_version]
            .iter()
            .find(|v| !v.is_empty())
            .map(|v| v.to_string())
            .unwrap_or_else(|| "—".into());
        rows.push((
            "lmvm".into(),
            format!(
                "{} · {} · {} · {}",
                if m.image_name.is_empty() {
                    &m.module
                } else {
                    &m.image_name
                },
                ver,
                if m.company.is_empty() {
                    "—"
                } else {
                    &m.company
                },
                if m.timestamp.is_empty() {
                    "—"
                } else {
                    &m.timestamp
                }
            ),
        ));
    }
    rows
}

/// v1.1: PROCESS_NAME as the dump states it; a name WinDbg itself cut to
/// 14 characters is marked as such (the parser never shortens it).
#[cfg(test)]
fn process_name_text(a: &crash_dump::DumpAnalysis, ru: bool) -> String {
    match &a.parsed.process_name {
        None => "—".into(),
        Some(n) if a.parsed.process_name_truncated => format!(
            "{n} ({})",
            if ru {
                "имя сокращено WinDbg до 14 символов"
            } else {
                "name shortened by WinDbg to 14 characters"
            }
        ),
        Some(n) => n.clone(),
    }
}

/// UI label of a canonical sensor role (identity stays in `Role`).
fn sensor_label(role: &sensors::Role, label: &str, d: &i18n::Dict) -> String {
    use sensors::Role::*;
    match role {
        CpuCoreAverage => d.sensors_lbl_cpu.into(),
        CpuPackage => d.sensors_lbl_cpu_pkg.into(),
        GpuTemp | GpuPower => d.sensors_lbl_gpu.into(),
        GpuHotspot => d.sensors_lbl_hotspot.into(),
        GpuMemory => d.sensors_lbl_gpu_mem.into(),
        BoardTemp => d.sensors_lbl_board.into(),
        ChipsetTemp => d.sensors_lbl_pch.into(),
        VrmTemp => d.sensors_lbl_vrm.into(),
        RamTemp => d.sensors_lbl_ram.into(),
        DiskTemp(_) => match label.rsplit_once(" #") {
            // Same model twice: keep the "#n" distinction on the dashboard.
            Some((base, n)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => {
                format!("{} #{n}", sensors::disk_short(base))
            }
            _ => sensors::disk_short(label),
        },
        CpuPackagePower => d.sensors_lbl_cpu.into(),
        CpuCorePower => d.sensors_lbl_cpu_cores.into(),
        CpuUncorePower => d.sensors_lbl_cpu_uncore.into(),
        Gpu12vhpwrPower => d.sensors_lbl_gpu_12v.into(),
        GpuPciePower => d.sensors_lbl_gpu_pcie.into(),
        CpuFan => d.sensors_lbl_cpu_fan.into(),
        Pump => d.sensors_lbl_pump.into(),
        AtxRail(r) => r.label().into(),
        SystemFan(n) | GpuFan(n) | DynamicVoltage(n) | InformationalVoltage(n) => n.clone(),
        CpuCore => label.into(),
    }
}

fn gpo_text(i: &gpo_admx::GpoInputs, r: &gpo_admx::GpoResult) -> Vec<u8> {
    let mut t = String::new();
    t.push_str("WinDiag — Group Policy / ADMX Health (read-only)\r\n");
    t.push_str(&format!("Status: {}\r\n", r.status.code()));
    t.push_str(&format!(
        "Machine: {}{}\r\n",
        if i.domain_joined {
            "domain-joined "
        } else {
            "standalone"
        },
        i.domain
    ));
    t.push_str(&format!(
        "Windows: {} ({})\r\n",
        i.windows_release, i.windows_build
    ));
    t.push_str(&format!(
        "Local PolicyDefinitions: {} ADMX · local status {}\r\n",
        i.local.admx.len(),
        r.local_status.code()
    ));
    for f in &r.local_findings {
        t.push_str(&format!("- local: {f}\r\n"));
    }
    if let Some(cs) = &i.central {
        t.push_str(&format!(
            "Central Store: exists={} · {} ADMX\r\n",
            cs.exists,
            cs.admx.len()
        ));
    }
    for f in r
        .mismatch_findings
        .iter()
        .chain(&r.version_findings)
        .chain(&r.info)
    {
        t.push_str(&format!("- {f}\r\n"));
    }
    t.push_str(&format!(
        "Reference (26H2): {}\r\n",
        gpo_admx::MS_26H2_REFERENCE
    ));
    let mut out = vec![0xEF, 0xBB, 0xBF];
    out.extend_from_slice(t.as_bytes());
    out
}

impl WinStateDiagApp {
    /// v1.1: the application closes — every background check is cancelled
    /// (its process tree ends) and a running diagnostic is stopped. Nothing
    /// is started any more and nothing new is written.
    pub(crate) fn shutdown(&mut self, flag: &std::sync::atomic::AtomicBool) {
        self.bios_ui.cancel.store(true, Ordering::SeqCst);
        engine::request_shutdown(flag);
        if let Some(cancel) = &self.driver_cancel {
            cancel.store(true, Ordering::SeqCst);
        }
        if let Some(cancel) = &self.session_cancel {
            cancel.store(true, Ordering::SeqCst);
        }
        self.crash_analyze_after_scan = false;
        self.crash.rescan_for_session = false;
        self.crash.rescan_package = None;
        self.crypto_recheck_for_session = false;
    }
}

impl eframe::App for WinStateDiagApp {
    fn on_exit(&mut self) {
        self.finish_exit_callback();
    }

    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.advance_exit(ctx) {
            return;
        }
        self.poll_startup_files();
        self.poll_reliability();
        let viewports = ctx.input(|i| i.raw.viewports.len());
        self.window_icons.update(viewports);
        self.poll_ai_export();
        self.poll_session_zip();
        self.poll_ai_analysis();
        self.poll_client_report();
        self.poll_bios_check();
        self.poll_repair();
        self.poll_repair_center();
        self.maintenance.pump();
        self.smart_clean.pump();
        if let Some(files) = self.smart_clean.take_evidence() {
            self.contribute_evidence("smart_clean", "Smart Clean", files);
        }
        self.dump_manager.pump();
        self.poll_admin_shell();
        self.poll_space_analysis();
        if self.repair_center.space.rx.is_some()
            || self.repair_center.history_rx.is_some()
            || self.repair_center.rx.is_some()
        {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        self.poll_engine();
        self.poll_benchmark();
        self.poll_nvme_health();
        self.poll_retest();
        self.advance_disk_plan();
        self.poll_driver_audit();
        self.poll_hardware();
        self.poll_crypto();
        self.poll_crash();
        #[cfg(test)]
        self.poll_sensors();
        self.powerlab.english = self.language == Language::En;
        self.powerlab.attach_ui(ctx);
        self.powerlab.pump();
        self.powerlab
            .poll_aida_refresh(ctx, self.page == Page::Hardware);
        if self.startup_started.is_some() && !self.powerlab_started {
            self.powerlab_started = true;
            self.powerlab.pending = true;
        }
        if self.powerlab.pending
            && self.sensors_rx.is_none()
            && self.hardware_support.rx.is_none()
            && !self.hardware_support.install_pending()
        {
            self.powerlab.start();
        }
        if std::mem::take(&mut self.powerlab.dirty_b3) && self.powerlab.samples() > 0 {
            if self.sensors.is_none() {
                crate::lifecycle::mark(
                    crate::lifecycle::Log::Startup,
                    "first-sensor-frame-applied",
                );
            }
            self.accept_sensors(self.powerlab.b3_snapshot());
        }
        self.poll_hardware_support();
        self.poll_live_b3();
        if self.hardware_support.install_pending() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        self.poll_gpo();
        self.poll_passport();
        self.poll_crash_redetect();
        self.poll_ata_scan();
        self.poll_drive_optimizer(ctx);
        if self.reference.is_none() {
            self.sync_manifest_states();
            self.finalize_report_if_idle();
        }
        if self.is_running()
            || self.ai_export.rx.is_some()
            || self.ai_analysis.busy()
            || self.client_report.poster_rx.is_some()
            || self.client_report.previous_rx.is_some()
            || self.bios_ui.rx.is_some()
            || self.repair_busy()
            || self.crypto_rx.is_some()
            || matches!(self.hardware, HardwareViewState::Collecting { .. })
            || self.benchmark_is_running()
            || self.nvme_rx.is_some()
            || matches!(self.driver_audit, DriverAuditState::Running(_))
            || self.crash_rx.is_some()
            || self.sensors_rx.is_some()
            || self.hardware_support.install_pending()
            || self.hardware_support.rx.is_some()
            || self.gpo_rx.is_some()
        {
            ctx.request_repaint();
        } else {
            ctx.request_repaint_after(
                if self.sensor_reports.iter().any(|request| !request.saved)
                    || self.powerlab.saving()
                {
                    Duration::from_millis(500)
                } else if self.powerlab.open || self.powerlab.owns_reader() {
                    Duration::from_secs(3)
                } else {
                    Duration::from_secs(15)
                },
            );
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if !self.theme_ready {
            apply_theme(&ctx);
            if !fonts::ready(&ctx) {
                fonts::install(&ctx);
            }
            self.theme_ready = true;
        }
        let full = ctx.content_rect();
        ui.painter()
            .rect_filled(full, egui::CornerRadius::ZERO, c::BG_ROOT);
        if !fonts::ready(&ctx) {
            // Fonts set this frame become live on the next one.
            ctx.request_repaint();
            return;
        }

        let reference_mode = self.reference.is_some();
        if let Some(reference) = &mut self.reference {
            reference.drive(&ctx);
        } else {
            self.fit_scale(&ctx);
        }

        let dt = ctx.input(|i| i.stable_dt).clamp(0.0, 0.1);
        let time = ctx.input(|i| i.time);
        let scene = self
            .reference
            .as_ref()
            .map(|r| r.scene.clone())
            .unwrap_or_default();
        let vm_started = Instant::now();
        let vm = if reference_mode {
            if qa_scenes::is_details_scene(&scene) {
                // Details windows embedded into the captured framebuffer.
                ctx.set_embed_viewports(true);
            }
            self.qa_scene_vm(&scene)
        } else {
            self.build_vm(dt, time)
        };

        lifecycle::slow("build-dashboard", vm_started);
        let canvas_size = vec2(CANVAS_W, CANVAS_H);
        let mut actions: Vec<Action> = Vec::new();
        {
            let mut controls = Controls {
                client_name: &mut self.client_name,
                mode: &mut self.mode,
                deep_checks: &mut self.deep_checks,
                include_hardware: &mut self.include_hardware,
                benchmark_path: &mut self.benchmark_path,
            };
            if reference_mode {
                dashboard::draw(ui, full.min, &vm, &mut controls, &mut actions);
            } else if !matches!(vm.page, Page::Repair | Page::Maintenance) {
                let head = ui::satin::HEADER_HEIGHT;
                let body = Rect::from_min_max(full.min + vec2(0., head), full.max);
                let content = canvas_size - vec2(0., head);
                ui.scope_builder(egui::UiBuilder::new().max_rect(body), |ui| {
                    ui.set_clip_rect(body);
                    egui::ScrollArea::both()
                        .id_salt("dashboard_body")
                        .max_height(body.height())
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let origin = ui.cursor().min
                                + vec2(((body.width() - content.x) / 2.).max(0.), -head);
                            let _ = ui.allocate_exact_size(content, egui::Sense::hover());
                            dashboard::draw_content(ui, origin, &vm, &mut controls, &mut actions);
                        });
                });
            }
            if !reference_mode {
                dashboard::draw_satin_header(ui, full, &vm, &mut actions);
            }
        }
        if self.exit_request.is_some() {
            self.show_exit(&ctx);
            return;
        }
        let actions_started = Instant::now();
        if !reference_mode {
            if vm.page == Page::Hardware && ctx.input(|i| i.viewport().minimized != Some(true)) {
                self.powerlab.trace_view("b3_ui", vm.lang == Language::Ru);
            }
            self.persist_client_name();
            for action in actions {
                self.apply(action);
            }
        }
        lifecycle::slow("dispatch-gui-actions", actions_started);
        let dialogs_started = Instant::now();
        if let Some(text) = self.clipboard_out.take() {
            ctx.copy_text(text);
        }
        self.ai_analysis_window(&ctx);
        self.client_report_windows(&ctx);
        self.raw_passes_window(&ctx);
        if self.drivers_open {
            ui.painter()
                .rect_filled(ui.max_rect(), 0.0, egui::Color32::from_black_alpha(42));
        }
        self.drivers_window(&ctx);
        self.crypto_details_window(&ctx);
        self.crypto_rehash_confirm_window(&ctx);
        self.repair_window(&ctx);
        self.repair_center_page(&ctx);
        self.space_notice(&ctx, self.language == Language::Ru);
        if vm.page == Page::Maintenance {
            self.maintenance_page(ui, full);
        }
        self.draw_markdown_view(&ctx);
        self.about.show(&ctx, self.language == Language::Ru);
        if self.header_settings {
            let ru = self.language == Language::Ru;
            let mut open = self.header_settings;
            let mut lang = self.language;
            let mut access = false;
            egui::Window::new(if ru { "Настройки" } else { "Settings" })
                .id(egui::Id::new("header_settings"))
                .open(&mut open)
                .collapsible(false)
                .show(&ctx, |ui| {
                    ui.label(if ru {
                        "Язык интерфейса"
                    } else {
                        "Interface language"
                    });
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut lang, Language::Ru, "Русский");
                        ui.selectable_value(&mut lang, Language::En, "English");
                        let (rect, _) =
                            ui.allocate_exact_size(vec2(100., 34.), egui::Sense::hover());
                        access = ui::satin::button(
                            ui,
                            rect,
                            ui.id().with("settings_access"),
                            if ru { "Вход" } else { "Access" },
                            Some(ui::satin::Icon::Lock),
                            true,
                            ui::satin::GREEN,
                            15.,
                        )
                        .clicked();
                    });
                });
            self.header_settings = open && !access;
            if lang != self.language {
                self.apply(Action::SetLanguage(lang));
            }
            if access {
                self.about.open_access();
            }
        }
        self.smart_clean_window(&ctx);
        let drive_ui_started = Instant::now();
        self.drive_optimizer_window(&ctx);
        lifecycle::slow("drive-optimizer-ui", drive_ui_started);
        self.microsoft_tool_window(&ctx, self.language == Language::Ru);
        let privacy_blocked = self.is_running() || self.repair_busy() || self.cleanup_mutating();
        let privacy_ui_started = Instant::now();
        self.privacy_ui
            .show(&ctx, self.language == Language::Ru, privacy_blocked);
        lifecycle::slow("privacy-ui", privacy_ui_started);
        let manager_blocked = self.cleanup_mutating()
            || self.crash_rx.is_some()
            || matches!(
                self.crash.install,
                InstallState::Running { .. } | InstallState::Verifying
            );
        if let Some((_, files)) = self.dump_manager.take_evidence() {
            self.contribute_evidence("dump_manager", "BSOD", files);
        }
        let package_unchanged = self.package_status.key == Arc::as_ptr(&self.package) as usize;
        let session_id = self.package_status.session_id.as_deref();
        let b6_session_bound = package_unchanged
            && self
                .dump_manager
                .bind_session(&self.client_name, &self.computer_name, session_id);
        if b6_session_bound {
            if !cfg!(test)
                && self.page == Page::Hardware
                && self.reference.is_none()
                && !manager_blocked
            {
                let inventory = self
                    .crash
                    .inventory
                    .as_ref()
                    .and_then(|state| state.as_ref().ok())
                    .cloned();
                self.dump_manager.scan_overview(&ctx, inventory, false);
            }
            let manager_audit = match &self.driver_audit {
                DriverAuditState::Done(report)
                    if !self
                        .driver_checked
                        .as_ref()
                        .is_some_and(|s| s.origin == CheckOrigin::Preflight) =>
                {
                    Some(report.as_ref())
                }
                _ => None,
            };
            let dump_ui_started = Instant::now();
            let installer = self.install_vm();
            let installer_running = installer.as_ref().is_some_and(|state| state.running);
            let notice = match &self.crash.install {
                InstallState::Running { stage, percent } => {
                    let title = stage.text(self.language == Language::Ru);
                    Some(percent.map_or_else(|| title.to_owned(), |p| format!("{title} · {p} %")))
                }
                InstallState::Failed(error) => Some(error.clone()),
                _ => installer.as_ref().map(|state| state.title.to_string()),
            };
            self.dump_manager.sync_installer(
                installer_running,
                installer.as_ref().is_some_and(|state| state.failed),
                installer.and_then(|state| state.percent),
                notice,
            );
            self.dump_manager.show(
                &ctx,
                self.language == Language::Ru,
                self.crash
                    .inventory
                    .as_ref()
                    .and_then(|state| state.as_ref().ok()),
                &self.language_pref_dir,
                manager_blocked,
                manager_audit,
            );
            lifecycle::slow("dump-manager-ui", dump_ui_started);
        }
        if let Some(action) = self.dump_manager.take_dashboard_action() {
            self.apply(action);
        }
        if self.dump_manager.take_analysis_started() {
            self.begin_operation(false);
            self.claim_package("dump_manager");
            let id = self.current_session_id();
            self.dump_manager.adopt_started_session(id);
        }
        if let Some((bound, files)) = self.dump_manager.take_evidence() {
            if !bound {
                self.begin_operation(false);
                self.claim_package("dump_manager");
                let id = self.current_session_id();
                self.dump_manager.adopt_started_session(id);
            }
            self.contribute_evidence("dump_manager", "BSOD", files);
        }
        self.shell_options(&ctx);
        if let Some(t) = &mut self.terminal
            && !t.show(&ctx, self.language == Language::Ru)
        {
            self.terminal = None;
            ctx.memory_mut(|m| m.request_focus(egui::Id::new("shell_version_button")));
        }
        crate::ram_details::show(
            &ctx,
            &mut self.ram_details_open,
            self.passport.as_ref().and_then(|p| p.as_ref().ok()),
            self.language == Language::Ru,
        );
        self.reliability_window(&ctx);
        self.passport2_window(&ctx);
        self.journal_window(&ctx);
        self.expc_details_window(&ctx);
        self.stage_details_window(&ctx);
        self.disk_plan_window(&ctx);
        self.live_check.draw(
            &ctx,
            &self.expc_tracker,
            self.is_running(),
            self.language == Language::Ru,
        );
        self.hardware_progress_window(&ctx);
        self.hardware_support_windows(&ctx);
        self.gpo_details_window(&ctx);
        self.sensors_details_window(&ctx);
        let reader_state = self.hardware_support.state.clone();
        let power_action = self.powerlab.window(
            &ctx,
            &reader_state,
            self.sensors_rx.is_some()
                || self.hardware_support.rx.is_some()
                || self.hardware_support.install_pending(),
            &self.client_name,
        );
        lifecycle::slow("draw-dialogs", dialogs_started);
        match power_action {
            crate::powerlab::Action::Install => {
                self.apply(Action::InstallPawnIo);
            }
            crate::powerlab::Action::Detect => {
                self.start_hardware_support(crate::hardware_support::Operation::Detect)
            }
            crate::powerlab::Action::Rights => self.powerlab.request_rights(),
            crate::powerlab::Action::Refresh => self.powerlab.refresh(),
            crate::powerlab::Action::AidaChoose => self.choose_aida_executable(),
            crate::powerlab::Action::AidaRetry => self.connect_powerlab_aida(true),
            _ => {}
        }
    }
}

/// One shared STABLE/ACCEPT/UNSTABLE threshold, used identically by the GUI
/// (`stability_level`/`stability_text`) and by the TXT/JSON SSD evidence
/// (`ssd_benchmark_evidence`). A field report showed 10.38% spread as
/// "нестабильно" in the report while the GUI already correctly showed
/// ACCEPT — that divergence is what these tests guard against.
#[cfg(test)]
mod ssd_stability_tests {
    use super::*;
    use crate::storage_benchmark::{
        DiagnosticPass, StorageDiagnosticProfile, StorageDiagnosticSummary,
    };
    use std::time::Duration;

    #[test]
    fn boundary_5_00_is_stable() {
        assert_eq!(stability_level(5.00), StabilityLevel::Stable);
        assert_eq!(stability_text(stability_level(5.00)), "STABLE");
    }

    #[test]
    fn boundary_5_01_is_accept() {
        assert_eq!(stability_level(5.01), StabilityLevel::Acceptable);
        assert_eq!(stability_text(stability_level(5.01)), "ACCEPT");
    }

    #[test]
    fn boundary_12_00_is_accept() {
        assert_eq!(stability_level(12.00), StabilityLevel::Acceptable);
        assert_eq!(stability_text(stability_level(12.00)), "ACCEPT");
    }

    #[test]
    fn boundary_12_01_is_unstable() {
        assert_eq!(stability_level(12.01), StabilityLevel::Unstable);
        assert_eq!(stability_text(stability_level(12.01)), "UNSTABLE");
    }

    #[test]
    fn field_example_10_38_percent_is_accept_not_unstable() {
        // Real-world report: 10.38% must be ACCEPT everywhere, never UNSTABLE.
        assert_eq!(stability_level(10.38), StabilityLevel::Acceptable);
    }

    fn measurement(mb_s: f64) -> crate::storage_benchmark::IoMeasurement {
        crate::storage_benchmark::IoMeasurement {
            bytes: 0,
            operations: 0,
            elapsed: Duration::from_secs(1),
            mb_per_second: mb_s,
            iops: 0.0,
            average_latency: Duration::from_millis(1),
        }
    }

    fn summary_with_spread(read_pct: f64, write_pct: f64) -> StorageDiagnosticSummary {
        StorageDiagnosticSummary {
            profile: StorageDiagnosticProfile {
                block_size: 1024 * 1024,
                queue_depth: 4,
                test_file_size: 512 * 1024 * 1024,
                pass_count: 1,
                stable_spread_limit_percent: 10.0,
            },
            preparation_method: "test",
            preparation_elapsed: Duration::from_secs(0),
            summary_read_mib_s: 500.0,
            summary_write_mib_s: 400.0,
            read_min_mib_s: 480.0,
            read_max_mib_s: 520.0,
            write_min_mib_s: 380.0,
            write_max_mib_s: 420.0,
            read_variation_percent: read_pct,
            write_variation_percent: write_pct,
            // Deliberately the OLD single-threshold boolean, kept wrong on
            // purpose in this fixture to prove the TXT/JSON no longer reads it.
            stable: false,
            raw_passes: vec![DiagnosticPass {
                pass_number: 1,
                run: crate::storage_benchmark::BenchmarkRun {
                    block_size: 1024 * 1024,
                    read: measurement(500.0),
                    write: measurement(400.0),
                },
            }],
        }
    }

    /// The TXT/JSON evidence must classify with the same STABLE/ACCEPT/
    /// UNSTABLE thresholds as the GUI, never the old raw `result.stable`
    /// (single 10% cutoff) boolean.
    #[test]
    fn txt_and_json_use_the_shared_thresholds_not_the_raw_bool() {
        let dir = std::env::temp_dir();
        let summary = summary_with_spread(10.38, 3.0);
        let files = ssd_benchmark_evidence(&summary, &dir, 12.0, None, "test".into());
        let txt = String::from_utf8_lossy(&files[0].bytes).to_string();
        let json = String::from_utf8_lossy(&files[1].bytes).to_string();
        assert!(
            txt.contains("Стабильность: ACCEPT"),
            "10.38% must report ACCEPT in the TXT evidence: {txt}"
        );
        assert!(
            json.contains("\"stability\":\"ACCEPT\""),
            "10.38% must report ACCEPT in the JSON evidence: {json}"
        );
        // The worse of read/write drives the overall verdict.
        let unstable = summary_with_spread(2.0, 12.5);
        let files = ssd_benchmark_evidence(&unstable, &dir, 12.0, None, "test".into());
        let txt = String::from_utf8_lossy(&files[0].bytes).to_string();
        assert!(txt.contains("Стабильность: UNSTABLE"), "{txt}");
        let json_unstable = String::from_utf8_lossy(&files[1].bytes).to_string();
        assert!(
            json_unstable.contains("\"stable\":false"),
            "{json_unstable}"
        );
    }

    /// v1.0 (real case): "stability": "ACCEPT" with "stable": false was a
    /// contradiction. `stable` now means "accepted measurement" and the
    /// rule, the I/O mode (no OS cache) and the test scope are written.
    #[test]
    fn accept_is_stable_true_and_io_mode_and_scope_are_recorded() {
        let dir = std::env::temp_dir();
        let summary = summary_with_spread(7.45, 9.73);
        let files = ssd_benchmark_evidence(&summary, &dir, 0.6, None, "test".into());
        let txt = String::from_utf8_lossy(&files[0].bytes).to_string();
        let json = String::from_utf8_lossy(&files[1].bytes).to_string();
        assert!(
            json.contains("\"stability\":\"ACCEPT\",\"stable\":true"),
            "{json}"
        );
        assert!(json.contains("FILE_FLAG_NO_BUFFERING"), "{json}");
        assert!(json.contains("\"test_scope\":\"536.87 MB"), "{json}");
        assert!(
            crate::deep_checks::json::parse(&json).is_some(),
            "valid JSON"
        );
        assert!(
            txt.contains("кэш файловой системы Windows не используется"),
            "{txt}"
        );
        assert!(txt.contains("Стабильность: ACCEPT (STABLE <= 5 %"), "{txt}");
        // A single NVMe drive faster than PCIe 5.0 x4 is not the disk.
        let mut fast = summary_with_spread(1.0, 1.0);
        fast.read_max_mib_s = 21_000.0 / 1.048_576;
        assert!(crate::storage_benchmark::implausible_reason("NVMe", &fast).is_some());
        let mut real = summary_with_spread(7.45, 9.73);
        real.read_max_mib_s = 12_416.2 / 1.048_576;
        real.write_max_mib_s = 13_349.0 / 1.048_576;
        assert!(
            crate::storage_benchmark::implausible_reason("NVMe", &real).is_none(),
            "a real PCIe 5.0 drive result stays valid"
        );
    }
}

#[cfg(test)]
mod release_polish_tests {
    use super::*;

    #[test]
    fn report_pulse_only_for_an_existing_unopened_report() {
        assert!(report_attention(true, false));
        assert!(!report_attention(true, true));
        assert!(!report_attention(false, false));
    }

    #[test]
    fn opening_the_report_clears_the_pulse_but_keeps_the_button() {
        let root = std::env::temp_dir().join(format!("wsd-final-{}", std::process::id()));
        let reports = root.join("Reports");
        let dir = reports.join("SERVER - 24-09-26");
        std::fs::create_dir_all(&dir).unwrap();
        let zip = dir.join("SERVER - 24-09-26.zip");
        std::fs::write(&zip, b"PK\x03\x04").unwrap();
        let mut app = WinStateDiagApp::default();
        app.reports_root = reports.clone();
        app.state = RunState::Done {
            zip_path: zip.clone(),
        };
        let attention = |app: &mut WinStateDiagApp| match app.build_vm(0.0, 0.0).result {
            ResultVm::Done { attention, .. } => attention,
            _ => panic!("result must stay Done"),
        };
        assert!(attention(&mut app));
        let opened = std::cell::RefCell::new(Vec::new());
        app.open_final_report(&|p| {
            opened.borrow_mut().push(p.to_path_buf());
            Ok(())
        });
        assert_eq!(opened.borrow().as_slice(), [zip.clone()]);
        assert!(!attention(&mut app));
        assert!(matches!(app.state, RunState::Done { .. }));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Regression (v0.3.3): "Открыть отчёт" must open the FINAL ZIP under
    /// <EXE>\Reports\<Client> - <Computer> - DD-MM-YY\, never the temporary
    /// packaging ZIP.
    #[test]
    fn open_report_uses_the_final_reports_zip_never_the_temp_zip() {
        let base = std::env::temp_dir().join(format!("wsd-e2e-{}", std::process::id()));
        // Temporary packaging ZIP (what PowerShell produced in %TEMP%).
        let temp_dir = base.join("runtime").join("Reports").join("24-09-26");
        std::fs::create_dir_all(&temp_dir).unwrap();
        let temp_zip = temp_dir.join("EXPC_Diagnostics_24-09-26_10-00-00.zip");
        std::fs::write(&temp_zip, b"PK\x03\x04payload").unwrap();
        // Portable EXE folder.
        let exe_dir = base.join("Портативная папка WinStateDiag");
        let final_zip = engine::place_final_report_for_tests(
            &temp_zip,
            &exe_dir,
            &engine::report_base_name("Мегастрой", "SERVER", "24-09-26"),
        )
        .unwrap();
        assert_eq!(
            final_zip,
            exe_dir
                .join("Reports")
                .join("Мегастрой - SERVER - 24-09-26")
                .join("Мегастрой - SERVER - 24-09-26.zip")
        );

        let mut app = WinStateDiagApp::default();
        app.reports_root = exe_dir.join("Reports");
        // What the engine reports on success goes through the same check.
        app.state = RunState::Done {
            zip_path: engine::verify_final_report(&final_zip, &app.reports_root).unwrap(),
        };
        let opened = std::cell::RefCell::new(Vec::new());
        app.open_final_report(&|p| {
            opened.borrow_mut().push(p.to_path_buf());
            Ok(())
        });
        app.open_final_report_folder(&|p| {
            opened.borrow_mut().push(engine::report_folder_of(p));
            Ok(())
        });
        let opened = opened.into_inner();
        assert_eq!(opened[0], final_zip, "UI open path == final Reports ZIP");
        assert_ne!(opened[0], temp_zip, "UI open path != temp ZIP");
        assert!(!opened[0].starts_with(&base.join("runtime")));
        assert_eq!(opened[1], app.reports_root);

        // A temporary ZIP can never become the open target.
        assert!(engine::verify_final_report(&temp_zip, &app.reports_root).is_err());
        app.state = RunState::Done {
            zip_path: temp_zip.clone(),
        };
        let tried = std::cell::RefCell::new(Vec::new());
        app.open_final_report(&|p| {
            tried.borrow_mut().push(p.to_path_buf());
            Ok(())
        });
        assert!(tried.borrow().is_empty(), "temp path must not be opened");
        assert!(
            app.journal
                .last()
                .unwrap()
                .message
                .contains("вне папки Reports")
        );

        // Final ZIP deleted: exact expected path in the journal, no fallback.
        app.state = RunState::Done {
            zip_path: final_zip.clone(),
        };
        std::fs::remove_file(&final_zip).unwrap();
        app.open_final_report(&|p| {
            tried.borrow_mut().push(p.to_path_buf());
            Ok(())
        });
        assert!(tried.borrow().is_empty());
        let last = &app.journal.last().unwrap().message;
        assert!(last.starts_with("[ERROR]") && last.contains(&final_zip.display().to_string()));
        let _ = std::fs::remove_dir_all(&base);
    }
}

/// v0.3.6 UI finalization: the physical-disk selector cards, direct-click
/// selection, and the "never silently fall back to C:" guarantee, all
/// driven through the same app-level API the UI calls.
#[cfg(test)]
mod multi_ssd_ui_tests {
    use super::*;
    use crate::storage_topology::{DiskCandidate, PhysicalDiskInfo, VolumeInfo};

    fn disk(index: u32, model: &str, serial: &str, bus: &str) -> PhysicalDiskInfo {
        PhysicalDiskInfo {
            index,
            model: model.into(),
            serial: serial.into(),
            bus_type: bus.into(),
            size_bytes: 1_000_000_000_000,
            is_ssd_like: true,
        }
    }

    fn candidate(index: u32, model: &str, is_system: bool, target: Option<&str>) -> DiskCandidate {
        let d = disk(index, model, "SN", "NVMe");
        let label = format!("{model} candidate");
        DiskCandidate {
            volume: target.map(|t| VolumeInfo {
                mount_point: t.into(),
                physical_disk_index: index,
                writable: true,
                label: String::new(),
            }),
            disk: d,
            is_system,
            label,
        }
    }

    fn app_with_candidates(candidates: Vec<DiskCandidate>) -> WinStateDiagApp {
        let mut app = WinStateDiagApp::default();
        app.ssd_selected = storage_topology::default_candidate_index(&candidates).unwrap_or(0);
        app.ssd_candidates = candidates;
        app
    }

    #[test]
    fn one_ssd_shows_exactly_one_card() {
        let mut app = app_with_candidates(vec![candidate(
            0,
            "Samsung 9100 PRO 1TB",
            true,
            Some("C:\\"),
        )]);
        let vm = app.build_vm(0.0, 0.0);
        assert_eq!(vm.ssd_disks.len(), 1);
        assert_eq!(vm.ssd_selected, 0);
        assert!(vm.ssd_disks[0].is_system);
    }

    #[test]
    fn two_ssds_show_two_cards_windows_disk_selected_by_default() {
        let mut app = app_with_candidates(vec![
            candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\")),
            candidate(1, "Netac NV7000T 1TB", false, Some("E:\\")),
        ]);
        let vm = app.build_vm(0.0, 0.0);
        assert_eq!(vm.ssd_disks.len(), 2);
        assert_eq!(vm.ssd_selected, 0);
        assert!(vm.ssd_disks[0].is_system);
        assert!(!vm.ssd_disks[1].is_system);
    }

    #[test]
    fn three_and_four_ssds_are_all_listed_never_an_extra_placeholder() {
        let mut three = app_with_candidates(vec![
            candidate(0, "A", true, Some("C:\\")),
            candidate(1, "B", false, Some("D:\\")),
            candidate(2, "C", false, Some("E:\\")),
        ]);
        assert_eq!(three.build_vm(0.0, 0.0).ssd_disks.len(), 3);

        let mut four = app_with_candidates(vec![
            candidate(0, "A", true, Some("C:\\")),
            candidate(1, "B", false, Some("D:\\")),
            candidate(2, "C", false, Some("E:\\")),
            candidate(3, "D", false, Some("F:\\")),
        ]);
        assert_eq!(four.build_vm(0.0, 0.0).ssd_disks.len(), 4);
    }

    #[test]
    fn no_hdd_ever_appears_because_only_ssd_like_candidates_are_ever_built() {
        // build_candidates() itself filters HDDs; the app-level list is
        // exactly whatever candidates() returned, so this asserts the
        // wiring never re-adds anything build_candidates already excluded.
        let candidates = storage_topology::build_candidates(
            &[
                PhysicalDiskInfo {
                    index: 0,
                    model: "Samsung 9100 PRO 1TB".into(),
                    serial: "S1".into(),
                    bus_type: "NVMe".into(),
                    size_bytes: 1_000_000_000_000,
                    is_ssd_like: true,
                },
                PhysicalDiskInfo {
                    index: 1,
                    model: "Old Spinning HDD".into(),
                    serial: "S2".into(),
                    bus_type: "SATA".into(),
                    size_bytes: 2_000_000_000_000,
                    is_ssd_like: false,
                },
            ],
            &[VolumeInfo {
                mount_point: "C:\\".into(),
                physical_disk_index: 0,
                writable: true,
                label: String::new(),
            }],
            Some(0),
        );
        let mut app = app_with_candidates(candidates);
        let vm = app.build_vm(0.0, 0.0);
        assert_eq!(vm.ssd_disks.len(), 1);
        assert!(!vm.ssd_disks.iter().any(|d| d.model.contains("HDD")));
    }

    #[test]
    fn clicking_a_card_selects_exactly_that_disk_and_updates_the_target() {
        let mut app = app_with_candidates(vec![
            candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\")),
            candidate(1, "Netac NV7000T 1TB", false, Some("E:\\")),
        ]);
        assert_eq!(app.ssd_selected, 0);
        app.select_ssd_disk(1);
        assert_eq!(app.ssd_selected, 1);
        assert_eq!(app.benchmark_path.trim_end_matches('\\'), "E:");
        let vm = app.build_vm(0.0, 0.0);
        assert_eq!(vm.ssd_selected, 1);
        // Right-side metadata switches with the selection.
        assert_eq!(vm.ssd_disks[vm.ssd_selected].model, "Netac NV7000T 1TB");
    }

    #[test]
    fn selecting_back_to_the_first_disk_restores_its_own_target() {
        let mut app = app_with_candidates(vec![
            candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\")),
            candidate(1, "Netac NV7000T 1TB", false, Some("E:\\")),
        ]);
        app.select_ssd_disk(1);
        app.select_ssd_disk(0);
        assert_eq!(app.ssd_selected, 0);
        assert_eq!(app.benchmark_path.trim_end_matches('\\'), "C:");
    }

    #[test]
    fn a_disk_with_no_writable_volume_never_falls_back_to_c_and_blocks_start() {
        let mut app = app_with_candidates(vec![
            candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\")),
            candidate(1, "Netac NV7000T 1TB", false, None),
        ]);
        app.benchmark_path = "C:\\".into();
        app.select_ssd_disk(1);
        // benchmark_path is left exactly as it was — never silently
        // redirected to C: or anywhere else.
        assert_eq!(app.benchmark_path, "C:\\");
        assert!(!app.benchmark_is_running());
        app.start_benchmark();
        assert!(
            !app.benchmark_is_running(),
            "start must refuse a disk with no writable volume"
        );
        assert!(
            app.journal
                .iter()
                .any(|e| e.message.contains("[WARN]") && e.message.contains("недоступен"))
        );
        let vm = app.build_vm(0.0, 0.0);
        assert!(!vm.ssd_disks[vm.ssd_selected].has_target);
    }

    #[test]
    fn history_stays_isolated_per_physical_disk_through_the_app_api() {
        let samsung = candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\"));
        let netac = candidate(1, "Netac NV7000T 1TB", false, Some("E:\\"));
        let id_samsung = storage_topology::physical_disk_identity(&samsung.disk);
        let id_netac = storage_topology::physical_disk_identity(&netac.disk);
        assert_ne!(id_samsung, id_netac);
        // Same identity is produced again after "reselecting" the same
        // disk — i.e. a drive-letter change alone never changes it.
        let samsung_relettered = candidate(0, "Samsung 9100 PRO 1TB", true, Some("D:\\"));
        assert_eq!(
            id_samsung,
            storage_topology::physical_disk_identity(&samsung_relettered.disk)
        );
    }

    // ---- v0.3.6 §10 / §28: per-physical-disk switching without a rerun ----

    fn minimal_summary(read: f64, write: f64) -> StorageDiagnosticSummary {
        StorageDiagnosticSummary {
            profile: crate::storage_benchmark::StorageDiagnosticProfile {
                block_size: 1024 * 1024,
                queue_depth: 4,
                test_file_size: 512 * 1024 * 1024,
                pass_count: 4,
                stable_spread_limit_percent: 5.0,
            },
            preparation_method: "test",
            preparation_elapsed: std::time::Duration::from_secs(0),
            summary_read_mib_s: read,
            summary_write_mib_s: write,
            read_min_mib_s: read * 0.98,
            read_max_mib_s: read * 1.02,
            write_min_mib_s: write * 0.98,
            write_max_mib_s: write * 1.02,
            read_variation_percent: 1.0,
            write_variation_percent: 1.0,
            stable: true,
            raw_passes: Vec::new(),
        }
    }

    /// Simulates "this session already benchmarked this disk" by populating
    /// the per-identity cache directly (the real path is `poll_benchmark`
    /// finishing a run) and marks `benchmark_state` as if that disk's run
    /// had just completed — matching what `select_ssd_disk` would restore.
    fn seed_result(app: &mut WinStateDiagApp, index: usize, read: f64, write: f64) {
        let candidate = &app.ssd_candidates[index];
        let dir = storage_topology::benchmark_target_dir(candidate).expect("target dir");
        let physical = storage_topology::physical_disk_identity(&candidate.disk);
        let identity = ssd_history::disk_identity_with_physical(&dir, Some(physical.as_str()));
        let result = minimal_summary(read, write);
        app.ssd_results
            .insert(identity, (result.clone(), 12.5, None));
        app.benchmark_state = BenchmarkUiState::Done {
            result,
            duration_seconds: 12.5,
            previous: None,
        };
    }

    #[test]
    fn c_then_e_then_d_then_c_restores_each_disks_own_result_without_rerunning() {
        let mut app = app_with_candidates(vec![
            candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\")), // C
            candidate(1, "Netac NV7000T 1TB", false, Some("E:\\")),   // E
            candidate(2, "WD Black SN850 2TB", false, Some("D:\\")),  // D
        ]);
        app.select_ssd_disk(0);
        seed_result(&mut app, 0, 3100.0, 2600.0); // C test #1 (result #2 would just overwrite in the real flow)
        app.select_ssd_disk(1);
        seed_result(&mut app, 1, 1800.0, 1500.0); // E
        app.select_ssd_disk(2);
        seed_result(&mut app, 2, 4200.0, 3900.0); // D

        // C -> E -> D -> C, never rerunning: each selection must show that
        // disk's own cached result, never another disk's and never Idle.
        app.select_ssd_disk(0);
        match &app.benchmark_state {
            BenchmarkUiState::Done { result, .. } => {
                assert_eq!(result.summary_read_mib_s, 3100.0);
                assert_eq!(result.summary_write_mib_s, 2600.0);
            }
            _other => panic!("expected C's cached Done result, got something else"),
        }

        app.select_ssd_disk(1);
        match &app.benchmark_state {
            BenchmarkUiState::Done { result, .. } => {
                assert_eq!(result.summary_read_mib_s, 1800.0);
                assert_eq!(result.summary_write_mib_s, 1500.0);
            }
            _other => panic!("expected E's cached Done result, got something else"),
        }

        app.select_ssd_disk(2);
        match &app.benchmark_state {
            BenchmarkUiState::Done { result, .. } => {
                assert_eq!(result.summary_read_mib_s, 4200.0);
                assert_eq!(result.summary_write_mib_s, 3900.0);
            }
            _other => panic!("expected D's cached Done result, got something else"),
        }

        app.select_ssd_disk(0);
        match &app.benchmark_state {
            BenchmarkUiState::Done { result, .. } => {
                assert_eq!(result.summary_read_mib_s, 3100.0);
                assert_eq!(result.summary_write_mib_s, 2600.0);
            }
            _other => panic!("expected C's cached Done result again, got something else"),
        }

        // The selected disk stays the benchmark target throughout.
        assert_eq!(app.ssd_selected, 0);
        assert_eq!(app.benchmark_path.trim_end_matches('\\'), "C:");
    }

    #[test]
    fn selecting_a_never_benchmarked_disk_never_shows_another_disks_stale_result() {
        let mut app = app_with_candidates(vec![
            candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\")),
            candidate(1, "Netac NV7000T 1TB", false, Some("E:\\")),
        ]);
        app.select_ssd_disk(0);
        seed_result(&mut app, 0, 3100.0, 2600.0);
        // E was never benchmarked this session: selecting it must not keep
        // showing C's Done screen.
        app.select_ssd_disk(1);
        assert!(matches!(app.benchmark_state, BenchmarkUiState::Idle));
        // And the view model shows no values (never C's numbers under E).
        let vm = app.build_vm(0.0, 0.0);
        assert!(matches!(vm.ssd, SsdVm::Idle));
    }

    /// A completed run with EVERY per-disk field distinct: current values,
    /// a previous compatible run (-> deltas), spreads (-> stability),
    /// profile, passes and duration.
    #[allow(clippy::too_many_arguments)]
    fn seed_full(
        app: &mut WinStateDiagApp,
        index: usize,
        read: f64,
        write: f64,
        prev: (f64, f64),
        spreads: (f64, f64),
        passes: u32,
        duration: f64,
    ) {
        let candidate = &app.ssd_candidates[index];
        let dir = storage_topology::benchmark_target_dir(candidate).expect("target dir");
        let physical = storage_topology::physical_disk_identity(&candidate.disk);
        let identity = ssd_history::disk_identity_with_physical(&dir, Some(physical.as_str()));
        let mut result = minimal_summary(read, write);
        result.read_variation_percent = spreads.0;
        result.write_variation_percent = spreads.1;
        result.profile.pass_count = passes;
        let previous = HistoryEntry {
            timestamp_unix: 1,
            disk_identity: identity.clone(),
            block_size: result.profile.block_size,
            queue_depth: result.profile.queue_depth,
            test_file_size: result.profile.test_file_size,
            pass_count: passes,
            read_mib_s: prev.0,
            write_mib_s: prev.1,
        };
        app.ssd_results
            .insert(identity, (result.clone(), duration, Some(previous.clone())));
        app.benchmark_state = BenchmarkUiState::Done {
            result,
            duration_seconds: duration,
            previous: Some(previous),
        };
    }

    fn done_fields(app: &mut WinStateDiagApp) -> Vec<String> {
        match app.build_vm(0.0, 0.0).ssd {
            SsdVm::Done {
                read_current,
                read_previous,
                read_delta,
                write_current,
                write_previous,
                write_delta,
                meta,
                ..
            } => {
                let mut v = vec![
                    read_current,
                    read_previous.unwrap_or_default(),
                    format!("{:.3}", read_delta.unwrap_or(f64::NAN)),
                    write_current,
                    write_previous.unwrap_or_default(),
                    format!("{:.3}", write_delta.unwrap_or(f64::NAN)),
                ];
                v.extend(meta.into_iter().map(|m| m.value));
                v
            }
            _ => panic!("expected a Done view for the selected disk"),
        }
    }

    #[test]
    fn switching_c_e_third_c_restores_every_result_field_of_each_physical_disk() {
        let mut app = app_with_candidates(vec![
            candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\")),
            candidate(1, "Netac NV7000T 1TB", false, Some("E:\\")),
            candidate(2, "Kingston KC3000 2TB", false, Some("D:\\")),
        ]);
        // Two runs per disk (the second one stays "latest", with the first
        // as its "previous"), all with distinct numbers.
        app.select_ssd_disk(0);
        seed_full(
            &mut app,
            0,
            3000.0,
            2500.0,
            (2900.0, 2450.0),
            (1.0, 2.0),
            3,
            5.0,
        );
        seed_full(
            &mut app,
            0,
            3100.0,
            2600.0,
            (3000.0, 2500.0),
            (0.5, 3.1),
            4,
            6.0,
        );
        let c = done_fields(&mut app);
        app.select_ssd_disk(1);
        seed_full(
            &mut app,
            1,
            1700.0,
            1400.0,
            (1650.0, 1380.0),
            (4.0, 6.0),
            3,
            7.0,
        );
        seed_full(
            &mut app,
            1,
            1800.0,
            1500.0,
            (1700.0, 1400.0),
            (6.2, 9.5),
            4,
            8.0,
        );
        let e = done_fields(&mut app);
        app.select_ssd_disk(2);
        seed_full(
            &mut app,
            2,
            4100.0,
            3800.0,
            (4000.0, 3700.0),
            (11.0, 2.0),
            3,
            9.0,
        );
        seed_full(
            &mut app,
            2,
            4200.0,
            3900.0,
            (4100.0, 3800.0),
            (12.5, 1.2),
            4,
            10.0,
        );
        let third = done_fields(&mut app);
        assert_ne!(c, e);
        assert_ne!(e, third);
        assert_ne!(c, third);

        // No rerun from here on: every selection restores that disk's own
        // latest + previous, deltas, spreads, stability, profile, passes
        // and duration — together.
        for (index, expected) in [(0, &c), (1, &e), (2, &third), (0, &c), (1, &e), (2, &third)] {
            app.select_ssd_disk(index);
            assert_eq!(&done_fields(&mut app), expected, "disk {index}");
        }
        // The key is the physical identity, not a global "last result".
        assert_eq!(app.ssd_results.len(), 3);
        assert!(app.ssd_results.keys().all(|k| k.contains("PHYS#")));
    }

    #[test]
    fn disk_cards_show_the_real_volume_label_or_only_the_letter() {
        let mut labelled = candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\"));
        labelled.volume.as_mut().unwrap().label = "Win11".into();
        let unlabelled = candidate(1, "Netac NV7000T 1TB", false, Some("E:\\"));
        let mut app = app_with_candidates(vec![labelled, unlabelled]);
        let vm = app.build_vm(0.0, 0.0);
        assert_eq!(vm.ssd_disks[0].drive_letter, "C:");
        assert_eq!(vm.ssd_disks[0].volume_label.as_deref(), Some("Win11"));
        assert_eq!(vm.ssd_disks[1].drive_letter, "E:");
        assert_eq!(
            vm.ssd_disks[1].volume_label, None,
            "never a fabricated label"
        );
        // The label is data: identical in both UI languages.
        app.language = Language::En;
        let vm_en = app.build_vm(0.0, 0.0);
        assert_eq!(vm_en.ssd_disks[0].volume_label.as_deref(), Some("Win11"));
    }

    #[test]
    fn language_switch_ru_en_ru_keeps_all_state_and_persists_the_choice() {
        let dir = std::env::temp_dir().join(format!("wsd-lang-switch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = app_with_candidates(vec![
            candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\")),
            candidate(1, "Netac NV7000T 1TB", false, Some("E:\\")),
        ]);
        app.language_pref_dir = dir.clone();
        app.language = Language::Ru;
        app.client_name = "Алексей".into();
        app.select_ssd_disk(1);
        seed_full(
            &mut app,
            1,
            1800.0,
            1500.0,
            (1700.0, 1400.0),
            (6.2, 9.5),
            4,
            8.0,
        );
        push_journal(&mut app.journal, "raw evidence line".into());
        let values_before = done_fields(&mut app);
        let journal_before = app.journal.len();
        let path_before = app.benchmark_path.clone();

        app.apply(Action::SetLanguage(Language::En));
        let en = app.build_vm(0.0, 0.0);
        assert_eq!(en.lang, Language::En);
        assert_eq!(en.stages[0].label, i18n::EN.stage_short[0]);
        assert_eq!(en.overall.modules[0].label, i18n::EN.module_name_expc);
        assert_eq!(i18n::load(&dir), Language::En, "choice persisted");
        // Nothing else moved: selection, result, journal, target, client.
        assert_eq!(en.ssd_selected, 1);
        assert_eq!(done_fields(&mut app), values_before);
        assert_eq!(app.journal.len(), journal_before);
        assert_eq!(app.benchmark_path, path_before);
        assert_eq!(app.client_name, "Алексей");

        app.apply(Action::SetLanguage(Language::Ru));
        let ru = app.build_vm(0.0, 0.0);
        assert_eq!(ru.lang, Language::Ru);
        assert_eq!(ru.stages[0].label, i18n::RU.stage_short[0]);
        assert_eq!(i18n::load(&dir), Language::Ru, "choice persisted");
        assert_eq!(ru.ssd_selected, 1);
        assert_eq!(done_fields(&mut app), values_before);
        assert_eq!(app.journal.len(), journal_before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_generated_journal_lines_follow_the_ui_language() {
        let mut app = app_with_candidates(vec![
            candidate(0, "Samsung 9100 PRO 1TB", true, Some("C:\\")),
            candidate(1, "Netac NV7000T 1TB", false, None),
        ]);
        app.language = Language::En;
        app.select_ssd_disk(1);
        let last = app.journal.last().unwrap().message.clone();
        assert!(last.contains("no writable volume"), "{last}");
        assert!(!last.chars().any(|c| ('а'..='я').contains(&c)), "{last}");
        app.start_benchmark();
        let last = app.journal.last().unwrap().message.clone();
        assert_eq!(last, i18n::EN.journal_ssd_target_unavailable);
    }

    #[test]
    fn driver_category_labels_are_presented_in_the_ui_language() {
        let en = i18n::t(Language::En);
        let ru = i18n::t(Language::Ru);
        assert_eq!(
            localized_driver_label(en, "Чипсет (Intel)"),
            "Chipset (Intel)"
        );
        assert_eq!(
            localized_driver_label(en, "Аудио (Realtek)"),
            "Audio (Realtek)"
        );
        assert_eq!(
            localized_driver_label(en, "Сеть (Intel Wi-Fi)"),
            "Network (Intel Wi-Fi)"
        );
        assert_eq!(localized_driver_label(en, "Сеть"), "Network");
        // Device names are data: untouched.
        assert_eq!(
            localized_driver_label(en, "Intel Graphics"),
            "Intel Graphics"
        );
        assert_eq!(
            localized_driver_label(ru, "Чипсет (Intel)"),
            "Чипсет (Intel)"
        );
    }
}

#[cfg(test)]
mod ssd_layout_geometry_tests {
    //! v0.3.6 §15/§16/§28: SSD disk-card row layout and the selection
    //! connector geometry, purely as coordinate math (no rendering needed
    //! on Linux).
    use crate::ui::dashboard::{
        ssd_connector_points_for_tests, ssd_disk_card_rects_for_tests,
        ssd_ring_group_rect_for_tests, ssd_ring_rects_for_tests, ssd_slot_rects_for_tests,
    };
    use egui::Pos2;

    #[test]
    fn three_disks_are_one_horizontal_row_not_two_plus_one() {
        let rects = ssd_disk_card_rects_for_tests(Pos2::ZERO, 3);
        assert_eq!(rects.len(), 3);
        // Same row: all three top edges equal.
        let y0 = rects[0].min.y;
        assert!(rects.iter().all(|r| (r.min.y - y0).abs() < 0.01));
        // Left-to-right, non-overlapping.
        assert!(rects[0].max.x <= rects[1].min.x);
        assert!(rects[1].max.x <= rects[2].min.x);
    }

    #[test]
    fn four_disks_are_a_two_by_two_grid() {
        let rects = ssd_disk_card_rects_for_tests(Pos2::ZERO, 4);
        assert_eq!(rects.len(), 4);
        let row_ys: std::collections::BTreeSet<i32> =
            rects.iter().map(|r| r.min.y.round() as i32).collect();
        assert_eq!(row_ys.len(), 2, "four disks must be exactly two rows");
        let col_xs: std::collections::BTreeSet<i32> =
            rects.iter().map(|r| r.min.x.round() as i32).collect();
        assert_eq!(col_xs.len(), 2, "four disks must be exactly two columns");
    }

    #[test]
    fn connector_origin_follows_whichever_card_is_selected() {
        let o = Pos2::ZERO;
        let rects = ssd_disk_card_rects_for_tests(o, 3);
        let ring_group = ssd_ring_group_rect_for_tests(o);
        for (selected_idx, card) in rects.iter().enumerate() {
            let expected_x = card.center().x;
            // The connector line always runs from the selected card's
            // center-bottom to the ring group's center-top.
            assert!(
                (expected_x - rects[selected_idx].center().x).abs() < 0.01,
                "connector x must match card {selected_idx}'s own center"
            );
        }
        // Distinct cards (C / E / a third disk) have distinct centers, so
        // the connector visibly moves when selection changes.
        assert_ne!(rects[0].center().x, rects[1].center().x);
        assert_ne!(rects[1].center().x, rects[2].center().x);
        // The ring group itself is a fixed target the connector always
        // terminates at, regardless of which disk is selected.
        assert!(ring_group.width() > 0.0 && ring_group.height() > 0.0);
    }

    #[test]
    fn connector_never_has_a_diagonal_segment() {
        let o = Pos2::ZERO;
        let ring_group = ssd_ring_group_rect_for_tests(o);
        for n in [1, 2, 3, 4] {
            for (idx, card) in ssd_disk_card_rects_for_tests(o, n).iter().enumerate() {
                let pts = ssd_connector_points_for_tests(*card, ring_group);
                assert!(
                    pts.len() == 2 || pts.len() == 4,
                    "connector must be a straight run or a vertical/horizontal/vertical dog-leg"
                );
                for pair in pts.windows(2) {
                    let (a, b) = (pair[0], pair[1]);
                    let horizontal = (a.y - b.y).abs() < 0.01;
                    let vertical = (a.x - b.x).abs() < 0.01;
                    assert!(
                        horizontal || vertical,
                        "disk {n}/card {idx}: connector segment {a:?}->{b:?} is diagonal"
                    );
                }
                // First point is always the selected card's own center-bottom.
                assert!((pts[0].x - card.center().x).abs() < 0.01);
                // Last point always terminates at the ring frame's center-top.
                let last = *pts.last().unwrap();
                assert!((last.x - ring_group.center().x).abs() < 0.01);
                assert!((last.y - ring_group.min.y).abs() < 0.01);
            }
        }
    }

    #[test]
    fn ring_frame_never_touches_the_rings() {
        // A clear, uniform internal gap on all four sides (explicit
        // correction: the frame must never touch or merge with the rings).
        let frame = ssd_ring_group_rect_for_tests(Pos2::ZERO);
        let [read, write] = ssd_ring_rects_for_tests(Pos2::ZERO);
        let gaps = [
            read.min.y - frame.min.y,
            write.min.y - frame.min.y,
            read.min.x - frame.min.x,
            frame.max.x - write.max.x,
        ];
        for g in gaps {
            assert!(g >= 12.0, "ring-to-frame gap {g} < 12px ({gaps:?})");
        }
        // Bottom: the rings clear the frame by even more (the delta line
        // lives there).
        assert!(frame.max.y - read.max.y >= 12.0);
        assert!(frame.max.y - write.max.y >= 12.0);
        // Moving the layout origin moves frame and rings together.
        let shifted = ssd_ring_group_rect_for_tests(Pos2::new(0.0, 100.0));
        assert!((shifted.min.y - frame.min.y - 100.0).abs() < 0.01);
    }

    #[test]
    fn delta_text_keeps_breathing_room_above_the_frame_bottom() {
        use crate::ui::tokens::{layout as l, typography as t};
        let frame_bottom = l::SSD_RING_FRAME[1] + l::SSD_RING_FRAME[3];
        // Lowest ink of the delta line ≈ baseline + descender (0.25 em).
        let delta_bottom = l::RING_DELTA_BASELINE + t::DELTA.size * 0.25;
        assert!(
            frame_bottom - delta_bottom >= 10.0,
            "delta text too close to the frame bottom ({} px)",
            frame_bottom - delta_bottom
        );
        // And the delta line sits below the rings, never inside them.
        let ring_bottom = l::READ_RING_CENTER[1] + l::RING_OUTER_DIAMETER / 2.0;
        assert!(l::RING_DELTA_BASELINE - t::DELTA.size * 0.75 > ring_bottom);
    }

    #[test]
    fn button_row_has_clear_air_above_and_below_and_equal_heights() {
        use crate::ui::tokens::layout as l;
        let frame_bottom = l::SSD_RING_FRAME[1] + l::SSD_RING_FRAME[3];
        let (p, s) = (l::SSD_BUTTON_PRIMARY, l::SSD_BUTTON_SECONDARY);
        assert_eq!(p[3], s[3], "Run Test and Details must have equal heights");
        assert_eq!(p[1], s[1], "the two buttons form one row");
        assert!(p[2] >= s[2], "the primary button may be the wider one");
        assert!(s[2] >= 0.6 * p[2], "Details must not look tiny next to Run");
        assert!(p[1] - frame_bottom >= 8.0, "buttons rest on the frame");
        let row_bottom = p[1] + p[3];
        let strip_top = l::SSD_META_STRIP[1];
        assert!(strip_top - row_bottom >= 8.0, "buttons rest on the strip");
        let card_bottom = l::SSD_CARD[1] + l::SSD_CARD[3];
        assert!(l::SSD_META_STRIP[1] + l::SSD_META_STRIP[3] <= card_bottom - 4.0);
    }

    #[test]
    fn ssd_section_always_reserves_three_fixed_slots() {
        let reference = ssd_slot_rects_for_tests(Pos2::ZERO, 3);
        assert_eq!(reference.len(), 3);
        for n in 0..=3 {
            // The slot geometry is identical whether 0, 1, 2 or 3 SSDs
            // exist: the section never reflows.
            assert_eq!(
                ssd_slot_rects_for_tests(Pos2::ZERO, n),
                reference,
                "n = {n}"
            );
            // Occupied cards are exactly the first n reserved slots.
            let cards = ssd_disk_card_rects_for_tests(Pos2::ZERO, n);
            assert_eq!(cards.len(), n);
            assert_eq!(&cards[..], &reference[..n]);
        }
        // Equal-width slots in one row.
        assert!(
            reference
                .iter()
                .all(|r| (r.width() - reference[0].width()).abs() < 0.01)
        );
        // A 4th SSD uses a 2x2 grid INSIDE the same band.
        let grid = ssd_slot_rects_for_tests(Pos2::ZERO, 4);
        let band_top = reference[0].min.y;
        let band_bottom = reference[0].max.y;
        assert!(
            grid.iter()
                .all(|r| r.min.y >= band_top - 0.01 && r.max.y <= band_bottom + 0.01)
        );
    }

    #[test]
    fn connector_follows_slot_one_two_and_three() {
        let o = Pos2::ZERO;
        let frame = ssd_ring_group_rect_for_tests(o);
        let slots = ssd_disk_card_rects_for_tests(o, 3);
        let mut starts = Vec::new();
        for slot in &slots {
            let pts = ssd_connector_points_for_tests(*slot, frame);
            assert_eq!(pts[0], egui::pos2(slot.center().x, slot.max.y));
            let end = *pts.last().unwrap();
            assert_eq!(end, egui::pos2(frame.center().x, frame.min.y));
            starts.push(pts[0].x);
        }
        assert!(starts[0] < starts[1] && starts[1] < starts[2]);
    }

    #[test]
    fn dashboard_cards_fit_the_reference_canvas_without_overlap() {
        use crate::ui::tokens::{CANVAS_H, CANVAS_ORIGIN_IN_MASTER, CANVAS_W, layout as l};
        let cards = [
            ("client", l::CLIENT_CARD),
            ("diagnostic", l::DIAGNOSTIC_CARD),
            ("crypto", l::CRYPTO_CARD),
            ("hardware", l::HARDWARE_CARD),
            ("stages", l::STAGES_CARD),
            ("drivers", l::DRIVERS_CARD),
            ("result", l::RESULT_CARD),
            ("start", l::START_BUTTON),
            ("overall", l::OVERALL_CARD),
            ("ssd", l::SSD_CARD),
            ("journal", l::JOURNAL_CARD),
        ];
        let rect = |v: [f32; 4]| {
            egui::Rect::from_min_size(
                egui::pos2(
                    v[0] - CANVAS_ORIGIN_IN_MASTER[0],
                    v[1] - CANVAS_ORIGIN_IN_MASTER[1],
                ),
                egui::vec2(v[2], v[3]),
            )
        };
        let canvas = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(CANVAS_W, CANVAS_H));
        let status_top = l::STATUS_SEPARATOR_Y - CANVAS_ORIGIN_IN_MASTER[1];
        for (name, v) in cards {
            let r = rect(v);
            assert!(canvas.contains_rect(r), "{name} leaves the canvas");
            assert!(r.max.y <= status_top, "{name} overlaps the status bar");
        }
        for (i, (a, va)) in cards.iter().enumerate() {
            for (b, vb) in cards.iter().skip(i + 1) {
                let inter = rect(*va).intersect(rect(*vb));
                assert!(
                    inter.width() <= 0.0 || inter.height() <= 0.0,
                    "{a} overlaps {b}"
                );
            }
        }
    }
}

/// Unified session package + Stop button at application level.
#[cfg(test)]
mod session_package_tests {
    use super::*;
    use crate::report_package::read_zip;
    use std::sync::mpsc;

    fn app_with_exe(tag: &str) -> (WinStateDiagApp, PathBuf) {
        let exe = std::env::temp_dir()
            .join(format!("wsd-app-{tag}-{}", std::process::id()))
            .join("Портативная WinStateDiag");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        let mut app = WinStateDiagApp::default();
        app.client_name = "Алексей".into();
        app.computer_name = "MSI".into();
        app.reports_root = exe.join("Reports");
        app.package = Arc::new(Mutex::new(SessionPackage::new(exe.join("Reports"), None)));
        (app, exe)
    }

    fn hardware_files() -> Vec<EvidenceFile> {
        vec![
            EvidenceFile::new("Hardware_24.09.26_10-30.txt", b"HW".to_vec()),
            EvidenceFile::new("Hardware_24.09.26_10-30.json", b"{}".to_vec()),
            EvidenceFile::new("Hardware_24.09.26_10-30.html", b"<html/>".to_vec()),
        ]
    }

    /// A + H + I: Hardware alone creates the report; the viewer closing
    /// keeps the evidence; "Открыть отчёт"/"Открыть папку" use the session
    /// package under <EXE>\Reports, never TEMP.
    #[test]
    fn hardware_only_report_survives_the_viewer_and_opens_from_reports() {
        let (mut app, exe) = app_with_exe("hw");
        let (tx, rx) = std::sync::mpsc::channel();
        app.hardware = HardwareViewState::Collecting {
            rx,
            started: Instant::now(),
            saving: false,
        };
        // What the hidden collection thread does: persist, then report.
        let zip = report_package::lock(&app.package)
            .contribute("Алексей", "MSI", "24-09-26", hardware_files())
            .unwrap();
        tx.send(HardwareEvent::Saving).unwrap();
        tx.send(HardwareEvent::Persisted(Ok(zip.clone()))).unwrap();
        app.poll_hardware();
        assert!(matches!(app.hardware, HardwareViewState::Viewer { .. }));
        tx.send(HardwareEvent::Closed).unwrap();
        app.poll_hardware();
        assert!(matches!(app.hardware, HardwareViewState::Idle));
        // Evidence is still there after the viewer closed (plus the v0.4.0
        // generated manifest.json).
        let names: Vec<String> = read_zip(&zip)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .filter(|n| n != crate::manifest::MANIFEST_FILE)
            .collect();
        assert_eq!(names.len(), 3);
        assert_eq!(zip.parent(), Some(exe.join("Reports").as_path()));
        assert!(
            zip.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("Алексей-MSI-24.09.26-")
        );
        // The result card shows the package although EXPC never ran.
        match app.build_vm(0.0, 0.0).result {
            ResultVm::Done { attention, .. } => assert!(attention),
            other => panic!("expected Done, got {other:?}"),
        }
        let opened = std::cell::RefCell::new(Vec::new());
        app.open_final_report(&|p| {
            opened.borrow_mut().push(p.to_path_buf());
            Ok(())
        });
        app.open_final_report_folder(&|p| {
            opened.borrow_mut().push(engine::report_folder_of(p));
            Ok(())
        });
        let opened = opened.into_inner();
        assert_eq!(
            opened,
            vec![zip.clone(), zip.parent().unwrap().to_path_buf()]
        );
        let temp = std::env::temp_dir().join("WinStateDiag");
        assert!(opened.iter().all(|p| !p.starts_with(&temp)));
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn hardware_collection_failure_is_journaled_and_closes_the_progress() {
        let (mut app, exe) = app_with_exe("hwfail");
        let (tx, rx) = std::sync::mpsc::channel();
        app.hardware = HardwareViewState::Collecting {
            rx,
            started: Instant::now(),
            saving: false,
        };
        tx.send(HardwareEvent::Failed("код 1".into())).unwrap();
        app.poll_hardware();
        assert!(matches!(app.hardware, HardwareViewState::Idle));
        assert!(app.journal.last().unwrap().message.starts_with(&format!(
            "[ERROR] {}",
            i18n::t(app.language).module_name_hardware
        )));
        assert!(!exe.join("Reports").exists(), "no fake report");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn ssd_benchmark_and_held_driver_audit_join_the_same_package() {
        let (mut app, exe) = app_with_exe("mods");
        // Audit offered to an unbound, unresolved package: held, no folder.
        let held = report_package::lock(&app.package)
            .offer(vec![EvidenceFile::new(
                "DriverAudit_24-09-26_09-00-00.json",
                b"{}".to_vec(),
            )])
            .unwrap();
        assert!(held.is_none());
        assert!(!exe.join("Reports").exists());
        app.contribute_evidence(
            "storage",
            "SSD benchmark",
            vec![EvidenceFile::new(
                "SSD_Benchmark_24.09.26_10-35.txt",
                b"SSD".to_vec(),
            )],
        );
        app.contribute_evidence("storage", "Hardware Report", hardware_files());
        let zip = report_package::lock(&app.package).final_zip().unwrap();
        let names: Vec<String> = read_zip(&zip)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.contains(&"DriverAudit_24-09-26_09-00-00.json".to_string()));
        assert!(names.contains(&"SSD_Benchmark_24.09.26_10-35.txt".to_string()));
        assert!(names.contains(&"Hardware_24.09.26_10-30.json".to_string()));
        let dirs = std::fs::read_dir(exe.join("Reports")).unwrap().count();
        assert_eq!(dirs, 1, "no (2) folder within one session");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn firmware_completion_waits_for_in_session_driver_results() {
        let (mut app, _) = app_with_exe("firmware-a5");
        let (tx, rx) = mpsc::channel();
        app.expc_tracker.session_drivers = Some(SessionDriverStage::Queued);
        app.state = RunState::Running {
            stage: Stage::SystemDiagnostics,
            step_done: 98,
            step_total: 100,
            stage_message: String::new(),
            rx,
        };
        let notify = |suffix: &str| EngineEvent::ExpcProgress {
            percent: 100,
            message: format!("{}{}", EXPC_STEP_LABELS[13], suffix),
        };
        tx.send(notify("")).unwrap();
        tx.send(notify(" — завершено")).unwrap();
        app.poll_engine();
        let queued = app.build_vm(0., 0.);
        assert_eq!(queued.stages[13].state, RowState::Running);
        assert_eq!(queued.stages[13].fraction, None);
        tx.send(EngineEvent::Stage(Stage::DriverAudit)).unwrap();
        tx.send(EngineEvent::Log(
            "A5_PROGRESS|Native date fallback: 53/53".into(),
        ))
        .unwrap();
        app.poll_engine();
        let checking = app.build_vm(0., 0.);
        assert_eq!(checking.stages[13].fraction, None);
        assert!(checking.stages[13].active);
        assert!(checking.overall.fraction < 1.);
        let partial = crate::driver_audit::classify(&crate::driver_audit::RawAudit::default());
        tx.send(EngineEvent::DriverAudit(Ok(Box::new(partial))))
            .unwrap();
        app.poll_engine();
        let limited = app.build_vm(0., 0.);
        assert_eq!(limited.stages[13].state, RowState::Partial);
        assert_ne!(limited.stages[13].right_text, "100%");
        tx.send(EngineEvent::DriverAudit(Err(
            "fixture: acquisition failed".into()
        )))
        .unwrap();
        app.poll_engine();
        assert_eq!(app.build_vm(0., 0.).stages[13].state, RowState::Error);
        app.expc_tracker.session_drivers = Some(SessionDriverStage::Complete);
        assert_eq!(app.build_vm(0., 0.).stages[13].fraction, Some(1.));
        app.expc_tracker.session_drivers = Some(SessionDriverStage::Running);
        app.state = RunState::Cancelled {
            stage: Stage::DriverAudit,
            note: "test".into(),
        };
        let stopped = app.build_vm(0., 0.);
        assert_eq!(stopped.stages[13].fraction, None);
        assert_eq!(stopped.stages[13].state, RowState::Pending);
    }

    #[test]
    fn display_completed_diagnostics_while_report_worker_holds_package() {
        let (mut app, exe) = app_with_exe("nonblocking-zip");
        let package = Arc::clone(&app.package);
        let (locked, waiting) = mpsc::channel();
        let (release, signal) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _write_in_flight = report_package::lock(&package);
            locked.send(()).unwrap();
            signal.recv_timeout(Duration::from_secs(2)).is_ok()
        });
        waiting.recv().unwrap();
        app.state = RunState::Done {
            zip_path: exe.join("fixture.zip"),
        };
        let vm = app.build_vm(0., 0.);
        let _ = release.send(());
        assert!(
            worker.join().unwrap(),
            "the UI waited for the package worker"
        );
        assert_eq!(vm.stages.len(), 14);
    }

    /// Stop button: enabled only while running; after cancellation the UI
    /// is startable again and says what happened.
    #[test]
    fn stop_returns_the_ui_to_a_startable_state() {
        let (mut app, exe) = app_with_exe("stop");
        assert!(!app.build_vm(0.0, 0.0).stop_enabled, "hidden when idle");
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        app.session_cancel = Some(Arc::clone(&cancel));
        app.state = RunState::Running {
            stage: Stage::SystemDiagnostics,
            step_done: 10,
            step_total: 100,
            stage_message: String::new(),
            rx,
        };
        assert!(app.build_vm(0.0, 0.0).stop_enabled);
        app.apply(Action::Stop);
        assert!(cancel.load(Ordering::SeqCst), "graceful request sent");
        assert!(!app.build_vm(0.0, 0.0).stop_enabled, "no double stop");
        tx.send(EngineEvent::Cancelled {
            zip_path: None,
            note: "Данные ещё не были собраны — отчёт не создавался.".into(),
        })
        .unwrap();
        app.poll_engine();
        assert!(matches!(app.state, RunState::Cancelled { .. }));
        let vm = app.build_vm(0.0, 0.0);
        assert_eq!(vm.operation.name, "Диагностика остановлена пользователем");
        assert!(matches!(vm.start, StartVm::Start { enabled: true }));
        assert!(!vm.stop_enabled);
        assert!(vm.controls_enabled);
        assert!(matches!(vm.result, ResultVm::Idle), "no fake report");
        assert_eq!(vm.overall.status_text, "Остановлено");
        assert!(
            app.journal
                .iter()
                .any(|e| e.message == "[INFO] Диагностика остановлена пользователем.")
        );
        // Never presented as a successful EXPC run.
        assert!(expc_status(&app.state) != ModuleStatus::Done);
        // A new diagnostic can be started afterwards.
        assert!(!app.is_running());
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn cancelled_run_with_partial_evidence_shows_the_session_report() {
        let (mut app, exe) = app_with_exe("stop2");
        let zip = report_package::lock(&app.package)
            .contribute(
                "Алексей",
                "MSI",
                "24-09-26",
                vec![EvidenceFile::new(
                    "EXPC_24.09.26_10-30_USER_CANCELLED.txt",
                    b"x".to_vec(),
                )],
            )
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        app.state = RunState::Running {
            stage: Stage::SystemDiagnostics,
            step_done: 0,
            step_total: 100,
            stage_message: String::new(),
            rx,
        };
        tx.send(EngineEvent::Cancelled {
            zip_path: Some(zip.clone()),
            note: "Собранные данные сохранены".into(),
        })
        .unwrap();
        app.poll_engine();
        match app.build_vm(0.0, 0.0).result {
            ResultVm::Done { path_display, .. } => assert!(path_display.contains("Алексей-MSI")),
            other => panic!("expected the session report, got {other:?}"),
        }
        assert!(
            report_package::lock(&app.package)
                .completed_modules()
                .is_empty()
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    /// CryptoPro card: ReHash available only from NO HASH; the vm never
    /// shows two states; ReHash only ever starts from NO HASH (one click,
    /// no confirmation dialog).
    #[test]
    fn crypto_card_offers_rehash_only_for_no_hash() {
        let (mut app, exe) = app_with_exe("crypto");
        // v1.0 Startup Idle: not checked at launch; "Checking" only while a
        // check actually runs.
        assert_eq!(app.build_vm(0.0, 0.0).crypto, CryptoVm::NotChecked);
        let (_keep, rx) = std::sync::mpsc::channel();
        app.crypto_rx = Some(rx);
        assert_eq!(app.build_vm(0.0, 0.0).crypto, CryptoVm::Checking);
        app.crypto_rx = None;
        for (state, vm, starts_rehash) in [
            (cryptopro::HashState::HashOk, CryptoVm::HashOk, false),
            (
                cryptopro::HashState::NotInstalled,
                CryptoVm::NotInstalled,
                false,
            ),
            (
                cryptopro::HashState::CheckError("x".into()),
                CryptoVm::CheckError,
                false,
            ),
            (cryptopro::HashState::NoHash, CryptoVm::NoHash, true),
        ] {
            app.crypto = Some(state);
            app.crypto_rx = None;
            assert_eq!(app.build_vm(0.0, 0.0).crypto, vm);
            // Explicit click starts directly, but only from NO HASH.
            app.apply(Action::CryptoRehashRequest);
            assert_eq!(
                app.crypto_rx.is_some(),
                starts_rehash,
                "{vm:?}: ReHash must start only from NO HASH, on explicit click"
            );
            assert!(!app.crypto_rehash_confirm);
            // Drain so the next iteration starts clean.
            app.crypto_rx = None;
        }
        // A check result lands in the card and the journal.
        let (tx, rx) = std::sync::mpsc::channel();
        app.crypto_rx = Some(rx);
        tx.send(CryptoEvent::Checked(
            cryptopro::Detection::NotInstalled,
            cryptopro::HashState::NotInstalled,
        ))
        .unwrap();
        app.poll_crypto();
        assert_eq!(app.crypto, Some(cryptopro::HashState::NotInstalled));
        assert!(
            app.journal
                .iter()
                .any(|e| e.message == "[INFO] CryptoPro не установлен.")
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }
}

/// v0.3.7 journal: Open button, complete session journal viewer,
/// Save / Copy / Close, Clear safety and RU/EN with the viewer open.
#[cfg(test)]
mod journal_viewer_tests {
    use super::*;
    use crate::ui::tokens::{CANVAS_ORIGIN_IN_MASTER, layout as l};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wsd-journal-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn app_in(dir: &Path) -> WinStateDiagApp {
        let mut app = WinStateDiagApp::default();
        app.reports_root = dir.join("Reports");
        app.language_pref_dir = dir.to_path_buf();
        app.language = Language::Ru;
        app
    }

    fn fill(app: &mut WinStateDiagApp, n: usize) {
        for i in 0..n {
            push_journal(&mut app.journal, format!("строка журнала №{i} / line {i}"));
        }
    }

    fn frame(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        f: impl FnMut(&mut egui::Ui),
    ) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1400.0, 1200.0))),
            events,
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, f);
        // No GPU in unit tests: the texture uploads eframe's renderer would
        // apply are consumed here on purpose (epaint debug-asserts when an
        // unapplied `TexturesDelta` is dropped).
        out.textures_delta.clear();
        out
    }

    #[test]
    fn test_frames_consume_their_texture_deltas() {
        let ctx = egui::Context::default();
        // A fresh context really does emit texture uploads (font atlas)...
        let mut raw = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.label("Журнал WinDiag");
        });
        assert!(!raw.textures_delta.is_empty());
        raw.textures_delta.clear();
        // ...and every frame of the test helper hands back none unapplied,
        // including the frame that lays out the viewer for the first time.
        let dir = temp_dir("deltas");
        let mut app = app_in(&dir);
        fill(&mut app, 20);
        app.apply(Action::OpenJournal);
        let fresh = egui::Context::default();
        for _ in 0..3 {
            let out = frame(&fresh, Vec::new(), |ui| app.journal_window(ui.ctx()));
            assert!(out.textures_delta.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn texts(out: &egui::FullOutput) -> Vec<String> {
        fn walk(shape: &egui::Shape, acc: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(t) => acc.push(t.galley.text().to_string()),
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, acc)),
                _ => {}
            }
        }
        let mut acc = Vec::new();
        for clipped in &out.shapes {
            walk(&clipped.shape, &mut acc);
        }
        acc
    }

    fn render_viewer(app: &mut WinStateDiagApp, ctx: &egui::Context) -> Vec<String> {
        let mut last = Vec::new();
        for _ in 0..3 {
            let out = frame(ctx, Vec::new(), |ui| app.journal_window(ui.ctx()));
            last = texts(&out);
        }
        last
    }

    #[test]
    fn open_journal_action_opens_the_viewer_without_touching_the_journal() {
        let dir = temp_dir("open");
        let mut app = app_in(&dir);
        fill(&mut app, 5);
        assert!(!app.journal_viewer_open);
        app.apply(Action::OpenJournal);
        assert!(app.journal_viewer_open);
        assert_eq!(app.journal.len(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn journal_open_button_sits_left_of_clear_with_the_same_size() {
        let (open, clear, card) = (
            l::JOURNAL_OPEN_BUTTON,
            l::JOURNAL_CLEAR_BUTTON,
            l::JOURNAL_CARD,
        );
        // Approved Clear button and card geometry are unchanged.
        assert_eq!(clear, [1224.0, 970.0, 117.0, 29.0]);
        assert_eq!(card, [571.0, 966.0, 788.0, 133.0]);
        // Same row, height and width (balanced pair), clean 8 px gap.
        assert_eq!(open[1], clear[1]);
        assert_eq!(open[3], clear[3]);
        assert_eq!(open[2], clear[2]);
        assert_eq!(clear[0] - (open[0] + open[2]), 8.0);
        // Inside the card, above the log panel, clear of the title.
        assert!(open[0] > card[0] + 250.0);
        assert!(open[1] >= card[1] && open[1] + open[3] <= l::JOURNAL_PANEL[1]);
    }

    #[test]
    fn journal_context_menu_retains_open_without_extra_a6_buttons() {
        fn find(shape: &egui::Shape, label: &str) -> Option<egui::Pos2> {
            match shape {
                egui::Shape::Text(t) if t.galley.job.text == label => {
                    Some(t.pos + t.galley.rect.size() / 2.0)
                }
                egui::Shape::Vec(v) => v.iter().find_map(|s| find(s, label)),
                _ => None,
            }
        }
        for lang in [Language::Ru, Language::En] {
            let dir = temp_dir("context-open");
            let mut app = app_in(&dir);
            app.language = lang;
            fill(&mut app, 5);
            let ctx = egui::Context::default();
            fonts::install(&ctx);
            let vm = app.build_vm(0.0, 0.0);
            let b = l::JOURNAL_COMPACT_CARD;
            let at = egui::pos2(
                b[0] - CANVAS_ORIGIN_IN_MASTER[0] + b[2] / 2.,
                b[1] - CANVAS_ORIGIN_IN_MASTER[1]
                    + b[3] / 2.
                    + l::BODY_SHIFT
                    + l::DIAG_JOURNAL_SHIFT[1],
            );
            let draw = |events| {
                let mut actions = vec![];
                let (mut client, mut mode, mut deep, mut hw, mut bench) = (
                    app.client_name.clone(),
                    app.mode,
                    app.deep_checks,
                    app.include_hardware,
                    app.benchmark_path.clone(),
                );
                let out = frame(&ctx, events, |ui| {
                    let mut controls = Controls {
                        client_name: &mut client,
                        mode: &mut mode,
                        deep_checks: &mut deep,
                        include_hardware: &mut hw,
                        benchmark_path: &mut bench,
                    };
                    dashboard::draw(ui, egui::Pos2::ZERO, &vm, &mut controls, &mut actions);
                });
                (out, actions)
            };
            let d = i18n::t(lang);
            let (out, _) = draw(vec![]);
            let visible = texts(&out);
            assert!(
                !visible
                    .iter()
                    .any(|s| s == d.journal_open_button || s == d.journal_clear_button)
            );
            for events in [
                vec![],
                vec![egui::Event::PointerMoved(at)],
                vec![egui::Event::PointerButton {
                    pos: at,
                    button: egui::PointerButton::Secondary,
                    pressed: true,
                    modifiers: Default::default(),
                }],
                vec![egui::Event::PointerButton {
                    pos: at,
                    button: egui::PointerButton::Secondary,
                    pressed: false,
                    modifiers: Default::default(),
                }],
            ] {
                let _ = draw(events);
            }
            let mut point = None;
            for _ in 0..3 {
                let (out, _) = draw(vec![]);
                point = out
                    .shapes
                    .iter()
                    .find_map(|s| find(&s.shape, d.journal_open_button))
                    .or(point);
            }
            let point = point.expect("Open journal remains in the context menu");
            let mut all = vec![];
            for pressed in [true, false] {
                let (_, actions) = draw(vec![
                    egui::Event::PointerMoved(point),
                    egui::Event::PointerButton {
                        pos: point,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ]);
                all.extend(actions);
            }
            assert!(all.iter().any(|a| matches!(a, Action::OpenJournal)));
            assert!(!all.iter().any(|a| matches!(a, Action::ClearLog)));
        }
    }

    #[test]
    fn full_journal_is_not_truncated_by_the_dashboard_window() {
        let dir = temp_dir("full");
        let mut app = app_in(&dir);
        fill(&mut app, 1500);
        let vm = app.build_vm(0.0, 0.0);
        // Dashboard: presentation window of the most recent lines only.
        assert_eq!(vm.journal.len(), JOURNAL_LIMIT);
        assert_eq!(
            vm.journal.last().unwrap().message,
            "строка журнала №1499 / line 1499"
        );
        // Session journal: every line.
        assert_eq!(app.journal.len(), 1500);
        let text = app.journal.full_text(i18n::t(app.language));
        assert_eq!(text.lines().count(), 1500);
        assert!(text.contains("строка журнала №0 / line 0\r\n"));
        assert!(text.ends_with("строка журнала №1499 / line 1499\r\n"));
        // The viewer lays out every line (lazily, but all rows exist).
        app.journal_viewer_open = true;
        let ctx = egui::Context::default();
        let shown = render_viewer(&mut app, &ctx);
        assert!(
            shown
                .iter()
                .any(|t| t.ends_with("строка журнала №1499 / line 1499"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_cap_bounds_memory_and_says_so() {
        let mut j = SessionJournal::default();
        for i in 0..JOURNAL_SESSION_CAP + 1 {
            j.push(format!("l{i}"));
        }
        assert!(j.len() <= JOURNAL_SESSION_CAP);
        assert!(j.dropped > 0);
        assert_eq!(j.dropped + j.len(), JOURNAL_SESSION_CAP + 1);
        assert_eq!(j.last().unwrap().message, format!("l{JOURNAL_SESSION_CAP}"));
        let text = j.full_text(i18n::t(Language::En));
        assert!(text.starts_with(&format!(
            "Earlier lines not kept (memory limit): {}",
            j.dropped
        )));
    }

    #[test]
    fn copy_puts_the_complete_journal_on_the_clipboard() {
        let dir = temp_dir("copy");
        let mut app = app_in(&dir);
        fill(&mut app, 750);
        app.apply(Action::OpenJournal);
        let ctx = egui::Context::default();
        let out = frame(&ctx, Vec::new(), |ui| {
            app.journal_viewer_act(ui.ctx(), JournalViewerAction::Copy)
        });
        let copied: Vec<&String> = out
            .platform_output
            .commands
            .iter()
            .filter_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t),
                _ => None,
            })
            .collect();
        assert_eq!(copied.len(), 1);
        let expected = app.journal.full_text(i18n::t(app.language));
        assert_eq!(copied[0], &expected);
        assert_eq!(copied[0].lines().count(), 750);
        assert!(copied[0].contains("строка журнала №0 / line 0"));
        // Copy neither clears nor closes.
        assert_eq!(app.journal.len(), 750);
        assert!(app.journal_viewer_open);
        assert!(matches!(
            app.journal_viewer_status,
            Some(JournalViewerStatus::Copied)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn close_only_hides_the_viewer() {
        let dir = temp_dir("close");
        let mut app = app_in(&dir);
        fill(&mut app, 10);
        app.apply(Action::OpenJournal);
        let ctx = egui::Context::default();
        frame(&ctx, Vec::new(), |ui| {
            app.journal_viewer_act(ui.ctx(), JournalViewerAction::Close)
        });
        assert!(!app.journal_viewer_open);
        assert_eq!(app.journal.len(), 10);
        assert_eq!(app.build_vm(0.0, 0.0).journal.len(), 10);
        assert!(!app.reports_root.exists(), "Close writes nothing");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push((p.clone(), std::fs::read(&p).unwrap()));
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn clear_empties_the_dashboard_journal_but_never_evidence() {
        let dir = temp_dir("clear");
        let mut app = app_in(&dir);
        // Every kind of on-disk evidence a session produces.
        let report = app.reports_root.join("Клиент - PC - 28-09-26");
        std::fs::create_dir_all(&report).unwrap();
        for (name, body) in [
            ("EXPC_Diagnostic_28.09.26_10-00.txt", "diagnostic txt"),
            ("EXPC_Diagnostic_28.09.26_10-00.json", "{\"diag\":1}"),
            ("DriverAudit_28-09-26_10-01-00.json", "{\"drivers\":1}"),
            ("DriverAudit_28-09-26_10-01-00.txt", "driver audit"),
            ("Hardware_28.09.26_10-02.json", "{\"hw\":1}"),
            ("SSD_Benchmark_28.09.26_10-03.txt", "ssd bench"),
            ("SSD_Benchmark_28.09.26_10-03.json", "{\"ssd\":1}"),
            ("ssd_benchmark_history.log", "history line"),
            ("WinStateDiag_startup.log", "persisted log"),
            ("Клиент - PC - 28-09-26.zip", "PK zip bytes"),
        ] {
            std::fs::write(report.join(name), body).unwrap();
        }
        std::fs::create_dir_all(journal_logs_dir(&app.reports_root)).unwrap();
        std::fs::write(
            journal_logs_dir(&app.reports_root).join("WinDiag_Log_2026-09-28_10-00-00.txt"),
            "saved journal",
        )
        .unwrap();
        let before = snapshot(&dir);
        assert_eq!(before.len(), 11);

        fill(&mut app, 40);
        app.apply(Action::OpenJournal);
        assert_eq!(app.build_vm(0.0, 0.0).journal.len(), 40);
        app.apply(Action::ClearLog);

        // GUI journal cleared...
        assert!(app.build_vm(0.0, 0.0).journal.is_empty());
        // ...the session journal (viewer / Save / Copy) and the viewer stay...
        assert_eq!(app.journal.len(), 40);
        assert!(app.journal_viewer_open);
        let text = app.journal.full_text(i18n::t(app.language));
        assert_eq!(text.lines().count(), 40);
        // ...and every evidence / report / history / ZIP / log byte survives.
        assert_eq!(snapshot(&dir), before);

        // New lines after Clear appear on the card again.
        push_journal(&mut app.journal, "после очистки".into());
        let vm = app.build_vm(0.0, 0.0);
        assert_eq!(vm.journal.len(), 1);
        assert_eq!(vm.journal[0].message, "после очистки");
        assert_eq!(app.journal.len(), 41);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_file_name_has_the_required_format() {
        let t = sysinfo::LocalTime {
            year: 2026,
            month: 9,
            day: 8,
            hour: 7,
            minute: 5,
            second: 3,
        };
        assert_eq!(
            journal_log_file_name(t),
            "WinDiag_Log_2026-09-08_07-05-03.txt"
        );
        let now = journal_log_file_name(sysinfo::local_time());
        assert_eq!(now.len(), "WinDiag_Log_YYYY-MM-DD_HH-MM-SS.txt".len());
        assert!(now.starts_with("WinDiag_Log_") && now.ends_with(".txt"));
        assert_eq!(
            journal_logs_dir(Path::new("X").join("Reports").as_path()),
            crate::app_paths::data_root(Path::new("X")).join("Logs")
        );
    }

    #[test]
    fn save_writes_the_complete_journal_as_utf8_and_shows_the_path() {
        let dir = temp_dir("save");
        let mut app = app_in(&dir);
        fill(&mut app, 600);
        app.apply(Action::OpenJournal);
        app.apply(Action::ClearLog); // Save still writes the whole session.
        let expected = app.journal.full_text(i18n::t(app.language));
        let ctx = egui::Context::default();
        frame(&ctx, Vec::new(), |ui| {
            app.journal_viewer_act(ui.ctx(), JournalViewerAction::Save)
        });
        let Some(JournalViewerStatus::Saved(path)) = &app.journal_viewer_status else {
            panic!("save failed");
        };
        let path = path.clone();
        assert_eq!(path.parent().unwrap(), journal_logs_dir(&app.reports_root));
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(
            name.starts_with("WinDiag_Log_") && name.ends_with(".txt"),
            "{name}"
        );
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..3], &[0xEF, 0xBB, 0xBF]);
        let text = String::from_utf8(bytes[3..].to_vec()).expect("valid UTF-8");
        assert_eq!(text, expected);
        assert_eq!(text.lines().count(), 600);
        // Nothing loose in the Reports root; only the Logs folder was made.
        let root: Vec<_> = std::fs::read_dir(report_package::persistent_dir(&app.reports_root))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(root.len(), 1);
        assert!(root[0].path().is_dir());
        // The saved path is shown in the viewer (and noted in the journal).
        let shown = render_viewer(&mut app, &ctx);
        let d = i18n::t(app.language);
        let status = format!("{}: {}", d.journal_viewer_saved, path.display());
        assert!(shown.iter().any(|t| t == &status), "{shown:?}");
        assert_eq!(app.journal.last().unwrap().message, status);
        assert!(app.journal_viewer_open);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_failure_is_reported_not_hidden() {
        let dir = temp_dir("savefail");
        let mut app = app_in(&dir);
        fill(&mut app, 3);
        // `Reports` is a file: the Logs folder cannot be created.
        std::fs::write(crate::app_paths::data_root(&dir), "not a folder").unwrap();
        let ctx = egui::Context::default();
        frame(&ctx, Vec::new(), |ui| {
            app.journal_viewer_act(ui.ctx(), JournalViewerAction::Save)
        });
        assert!(matches!(
            app.journal_viewer_status,
            Some(JournalViewerStatus::SaveFailed(_))
        ));
        let last = &app.journal.last().unwrap().message;
        assert!(
            last.starts_with("[ERROR] Не удалось сохранить журнал"),
            "{last}"
        );
        assert_eq!(
            std::fs::read(crate::app_paths::data_root(&dir)).unwrap(),
            b"not a folder"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn viewer_shows_russian_and_english_strings() {
        let dir = temp_dir("strings");
        let mut app = app_in(&dir);
        fill(&mut app, 4);
        app.apply(Action::OpenJournal);
        for (lang, title, buttons, other_title) in [
            (
                Language::Ru,
                "Журнал WinDiag",
                ["Сохранить", "Копировать", "Закрыть"],
                "WinDiag Log",
            ),
            (
                Language::En,
                "WinDiag Log",
                ["Save", "Copy", "Close"],
                "Журнал WinDiag",
            ),
        ] {
            app.language = lang;
            let ctx = egui::Context::default();
            let shown = render_viewer(&mut app, &ctx);
            assert!(shown.iter().any(|t| t == title), "{lang:?}: {shown:?}");
            for b in buttons {
                assert!(shown.iter().any(|t| t == b), "{lang:?}: {b}");
            }
            assert!(!shown.iter().any(|t| t == other_title));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn language_switch_with_the_viewer_open_updates_it_immediately() {
        let dir = temp_dir("lang");
        let mut app = app_in(&dir);
        fill(&mut app, 300);
        app.apply(Action::OpenJournal);
        let ctx = egui::Context::default();
        let ru = render_viewer(&mut app, &ctx);
        assert!(ru.iter().any(|t| t == "Журнал WinDiag"));
        for (lang, title, save) in [
            (Language::En, "WinDiag Log", "Save"),
            (Language::Ru, "Журнал WinDiag", "Сохранить"),
        ] {
            app.apply(Action::SetLanguage(lang));
            // The very next frame (same context, same window) is translated.
            let out = frame(&ctx, Vec::new(), |ui| app.journal_window(ui.ctx()));
            let shown = texts(&out);
            assert!(shown.iter().any(|t| t == title), "{lang:?}: {shown:?}");
            assert!(shown.iter().any(|t| t == save), "{lang:?}");
            assert!(app.journal_viewer_open, "viewer stays open");
            assert_eq!(app.journal.len(), 300, "no journal loss");
            assert!(egui::AreaState::load(&ctx, egui::Id::new("wsd_journal_viewer")).is_some());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// v0.4.0: deep-check result state, compact journal viewer and the
/// fail-safe ZIP-only report folder at app level.
#[cfg(test)]
mod v040_tests {
    use super::*;
    use crate::deep_checks::ResultSource;
    use crate::report_package::read_zip;

    fn app_in(tag: &str) -> (WinStateDiagApp, PathBuf) {
        let exe = std::env::temp_dir()
            .join(format!("wsd-v040-{tag}-{}", std::process::id()))
            .join("WinStateDiag");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        std::fs::create_dir_all(&exe).unwrap();
        let mut app = WinStateDiagApp::default();
        app.client_name = "Алексей".into();
        app.computer_name = "MSI".into();
        app.reports_root = exe.join("Reports");
        app.language_pref_dir = exe.clone();
        app.language = Language::Ru;
        app.package = Arc::new(Mutex::new(SessionPackage::new(exe.join("Reports"), None)));
        (app, exe)
    }

    fn outcome(check: DeepCheck, result: CheckResult) -> DeepCheckOutcome {
        DeepCheckOutcome {
            check,
            result,
            detail: "evidence detail".into(),
            source: ResultSource::ExpcJson,
        }
    }

    fn completed_run(app: &mut WinStateDiagApp) {
        for s in app.expc_tracker.status.iter_mut() {
            *s = SubStageStatus::Done;
        }
        app.state = RunState::Done {
            zip_path: PathBuf::from("x.zip"),
        };
    }

    #[test]
    fn deep_check_results_are_shown_separately_from_completion() {
        let (mut app, exe) = app_in("rows");
        completed_run(&mut app);
        app.apply_deep_checks(vec![
            outcome(DeepCheck::Sfc, CheckResult::Ok),
            outcome(DeepCheck::Dism, CheckResult::Attention),
            outcome(DeepCheck::Chkdsk, CheckResult::Error),
        ]);
        let vm = app.build_vm(0.0, 0.0);
        let row = |i: usize| &vm.stages[i];
        // Progress / completion semantics are unchanged: every deep check
        // row is Done at 100% whatever it found.
        for i in [10, 11, 12] {
            assert_eq!(row(i).state, RowState::Done);
            assert_eq!(row(i).right_text, "100%");
            assert_eq!(row(i).fraction, Some(1.0));
        }
        assert_eq!(row(10).finding, Some(StageFinding::Ok));
        assert_eq!(row(11).finding, Some(StageFinding::Attention));
        assert_eq!(row(12).finding, Some(StageFinding::Error));
        // Non-deep rows carry no finding.
        assert!(
            vm.stages
                .iter()
                .enumerate()
                .all(|(i, r)| (10..=12).contains(&i) || r.finding.is_none())
        );
        // The hover explains it, with the manual command as text only.
        assert!(
            row(11)
                .full_label
                .contains("DISM: хранилище компонентов Windows требует восстановления.")
        );
        assert!(
            row(11)
                .full_label
                .contains("DISM /Online /Cleanup-Image /RestoreHealth")
        );
        assert!(row(11).full_label.contains("WinDiag её не запускает"));
        assert!(!row(10).full_label.contains("/scannow"));
        // Journal: explanation + manual command for ATTENTION.
        let lines: Vec<String> = app.journal.iter().map(|e| e.message.clone()).collect();
        assert!(
            lines.contains(
                &"SFC: нарушений целостности системных файлов не обнаружено.".to_string()
            )
        );
        assert!(lines.contains(
            &"[WARN] DISM: хранилище компонентов Windows требует восстановления.".to_string()
        ));
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("DISM: команда для ручного выполнения")
                    && l.ends_with("DISM /Online /Cleanup-Image /RestoreHealth"))
        );
        assert!(lines.contains(&"[ERROR] CHKDSK: проверку не удалось выполнить.".to_string()));
        // The finding is kept in view on the stages card after the run.
        assert_eq!(dashboard::stage_window_start(&vm.stages, l_visible()), 9);
        // EN.
        app.language = Language::En;
        let vm = app.build_vm(0.0, 0.0);
        assert!(
            vm.stages[11]
                .full_label
                .contains("DISM: the Windows component store is repairable.")
        );
        assert!(
            vm.stages[11]
                .full_label
                .contains("(WinDiag does not run it)")
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    fn l_visible() -> usize {
        crate::ui::tokens::layout::STAGE_VISIBLE_ROWS
    }

    #[test]
    fn skipped_or_missing_results_keep_the_existing_semantics() {
        let (mut app, exe) = app_in("skip");
        completed_run(&mut app);
        app.apply_deep_checks(vec![
            outcome(DeepCheck::Sfc, CheckResult::Skipped),
            outcome(DeepCheck::Dism, CheckResult::Unknown),
        ]);
        let vm = app.build_vm(0.0, 0.0);
        assert_eq!(vm.stages[10].finding, None);
        assert_eq!(vm.stages[11].finding, Some(StageFinding::Unknown));
        assert_eq!(vm.stages[12].finding, None);
        // Skipped checks are not journaled as findings.
        assert!(!app.journal.iter().any(|e| e.message.starts_with("SFC:")));
        // A new run clears the previous results.
        app.apply(Action::Reset);
        assert!(app.deep_check_results.is_empty());
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn journal_viewer_opens_compact_near_540_by_580() {
        let (mut app, exe) = app_in("viewer");
        for i in 0..50 {
            push_journal(&mut app.journal, format!("line {i}"));
        }
        app.apply(Action::OpenJournal);
        let ctx = egui::Context::default();
        for _ in 0..3 {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1376.0, 1108.0))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| app.journal_window(ui.ctx()));
            out.textures_delta.clear();
        }
        let area = egui::AreaState::load(&ctx, egui::Id::new("wsd_journal_viewer")).unwrap();
        let rect = area.rect();
        assert!((rect.width() - 540.0).abs() <= 40.0, "{rect:?}");
        assert!((rect.height() - 580.0).abs() <= 60.0, "{rect:?}");
        // Over the right side of the dashboard, fully on screen.
        assert!(rect.left() > 1376.0 / 2.0, "{rect:?}");
        assert!(
            rect.right() <= 1376.0 && rect.bottom() <= 1108.0,
            "{rect:?}"
        );
        assert_eq!(JOURNAL_VIEWER_SIZE, [540.0, 580.0]);
        // Still the complete session journal, still open, nothing cleared.
        assert_eq!(app.journal.len(), 50);
        assert!(app.journal_viewer_open);
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    fn report_folder(app: &WinStateDiagApp) -> PathBuf {
        report_package::lock(&app.package)
            .identity()
            .unwrap()
            .report_dir
            .clone()
    }

    #[test]
    fn stopped_or_failed_sessions_keep_loose_evidence_until_a_final_success() {
        let (mut app, exe) = app_in("stop");
        app.contribute_evidence(
            "storage",
            "EXPC",
            vec![EvidenceFile::new(
                "EXPC_Diagnostic_24.09.26_10-30_USER_CANCELLED.txt",
                b"partial".to_vec(),
            )],
        );
        let dir = report_folder(&app);
        let count = || std::fs::read_dir(&dir).map(|r| r.count()).unwrap_or(0);
        let before = count();
        assert!(before >= 1);
        for state in [
            RunState::Cancelled {
                stage: Stage::SystemDiagnostics,
                note: String::new(),
            },
            RunState::Failed {
                message: "x".into(),
                stage: Stage::SystemDiagnostics,
            },
        ] {
            app.state = state;
            app.finalize_report_if_idle();
            assert_eq!(count(), before, "evidence kept");
        }
        // A later successful hardware-only workflow finalizes the package.
        app.state = RunState::Idle;
        app.contribute_evidence(
            "storage",
            "Hardware Report",
            vec![EvidenceFile::new(
                "Hardware_24.09.26_10-40.json",
                b"{}".to_vec(),
            )],
        );
        app.finalize_report_if_idle();
        assert_eq!(count(), 0, "workspace cleaned; ZIP in Reports");
        let zip = report_package::lock(&app.package).final_zip().unwrap();
        let names: Vec<String> = read_zip(&zip)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.contains(&"EXPC_Diagnostic_24.09.26_10-30_USER_CANCELLED.txt".to_string()));
        assert!(names.contains(&"Hardware_24.09.26_10-40.json".to_string()));
        assert!(names.contains(&crate::manifest::MANIFEST_FILE.to_string()));
        assert!(
            app.journal
                .iter()
                .any(|e| e.message == i18n::RU.journal_report_finalized)
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn desktop_export_is_not_ready_until_viewer_closes_and_idle_finalize_passes() {
        let (mut app, exe) = app_in("desktop-finalize");
        app.package = Arc::new(Mutex::new(SessionPackage::for_exe_dir(&exe)));
        let zip = {
            let mut package = report_package::lock(&app.package);
            package.bind_session(SessionIdentity::new("desktop-fixture", "", "PC"));
            package
                .contribute(
                    "",
                    "",
                    "20-10-26",
                    vec![EvidenceFile::new("EXPC_test.txt", b"session".to_vec())],
                )
                .unwrap()
        };
        app.state = RunState::Done {
            zip_path: zip.clone(),
        };
        let (_tx, rx) = std::sync::mpsc::channel();
        app.hardware = HardwareViewState::Viewer { rx };
        app.finalize_report_if_idle();
        assert!(!zip.exists());
        assert!(app.final_report().is_err());
        app.hardware = HardwareViewState::Idle;
        app.finalize_report_if_idle();
        assert_eq!(app.final_report().unwrap(), zip);
        assert!(
            read_zip(&zip)
                .unwrap()
                .iter()
                .any(|e| e.name == "EXPC_test.txt")
        );
        std::fs::remove_dir_all(exe.parent().unwrap()).unwrap();
    }

    #[test]
    fn report_does_not_finalize_again_for_background_sensor_frames() {
        let (mut app, exe) = app_in("v143-finalization-loop");
        app.package = Arc::new(Mutex::new(SessionPackage::for_exe_dir(&exe)));
        let session = SessionIdentity::new("v143-offline", "Fixture", "PC");
        let zip = {
            let mut p = report_package::lock(&app.package);
            p.bind_session(session.clone());
            p.start_markdown("08-12-26").unwrap();
            p.begin_markdown_run("FULL");
            p.contribute(
                "",
                "",
                "08-12-26",
                vec![EvidenceFile::new("EXPC_test.txt", b"session".to_vec())],
            )
            .unwrap()
        };
        completed_run(&mut app);
        app.state = RunState::Done { zip_path: zip };
        push_journal(&mut app.journal, format!("Session {}", session.session_id));
        let mut finalizations = 0;
        let mut reverse = 0;
        let mut former = 0.0;
        let mut first_md = None;
        let mut lengths = Vec::new();
        for frame in 0..12 {
            let value = 10.1 + f64::from(frame) / 100.0;
            app.accept_sensors(sensors::Snapshot {
                sensors: vec![sensors::Sensor {
                    provider: sensors::Provider::Win32VoltageProbe,
                    hw_id: "fixture-board".into(),
                    hw_name: "Fixture board".into(),
                    category: sensors::HwCategory::Motherboard,
                    sensor_id: "fixture-12v".into(),
                    name: "+12V".into(),
                    kind: sensors::SensorKind::Voltage,
                    value,
                    min: 10.1,
                    max: value,
                    samples: frame + 1,
                    critical_consecutive: 0,
                    confidence: sensors::Confidence::Low,
                    timestamp: format!("t{frame}"),
                }],
                ..Default::default()
            });
            app.sync_manifest_states();
            let fraction = app.build_vm(0.0, 0.0).overall.fraction;
            reverse += usize::from(former == 1.0 && fraction < 1.0);
            let unpublished = report_package::lock(&app.package).needs_finalize();
            if unpublished {
                let lines = app
                    .journal
                    .entries
                    .iter()
                    .map(SessionJournal::technical_line)
                    .collect();
                app.queue_session_finalization(Arc::clone(&app.package), Some(lines));
                finalizations += 1;
                let started = Instant::now();
                while app.session_zip_job.is_some() && started.elapsed() < Duration::from_secs(10) {
                    app.poll_session_zip();
                    std::thread::sleep(Duration::from_millis(1));
                }
                assert!(app.session_zip_job.is_none());
            }
            former = app.build_vm(0.0, 0.0).overall.fraction;
            let path = report_package::lock(&app.package)
                .markdown_path()
                .unwrap()
                .to_path_buf();
            let markdown = std::fs::read(&path).unwrap();
            lengths.push(markdown.len());
            first_md.get_or_insert_with(|| markdown.clone());
            eprintln!(
                "tick={frame} source=continuous-sensor revision=unchanged rail={value:.2} queued={unpublished} progress={fraction:.4}->{former:.4} md_bytes={}",
                markdown.len()
            );
        }
        let count = app
            .journal
            .entries
            .iter()
            .filter(|entry| entry.message == i18n::RU.journal_report_finalized)
            .count();
        eprintln!(
            "finalize={finalizations} completion_notices={count} reverse={reverse} markdown_sizes={lengths:?}"
        );
        assert_eq!(finalizations, 1);
        assert_eq!(count, 1);
        assert_eq!(reverse, 0);
        assert!(
            lengths
                .iter()
                .all(|bytes| *bytes == first_md.as_ref().unwrap().len())
        );
        report_package::lock(&app.package).finish_markdown(false);
        std::fs::remove_dir_all(exe.parent().unwrap()).unwrap();
    }

    #[test]
    fn report_completion_ignores_a_late_worker_after_another_operation_started() {
        let (mut app, exe) = app_in("v143-stale-result");
        app.package = Arc::new(Mutex::new(SessionPackage::for_exe_dir(&exe)));
        let ticket = {
            let mut package = report_package::lock(&app.package);
            package.bind_session(SessionIdentity::new("v143-rollover", "Fixture", "PC"));
            package.start_markdown("08-12-26").unwrap();
            package.begin_markdown_run("FULL");
            package
                .contribute(
                    "",
                    "",
                    "08-12-26",
                    vec![EvidenceFile::new(
                        "EXPC_test.txt",
                        b"first operation".to_vec(),
                    )],
                )
                .unwrap();
            let ticket = package.reserve_finalization().unwrap();
            assert_eq!(package.run_finalization(ticket, None), Ok(true));
            package.begin_markdown_run("STANDARD");
            ticket
        };
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Ok((PathBuf::from("old.ai.md"), None))).unwrap();
        app.session_zip_job = Some(SessionZipJob {
            package: Arc::clone(&app.package),
            action: SessionZipAction::Finalize(ticket),
            cancel_markdown: None,
            rx,
        });
        app.poll_session_zip();
        assert!(
            app.journal.entries.is_empty(),
            "the previous result reached the new operation"
        );
        let old = Arc::clone(&app.package);
        let finish = {
            let mut package = report_package::lock(&old);
            package
                .contribute(
                    "",
                    "",
                    "08-12-26",
                    vec![EvidenceFile::new(
                        "EXPC_test.txt",
                        b"second operation".to_vec(),
                    )],
                )
                .unwrap();
            let next = package.reserve_finalization().unwrap();
            assert_eq!(package.run_finalization(next, None), Ok(true));
            next
        };
        app.package = Arc::new(Mutex::new(SessionPackage::for_exe_dir(&exe)));
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Ok((PathBuf::from("other.ai.md"), None))).unwrap();
        app.session_zip_job = Some(SessionZipJob {
            package: old,
            action: SessionZipAction::Finalize(finish),
            cancel_markdown: None,
            rx,
        });
        app.poll_session_zip();
        assert!(
            app.journal.entries.is_empty(),
            "a previous client reached the current journal"
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "ten-minute report worker observation on synthetic sensor frames"]
    fn v143_report_idle_observation() {
        let (mut app, exe) = app_in("v143-timed-idle");
        app.package = Arc::new(Mutex::new(SessionPackage::for_exe_dir(&exe)));
        let root = PathBuf::from(std::env::var_os("WSD_FINALIZATION_OBSERVATION").unwrap());
        let session = SessionIdentity::new("v143-idle-fixture", "Fixture", "PC");
        let zip = {
            let mut package = report_package::lock(&app.package);
            package.bind_session(session.clone());
            package.start_markdown("08-12-26").unwrap();
            package.begin_markdown_run("FULL");
            package
                .contribute(
                    "",
                    "",
                    "08-12-26",
                    vec![EvidenceFile::new(
                        "EXPC_idle_fixture.txt",
                        b"Synthetic FULL completion".to_vec(),
                    )],
                )
                .unwrap()
        };
        completed_run(&mut app);
        app.state = RunState::Done { zip_path: zip };
        push_journal(&mut app.journal, format!("Session {}", session.session_id));
        app.sync_manifest_states();
        let journal = app
            .journal
            .entries
            .iter()
            .map(SessionJournal::technical_line)
            .collect();
        app.queue_session_finalization(Arc::clone(&app.package), Some(journal));
        let limit = Instant::now() + Duration::from_secs(12);
        while app.session_zip_job.is_some() && Instant::now() < limit {
            app.poll_session_zip();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(app.session_zip_job.is_none());
        let (md, zip) = {
            let mut package = report_package::lock(&app.package);
            let zip = package.export_zip().unwrap();
            let md = package.markdown_path().unwrap().to_path_buf();
            (md, zip)
        };
        let trace =
            report_package::logs_dir(&app.reports_root).join("Packaging/finalization.jsonl");
        let fingerprint = |path: &Path| {
            let meta = std::fs::metadata(path).unwrap();
            (
                meta.len(),
                meta.modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
                crate::content_hash::sha256(std::fs::File::open(path).unwrap()).unwrap(),
            )
        };
        let read_events = || {
            std::fs::read_to_string(&trace)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .collect::<Vec<_>>()
        };
        let events = read_events();
        let count = |name: &str| events.iter().filter(|event| event["event"] == name).count();
        let (initial_md, initial_zip) = (fingerprint(&md), fingerprint(&zip));
        let text = std::fs::read_to_string(&md).unwrap();
        let snapshot = text
            .lines()
            .find_map(|v| v.strip_prefix("| Snapshot ID | "))
            .unwrap()
            .trim_end_matches(" |")
            .to_string();
        let started = Instant::now();
        let mut rows = std::fs::File::create(root.join("idle-observation.csv")).unwrap();
        use std::io::Write as _;
        writeln!(rows, "elapsed_s,progress,diagnostic_state,finalize,packaging,verify,snapshot_id,md_bytes,md_mtime_unix_ms,md_sha256,zip_bytes,zip_mtime_unix_ms,zip_sha256,journal_entries,process_cpu_ms,working_set_bytes,write_bytes,active_export_jobs,scheduled_probe_ticks").unwrap();
        let mut probe = 0_u32;
        for second in 0_u32..=600 {
            std::thread::sleep(
                (started + Duration::from_secs(second.into()))
                    .saturating_duration_since(Instant::now()),
            );
            if second % 3 == 0 {
                probe += 1;
                let value = 10.1 + f64::from(probe % 50) / 100.0;
                app.accept_sensors(sensors::Snapshot {
                    sensors: vec![sensors::Sensor {
                        provider: sensors::Provider::Win32VoltageProbe,
                        hw_id: "fixture-board".into(),
                        hw_name: "Fixture board".into(),
                        category: sensors::HwCategory::Motherboard,
                        sensor_id: "fixture-12v".into(),
                        name: "+12V".into(),
                        kind: sensors::SensorKind::Voltage,
                        value,
                        min: 10.1,
                        max: 10.6,
                        samples: probe,
                        critical_consecutive: 0,
                        confidence: sensors::Confidence::Low,
                        timestamp: format!("t{second}"),
                    }],
                    ..Default::default()
                });
            }
            app.poll_session_zip();
            app.sync_manifest_states();
            app.finalize_report_if_idle();
            if second % 10 == 0 {
                let vm = app.build_vm(0.0, second.into());
                let md_now = fingerprint(&md);
                let zip_now = fingerprint(&zip);
                assert_eq!(md_now, initial_md);
                assert_eq!(zip_now, initial_zip);
                assert_eq!(read_events(), events);
                assert_eq!(vm.overall.percent_text, "100%");
                assert_eq!(count("finalize_started"), 1);
                assert_eq!(
                    app.journal
                        .entries
                        .iter()
                        .filter(|e| e.message == i18n::RU.journal_report_finalized)
                        .count(),
                    1
                );
                let (cpu, memory, write) = observation_resources();
                writeln!(
                    rows,
                    "{:.3},100,COMPLETED,{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                    started.elapsed().as_secs_f64(),
                    count("finalize_started"),
                    count("packaging_started"),
                    count("verify_started"),
                    snapshot,
                    md_now.0,
                    md_now.1,
                    md_now.2,
                    zip_now.0,
                    zip_now.1,
                    zip_now.2,
                    app.journal.entries.len(),
                    cpu,
                    memory,
                    write,
                    usize::from(app.session_zip_job.is_some()),
                    probe,
                )
                .unwrap();
                rows.flush().unwrap();
            }
        }
        drop(rows);
        report_package::lock(&app.package).finish_markdown(false);
        std::fs::copy(&trace, root.join("idle-finalization.jsonl")).unwrap();
        std::fs::remove_dir_all(exe.parent().unwrap()).unwrap();
    }

    #[cfg(windows)]
    fn observation_resources() -> (u64, usize, u64) {
        use windows_sys::Win32::{
            Foundation::FILETIME,
            System::{
                ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
                Threading::{
                    GetCurrentProcess, GetProcessIoCounters, GetProcessTimes, IO_COUNTERS,
                },
            },
        };
        // Local test-process counters, including the measurement and exporter threads.
        unsafe {
            let process = GetCurrentProcess();
            let mut memory: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            let mut io: IO_COUNTERS = std::mem::zeroed();
            let mut created: FILETIME = std::mem::zeroed();
            let mut exited: FILETIME = std::mem::zeroed();
            let mut kernel: FILETIME = std::mem::zeroed();
            let mut user: FILETIME = std::mem::zeroed();
            assert_ne!(
                GetProcessMemoryInfo(
                    process,
                    &mut memory,
                    std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32
                ),
                0
            );
            assert_ne!(GetProcessIoCounters(process, &mut io), 0);
            assert_ne!(
                GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user),
                0
            );
            let ticks =
                |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
            (
                (ticks(kernel) + ticks(user)) / 10_000,
                memory.WorkingSetSize,
                io.WriteTransferCount,
            )
        }
    }

    #[test]
    fn final_states_are_synchronized_before_single_publication() {
        let (mut app, exe) = app_in("v1214-finalize");
        app.package = Arc::new(Mutex::new(SessionPackage::for_exe_dir(&exe)));
        let zip = {
            let mut p = report_package::lock(&app.package);
            p.bind_session(SessionIdentity::new("v1214-fixture", "", "PC"));
            p.contribute(
                "",
                "",
                "03-11-26",
                vec![EvidenceFile::new("EXPC_test.txt", b"session".to_vec())],
            )
            .unwrap()
        };
        app.state = RunState::Done {
            zip_path: zip.clone(),
        };
        app.sync_manifest_states();
        assert!(
            app.manifest_states.is_some(),
            "must synchronize the operation before publication"
        );
        app.finalize_report_if_idle();
        let bytes = std::fs::read(&zip).unwrap();
        app.sync_manifest_states();
        assert!(!report_package::lock(&app.package).needs_finalize());
        app.finalize_report_if_idle();
        assert_eq!(std::fs::read(&zip).unwrap(), bytes, "no redundant repack");
        assert_eq!(
            app.journal
                .entries
                .iter()
                .filter(|e| e.message == i18n::RU.journal_report_finalized)
                .count(),
            1
        );
        std::fs::remove_dir_all(exe.parent().unwrap()).unwrap();
    }

    #[test]
    fn no_cleanup_while_a_module_is_still_working() {
        let (mut app, exe) = app_in("busy");
        app.contribute_evidence(
            "storage",
            "Hardware Report",
            vec![EvidenceFile::new(
                "Hardware_24.09.26_10-40.json",
                b"{}".to_vec(),
            )],
        );
        let dir = report_folder(&app);
        let before = std::fs::read_dir(&dir).unwrap().count();
        let (_tx, rx) = std::sync::mpsc::channel();
        app.hardware = HardwareViewState::Viewer { rx };
        app.finalize_report_if_idle();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), before);
        app.hardware = HardwareViewState::Idle;
        app.finalize_report_if_idle();
        assert!(!dir.exists());
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }
}

/// v0.4.1: Driver Check summary/actions/export and the EXPC details window.
#[cfg(test)]
mod v041_tests {
    use super::*;
    use crate::deep_checks::ResultSource;
    use crate::ui::tokens::{CANVAS_ORIGIN_IN_MASTER, layout as l};

    fn app_in(tag: &str) -> (WinStateDiagApp, PathBuf) {
        let exe = std::env::temp_dir()
            .join(format!("wsd-v041-{tag}-{}", std::process::id()))
            .join("WinStateDiag");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        std::fs::create_dir_all(&exe).unwrap();
        let mut app = WinStateDiagApp::default();
        app.reports_root = exe.join("Reports");
        app.language_pref_dir = exe.clone();
        app.language = Language::Ru;
        app.package = Arc::new(Mutex::new(SessionPackage::new(exe.join("Reports"), None)));
        app.driver_audit = DriverAuditState::Done(Box::new(details::tests::report()));
        (app, exe)
    }

    #[test]
    fn v1214_absent_item_evidence_is_not_a5_ok() {
        let (mut app, exe) = app_in("v1214-a5-context");
        let DriverAuditState::Done(r) = &mut app.driver_audit else {
            panic!("fixture")
        };
        r.items.truncate(1);
        r.items[0].status = Severity::Ok;
        r.items[0].pnp_error_code = Some(45);
        r.items[0].device = "Synthetic absent node".into();
        for e in &mut r.items[0].evidence {
            e.severity = Severity::Ok;
        }
        r.items[0].evidence.push(driver_audit::Evidence {
            kind: driver_audit::EvidenceKind::PnpError,
            severity: Severity::Ok,
            source: "PnP".into(),
            event_id: None,
            first_seen: String::new(),
            last_seen: String::new(),
            count: 1,
            module: String::new(),
            module_version: String::new(),
            exception: String::new(),
            process: String::new(),
            reason: "NOT_PRESENT; health NOT TESTED".into(),
        });
        let mut ci = r.items[0].evidence[0].clone();
        ci.kind = driver_audit::EvidenceKind::CodeIntegrity;
        ci.severity = Severity::Warning;
        r.software_findings = vec![ci; 5];
        assert_eq!(r.scope_counts(), (0, 5, 1));
        assert_eq!(
            r.count(Severity::Warning),
            0,
            "device counts are independent of CI groups"
        );
        assert!(driver_audit::to_json(r).contains("\"code_integrity_warning_groups\": 5"));
        let reasons = app.state_reasons();
        assert!(
            reasons
                .iter()
                .any(|s| s.starts_with("A5 [NOT_PRESENT]: Synthetic absent node"))
        );
        assert!(
            !reasons
                .iter()
                .any(|s| s.starts_with("A5 [OK]: Synthetic absent node"))
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn rc8_b3_summary_exports_and_overall_agree() {
        use sensors::{HwCategory, Provider, SensorKind, Snapshot, fixture::rr};
        let (mut app, exe) = app_in("rc8-status");
        let mut r = rr(
            Provider::LhmInternal,
            HwCategory::Motherboard,
            "Nuvoton NCT6687D-R",
            "+3V Standby",
            SensorKind::Voltage,
            Some(3.328),
        );
        r.sensor_id = "/lpc/nct6687dr/0/voltage/11".into();
        r.board_mapped = true;
        for (name, critical) in [
            ("+3V Standby", false),
            ("AVSB", false),
            ("+5V Standby", true),
        ] {
            r.name = name.into();
            let snap = Snapshot {
                sensors: {
                    let mut sampler = sensors::Sampler::default();
                    sampler.add_sample(&[r.clone()], "t1");
                    sampler.add_sample(&[r.clone()], "t2");
                    sampler.into_sensors()
                },
                ..Default::default()
            };
            app.sensors = Some(snap.clone());
            assert_eq!(app.sensors_vm().power_tone == Tone::Error, critical);
            assert_eq!(app.hardware_worst_tone() == Some(Tone::Error), critical);
            assert_eq!(app.state_codes().1 == "CRITICAL", critical);
            assert_eq!(sensors::to_json(&snap).contains("CRITICAL"), critical);
            let txt = app.sensors_details_text(&snap);
            app.include_hardware = true;
            assert_eq!(app.done_verdict(&i18n::RU).1 == Tone::Error, critical);
            assert!(txt.contains(if critical { "5VSB" } else { name }));
            if !critical {
                assert!(!txt.contains("5VSB"));
            }
        }
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    struct Frame {
        texts: Vec<(String, Rect)>,
        copied: Vec<String>,
    }

    fn run(ctx: &egui::Context, events: Vec<egui::Event>, f: impl FnMut(&mut egui::Ui)) -> Frame {
        run_at(ctx, events, None, f)
    }

    fn run_at(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        time: Option<f64>,
        f: impl FnMut(&mut egui::Ui),
    ) -> Frame {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1400.0, 1200.0))),
            events,
            time,
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, f);
        out.textures_delta.clear();
        fn walk(shape: &egui::Shape, acc: &mut Vec<(String, Rect)>) {
            match shape {
                egui::Shape::Text(t) => acc.push((
                    t.galley.text().to_string(),
                    t.galley.rect.translate(t.pos.to_vec2()),
                )),
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, acc)),
                _ => {}
            }
        }
        let mut texts = Vec::new();
        for c in &out.shapes {
            walk(&c.shape, &mut texts);
        }
        let copied = out
            .platform_output
            .commands
            .iter()
            .filter_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        Frame { texts, copied }
    }

    fn click(at: egui::Pos2) -> Vec<Vec<egui::Event>> {
        let b = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        vec![
            vec![egui::Event::PointerMoved(at)],
            vec![b(true)],
            vec![b(false)],
            vec![],
        ]
    }

    fn has(f: &Frame, t: &str) -> bool {
        f.texts.iter().any(|(x, _)| x == t)
    }

    fn find(f: &Frame, t: &str) -> Rect {
        f.texts
            .iter()
            .find(|(x, _)| x == t)
            .map(|(_, r)| *r)
            .unwrap_or_else(|| panic!("{t} not drawn"))
    }

    fn render_drivers(app: &mut WinStateDiagApp, ctx: &egui::Context) -> Frame {
        let mut last = run(ctx, vec![], |ui| app.drivers_window(ui.ctx()));
        for _ in 0..2 {
            last = run(ctx, vec![], |ui| app.drivers_window(ui.ctx()));
        }
        last
    }

    #[test]
    fn driver_header_shows_counters_not_a_log_line() {
        for (lang, d) in [(Language::Ru, &i18n::RU), (Language::En, &i18n::EN)] {
            let (mut app, exe) = app_in("hdr");
            app.language = lang;
            app.drivers_open = true;
            let ctx = egui::Context::default();
            let f = render_drivers(&mut app, &ctx);
            for label in [
                d.driver_summary_title,
                d.driver_sum_problems,
                d.driver_sum_warnings,
                d.driver_sum_ok,
                d.driver_sum_devices,
                d.driver_sum_events,
                d.driver_sum_info,
                d.driver_action_rerun,
                d.driver_copy_issues,
                d.driver_save_issues,
            ] {
                assert!(has(&f, label), "{lang:?}: {label}");
            }
            // Actual runtime values of the report.
            for v in ["1", "159", "11", "i"] {
                assert!(has(&f, v), "{v}");
            }
            // No old technical summary line, no date/time in the header.
            assert!(
                !f.texts
                    .iter()
                    .any(|(t, _)| t.contains("10:11:12") || t.contains("2026-09-30"))
            );
            assert!(
                !f.texts
                    .iter()
                    .any(|(t, _)| t.starts_with("Итог:") || t.starts_with("Summary:"))
            );
            // The driver list below is preserved.
            assert!(f.texts.iter().any(|(t, _)| t.contains("BadDev")));
            // Run again is the primary, larger button.
            let run_again = find(&f, d.driver_action_rerun);
            let copy = find(&f, d.driver_copy_issues);
            assert!(run_again.center().y <= copy.center().y + 2.0);
            let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        }
    }

    #[test]
    fn info_tooltip_text_is_localized() {
        assert_eq!(
            i18n::RU.driver_info_tooltip,
            "Статус ставится только по конкретным признакам (ошибка PnP, сбой в модуле драйвера, Code Integrity, отказ загрузки)."
        );
        assert_eq!(
            i18n::RU.driver_info_tooltip_age,
            "Возраст драйвера сам по себе не считается проблемой."
        );
        assert_eq!(
            i18n::EN.driver_info_tooltip,
            "Status is assigned only from specific evidence (PnP error, driver module failure, Code Integrity, or driver load failure)."
        );
        assert_eq!(
            i18n::EN.driver_info_tooltip_age,
            "Driver age by itself is not considered a problem."
        );
        // Shown on hover of the Info chip (dark, wrapped tooltip).
        let (mut app, exe) = app_in("tip");
        app.drivers_open = true;
        let ctx = egui::Context::default();
        let f = render_drivers(&mut app, &ctx);
        let info = find(&f, "i").center();
        let mut shown = false;
        for i in 0..40 {
            let events = if i == 0 {
                vec![egui::Event::PointerMoved(info)]
            } else {
                vec![]
            };
            let f = run_at(&ctx, events, Some(10.0 + f64::from(i) * 0.1), |ui| {
                app.drivers_window(ui.ctx())
            });
            if has(&f, i18n::RU.driver_info_tooltip) {
                shown = true;
                assert!(has(&f, i18n::RU.driver_info_tooltip_age));
                break;
            }
        }
        assert!(shown, "tooltip appears on hover");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn run_again_keeps_the_existing_recheck_behavior() {
        let (mut app, exe) = app_in("rerun");
        app.drivers_open = true;
        app.driver_export_status = Some(ExportStatus::Copied);
        let ctx = egui::Context::default();
        let f = render_drivers(&mut app, &ctx);
        let at = find(&f, i18n::RU.driver_action_rerun).center();
        for ev in click(at) {
            run(&ctx, ev, |ui| app.drivers_window(ui.ctx()));
        }
        assert_eq!(app.driver_rerun_requests, 1, "one re-check request");
        assert!(app.driver_export_status.is_none());
        assert!(app.drivers_open, "window stays open");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn copy_and_save_issues_use_the_same_canonical_text() {
        let (mut app, exe) = app_in("export");
        app.drivers_open = true;
        let expected = app.driver_issues_text().unwrap();
        assert!(expected.contains("BadDev") && expected.contains("WarnDev"));
        assert!(!expected.contains("GoodDev"));
        let ctx = egui::Context::default();
        // Copy issues: clicked in the window → clipboard.
        let f = render_drivers(&mut app, &ctx);
        let at = find(&f, i18n::RU.driver_copy_issues).center();
        let mut copied = Vec::new();
        for ev in click(at) {
            copied.extend(run(&ctx, ev, |ui| app.drivers_window(ui.ctx())).copied);
        }
        assert_eq!(copied, [expected.clone()]);
        assert!(matches!(
            app.driver_export_status,
            Some(ExportStatus::Copied)
        ));
        // Save issues: same bytes (UTF-8 BOM) under Reports\Logs.
        let f = render_drivers(&mut app, &ctx);
        let at = find(&f, i18n::RU.driver_save_issues).center();
        for ev in click(at) {
            run(&ctx, ev, |ui| app.drivers_window(ui.ctx()));
        }
        let path = match &app.driver_export_status {
            Some(ExportStatus::Saved(p)) => p.clone(),
            other => panic!("saved: {other:?}"),
        };
        assert_eq!(
            path.parent().unwrap(),
            report_package::logs_dir(&app.reports_root)
        );
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(name.starts_with("WinDiag_DriverIssues_") && name.ends_with(".txt"));
        assert_eq!(
            name.len(),
            "WinDiag_DriverIssues_YYYY-MM-DD_HH-MM-SS.txt".len()
        );
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..3], &[0xEF, 0xBB, 0xBF]);
        assert_eq!(std::str::from_utf8(&bytes[3..]).unwrap(), expected);
        // The saved path is shown and journaled; no report folder touched.
        let f = render_drivers(&mut app, &ctx);
        let shown = format!("{}: {}", i18n::RU.export_saved, path.display());
        assert!(has(&f, &shown));
        assert_eq!(app.journal.last().unwrap().message, shown);
        let root: Vec<_> = std::fs::read_dir(report_package::persistent_dir(&app.reports_root))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(root.len(), 1, "only Reports\\Logs");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn save_issues_failure_is_reported_and_journaled() {
        let (mut app, exe) = app_in("savefail");
        std::fs::write(
            report_package::persistent_dir(&app.reports_root),
            "a file, not a folder",
        )
        .unwrap();
        let ctx = egui::Context::default();
        run(&ctx, vec![], |ui| {
            app.driver_issues_export(ui.ctx(), ExportAction::Save)
        });
        assert!(matches!(
            app.driver_export_status,
            Some(ExportStatus::Failed(_))
        ));
        assert!(
            app.journal
                .last()
                .unwrap()
                .message
                .starts_with("[ERROR] Не удалось сохранить файл")
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    fn dashboard_frame(
        app: &mut WinStateDiagApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> (Frame, Vec<Action>) {
        let vm = app.build_vm(0.0, 0.0);
        let mut actions = Vec::new();
        let (mut client, mut mode, mut deep, mut hw, mut bench) = (
            app.client_name.clone(),
            app.mode,
            app.deep_checks,
            app.include_hardware,
            app.benchmark_path.clone(),
        );
        let f = run(ctx, events, |ui| {
            let mut controls = Controls {
                client_name: &mut client,
                mode: &mut mode,
                deep_checks: &mut deep,
                include_hardware: &mut hw,
                benchmark_path: &mut bench,
            };
            dashboard::draw(ui, egui::Pos2::ZERO, &vm, &mut controls, &mut actions);
        });
        (f, actions)
    }

    #[test]
    fn details_button_in_the_stages_card_opens_the_results_window() {
        for (lang, d) in [(Language::Ru, &i18n::RU), (Language::En, &i18n::EN)] {
            let (mut app, exe) = app_in("btn");
            app.language = lang;
            let ctx = egui::Context::default();
            fonts::install(&ctx);
            let (f, _) = dashboard_frame(&mut app, &ctx, vec![]);
            let (f, _) = if has(&f, d.expc_details_button) {
                (f, vec![])
            } else {
                dashboard_frame(&mut app, &ctx, vec![])
            };
            assert!(has(&f, d.expc_details_button), "{lang:?}");
            // Inside the stages card header, right of the title, above row 1.
            // v0.4.4: header of the stage table on the Diagnostics page.
            let b = l::STAGE_TABLE_DETAILS_BUTTON;
            let card = l::STAGE_TABLE_CARD;
            assert!(b[0] + b[2] <= card[0] + card[2] - 12.0);
            assert!(b[1] >= card[1] && b[1] + b[3] < card[1] + 46.0);
            let at = egui::pos2(
                b[0] - CANVAS_ORIGIN_IN_MASTER[0] + b[2] / 2.0,
                b[1] - CANVAS_ORIGIN_IN_MASTER[1]
                    + b[3] / 2.0
                    + crate::ui::tokens::layout::BODY_SHIFT,
            );
            let mut all = Vec::new();
            for ev in click(at) {
                all.extend(dashboard_frame(&mut app, &ctx, ev).1);
            }
            assert!(
                all.iter().any(|a| matches!(a, Action::ShowExpcDetails)),
                "{all:?}"
            );
            assert!(
                !all.iter()
                    .any(|a| matches!(a, Action::Start | Action::Reset))
            );
            let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        }
    }

    fn finished_run(app: &mut WinStateDiagApp) {
        for s in app.expc_tracker.status.iter_mut() {
            *s = SubStageStatus::Done;
        }
        app.state = RunState::Done {
            zip_path: PathBuf::from("x.zip"),
        };
        app.apply_deep_checks(vec![
            DeepCheckOutcome {
                check: DeepCheck::Sfc,
                result: CheckResult::Ok,
                detail: String::new(),
                source: ResultSource::ExpcJson,
            },
            DeepCheckOutcome {
                check: DeepCheck::Dism,
                result: CheckResult::Attention,
                detail: "The component store is repairable.".into(),
                source: ResultSource::ExpcJson,
            },
        ]);
        app.expc_checks = vec![deep_checks::ExpcCheck {
            key: "Defender".into(),
            status: "OK".into(),
            detail: "всё включено".into(),
        }];
    }

    fn render_expc(app: &mut WinStateDiagApp, ctx: &egui::Context) -> Frame {
        let mut last = run(ctx, vec![], |ui| app.expc_details_window(ui.ctx()));
        for _ in 0..2 {
            last = run(ctx, vec![], |ui| app.expc_details_window(ui.ctx()));
        }
        last
    }

    #[test]
    fn expc_details_window_explains_findings_in_ru_and_en() {
        for (lang, d) in [(Language::Ru, &i18n::RU), (Language::En, &i18n::EN)] {
            let (mut app, exe) = app_in("expc");
            app.language = lang;
            finished_run(&mut app);
            app.apply(Action::ShowExpcDetails);
            let ctx = egui::Context::default();
            let f = render_expc(&mut app, &ctx);
            for t in [
                d.expc_details_title,
                d.expc_details_summary,
                d.expc_sum_problems,
                d.expc_sum_attention,
                d.expc_sum_ok,
                d.expc_sum_skipped,
                d.stage_short[11],
                d.expc_state_labels[1],
                d.deep_check_findings[1][1],
                d.expc_suggested_action,
                "DISM /Online /Cleanup-Image /RestoreHealth",
                d.expc_not_executed,
                d.expc_copy_command,
                d.journal_viewer_copy,
                d.details_save_as,
                d.details_open_folder,
                d.journal_viewer_close,
            ] {
                assert!(has(&f, t), "{lang:?}: {t}");
            }
            assert!(has(
                &f,
                &format!(
                    "{}: The component store is repairable.",
                    d.expc_result_label
                )
            ));
            // The DISM finding is listed before the OK steps.
            assert!(find(&f, d.stage_short[11]).top() < find(&f, d.stage_short[9]).top());
            let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        }
    }

    #[test]
    fn expc_details_copy_uses_actual_results_and_commands_stay_text() {
        let (mut app, exe) = app_in("expccopy");
        finished_run(&mut app);
        app.apply(Action::ShowExpcDetails);
        let ctx = egui::Context::default();
        let f = render_expc(&mut app, &ctx);
        let expected =
            details::expc_details_text(&app.expc_stage_details(), &i18n::RU, &system_drive());
        let at = find(&f, i18n::RU.journal_viewer_copy).center();
        let mut copied = Vec::new();
        for ev in click(at) {
            copied.extend(run(&ctx, ev, |ui| app.expc_details_window(ui.ctx())).copied);
        }
        assert_eq!(copied, [expected.clone()]);
        assert!(expected.contains("DISM /Online /Cleanup-Image /RestoreHealth"));
        assert!(expected.contains("всё включено"));
        // "Copy command" copies the command TEXT only.
        let f = render_expc(&mut app, &ctx);
        let at = find(&f, i18n::RU.expc_copy_command).center();
        let mut copied = Vec::new();
        for ev in click(at) {
            copied.extend(run(&ctx, ev, |ui| app.expc_details_window(ui.ctx())).copied);
        }
        assert_eq!(
            copied,
            ["DISM /Online /Cleanup-Image /RestoreHealth".to_string()]
        );
        // No UI string offers to run / repair / fix anything.
        for d in [&i18n::RU, &i18n::EN] {
            for word in [
                "Исправить",
                "Выполнить команду",
                "Восстановить",
                "Repair",
                "Fix",
                "Execute",
                "Run command",
            ] {
                assert!(!format!("{d:?}").contains(word), "{word}");
            }
        }
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn opening_and_closing_details_keeps_the_diagnostic_state() {
        let (mut app, exe) = app_in("state");
        finished_run(&mut app);
        let before_rows: Vec<(RowState, Option<StageFinding>, String)> = app
            .build_vm(0.0, 0.0)
            .stages
            .iter()
            .map(|r| (r.state, r.finding, r.right_text.clone()))
            .collect();
        let journal = app.journal.len();
        app.apply(Action::ShowExpcDetails);
        let ctx = egui::Context::default();
        let f = render_expc(&mut app, &ctx);
        let at = find(&f, i18n::RU.journal_viewer_close).center();
        for ev in click(at) {
            run(&ctx, ev, |ui| app.expc_details_window(ui.ctx()));
        }
        assert!(!app.expc_details_open);
        assert!(matches!(app.state, RunState::Done { .. }));
        assert_eq!(app.deep_check_results.len(), 2);
        assert_eq!(app.expc_checks.len(), 1);
        assert_eq!(app.journal.len(), journal);
        let after: Vec<(RowState, Option<StageFinding>, String)> = app
            .build_vm(0.0, 0.0)
            .stages
            .iter()
            .map(|r| (r.state, r.finding, r.right_text.clone()))
            .collect();
        assert_eq!(before_rows, after);
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn running_session_shows_only_available_information() {
        let (mut app, exe) = app_in("live");
        let (_tx, rx) = std::sync::mpsc::channel();
        app.state = RunState::Running {
            stage: Stage::SystemDiagnostics,
            step_done: 20,
            step_total: 100,
            stage_message: String::new(),
            rx,
        };
        app.expc_tracker.status[0] = SubStageStatus::Done;
        app.expc_tracker.status[1] = SubStageStatus::Running;
        let det = app.expc_stage_details();
        assert_eq!(det[0].state, details::StageState::Completed);
        assert!(det[0].pending);
        assert_eq!(det[1].state, details::StageState::Running);
        assert!(
            det[2..]
                .iter()
                .all(|d| d.state == details::StageState::Waiting)
        );
        assert!(
            det.iter()
                .all(|d| d.findings.is_empty() && d.deep.is_none())
        );
        // Never ran at all: the window says so.
        let (mut idle, exe2) = app_in("idle");
        idle.apply(Action::ShowExpcDetails);
        let ctx = egui::Context::default();
        let f = render_expc(&mut idle, &ctx);
        assert!(has(&f, i18n::RU.expc_not_started));
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        let _ = std::fs::remove_dir_all(exe2.parent().unwrap());
    }

    // ---- v0.4.5 consolidation ------------------------------------------

    fn render_stage(app: &mut WinStateDiagApp, ctx: &egui::Context, ev: Vec<egui::Event>) -> Frame {
        let mut last = run(ctx, vec![], |ui| app.stage_details_window(ui.ctx()));
        for _ in 0..2 {
            last = run(ctx, vec![], |ui| app.stage_details_window(ui.ctx()));
        }
        if !ev.is_empty() {
            last = run(ctx, ev, |ui| app.stage_details_window(ui.ctx()));
        }
        last
    }

    /// Row [Детали] opens ONLY that stage; the header button keeps the
    /// global summary.
    #[test]
    fn stage_row_details_button_opens_only_its_own_stage() {
        let (mut app, exe) = app_in("rowbtn");
        finished_run(&mut app);
        let d = &i18n::RU;
        let ctx = egui::Context::default();
        fonts::install(&ctx);
        dashboard_frame(&mut app, &ctx, vec![]);
        let (f, _) = dashboard_frame(&mut app, &ctx, vec![]);
        let card = l::STAGE_TABLE_CARD;
        let mid = card[0] - CANVAS_ORIGIN_IN_MASTER[0] + card[2] / 2.0;
        let mut rows: Vec<Rect> = f
            .texts
            .iter()
            .filter(|(t, r)| t == d.stage_details_short && r.center().x > mid)
            .map(|(_, r)| *r)
            .collect();
        rows.sort_by(|a, b| a.top().total_cmp(&b.top()));
        assert!(
            rows.len() >= 14,
            "14 row buttons (+ header): {}",
            rows.len()
        );
        // The header button reads "Детали" too; row buttons are the last 14.
        let rows = &rows[rows.len() - 14..];
        let mut all = Vec::new();
        for ev in click(rows[11].center()) {
            all.extend(dashboard_frame(&mut app, &ctx, ev).1);
        }
        assert!(
            all.iter()
                .any(|a| matches!(a, Action::ShowStageDetails(11))),
            "{all:?}"
        );
        assert!(
            !all.iter().any(|a| matches!(a, Action::ShowExpcDetails)),
            "never the global window"
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn stage_window_shows_the_selected_stage_and_nothing_else() {
        for (lang, d) in [(Language::Ru, &i18n::RU), (Language::En, &i18n::EN)] {
            let (mut app, exe) = app_in("stagewin");
            app.language = lang;
            finished_run(&mut app);
            push_journal(
                &mut app.journal,
                format!("{} — завершено", EXPC_STEP_LABELS[11]),
            );
            push_journal(
                &mut app.journal,
                format!("{} — завершено", EXPC_STEP_LABELS[9]),
            );
            app.apply(Action::ShowStageDetails(11));
            let ctx = egui::Context::default();
            let f = render_stage(&mut app, &ctx, vec![]);
            let title = d
                .stage_window_title_fmt
                .replace("{n}", "12")
                .replace("{name}", d.stage_short[11]);
            assert!(has(&f, &title), "{lang:?}");
            assert!(f.texts.iter().any(|(t, _)| t.contains(d.stage_scope[11])));
            assert!(
                f.texts
                    .iter()
                    .any(|(t, _)| t.contains("The component store is repairable."))
            );
            for t in [
                d.stage_status_label,
                d.stage_evidence_label,
                d.stage_journal_label,
                d.journal_viewer_copy,
                d.journal_viewer_save,
                d.journal_viewer_close,
            ] {
                assert!(f.texts.iter().any(|(x, _)| x.contains(t)), "{lang:?}: {t}");
            }
            // Stage 10 (Defender) data never leaks into stage 12.
            assert!(!f.texts.iter().any(|(t, _)| t.contains("всё включено")));
            assert!(!f.texts.iter().any(|(t, _)| t.contains(EXPC_STEP_LABELS[9])));
            assert!(
                f.texts
                    .iter()
                    .any(|(t, _)| t.contains(EXPC_STEP_LABELS[11])),
                "stage journal"
            );
            // Copy exports this stage only.
            let text = app.stage_details_text(11);
            assert!(text.contains("DISM"));
            assert!(!text.contains("всё включено"));
            // Another row switches the window to that stage.
            app.apply(Action::ShowStageDetails(9));
            let f = render_stage(&mut app, &ctx, vec![]);
            assert!(f.texts.iter().any(|(t, _)| t.contains("всё включено")));
            assert!(
                !f.texts
                    .iter()
                    .any(|(t, _)| t.contains("The component store is repairable."))
            );
            let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        }
    }

    #[test]
    fn stage_seven_evidence_is_the_crash_inventory_and_incidents() {
        let (mut app, exe) = app_in("stage7");
        finished_run(&mut app);
        let mut inv = crash_inventory_with_incident();
        inv.bugchecks.clear();
        app.crash.inventory = Some(Ok(inv));
        let ev = app.stage_evidence_lines(6);
        assert!(
            ev.iter().any(|l| l.starts_with(
                "Last 30 days: unexpected shutdowns: 1 · BugCheck / BSOD: 0 · Dumps (all files): 0"
            )),
            "{ev:?}"
        );
        assert!(
            ev.iter()
                .any(|l| l.starts_with("Incident 2026-10-04 21:14:10")),
            "{ev:?}"
        );
        assert!(
            app.stage_evidence_lines(11)
                .iter()
                .all(|l| !l.contains("Incident"))
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    fn crash_inventory_with_incident() -> crash_dump::Inventory {
        crash_dump::Inventory {
            bugchecks: Vec::new(),
            dumps: Vec::new(),
            debugger: crash_dump::DebuggerStatus::NotInstalled,
            notes: Vec::new(),
            unexpected_shutdowns: 1,
            incidents: vec![crate::incidents::tests::incident(
                vec![crate::incidents::tests::ev(
                    "2026-10-04T20:57:44",
                    "nvlddmkm",
                    153,
                    2,
                    "Restarting TDR occurred",
                )],
                0,
            )],
            live_kernel_reports: Vec::new(),
        }
    }

    #[test]
    fn unexpected_shutdown_without_bugcheck_never_claims_a_bsod() {
        for (lang, d) in [(Language::Ru, &i18n::RU), (Language::En, &i18n::EN)] {
            let (mut app, exe) = app_in("unexp");
            app.language = lang;
            app.crash.inventory = Some(Ok(crash_inventory_with_incident()));
            let vm = app.crash_vm();
            assert_eq!(vm.headline, d.crash_unexpected_only);
            assert_eq!(
                vm.counts,
                d.crash_counts_fmt
                    .replace("{s}", "1")
                    .replace("{b}", "0")
                    .replace("{d}", "0")
            );
            let row = vm
                .rows
                .iter()
                .find(|r| r.label == d.crash_row_incident)
                .expect("incident row");
            assert!(row.value.contains("BSOD NOT REGISTERED"), "{}", row.value);
            assert!(
                !row.value.contains("nvlddmkm"),
                "no culprit binary in the verdict"
            );
            let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        }
        assert_eq!(
            i18n::RU.crash_no_dump,
            "BugCheck обнаружен, dump не найден."
        );
        assert_eq!(
            i18n::RU.crash_unexpected_only,
            "Внимание — обнаружено неожиданное выключение. BSOD не подтверждён."
        );
    }

    #[test]
    fn incidents_evidence_joins_the_report_and_the_manifest() {
        let (mut app, exe) = app_in("incev");
        app.crash.inventory = Some(Ok(crash_inventory_with_incident()));
        app.contribute_incidents();
        let zip = report_package::lock(&app.package).final_zip().expect("zip");
        let files = crate::report_package::read_zip(&zip).unwrap();
        let ev = files
            .iter()
            .find(|f| f.name.starts_with(incidents::EVIDENCE_PREFIX))
            .expect("Incidents_ evidence");
        let text = String::from_utf8_lossy(&ev.bytes);
        assert!(text.contains("\"probable_subsystem\": \"GPU\""));
        assert!(text.contains("\"bsod\": \"NOT_REGISTERED\""));
        let manifest = files
            .iter()
            .find(|f| f.name == "manifest.json")
            .expect("manifest");
        let m = String::from_utf8_lossy(&manifest.bytes);
        assert!(m.contains("\"freeze_hang_incidents\""), "{m}");
        assert!(m.contains("\"incident_count\": 1"), "{m}");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn client_copy_button_copies_client_and_computer_without_state_change() {
        let (mut app, exe) = app_in("copy");
        app.computer_name = "MSI".into();
        app.client_name = "Алексей".into();
        let before = (app.client_name.clone(), app.page, app.journal.entries.len());
        app.apply(Action::CopyClientInfo);
        assert_eq!(
            app.clipboard_out.as_deref(),
            Some("Клиент: Алексей\nКомпьютер: MSI")
        );
        assert_eq!(
            before,
            (app.client_name.clone(), app.page, app.journal.entries.len())
        );
        app.client_name.clear();
        app.language = Language::En;
        app.apply(Action::CopyClientInfo);
        assert_eq!(app.clipboard_out.as_deref(), Some("Computer: MSI"));
        // The copy icon sits between the "Клиент" label and the field.
        let b = l::CLIENT_COPY_BUTTON;
        assert!(b[0] > l::CLIENT_LABEL_X + 60.0 && b[0] + b[2] < l::CLIENT_FIELD[0]);
        let ctx = egui::Context::default();
        fonts::install(&ctx);
        app.language = Language::Ru;
        app.client_name = "ACME".into();
        dashboard_frame(&mut app, &ctx, vec![]);
        let at = egui::pos2(
            b[0] - CANVAS_ORIGIN_IN_MASTER[0] + b[2] / 2.0,
            b[1] - CANVAS_ORIGIN_IN_MASTER[1]
                + b[3] / 2.0
                + crate::ui::tokens::layout::BODY_SHIFT
                + l::DIAG_TOP_GROUP_SHIFT[1],
        );
        let mut all = Vec::new();
        for ev in click(at) {
            all.extend(dashboard_frame(&mut app, &ctx, ev).1);
        }
        assert!(
            all.iter().any(|a| matches!(a, Action::CopyClientInfo)),
            "{all:?}"
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn a1_copy_and_bench_use_the_existing_exact_value_and_comparison_handlers() {
        let (mut app, exe) = app_in("a1-128");
        app.passport = Some(Ok(passport::Passport {
            windows: "Windows test fixture".into(),
            cpu: "Intel(R) Core(TM) i7-14700K · 20C/28T".into(),
            ram: "32 GB DDR5-6000 (2×16 GB)".into(),
            board: "Board Fixture X · Rev 2".into(),
            bios: "Fixture BIOS".into(),
            bios_identity: Default::default(),
            ram_onboard_devices: None,
            ram_slots: None,
            ram_visible_bytes: None,
            dimms: vec![],
        }));
        let ctx = egui::Context::default();
        fonts::install(&ctx);
        let [x, y, width, height] = l::PASSPORT_CARD;
        let card = crate::ui::tokens::mrect(
            egui::pos2(
                l::DIAG_PASSPORT_SHIFT[0],
                l::DIAG_PASSPORT_SHIFT[1] + l::BODY_SHIFT,
            ),
            x,
            y,
            width,
            height,
        );
        dashboard_frame(&mut app, &ctx, vec![]);
        for row in 1..=3 {
            let at = egui::pos2(card.right() - 24., card.top() + 50. + row as f32 * 21.);
            let expected = app.passport_rows()[row].value.clone();
            for events in click(at) {
                for action in dashboard_frame(&mut app, &ctx, events).1 {
                    app.apply(action);
                }
            }
            assert_eq!(app.clipboard_out.take().as_deref(), Some(expected.as_str()));
        }
        let bench = egui::pos2(card.right() - 72., card.top() + 20.);
        for events in click(bench) {
            for action in dashboard_frame(&mut app, &ctx, events).1 {
                app.apply(action);
            }
        }
        assert!(app.client_report.benchmark_open);
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn passport_shows_windows_cpu_ram_board_only() {
        let (mut app, exe) = app_in("passport");
        app.passport = Some(Ok(passport::Passport {
            windows: "Windows 11 Pro 25H2 (26200.6584)".into(),
            cpu: "Intel(R) Core(TM) i7-14700K · 20C/28T".into(),
            ram: "32 GB DDR5-6000 (2×16 GB)".into(),
            board: String::new(),
            bios: "7E06v1A (2025-03-14)".into(),
            bios_identity: Default::default(),
            ram_onboard_devices: None,
            ram_slots: None,
            ram_visible_bytes: None,
            dimms: vec![],
        }));
        let rows = app.passport_rows();
        let d = &i18n::RU;
        let labels: Vec<&str> = rows.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                d.passport_windows,
                d.passport_cpu,
                d.passport_ram,
                d.passport_board,
                d.passport_bios
            ]
        );
        assert_eq!(
            rows[4].value, "7E06v1A (14.03.2025)",
            "BIOS line after Плата"
        );
        assert_eq!(
            rows[3].value, d.passport_no_data,
            "missing board is said, not invented"
        );
        // The collector failing still shows the locally known OS line.
        app.passport = Some(Err("x".into()));
        assert!(app.passport_rows()[0].value.contains('('));
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    /// Details windows are OS viewports; without a multi-viewport backend
    /// (and in tests) egui embeds them, so they always render.
    #[test]
    fn detail_windows_fall_back_to_embedded_windows() {
        let ctx = egui::Context::default();
        assert!(ctx.embed_viewports());
        let mut open = true;
        let mut f = run(&ctx, vec![], |_| {});
        for _ in 0..3 {
            f = run(&ctx, vec![], |ui| {
                detail_window(
                    ui.ctx(),
                    "wsd_test_viewport",
                    "Тест",
                    [700.0, 500.0],
                    &mut open,
                    |ui| {
                        ui.label("inside");
                    },
                );
            });
        }
        assert!(has(&f, "inside"));
        assert!(has(&f, "Тест"));
        assert!(open);
    }
}

/// Native NVMe Health (experimental phase): identity binding, evidence and
/// the facts-only Details section. The benchmark itself is untouched.
#[cfg(test)]
mod nvme_health_tests {
    use super::*;
    use crate::nvme_health::tests::{disk, smart_bytes};
    use crate::nvme_health::{LogRead, NvmeLogSource, ProbeError, ProbeStatus, collect};
    use crate::report_package::read_zip;
    use crate::storage_benchmark::{BenchmarkRun, DiagnosticPass, IoMeasurement};
    use crate::storage_topology::{DiskCandidate, VolumeInfo};

    struct Src(Result<Vec<u8>, ProbeError>);
    impl NvmeLogSource for Src {
        fn read_log_page(&self, _: u32, lid: u8, _: usize) -> Result<LogRead, ProbeError> {
            if lid == crate::nvme_health::LID_SMART_HEALTH {
                self.0.clone().map(|data| LogRead {
                    data,
                    via: "StorageDeviceProtocolSpecificProperty",
                })
            } else {
                Ok(LogRead {
                    data: vec![0u8; 1024],
                    via: "StorageDeviceProtocolSpecificProperty",
                })
            }
        }
    }

    fn cand(index: u32, model: &str, serial: &str, letter: &str, system: bool) -> DiskCandidate {
        DiskCandidate {
            disk: disk(index, model, serial, "NVMe"),
            is_system: system,
            volume: Some(VolumeInfo {
                mount_point: letter.into(),
                physical_disk_index: index,
                writable: true,
                label: String::new(),
            }),
            label: model.into(),
        }
    }

    fn app(tag: &str) -> (WinStateDiagApp, PathBuf) {
        let exe = std::env::temp_dir()
            .join(format!("wsd-nvme-{tag}-{}", std::process::id()))
            .join("WinStateDiag");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        std::fs::create_dir_all(&exe).unwrap();
        let mut app = WinStateDiagApp::default();
        app.client_name = "Алексей".into();
        app.computer_name = "MSI".into();
        app.reports_root = exe.join("Reports");
        app.language = Language::En;
        app.package = Arc::new(Mutex::new(SessionPackage::new(exe.join("Reports"), None)));
        app.ssd_candidates = vec![
            cand(1, "Samsung SSD 9100 PRO 2TB", "S7XXNOTREAL", "C:\\", true),
            cand(0, "Netac NVMe SSD 1TB", "", "D:\\", false),
        ];
        app.ssd_selected = 0;
        (app, exe)
    }

    fn summary() -> StorageDiagnosticSummary {
        let m = |mb: f64| IoMeasurement {
            bytes: 0,
            operations: 0,
            elapsed: Duration::from_secs(1),
            mb_per_second: mb,
            iops: 0.0,
            average_latency: Duration::from_millis(1),
        };
        StorageDiagnosticSummary {
            profile: crate::storage_benchmark::StorageDiagnosticProfile {
                block_size: 1024 * 1024,
                queue_depth: 4,
                test_file_size: 512 * 1024 * 1024,
                pass_count: 1,
                stable_spread_limit_percent: 10.0,
            },
            preparation_method: "test",
            preparation_elapsed: Duration::from_secs(0),
            summary_read_mib_s: 500.0,
            summary_write_mib_s: 400.0,
            read_min_mib_s: 480.0,
            read_max_mib_s: 520.0,
            write_min_mib_s: 380.0,
            write_max_mib_s: 420.0,
            read_variation_percent: 2.0,
            write_variation_percent: 3.0,
            stable: true,
            raw_passes: vec![DiagnosticPass {
                pass_number: 1,
                run: BenchmarkRun {
                    block_size: 1024 * 1024,
                    read: m(500.0),
                    write: m(400.0),
                },
            }],
        }
    }

    #[test]
    fn health_binds_to_the_benchmark_identity_and_joins_the_package() {
        let (mut app, exe) = app("bind");
        let samsung = app.ssd_candidates[0].disk.clone();
        let health = collect(&Src(Ok(smart_bytes())), &samsung, "2026-10-03T12:00:00");
        // Same key as the benchmark/history (never a drive letter).
        let bench_identity = ssd_history::disk_identity_with_physical(
            Path::new("C:\\"),
            Some(storage_topology::physical_disk_identity(&samsung).as_str()),
        );
        assert_eq!(health.physical_identity, bench_identity);
        assert!(!health.physical_identity.contains("C:"));
        app.accept_nvme_health(health);
        assert!(app.selected_nvme_health().is_some());
        // The other physical disk never inherits this record.
        app.ssd_selected = 1;
        assert!(app.selected_nvme_health().is_none());

        let zip = report_package::lock(&app.package).final_zip().unwrap();
        let names: Vec<String> = read_zip(&zip)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        let file = names
            .iter()
            .find(|n| n.starts_with("NVMe_Health_") && n.ends_with("_PD1.json"))
            .expect("health evidence in the package");
        assert!(names.contains(&"manifest.json".to_string()));
        let manifest = read_zip(&zip)
            .unwrap()
            .into_iter()
            .find(|e| e.name == "manifest.json")
            .map(|e| String::from_utf8(e.bytes).unwrap())
            .unwrap();
        assert!(manifest.contains("\"nvme_health\""));
        assert!(manifest.contains(file.as_str()));
        assert!(manifest.contains("\"schema_version\": \"1.0\""));
        assert!(
            app.journal
                .iter()
                .any(|e| e.message.contains("NVMe Health (PhysicalDrive1): OK"))
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn unsupported_health_is_recorded_without_values() {
        let (mut app, exe) = app("unsup");
        let netac = app.ssd_candidates[1].disk.clone();
        let h = collect(&Src(Err(ProbeError::InvalidFunction)), &netac, "t");
        assert_eq!(h.status, ProbeStatus::Unsupported);
        let rows = nvme_health_rows(&h, i18n::t(Language::En));
        assert_eq!(rows[0], ("Status".to_string(), "Not supported".to_string()));
        assert!(
            rows.iter().all(|(_, v)| !v.contains(" %")),
            "no fabricated values"
        );
        app.accept_nvme_health(h);
        app.ssd_selected = 1;
        assert_eq!(
            app.selected_nvme_health().map(|h| h.status),
            Some(ProbeStatus::Unsupported)
        );
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn details_rows_are_facts_without_verdicts() {
        let samsung = disk(1, "Samsung SSD 9100 PRO 2TB", "S", "NVMe");
        let mut b = smart_bytes();
        b[160] = 2; // media errors: shown as a raw count, not a verdict
        let h = collect(&Src(Ok(b)), &samsung, "t");
        for lang in [Language::En, Language::Ru] {
            let rows = nvme_health_rows(&h, i18n::t(lang));
            let text: String = rows.iter().map(|(l, v)| format!("{l}={v};")).collect();
            for verdict in ["HEALTHY", "BAD", "FAIL", "GOOD", "ИСПРАВ", "НЕИСПРАВ"] {
                assert!(
                    !text.to_uppercase().contains(verdict),
                    "{verdict} in {text}"
                );
            }
            assert!(text.contains("42 °C"));
            assert!(text.contains("#1 45 °C, #2 52 °C"));
        }
        let rows = nvme_health_rows(&h, i18n::t(Language::En));
        let get = |k: &str| rows.iter().find(|(l, _)| l == k).map(|(_, v)| v.as_str());
        assert_eq!(get("Critical Warning"), Some("0"));
        assert_eq!(get("Available Spare"), Some("100 %"));
        assert_eq!(get("Spare Threshold"), Some("10 %"));
        assert_eq!(get("Percentage Used"), Some("3 %"));
        assert_eq!(get("Unsafe Shutdowns"), Some("37"));
        assert_eq!(get("Media and Data Integrity Errors"), Some("2"));
        assert_eq!(get("Error Log Entries"), Some("12"));
        assert_eq!(get("Power On Hours"), Some("4321"));
        assert_eq!(get("Data Written"), Some("26.80 TB"));
        assert_eq!(get("Error Information Log"), Some("0 entries read"));
    }

    #[test]
    fn details_popup_shows_the_health_section_for_the_selected_disk_only() {
        let (mut app, exe) = app("ui");
        let samsung = app.ssd_candidates[0].disk.clone();
        app.accept_nvme_health(collect(&Src(Ok(smart_bytes())), &samsung, "t"));
        app.benchmark_state = BenchmarkUiState::Done {
            result: summary(),
            duration_seconds: 10.0,
            previous: None,
        };
        app.raw_passes_open = true;
        let render = |app: &mut WinStateDiagApp| -> String {
            let ctx = egui::Context::default();
            let mut texts = String::new();
            for _ in 0..12 {
                let mut out = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(
                            egui::Pos2::ZERO,
                            vec2(1400.0, 1000.0),
                        )),
                        ..Default::default()
                    },
                    |ui| {
                        app.raw_passes_window(ui.ctx());
                    },
                );
                out.textures_delta.clear();
                fn walk(shape: &egui::Shape, acc: &mut String) {
                    match shape {
                        egui::Shape::Text(t) => {
                            acc.push_str(t.galley.text());
                            acc.push('\n');
                        }
                        egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, acc)),
                        _ => {}
                    }
                }
                texts.clear();
                for c in &out.shapes {
                    walk(&c.shape, &mut texts);
                }
            }
            texts
        };
        let shown = render(&mut app);
        assert!(shown.contains("NVMe HEALTH"), "health section rendered");
        assert!(shown.contains("Critical Warning"));
        assert!(shown.contains("Controller facts, not a verdict"), "{shown}");
        app.ssd_selected = 1;
        let other = render(&mut app);
        let d = i18n::t(app.language);
        // v1.0 Disk Details: raw passes stay available (collapsible) and
        // the other disk shows "no health data" — never Samsung's facts.
        assert!(
            other.contains(d.ssd_raw_passes_title),
            "benchmark passes still offered"
        );
        assert!(other.contains(d.disk_det_no_health), "{other}");
        assert!(!other.contains("Critical Warning"), "no cross-disk health");
        let _ = std::fs::remove_dir_all(exe.parent().unwrap());
    }

    /// The benchmark, its thresholds and its evidence are unchanged by the
    /// health phase (the probe is a separate step after contribution).
    #[test]
    fn benchmark_logic_and_evidence_are_unchanged() {
        assert_eq!(stability_level(5.0), StabilityLevel::Stable);
        assert_eq!(stability_level(5.01), StabilityLevel::Acceptable);
        assert_eq!(stability_level(12.0), StabilityLevel::Acceptable);
        assert_eq!(stability_level(12.01), StabilityLevel::Unstable);
        let files = ssd_benchmark_evidence(&summary(), Path::new("C:\\"), 1.0, None, "x".into());
        assert_eq!(files.len(), 2);
        assert!(files.iter().all(|f| f.name.starts_with("SSD_Benchmark_")));
        let bench_src = include_str!("storage_benchmark.rs");
        assert!(!bench_src.contains("nvme_health"));
        assert!(!bench_src.to_lowercase().contains("smart"));
        // No storage severity is derived from health yet.
        // Storage severity comes only from storage_health::classify.
    }
}

/// v0.4.2 storage correlation + automatic retest workflow (driven through
/// the test seam: no real disk I/O).
#[cfg(test)]
mod storage_correlation_tests {
    use super::*;
    use crate::nvme_health::collect;
    use crate::report_package::read_zip;
    use crate::storage_benchmark::{BenchmarkRun, DiagnosticPass, IoMeasurement};
    use crate::storage_health::tests::{netac_page, samsung_page, smart_page};
    use crate::storage_health::{RetestOutcome, RetestSkip, StorageState};
    use crate::storage_topology::{DiskCandidate, VolumeInfo};

    struct Src(Vec<u8>);
    impl nvme_health::NvmeLogSource for Src {
        fn read_log_page(
            &self,
            _: u32,
            lid: u8,
            _: usize,
        ) -> Result<nvme_health::LogRead, nvme_health::ProbeError> {
            if lid == nvme_health::LID_SMART_HEALTH {
                Ok(nvme_health::LogRead {
                    data: self.0.clone(),
                    via: "test",
                })
            } else {
                Err(nvme_health::ProbeError::InvalidFunction)
            }
        }
    }

    fn summary(write_spread: f64) -> StorageDiagnosticSummary {
        let m = |mb: f64| IoMeasurement {
            bytes: 0,
            operations: 0,
            elapsed: Duration::from_secs(1),
            mb_per_second: mb,
            iops: 0.0,
            average_latency: Duration::from_millis(1),
        };
        StorageDiagnosticSummary {
            profile: crate::storage_benchmark::StorageDiagnosticProfile {
                block_size: 1024 * 1024,
                queue_depth: 4,
                test_file_size: 512 * 1024 * 1024,
                pass_count: 3,
                stable_spread_limit_percent: 10.0,
            },
            preparation_method: "test",
            preparation_elapsed: Duration::from_secs(0),
            summary_read_mib_s: 6500.0,
            // Distinct per run (history lines are de-duplicated by content).
            summary_write_mib_s: 5600.0 - write_spread,
            read_min_mib_s: 6400.0,
            read_max_mib_s: 6600.0,
            write_min_mib_s: 5000.0,
            write_max_mib_s: 6000.0,
            read_variation_percent: 1.5,
            write_variation_percent: write_spread,
            stable: write_spread <= 5.0,
            raw_passes: (1..=3)
                .map(|n| DiagnosticPass {
                    pass_number: n,
                    run: BenchmarkRun {
                        block_size: 1024 * 1024,
                        read: m(6500.0),
                        write: m(5600.0),
                    },
                })
                .collect(),
        }
    }

    fn new_app(tag: &str) -> (WinStateDiagApp, PathBuf) {
        let root = std::env::temp_dir().join(format!("wsd-corr-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let exe = root.join("WinStateDiag");
        let target = root.join("target");
        std::fs::create_dir_all(&exe).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        let mut app = WinStateDiagApp::default();
        app.client_name = "Алексей".into();
        app.computer_name = "MSI".into();
        app.language = Language::En;
        app.reports_root = exe.join("Reports");
        app.package = Arc::new(Mutex::new(SessionPackage::new(exe.join("Reports"), None)));
        app.retest_idle = Duration::ZERO;
        let mk = |index: u32, model: &str, system: bool| DiskCandidate {
            disk: crate::nvme_health::tests::disk(index, model, "", "NVMe"),
            is_system: system,
            volume: Some(VolumeInfo {
                mount_point: target.display().to_string(),
                physical_disk_index: index,
                writable: true,
                label: String::new(),
            }),
            label: model.into(),
        };
        app.ssd_candidates = vec![
            mk(3, "Samsung SSD 9100 PRO 1TB", true),
            mk(4, "Netac NVMe SSD 1TB", false),
        ];
        app.ssd_selected = 0;
        app.benchmark_path = target.display().to_string();
        (app, root)
    }

    fn identity(app: &WinStateDiagApp) -> String {
        storage_topology::physical_disk_identity(&app.selected_ssd_candidate().unwrap().disk)
    }

    fn finish(app: &mut WinStateDiagApp, r: Result<StorageDiagnosticSummary, String>) {
        app.bench_test_tx
            .as_ref()
            .expect("a run was launched")
            .send(BenchmarkEvent::Finished(r))
            .unwrap();
        app.poll_benchmark();
    }

    fn package_names(app: &WinStateDiagApp) -> Vec<String> {
        let zip = report_package::lock(&app.package).final_zip().unwrap();
        read_zip(&zip)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect()
    }

    fn state(app: &WinStateDiagApp) -> StorageState {
        app.selected_assessment()
            .and_then(|a| a.classification.as_ref())
            .map(|c| c.state)
            .expect("classified")
    }

    #[test]
    fn timer150_freezes_on_engine_completion_and_ignores_post_run_idle() {
        let (mut app, _root) = new_app("150-elapsed");
        let (tx, rx) = std::sync::mpsc::channel();
        app.state = RunState::Running {
            stage: Stage::SystemDiagnostics,
            step_done: 0,
            step_total: 100,
            stage_message: String::new(),
            rx,
        };
        app.session_started = Some(Instant::now() - Duration::from_secs(428));
        tx.send(EngineEvent::Finished(Err("fixture".into())))
            .unwrap();
        app.poll_engine();
        let frozen = app.stopped_elapsed.unwrap();
        assert!((428..=429).contains(&frozen));
        app.session_started = Some(Instant::now() - Duration::from_secs(3600));
        assert_eq!(app.build_vm(0., 0.).overall.elapsed, hms(frozen));
        app.state = RunState::Done {
            zip_path: _root.join("test.zip"),
        };
        assert_eq!(app.build_vm(0., 0.).overall.elapsed, hms(frozen));
        let (_tx, rx) = std::sync::mpsc::channel();
        app.session_started = Some(Instant::now());
        app.state = RunState::Running {
            stage: Stage::SystemDiagnostics,
            step_done: 0,
            step_total: 100,
            stage_message: String::new(),
            rx,
        };
        assert_ne!(app.build_vm(0., 0.).overall.elapsed, hms(frozen));
    }

    #[test]
    fn storage149_same_zip_before_full_after_external_and_reexport() {
        let (mut app, root) = new_app("149-storage");
        app.package = Arc::new(Mutex::new(SessionPackage::for_exe_dir(
            &root.join("WinDiag"),
        )));
        app.mode = DiagnosticMode::Full;
        app.begin_operation(false);
        let owner = app.package.clone();
        report_package::lock(&owner)
            .start_markdown("16-12-26")
            .unwrap();
        app.claim_package("storage");
        let mk = |name: &str, x: serde_json::Value| {
            EvidenceFile::new(name, serde_json::to_vec(&x).unwrap())
        };
        let benchmark = mk(
            "SSD_Benchmark_before.json",
            serde_json::json!({"schema":"winstatediag.ssd_benchmark/1","model":"SSD 149","physical_disk_index":2,"read_mb_s":6503.162,"write_mb_s":4587.769,"captured_at":"2026-12-16T00:31:20+03:00"}),
        );
        app.contribute_evidence("storage", "B5", vec![benchmark.clone()]);
        report_package::lock(&owner).begin_markdown_run("FULL");
        app.contribute_evidence("storage","Inventory",vec![
        mk("Storage_Inventory.json",serde_json::json!({"inventory":{"captured_at":"2026-12-16T00:33:34+03:00","disks":[{"index":2,"model":"SSD 149","capacity_bytes":501000000000u64,"bus":"NVMe","media":"Ssd","identity_sha256":"qa149"}]}})),
        mk("Hardware_Sensors_fixture.json",serde_json::json!({"sensors":[{"name":"CPU Max","type":"Temperature","value":65}],"power":null}))]);
        let zip = report_package::lock(&owner).export_zip().unwrap();
        app.state = RunState::Done {
            zip_path: zip.clone(),
        };
        for n in 0..3 {
            if n != 0 {
                app.begin_operation(false);
                app.claim_package("intellistorage");
                assert!(Arc::ptr_eq(&owner, &app.package));
                app.contribute_evidence("intellistorage","IntelliStorage",vec![mk(&format!("StorageObservation_2_{n}.json"),serde_json::json!({
                "format":"windiag.storage_observation/1","captured_at":format!("2026-12-16T01:00:0{n}+03:00"),"mode":"Advanced","identity_sha256":"qa149","disk":{"model":"SSD 149","index":2,"bus":"NVMe"},
                "native":{"status":"OK","temperature_c":43,"hours":"2001"},"external":[{"source":"Victoria","mode":"MANUAL","status":"MANUAL_REQUIRED"},{"source":"CrystalDiskInfo","mode":"COPY_EXIT","status":"MATCH_MODEL_SERIAL","metrics":{"Hours":"2001"}}]}))]);
                app.finalize_report_if_idle();
            }
            let entries = read_zip(&zip).unwrap();
            let bytes = |name: &str| {
                entries
                    .iter()
                    .find(|e| e.name == name)
                    .unwrap()
                    .bytes
                    .as_slice()
            };
            let md = String::from_utf8_lossy(bytes("AI.md"));
            let index: serde_json::Value =
                serde_json::from_slice(bytes("StorageAnalysis.json")).unwrap();
            assert_eq!(
                bytes("SSD_Benchmark_before.json"),
                benchmark.bytes.as_slice()
            );
            assert_eq!(
                index["disks"][0]["observations"].as_array().unwrap().len(),
                n
            );
            let perf = md
                .split("## 11.")
                .nth(1)
                .unwrap()
                .split("## 12.")
                .next()
                .unwrap();
            assert!(perf.contains("6503.162") && perf.contains("4587.769"));
            assert!(
                !md.lines()
                    .any(|l| l.contains("Производительность накопителей") && l.contains("NOT_RUN"))
            );
            assert!(md.contains("CPU Max") || md.contains("температура · 1"));
            if n > 0 {
                assert!(md.contains("CrystalDiskInfo") && md.contains("MANUAL_REQUIRED"))
            }
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn full_then_manual_benchmark_updates_embedded_markdown_without_new_session() {
        let (mut app, root) = new_app("147-full-then-b5");
        app.package = Arc::new(Mutex::new(SessionPackage::for_exe_dir(
            &root.join("WinStateDiag"),
        )));
        app.mode = DiagnosticMode::Full;
        app.begin_operation(true);
        let owner = app.package.clone();
        {
            let mut p = report_package::lock(&owner);
            p.start_markdown("15-12-26").unwrap();
            p.begin_markdown_run("FULL");
        }
        app.claim_package("storage");
        app.contribute_evidence(
            "storage",
            "SSD / NVMe",
            vec![EvidenceFile::new(
                "EXPC_fixture.txt",
                b"primary evidence".to_vec(),
            )],
        );
        let zip = report_package::lock(&owner).export_zip().unwrap();
        app.state = RunState::Done {
            zip_path: zip.clone(),
        };
        let old = read_zip(&zip).unwrap();
        let read_md = |entries: &[EvidenceFile]| {
            String::from_utf8(
                entries
                    .iter()
                    .find(|f| f.name == "AI.md")
                    .expect("AI.md")
                    .bytes
                    .clone(),
            )
            .unwrap()
        };
        let before = read_md(&old);
        assert!(!before.contains("sequential MB/s R"));
        for index in [0, 1] {
            app.select_ssd_disk(index);
            app.start_benchmark();
            finish(&mut app, Ok(summary(1.0)));
            assert!(Arc::ptr_eq(&owner, &app.package));
            app.finalize_report_if_idle();
            let after = read_zip(&zip).unwrap();
            assert!(
                after
                    .iter()
                    .any(|f| f.name == crate::manifest::MANIFEST_FILE)
            );
            let text = read_md(&after);
            assert!(after.iter().any(|e|e.name.ends_with("EXPC_fixture.txt")&&e.bytes==b"primary evidence"));
            assert_eq!(text.matches("sequential MB/s R").count(), index + 1);
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn full_plan_off_default_and_two_manual_results_survive_same_zip() {
        let (mut app, root) = new_app("147_batch");
        app.mode = DiagnosticMode::Full;
        app.prepare_disk_plan();
        assert!(!app.disk_plan.busy());
        app.begin_operation(true);
        app.claim_package("storage");
        app.contribute_evidence(
            "storage",
            "SSD / NVMe",
            vec![EvidenceFile::new("baseline.txt", b"keep".to_vec())],
        );
        let zip = report_package::lock(&app.package).final_zip().unwrap();
        for i in [0, 1] {
            app.select_ssd_disk(i);
            app.start_benchmark();
            finish(&mut app, Ok(summary(1.0)));
            assert_eq!(report_package::lock(&app.package).final_zip().unwrap(), zip);
        }
        let owner = app.package.clone();
        let candidate = app.ssd_candidates[0].clone();
        app.log_attempt(
            &owner,
            &candidate,
            "SKIPPED",
            "DEVICE_CHANGED_OR_UNAVAILABLE",
        );
        let items = read_zip(&zip).unwrap();
        assert!(
            items
                .iter()
                .any(|e| e.name.ends_with("baseline.txt") && e.bytes == b"keep")
        );
        let mut disks = items
            .iter()
            .filter_map(|e| serde_json::from_slice::<serde_json::Value>(&e.bytes).ok())
            .filter(|j| j["schema"] == "winstatediag.ssd_benchmark/1")
            .map(|j| j["physical_disk_index"].as_u64().unwrap())
            .collect::<Vec<_>>();
        disks.sort();
        assert_eq!(disks, vec![3, 4]);
        assert!(items.iter().any(|e| e.name.contains("Benchmark_Attempt_")));
        let _ = std::fs::remove_dir_all(root);
    }

    /// v1.0 real case: a SATA SSD "measured" 2571–3065 MB/s. Physically
    /// impossible on SATA 6 Gb/s → BENCHMARK INVALID; never history, never
    /// a stability verdict; a plausible ~538 / 515 MB/s run is accepted.
    #[test]
    fn impossible_sata_benchmark_is_invalid_and_plausible_one_is_accepted() {
        let (mut app, root) = new_app("sata_invalid");
        app.ssd_candidates[0].disk.bus_type = "SATA".into();
        app.ssd_candidates[0].disk.model = "Samsung SSD 870 EVO 1TB".into();
        let mut fast = summary(1.0);
        fast.read_max_mib_s = 3065.0 / 1.048_576;
        fast.write_max_mib_s = 2571.0 / 1.048_576;
        assert!(crate::storage_benchmark::implausible_reason("SATA", &fast).is_some());
        app.start_benchmark();
        finish(&mut app, Ok(fast));
        match &app.benchmark_state {
            BenchmarkUiState::Failed(m) => {
                assert!(
                    m.starts_with("BENCHMARK INVALID / RESULT NOT TRUSTED"),
                    "{m}"
                )
            }
            _ => panic!("expected Failed (invalid benchmark)"),
        }
        assert!(app.ssd_results.is_empty(), "never cached as a result");
        assert!(app.selected_assessment().is_none(), "never classified");
        let names = package_names(&app);
        assert!(
            names.iter().any(|n| n.ends_with("_INVALID.json")),
            "{names:?}"
        );
        assert!(
            crate::ssd_history::load_all_history(&app.reports_root).is_empty(),
            "never in history"
        );
        // A physically plausible SATA run is a normal result.
        let mut ok = summary(1.0);
        ok.read_max_mib_s = 538.0 / 1.048_576;
        ok.write_max_mib_s = 515.0 / 1.048_576;
        ok.summary_read_mib_s = 530.0 / 1.048_576;
        ok.summary_write_mib_s = 510.0 / 1.048_576;
        assert!(crate::storage_benchmark::implausible_reason("SATA", &ok).is_none());
        app.start_benchmark();
        finish(&mut app, Ok(ok));
        assert!(matches!(app.benchmark_state, BenchmarkUiState::Done { .. }));
        // NVMe has no fixed ceiling here; 7000 MB/s stays valid.
        assert!(crate::storage_benchmark::implausible_reason("NVMe", &summary(1.0)).is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    /// v1.0: the target directory always comes from the selected candidate
    /// (never a stale UI path), so a result cannot be attributed to the
    /// wrong physical disk.
    #[test]
    fn benchmark_target_is_derived_from_the_selected_candidate() {
        let (mut app, root) = new_app("target_bind");
        app.benchmark_path = "Z:\\stale".into();
        app.start_benchmark();
        assert!(app.benchmark_is_running());
        assert_ne!(app.benchmark_path, "Z:\\stale");
        assert_eq!(
            app.benchmark_path,
            app.ssd_candidates[0].volume.as_ref().unwrap().mount_point
        );
        finish(&mut app, Err("stop".into()));
        // A candidate whose volume belongs to another physical disk is
        // refused (no silent cross-disk run).
        app.ssd_candidates[0]
            .volume
            .as_mut()
            .unwrap()
            .physical_disk_index = 99;
        app.benchmark_state = BenchmarkUiState::Idle;
        app.start_benchmark();
        assert!(!app.benchmark_is_running());
        let _ = std::fs::remove_dir_all(root);
    }

    /// v0.4.5 Test 1 / Test 2 live visibility: the active block shows the
    /// live MB/s and an mm:ss clock, Test 2 stays waiting; after run 1 the
    /// first block is marked done (final values kept) and the retest block
    /// is labelled as the confirmation retest.
    #[test]
    fn live_test_blocks_follow_the_run_and_the_retest() {
        let (mut app, _root) = new_app("liveblocks");
        let id = identity(&app);
        let samsung = app.ssd_candidates[0].disk.clone();
        app.nvme_health
            .insert(id.clone(), collect(&Src(samsung_page()), &samsung, "t"));
        app.start_benchmark();
        match &app.build_vm(0.0, 0.0).ssd {
            SsdVm::Running { blocks, retest, .. } => {
                assert!(!retest);
                assert!(matches!(
                    &blocks[0],
                    TestBlockVm::Active {
                        read: None,
                        write: None,
                        ..
                    }
                ));
                assert_eq!(blocks[1], TestBlockVm::Waiting(None));
            }
            other => panic!("{other:?}"),
        }
        let tx = app.bench_test_tx.clone().expect("a run was launched");
        tx.send(BenchmarkEvent::Progress(DiagnosticProgress::Measured {
            pass: 1,
            write_mib_s: 1000.0,
            read_mib_s: None,
        }))
        .unwrap();
        app.poll_benchmark();
        tx.send(BenchmarkEvent::Progress(DiagnosticProgress::Measured {
            pass: 1,
            write_mib_s: 1000.0,
            read_mib_s: Some(2000.0),
        }))
        .unwrap();
        app.poll_benchmark();
        match &app.build_vm(0.0, 0.0).ssd {
            SsdVm::Running { blocks, status, .. } => {
                match &blocks[0] {
                    TestBlockVm::Active {
                        read,
                        write,
                        elapsed,
                    } => {
                        assert_eq!(read.as_deref(), Some("2097"), "MiB/s -> MB/s");
                        assert_eq!(write.as_deref(), Some("1049"));
                        assert_eq!(elapsed.len(), 5, "mm:ss clock: {elapsed}");
                    }
                    other => panic!("{other:?}"),
                }
                assert!(!status.is_empty(), "Measured never blanks the pass status");
            }
            other => panic!("{other:?}"),
        }
        finish(&mut app, Ok(summary(18.4)));
        match &app.build_vm(0.0, 0.0).ssd {
            SsdVm::Running { blocks, retest, .. } => {
                assert!(retest, "confirmation retest pending");
                assert!(
                    matches!(&blocks[0], TestBlockVm::Done(t) if t.stability.starts_with("UNSTABLE"))
                );
                assert!(
                    matches!(&blocks[1], TestBlockVm::Waiting(Some(t)) if t.starts_with("Retest in"))
                );
            }
            other => panic!("{other:?}"),
        }
        app.poll_retest();
        match &app.build_vm(0.0, 0.0).ssd {
            SsdVm::Running { blocks, retest, .. } => {
                assert!(retest);
                assert!(
                    matches!(&blocks[0], TestBlockVm::Done(_)),
                    "Test 1 kept as done"
                );
                assert!(
                    matches!(&blocks[1], TestBlockVm::Active { .. }),
                    "Test 2 now active"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn test_block_clock_and_captions() {
        assert_eq!(clock_mm_ss(6), "00:06");
        assert_eq!(clock_mm_ss(125), "02:05");
        let ru = i18n::t(Language::Ru);
        assert_eq!(ru.test_done, "ГОТОВ");
        assert_eq!(ru.test_running, "ВЫПОЛНЯЕТСЯ");
        assert_eq!(
            ru.test_retest_label,
            "ПОВТОРНЫЙ ТЕСТ — подтверждение результата"
        );
    }

    /// Real Samsung/Netac-equivalent case: run 1 WRITE spread above the
    /// UNSTABLE threshold, ONE automatic retest back in range, clean health
    /// -> anomaly not confirmed, never a storage failure; both runs kept.
    #[test]
    fn unstable_then_normal_retest_keeps_both_runs_and_is_not_a_failure() {
        let (mut app, root) = new_app("normalized");
        let id = identity(&app);
        let samsung = app.ssd_candidates[0].disk.clone();
        app.nvme_health
            .insert(id.clone(), collect(&Src(samsung_page()), &samsung, "t"));
        app.start_benchmark();
        finish(&mut app, Ok(summary(18.4)));
        assert!(matches!(
            app.benchmark_state,
            BenchmarkUiState::RetestWaiting { .. }
        ));
        assert!(
            app.benchmark_is_running(),
            "UI shows the confirmation phase"
        );
        let vm = app.build_vm(0.0, 0.0);
        match &vm.ssd {
            SsdVm::Running { status, note, .. } => {
                assert!(status.starts_with("Retest in"), "{status}");
                let note = note.clone().expect("retest note");
                assert!(
                    note[0].contains("Confirmation retest: run 1 UNSTABLE 18.4%"),
                    "{note:?}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            app.assessments[&id].retest,
            RetestOutcome::Pending,
            "not classified before the retest"
        );
        app.poll_retest();
        assert!(app.retest_identity.is_some(), "retest launched");
        match &app.build_vm(0.0, 0.0).ssd {
            SsdVm::Running { note, .. } => {
                assert!(
                    note.as_ref()
                        .is_some_and(|n| n[0].contains("Confirmation retest"))
                )
            }
            other => panic!("{other:?}"),
        }
        finish(&mut app, Ok(summary(6.2)));
        assert!(matches!(app.benchmark_state, BenchmarkUiState::Done { .. }));
        assert!(app.retest_identity.is_none());
        // Only ONE automatic retest: nothing else is scheduled.
        app.poll_retest();
        assert!(!app.benchmark_is_running());
        assert_eq!(state(&app), StorageState::AnomalyNotConfirmed);
        let a = app.selected_assessment().unwrap();
        assert!(a.first.write_variation_percent > 12.0, "first run kept");
        assert!(a.second.is_some(), "second run kept");
        // Evidence: both benchmark runs + the correlation, history ×2.
        let names = package_names(&app);
        let bench_json: Vec<&String> = names
            .iter()
            .filter(|n| n.starts_with("SSD_Benchmark_") && n.ends_with(".json"))
            .collect();
        assert_eq!(bench_json.len(), 2, "{names:?}");
        assert!(bench_json.iter().any(|n| n.ends_with("_retest.json")));
        assert!(
            names
                .iter()
                .any(|n| n.starts_with("Storage_Correlation_") && n.ends_with("_PD3.json"))
        );
        assert_eq!(ssd_history::load_all_history(&app.reports_root).len(), 2);
        // Dashboard: correlation colour + the first UNSTABLE run in the note.
        match &app.build_vm(0.0, 0.0).ssd {
            SsdVm::Done { status, note, .. } => {
                let (text, tone) = status.clone().expect("status");
                assert_eq!(text, "Retest normal");
                assert_eq!(tone, Tone::Success);
                let note = note.clone().expect("note");
                assert_eq!(note[0], "Run 1 UNSTABLE 18.4%, retest ACCEPT 6.2%");
                assert!(note[1].contains("not an SSD failure"));
            }
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn unstable_twice_with_clean_health_is_check_not_failure() {
        let (mut app, root) = new_app("twice");
        let id = identity(&app);
        let netac = app.ssd_candidates[0].disk.clone();
        app.nvme_health
            .insert(id.clone(), collect(&Src(netac_page()), &netac, "t"));
        app.start_benchmark();
        finish(&mut app, Ok(summary(18.4)));
        app.poll_retest();
        finish(&mut app, Ok(summary(16.0)));
        assert_eq!(state(&app), StorageState::BenchmarkAnomalyCheck);
        app.poll_retest();
        assert!(
            !app.benchmark_is_running(),
            "never a second automatic retest"
        );
        match &app.build_vm(0.0, 0.0).ssd {
            SsdVm::Done { status, .. } => {
                assert_eq!(status.clone().unwrap().1, Tone::Warning, "not red");
            }
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn stable_first_run_never_retests() {
        let (mut app, root) = new_app("stable");
        app.start_benchmark();
        finish(&mut app, Ok(summary(3.0)));
        assert!(matches!(app.benchmark_state, BenchmarkUiState::Done { .. }));
        assert_eq!(
            app.selected_assessment().unwrap().retest,
            RetestOutcome::NotNeeded
        );
        // No health on this host: benchmark fine, health unknown.
        assert_eq!(state(&app), StorageState::InsufficientData);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cancel_during_idle_prevents_the_retest_and_keeps_the_first_result() {
        let (mut app, root) = new_app("cancel-idle");
        app.retest_idle = Duration::from_secs(3600);
        app.start_benchmark();
        finish(&mut app, Ok(summary(18.4)));
        app.apply(Action::BenchmarkCancel);
        match &app.benchmark_state {
            BenchmarkUiState::Done { result, .. } => {
                assert!(result.write_variation_percent > 12.0, "first result shown")
            }
            _ => panic!("first result must stay visible"),
        }
        let a = app.selected_assessment().unwrap();
        assert_eq!(a.retest, RetestOutcome::Cancelled);
        assert_eq!(state(&app), StorageState::BenchmarkAnomalyRetest);
        app.retest_idle = Duration::ZERO;
        app.poll_retest();
        assert!(app.retest_identity.is_none() && !app.benchmark_is_running());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cancel_or_failure_of_the_retest_run_restores_the_first_result() {
        for cancel in [true, false] {
            let (mut app, root) = new_app(if cancel { "cancel-run" } else { "fail-run" });
            app.start_benchmark();
            finish(&mut app, Ok(summary(18.4)));
            app.poll_retest();
            if cancel {
                app.apply(Action::BenchmarkCancel);
            }
            finish(&mut app, Err("I/O error".into()));
            match &app.benchmark_state {
                BenchmarkUiState::Done { result, .. } => {
                    assert!(result.write_variation_percent > 12.0)
                }
                _ => panic!("first result must stay visible"),
            }
            let a = app.selected_assessment().unwrap();
            assert_eq!(
                a.retest,
                if cancel {
                    RetestOutcome::Cancelled
                } else {
                    RetestOutcome::Failed
                }
            );
            assert_eq!(state(&app), StorageState::BenchmarkAnomalyRetest);
            let _ = std::fs::remove_dir_all(root);
        }
    }

    #[test]
    fn retest_fails_closed_on_health_or_missing_target() {
        // Media errors: no further write testing.
        let (mut app, root) = new_app("health");
        let id = identity(&app);
        let disk = app.ssd_candidates[0].disk.clone();
        app.nvme_health.insert(
            id.clone(),
            collect(
                &Src(smart_page(0, 40, 100, 10, 2, 1, 1, 0, 4, 4)),
                &disk,
                "t",
            ),
        );
        app.start_benchmark();
        finish(&mut app, Ok(summary(18.4)));
        app.poll_retest();
        assert!(app.retest_identity.is_none());
        assert_eq!(
            app.assessments[&id].retest,
            RetestOutcome::Skipped(RetestSkip::HealthForbidsWrites)
        );
        assert_eq!(state(&app), StorageState::StorageAttention);
        let _ = std::fs::remove_dir_all(root);

        // Target disappeared during the idle.
        let (mut app, root) = new_app("target");
        let id = identity(&app);
        app.start_benchmark();
        finish(&mut app, Ok(summary(18.4)));
        std::fs::remove_dir_all(root.join("target")).unwrap();
        app.poll_retest();
        assert_eq!(
            app.assessments[&id].retest,
            RetestOutcome::Skipped(RetestSkip::TargetUnavailable)
        );
        assert!(!app.benchmark_is_running());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn health_pending_waits_then_fails_closed() {
        let (mut app, root) = new_app("pending");
        let id = identity(&app);
        app.start_benchmark();
        finish(&mut app, Ok(summary(18.4)));
        // Simulate an in-flight health read.
        app.assessments.get_mut(&id).unwrap().health_pending = true;
        app.poll_retest();
        assert!(
            matches!(app.benchmark_state, BenchmarkUiState::RetestWaiting { .. }),
            "waits for the health read"
        );
        if let BenchmarkUiState::RetestWaiting { deadline, .. } = &mut app.benchmark_state {
            *deadline = Instant::now();
        }
        app.poll_retest();
        assert_eq!(
            app.assessments[&id].retest,
            RetestOutcome::Skipped(RetestSkip::HealthPending)
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// Two physical disks, each benchmarked: assessments never mix.
    #[test]
    fn assessments_are_per_physical_disk() {
        let (mut app, root) = new_app("two");
        app.start_benchmark();
        finish(&mut app, Ok(summary(3.0)));
        app.select_ssd_disk(1);
        app.start_benchmark();
        finish(&mut app, Ok(summary(18.4)));
        assert!(matches!(
            app.benchmark_state,
            BenchmarkUiState::RetestWaiting { .. }
        ));
        app.poll_retest();
        finish(&mut app, Ok(summary(4.0)));
        // v1.1 RC: retest normalized but no health record → not green.
        assert_eq!(state(&app), StorageState::InsufficientData);
        app.select_ssd_disk(0);
        assert_eq!(state(&app), StorageState::InsufficientData);
        assert_eq!(app.assessments.len(), 2);
        let names = package_names(&app);
        assert!(
            names
                .iter()
                .any(|n| n.starts_with("Storage_Correlation_") && n.ends_with("_PD3.json"))
        );
        assert!(
            names
                .iter()
                .any(|n| n.starts_with("Storage_Correlation_") && n.ends_with("_PD4.json"))
        );
        let _ = std::fs::remove_dir_all(root);
    }
}

#[path = "app_qa_scenes.rs"]
mod qa_scenes;

#[path = "app_v11.rs"]
mod v11;

#[cfg(test)]
#[path = "app_v11_tests.rs"]
mod v11_tests;

#[cfg(test)]
#[path = "app_v11_ui_tests.rs"]
mod v11_ui_tests;

#[cfg(test)]
#[path = "app_v10_tests.rs"]
mod v10_tests;

#[cfg(test)]
#[path = "app_v044_tests.rs"]
mod v044_tests;

#[cfg(test)]
#[path = "app_startup_idle_tests.rs"]
mod startup_idle_tests;

/// v1.1 UI contract — Group Policy status tones: OK green; NOT APPLICABLE,
/// UNREACHABLE and every finding amber; INSUFFICIENT DATA / INFO neutral.
pub(crate) fn gpo_status_tone(s: gpo_admx::GpoStatus) -> Tone {
    match s {
        gpo_admx::GpoStatus::Ok => Tone::Success,
        gpo_admx::GpoStatus::Outdated
        | gpo_admx::GpoStatus::Mismatch
        | gpo_admx::GpoStatus::CentralStoreNotFound
        | gpo_admx::GpoStatus::NotApplicable
        | gpo_admx::GpoStatus::Unreachable => Tone::Warning,
        gpo_admx::GpoStatus::InsufficientData | gpo_admx::GpoStatus::Info => Tone::Idle,
    }
}

/// v1.1: a GPO collection error caused by missing rights.
pub(crate) fn gpo_access_denied(e: &str) -> bool {
    let l = e.to_lowercase();
    [
        "access is denied",
        "access denied",
        "отказано в доступе",
        "доступ запрещ",
        "0x80070005",
    ]
    .iter()
    .any(|k| l.contains(k))
}

#[cfg(test)]
mod v13_reliability_guards {
    use super::*;
    #[test]
    fn reliability_worker_blocks_reset_and_competing_actions() {
        let mut app = WinStateDiagApp::default();
        let (_tx, rx) = std::sync::mpsc::channel();
        app.reliability_ui.rx = Some(rx);
        app.repair_ui.message = "preserved".into();
        for action in [
            Action::Reset,
            Action::Start,
            Action::CheckDrivers,
            Action::BenchmarkStart,
            Action::CryptoRehashRequest,
        ] {
            app.apply(action);
            assert_eq!(app.repair_ui.message, "preserved");
            assert!(app.reliability_ui.rx.is_some());
        }
        assert!(!app.vss_quota_allowed());
    }
}

#[cfg(test)]
#[path = "app_repair_e2e_tests.rs"]
mod repair_e2e_tests;

#[path = "full_tests.rs"]
mod full_tests;
#[path = "live_check.rs"]
mod live_check;
#[path = "terminal.rs"]
mod terminal;
include!("app_ai_export.rs");
include!("app_report_zip.rs");
include!("app_driver_audit_v2.rs");
include!("app_ai_analysis.rs");
include!("app_lifecycle.rs");
include!("app_client_report.rs");

include!("app_bios.rs");

include!("app_hardware_support.rs");
include!("app_sensor_stream.rs");
include!("app_drive_optimizer.rs");
#[cfg(test)]
#[path = "app_crash_explanation.rs"]
mod crash_explanation;

include!("app_repair_satin.rs");
include!("app_repair_settings.rs");
include!("app_repair_center.rs");
include!("app_repair_center_cards.rs");
include!("app_repair_measured.rs");
include!("app_repair_dock.rs");
include!("app_repair_extensions.rs");

#[cfg(test)]
mod integrated_powerlab_tests {
    use super::*;
    #[test]
    fn b3_entry_is_singleton_and_refresh_uses_existing_stream() {
        let mut app = WinStateDiagApp::default();
        app.client_name = "Сохранённый клиент".into();
        app.apply(Action::OpenPowerLab);
        assert!(app.powerlab.open && !app.powerlab.running());
        app.apply(Action::OpenPowerLab);
        assert!(app.sensors_rx.is_none());
        app.powerlab.apply(crate::powerlab::test_event());
        app.start_sensor_read(false);
        assert!(app.sensors_rx.is_none());
        assert_eq!(app.sensors.as_ref().unwrap().sensors[0].value, 20.);
        assert_eq!(app.client_name, "Сохранённый клиент");
    }
    #[test]
    fn b3_reader_finishes_before_powerlab_can_start() {
        let mut app = WinStateDiagApp::default();
        let (_tx, rx) = std::sync::mpsc::channel();
        app.sensors_rx = Some(rx);
        app.apply(Action::OpenPowerLab);
        assert!(!app.powerlab.pending && !app.powerlab.running());
        app.start_hardware_support(crate::hardware_support::Operation::Install);
        assert!(app.hardware_support.rx.is_none());
    }
    #[test]
    fn pawnio_button_queues_one_install_without_confirmation() {
        let mut app = WinStateDiagApp::default();
        app.language = Language::Ru;
        app.hardware_support.state = "ABSENT".into();

        app.apply(Action::InstallPawnIo);
        assert_eq!(
            app.hardware_support.queued,
            Some(crate::hardware_support::Operation::Install)
        );
        assert!(app.hardware_support_vm().busy);
        assert!(!app.hardware_support_vm().can_install);
        let message = app.hardware_support.message.clone();
        app.apply(Action::InstallPawnIo);
        assert_eq!(app.hardware_support.message, message);
        assert!(app.hardware_support.queued.is_some());
        assert!(!app.hardware_support.log_open);
    }

    #[test]
    fn pawnio_button_skips_accessible_driver_and_shows_outcomes_inline() {
        use crate::hardware_support::{Event, Operation, Outcome};

        let mut app = WinStateDiagApp::default();
        app.language = Language::Ru;
        app.hardware_support.state = "ACCESSIBLE".into();
        app.apply(Action::InstallPawnIo);
        assert!(!app.hardware_support.install_pending());

        for (state, wire, reread, label, available) in [
            (
                "INSTALLED",
                r#"{"after":{"state":"ACCESSIBLE"}}"#,
                true,
                "✓ PawnIO доступен",
                true,
            ),
            (
                "INSTALLER_ERROR",
                r#"{"source":"winget","exit_code_hex":"0x8A150011","after":{"state":"ABSENT"}}"#,
                false,
                "WinGet: 0x8A150011",
                false,
            ),
            (
                "INSTALLED_NOT_READY",
                r#"{"after":{"state":"ACCESS_DENIED"}}"#,
                false,
                "Драйвер: нет доступа",
                false,
            ),
            (
                "REBOOT_REQUIRED",
                r#"{"exit_code_hex":"0x00000BC2","after":{"state":"ACCESSIBLE"}}"#,
                false,
                "Требуется перезагрузка",
                false,
            ),
        ] {
            app.hardware_support.state = "ABSENT".into();
            app.apply(Action::InstallPawnIo);
            assert_eq!(app.hardware_support.queued.take(), Some(Operation::Install));
            let (tx, rx) = std::sync::mpsc::channel();
            app.hardware_support.rx = Some(rx);
            app.hardware_support.operation = Some(Operation::Install);
            tx.send(Event::Progress(r#"{"stage":"InstallingWinGet"}"#.into()))
                .unwrap();
            app.poll_hardware_support();
            assert_eq!(app.hardware_support_vm().caption, "Установка через WinGet…");
            tx.send(Event::Done(Ok(Outcome {
                state: state.into(),
                raw: wire.into(),
                reread,
            })))
            .unwrap();
            app.poll_hardware_support();
            assert_eq!(app.hardware_support_vm().caption, label);
            assert_eq!(app.hardware_support_vm().available, available);
            assert_eq!(app.hardware_support.install_raw, wire);
            assert!(!app.hardware_support.install_pending());
        }
    }

    #[test]
    fn b3_header_has_three_hit_targets_and_two_decorative_gaps() {
        use crate::ui::{
            fixture, pages,
            tokens::{layout, mrect},
        };
        let [x, y, width, height] = layout::POWER_CARD;
        let card = mrect(egui::Pos2::ZERO, x, y, width, height);
        let buttons = pages::sensor_header_buttons(card);
        assert!(
            buttons
                .iter()
                .all(|r| r.height() == layout::PAGE_ACTION_HEIGHT
                    && r.top() == buttons[0].top()
                    && card.contains_rect(*r))
        );
        assert_eq!(
            buttons[1].left() - buttons[0].right(),
            buttons[2].left() - buttons[1].right()
        );
        let gap = |i: usize| {
            egui::pos2(
                (buttons[i].right() + buttons[i + 1].left()) / 2.,
                buttons[i].center().y,
            )
        };
        let points = [
            buttons[0].center(),
            gap(0),
            buttons[1].center(),
            gap(1),
            buttons[2].center(),
        ];
        for lang in [Language::Ru, Language::En] {
            let mut vm = fixture::master_vm_in(lang);
            vm.sensors.has_data = true;
            for scale in [1., 1.25, 1.5] {
                for (point, expected) in points.into_iter().zip([1, 0, 2, 0, 3]) {
                    let ctx = egui::Context::default();
                    apply_theme(&ctx);
                    fonts::install(&ctx);
                    ctx.set_pixels_per_point(scale);
                    let mut actions = Vec::new();
                    for pressed in [None, Some(true), Some(false)] {
                        let mut input = egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(
                                egui::Pos2::ZERO,
                                egui::vec2(690., 900.),
                            )),
                            ..Default::default()
                        };
                        input.events.push(egui::Event::PointerMoved(point));
                        if let Some(pressed) = pressed {
                            input.events.push(egui::Event::PointerButton {
                                pos: point,
                                button: egui::PointerButton::Primary,
                                pressed,
                                modifiers: egui::Modifiers::NONE,
                            });
                        }
                        ctx.run_ui(input, |ui| {
                            pages::draw_sensors(ui, egui::Pos2::ZERO, &vm, &mut actions)
                        })
                        .textures_delta
                        .clear();
                    }
                    let action = match actions.as_slice() {
                        [] => 0,
                        [Action::ConnectAida] => 1,
                        [Action::RefreshSensors] => 2,
                        [Action::ShowSensorDetails] => 3,
                        _ => panic!("unexpected actions {actions:?} at scale {scale}"),
                    };
                    assert_eq!(action, expected, "{point:?} at scale {scale}");
                }
            }
        }
    }

    #[test]
    fn powerlab_button_matches_details_size_and_is_below_it() {
        let src = include_str!("ui/pages.rs");
        let [details, powerlab] = crate::ui::pages::sensor_detail_buttons(
            egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(539., 500.)),
        );
        assert_eq!(details.size(), powerlab.size());
        assert_eq!(details.left(), powerlab.left());
        assert_eq!(
            details.height(),
            crate::ui::tokens::layout::PAGE_ACTION_HEIGHT
        );
        assert_eq!(powerlab.top() - details.bottom(), 5.);
        assert!(src.contains("Action::OpenPowerLab"));
    }
}

#[cfg(test)]
mod powerlab_package_binding_test {
    use super::*;
    #[test]
    fn pending_powerlab_snapshot_keeps_current_package_and_evidence_request() {
        let mut app = WinStateDiagApp::default();
        app.begin_operation(false);
        app.powerlab.pending = true;
        app.start_sensor_read(true);
        assert!(app.sensors_rx.is_none());
        assert_eq!(app.sensor_reports.len(), 1);
        assert!(Arc::ptr_eq(&app.sensor_reports[0].package, &app.package));
    }
}

#[cfg(test)]
#[path = "app_repair_layout_tests.rs"]
mod repair_layout_tests;
#[cfg(test)]
#[path = "repair_offscreen.rs"]
mod repair_offscreen;

#[cfg(test)]
#[path = "ai_analysis_offscreen.rs"]
mod ai_analysis_offscreen;

#[cfg(feature = "development")]
#[path = "qa_native.rs"]
pub(crate) mod qa_native;
