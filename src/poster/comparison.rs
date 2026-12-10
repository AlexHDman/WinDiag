//! Local before/after comparison from two archived diagnostic snapshots.
use super::{Canvas, Facts, PosterDocument, safe, write_canvas};
use crate::report_facts::{Change, display_date};
use std::{path::Path, sync::atomic::AtomicBool};

const WIDTH: i32 = 850;
const GOLD: u32 = 0xbb994e;
const DARK: u32 = 0x192027;
const WHITE: u32 = 0xf6f7f8;
const INK: u32 = 0x15232e;

fn tr(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}

pub(crate) fn from_pair(
    previous: &Path,
    current: &Path,
    ru: bool,
) -> Result<PosterDocument, String> {
    let cancel = AtomicBool::new(false);
    let old = crate::ai_export::analysis_zip(previous, &cancel)?;
    let new = crate::ai_export::analysis_zip(current, &cancel)?;
    if old.sha256 == new.sha256 {
        return Err(tr(
            ru,
            "Выбраны одинаковые снимки. Нужны две разные даты.",
            "Choose snapshots from two different dates.",
        )
        .into());
    }
    let old = Facts::parse(&old.text);
    let mut new = Facts::parse(&new.text);
    if !matches!((crate::dump_manager::epoch_of_evidence(&old.date),crate::dump_manager::epoch_of_evidence(&new.date)),(Some(a),Some(b)) if a<b)
    {
        return Err(tr(
            ru,
            "Не подтверждён порядок снимков. Выберите более ранний отчёт первым.",
            "Snapshot order is unverified. Select the earlier report as the first one.",
        )
        .into());
    }
    new.compare(&old)?;
    write_comparison(&old, &new, current, ru)
}

fn metric(row: &Change) -> String {
    format!("{} · {}", safe(&row.device), safe(&row.metric))
}

fn value(n: f64, unit: &str, ru: bool) -> String {
    let value = if n.fract() == 0. {
        format!("{n:.0}")
    } else {
        format!("{n:.3}").trim_end_matches('0').to_owned()
    };
    format!(
        "{} {}",
        if ru { value.replace('.', ",") } else { value },
        unit
    )
}

fn comparison_canvas(
    old: &Facts,
    new: &Facts,
    rows: &[Change],
    details: &[String],
    ru: bool,
    dark: bool,
    part: usize,
    total: usize,
) -> Result<Canvas, String> {
    let fg = if dark { WHITE } else { INK };
    let height = if dark {
        388 + rows.len() as i32 * 54 + details.len() as i32 * 25
    } else {
        1202
    };
    let mut c = Canvas::new(WIDTH, height, 2, if dark { DARK } else { 0xffffff })?;
    c.panel(
        [18, 18, WIDTH - 36, height - 36],
        GOLD,
        if dark { DARK } else { 0xffffff },
    );
    c.stroke(&[[22, 48], [49, 48], [66, 31], [160, 31]], 1, GOLD);
    c.stroke(
        &[
            [WIDTH - 22, 48],
            [WIDTH - 49, 48],
            [WIDTH - 66, 31],
            [WIDTH - 160, 31],
        ],
        1,
        GOLD,
    );
    c.logo(49, 53, 133);
    c.text(
        tr(ru, "EXPC · До / После", "EXPC · Before / After"),
        [205, 54, 580, 44],
        33,
        fg,
        true,
    );
    c.text(
        &format!(
            "{}  ·  {} → {}",
            safe(&new.computer),
            display_date(&old.date),
            display_date(&new.date)
        ),
        [49, 124, 752, 33],
        21,
        fg,
        true,
    );
    let identity = safe(
        &[new.cpu.as_str(), new.ram.as_str(), new.board.as_str()]
            .into_iter()
            .filter(|v| !v.is_empty())
            .collect::<Vec<_>>()
            .join(" · "),
    );
    let identity = c.lines(&identity, 752, 17, false);
    c.draw_lines(
        &identity.into_iter().take(2).collect::<Vec<_>>(),
        [49, 164, 752],
        17,
        fg,
        false,
    );
    c.fill(49, 224, 752, 1, GOLD);
    for (x, w, label) in [
        (49, 391, tr(ru, "Показатель", "Metric")),
        (461, 151, tr(ru, "До", "Before")),
        (632, 167, tr(ru, "После", "After")),
    ] {
        c.text(label, [x, 234, w, 25], 19, fg, true);
    }
    let mut y = 264;
    for row in rows {
        c.fill(49, y, 752, 1, GOLD);
        let label = c
            .lines(&metric(row), 391, 17, true)
            .into_iter()
            .take(2)
            .collect::<Vec<_>>();
        c.draw_lines(&label, [49, y + 5, 391], 17, fg, true);
        c.text(
            &value(row.before, &row.unit, ru),
            [461, y + 8, 151, 32],
            17,
            fg,
            false,
        );
        c.text(
            &value(row.after, &row.unit, ru),
            [632, y + 8, 165, 32],
            17,
            fg,
            false,
        );
        y += 54;
    }
    c.fill(49, y, 752, 1, GOLD);
    y += 20;
    for line in details {
        c.text(line, [49, y, 752, 23], 16, fg, false);
        y += 25;
    }
    c.text(
        &format!("EXPC WinDiag  ·  {part}/{total}"),
        [49, height - 48, 752, 23],
        15,
        fg,
        true,
    );
    Ok(c)
}

fn write_comparison(
    old: &Facts,
    new: &Facts,
    target: &Path,
    ru: bool,
) -> Result<PosterDocument, String> {
    let dir = target.parent().ok_or("Report directory unavailable")?;
    let stem = target
        .file_stem()
        .ok_or("Report name unavailable")?
        .to_string_lossy();
    // Match exact identity, source metric and unit in report_facts::compare.
    // A decreased cumulative counter may be a reset. Use neutral colors for every row.
    let outcome = format!(
        "{} {} / {}",
        tr(ru, "Сопоставлено показателей", "Matched metrics"),
        new.changes.len(),
        new.counters.len()
    );
    let mut details = vec![
        outcome,
        tr(
            ru,
            "Изменения относятся к двум сохранённым замерам.",
            "Changes describe the two saved observations.",
        )
        .into(),
    ];
    if new.repairs.is_empty() {
        details.push(
            tr(
                ru,
                "В выбранном отчёте нет подтверждённых работ.",
                "The selected report contains no verified repair work.",
            )
            .into(),
        );
    } else {
        details.push(
            tr(
                ru,
                "Выполненные работы и проверка",
                "Completed work and verification",
            )
            .into(),
        );
        details.extend(new.repairs.iter().map(|work| safe(work)));
    }
    let page_rows = 12;
    let mut pages = Vec::new();
    // A repair journal can be longer than the table. Preserve it on further print pages.
    let mut ruler = Canvas::new(8, 8, 1, 0xffffff)?;
    let details: Vec<_> = details
        .iter()
        .flat_map(|line| ruler.lines(line, 752, 16, false))
        .collect();
    if new.changes.len().div_ceil(12) + details.len().div_ceil(22) > 16 {
        return Err(tr(
            ru,
            "Слишком много строк для графического отчёта. Используйте исходный отчёт.",
            "This comparison is too large for a graphical report. Use the source report.",
        )
        .into());
    }
    let mut dark_details = details.iter().take(8).cloned().collect::<Vec<_>>();
    if new.changes.len() > 24 || details.len() > 8 {
        dark_details.push(
            tr(
                ru,
                "Все строки доступны в светлой версии.",
                "See the light version for all rows.",
            )
            .into(),
        );
    }
    let dark_rows = &new.changes[..new.changes.len().min(24)];
    let table_pages = new.changes.len().div_ceil(page_rows);
    let detail_pages = details.len().div_ceil(22);
    let total = table_pages + detail_pages;
    let dark = comparison_canvas(old, new, dark_rows, &dark_details, ru, true, 1, 1)?;
    let dark = write_canvas(dark, dir, &format!("{stem}.Before-After.Dark"))?;
    for (i, rows) in new.changes.chunks(page_rows).enumerate() {
        let canvas = comparison_canvas(old, new, rows, &[], ru, false, i + 1, total)?;
        pages.push(write_canvas(
            canvas,
            dir,
            &format!("{stem}.Before-After.Light-{}", i + 1),
        )?);
    }
    for (i, text) in details.chunks(22).enumerate() {
        let part = table_pages + i + 1;
        let canvas = comparison_canvas(old, new, &[], text, ru, false, part, total)?;
        pages.push(write_canvas(
            canvas,
            dir,
            &format!("{stem}.Before-After.Light-{part}"),
        )?);
    }
    Ok(PosterDocument { dark, light: pages })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report_package::{EvidenceFile, build_zip};

    fn fixture(archive: &Path, when: &str, board: &str, counter: u64) -> Vec<u8> {
        let files=[
            ("manifest.json",serde_json::json!({
                "producer":"WinDiag","producer_version":"1.40","computer_name":"FIXTURE-PC","created_at":when})),
            ("State_Summary.json",serde_json::json!({"system":"OK"})),
            ("Passport.json",serde_json::json!({
                "System":{"Hostname":"FIXTURE-PC"},"Cpu":{"Models":["Test CPU"]},
                "Motherboard":{"Manufacturer":"Synthetic","Product":"QA","Serial":board},"Ram":{"Total":"32 GB"}})),
            ("NVMe_Health.json",serde_json::json!({
                "model":"Fixture NVMe","physical_identity":"PHYS#Fixture NVMe#Synthetic-S", "captured_at":when,
                "error_information_log":{"lifetime_entries_counter":counter}})),
        ].map(|(name,data)|EvidenceFile::new(name,serde_json::to_vec(&data).unwrap()));
        let zip = build_zip(&files, crate::ui::sysinfo::local_time()).unwrap();
        std::fs::write(archive, &zip).unwrap();
        zip
    }

    #[test]
    fn from_two_win_diag_archives_exports_offline_and_keeps_inputs() {
        let path = std::env::var_os("WSD_COMPARISON_FIXTURE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("target")
                    .join(format!("poster-comparison-{}", std::process::id()))
            });
        std::fs::create_dir_all(&path).unwrap();
        let old = path.join("До — синтетический.zip");
        let new = path.join("После — синтетический.zip");
        let wrong = path.join("Другой компьютер — синтетический.zip");
        let before = fixture(&old, "2026-12-05T16:30:00+03:00", "SYNTH-A", 10);
        let after = fixture(&new, "2026-12-06T16:30:00+03:00", "SYNTH-A", 14);
        fixture(&wrong, "2026-12-05T16:30:00+03:00", "SYNTH-B", 8);
        let image = from_pair(&old, &new, true).unwrap();
        assert_eq!(image.light.len(), 2);
        assert_eq!(
            &std::fs::read(image.dark.path).unwrap()[..8],
            b"\x89PNG\r\n\x1a\n"
        );
        assert_eq!(std::fs::read(&old).unwrap(), before);
        assert_eq!(std::fs::read(&new).unwrap(), after);
        assert!(from_pair(&new, &old, true).is_err());
        assert!(from_pair(&wrong, &new, true).is_err());
    }
}
