use super::dark::{Content, Icon, Tone, tr};
use super::{Canvas, line_height};

const W: i32 = 1055;
const H: i32 = 1491;
const CYAN: u32 = 0x6bf6e9;
const WHITE: u32 = 0xf2f7f7;
const MUTED: u32 = 0xafd0d4;
const GOLD: u32 = 0xf2ce7e;
const BORDER: u32 = 0x356e75;

fn color(tone: Tone) -> u32 {
    match tone {
        Tone::Good => 0x98dd7a,
        Tone::Warn => 0xffbe61,
        Tone::Critical => 0xff8a83,
        Tone::Neutral => 0xa9c9d9,
    }
}

fn mix(from: u32, to: u32, step: i32, scale: i32) -> u32 {
    [0, 8, 16].into_iter().fold(0, |out, shift| {
        let a = ((from >> shift) & 255) as i32;
        let b = ((to >> shift) & 255) as i32;
        out | (((a * (scale - step) + b * step) / scale) as u32) << shift
    })
}

fn clipped(c: &mut Canvas, [x, y, w, h]: [i32; 4], border: u32, top: u32, bottom: u32, cut: i32) {
    for row in 0..h {
        let inset = (cut - row).max(cut - (h - 1 - row)).max(0);
        let edge = row == 0 || row == h - 1;
        c.fill(x + inset, y + row, w - 2 * inset, 1, border);
        if !edge {
            c.fill(
                x + inset + 1,
                y + row,
                w - 2 * inset - 2,
                1,
                mix(top, bottom, row, h),
            );
        }
    }
}

fn outline(c: &mut Canvas, bounds: [i32; 4], edge: u32) {
    clipped(c, bounds, edge, 0x0a1d27, 0x07151c, 15);
}

fn lines(c: &mut Canvas, text: &str, w: i32, size: i32, bold: bool, count: usize) -> Vec<String> {
    let mut rows = c.lines(text, w, size, bold);
    if rows.len() > count {
        rows.truncate(count);
        if let Some(row) = rows.last_mut() {
            while !row.is_empty() && c.lines(&format!("{row}…"), w, size, bold).len() > 1 {
                row.pop();
            }
            row.push('…');
        }
    }
    rows
}

fn render_text(
    c: &mut Canvas,
    text: &str,
    [x, y, w]: [i32; 3],
    style: (i32, u32, bool),
    count: usize,
) -> i32 {
    let (size, color, bold) = style;
    let rows = lines(c, text, w, size, bold, count);
    c.draw_lines(&rows, [x, y, w], size, color, bold)
}

fn icon(c: &mut Canvas, kind: Icon, x: i32, y: i32, size: i32, tone: u32) {
    let mut p = |points: &[[i32; 2]]| {
        let pts = points
            .iter()
            .map(|[px, py]| [x + px * size / 32, y + py * size / 32])
            .collect::<Vec<_>>();
        c.stroke(&pts, if size >= 34 { 3 } else { 2 }, tone);
    };
    match kind {
        Icon::Pulse => {
            p(&[
                [5, 2],
                [27, 2],
                [30, 5],
                [30, 27],
                [27, 30],
                [5, 30],
                [2, 27],
                [2, 5],
                [5, 2],
            ]);
            p(&[
                [5, 16],
                [10, 16],
                [13, 9],
                [17, 23],
                [20, 13],
                [23, 16],
                [27, 16],
            ]);
        }
        Icon::Disk => {
            p(&[
                [5, 4],
                [27, 4],
                [30, 8],
                [30, 24],
                [27, 28],
                [5, 28],
                [2, 24],
                [2, 8],
                [5, 4],
            ]);
            p(&[[5, 11], [27, 11]]);
            p(&[[5, 18], [27, 18]]);
            p(&[[22, 24], [26, 24]]);
        }
        Icon::Shield => {
            p(&[
                [16, 2],
                [29, 7],
                [28, 16],
                [24, 23],
                [16, 30],
                [8, 23],
                [4, 16],
                [3, 7],
                [16, 2],
            ]);
            p(&[[10, 16], [14, 20], [22, 12]]);
        }
        Icon::Event => {
            p(&[[16, 3], [30, 27], [29, 29], [3, 29], [2, 27], [16, 3]]);
            p(&[[16, 10], [16, 21]]);
            p(&[[15, 24], [17, 24]]);
        }
        Icon::Copies => {
            p(&[[5, 10], [23, 10], [27, 14], [27, 28], [5, 28], [5, 10]]);
            p(&[[10, 6], [26, 6], [31, 11], [31, 24]]);
            p(&[[9, 18], [22, 18]]);
            p(&[[9, 22], [19, 22]]);
        }
        Icon::Counter => {
            p(&[[4, 4], [4, 28], [28, 28]]);
            p(&[[8, 24], [13, 18], [19, 20], [28, 9]]);
            p(&[[22, 9], [28, 9], [28, 15]]);
        }
        Icon::Hardware => {
            p(&[[7, 7], [25, 7], [25, 25], [7, 25], [7, 7]]);
            p(&[[11, 11], [21, 11], [21, 21], [11, 21], [11, 11]]);
            for i in [10, 16, 22] {
                p(&[[i, 2], [i, 6]]);
                p(&[[i, 26], [i, 30]]);
                p(&[[2, i], [6, i]]);
                p(&[[26, i], [30, i]]);
            }
        }
        Icon::Tool => {
            p(&[
                [28, 4],
                [22, 9],
                [24, 13],
                [29, 11],
                [27, 17],
                [21, 19],
                [17, 18],
                [8, 29],
                [3, 29],
                [2, 25],
                [13, 14],
                [12, 9],
                [16, 4],
                [23, 3],
                [19, 8],
            ]);
        }
        Icon::Result => {
            p(&[[10, 6], [5, 6], [5, 29], [27, 29], [27, 6], [22, 6]]);
            p(&[[11, 9], [11, 3], [21, 3], [21, 9], [11, 9]]);
            p(&[[9, 15], [12, 18], [18, 12]]);
            p(&[[9, 23], [12, 25], [18, 20]]);
            p(&[[21, 17], [24, 17]]);
            p(&[[21, 24], [24, 24]]);
        }
    }
}

fn shield_fill(c: &mut Canvas, points: &[[i32; 2]], top: u32, bottom: u32) {
    let (Some(first), Some(last)) = (
        points.iter().map(|p| p[1]).min(),
        points.iter().map(|p| p[1]).max(),
    ) else {
        return;
    };
    for y in first..last {
        let xs = points.windows(2).filter_map(|edge| {
            let [[x1, y1], [x2, y2]] = <[[i32; 2]; 2]>::try_from(edge).ok()?;
            ((y1..y2).contains(&y) || (y2..y1).contains(&y))
                .then(|| x1 + (x2 - x1) * (y - y1) / (y2 - y1))
        });
        let Some(x) = xs.clone().min() else {
            continue;
        };
        let end = xs.max().unwrap_or(x);
        c.fill(
            x,
            y,
            end - x + 1,
            1,
            mix(top, bottom, y - first, last - first),
        );
    }
}

fn rings(c: &mut Canvas, center: [i32; 2], tone: u32) {
    for i in 0..5 {
        let r = 49. + 15. * f64::from(i);
        let points = (0..=64)
            .map(|step| {
                let a = f64::from(step) * std::f64::consts::TAU / 64.;
                [
                    center[0] + (a.cos() * r) as i32,
                    center[1] + (a.sin() * r * 0.22) as i32,
                ]
            })
            .collect::<Vec<_>>();
        c.stroke(&points, 1, mix(0x071820, tone, 7 - i, 13));
    }
}

fn hero(c: &mut Canvas, r: &Content) {
    let edge = if r.tone == Tone::Warn {
        0x667762
    } else {
        BORDER
    };
    clipped(c, [42, 166, 971, 212], edge, 0x10252c, 0x06131a, 16);
    let tint = color(r.tone);
    rings(c, [213, 341], tint);
    let contour = [
        [213, 188],
        [275, 217],
        [273, 258],
        [261, 291],
        [242, 311],
        [213, 328],
        [184, 311],
        [165, 291],
        [153, 258],
        [151, 217],
        [213, 188],
    ];
    let interior = [
        [213, 200],
        [264, 224],
        [262, 257],
        [252, 287],
        [235, 303],
        [213, 316],
        [190, 303],
        [174, 287],
        [164, 257],
        [162, 224],
        [213, 200],
    ];
    c.stroke(&contour, 10, mix(0x10242d, tint, 2, 8));
    shield_fill(
        c,
        &contour,
        mix(0x131f25, tint, 3, 8),
        mix(0x050b10, tint, 1, 8),
    );
    shield_fill(c, &interior, mix(0x0a1820, tint, 2, 8), 0x071118);
    shield_fill(
        c,
        &[
            [213, 200],
            [264, 224],
            [262, 257],
            [252, 287],
            [235, 303],
            [213, 316],
            [213, 200],
        ],
        mix(0x0b171e, tint, 3, 8),
        0x061117,
    );
    c.stroke(&contour, 3, tint);
    c.stroke(&interior, 2, mix(0x101c27, tint, 4, 8));
    let mark = mix(tint, 0xffffff, 3, 8);
    match r.tone {
        Tone::Good => c.stroke(&[[185, 253], [205, 273], [239, 232]], 11, mark),
        Tone::Warn => {
            c.fill(208, 226, 10, 44, mark);
            c.fill(208, 279, 10, 10, mark);
        }
        Tone::Critical => {
            c.stroke(&[[193, 234], [233, 274]], 9, mark);
            c.stroke(&[[233, 234], [193, 274]], 9, mark);
        }
        Tone::Neutral => c.stroke(&[[191, 255], [235, 255]], 9, mark),
    }
    let ru = r.ru;
    render_text(
        c,
        tr(ru, "Общее состояние", "Overall state"),
        [376, 203, 617],
        (31, WHITE, true),
        1,
    );
    let h = render_text(c, r.status, [376, 247, 617], (42, tint, true), 2);
    render_text(
        c,
        &r.basis,
        [378, 260 + h, 610],
        (22, WHITE, false),
        if h > 80 { 1 } else { 2 },
    );
}

fn board_edges(c: &mut Canvas) {
    c.panel_edges([11, 11, W - 23, H - 23], 0x397780);
    for path in [
        &[[12, 135], [28, 135], [47, 117], [92, 117], [102, 107]][..],
        &[[12, 141], [39, 141], [49, 132], [66, 132]],
        &[[1042, 98], [1018, 98], [1003, 114], [967, 114], [958, 124]],
        &[[1042, 114], [1019, 114], [1006, 130], [980, 130]],
        &[[13, 1451], [34, 1451], [50, 1437], [100, 1437], [113, 1424]],
        &[[1042, 1455], [1015, 1455], [1000, 1439], [962, 1439]],
    ] {
        c.stroke(path, 1, 0x60502d);
        if let Some([x, y]) = path.last() {
            c.fill(x - 2, y - 2, 5, 5, 0x876739);
        }
    }
    c.stroke(&[[27, 22], [134, 22], [148, 29], [362, 29]], 1, 0x6b5229);
    c.stroke(
        &[[1029, 1470], [919, 1470], [906, 1463], [776, 1463]],
        1,
        0x2c6c6e,
    );
}

fn checks_panel(c: &mut Canvas, r: &Content) {
    outline(c, [42, 394, 971, 250], BORDER);
    icon(c, Icon::Pulse, 68, 409, 32, CYAN);
    render_text(
        c,
        tr(r.ru, "КЛЮЧЕВЫЕ ПОКАЗАТЕЛИ", "KEY RESULTS"),
        [115, 407, 862],
        (28, WHITE, true),
        1,
    );
    for (i, tile) in r.tiles.iter().take(6).enumerate() {
        let x = 65 + (i % 3) as i32 * 310;
        let y = 445 + (i / 3) as i32 * 83;
        let tone = color(tile.tone);
        clipped(c, [x, y, 300, 77], 0x396165, 0x102730, 0x0a1a22, 10);
        icon(c, tile.icon, x + 14, y + 17, 40, tone);
        let head = lines(c, &tile.title, 233, 20, true, 2);
        let value = lines(c, &tile.value, 232, 20, true, 3 - head.len());
        let start = y + if head.len() + value.len() > 2 { 3 } else { 11 };
        for (n, (line, ink)) in head
            .iter()
            .map(|line| (line, WHITE))
            .chain(value.iter().map(|line| (line, tone)))
            .enumerate()
        {
            c.text(
                line,
                [x + 63, start + n as i32 * 22, 233, 25],
                20,
                ink,
                true,
            );
        }
    }
    render_text(c, &r.check_line, [67, 613, 920], (20, MUTED, false), 1);
}

fn heading(c: &mut Canvas, kind: Icon, title: &str, x: i32, y: i32, width: i32, tone: u32) {
    icon(c, kind, x + 23, y + 18, 37, tone);
    render_text(
        c,
        title,
        [x + 80, y + 16, width - 101],
        (26, WHITE, true),
        1,
    );
}

fn drives_panel(c: &mut Canvas, r: &Content) -> i32 {
    let ru = r.ru;
    let count = r.drives.len().min(4);
    let trends = r.trend_lines.len().min(if count > 3 { 2 } else { 3 });
    let h = (114
        + count as i32 * 35
        + if trends > 0 {
            57 + trends as i32 * 28
        } else {
            0
        })
    .min(354);
    let y = 660;
    outline(c, [42, y, 454, h], BORDER);
    heading(
        c,
        Icon::Disk,
        tr(ru, "НАКОПИТЕЛИ", "DRIVES"),
        42,
        y,
        454,
        CYAN,
    );
    let mut line = y + 62;
    for drive in r.drives.iter().take(count) {
        let icon_kind = if drive.medium == "SSD" {
            Icon::Hardware
        } else {
            Icon::Disk
        };
        icon(c, icon_kind, 65, line + 1, 25, color(drive.tone));
        let name = if drive.count > 1 {
            format!("{} × {}", drive.label, drive.count)
        } else {
            drive.label.clone()
        };
        let name = if drive.medium.is_empty() {
            name
        } else {
            format!("{} · {name}", drive.medium)
        };
        render_text(c, &name, [105, line, 360], (21, WHITE, false), 1);
        line += 34;
    }
    if count == 0 {
        render_text(
            c,
            tr(
                ru,
                "Паспорт накопителей недоступен.",
                "Drive inventory unavailable.",
            ),
            [67, line, 405],
            (21, MUTED, false),
            1,
        );
        line += 32;
    } else if r.drives.len() > count {
        render_text(
            c,
            &format!(
                "{} {}",
                tr(
                    ru,
                    "Дополнительные модели в отчёте",
                    "Additional models in report"
                ),
                r.drives.len() - count
            ),
            [68, line, 405],
            (18, MUTED, false),
            1,
        );
        line += 25;
    }
    if trends > 0 && line + 78 < y + h {
        c.fill(65, line + 4, 408, 1, 0x34555d);
        line += 12;
        let title = if r.trend_period.is_empty() {
            tr(ru, "Журнал ошибок NVMe", "NVMe error log").to_owned()
        } else {
            format!(
                "{} · {}",
                tr(ru, "Журнал ошибок", "Error log"),
                r.trend_period
            )
        };
        render_text(c, &title, [66, line, 409], (20, CYAN, true), 1);
        line += 30;
        for trend in r.trend_lines.iter().take(trends) {
            if line + 28 > y + h - 8 {
                break;
            }
            render_text(c, trend, [66, line, 409], (20, WHITE, false), 1);
            line += 28;
        }
        if r.trend_stable && line + 28 < y + h - 9 {
            render_text(
                c,
                tr(ru, "Счётчики не выросли", "Counters unchanged"),
                [66, line, 409],
                (19, 0x98dd7a, true),
                1,
            );
        }
    }
    y + h
}

fn notices_panel(c: &mut Canvas, r: &Content) -> (i32, usize) {
    let ru = r.ru;
    let y = 660;
    let mut rows = Vec::new();
    let mut body = 0;
    for notice in r.notices.iter().take(3) {
        let title = if notice.date.is_empty() {
            notice.title.clone()
        } else {
            format!("{} · {}", notice.date, notice.title)
        };
        let head = lines(c, &title, 442, 21, true, 2);
        let explain = lines(c, &notice.explanation, 442, 21, false, 2);
        let h = (head.len() + explain.len()) as i32 * line_height(21) + 15;
        if body + h > 269 {
            break;
        }
        rows.push((head, explain, color(notice.tone)));
        body += h;
    }
    let h = if rows.is_empty() {
        124
    } else {
        (body + 80).min(354)
    };
    let attention = matches!(r.tone, Tone::Warn | Tone::Critical);
    clipped(
        c,
        [514, y, 499, h],
        if attention { 0x9f693b } else { BORDER },
        if attention { 0x271f17 } else { 0x0a1d27 },
        0x0b1317,
        15,
    );
    heading(
        c,
        if attention { Icon::Event } else { Icon::Pulse },
        if attention {
            tr(ru, "ТРЕБУЕТ ВНИМАНИЯ", "NEEDS ATTENTION")
        } else {
            tr(ru, "ЗАМЕЧАНИЯ", "FINDINGS")
        },
        514,
        y,
        499,
        if attention { color(r.tone) } else { CYAN },
    );
    let mut line = y + 64;
    if rows.is_empty() {
        let message = if attention {
            tr(
                ru,
                "См. замечания в полном отчёте.",
                "See findings in the full report.",
            )
        } else {
            tr(
                ru,
                "В сводке нет подтверждённых замечаний.",
                "No confirmed findings in the summary.",
            )
        };
        render_text(c, message, [538, line, 452], (22, MUTED, false), 2);
    }
    for (head, detail, tone) in &rows {
        c.fill(538, line + 11, 6, 6, *tone);
        line += c.draw_lines(head, [553, line, 442], 21, WHITE, true);
        line += c.draw_lines(detail, [553, line, 442], 21, MUTED, false) + 15;
    }
    (y + h, r.notices.len() - rows.len())
}

fn compact_body(
    c: &mut Canvas,
    items: &[String],
    width: i32,
    max_rows: usize,
    pt: i32,
) -> Vec<String> {
    let mut all = Vec::new();
    for item in items {
        if all.len() == max_rows {
            break;
        }
        all.extend(lines(
            c,
            item,
            width,
            pt,
            false,
            (max_rows - all.len()).min(2),
        ));
    }
    all
}

fn lower(c: &mut Canvas, r: &Content, top: i32) {
    let room = 1244 - top;
    let max_rows = ((room - 72) / 29).clamp(2, 5) as usize;
    let ru = r.ru;
    let config = if r.work.is_empty() {
        &r.configuration
    } else {
        &r.work
    };
    let details = compact_body(c, config, 417, max_rows, 21);
    let advice = r
        .actions
        .iter()
        .map(|s| format!("• {s}"))
        .collect::<Vec<_>>();
    let steps = compact_body(c, &advice, 449, max_rows, 21);
    if !details.is_empty() {
        outline(
            c,
            [42, top, 454, (details.len() as i32 * 30 + 82).min(room)],
            BORDER,
        );
        heading(
            c,
            Icon::Hardware,
            if r.work.is_empty() {
                tr(ru, "КОНФИГУРАЦИЯ", "CONFIGURATION")
            } else {
                tr(ru, "ВЫПОЛНЕННЫЕ РАБОТЫ", "VERIFIED WORK")
            },
            42,
            top,
            454,
            CYAN,
        );
        c.draw_lines(&details, [65, top + 62, 416], 21, WHITE, false);
    }
    if !steps.is_empty() {
        outline(
            c,
            [514, top, 499, (steps.len() as i32 * 30 + 82).min(room)],
            BORDER,
        );
        heading(
            c,
            Icon::Tool,
            tr(ru, "РЕКОМЕНДАЦИИ", "NEXT STEPS"),
            514,
            top,
            499,
            CYAN,
        );
        c.draw_lines(&steps, [539, top + 62, 449], 21, WHITE, false);
    }
}

pub(super) fn render(r: &Content) -> Result<Canvas, String> {
    let mut c = Canvas::new(W, H, 1, 0x040d13)?;
    for y in 0..H {
        c.fill(0, y, W, 1, mix(0x07161e, 0x03090e, y, H));
    }
    board_edges(&mut c);
    c.logo(40, 32, 275);
    c.fill(343, 33, 1, 109, 0x8a6438);
    let title = tr(r.ru, "ОТЧЁТ ДИАГНОСТИКИ", "DIAGNOSTIC REPORT");
    render_text(&mut c, title, [375, 35, 626], (44, WHITE, true), 1);
    render_text(&mut c, &r.identity, [377, 95, 612], (29, CYAN, true), 1);
    render_text(&mut c, &r.date, [379, 131, 608], (20, MUTED, false), 1);
    hero(&mut c, r);
    checks_panel(&mut c, r);
    let left = drives_panel(&mut c, r);
    let (right, hidden) = notices_panel(&mut c, r);
    lower(&mut c, r, left.max(right) + 16);
    clipped(
        &mut c,
        [42, 1258, 971, 145],
        mix(BORDER, color(r.tone), 4, 8),
        0x10271f,
        0x071719,
        15,
    );
    icon(&mut c, Icon::Result, 68, 1291, 66, color(r.tone));
    render_text(
        &mut c,
        tr(r.ru, "ИТОГ", "CONCLUSION"),
        [160, 1273, 826],
        (28, WHITE, true),
        1,
    );
    render_text(
        &mut c,
        &r.conclusion,
        [160, 1317, 826],
        (23, color(r.tone), true),
        2,
    );
    c.stroke(
        &[
            [42, 1420],
            [404, 1420],
            [419, 1427],
            [630, 1427],
            [648, 1420],
            [1013, 1420],
        ],
        1,
        0x785b2e,
    );
    let mut footer = format!("EXPC · {}", r.date);
    if !r.version.is_empty() {
        footer.push_str(&format!(
            " · {} {}",
            tr(r.ru, "Версия диагностики", "Diagnostic version"),
            r.version
        ));
    }
    let footer_width = if hidden > 0 { 535 } else { 968 };
    render_text(
        &mut c,
        &footer,
        [43, 1441, footer_width],
        (19, GOLD, false),
        1,
    );
    if hidden > 0 {
        let omitted = format!(
            "{} {hidden}",
            tr(
                r.ru,
                "Доп. замечаний в полном отчёте:",
                "Additional findings in full report:"
            )
        );
        render_text(&mut c, &omitted, [614, 1441, 400], (17, MUTED, false), 1);
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report_facts::Facts;
    use powerlab_core::json::Json;
    #[test]
    fn dark_raster_is_a_fixed_leaf_with_long_names_and_several_serious_findings() {
        let title = "Очень длинное название проверяемого диска ".repeat(20);
        let field=Json::parse(r#"{"Checks":[{"Check":"Storage","Status":"CRITICAL"},{"Check":"WHEA","Status":"ATTENTION"},{"Check":"SFC","Status":"ATTENTION"},{"Check":"DISM","Status":"ERROR"}]}"#).unwrap();
        let report = Content::from(
            &Facts {
                computer: title.clone(),
                cpu: title.clone(),
                board: title,
                ..Default::default()
            },
            "",
            &[("EXPC_fixture.json".into(), field)],
            true,
        );
        assert_eq!(report.tone, Tone::Critical);
        assert_eq!(report.notices.len(), 4);
        assert!(report.trend_lines.is_empty());
        let mut c = render(&report).unwrap();
        assert_eq!([c.w, c.h], [1055, 1491]);
        let (bottom, omitted) = notices_panel(&mut c, &report);
        assert!(bottom <= 1014);
        assert!((1..=2).contains(&omitted));
        let report = Content::from(&Facts::default(), "", &[], true);
        assert_eq!(report.tone, Tone::Neutral);
        let c = render(&report).unwrap();
        assert_eq!([c.w, c.h], [1055, 1491]);
    }
}
