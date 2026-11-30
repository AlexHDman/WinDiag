//! Short client-facing facts. Technical evidence stays in the selected archive.
use super::safe;
use crate::report_facts::Facts;
use powerlab_core::json::Json;
use regex::Regex;
use std::{collections::BTreeSet, sync::OnceLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tone {
    Good,
    Warn,
    Critical,
    Neutral,
}

#[derive(Clone, Copy)]
pub(super) enum Icon {
    Pulse,
    Disk,
    Shield,
    Event,
    Copies,
    Counter,
    Hardware,
    Tool,
    Result,
}

pub(super) struct Tile {
    pub icon: Icon,
    pub title: String,
    pub value: String,
    pub tone: Tone,
}

#[derive(Clone)]
pub(super) struct Drive {
    pub label: String,
    pub medium: String,
    pub count: usize,
    pub tone: Tone,
}

struct IoEvent {
    disk: Option<u32>,
    count: u64,
    day: String,
}

pub(super) struct Notice {
    pub date: String,
    pub title: String,
    pub explanation: String,
    pub action: String,
    pub tone: Tone,
}

pub(super) struct Content {
    pub ru: bool,
    pub identity: String,
    pub date: String,
    pub version: String,
    pub tone: Tone,
    pub status: &'static str,
    pub basis: String,
    pub tiles: Vec<Tile>,
    pub check_line: String,
    pub drives: Vec<Drive>,
    pub trend_lines: Vec<String>,
    pub trend_period: String,
    pub trend_stable: bool,
    pub notices: Vec<Notice>,
    pub configuration: Vec<String>,
    pub work: Vec<String>,
    pub actions: Vec<String>,
    pub conclusion: String,
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).unwrap_or_default()
}
fn number(value: &Json, key: &str) -> Option<u64> {
    let value = value.get(key)?;
    value
        .as_int()
        .and_then(|v| u64::try_from(v).ok())
        .or_else(|| value.as_str()?.parse().ok())
}
fn list<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value
        .get(key)
        .and_then(Json::as_array)
        .map_or(&[], |items| items)
}
pub(super) fn tr(ru: bool, ru_text: &'static str, en_text: &'static str) -> &'static str {
    if ru { ru_text } else { en_text }
}

fn short(input: &str, max: usize) -> String {
    let text = safe(input).split_whitespace().collect::<Vec<_>>().join(" ");
    let mut it = text.chars();
    let mut out = it
        .by_ref()
        .take(max)
        .collect::<String>()
        .trim_end()
        .to_owned();
    if it.next().is_some() {
        out.push('…');
    }
    out
}

fn iso_day(input: &str) -> Option<String> {
    let b = input.as_bytes();
    if b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && b.get(..10)?
            .iter()
            .enumerate()
            .all(|(i, v)| i == 4 || i == 7 || v.is_ascii_digit())
    {
        return Some(input.get(..10)?.to_owned());
    }
    let date = input.get(..10)?;
    if date.as_bytes()[2] == b'.'
        && date.as_bytes()[5] == b'.'
        && date
            .as_bytes()
            .iter()
            .enumerate()
            .all(|(i, v)| i == 2 || i == 5 || v.is_ascii_digit())
    {
        return Some(format!("{}-{}-{}", &date[6..10], &date[3..5], &date[..2]));
    }
    None
}

fn date_text(input: &str, ru: bool) -> String {
    let Some(date) = iso_day(input) else {
        return String::new();
    };
    let Ok(day) = date[8..10].parse::<u8>() else {
        return String::new();
    };
    let Ok(month) = date[5..7].parse::<usize>() else {
        return String::new();
    };
    let months = if ru {
        [
            "января",
            "февраля",
            "марта",
            "апреля",
            "мая",
            "июня",
            "июля",
            "августа",
            "сентября",
            "октября",
            "ноября",
            "декабря",
        ]
    } else {
        [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ]
    };
    months
        .get(month.wrapping_sub(1))
        .filter(|_| (1..=31).contains(&day))
        .map(|month| format!("{day} {month}"))
        .unwrap_or_default()
}

fn short_date(input: &str, with_year: bool) -> String {
    iso_day(input)
        .map(|date| {
            let mut s = format!("{}.{}", &date[8..10], &date[5..7]);
            if with_year {
                s.push_str(&format!(".{}", &date[..4]));
            }
            s
        })
        .unwrap_or_default()
}

fn checks<'a>(docs: &'a [(String, Json)], name: &str) -> Option<&'a Json> {
    docs.iter()
        .filter(|(source, _)| {
            source.starts_with("EXPC_") && !source.starts_with("EXPC_User_Report")
        })
        .flat_map(|(_, doc)| list(doc, "Checks"))
        .find(|check| text(check, "Check") == name)
}
fn status(check: Option<&Json>) -> &str {
    check.map(|v| text(v, "Status")).unwrap_or_default()
}
fn not_run(code: &str) -> bool {
    matches!(code, "SKIPPED" | "NOT TESTED" | "NOT_RUN")
}

fn issue_status(code: &str) -> Option<Tone> {
    if code.starts_with("CRITICAL") {
        Some(Tone::Critical)
    } else if code.starts_with("ATTENTION")
        || matches!(code, "WARNING" | "ERROR" | "FAILED" | "CHECK_SENSOR")
    {
        Some(Tone::Warn)
    } else {
        None
    }
}

fn io_events(raw: &str, docs: &[(String, Json)]) -> Vec<IoEvent> {
    // EXPC text uses a localized table containing Count, Provider, ID,
    // first and last time, and the representative Event Log message.
    static ROW: OnceLock<Regex> = OnceLock::new();
    static DISK: OnceLock<Regex> = OnceLock::new();
    let row=ROW.get_or_init(||Regex::new(
        r"(?i)^\s*(\d+)\s+disk\s+154\s+(\d{2}\.\d{2}\.\d{4})\s+\d{1,2}:\d{2}:\d{2}\s+(\d{2}\.\d{2}\.\d{4})\s+\d{1,2}:\d{2}:\d{2}\s+(.+)$"
    ).unwrap());
    let disk =
        DISK.get_or_init(|| Regex::new(r"(?i)(?:\bdisk|\bдиск(?:а|е|у)?)\s+(\d{1,5})\b").unwrap());
    let disk_number = |s: &str| {
        disk.captures(s)
            .and_then(|m| m.get(1)?.as_str().parse().ok())
    };
    let mut inside = false;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for line in raw.lines() {
        let source = line
            .strip_prefix("========== ")
            .and_then(|t| t.strip_suffix(" =========="))
            .or_else(|| {
                line.strip_prefix("FILE: ")
                    .map(|t| t.split(" | ").next().unwrap_or_default())
            });
        if let Some(source) = source {
            inside = source.starts_with("EXPC_")
                && source.to_ascii_lowercase().ends_with(".txt")
                && !source.starts_with("EXPC_User_Report");
            continue;
        }
        if !inside {
            continue;
        }
        let Some(m) = row.captures(line) else {
            continue;
        };
        let Some(day) = iso_day(&m[3]) else {
            continue;
        };
        let Ok(count) = m[1].parse::<u64>() else {
            continue;
        };
        let disk = disk_number(&m[4]);
        let period = if m[2] == m[3] { day } else { String::new() };
        if count > 0 && seen.insert((disk, count, m[0].trim().to_owned())) {
            out.push(IoEvent {
                disk,
                count,
                day: period,
            });
        }
    }
    if !out.is_empty() {
        return out;
    }
    let mut seen = BTreeSet::new();
    for (source, doc) in docs {
        if !source.starts_with("Event_Evidence") {
            continue;
        }
        for entry in list(doc, "aggregates") {
            if number(entry, "event_id") != Some(154)
                || !text(entry, "provider").eq_ignore_ascii_case("disk")
            {
                continue;
            }
            if let Some(count) = number(entry, "count").filter(|n| *n > 0) {
                let first = iso_day(text(entry, "first_seen"));
                let last = iso_day(text(entry, "last_seen"));
                let day = if first == last {
                    last.unwrap_or_default()
                } else {
                    String::new()
                };
                let disk = ["message", "summary", "target", "resource"]
                    .iter()
                    .find_map(|k| disk_number(text(entry, k)));
                if seen.insert((disk, count, day.clone())) {
                    out.push(IoEvent { disk, count, day });
                }
            }
        }
    }
    out
}

fn storage(hardware: Option<&Json>) -> (Vec<Drive>, usize, usize) {
    let Some(store) = hardware.and_then(|h| h.get("Storage")) else {
        return (vec![], 0, 0);
    };
    let devices = list(store, "Disks");
    let mut grouped: Vec<Drive> = Vec::new();
    let mut healthy = 0;
    for item in devices {
        let label = short(text(item, "Model"), 55);
        let medium = text(item, "MediaType");
        let medium = match medium {
            "HDD" | "SSD" => medium,
            _ if text(item, "BusType").eq_ignore_ascii_case("NVMe") => "SSD",
            _ => "",
        };
        let health = text(item, "HealthStatus");
        let operation = list(item, "OperationalStatus");
        let ok = health.eq_ignore_ascii_case("Healthy")
            && !operation.is_empty()
            && operation
                .iter()
                .all(|s| s.as_str().is_some_and(|v| v.eq_ignore_ascii_case("OK")));
        let tone = if ok {
            healthy += 1;
            Tone::Good
        } else if matches!(
            health.to_ascii_lowercase().as_str(),
            "warning" | "unhealthy"
        ) {
            Tone::Warn
        } else {
            Tone::Neutral
        };
        if let Some(drive) = grouped
            .iter_mut()
            .find(|d| d.label == label && d.medium == medium && d.tone == tone)
        {
            drive.count += 1;
        } else {
            grouped.push(Drive {
                label,
                medium: medium.into(),
                count: 1,
                tone,
            });
        }
    }
    (grouped, healthy, devices.len())
}

fn disk_label(input: &str) -> String {
    let mut name = short(input, 40);
    for suffix in [
        " SSD 1TB", " SSD 2TB", " SSD 4TB", " SSD", " 1TB", " 2TB", " 4TB",
    ] {
        if let Some(base) = name.strip_suffix(suffix) {
            name = base.to_owned();
        }
    }
    name.replace("Samsung SSD ", "Samsung ")
}
fn configuration(hardware: Option<&Json>, f: &Facts, ru: bool) -> Vec<String> {
    let text_cpu = f
        .cpu
        .replace("(R)", "")
        .replace("(TM)", "")
        .replace("Intel Core", "Core");
    let cpu = short(&text_cpu, 41);
    let board = f.board.replace("Micro-Star International Co., Ltd.", "MSI");
    let board = short(board.split(" (MS-").next().unwrap_or(&board), 37);
    let Some(hardware) = hardware else {
        return [cpu, board].into_iter().filter(|s| !s.is_empty()).collect();
    };
    let mut parts = Vec::new();
    let ram = hardware.get("Ram");
    let bytes = ram.and_then(|ram| number(ram, "TotalBytes"));
    let mut ram_string = if let Some(bytes) = bytes.filter(|b| *b > 0 && b % 1_073_741_824 == 0) {
        format!("{} {}", bytes / 1_073_741_824, tr(ru, "ГБ", "GB"))
    } else {
        short(&f.ram, 16)
    };
    let memory = ram
        .map_or(&[][..], |r| list(r, "Modules"))
        .iter()
        .filter_map(|m| {
            let kind = text(m, "Type");
            matches!(
                kind,
                "DDR3" | "DDR4" | "DDR5" | "LPDDR4" | "LPDDR5" | "LPDDR5X"
            )
            .then_some(kind)
        })
        .collect::<BTreeSet<_>>();
    if memory.len() == 1 && !ram_string.is_empty() {
        ram_string.push(' ');
        ram_string.push_str(memory.first().unwrap());
    }
    let gpu = hardware
        .get("Gpu")
        .map_or(&[][..], |g| list(g, "Controllers"));
    let name = gpu
        .iter()
        .map(|g| text(g, "Name"))
        .find(|s| s.starts_with("NVIDIA ") || s.starts_with("AMD "))
        .or_else(|| {
            gpu.iter()
                .map(|g| text(g, "Name"))
                .find(|s| s.starts_with("Intel"))
        });
    let gpu = name
        .map(|name| short(&name.replace("NVIDIA GeForce ", "").replace("AMD ", ""), 21))
        .unwrap_or_default();
    for group in [[cpu, ram_string], [board, gpu]] {
        let row = group
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" · ");
        if !row.is_empty() {
            parts.push(row);
        }
    }
    parts
}

impl Content {
    pub(super) fn from(f: &Facts, raw: &str, docs: &[(String, Json)], ru: bool) -> Self {
        let l = |a, b| tr(ru, a, b);
        let hardware = docs
            .iter()
            .find(|(_, v)| v.get("System").is_some() && v.get("Cpu").is_some())
            .map(|(_, v)| v);
        let summary = docs
            .iter()
            .find(|(source, _)| source.eq_ignore_ascii_case("State_Summary.json"))
            .map(|(_, v)| v);
        let incident = docs
            .iter()
            .find(|(source, _)| source.starts_with("Incidents_"))
            .map(|(_, v)| v);
        let client = docs
            .iter()
            .find(|(source, _)| source.eq_ignore_ascii_case("manifest.json"))
            .and_then(|(_, d)| d.get("session"))
            .map_or("", |session| text(session, "client_name"));
        let identity = [short(client, 42), short(&f.computer, 42)]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" / ");
        let date = short_date(&f.date, true);
        let (drives, ok_count, total) = storage(hardware);
        let storage_check = status(checks(docs, "Storage"));
        let mut notices = Vec::new();
        let mut tiles = Vec::new();
        let mut tile = |icon, title, value, tone| {
            tiles.push(Tile {
                icon,
                title,
                value,
                tone,
            })
        };
        let no_result = l("Нет результата", "Unavailable");
        let whea = checks(docs, "WHEA");
        static WHEA: OnceLock<Regex> = OnceLock::new();
        let count = WHEA
            .get_or_init(|| {
                Regex::new(r"(?i)^(\d+)\s+(?:событи(?:й|я|е)\s+за|events?\s+in)\s+(\d+)").unwrap()
            })
            .captures(whea.map_or("", |v| text(v, "Detail")))
            .map(|m| {
                format!(
                    "{} {} {} {}",
                    &m[1],
                    l("за", "in"),
                    &m[2],
                    l("дней", "days")
                )
            });
        let whea_tone = issue_status(status(whea)).unwrap_or(if status(whea) == "OK" {
            Tone::Good
        } else {
            Tone::Neutral
        });
        tile(
            Icon::Pulse,
            "WHEA".into(),
            count.unwrap_or_else(|| {
                if status(whea) == "OK" {
                    l("Проверено", "Checked").into()
                } else if issue_status(status(whea)).is_some() {
                    l("Есть замечания", "Findings recorded").into()
                } else {
                    no_result.into()
                }
            }),
            whea_tone,
        );
        let storage_tone = issue_status(storage_check).unwrap_or({
            if total > 0 && total == ok_count {
                Tone::Good
            } else {
                Tone::Neutral
            }
        });
        let storage_value = if total > 0 {
            format!("{ok_count} {} {total} OK", l("из", "of"))
        } else {
            no_result.into()
        };
        tile(
            Icon::Disk,
            l("Накопители", "Drives").into(),
            storage_value.clone(),
            storage_tone,
        );
        let defender = checks(docs, "Defender");
        let enabled = defender.is_some_and(|d| {
            status(Some(d)) == "OK" && {
                let detail = text(d, "Detail").to_lowercase();
                detail.contains("defender: включено") || detail.contains("defender: enabled")
            }
        });
        let defender_issue = issue_status(status(defender));
        tile(
            Icon::Shield,
            "Defender".into(),
            if enabled {
                l("Защита включена", "Protection on")
            } else if defender_issue.is_some() {
                l("Проверить защиту", "Review protection")
            } else {
                no_result
            }
            .into(),
            if enabled {
                Tone::Good
            } else {
                defender_issue.unwrap_or(Tone::Neutral)
            },
        );
        let count = incident
            .filter(|d| !matches!(text(d, "status"), "UNKNOWN" | "UNAVAILABLE" | "ERROR"))
            .and_then(|d| number(d, "unexpected_shutdowns"));
        let confirmed = incident.map_or(0, |d| {
            list(d, "incidents")
                .iter()
                .filter(|n| matches!(text(n, "bsod"), "REGISTERED" | "CONFIRMED"))
                .count()
        });
        if confirmed > 0 {
            tile(
                Icon::Event,
                l("Подтверждённый BSOD", "Confirmed BSOD").into(),
                confirmed.to_string(),
                Tone::Warn,
            );
        } else {
            let value = count.map_or_else(|| no_result.into(), |n| n.to_string());
            tile(
                Icon::Event,
                l("Неожиданное выключение", "Unexpected shutdown").into(),
                value,
                if count.is_some_and(|n| n > 0) {
                    Tone::Warn
                } else if count == Some(0) {
                    Tone::Good
                } else {
                    Tone::Neutral
                },
            );
        }
        let services = status(checks(docs, "VSS services/providers"));
        let snapshot = status(checks(docs, "VSS snapshot creation"));
        let service_label = if services == "OK" {
            l("Службы VSS работают", "VSS services running")
        } else {
            l("Службы VSS", "VSS services")
        };
        let snapshot_label = if not_run(snapshot) {
            l(
                "Создание копии не проверялось",
                "Snapshot creation not tested",
            )
        } else if snapshot == "OK" {
            l("Копия проверена", "Snapshot verified")
        } else if issue_status(snapshot).is_some() {
            l("Ошибка создания копии", "Snapshot failed")
        } else {
            no_result
        };
        tile(
            Icon::Copies,
            service_label.into(),
            snapshot_label.into(),
            issue_status(services).or(issue_status(snapshot)).unwrap_or(
                if services == "OK" && snapshot == "OK" {
                    Tone::Good
                } else {
                    Tone::Neutral
                },
            ),
        );
        let trend_stable = !f.changes.is_empty() && f.changes.iter().all(|v| v.before == v.after);
        let trend_increase = f.changes.iter().any(|v| v.after > v.before);
        let period = |before: &str, after: &str| {
            let from = short_date(before, false);
            let to = short_date(after, true);
            if from.is_empty() || to.is_empty() {
                String::new()
            } else {
                format!("{from}–{to}")
            }
        };
        let periods = f
            .changes
            .iter()
            .map(|v| period(&v.before_date, &v.after_date))
            .collect::<BTreeSet<_>>();
        let trend_period = if periods.len() == 1 {
            periods.first().cloned().unwrap_or_default()
        } else {
            String::new()
        };
        let trend_lines = f
            .changes
            .iter()
            .take(4)
            .map(|change| {
                let mut line = format!(
                    "{} · {} → {}",
                    disk_label(&change.device),
                    change.before,
                    change.after
                );
                if periods.len() > 1 {
                    let range = period(&change.before_date, &change.after_date);
                    if !range.is_empty() {
                        line.push_str(&format!(" · {range}"));
                    }
                }
                line
            })
            .collect::<Vec<_>>();
        tile(
            Icon::Counter,
            l("Журнал ошибок NVMe", "NVMe error log").into(),
            if trend_stable {
                l("Счётчики не выросли", "Counters unchanged")
            } else if trend_increase {
                l("Есть рост счётчика", "Counter increased")
            } else if f.changes.is_empty() {
                l("Нет сравнения", "No comparison")
            } else {
                l("Счётчик изменился", "Counter changed")
            }
            .into(),
            if trend_stable {
                Tone::Good
            } else if trend_increase {
                Tone::Warn
            } else {
                Tone::Neutral
            },
        );
        let mut skipped = Vec::new();
        let mut other_checks = Vec::new();
        for name in ["SFC", "DISM", "CHKDSK"] {
            let check = checks(docs, name);
            let raw = status(check);
            if not_run(raw) {
                skipped.push(name);
                continue;
            }
            let repaired = name == "CHKDSK"
                && check.and_then(|d| crate::deep_checks::chkdsk_finding(text(d, "Detail")))
                    == Some(crate::deep_checks::ChkdskFinding::Repaired);
            let value = if repaired {
                l("нужна перепроверка", "recheck needed")
            } else if issue_status(raw).is_some() {
                l("внимание", "attention")
            } else if raw == "OK" {
                "OK"
            } else {
                no_result
            };
            other_checks.push(format!("{name} {value}"));
            if let Some(tone) = issue_status(raw).or(repaired.then_some(Tone::Warn)) {
                let problem = if repaired {
                    l(
                        "CHKDSK сообщил об исправлении",
                        "CHKDSK reported corrections",
                    )
                } else if matches!(raw, "ERROR" | "FAILED") {
                    l("Ошибка выполнения проверки", "Check could not complete")
                } else {
                    l("Замечание проверки Windows", "Windows check finding")
                };
                notices.push(Notice {
                    date: date_text(&f.date, ru),
                    title: format!("{name} · {problem}"),
                    explanation: l(
                        "Итог подтверждает только указанную проверку.",
                        "Result applies to this check.",
                    )
                    .into(),
                    action: format!(
                        "{} {name}.",
                        l(
                            "Сверить первичный результат",
                            "Review the primary result for"
                        )
                    ),
                    tone,
                });
            }
        }
        let mut check_line = String::new();
        if !skipped.is_empty() {
            check_line = format!(
                "{} {}",
                l("Не выполнялись:", "Not run:"),
                skipped.join(", ")
            );
        }
        if !other_checks.is_empty() {
            if !check_line.is_empty() {
                check_line.push_str("  ·  ");
            }
            check_line.push_str(&other_checks.join("  ·  "));
        }
        if let Some(tone) = issue_status(storage_check) {
            notices.push(Notice {
                date: date_text(&f.date, ru),
                title: l("Замечание по накопителям", "Storage finding").into(),
                explanation: l(
                    "Проверь детали состояния в полном отчёте.",
                    "See the drive details in the full report.",
                )
                .into(),
                action: l(
                    "Сверить SMART и журнал отмеченного накопителя.",
                    "Review SMART and events for the flagged drive.",
                )
                .into(),
                tone,
            });
        }
        if let Some(tone) = issue_status(status(whea)).map(|tone| {
            if whea.is_some_and(|check| {
                status(Some(check)) == "ERROR" && text(check, "Detail").contains("Fatal CPER")
            }) {
                Tone::Critical
            } else {
                tone
            }
        }) {
            notices.push(Notice {
                date: date_text(&f.date, ru),
                title: l("Аппаратные события WHEA", "WHEA hardware events").into(),
                explanation: l(
                    "Уточни источник и повторяемость событий.",
                    "Identify the source and check for repetition.",
                )
                .into(),
                action: l(
                    "Сверить события WHEA с журналом оборудования.",
                    "Review WHEA in the hardware event log.",
                )
                .into(),
                tone,
            });
        }
        if trend_increase {
            notices.push(Notice {
                date: date_text(&f.date, ru),
                title: l("Вырос счётчик NVMe", "NVMe counter increased").into(),
                explanation: l(
                    "Изменение счётчика требует сверки с журналом.",
                    "Review the log for this counter change.",
                )
                .into(),
                action: l(
                    "Сопоставить рост счётчика NVMe с событиями диска.",
                    "Compare the NVMe counter increase with disk events.",
                )
                .into(),
                tone: Tone::Warn,
            });
        }
        if let Some(tone) =
            defender_issue.or_else(|| issue_status(status(checks(docs, "Defender threats"))))
        {
            notices.push(Notice {
                date: date_text(&f.date, ru),
                title: l("Замечание по защите Windows", "Windows protection finding").into(),
                explanation: l(
                    "Проверить состояние защиты и журнал Defender.",
                    "Review protection and the Defender log.",
                )
                .into(),
                action: l(
                    "Открыть раздел «Безопасность Windows».",
                    "Open Windows Security.",
                )
                .into(),
                tone,
            });
        }
        if let Some(tone) = issue_status(services).or_else(|| issue_status(snapshot)) {
            notices.push(Notice {
                date: date_text(&f.date, ru),
                title: l("Замечание по теневым копиям", "Shadow copy finding").into(),
                explanation: l(
                    "Проверить доступность резервного копирования.",
                    "Verify backup availability.",
                )
                .into(),
                action: l(
                    "Сверить последние попытки резервного копирования.",
                    "Review the most recent backup attempts.",
                )
                .into(),
                tone,
            });
        }
        let io = io_events(raw, docs);
        for event in &io {
            let example = event.disk.map(|d| format!("Disk {d}"));
            let name = example
                .as_deref()
                .filter(|_| event.count == 1)
                .unwrap_or(l("диску", "a drive"));
            let label = match event.count {
                1 => l("Один сбой обращения к", "One I/O error on").into(),
                2 => l("Два сбоя обращения к", "Two I/O errors on").into(),
                n => format!("{n} {}", l("сбоев обращения к", "I/O errors on")),
            };
            let when = date_text(&event.day, ru);
            let suffix = if when.is_empty() {
                String::new()
            } else {
                format!(" {when}")
            };
            let explanation = match example.as_deref() {
                Some(example) if event.count > 1 => format!(
                    "{} {example}. {}",
                    l("В примере записи указан", "The sample mentions"),
                    l(
                        "Текущий диск не определён.",
                        "Current drive identity is unknown."
                    ),
                ),
                _ => l(
                    "Текущий накопитель не определён.",
                    "Current drive identity is unknown.",
                )
                .into(),
            };
            let action = if event.count == 1 {
                l(
                    "Уточнить, какой диск дал сбой",
                    "Identify the drive with the I/O error",
                )
            } else {
                l(
                    "Уточнить, к каким дискам относятся сбои",
                    "Identify the drives with I/O errors",
                )
            };
            notices.push(Notice {
                date: when,
                title: format!("{label} {name}"),
                explanation,
                action: format!("{action}{suffix}."),
                tone: Tone::Warn,
            });
        }
        if count.is_some_and(|n| n > 0) {
            let latest = incident.and_then(|i| {
                list(i, "incidents")
                    .iter()
                    .map(|n| text(n, "last_activity"))
                    .max()
            });
            let count = count.unwrap_or_default();
            notices.push(Notice {
                date: date_text(latest.unwrap_or_default(), ru),
                title: if count == 1 {
                    l("Одно неожиданное выключение", "One unexpected shutdown").into()
                } else {
                    format!(
                        "{count} {}",
                        l("неожиданных выключений", "unexpected shutdowns")
                    )
                },
                explanation: if confirmed > 0 {
                    l(
                        "BSOD подтверждён. Причина не установлена.",
                        "BSOD confirmed. Cause unknown.",
                    )
                } else {
                    l("Причина не установлена.", "Cause is unknown.")
                }
                .into(),
                action: l(
                    "При повторении сверить журналы ошибок за тот же интервал.",
                    "If it repeats, review events from that time.",
                )
                .into(),
                tone: Tone::Warn,
            });
        }
        if confirmed > 0 && !count.is_some_and(|count| count > 0) {
            let latest = incident.and_then(|d| {
                list(d, "incidents")
                    .iter()
                    .filter(|v| matches!(text(v, "bsod"), "REGISTERED" | "CONFIRMED"))
                    .map(|v| text(v, "last_activity"))
                    .max()
            });
            notices.push(Notice {
                date: date_text(latest.unwrap_or_default(), ru),
                title: l("Подтверждённый BSOD", "Confirmed BSOD").into(),
                explanation: l("Причина не установлена.", "Cause is unknown.").into(),
                action: l(
                    "Сверить аварийный дамп и события Windows.",
                    "Review the crash dump and Windows events.",
                )
                .into(),
                tone: Tone::Warn,
            });
        }
        notices.sort_by_key(|notice| if notice.tone == Tone::Critical { 0 } else { 1 });
        let tone = if notices.iter().any(|n| n.tone == Tone::Critical)
            || summary.is_some_and(|s| {
                [text(s, "hardware"), text(s, "system")]
                    .iter()
                    .any(|v| issue_status(v) == Some(Tone::Critical))
            }) {
            Tone::Critical
        } else if !notices.is_empty()
            || summary.is_some_and(|s| {
                [
                    text(s, "system"),
                    text(s, "hardware"),
                    text(s, "findings_status"),
                ]
                .iter()
                .any(|v| issue_status(v).is_some())
            })
        {
            Tone::Warn
        } else if summary.is_some_and(|s| {
            text(s, "system") == "OK"
                && text(s, "hardware") == "OK"
                && matches!(text(s, "coverage_status"), "COMPLETE" | "FULL")
        }) {
            Tone::Good
        } else {
            Tone::Neutral
        };
        let (state, basis) = match tone {
            Tone::Good => (
                l("ПРОВЕРКИ В НОРМЕ", "CHECKS NORMAL"),
                l(
                    "По проверенным показателям замечаний нет.",
                    "No findings in the checked results.",
                )
                .into(),
            ),
            Tone::Warn => (
                l("ТРЕБУЕТСЯ ВНИМАНИЕ", "ATTENTION REQUIRED"),
                if !io.is_empty() && count.is_some_and(|n| n > 0) {
                    l(
                        "В журнале есть сбои диска и выключение.",
                        "Disk errors and a shutdown were recorded.",
                    )
                    .into()
                } else {
                    notices.first().map(|n| n.title.clone()).unwrap_or_else(|| {
                        l(
                            "В отчёте есть замечания к проверкам.",
                            "The report includes findings.",
                        )
                        .into()
                    })
                },
            ),
            Tone::Critical => (
                l("КРИТИЧЕСКОЕ ЗАМЕЧАНИЕ", "CRITICAL FINDING"),
                notices.first().map(|n| n.title.clone()).unwrap_or_else(|| {
                    l(
                        "Критическое замечание подтверждено отчётом.",
                        "A critical finding was recorded.",
                    )
                    .into()
                }),
            ),
            Tone::Neutral => (
                l("ОГРАНИЧЕННЫЙ ОХВАТ", "LIMITED COVERAGE"),
                l(
                    "Часть результатов проверки недоступна.",
                    "Some results are unavailable.",
                )
                .into(),
            ),
        };
        let mut actions = Vec::new();
        for n in &notices {
            if !actions.contains(&n.action) {
                actions.push(n.action.clone());
            }
            if actions.len() == 3 {
                break;
            }
        }
        if actions.is_empty() && tone != Tone::Good {
            actions.push(
                l(
                    "Сверить неполные проверки перед следующей диагностикой.",
                    "Review checks without results before the next run.",
                )
                .into(),
            );
        }
        let drives_ok = (total > 0 && ok_count == total && issue_status(storage_check).is_none())
            .then(|| {
                format!(
                    "{} ({total}/{total}).",
                    l(
                        "У подключённых накопителей статус OK",
                        "All connected drives report OK"
                    )
                )
            });
        let conclusion = match (tone, notices.first(), drives_ok) {
            (Tone::Critical, Some(notice), _) if notice.tone == Tone::Critical => {
                format!("{}. {}", notice.title, notice.action)
            }
            (Tone::Critical, _, _) => basis.clone(),
            (_, Some(notice), Some(ok)) => format!(
                "{ok}
{}",
                notice.action
            ),
            (_, Some(notice), None) => format!("{}. {}", notice.title, notice.action),
            (Tone::Good, None, Some(ok)) => ok,
            (_, None, Some(ok)) => format!(
                "{ok}
{basis}"
            ),
            _ => basis.clone(),
        };
        let work = f
            .repairs
            .iter()
            .take(3)
            .filter_map(|report| {
                let mut p = report.split('·');
                let operation = p.next()?.trim();
                if !matches!(
                    operation,
                    "CHKDSK" | "SFC" | "DISM" | "VSS" | "Chkdsk" | "Sfc" | "Dism"
                ) {
                    return None;
                }
                let when = p
                    .next()
                    .map(|d| short_date(d.trim(), true))
                    .unwrap_or_default();
                Some(if when.is_empty() {
                    operation.to_ascii_uppercase()
                } else {
                    format!("{} · {when}", operation.to_ascii_uppercase())
                })
            })
            .collect();
        Self {
            ru,
            identity: if identity.is_empty() {
                l("Имя компьютера неизвестно", "Computer name unavailable").into()
            } else {
                identity
            },
            date: if date.is_empty() {
                l("Дата сеанса неизвестна", "Session date unavailable").into()
            } else {
                date
            },
            version: short(&f.version, 24),
            tone,
            status: state,
            basis,
            tiles,
            check_line,
            drives,
            trend_lines,
            trend_period,
            trend_stable,
            notices,
            configuration: configuration(hardware, f, ru),
            work,
            actions,
            conclusion,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disk_table_provides_count_and_old_disk_number_without_guessing_its_identity() {
        let raw = "\n========== EXPC_sample.txt ==========\n    2 disk 154 06.11.2026 15:07:38 06.11.2026 15:07:45 I/O failed on Disk 5 (PDO name: x)\n========== Other.log ==========\n  9 disk 154 08.11.2026 02:01:01 08.11.2026 02:01:01 Disk 3";
        let out = io_events(raw, &[]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].disk, Some(5));
        assert_eq!(out[0].count, 2);
        assert_eq!(date_text(&out[0].day, true), "6 ноября");
        let model = Content::from(&Facts::default(), raw, &[], true);
        assert_eq!(model.notices[0].title, "Два сбоя обращения к диску");
        assert!(
            model.notices[0]
                .explanation
                .contains("В примере записи указан Disk 5")
        );
        assert!(model.notices[0].explanation.contains("не определён"));
        assert_eq!(model.tone, Tone::Warn);
    }
    #[test]
    fn short_report_distinguishes_skipped_checks_and_unavailable_results() {
        let docs = vec![
            (
                "EXPC_fixture.json".into(),
                Json::parse(
                    r#"{"Checks":[
                {"Check":"SFC","Status":"UNKNOWN"},
                {"Check":"DISM","Status":"SKIPPED"},
                {"Check":"CHKDSK","Status":"NOT TESTED"},
                {"Check":"Defender","Status":"OK","Detail":"Defender: включено"},
                {"Check":"Defender threats","Status":"UNKNOWN"},
                {"Check":"VSS services/providers","Status":"OK"},
                {"Check":"VSS snapshot creation","Status":"NOT TESTED"}
            ]}"#,
                )
                .unwrap(),
            ),
            (
                "Incidents_fixture.json".into(),
                Json::parse(r#"{"status":"UNAVAILABLE","unexpected_shutdowns":0,"incidents":[]}"#)
                    .unwrap(),
            ),
        ];
        let client = Content::from(&Facts::default(), "", &docs, true);
        assert_eq!(client.tone, Tone::Neutral);
        assert!(client.notices.is_empty());
        assert!(client.work.is_empty());
        assert!(client.trend_lines.is_empty());
        assert_eq!(client.tiles.len(), 6);
        assert_eq!(client.tiles[2].value, "Защита включена");
        assert_eq!(client.tiles[3].value, "Нет результата");
        assert_eq!(client.tiles[4].tone, Tone::Neutral);
        assert_eq!(client.tiles[4].value, "Создание копии не проверялось");
        assert_eq!(
            client.check_line,
            "Не выполнялись: DISM, CHKDSK  ·  SFC Нет результата"
        );
        let en = Content::from(&Facts::default(), "", &docs, false);
        assert_eq!(en.tiles[4].value, "Snapshot creation not tested");
    }

    #[test]
    fn observed_bugcheck_and_storage_uncertainty_are_kept_separate() {
        let docs = vec![
            ("Incidents_fixture.json".into(), Json::parse(r#"{"status":"UNEXPECTED_SHUTDOWN",
                "unexpected_shutdowns":0,"incidents":[{"bsod":"REGISTERED","last_activity":"2026-11-15T21:22:24"}]}"#).unwrap()),
            ("Hardware_fixture.json".into(), Json::parse(r#"{"System":{},"Cpu":{},"Storage":{"Disks":[
                {"Model":"Example 42","MediaType":"SSD","HealthStatus":"Healthy","OperationalStatus":["OK"]},
                {"Model":"Example 42","MediaType":"SSD","HealthStatus":"Healthy","OperationalStatus":["OK","Unknown"]}
            ]}}"#).unwrap()),
        ];
        let client = Content::from(&Facts::default(), "", &docs, true);
        assert_eq!(client.tone, Tone::Warn);
        assert_eq!(client.tiles[1].value, "1 из 2 OK");
        assert_eq!(client.tiles[1].tone, Tone::Neutral);
        assert_eq!(client.drives.iter().map(|d| d.count).sum::<usize>(), 2);
        assert_eq!(client.tiles[3].title, "Подтверждённый BSOD");
        assert_eq!(client.notices[0].date, "15 ноября");
        assert_eq!(client.notices[0].explanation, "Причина не установлена.");
    }

    #[test]
    #[ignore = "Offline replay of the operator-selected archive; raw data stays local"]
    fn field_poster_matches_msi_primary_evidence() {
        use std::{fs::File, path::PathBuf, sync::atomic::AtomicBool};
        let path = PathBuf::from(std::env::var_os("WSD_V112_POSTER_ZIP").expect("field ZIP"));
        let hash = || crate::content_hash::sha256(File::open(&path).unwrap()).unwrap();
        let before = hash();
        let archive = crate::ai_export::analysis_zip(&path, &AtomicBool::new(false)).unwrap();
        let facts = Facts::parse(&archive.text);
        let docs = crate::report_facts::documents(&archive.text);
        let client = Content::from(&facts, &archive.text, &docs, true);
        assert_eq!(client.date, "19.11.2026");
        assert_eq!(client.version, "1.10");
        assert_eq!(client.tone, Tone::Warn);
        assert_eq!(client.tiles[0].value, "0 за 30 дней");
        assert_eq!(client.tiles[1].value, "5 из 5 OK");
        assert_eq!(client.tiles[2].value, "Защита включена");
        assert_eq!(client.tiles[3].value, "1");
        assert_eq!(client.tiles[4].value, "Создание копии не проверялось");
        assert_eq!(client.tiles[4].tone, Tone::Neutral);
        assert_eq!(client.check_line, "Не выполнялись: SFC, DISM, CHKDSK");
        let disks = client.drives.iter().map(|d| d.count).sum::<usize>();
        assert_eq!(disks, 5);
        assert!(
            client
                .drives
                .iter()
                .any(|d| d.label.contains("DT02ABA400") && d.count == 2)
        );
        assert_eq!(client.trend_period, "22.10–19.11.2026");
        assert!(
            client
                .trend_lines
                .iter()
                .any(|line| line == "Samsung 9100 PRO · 0 → 0")
        );
        assert!(
            client
                .trend_lines
                .iter()
                .any(|line| line == "Netac NVMe · 9 → 9")
        );
        assert!(client.trend_stable);
        let io = client
            .notices
            .iter()
            .find(|n| n.date == "6 ноября")
            .unwrap();
        assert_eq!(io.title, "Два сбоя обращения к диску");
        assert!(io.explanation.contains("Disk 5"));
        let shutdown = client
            .notices
            .iter()
            .find(|n| n.date == "15 ноября")
            .unwrap();
        assert_eq!(shutdown.title, "Одно неожиданное выключение");
        assert_eq!(shutdown.explanation, "Причина не установлена.");
        assert_eq!(
            client.configuration,
            [
                "Core Ultra 7 270K Plus · 48 ГБ DDR5",
                "MSI PRO Z890-P WIFI · RTX 5060",
            ]
        );
        assert!(client.work.is_empty());
        assert!(client.conclusion.contains("5/5"));
        assert!(client.conclusion.contains("6 ноября"));
        assert_eq!(hash(), before);
    }
}
