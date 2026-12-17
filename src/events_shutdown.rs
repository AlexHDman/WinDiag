use super::{RawEvent, ServiceInfo};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Link {
    pub(super) event: Record,
    initiated: Record,
    stopped: Record,
    latest_boot: Record,
    resumed: Record,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(super) struct Record {
    computer: String,
    log: String,
    provider: String,
    record_id: u64,
    utc: String,
}

impl Record {
    fn read(event: &RawEvent) -> Option<Self> {
        Some(Self {
            computer: event.field(&["Computer"])?.into(),
            log: event.log.clone(),
            provider: event.provider.clone(),
            record_id: sequence(event)?,
            utc: utc(event)?.into(),
        })
    }
}

fn is(event: &RawEvent, provider: &str, id: u32) -> bool {
    event.log.eq_ignore_ascii_case("System")
        && event.provider.eq_ignore_ascii_case(provider)
        && event.id == id
}

fn sequence(event: &RawEvent) -> Option<u64> {
    event
        .field(&["RecordId"])?
        .parse()
        .ok()
        .filter(|id| *id > 0)
}

fn utc(event: &RawEvent) -> Option<&str> {
    let stamp = event.field(&["Utc"])?;
    // The collector writes DateTime UTC with ToString("o").
    (stamp.len() == 28 && stamp.ends_with('Z') && stamp.as_bytes()[10] == b'T').then_some(stamp)
}

fn same_host(a: &RawEvent, b: &RawEvent) -> bool {
    a.field(&["Computer"])
        .zip(b.field(&["Computer"]))
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn boot(event: &RawEvent) -> bool {
    is(event, "Microsoft-Windows-Kernel-General", 12)
}

fn boundary(event: &RawEvent) -> bool {
    boot(event)
        || is(event, "EventLog", 6005)
        || is(event, "EventLog", 6006)
        || is(event, "EventLog", 6008)
        || is(event, "Microsoft-Windows-Kernel-Power", 41)
        || is(event, "User32", 1074)
}

pub(super) fn context_only(event: &RawEvent) -> bool {
    boundary(event) || is(event, "Service Control Manager", 7036)
}

fn planned(event: &RawEvent) -> bool {
    let code = event.field(&["ReasonCode", "param4"]).unwrap_or("");
    is(event, "User32", 1074)
        && code
            .strip_prefix("0x")
            .or_else(|| code.strip_prefix("0X"))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .is_some_and(|bits| bits & 0x8000_0000 != 0)
}

fn service_matches(service: &ServiceInfo, name: &str) -> bool {
    service.name.eq_ignore_ascii_case(name) || service.display_name.eq_ignore_ascii_case(name)
}

fn image(command: &str) -> Option<&str> {
    let command = command.trim();
    if let Some(quoted) = command.strip_prefix('"') {
        return quoted.split_once('"').map(|(path, _)| path);
    }
    let end = command.to_ascii_lowercase().find(".exe")? + 4;
    command.get(..end)
}

pub(super) struct Context<'a> {
    system: Vec<&'a RawEvent>,
    services: &'a [ServiceInfo],
}

impl<'a> Context<'a> {
    pub fn new(events: &'a [RawEvent], services: &'a [ServiceInfo]) -> Self {
        let mut system: Vec<_> = events
            .iter()
            .filter(|e| {
                e.log.eq_ignore_ascii_case("System") && sequence(e).is_some() && utc(e).is_some()
            })
            .collect();
        system.sort_by_key(|e| sequence(e));
        Self { system, services }
    }

    fn latest_boot(&self, event: &RawEvent) -> Option<&RawEvent> {
        self.system
            .iter()
            .rev()
            .copied()
            .find(|e| boot(e) && same_host(e, event))
    }

    fn lifecycle(
        &self,
        event: &RawEvent,
        service: &ServiceInfo,
        start: &RawEvent,
    ) -> Option<&RawEvent> {
        self.system.iter().rev().copied().find(|row| {
            sequence(row) > sequence(start)
                && utc(row) > utc(start)
                && same_host(row, event)
                && (is(row, "Service Control Manager", 7036)
                    || matches!(
                        row.id,
                        7000 | 7001 | 7009 | 7011 | 7023 | 7024 | 7031 | 7034
                    ) && row.provider.eq_ignore_ascii_case("Service Control Manager"))
                && row
                    .field(&[
                        "ServiceName",
                        if matches!(row.id, 7009 | 7011) {
                            "param2"
                        } else {
                            "param1"
                        },
                    ])
                    .is_some_and(|name| service_matches(service, name))
        })
    }

    pub fn current_service_failure(&self, event: &RawEvent) -> bool {
        let Some(start) = self.latest_boot(event) else {
            return false;
        };
        if sequence(event) <= sequence(start) || utc(event) <= utc(start) {
            return false;
        }
        let Some(name) = event.field(&[
            "ServiceName",
            if matches!(event.id, 7009 | 7011) {
                "param2"
            } else {
                "param1"
            },
        ]) else {
            return false;
        };
        self.services
            .iter()
            .find(|s| service_matches(s, name))
            .is_some_and(|s| {
                !s.state.eq_ignore_ascii_case("Running")
                    && self
                        .lifecycle(event, s, start)
                        .is_some_and(|last| sequence(last) == sequence(event))
            })
    }

    pub fn classify(&self, event: &RawEvent) -> Result<Option<(&str, Link)>, &'static str> {
        let mut matching = self.services.iter().filter(|s| {
            event
                .field(&["ServiceName"])
                .is_some_and(|name| service_matches(s, name))
                || event
                    .field(&["AppPath", "FaultingApplicationPath", "param11"])
                    .zip(image(&s.path))
                    .is_some_and(|(app, service)| app.eq_ignore_ascii_case(service))
        });
        let Some(service) = matching.next() else {
            return if event.field(&["ServiceName"]).is_some() {
                Err("SERVICE_INVENTORY_UNAVAILABLE")
            } else {
                Ok(None)
            };
        };
        if matching.next().is_some() || service.name.is_empty() {
            return Err("SERVICE_IDENTITY_AMBIGUOUS");
        }
        let stamp = utc(event).ok_or("EVENT_UTC_UNAVAILABLE")?;
        let current_boot = self.latest_boot(event).ok_or("LATEST_BOOT_UNVERIFIED")?;
        if Some(stamp) > utc(current_boot) {
            return Ok(None);
        }
        let mut previous = None;
        let mut interval = None;
        for row in self
            .system
            .iter()
            .copied()
            .filter(|row| same_host(row, event) && boundary(row))
        {
            if is(row, "EventLog", 6006)
                && let Some(start) = previous
                && planned(start)
                && utc(start).is_some_and(|t| t < stamp)
                && utc(row).is_some_and(|t| stamp < t)
                && sequence(row) < sequence(current_boot)
                && utc(row) < utc(current_boot)
            {
                if interval.is_some() {
                    return Err("SHUTDOWN_SEQUENCE_AMBIGUOUS");
                }
                interval = Some((start, row));
            }
            previous = Some(row);
        }
        let (initiated, stopped) = interval.ok_or("SHUTDOWN_BOUNDARIES_UNVERIFIED")?;
        let resumed = self
            .lifecycle(event, service, current_boot)
            .filter(|r| is(r, "Service Control Manager", 7036))
            .filter(|r| {
                r.field(&["State", "param2"]).is_some_and(|state| {
                    ["running", "работает"]
                        .iter()
                        .any(|known| state.eq_ignore_ascii_case(known))
                })
            })
            .filter(|_| service.state.eq_ignore_ascii_case("Running"))
            .ok_or("SERVICE_RESUMPTION_UNVERIFIED")?;
        let link = Link {
            event: Record::read(event).ok_or("EVENT_IDENTITY_UNAVAILABLE")?,
            initiated: Record::read(initiated).expect("validated record"),
            stopped: Record::read(stopped).expect("validated record"),
            latest_boot: Record::read(current_boot).expect("validated record"),
            resumed: Record::read(resumed).expect("validated record"),
        };
        Ok(Some((&service.name, link)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{self, FindingClass, SHUTDOWN_HISTORY_LABEL};
    use crate::report_package::{EvidenceFile, SessionIdentity, SessionPackage, read_zip};
    use serde_json::Value;

    fn event(
        log: &str,
        provider: &str,
        id: u32,
        record: u32,
        stamp: &str,
        fields: &[(&str, &str)],
    ) -> RawEvent {
        let mut data = vec![
            ("Computer".into(), "UNIT-FIXTURE".into()),
            ("RecordId".into(), record.to_string()),
            ("Utc".into(), format!("{stamp}.0000000Z")),
        ];
        data.extend(fields.iter().map(|(k, v)| ((*k).into(), (*v).into())));
        RawEvent {
            log: log.into(),
            provider: provider.into(),
            id,
            time: stamp.into(),
            data,
            ..Default::default()
        }
    }

    fn app(id: u32, record: u32, stamp: &str) -> RawEvent {
        let provider = if id == 1002 {
            "Application Hang"
        } else {
            "Application Error"
        };
        event(
            "Application",
            provider,
            id,
            record,
            stamp,
            &[
                ("AppName", "Fixture.exe"),
                ("AppPath", r"C:\Tools\Fixture.exe"),
            ],
        )
    }

    fn fixture() -> (Vec<RawEvent>, ServiceInfo) {
        (
            vec![
                event(
                    "System",
                    "User32",
                    1074,
                    1,
                    "2026-12-10T10:00:00",
                    &[("ReasonCode", "0x80020010")],
                ),
                app(1000, 20, "2026-12-10T10:00:02"),
                app(1002, 21, "2026-12-10T10:00:03"),
                event("System", "EventLog", 6006, 2, "2026-12-10T10:00:10", &[]),
                event(
                    "System",
                    "Microsoft-Windows-Kernel-General",
                    12,
                    3,
                    "2026-12-10T10:05:00",
                    &[],
                ),
                event(
                    "System",
                    "Service Control Manager",
                    7036,
                    4,
                    "2026-12-10T10:05:30",
                    &[("param1", "Fixture Service"), ("param2", "running")],
                ),
            ],
            ServiceInfo {
                name: "fixture-service".into(),
                display_name: "Fixture Service".into(),
                state: "Running".into(),
                path: r#""C:\Tools\Fixture.exe" --service"#.into(),
                ..Default::default()
            },
        )
    }

    fn check(raw: &[RawEvent], service: &ServiceInfo, history: usize, active: usize) -> Value {
        let groups = events::aggregate(raw, std::slice::from_ref(service), "2026-12-11T11:00:00");
        let findings = events::actionable(&groups);
        let historical: Vec<_> = findings
            .iter()
            .filter(|f| f.title.starts_with(SHUTDOWN_HISTORY_LABEL))
            .collect();
        assert_eq!(historical.len(), usize::from(history > 0));
        assert_eq!(
            historical.iter().map(|f| f.count as usize).sum::<usize>(),
            history
        );
        assert!(
            historical
                .iter()
                .all(|f| f.class == FindingClass::Historical)
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| matches!(
                    f.class,
                    FindingClass::SoftwareSingle | FindingClass::SoftwareRecurring
                ))
                .count(),
            active
        );
        let mut json: Value =
            serde_json::from_str(&events::to_json(&groups, None, "2026-12-11T11:00:00")).unwrap();
        json["raw_evidence"] = serde_json::from_str(&events::raw_json(raw)).unwrap();
        let rows = json["raw_evidence"]["events"].as_array().unwrap();
        assert_eq!(rows.len(), raw.len());
        let links: Vec<_> = json["aggregates"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|row| row["shutdown_history"].as_array().unwrap())
            .collect();
        assert_eq!(links.len(), history);
        if history != 0 {
            let mut ids: Vec<_> = links
                .iter()
                .map(|link| link["event"]["record_id"].as_u64().unwrap())
                .collect();
            ids.sort_unstable();
            assert_eq!(ids, [20, 21]);
            assert!(links.iter().all(|link| link["resumed"]["record_id"] == 4
                && link["resumed"]["utc"] == "2026-12-10T10:05:30.0000000Z"));
        }
        json
    }

    #[test]
    fn planned_shutdown_history_requires_two_boundaries_and_latest_recovery() {
        let (raw, mut service) = fixture();
        let all = check(&raw, &service, 2, 0);
        assert_eq!(all, check(&raw, &service, 2, 0));
        let mut runtime = raw.clone();
        runtime.push(app(1000, 22, "2026-12-10T11:00:00"));
        check(&runtime, &service, 2, 1);
        let no_end: Vec<_> = raw.iter().filter(|row| row.id != 6006).cloned().collect();
        let limited = check(&no_end, &service, 0, 2);
        assert!(
            limited
                .to_string()
                .contains("SHUTDOWN_BOUNDARIES_UNVERIFIED")
        );
        service.state = "Stopped".into();
        let mut failed = raw.clone();
        failed.push(event(
            "System",
            "Service Control Manager",
            7031,
            5,
            "2026-12-10T10:06:00",
            &[("param1", "Fixture Service")],
        ));
        let json = check(&failed, &service, 0, 3);
        assert!(json.to_string().contains("LatestBootFailure"));
        assert!(json.to_string().contains("SERVICE_RESUMPTION_UNVERIFIED"));
    }

    #[test]
    fn shutdown_links_survive_zip_and_markdown_with_original_events() {
        let (raw, service) = fixture();
        let json = check(&raw, &service, 2, 0);
        let root = std::env::temp_dir().join(format!("wd-shutdown-history-{}", std::process::id()));
        let session = SessionIdentity::new("shutdown-fixture", "Lab", "UNIT-FIXTURE");
        let file = EvidenceFile::new(
            "Event_Evidence_fixture.json",
            serde_json::to_vec(&json).unwrap(),
        );
        let mut package = SessionPackage::new(root.join("zip"), None);
        package.bind_session(session.clone());
        let (zip, _) = package
            .contribute_named("Lab", "UNIT-FIXTURE", "11-12-26", vec![file.clone()])
            .unwrap();
        let archive = read_zip(&zip).unwrap();
        assert_eq!(
            archive
                .iter()
                .find(|entry| entry.name == file.name)
                .unwrap()
                .bytes,
            file.bytes
        );
        let mut markdown =
            crate::diagnostic_markdown::Report::new(&root.join("md"), "shutdown", &session)
                .unwrap();
        markdown.record(&archive).unwrap();
        let body = std::fs::read_to_string(markdown.path()).unwrap();
        assert!(body.contains(SHUTDOWN_HISTORY_LABEL));
        assert!(body.contains("fixture-service · 2"));
        assert!(body.contains("shutdown_history"));
        assert!(body.contains("10:05:30"));
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires a private local shutdown evidence archive"]
fn field_archive_does_not_infer_shutdown_history_from_incomplete_evidence() {
    let path = std::env::var_os("WINDIAG_CRE_ARCHIVE").expect("private archive copy path");
    let archive = crate::report_package::read_zip(std::path::Path::new(&path)).unwrap();
    let source = archive
        .iter()
        .find(|file| file.name.starts_with("Event_Evidence_"))
        .unwrap();
    let evidence: serde_json::Value = serde_json::from_slice(&source.bytes).unwrap();
    let rows = evidence
        .pointer("/raw_evidence/events")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(rows.len(), 1172);
    let raw: Vec<_> = rows
        .iter()
        .map(|row| {
            let text = |key: &str| row[key].as_str().unwrap_or_default().to_owned();
            RawEvent {
                log: text("log"),
                provider: text("provider"),
                id: row["event_id"].as_u64().unwrap() as u32,
                time: text("time"),
                message: text("message"),
                correlation: text("correlation"),
                level: row["level"].as_u64().unwrap_or_default() as u8,
                data: row["data"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|field| {
                        (
                            field["name"].as_str().unwrap().into(),
                            field["value"].as_str().unwrap().into(),
                        )
                    })
                    .collect(),
            }
        })
        .collect();
    assert!(!raw.iter().any(|e| is(e, "User32", 1074)
        || is(e, "EventLog", 6006)
        || is(e, "Service Control Manager", 7036)));
    let rebuilt: serde_json::Value = serde_json::from_str(&super::raw_json(&raw)).unwrap();
    assert_eq!(&rebuilt["events"], &evidence["raw_evidence"]["events"]);
    let groups = super::aggregate(&raw, &[], "2026-12-11T09:59:00");
    assert!(!groups.iter().any(|g| !g.shutdown_history.is_empty()));
    let app_count: u32 = groups
        .iter()
        .filter(|g| g.group == Some(super::Group::AppErrors))
        .map(|g| g.count)
        .sum();
    assert_eq!(app_count, 92);
}
