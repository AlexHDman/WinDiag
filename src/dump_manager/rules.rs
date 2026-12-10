use super::{Facts, Kind, timeline::CrashIncident};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::OnceLock};

const DATA: &str = include_str!("rules.json");

#[derive(Deserialize)]
pub(super) struct Database {
    pub version: String,
    pub rules: Vec<Rule>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Rule {
    pub id: String,
    version: u16,
    category: String,
    when: Conditions,
    exclusions: Vec<String>,
    pub severity: String,
    pub confidence: String,
    confidence_scope: String,
    pub title: [String; 2],
    pub description: [String; 2],
    pub symptoms: [String; 2],
    pub check: [String; 2],
    pub source: String,
    pub action: String,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct Conditions {
    kind: Option<Kind>,
    exception: Option<String>,
    bugcheck: Option<String>,
    hresult: Option<String>,
    process: Option<String>,
    module: Option<String>,
    event_id: Option<u32>,
    provider: Option<String>,
}

pub(super) fn database() -> &'static Database {
    static DB: OnceLock<Database> = OnceLock::new();
    DB.get_or_init(|| serde_json::from_str(DATA).expect("embedded IntelliBSOD rule format"))
}

pub(super) fn localized(text: &[String; 2], ru: bool) -> &str {
    &text[usize::from(!ru)]
}

fn hexadecimal(value: &str) -> Option<u32> {
    let value = value.trim_start_matches("0x").trim_start_matches("0X");
    u32::from_str_radix(value, 16).ok()
}

fn has_code(value: &str, wanted: u32) -> bool {
    value
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|token| hexadecimal(token) == Some(wanted))
}

impl Rule {
    fn matches(&self, incident: &CrashIncident, rows: &BTreeMap<usize, Facts>) -> bool {
        let when = &self.when;
        if when.kind.is_some_and(|kind| incident.kind != kind) {
            return false;
        }
        if (when.event_id.is_some() || when.provider.is_some())
            && !incident.evidence.iter().any(|source| {
                when.event_id.is_none_or(|id| source.event_id == Some(id))
                    && when.provider.as_ref().is_none_or(|provider| {
                        let observed = source.source.to_ascii_lowercase();
                        let provider = provider.to_ascii_lowercase();
                        observed == provider
                            || observed
                                .strip_prefix("microsoft-windows-")
                                .is_some_and(|name| name == provider)
                            || provider == "whea" && observed.ends_with("whea-logger")
                    })
            })
        {
            return false;
        }
        if when.exception.is_none()
            && when.bugcheck.is_none()
            && when.hresult.is_none()
            && when.process.is_none()
            && when.module.is_none()
        {
            return true;
        }
        if when.exception.is_none()
            && when.bugcheck.is_none()
            && when.hresult.is_none()
            && when.module.is_none()
            && when
                .process
                .as_ref()
                .is_some_and(|p| incident.group.eq_ignore_ascii_case(p))
        {
            return true;
        }
        incident
            .artifacts
            .iter()
            .filter_map(|id| rows.get(id))
            .any(|facts| {
                if facts.conflict.is_some()
                    && self
                        .exclusions
                        .iter()
                        .any(|rule| rule == "CONFLICTING_DUMP_IDENTITY")
                {
                    return false;
                }
                when.process.as_ref().is_none_or(|name| {
                    facts
                        .process
                        .as_deref()
                        .unwrap_or(&incident.group)
                        .eq_ignore_ascii_case(name)
                }) && when.module.as_ref().is_none_or(|name| {
                    facts
                        .module
                        .as_deref()
                        .or(facts.image.as_deref())
                        .is_some_and(|reported| {
                            crate::crash_dump::module_stem(reported).eq_ignore_ascii_case(name)
                        })
                }) && when
                    .exception
                    .as_deref()
                    .and_then(hexadecimal)
                    .is_none_or(|expected| {
                        if let Some(explicit) = &facts.exception {
                            has_code(explicit, expected)
                        } else {
                            expected == super::stowed::CODE
                                && facts.bucket.as_deref().is_some_and(|bucket| {
                                    bucket.to_ascii_lowercase().starts_with("stowed_exception_")
                                        && has_code(bucket, expected)
                                })
                        }
                    })
                    && when
                        .bugcheck
                        .as_deref()
                        .and_then(hexadecimal)
                        .is_none_or(|expected| {
                            facts.bugcheck.as_deref().and_then(hexadecimal) == Some(expected)
                        })
                    && when
                        .hresult
                        .as_deref()
                        .and_then(hexadecimal)
                        .is_none_or(|expected| {
                            facts.stowed.as_ref().is_some_and(|value| {
                                value
                                    .records
                                    .iter()
                                    .any(|record| hexadecimal(&record.hresult) == Some(expected))
                            })
                        })
            })
    }
}

pub(super) fn matched(
    incident: &CrashIncident,
    rows: &BTreeMap<usize, Facts>,
) -> Vec<&'static Rule> {
    database()
        .rules
        .iter()
        .filter(|rule| rule.matches(incident, rows))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn rules_are_unique_versioned_and_bilingual() {
        let db = database();
        assert_eq!(db.rules.len(), 25);
        assert_eq!(
            db.rules
                .iter()
                .map(|r| &r.id)
                .collect::<BTreeSet<_>>()
                .len(),
            db.rules.len()
        );
        for rule in &db.rules {
            assert!(
                rule.version > 0
                    && !rule.exclusions.is_empty()
                    && rule.source.starts_with("https://learn.microsoft.com/")
            );
            for field in [&rule.title, &rule.description, &rule.symptoms, &rule.check] {
                assert!(field.iter().all(|v| !v.trim().is_empty()));
            }
            for code in [
                &rule.when.bugcheck,
                &rule.when.exception,
                &rule.when.hresult,
            ]
            .into_iter()
            .flatten()
            {
                assert!(hexadecimal(code).is_some(), "{}: {code}", rule.id);
            }
        }
    }
}
