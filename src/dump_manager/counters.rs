//! The B6 card separates collected records, independent incidents and files.
use super::{Kind, Manager, crash::DebuggerStatus, time};
use serde::Serialize;
use std::collections::HashSet;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counters {
    pub dump_files: Option<usize>,
    pub confirmed_bsods: Option<usize>,
    pub unexpected_shutdowns: Option<usize>,
    pub application_crashes: Option<usize>,
    pub application_hangs: Option<usize>,
    pub summary_records: Option<usize>,
    pub period_days: Option<u16>,
    pub observed_from: String,
    pub observed_to: String,
    pub partial: bool,
}

impl Manager {
    pub fn scan_overview(
        &mut self,
        ctx: &egui::Context,
        first: Option<super::Inventory>,
        refresh: bool,
    ) {
        if self.busy() || (self.completed && !refresh) {
            return;
        }
        if !self.completed && self.period == 0 {
            self.period = 30;
        }
        let since = self.period_at(None).map(|(from, _)| from.max(0));
        if self.inventory.is_none()
            && let Some(value) = first.as_ref()
        {
            self.inventory = Some(value.clone());
            self.rebuild_timeline();
        }
        self.discover(ctx, if refresh { None } else { first }, since);
    }

    pub(crate) fn analyzer_check(&self) -> Option<&super::analyzer::AnalyzerCheck> {
        self.analyzer_check.as_ref()
    }

    pub(crate) fn debugger_status(&self) -> Option<&DebuggerStatus> {
        self.debugger.as_ref()
    }

    pub(crate) fn apply_analyzer_check(&mut self, outcome: super::analyzer::AnalyzerCheck) {
        self.debugger = Some(outcome.debugger_status());
        self.analyzer_check = Some(outcome);
    }

    pub(crate) fn take_dashboard_action(&mut self) -> Option<crate::ui::vm::Action> {
        self.dashboard_action.take()
    }

    pub fn counters(&self) -> Counters {
        let mut stats = Counters {
            period_days: (self.period > 1).then_some(self.period),
            observed_from: self.apps.observed_from.clone(),
            observed_to: self.apps.observed_to.clone(),
            partial: true,
            ..Default::default()
        };
        if !self.completed {
            return stats;
        }
        let logs_from = time::unix(&self.apps.observed_from);
        let logs_to = time::unix(&self.apps.observed_to);
        let log_clear = time::unix(&self.apps.log_cleared_at);
        let valid_period = if self.period == 0 {
            logs_from.zip(logs_to)
        } else {
            self.period_limits()
        };
        let system = self.apps.system_state == "COLLECTED"
            && self
                .inventory
                .as_ref()
                .is_some_and(|inv| inv.notes.is_empty());
        let application = self.apps.state == "COLLECTED";
        let any_source_missing = self
            .apps
            .auxiliary_state
            .get("Local CrashDumps")
            .is_none_or(|state| state != "COLLECTED" && state != "ABSENT");
        let count_files = if !self.completed && self.rows.is_empty() {
            self.inventory.as_ref().map_or(0, |value| {
                value.dumps.len() + value.live_kernel_reports.len()
            })
        } else {
            self.rows.iter().filter(|row| row.local).count()
        };
        let have_dump_inventory =
            self.inventory.is_some() && self.issue.is_none() && !any_source_missing;
        stats.dump_files = known_count(count_files, have_dump_inventory);

        let Some((from, to)) = valid_period else {
            return stats;
        };
        let in_requested_period = |seconds| from <= seconds && seconds <= to;
        let known_period = logs_from.zip(logs_to).is_some_and(|(earliest, latest)| {
            earliest <= from && latest >= to && log_clear.is_none_or(|clear| clear <= from)
        });
        let mut bsod = 0;
        let mut shutdown = 0;
        for incident in self
            .incidents
            .iter()
            .filter(|event| event.local && event.epoch().is_some_and(in_requested_period))
        {
            match incident.kind {
                Kind::Kernel => bsod += 1,
                Kind::UnexpectedShutdown => shutdown += 1,
                _ => {}
            }
        }
        let mut crash = 0;
        let mut hang = 0;
        let mut seen = HashSet::new();
        for entry in &self.apps.events {
            if !matches!(
                (entry.kind.as_str(), entry.event_id),
                ("ApplicationCrash", 1000) | ("ApplicationHang", 1002)
            ) || !time::unix(&entry.time).is_some_and(in_requested_period)
            {
                continue;
            }
            // An Application-log record counts once, even when the collector
            // exposes it twice. A matching WER report is separate evidence.
            if !seen.insert(entry.identity()) {
                continue;
            }
            if entry.event_id == 1000 {
                crash += 1;
            } else {
                hang += 1;
            }
        }
        stats.confirmed_bsods = known_count(bsod, system && known_period);
        stats.unexpected_shutdowns = known_count(shutdown, system && known_period);
        stats.application_crashes = known_count(crash, application && known_period);
        stats.application_hangs = known_count(hang, application && known_period);
        stats.partial =
            !system || !application || !have_dump_inventory || !known_period || self.busy();
        if system && application && known_period {
            stats.summary_records = Some(crash + hang + shutdown);
        }
        stats
    }
}

fn known_count(value: usize, complete: bool) -> Option<usize> {
    (value > 0 || complete).then_some(value)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentIncident {
    pub id: String,
    pub time: String,
    pub kind: &'static str,
    pub detail: String,
    pub reviewed: bool,
}

impl Manager {
    pub fn recent_incidents(&self, ru: bool) -> Vec<RecentIncident> {
        let mut incidents: Vec<_> = self
            .incidents
            .iter()
            .filter(|item| item.local && self.in_period(item.epoch()))
            .collect();
        incidents.sort_unstable_by_key(|item| (std::cmp::Reverse(item.epoch()), &item.id));
        incidents
            .into_iter()
            .take(250)
            .map(|item| {
                let time = item
                    .occurred
                    .as_ref()
                    .or(item.observed.as_ref())
                    .map_or_else(|| "—".to_owned(), |stamp| time::shown(&stamp.raw, ru));
                let group = self
                    .groups
                    .iter()
                    .find(|g| g.kind == item.kind && g.name == item.group);
                RecentIncident {
                    id: item.id.clone(),
                    time,
                    kind: item.kind.description(ru),
                    detail: group
                        .map_or(item.group.as_str(), |g| g.title(ru))
                        .to_owned(),
                    reviewed: item.signature.is_some(),
                }
            })
            .collect()
    }

    pub fn open_incident(&mut self, id: &str) {
        let Some(item) = self
            .incidents
            .iter()
            .find(|item| item.id == id && item.local)
        else {
            return;
        };
        self.page = super::Page::Overview;
        self.selected = Some((item.kind, item.group.clone()));
        self.selected_file = None;
        self.journal_target = Some(id.to_owned());
        self.reveal_selection = true;
        self.focused_incident = Some(id.to_owned());
        self.open = true;
    }
}
