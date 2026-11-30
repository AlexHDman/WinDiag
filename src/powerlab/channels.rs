use powerlab_core::ipc::{self, Metric, MetricState, Sample, ValueKind};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub(super) struct Channel {
    pub(super) metric: Metric,
    pub(super) last: Option<(u64, f64)>,
    pub(super) min: Option<f64>,
    pub(super) max: Option<f64>,
    pub(super) count: u32,
    pub(super) present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Quantity {
    Temperature,
    Fan,
    Voltage,
    Current,
    Power,
}

pub(super) fn quantity(metric: &Metric) -> Option<Quantity> {
    if matches!(metric.kind, ValueKind::Estimate) {
        return None;
    }
    Some(match metric.unit.as_str() {
        "°C" | "degC" => Quantity::Temperature,
        "RPM" | "rpm" => Quantity::Fan,
        "V" => Quantity::Voltage,
        "A" | "Current" => Quantity::Current,
        "W" => Quantity::Power,
        _ => return None,
    })
}

pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

impl Channel {
    fn new(metric: &Metric) -> Self {
        Self {
            metric: metric.clone(),
            last: None,
            min: None,
            max: None,
            count: 0,
            present: false,
        }
    }

    fn observe(&mut self, metric: &Metric, warmup: bool) {
        self.metric = metric.clone();
        self.present = true;
        if warmup
            || metric.timestamp_ms == 0
            || self.last.is_some_and(|(ts, _)| ts >= metric.timestamp_ms)
        {
            return;
        }
        if let Some(value) = valid_value(metric) {
            self.last = Some((metric.timestamp_ms, value));
            self.min = Some(self.min.map_or(value, |old| old.min(value)));
            self.max = Some(self.max.map_or(value, |old| old.max(value)));
            self.count = self.count.saturating_add(1);
        }
    }

    pub(super) fn fresh(&self, now: u64) -> bool {
        // Windows Storage and battery details declare a slower source cadence.
        let ttl = if self.metric.id.starts_with("storage.")
            || self.metric.id.starts_with("battery.detail.")
        {
            65_000
        } else {
            9_000
        };
        self.present
            && valid_value(&self.metric).is_some()
            && self.last.is_some_and(|(ts, _)| {
                ts == self.metric.timestamp_ms && ts <= now && now - ts <= ttl
            })
    }

    pub(super) fn original_name(&self) -> &str {
        self.metric
            .label
            .split_once(" · ")
            .map_or(&self.metric.label, |(_, label)| label)
    }

    pub(super) fn detail(&self, now: u64, ru: bool) -> String {
        let metric = &self.metric;
        let mut lines = vec![
            metric.label.clone(),
            format!(
                "{}: {}",
                if ru { "Источник" } else { "Source" },
                metric.source
            ),
            format!(
                "{}: {} / {}",
                if ru {
                    "Устройство и датчик"
                } else {
                    "Device and sensor"
                },
                metric.hardware.as_deref().unwrap_or("—"),
                metric.sensor.as_deref().unwrap_or(&metric.id)
            ),
        ];
        if let Some((ts, _)) = self.last {
            lines.push(format!(
                "{}: {} {}",
                if ru {
                    "Последнее чтение"
                } else {
                    "Last successful reading"
                },
                now.saturating_sub(ts) / 1000,
                if ru { "с назад" } else { "s ago" }
            ));
        }
        if let Some(reason) = &metric.reason {
            lines.push(crate::locale::structured(ru, reason));
        } else if metric.value.is_some() && valid_value(metric).is_none() {
            lines.push(
                if ru {
                    "Неоднозначное измерение: исходное значение сохранено"
                } else {
                    "Ambiguous measurement: the raw value was retained"
                }
                .into(),
            );
        } else if !self.fresh(now) && self.last.is_some() {
            lines.push(
                if ru {
                    "Чтение устарело"
                } else {
                    "Reading is stale"
                }
                .into(),
            );
        }
        lines.extend(metric.notes.iter().cloned());
        lines.join("\n")
    }

    pub(super) fn json(&self, at: u64) -> powerlab_core::json::Json {
        use powerlab_core::json::Json as J;
        let n = |v: Option<f64>| v.map_or(J::Null, J::Float);
        J::Object(vec![
            ("reading".into(), ipc::metric_to_json(&self.metric)),
            ("original_label".into(), J::str(self.original_name())),
            ("present_in_frame".into(), J::Bool(self.present)),
            ("fresh".into(), J::Bool(self.fresh(at))),
            (
                "last_success_unix_ms".into(),
                n(self.last.map(|(ts, _)| ts as f64)),
            ),
            ("last_value".into(), n(self.last.map(|(_, value)| value))),
            ("min".into(), n(self.min)),
            ("max".into(), n(self.max)),
            (
                "successful_readings".into(),
                J::Float(f64::from(self.count)),
            ),
        ])
    }
}

fn valid_value(metric: &Metric) -> Option<f64> {
    if !matches!(metric.state, MetricState::Ok | MetricState::Zero) {
        return None;
    }
    let value = metric.usable_value()?;
    // An invalid/unmapped thermal input still belongs in Details and the raw export.
    if quantity(metric) == Some(Quantity::Temperature) && !(0.0 < value && value < 150.0) {
        return None;
    }
    Some(value)
}

#[derive(Default)]
pub(super) struct Channels {
    rows: BTreeMap<String, Channel>,
    pub(super) limited: bool,
}

impl Channels {
    pub(super) fn update(&mut self, sample: &Sample) {
        for row in self.rows.values_mut() {
            row.present = false;
        }
        for metric in &sample.metrics {
            if let Some(row) = self.rows.get_mut(&metric.id) {
                row.observe(metric, sample.warmup);
            } else if self.rows.len() < 4096 {
                let mut row = Channel::new(metric);
                row.observe(metric, sample.warmup);
                self.rows.insert(metric.id.clone(), row);
            } else {
                self.limited = true;
            }
        }
        if let Some(status) = sample
            .metrics
            .iter()
            .find(|m| m.id == super::aida::STATUS_ID)
        {
            for row in self
                .rows
                .values_mut()
                .filter(|row| !row.present && row.metric.source == super::aida::SOURCE)
            {
                row.metric.state = MetricState::NoData;
                row.metric.value = None;
                row.metric.raw_value = None;
                row.metric.timestamp_ms = status.timestamp_ms;
                row.metric.reason = Some(status.reason.clone().unwrap_or_else(|| {
                    "AIDA64 did not publish the channel in the latest sample".into()
                }));
            }
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Channel> {
        self.rows.values()
    }
}
