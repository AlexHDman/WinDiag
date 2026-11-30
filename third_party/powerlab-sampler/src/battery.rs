//! Battery and AC-adapter telemetry from the Windows power status.
//!
//! The battery has its own unknown sentinels and they are honoured rather than
//! coerced: `BatteryLifePercent == 255` means "the OS does not know", which is
//! `NO_DATA`, not 255 % and not 0 %. `BatteryFlag == 255` means the same for every
//! battery field.
//!
//! A desktop with no battery is `UNSUPPORTED` and not a failure — the acceptance
//! criteria are explicit that an absent sensor must be marked, not turned into a
//! false OK.

use powerlab_core::ipc::{Confidence, Group, Metric, MetricState, ValueKind};

use crate::ffi;

/// The outcome of asking Windows about the battery.
#[derive(Debug, Clone, PartialEq)]
pub enum BatteryRead {
    /// A battery is present, with the fields the OS was willing to report.
    Present {
        /// `ACLineStatus`: `Some(true)` on mains, `Some(false)` on battery, `None` when
        /// Windows reports the unknown sentinel (255). The unknown case must never be
        /// turned into "running on battery".
        on_ac: Option<bool>,
        /// The charging flag, or `None` when the OS reported the battery fields unknown.
        charging: Option<bool>,
        /// Percent, or `None` when the OS reports the unknown sentinel.
        percent: Option<f64>,
        /// Seconds of runtime remaining, or `None` when unknown or unlimited.
        seconds_remaining: Option<u64>,
    },
    /// This machine has no battery.
    NoBattery,
    /// The call itself failed.
    Failed(String),
}

const SOURCE: &str = "windows.GetSystemPowerStatus";

/// Ask Windows for the current power status.
pub fn read() -> BatteryRead {
    let mut status = ffi::SystemPowerStatus::default();
    let ok = unsafe { ffi::GetSystemPowerStatus(&mut status) };
    if ok == 0 {
        return BatteryRead::Failed(
            "GetSystemPowerStatus вернула ошибку; состояние питания неизвестно".to_string(),
        );
    }

    // `BatteryFlag == 255` means every battery field is unknown. That is not the
    // same as "no battery", so the two are distinguished.
    if status.BatteryFlag == ffi::BATTERY_FLAG_UNKNOWN {
        return BatteryRead::Failed(
            "Windows сообщает, что состояние батареи неизвестно (BatteryFlag=255); \
             значения не подставляются"
                .to_string(),
        );
    }
    if status.BatteryFlag & ffi::BATTERY_FLAG_NO_BATTERY != 0 {
        return BatteryRead::NoBattery;
    }

    let percent = if status.BatteryLifePercent == ffi::BATTERY_PERCENT_UNKNOWN {
        None
    } else {
        Some(status.BatteryLifePercent as f64)
    };
    // 0xFFFFFFFF means "unknown", and the API also uses it for "calculated at
    // runtime", so an implausibly large value is not presented as a countdown.
    let seconds_remaining = if status.BatteryLifeTime == u32::MAX || status.BatteryLifeTime == 0 {
        None
    } else {
        Some(status.BatteryLifeTime as u64)
    };

    // `ACLineStatus` has three defined values: 0 = offline, 1 = online, 255 = unknown.
    // Collapsing 255 into `false` reported a laptop on mains as running on battery.
    let on_ac = match status.ACLineStatus {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };

    BatteryRead::Present {
        on_ac,
        charging: Some(status.BatteryFlag & ffi::BATTERY_FLAG_CHARGING != 0),
        percent,
        seconds_remaining,
    }
}

/// Metrics for the battery group.
pub fn metrics() -> Vec<Metric> {
    match read() {
        BatteryRead::NoBattery => vec![Metric::unavailable(
            "battery.present",
            "Батарея",
            Group::Battery,
            "",
            MetricState::Unsupported,
            "батарея не обнаружена; для настольной системы это норма, а не отказ",
            SOURCE,
        )],
        BatteryRead::Failed(reason) => vec![Metric::unavailable(
            "battery.present",
            "Батарея",
            Group::Battery,
            "",
            MetricState::Error,
            reason,
            SOURCE,
        )],
        BatteryRead::Present {
            on_ac,
            charging,
            percent,
            seconds_remaining,
        } => {
            let mut out = Vec::new();

            // The charge level is the one numeric battery value Windows does expose.
            out.push(match percent {
                Some(value) => {
                    let mut metric = Metric::measured(
                        "battery.charge",
                        "Заряд батареи",
                        Group::Battery,
                        "%",
                        value,
                        SOURCE,
                    );
                    metric.sensor = Some("GetSystemPowerStatus:BatteryLifePercent".to_string());
                    metric.confidence = Confidence::Medium;
                    metric.notes.push(
                        "Windows сообщает округлённый процент заряда; точные design/full-charge \
                         ёмкости и число циклов доступны только через ACPI/WMI конкретного OEM"
                            .to_string(),
                    );
                    metric
                }
                None => Metric::unavailable(
                    "battery.charge",
                    "Заряд батареи",
                    Group::Battery,
                    "%",
                    MetricState::NoData,
                    "Windows сообщил неизвестный уровень заряда (BatteryLifePercent=255)",
                    SOURCE,
                ),
            });

            // AC state is a state, so it is expressed as one rather than as 0/1 W — and
            // when Windows says "unknown" it stays unknown instead of becoming "offline".
            out.push(match on_ac {
                Some(on_ac) => {
                    let mut metric = Metric::measured(
                        "battery.on_ac",
                        "Питание от сети",
                        Group::Battery,
                        "",
                        if on_ac { 1.0 } else { 0.0 },
                        SOURCE,
                    );
                    metric.kind = ValueKind::Measured;
                    metric.confidence = Confidence::High;
                    metric.notes.push(if on_ac {
                        "адаптер подключён".into()
                    } else {
                        "работа от батареи".into()
                    });
                    metric
                }
                None => Metric::unavailable(
                    "battery.on_ac",
                    "Питание от сети",
                    Group::Battery,
                    "",
                    MetricState::NoData,
                    "Windows вернула ACLineStatus=255: состояние питания от сети неизвестно; \
                     неизвестное значение не превращается в «работа от батареи»",
                    SOURCE,
                ),
            });

            out.push(match charging {
                Some(charging) => {
                    let mut metric = Metric::measured(
                        "battery.charging",
                        "Идёт заряд",
                        Group::Battery,
                        "",
                        if charging { 1.0 } else { 0.0 },
                        SOURCE,
                    );
                    metric.confidence = Confidence::High;
                    if on_ac == Some(false) && charging {
                        // Inconsistent state: report the flag but mark it suspect instead
                        // of quietly picking one interpretation.
                        metric.state = MetricState::Suspect;
                        metric.reason = Some(
                            "Windows сообщает заряд при отключённом адаптере; состояние помечено как сомнительное"
                                .to_string(),
                        );
                    } else if on_ac.is_none() {
                        metric.state = MetricState::Suspect;
                        metric.reason = Some(
                            "состояние питания от сети неизвестно, поэтому признак заряда нельзя сопоставить с ним"
                                .to_string(),
                        );
                    }
                    metric
                }
                None => Metric::unavailable(
                    "battery.charging",
                    "Идёт заряд",
                    Group::Battery,
                    "",
                    MetricState::NoData,
                    "Windows не сообщила признак заряда (BatteryFlag=255)",
                    SOURCE,
                ),
            });

            out.push(match seconds_remaining {
                Some(seconds) => {
                    // The OS *estimates* the remaining runtime from the current load; it is
                    // not a measurement, so it is marked as an estimate and says so.
                    let mut metric = Metric::measured(
                        "battery.runtime_remaining",
                        "Остаток автономной работы (оценка ОС)",
                        Group::Battery,
                        "s",
                        seconds as f64,
                        SOURCE,
                    );
                    metric.kind = ValueKind::Estimate;
                    metric.confidence = Confidence::Medium;
                    metric.notes.push(
                        "это оценка Windows по текущей нагрузке (BatteryLifeTime), а не измеренный остаток"
                            .to_string(),
                    );
                    metric
                }
                None => {
                    let mut metric = Metric::unavailable(
                        "battery.runtime_remaining",
                        "Остаток автономной работы (оценка ОС)",
                        Group::Battery,
                        "s",
                        MetricState::NoData,
                        "Windows не сообщил остаток времени (значение неизвестно или система подключена к сети)",
                        SOURCE,
                    );
                    metric.kind = ValueKind::Estimate;
                    metric
                }
            });

            // Channels that genuinely need more than the power status.
            out.push(Metric::unavailable(
                "battery.design_capacity",
                "Проектная ёмкость батареи",
                Group::Battery,
                "mWh",
                MetricState::Unsupported,
                "проектная ёмкость требует ACPI/WMI батареи конкретного OEM; \
                 GetSystemPowerStatus её не публикует",
                SOURCE,
            ));
            out.push(Metric::unavailable(
                "battery.full_charge_capacity",
                "Текущая полная ёмкость",
                Group::Battery,
                "mWh",
                MetricState::Unsupported,
                "полная ёмкость требует ACPI/WMI батареи; из неё и проектной считался бы износ, \
                 поэтому износ не оценивается",
                SOURCE,
            ));
            out.push(Metric::unavailable(
                "battery.wear",
                "Износ батареи",
                Group::Battery,
                "%",
                MetricState::Unsupported,
                "износ вычисляется из проектной и полной ёмкости, которых Windows здесь не публикует; \
                 оценка не подставляется",
                SOURCE,
            ));
            out.push(Metric::unavailable(
                "battery.cycle_count",
                "Число циклов заряда",
                Group::Battery,
                "",
                MetricState::Unsupported,
                "счётчик циклов доступен только через ACPI/WMI конкретного OEM",
                SOURCE,
            ));
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reading_the_battery_never_panics_and_states_itself() {
        // Runs on the real machine. The invariant is that every branch produces a
        // metric that explains itself and never fabricates a number.
        for metric in metrics() {
            assert!(!metric.id.is_empty());
            assert!(!metric.source.is_empty());
            if metric.state.has_value() {
                assert!(metric.value.is_some(), "{} claims a value", metric.id);
            } else {
                assert!(metric.value.is_none(), "{} carries a value", metric.id);
                if metric.state != MetricState::Unsupported {
                    assert!(metric.reason.is_some(), "{} must explain itself", metric.id);
                }
            }
        }
    }

    #[test]
    fn an_absent_battery_is_unsupported_not_an_error() {
        // Desktop machines are the common case here, and "no battery" must not be
        // reported as a technical failure.
        if matches!(read(), BatteryRead::NoBattery) {
            let first = metrics().into_iter().next().expect("a metric");
            assert_eq!(first.state, MetricState::Unsupported);
            assert!(first.reason.unwrap().contains("норма"));
        }
    }

    #[test]
    fn capacity_and_wear_are_never_estimated() {
        // On every branch those three metrics must be absent, never derived from a
        // guess. This is the rule that stops a false wear figure reaching a report.
        let metrics = metrics();
        for id in [
            "battery.design_capacity",
            "battery.full_charge_capacity",
            "battery.wear",
            "battery.cycle_count",
        ] {
            if let Some(metric) = metrics.iter().find(|m| m.id == id) {
                assert!(metric.value.is_none(), "{id} must not carry a value");
                assert_eq!(metric.state, MetricState::Unsupported, "{id}");
            }
        }
    }
}
