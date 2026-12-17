//! Same-device hardware passport fallback. These observations are never live sensor frames.
use serde_json::Value;
pub(crate) fn summaries(v: &Value, ru: bool) -> Vec<String> {
    let src = &v["Battery"];
    let field = |x: &Value| match x {
        Value::String(s) => s.replace(['\r', '\n', '|'], " "),
        Value::Number(n) => n.to_string(),
        _ => "—".into(),
    };
    let mut result = Vec::new();
    let tr = |a, b| if ru { a } else { b };
    if src["Detected"] == false && src["State"] == "NOT_PRESENT" {
        result.push(tr("Батарея · не установлена", "Battery · not installed").to_string());
    }
    for b in src["Batteries"].as_array().into_iter().flatten() {
        let note = match (
            b["DesignCapacity"].as_f64(),
            b["FullChargeCapacity"].as_f64(),
        ) {
            (Some(d), Some(c)) if d > 0. && c > d => tr(
                "Полная ёмкость выше проектной. Отрицательный износ не рассчитывается.",
                "Full capacity exceeds design capacity. Negative wear is not reported.",
            ),
            _ => tr(
                "Единицы ёмкости и метод см. в первичном источнике.",
                "Capacity units and method are in the source record.",
            ),
        };
        result.push(format!(
            "{} {} · {} {}/{} · {} {} · {} {} % · {} · Hardware {}",
            tr("Батарея", "Battery"),
            field(&b["Model"]),
            tr("проектная / полная", "design / full"),
            field(&b["DesignCapacity"]),
            field(&b["FullChargeCapacity"]),
            tr("циклы", "cycles"),
            field(&b["CycleCount"]),
            tr("заряд", "charge"),
            field(&b["ChargePercent"]),
            note,
            field(&v["GeneratedAt"])
        ));
    }
    result
}
#[test]
fn battery_above_design_is_not_negative_wear() {
    let b = serde_json::json!({"Battery":{"Batteries":[{"Model":"B","DesignCapacity":100,"FullChargeCapacity":105,"CycleCount":3}]}});
    let rows = summaries(&b, false);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].contains("100/105") && rows[0].contains("exceeds"));
    assert!(summaries(&Value::Null, true).is_empty());
}
