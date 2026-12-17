use super::*;
use egui::{Color32, Ui};
use serde_json::Value;
pub(super) fn read(change: i32, expected: &str) -> Result<Value, String> {
    if change != 0 && (expected.len() != 64 || !expected.bytes().all(|c| c.is_ascii_hexdigit())) {
        return Err("Reload required".into());
    }
    let script = format!(
        "$Mode={change};$Expected='{expected}';\n{}",
        include_str!("../../scripts/CrashReadiness.ps1")
    );
    let out = crate::ps_exec::run_powershell("powershell.exe", &script, Duration::from_secs(40))
        .map_err(|e| e.to_string())?;
    let mut value: Value =
        serde_json::from_str(out.trim()).map_err(|_| "CrashControl: invalid response")?;
    value["assessment"] = assess(&value).into();
    value["verified_at"] = crate::repair::timestamp().into();
    Ok(value)
}
fn kind(v: &Value) -> i32 {
    match v["type"].as_i64() {
        Some(1) if v["filter"] == 1 => 10,
        Some(i) => i as i32,
        None => -1,
    }
}
fn assess(v: &Value) -> &'static str {
    let ty = kind(v);
    if v["pending"] == true {
        return "RESTART";
    }
    if ty == 0 {
        return "DISABLED";
    }
    if !matches!(ty, 1 | 2 | 3 | 7 | 10) {
        return "UNKNOWN";
    }
    if v["accessible"] == false {
        return "DIRECTORY";
    }
    if let (Some(free), Some(ram)) = (v["free_mib"].as_u64(), v["ram_mib"].as_u64())
        && (free == 0 || ty == 1 && free < ram.saturating_add(1))
    {
        return "SPACE";
    }
    if v["failures"].as_array().is_some_and(|r| !r.is_empty()) {
        return "VOLMGR";
    }
    if v["accessible"] != true
        || v["free_mib"].is_null()
        || v["pagefiles"].is_null()
        || v["pending"].is_null()
        || v["failures"].is_null()
    {
        return "UNKNOWN";
    }
    let Some(pf) = v["pagefiles"].as_array() else {
        return "UNKNOWN";
    };
    let sys = pf
        .iter()
        .filter(|p| p["system"] == true)
        .filter_map(|p| p["size"].as_u64())
        .max()
        .unwrap_or(0);
    if sys == 0 && v["dedicated"] == "" {
        return "NO_BOOT_PAGEFILE";
    }
    match ty {
        3 if sys >= 2 => "READY",
        1 if v["ram_mib"]
            .as_u64()
            .is_some_and(|n| sys >= n.saturating_add(257)) =>
        {
            "READY"
        }
        _ => "PAGEFILE_UNCERTAIN",
    }
}
fn label(k: i32, ru: bool) -> &'static str {
    let (r, e) = match k {
        0 => ("Отключена", "Disabled"),
        1 => ("Полный", "Complete"),
        2 => ("Ядро", "Kernel"),
        3 => ("Малый", "Small"),
        7 => ("Автоматический", "Automatic"),
        10 => ("Активная память", "Active"),
        _ => ("Неизвестно", "Unknown"),
    };
    if ru { r } else { e }
}
fn detail(key: &str, ru: bool) -> &'static str {
    let (r, e) = match key {
        "DISABLED" => ("Запись отключена", "Recording disabled"),
        "RESTART" => ("Требуется перезагрузка", "Restart required"),
        "DIRECTORY" => (
            "Проверьте каталог назначения",
            "Check the destination directory",
        ),
        "SPACE" => ("Недостаточно места", "Insufficient free space"),
        "NO_BOOT_PAGEFILE" => (
            "Активный файл подкачки на системном томе не найден",
            "No active system volume paging file found",
        ),
        "PAGEFILE_UNCERTAIN" => (
            "Достаточность файла подкачки зависит от нагрузки и типа дампа",
            "Pagefile sufficiency depends on workload and dump type",
        ),
        "VOLMGR" => (
            "Проверьте ошибки записи volmgr за 30 дней",
            "Review volmgr failures in the last 30 days",
        ),
        "READY" => (
            "Базовые условия выполнены. Запись не гарантирована",
            "Basic conditions met. Recording is not guaranteed",
        ),
        _ => ("Проверка неполна", "Coverage incomplete"),
    };
    if ru { r } else { e }
}
impl Manager {
    pub(super) fn recording_ui(&mut self, ui: &mut Ui, ru: bool, idle: bool) {
        let t = |a, b| if ru { a } else { b };
        ui.separator();
        ui.strong(t(
            "Готовность Windows к записи дампов",
            "Windows Crash Dump Readiness",
        ));
        if ui
            .add_enabled(
                idle,
                egui::Button::new(t("Проверить готовность", "Check readiness")),
            )
            .clicked()
        {
            self.tools.inspect(ui.ctx(), 0)
        }
        let Some(v) = self.tools.readiness.clone() else {
            return;
        };
        let state = v["assessment"].as_str().unwrap_or("UNKNOWN");
        ui.colored_label(
            if state == "READY" {
                Color32::LIGHT_GREEN
            } else {
                Color32::GOLD
            },
            detail(state, ru),
        );
        let value = |s: &str| match &v[s] {
            Value::Null => "—".into(),
            Value::Bool(true) => t("Да", "Yes").to_owned(),
            Value::Bool(false) => t("Нет", "No").to_owned(),
            Value::Number(n) => n.to_string(),
            x => x.as_str().unwrap_or("—").to_string(),
        };
        ui.label(format!(
            "{} · {} · {} {} MiB · {} {}",
            label(kind(&v), ru),
            value("verified_at"),
            t("Свободно", "Free"),
            value("free_mib"),
            t("Каталог доступен", "Directory available"),
            value("accessible")
        ));
        ui.label(format!(
            "{} {} · {} {} · {} {}",
            t("Подкачка управляется системой", "System-managed pagefile"),
            value("managed"),
            t("Автоперезагрузка", "Automatic restart"),
            value("auto"),
            t("Перезапись", "Overwrite"),
            value("overwrite")
        ));
        for p in v["pagefiles"].as_array().into_iter().flatten() {
            ui.label(format!(
                "{} {} MiB",
                p["volume"].as_str().unwrap_or("?"),
                p["size"]
            ));
        }
        ui.label(format!("{} · {}", value("file"), value("mini")));
        ui.collapsing(
            t("Параметры и события записи", "Recording details and events"),
            |ui| {
                ui.label(format!(
                    "DedicatedDumpFile {} · DumpFileSize {} · AlwaysKeepMemoryDump {}",
                    value("dedicated"),
                    value("dedicated_mib"),
                    value("keep")
                ));
                if let Some(items) = v["failures"].as_array() {
                    ui.label(format!("volmgr · 30 d · {} (max 50)", items.len()));
                    for row in items {
                        ui.label(row.as_str().unwrap_or("—"));
                    }
                } else {
                    ui.label("volmgr · —");
                }
            },
        );
        if !self.tools.storage_note.is_empty() {
            ui.label(format!(
                "{} · {}",
                self.tools.storage_note,
                t(
                    "Изменение проверено. Перезагрузка вручную",
                    "Change verified. Restart manually"
                )
            ));
        }
        if ui
            .add_enabled(
                idle,
                egui::Button::new(t("Настроить запись дампов", "Configure Crash Dumps")),
            )
            .clicked()
        {
            self.tools.config = true;
            self.tools.proposal =
                if v["managed"] == true && v["free_mib"].as_u64().is_some_and(|free| free > 1024) {
                    7
                } else {
                    3
                };
        }
        if self.tools.config {
            ui.group(|ui|{
 if v["managed"]!=true || v["free_mib"].as_u64().is_none_or(|free| free<=1024) {
 ui.label(t("Рекомендация · малый дамп. Место ограничено или системное управление подкачкой не подтверждено.","Consider a small dump. Space is limited or automatic pagefile management is unconfirmed."));
 }else{
 ui.label(t("Рекомендация · автоматический дамп. Windows управляет файлом подкачки. Проверьте доступность каталога и запас места.","Consider an automatic dump. Windows manages paging. Verify the destination and available space."));
 }
 ui.label(t("Автоматический дамп подходит для диагностики ядра при системном управлении подкачкой. При нехватке места рассмотрите малый дамп.","Automatic suits kernel diagnostics with system-managed paging. Consider a small dump if space is limited."));
 ui.horizontal_wrapped(|ui|{ui.label(format!("{} →",label(kind(&v),ru)));for i in [7,2,3,1,10]{ui.selectable_value(&mut self.tools.proposal,i,label(i as i32,ru));}});
 let next=self.tools.proposal;
 ui.label(format!("CrashDumpEnabled {} → {} · FilterPages {} → {}",value("type"),if next==10{1}else{next},value("filter"),u8::from(next==10)));
 let space=match next{1=>v["ram_mib"].as_u64().map(|n|format!("{} MiB",n+257)).unwrap_or_else(||"RAM + 257 MiB".into()),3=>"≥ 2 MiB".into(),_=>t("Зависит от использования памяти","Depends on memory usage").to_owned()};
 ui.label(format!("{} · {space}",t("Подкачка","Paging")));
 let mut preview=v.clone();
 preview["type"]=if next==10{1}else{next}.into();
 preview["filter"]=u8::from(next==10).into();
 let estimate=match next{1=>v["ram_mib"].as_u64().map(|n|format!("RAM + 1 MiB ≈ {} MiB",n+1)).unwrap_or_else(||"RAM + 1 MiB".into()), 3=>t("малый файл при каждом сбое","one small file per crash").into(),_=>t("зависит от занятой памяти","depends on memory in use").into()};
 ui.label(format!("{} · {estimate}",t("Место на диске","Disk space")));
 if next!=3 && kind(&v)==3 || next==3 && kind(&v)!=3 {ui.label(t("Изменится каталог назначения. После применения повторите проверку.","Destination changes. Recheck after applying."));}
 else if assess(&preview)!="READY"{ui.colored_label(Color32::GOLD,detail(assess(&preview),ru));}
 ui.weak(t("Дампы могут содержать конфиденциальные данные. Изменится только тип дампа. После проверки значений перезагрузите ПК вручную.","Dumps may contain private data. Only the dump type changes. Restart manually after verification."));
 ui.horizontal_wrapped(|ui|{
 let undo=v["undo"]==true;
 if ui.add_enabled(idle&&!undo,egui::Button::new(t("Применить","Apply"))).clicked(){self.tools.inspect(ui.ctx(),next as i32);self.tools.config=false}
 if undo&&ui.add_enabled(idle,egui::Button::new(t("Вернуть предыдущие настройки","Restore previous configuration"))).clicked(){self.tools.inspect(ui.ctx(),-1);self.tools.config=false}
 if ui.button(t("Отмена","Cancel")).clicked(){self.tools.config=false;}
 });
 });
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dump_specific_requirements() {
        let mut v = serde_json::json!({"type":3,"pending":false,"dedicated":"","accessible":true,"pagefiles":[{"size":16,"system":true}],"ram_mib":8192,"free_mib":16384,"failures":[]});
        assert_eq!(assess(&v), "READY");
        v["type"] = 1.into();
        assert_ne!(assess(&v), "READY");
        v["pagefiles"][0]["size"] = 8449.into();
        assert_eq!(assess(&v), "READY");
        v["filter"] = 1.into();
        assert_eq!(kind(&v), 10);
        assert_eq!(assess(&v), "PAGEFILE_UNCERTAIN");
        v["type"] = 0.into();
        assert_eq!(assess(&v), "DISABLED");
        v["type"] = 7.into();
        v["accessible"] = Value::Null;
        assert_eq!(assess(&v), "UNKNOWN");
    }
    #[test]
    #[ignore = "local, read-only"]
    fn native_dump_readiness() {
        let v = read(0, "").unwrap();
        println!(
            "kind={} state={} free={} managed={}",
            kind(&v),
            v["assessment"],
            v["free_mib"],
            v["managed"]
        );
    }
}
