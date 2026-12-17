use super::*;

#[derive(Clone, Debug, Default)]
pub(crate) struct Panel {
    pub rows: Vec<Row>,
    pub loading: bool,
    pub has_snapshot: bool,
    pub error: bool,
    pub working: bool,
    pub status: &'static str,
    pub detail: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct Row {
    pub alert: u8,
    pub index: u32,
    pub model: String,
    pub detail: String,
    pub volumes: String,
    pub temperature: String,
    pub status: &'static str,
    pub tone: crate::ui::vm::Tone,
    pub media: &'static str,
    pub selected: bool,
}

impl Window {
    pub fn panel(&self, ru: bool) -> Panel {
        use crate::ui::vm::Tone;
        let s = self.snapshot.as_ref();
        let choose = self.selected_disk().map(|x| x.index);
        let mut rows = Vec::new();
        if let Some(s) = s {
            for d in &s.disks {
                let v: Vec<_> = s
                    .volumes
                    .iter()
                    .filter(|v| {
                        v.disk_index == Some(d.index)
                            && matches!(
                                v.mapping.as_str(),
                                "PARTITION_GUID" | "NATIVE_SINGLE_EXTENT"
                            )
                    })
                    .filter(|v| !v.letter.is_empty())
                    .map(|v| format!("{}:", v.letter))
                    .collect();
                let h = d.key.as_ref().and_then(|key| self.health.get(key));
                let (status, tone) = match h {
                    _ if self.rating(d) >= 4 => (tr(ru, "Внимание", "Attention"), Tone::Error),
                    Some(_) if self.rating(d) >= 2 => {
                        (tr(ru, "Проверить", "Inspect"), Tone::Warning)
                    }
                    Some(h) if h.status == "OK" && self.inventory_error.is_some() => {
                        (tr(ru, "Устарело", "Stale"), Tone::Warning)
                    }
                    Some(h) if h.status == "OK" => ("SMART", Tone::Success),
                    Some(h) if h.status == "ACCESS_DENIED" => {
                        (tr(ru, "Нужны права", "Permission"), Tone::Warning)
                    }
                    Some(h)
                        if h.status == "UNSUPPORTED"
                            || h.detail.as_deref() == Some("SMART_PROVIDER_UNSUPPORTED") =>
                    {
                        (tr(ru, "Нет поддержки", "Unsupported"), Tone::Idle)
                    }
                    Some(_) => (tr(ru, "Нет ответа", "No response"), Tone::Warning),
                    None if d.key.is_none() => (tr(ru, "Не определён", "Unverified"), Tone::Idle),
                    None => (tr(ru, "Опрос…", "Reading…"), Tone::Idle),
                };
                let model = if d.model.trim().is_empty() {
                    tr(ru, "Без модели", "Unnamed").to_owned()
                } else {
                    d.model.clone()
                };
                rows.push(Row {
                    alert: self.rating(d),
                    index: d.index,
                    model: model.clone(),
                    detail: format!(
                        "{} {} · {} · {} · {}",
                        tr(ru, "Диск", "Disk"),
                        d.index,
                        model,
                        d.bus,
                        v.join(" ")
                    ),
                    volumes: if v.is_empty() {
                        "—".into()
                    } else {
                        v.join(" ")
                    },
                    temperature: h.and_then(|h| h.temperature_c).map_or_else(
                        || tr(ru, "Нет данных", "No data").into(),
                        |v| format!("{v:.0} °C"),
                    ),
                    status,
                    tone,
                    media: match d.media {
                        Media::Hdd => "HDD",
                        Media::Ssd if d.bus == "NVMe" => "M.2",
                        Media::Ssd => "SSD",
                        _ => "?",
                    },
                    selected: choose == Some(d.index),
                });
            }
        }
        let issues = self.inventory_issues();
        let status = if self.inventory_loading() {
            tr(ru, "Обнаружение накопителей…", "Detecting drives…")
        } else if self.inventory_error.is_some() && !rows.is_empty() {
            tr(ru, "Последние доступные данные", "Last available inventory")
        } else if let Some(error) = &self.inventory_error {
            if error.contains("ACCESS_DENIED") {
                tr(
                    ru,
                    "Недостаточно прав для чтения",
                    "Permission denied while reading drives",
                )
            } else if error.contains("TIMEOUT") {
                tr(ru, "Истекло время обнаружения", "Drive discovery timed out")
            } else if error.contains("UNAVAILABLE") {
                tr(
                    ru,
                    "Источник инвентаря недоступен",
                    "Inventory source unavailable",
                )
            } else {
                tr(ru, "Ошибка получения инвентаря", "Drive inventory error")
            }
        } else if s.is_none() {
            tr(ru, "Список ожидает проверки", "Inventory pending")
        } else if rows.is_empty() {
            tr(ru, "Накопители не обнаружены", "No drives detected")
        } else if !issues.is_empty() {
            tr(ru, "Частичные сведения", "Partial inventory")
        } else if self.health_rx.is_some() {
            tr(ru, "Получение SMART…", "Reading SMART…")
        } else {
            tr(ru, "Инвентарь получен", "Inventory available")
        };
        Panel {
            rows,
            loading: self.inventory_loading(),
            has_snapshot: s.is_some(),
            error: self.inventory_error.is_some(),
            working: self.running() || self.monitor.running(),
            status,
            detail: (!issues.is_empty()).then(|| issues.join("\n")),
        }
    }

    pub fn inventory_loading(&self) -> bool {
        self.inventory_rx.is_some()
    }

    pub fn busy_read(&self) -> bool {
        self.inventory_loading() || self.health_rx.is_some() || self.intel.job.is_some()
    }

    fn inventory_issues(&self) -> Vec<&str> {
        self.inventory_error
            .iter()
            .map(String::as_str)
            .chain(self.snapshot.iter().flat_map(|s| {
                s.warnings
                    .iter()
                    .map(String::as_str)
                    .filter(|line| !line.starts_with("SOURCE:WINDOWS_NATIVE_STORAGE:"))
            }))
            .collect()
    }

    pub fn inventory_journal(&self) -> String {
        let disks = self.snapshot.as_ref().map_or(0, |s| s.disks.len());
        let volumes = self.snapshot.as_ref().map_or(0, |s| s.volumes.len());
        let ssds = self.benchmark_candidates().unwrap_or_default();
        let blocked = ssds
            .iter()
            .filter(|d| d.volume.as_ref().is_none_or(|v| !v.writable))
            .map(|d| format!("Disk {}: target unavailable", d.disk.index))
            .collect::<Vec<_>>();
        let coverage = if self.inventory_error.is_some() {
            if self.snapshot.is_some() {
                "STALE"
            } else {
                "ERROR"
            }
        } else if !self.inventory_issues().is_empty() {
            "PARTIAL"
        } else if disks == 0 {
            "EMPTY"
        } else {
            "COLLECTED"
        };
        let b5 = if ssds.is_empty() {
            "NO_SSD"
        } else if blocked.len() == ssds.len() {
            "BLOCKED"
        } else {
            "TARGET_AVAILABLE"
        };
        let sources = self
            .snapshot
            .as_ref()
            .and_then(|s| {
                s.warnings
                    .iter()
                    .find(|line| line.starts_with("SOURCE:WINDOWS_NATIVE_STORAGE:"))
            })
            .map_or("Windows Storage", |native| native.as_str());
        format!(
            "Storage · {sources} · {coverage} B4 · {b5} B5 · disks {disks} · volumes {volumes} · SSD {} · {} ms{}",
            ssds.len(),
            self.inventory_elapsed_ms,
            self.inventory_issues()
                .into_iter()
                .map(str::to_owned)
                .chain(blocked)
                .fold(String::new(), |mut text, note| {
                    text.push_str(" · ");
                    text.push_str(&note);
                    text
                })
        )
    }

    pub fn inventory_evidence(&self) -> crate::report_package::EvidenceFile {
        let storage = self.snapshot.as_ref().map(|s| serde_json::json!({
            "captured_at": s.at,
            "disks": s.disks.iter().map(|disk| serde_json::json!({
                "index": disk.index, "model": disk.model, "bus": disk.bus, "capacity_bytes": disk.size,
                "media": disk.media, "health_state": disk.health_state, "firmware":disk.firmware, "identity_sha256":disk.fingerprint(),
            })).collect::<Vec<_>>(),
            "volumes": s.volumes.iter().map(|v| serde_json::json!({
                "disk_index": v.disk_index, "letter": v.letter, "filesystem": v.fs,
                "free_bytes": v.free, "mapping": v.mapping, "ready": v.ready,
            })).collect::<Vec<_>>(),
            "warnings": s.warnings,
        }));
        let evidence = serde_json::json!({
            "format": "windiag.storage_inventory/1",
            "summary": self.inventory_journal(),
            "inventory": storage,
        });
        crate::report_package::EvidenceFile::new(
            "Storage_Inventory.json",
            serde_json::to_vec_pretty(&evidence).unwrap_or_default(),
        )
    }

    pub fn take_snapshot_export(&mut self) -> Option<Vec<crate::report_package::EvidenceFile>> {
        if !std::mem::take(&mut self.export_requested) {
            return None;
        }
        let disk = self.selected_disk()?;
        let s = self.snapshot.as_ref()?;
        let facts = serde_json::json!({
            "format":"windiag.storage/1",
            "captured_at":s.at,
            "disk":disk,
            "volumes":s.volumes.iter().filter(|v|v.disk_index==Some(disk.index)).collect::<Vec<_>>(),
            "health":disk.key.as_ref().and_then(|k|self.health.get(k)),
            "trim_settings":s.trim_policy,
            "windows_settings":s.settings,
            "warnings":s.warnings,
        });
        let label = format!("Storage_Inventory_Disk_{}.json", disk.index);
        Some(vec![crate::report_package::EvidenceFile::new(
            label,
            serde_json::to_vec_pretty(&facts).ok()?,
        )])
    }
}

fn tr(ru: bool, a: &'static str, b: &'static str) -> &'static str {
    if ru { a } else { b }
}
