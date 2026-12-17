//! Explicit, one-run FULL option. Never infer consent from a saved B5 target.
use super::*;
use std::collections::VecDeque;
use storage_topology::{DiskCandidate, PhysicalDiskInfo};

pub(super) fn identifier(d: &PhysicalDiskInfo) -> Option<String> {
    (!d.serial.trim().is_empty())
        .then(|| {
            crate::content_hash::sha256(storage_topology::physical_disk_identity(d).as_bytes()).ok()
        })
        .flatten()
}
#[derive(Default)]
pub(super) struct Plan {
    selected: Vec<DiskCandidate>,
    draft: Vec<DiskCandidate>,
    pub(super) open: bool,
    queue: VecDeque<DiskCandidate>,
    owner: Option<SharedPackage>,
    total: usize,
    current: Option<String>,
}
impl Plan {
    #[cfg(test)]
    pub(super) fn seed_qa(&mut self, c: &DiskCandidate) {
        self.current = Some(c.disk.model.clone());
        self.total = 1;
    }
    pub(super) fn busy(&self) -> bool {
        self.owner.is_some()
    }
}

impl WinStateDiagApp {
    pub(super) fn prepare_disk_plan(&mut self) {
        let plan = &mut self.disk_plan;
        if self.mode == DiagnosticMode::Full && !plan.selected.is_empty() {
            plan.queue = std::mem::take(&mut plan.selected).into();
            plan.total = plan.queue.len();
            plan.owner = Some(Arc::clone(&self.package));
        }
    }
    pub(super) fn log_attempt(
        &mut self,
        package: &SharedPackage,
        c: &DiskCandidate,
        status: &str,
        cause: &str,
    ) {
        let id = crate::repair::operation_id();
        let record = serde_json::json!({"schema":"windiag.benchmark_attempt/1","id":id,
            "captured_at":local_iso(sysinfo::local_time()),"physical_disk_index":c.disk.index,
            "model":c.disk.model,"physical_id_sha256":identifier(&c.disk),"status":status,"reason":cause});
        self.contribute_evidence_to(
            Arc::clone(package),
            "SSD / NVMe",
            vec![EvidenceFile::new(
                format!("Benchmark_Attempt_{id}.json"),
                record.to_string().into_bytes(),
            )],
        );
        push_journal(
            &mut self.journal,
            format!("SSD #{} · {status} · {cause}", c.disk.index),
        );
    }
    pub(super) fn advance_disk_plan(&mut self) {
        let Some(owner) = self.disk_plan.owner.clone() else {
            return;
        };
        if self.is_running()
            || self.benchmark_is_running()
            || self.session_zip_job.is_some()
            || self.nvme_rx.is_some()
            || self.ata_rx.is_some()
            || self.drive_optimizer.busy_read()
            || self.drive_optimizer.running()
            || self.repair_busy()
            || self.repair_center.rx.is_some()
            || self.reliability_ui.rx.is_some()
            || !matches!(self.hardware, HardwareViewState::Idle)
        {
            return;
        }
        self.disk_plan.current = None;
        while let Some(target) = self.disk_plan.queue.pop_front() {
            if !Arc::ptr_eq(&owner, &self.package)
                || !matches!(self.state, RunState::Done { .. })
                || self.exit_request.is_some()
            {
                self.log_attempt(&owner, &target, "SKIPPED", "SESSION_INCOMPLETE");
                continue;
            }
            let choice = self.ssd_candidates.iter().position(|x| {
                x.disk == target.disk
                    && x.volume == target.volume
                    && storage_topology::benchmark_target_dir(x).is_ok()
            });
            let eligible = self
                .drive_optimizer
                .test_targets()
                .iter()
                .any(|(i, _, ok)| *i == target.disk.index && *ok);
            if let Some(index) = choice.filter(|_| eligible) {
                self.select_ssd_disk(index);
                self.claim_package("storage");
                self.retest_identity = None;
                if self.launch_benchmark() {
                    self.disk_plan.current = Some(target.disk.model);
                    return;
                }
            }
            self.log_attempt(&owner, &target, "SKIPPED", "DEVICE_CHANGED_OR_UNAVAILABLE");
        }
        self.disk_plan.owner = None;
    }
    pub(super) fn disk_plan_window(&mut self, ctx: &egui::Context) {
        let ru = self.language == Language::Ru;
        let t = |a, b| if ru { a } else { b };
        let id = egui::Id::new("full.disk.selection");
        let n = self.disk_plan.selected.len();
        ctx.data_mut(|d| d.insert_temp(id, (n > 0, n)));
        if let Some((_, edit)) = ctx.data_mut(|d| d.remove_temp::<(bool, bool)>(id.with("change")))
            && !self.is_running()
            && !self.disk_plan.busy()
        {
            if edit {
                self.drive_optimizer
                    .ensure_inventory(&self.language_pref_dir);
                self.disk_plan.draft = self.disk_plan.selected.clone();
                self.disk_plan.open = true;
            } else {
                self.disk_plan.selected.clear()
            }
        }
        if self.disk_plan.open {
            let rows = self.drive_optimizer.test_targets();
            let candidates = self
                .drive_optimizer
                .benchmark_candidates()
                .unwrap_or_default();
            let mut apply = false;
            let mut close = false;
            let response=egui::Modal::new(id.with("dialog")).show(ctx,|ui|{
                ui.set_width((ctx.content_rect().width()-60.).clamp(260.,630.));
                ui.heading(t("Выбрать диски","Select disks"));
                ui.label(t("После полной диагностики · временный файл 512 МиБ · запись и чтение по очереди. Только SSD с подтверждённым SMART.","After FULL · 512 MiB temporary file · sequential writes and reads. Verified SSDs only."));
                if rows.is_empty(){ui.label(self.drive_optimizer.inventory_journal());}
                egui::ScrollArea::vertical().max_height(ctx.content_rect().height()*0.5).show(ui,|ui|{
                    for (i,label,ok) in rows{
                        let c=candidates.iter().find(|x| x.disk.index==i && storage_topology::benchmark_target_dir(x).is_ok());
                        let Some(c)=c.filter(|_|ok) else{ui.weak(format!("{label} · {}",t("Недоступно","Unavailable")));continue};
                        let mut on=self.disk_plan.draft.iter().any(|x|x.disk==c.disk && x.volume==c.volume);
                        if ui.checkbox(&mut on,format!("{label} → {}",c.volume.as_ref().map(|v|v.mount_point.as_str()).unwrap_or(""))).changed(){
                            self.disk_plan.draft.retain(|x|x.disk.index!=i && identifier(&x.disk)!=identifier(&c.disk));
                            if on{self.disk_plan.draft.push(c.clone())}
                        }
                    }
                });
                ui.horizontal_wrapped(|ui|{
                    ui.label(format!("{} {}",t("Выбрано","Selected"),self.disk_plan.draft.len()));
                    apply=ui.add_enabled(!self.drive_optimizer.inventory_loading(),egui::Button::new(t("Применить","Apply"))).clicked();
                    close=ui.button(t("Отмена","Cancel")).clicked();
                });
            });
            if apply {
                self.disk_plan.selected = std::mem::take(&mut self.disk_plan.draft);
            }
            if close || apply || response.should_close() {
                self.disk_plan.open = false;
            }
        }
        if let Some(name) = &self.disk_plan.current {
            let mut cancel = false;
            egui::Window::new(t(
                "Тест производительности дисков",
                "Disk performance benchmark",
            ))
            .resizable(false)
            .collapsible(false)
            .show(ctx, |ui| {
                ui.label(format!(
                    "{} / {} · {}",
                    self.disk_plan.total - self.disk_plan.queue.len(),
                    self.disk_plan.total,
                    name
                ));
                if let BenchmarkUiState::Running { progress, .. } = &self.benchmark_state {
                    let label = match progress {
                        DiagnosticProgress::PassRead { pass, total } => {
                            format!("{} {pass}/{total}", t("Чтение", "Read"))
                        }
                        DiagnosticProgress::PassWrite { pass, total } => {
                            format!("{} {pass}/{total}", t("Запись", "Write"))
                        }
                        _ => t("Подготовка или проверка", "Preparing or verifying").to_string(),
                    };
                    ui.label(label);
                } else {
                    ui.label(t("Повторная проверка", "Recheck"));
                }
                cancel = ui
                    .button(t("Отменить текущий тест", "Cancel current test"))
                    .clicked();
            });
            if cancel {
                self.apply(Action::BenchmarkCancel)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_plan_checks_consent_selection_and_device_swap() {
        let mut app = WinStateDiagApp::default();
        app.drive_optimizer.seed_single_nvme_fixture_142();
        app.apply_disk_candidates(app.drive_optimizer.benchmark_candidates().unwrap());
        app.disk_plan.selected = app.ssd_candidates.clone();
        app.mode = DiagnosticMode::Standard;
        app.prepare_disk_plan();
        assert!(!app.disk_plan.busy());
        app.mode = DiagnosticMode::Full;
        app.prepare_disk_plan();
        assert!(
            app.disk_plan.busy()
                && app.disk_plan.selected.is_empty()
                && app.other_report_work_busy()
        );
        assert_eq!(app.disk_plan.queue.len(), 1);
        let target = &app.disk_plan.queue[0];
        assert!(app.drive_optimizer.test_targets()[0].2);
        assert_eq!(target.volume.as_ref().unwrap().mount_point, "C:\\");
        app.ssd_candidates[0].disk.serial.push('X');
        assert_ne!(app.ssd_candidates[0].disk, target.disk);
    }
}
