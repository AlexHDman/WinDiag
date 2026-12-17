impl WinStateDiagApp {
    fn poll_drive_optimizer(&mut self, ctx: &egui::Context) {
        if let Some(files)=self.drive_optimizer.pump_storage(){
            self.contribute_evidence("intellistorage","IntelliStorage 3.0",files);
        }
        if let Some(receipt) = self.drive_optimizer.pump() {
            self.contribute_evidence("drive_optimization", "SSD / NVMe", receipt.files());
        }
        let revision = self.drive_optimizer.inventory_revision();
        if revision != 0
            && self.drive_inventory_applied != Some(revision)
            && !self.benchmark_is_running()
        {
            let candidates = self
                .drive_optimizer
                .benchmark_candidates()
                .unwrap_or_default();
            let had_choice = self.ssd_selected < self.ssd_candidates.len()
                && self.drive_inventory_applied.is_some();
            let selected = self
                .selected_ssd_candidate()
                .filter(|c| !c.disk.serial.trim().is_empty())
                .map(|c| storage_topology::physical_disk_identity(&c.disk));
            let keep = selected.as_ref().and_then(|id| {
                let mut matches = candidates
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| storage_topology::physical_disk_identity(&c.disk) == *id);
                let (index, _) = matches.next()?;
                matches.next().is_none().then_some(index)
            });
            self.drive_inventory_applied = Some(revision);
            self.apply_disk_candidates(candidates);
            push_journal(&mut self.journal, self.drive_optimizer.inventory_journal());
            if let Some(index) = keep {
                self.ssd_selected = index;
                if let Some(c) = self.selected_ssd_candidate()
                    && let Ok(path) = storage_topology::benchmark_target_dir(c)
                {
                    self.benchmark_path = path.display().to_string();
                }
            } else if had_choice {
                self.ssd_selected = self.ssd_candidates.len();
            }
        }

        if !self.drive_inventory_receipts.is_empty()
            && revision != 0
            && !self.drive_optimizer.inventory_loading()
        {
            let evidence = self.drive_optimizer.inventory_evidence();
            for package in std::mem::take(&mut self.drive_inventory_receipts) {
                self.contribute_evidence_to(package, "Storage inventory", vec![evidence.clone()]);
            }
        }

        if self.page == Page::Hardware && self.reference.is_none() && !cfg!(test) {
            self.drive_optimizer.ensure_inventory(&self.language_pref_dir);
            for sample in self.nvme_health.values() {
                self.drive_optimizer.seed_nvme(sample);
            }
            for a in self.ata_scan.iter().flatten() {
                self.drive_optimizer.seed_ata(&a.physical_identity,a.index,&a.model,&a.captured_at,&a.smart);
            }
            if self.ata_rx.is_none() && self.nvme_rx.is_none() {
                self.drive_optimizer.refresh_health();
            }
        }
        if self.drive_optimizer.arranging() || self.drive_optimizer.running() || self.drive_optimizer.observing() || self.drive_optimizer.busy_read() {
            ctx.request_repaint_after(Duration::from_millis(130));
        }
    }

    fn drive_optimizer_window(&mut self, ctx: &egui::Context) {
        if !self.drive_optimizer.open { return; }
        let other_work = self.other_report_work_busy()
            || self.cleanup_mutating()
            || self.maintenance.mutating()
            || self.repair_center.plan.is_some();
        for c in &self.ssd_candidates{
            if let Some((r,duration,_))=self.ssd_results.get(&storage_topology::physical_disk_identity(&c.disk)){
                self.drive_optimizer.link_performance(&c.disk,format!("B5 · R {:.1} / W {:.1} MiB/s · {:.2} s",r.summary_read_mib_s,r.summary_write_mib_s,duration));
            }
        }
        let elevated = crate::repair::elevated();
        if self.drive_optimizer.show(ctx,self.language == Language::Ru,elevated,other_work)
            && self.reference.is_none() && !cfg!(test) && self.drive_optimizer.dispatch(elevated,other_work)
        {
            self.begin_operation(false);
            self.claim_package("drive_optimization");
        }
        if let Some(d)=self.drive_optimizer.take_target()&&let Some(idx)=self.ssd_candidates.iter().position(|c|c.disk.index==d.index&&storage_topology::physical_disk_identity(&c.disk)==storage_topology::physical_disk_identity(&d)&&storage_topology::benchmark_target_dir(c).is_ok()){
            self.select_ssd_disk(idx);self.drive_optimizer.open=false;
        }
        if self.drive_optimizer.take_storage_claim(){self.begin_operation(false);self.claim_package("intellistorage");}
        if let Some(files) = self.drive_optimizer.take_snapshot_export() {
            self.begin_operation(false);
            self.claim_package("drive_snapshot");
            self.contribute_evidence("drive_snapshot","SMART / NVMe",files);
        }
    }
}
