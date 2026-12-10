struct SensorEvidence {
    package: SharedPackage,
    session: SessionIdentity,
    operation: Option<String>,
    generation: u64,
    requested_at_ms: u64,
    sealed_at_ms: Option<u64>,
    wait_until: Instant,
    sealed_journal: Option<Vec<String>>,
    sealed_capture: Option<sensors::Snapshot>,
    saved: bool,
}

impl WinStateDiagApp {
    fn start_sensor_read(&mut self, evidence: bool) {
        if self.reference.is_some() {
            return;
        }
        self.request_collector("sensors");
        if !cfg!(test) && !self.powerlab.owns_reader() && self.powerlab.error().is_none() {
            self.powerlab.pending = true;
        }
        if self.powerlab.samples() > 0 {
            self.sensors = Some(self.powerlab.b3_snapshot());
        }
        if evidence {
            let generation = if self.powerlab.running() {
                self.powerlab.generation()
            } else {
                self.powerlab.next_generation()
            };
            self.request_sensor_evidence(generation);
        }
    }

    fn request_sensor_evidence(&mut self, generation: u64) {
        let Some(session) = self.session_identity() else {
            return;
        };
        let operation = report_package::lock(&self.package).markdown_operation_id();
        if let Some(request) = self.sensor_reports.iter_mut().find(|r| {
            !r.saved && r.operation == operation && Arc::ptr_eq(&r.package, &self.package)
        }) {
            request.generation = request.generation.max(generation);
            return;
        }
        self.sensor_reports.push(SensorEvidence {
            package: Arc::clone(&self.package),
            session,
            operation,
            generation,
            requested_at_ms: sensor_stream_now_ms(),
            sealed_at_ms: None,
            // A fast diagnostic can finish before the protected reader has finished discovery.
            wait_until: Instant::now() + Duration::from_secs(24),
            sealed_journal: None,
            sealed_capture: None,
            saved: false,
        });
    }

    fn seal_sensor_session(&mut self) {
        let sealed_at_ms = sensor_stream_now_ms();
        let journal = self.journal.entries.iter().map(SessionJournal::technical_line)
            .collect::<Vec<_>>();
        for request in &mut self.sensor_reports {
            if Arc::ptr_eq(&request.package, &self.package) && request.sealed_journal.is_none() {
                request.sealed_at_ms = Some(sealed_at_ms);
                request.sealed_journal = Some(journal.clone());
                if !request.saved {
                    request.sealed_capture = self.powerlab.completed_capture_for_session(
                        request.generation,
                        request.requested_at_ms,
                        request.sealed_at_ms,
                    );
                }
            }
        }
    }

    fn accept_sensors(&mut self, snap: sensors::Snapshot) {
        for request in &mut self.sensor_reports {
            if request.saved {
                continue;
            }
            if let Some(snapshot) = self.powerlab.completed_capture_for_session(
                request.generation,
                request.requested_at_ms,
                request.sealed_at_ms,
            ) {
                request.sealed_capture = Some(snapshot);
            }
        }
        self.sensors_error = self
            .powerlab
            .error()
            .map(str::to_owned)
            .or_else(|| snap.failure_reason());
        self.sensors = Some(snap);
    }

    /// Capture just before publication, or defer while the first hardware sample is pending.
    fn prepare_sensor_package(&mut self, package: &SharedPackage) -> bool {
        let Some(index) = self
            .sensor_reports
            .iter()
            .position(|r| !r.saved && Arc::ptr_eq(&r.package, package))
        else {
            return true;
        };
        let request = &self.sensor_reports[index];
        let current = Arc::ptr_eq(package, &self.package);
        let mut snapshot = if current {
            self.powerlab.completed_capture_for_session(
                request.generation,
                request.requested_at_ms,
                request.sealed_at_ms,
            )
        } else {
            request.sealed_capture.clone()
        };
        if (snapshot.is_none() || (current && self.powerlab.waiting()))
            && Instant::now() < request.wait_until
        {
            return false;
        }
        if snapshot.is_none() {
            snapshot = Some(self.initializing_sensor_snapshot(index));
        }
        let snapshot = snapshot.expect("capture or explicit coverage result");
        let snapshot = if current { self.add_storage_temperatures(snapshot) } else { snapshot };
        self.save_sensor_package(index, snapshot);
        true
    }

    fn initializing_sensor_snapshot(&self, index: usize) -> sensors::Snapshot {
        use powerlab_core::json::Json as J;
        let request = &self.sensor_reports[index];
        let status = self.powerlab.b3_snapshot();
        let runtime_error = self.powerlab.error();
        let mut providers = status.providers;
        if providers.is_empty() {
            providers.push(sensors::ProviderReport {
                provider: sensors::Provider::CollectorRuntime,
                state: if runtime_error.is_some() {
                    sensors::ProviderState::ProviderError
                } else {
                    sensors::ProviderState::Partial
                },
                detail: runtime_error.map_or_else(
                    || "INITIALIZING: no eligible completed sample before the bounded report wait".into(),
                    |reason| format!("PowerLab initialization failed: {reason}"),
                ),
            });
        } else if let Some(reason) = runtime_error {
            for provider in &mut providers {
                if provider.provider == sensors::Provider::CollectorRuntime {
                    provider.state = sensors::ProviderState::ProviderError;
                    provider.detail = format!("PowerLab initialization failed: {reason}");
                }
            }
        } else {
            for provider in &mut providers {
                if provider.provider == sensors::Provider::CollectorRuntime {
                    provider.state = sensors::ProviderState::Partial;
                    provider.detail = format!(
                        "INITIALIZING: no eligible completed sample before the bounded report wait; {}",
                        provider.detail
                    );
                }
            }
        }
        sensors::Snapshot {
            interval_ms: 3000,
            providers,
            hardware_metadata: Some(J::Object(vec![
                ("owner".into(), J::str("WinDiag PowerLab shared stream")),
                ("collection_phase".into(), J::str("INITIALIZING")),
                ("session_id".into(), J::str(&request.session.session_id)),
                ("requested_generation".into(), J::int(request.generation as i64)),
                ("requested_at_unix_ms".into(), J::Float(request.requested_at_ms as f64)),
                ("sealed_at_unix_ms".into(), request.sealed_at_ms.map_or(J::Null, |v| J::Float(v as f64))),
                ("reason".into(), J::str("No full sample window could be attributed to this diagnostic session")),
            ]).render()),
            ..Default::default()
        }
    }

    fn save_sensor_package(&mut self, index: usize, mut snapshot: sensors::Snapshot) {
        use powerlab_core::json::Json as J;
        let request = &self.sensor_reports[index];
        let shared = Arc::clone(&request.package);
        let session = request.session.clone();
        let current = Arc::ptr_eq(&shared, &self.package);
        let mut metadata = snapshot.hardware_metadata.as_deref()
            .and_then(|s| J::parse(s).ok()).unwrap_or(J::Object(Vec::new()));
        if let J::Object(fields) = &mut metadata {
            let set_once = |fields: &mut Vec<(String, J)>, key: &str, value: J| {
                if !fields.iter().any(|(name, _)| name == key) {
                    fields.push((key.into(), value));
                }
            };
            set_once(fields, "session_id", J::str(&session.session_id));
            if let Some(operation) = &request.operation {
                set_once(fields, "operation_id", J::str(operation));
            }
            set_once(
                fields,
                "requested_generation",
                J::int(request.generation as i64),
            );
            set_once(
                fields,
                "requested_at_unix_ms",
                J::Float(request.requested_at_ms as f64),
            );
            set_once(
                fields,
                "sealed_at_unix_ms",
                request.sealed_at_ms.map_or(J::Null, |v| J::Float(v as f64)),
            );
            if !fields.iter().any(|(key, _)| key == "collection_phase") {
                let initializing = snapshot.providers.iter().any(|p| p.detail.starts_with("INITIALIZING:"));
                let phase = if !snapshot.sensors.is_empty() { "MEASURED" } else if initializing { "INITIALIZING" } else { "UNAVAILABLE" };
                fields.push(("collection_phase".into(), J::str(phase)));
            }
        }
        snapshot.hardware_metadata = Some(metadata.render());
        let frame_id = crate::content_hash::sha256(sensors::to_json(&snapshot).as_bytes()).ok();
        if let (Some(frame_id), J::Object(fields)) = (&frame_id, &mut metadata) {
            fields.push(("frame_id".into(), J::str(frame_id)));
            snapshot.hardware_metadata = Some(metadata.render());
        }

        let d = i18n::t(self.language);
        let name = format!("{}{}", sensors::EVIDENCE_PREFIX, evidence_stamp(sysinfo::local_time()));
        let files = vec![
            EvidenceFile::new(format!("{name}.txt"), self.sensors_details_text(&snapshot).into_bytes()),
            EvidenceFile::new(format!("{name}.json"), sensors::to_json(&snapshot).into_bytes()),
            EvidenceFile::new(
                "Sensor_Snapshot.json",
                serde_json::to_vec_pretty(&serde_json::json!({
                    "format":"windiag.sensor_snapshot_index/1",
                    "session_id":session.session_id,
                    "captured_at":snapshot.captured_at,
                     "frame_id":frame_id,
                    "channels":snapshot.sensors.len(),
                    "sample_metadata":snapshot.hardware_metadata.as_deref().and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok()),
                })).unwrap_or_default(),
            ),
        ];
        let mut package = report_package::lock(&shared);
        if package.session().is_none_or(|owner| owner.session_id != session.session_id) {
            return;
        }
        let created = package.final_zip().is_none();
        if current {
            let (system, hardware) = self.state_codes();
            package.set_states(&system, &hardware);
            package.set_state_reasons(self.state_reasons());
        }
        let result = package.contribute_with_markdown_scope(
            &session.client,
            &session.computer,
            &identity_date(sysinfo::local_time()),
            files,
            request.operation.clone(),
        );
        drop(package);
        let summary = sensors::summarize(&snapshot.sensors);
        let message = format!(
            "{} · session={} · {}",
            d.journal_sensors_fmt.replace("{state}", snapshot.state().code())
                .replace("{power}", summary.power_status().code()),
            session.session_id,
            snapshot.captured_at,
        );
        let outcome = match result {
            Ok((zip, _)) => {
                if created && current { self.report_opened = false; }
                d.journal_module_added_fmt.replace("{module}", d.module_sensors)
                    .replace("{path}", &display_report_path(&zip))
            }
            Err(error) => format!("[ERROR] {}: {error}", d.module_sensors),
        };
        let request = &mut self.sensor_reports[index];
        request.saved = true;
        if let Some(journal) = &mut request.sealed_journal {
            let time = sysinfo::local_time().hms();
            journal.extend([format!("{time}  {message}"), format!("{time}  {outcome}")]);
        } else if current {
            push_journal(&mut self.journal, message);
            push_journal(&mut self.journal, outcome);
        }
    }
}

fn sensor_stream_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::powerlab::{MONITOR_INTERVAL, fixture_sample};
    use crate::report_package::{SessionPackage, read_zip};
    use std::sync::Mutex;

    fn app_in(tag: &str, session_id: &str) -> (WinStateDiagApp, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "wsd-v120-sensor-{}-{}-{}",
            std::process::id(),
            sensor_stream_now_ms(),
            tag,
        ));
        std::fs::create_dir_all(&root).unwrap();
        let mut app = WinStateDiagApp::default();
        app.client_name = "Sanitized fixture".into();
        app.computer_name = "SENSOR-TEST".into();
        app.reports_root = root.join("Reports");
        app.package = Arc::new(Mutex::new(SessionPackage::for_exe_dir(&root)));
        report_package::lock(&app.package).bind_session(SessionIdentity::new(
            session_id,
            &app.client_name,
            &app.computer_name,
        ));
        app.state = RunState::Done {
            zip_path: root.join("not-published.zip"),
        };
        (app, root)
    }

    fn sample(timestamp_ms: u64, window_ms: f64, warmup: bool, watts: f64) -> powerlab_core::ipc::Sample {
        let mut sample = fixture_sample();
        sample.timestamp_ms = timestamp_ms;
        sample.window_ms = window_ms;
        sample.elapsed_ms = window_ms;
        sample.warmup = warmup;
        sample.metrics[0].timestamp_ms = timestamp_ms;
        sample.metrics[0].value = Some(watts);
        sample
    }

    fn with_nuvoton_channels(
        mut sample: powerlab_core::ipc::Sample,
    ) -> powerlab_core::ipc::Sample {
        for (index, label, value) in [
            (0, "+12 V", 12.1),
            (1, "+5 V", 5.0),
            (2, "Vcore", 1.1),
            (3, "DIMM", 1.2),
            (4, "AVCC3", 3.3),
            (5, "+3V Standby", 3.3),
            (6, "AVSB", 3.2),
            (7, "VIN8", 1.0),
            (8, "VIN9", 1.0),
        ] {
            let id = format!("/lpc/nct6687d/0/voltage/{index}");
            let mut metric = powerlab_core::ipc::Metric::measured(
                &id,
                label,
                powerlab_core::ipc::Group::Motherboard,
                "V",
                value,
                "LibreHardwareMonitor",
            );
            metric.timestamp_ms = sample.timestamp_ms;
            metric.hardware = Some("Nuvoton NCT6687D".into());
            metric.sensor = Some(format!("voltage/{index}"));
            sample.metrics.push(metric);
        }
        sample
    }

    fn report_sensor_json(package: &SharedPackage) -> (std::path::PathBuf, String) {
        let zip = report_package::lock(package).final_zip().expect("session ZIP");
        let files = read_zip(&zip).unwrap();
        let evidence = files
            .iter()
            .find(|file| file.name.starts_with(sensors::EVIDENCE_PREFIX) && file.name.ends_with(".json"))
            .expect("sensor JSON in ZIP");
        (zip, String::from_utf8(evidence.bytes.clone()).unwrap())
    }

    #[test]
    fn warmup_does_not_publish_zip_and_first_full_frame_is_exported() {
        let (mut app, root) = app_in("warmup", "warmup-session");
        app.request_sensor_evidence(1);
        let dispatched_at = sensor_stream_now_ms().saturating_sub(5_000);
        app.sensor_reports[0].requested_at_ms = dispatched_at;

        let now = sensor_stream_now_ms();
        app.powerlab.replay_sample_in_generation(1, sample(now, 3000.0, true, 20.0));
        app.accept_sensors(app.powerlab.b3_snapshot());
        app.finalize_report_if_idle();
        assert!(app.report_busy(), "evidence remains pending during warmup");
        assert!(!app.sensor_reports[0].saved);
        assert!(report_package::lock(&app.package).final_zip().is_none());

        let now = sensor_stream_now_ms();
        app.powerlab.replay_sample_in_generation(
            1,
            with_nuvoton_channels(sample(now, 3000.0, false, 81.0)),
        );
        app.accept_sensors(app.powerlab.b3_snapshot());
        assert!(app.sensor_reports[0].sealed_capture.is_some());
        app.finalize_report_if_idle();

        let (zip, evidence) = report_sensor_json(&app.package);
        assert!(evidence.contains("warmup-session"));
        assert!(evidence.contains("sample_generation"));
        assert!(evidence.contains("sample_window_start_ms"));
        assert!(evidence.contains("3000"));
        for index in 0..9 {
            assert!(
                evidence.contains(&format!("/lpc/nct6687d/0/voltage/{index}")),
                "ZIP sensor JSON omitted Nuvoton voltage channel {index}"
            );
        }
        assert!(evidence.contains("AVCC3"));
        assert!(!app.report_busy());
        assert!(zip.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rollover_in_flight_frame_and_journal_stay_with_dispatch_session() {
        let (mut app, root) = app_in("rollover", "old-session");
        let old_package = Arc::clone(&app.package);
        push_journal(&mut app.journal, "old-session old-session-marker".into());
        app.request_sensor_evidence(1);
        app.sensor_reports[0].requested_at_ms = sensor_stream_now_ms().saturating_sub(10_000);

        app.seal_sensor_session();
        let sealed_at = app.sensor_reports[0].sealed_at_ms.unwrap();
        let next_identity = SessionIdentity::new("new-session", "Sanitized fixture", "SENSOR-TEST");
        let next = report_package::lock(&old_package).successor(next_identity);
        app.package = Arc::new(Mutex::new(next));
        app.request_sensor_evidence(1);
        let new_request_at = app.sensor_reports[1].requested_at_ms;
        push_journal(&mut app.journal, "new-session-marker".into());

        std::thread::sleep(Duration::from_millis(3));
        let in_flight_at = sensor_stream_now_ms();
        app.powerlab.replay_sample_in_generation(
            1,
            sample(in_flight_at, 3000.0, false, 79.0),
        );
        app.accept_sensors(app.powerlab.b3_snapshot());
        assert!(in_flight_at.saturating_sub(3000) <= sealed_at);
        assert!(app.sensor_reports[0].sealed_capture.is_some(), "old request accepts its in-flight window");
        assert!(app.sensor_reports[1].sealed_capture.is_none(), "new request rejects a window that began before dispatch");
        assert!(app.powerlab.completed_capture_for_session(1, new_request_at, None).is_none());

        app.finalize_report_if_idle();
        let (old_zip, old_json) = report_sensor_json(&old_package);
        assert!(old_json.contains("old-session"));
        assert!(!old_json.contains("new-session"));
        let old_files = read_zip(&old_zip).unwrap();
        let old_journal = old_files.iter().find(|f| f.name.ends_with("Session_Journal.txt"))
            .map(|f| String::from_utf8_lossy(&f.bytes).into_owned())
            .unwrap_or_default();
        assert!(old_journal.contains("old-session-marker"));
        assert!(!old_journal.contains("new-session-marker"));
        assert!(report_package::lock(&app.package).final_zip().is_none());

        std::thread::sleep(Duration::from_millis(3));
        let next_at = sensor_stream_now_ms();
        app.powerlab.replay_sample_in_generation(1, sample(next_at, 0.0, false, 83.0));
        app.accept_sensors(app.powerlab.b3_snapshot());
        assert!(app.sensor_reports.iter().any(|request|
            request.session.session_id == "new-session" && request.sealed_capture.is_some()));
        app.finalize_report_if_idle();
        let (new_zip, new_json) = report_sensor_json(&app.package);
        assert!(new_json.contains("new-session"));
        assert!(!new_json.contains("old-session"));
        assert!(new_zip.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn report_manifest_refresh_waits_while_sensor_evidence_is_unresolved() {
        let (mut app, root) = app_in("manifest-wait", "pending-session");
        app.request_sensor_evidence(1);
        app.manifest_states_dirty = true;
        app.sync_manifest_states();
        assert!(app.report_busy());
        assert!(app.manifest_states_dirty, "manifest waits for the bound sensor evidence");
        assert!(report_package::lock(&app.package).final_zip().is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn exported_sensor_cadence_is_three_seconds() {
        assert_eq!(MONITOR_INTERVAL, Duration::from_secs(3));
    }

    #[test]
    fn zip_uses_the_latest_eligible_frame_and_keeps_distinct_ite_slots() {
        use powerlab_core::{ipc::{Group, Metric}, json::Json};
        let (mut app, root) = app_in("ite", "ite-session");
        app.request_sensor_evidence(1);
        let now = sensor_stream_now_ms();
        app.sensor_reports[0].requested_at_ms = now - 10_000;
        app.powerlab.replay_sample_in_generation(1, sample(now - 6_000, 1000.0, false, 44.0));
        let mut latest = sample(now - 3_000, 3000.0, false, 53.0);
        for (device, unit, value) in [
            ("/lpc/it8689e/0", "V", 1.2),
            ("/lpc/it87952e/1", "RPM", 812.0),
        ] {
            let sensor = format!("{device}/channel/0");
            let mut metric = Metric::measured(&sensor, "Same label · Input 1", Group::Motherboard,
                unit, value, "LibreHardwareMonitor");
            metric.hardware = Some(device.into());
            metric.sensor = Some(sensor);
            metric.timestamp_ms = latest.timestamp_ms - 250;
            latest.metrics.push(metric);
        }
        app.powerlab.replay_sample_in_generation(1, latest.clone());
        app.accept_sensors(app.powerlab.b3_snapshot());
        app.finalize_report_if_idle();
        let (_, evidence) = report_sensor_json(&app.package);
        let snapshot = Json::parse(&evidence).unwrap();
        let metadata = snapshot.get("hardware_support").unwrap();
        assert_eq!(metadata.get("sample_timestamp_ms").and_then(|ts| ts.as_int()), Some(latest.timestamp_ms as i64));
        let metrics = metadata.get("metrics").and_then(|v| v.as_array()).unwrap();
        for metric in &latest.metrics {
            let expected = powerlab_core::ipc::metric_to_json(metric).render();
            assert!(metrics.iter().any(|value| value.render() == expected),
                "ZIP did not preserve the exact reading for {}", metric.id);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn aida_exports_the_visible_powerlab_sample_and_keeps_session_boundaries() {
        use powerlab_core::json::Json;
        let (mut app, root) = app_in("aida", "aida-session");
        app.apply(Action::SetPage(Page::Hardware));
        assert!(!app.powerlab.open);
        app.request_sensor_evidence(1);
        let now = sensor_stream_now_ms();
        app.sensor_reports[0].requested_at_ms = now - 8_000;

        let mut frame = sample(now - 500, 3000.0, false, 61.0);
        crate::powerlab::add_fixture_readings(&mut frame, 175);
        assert_eq!(frame.timestamp_ms, now - 325);
        assert_eq!(frame.window_ms, 3175.0);

        app.powerlab.replay_sample_in_generation(1, frame.clone());
        let snap = app.powerlab.b3_snapshot();
        let mut optional_failure = snap.clone();
        optional_failure.providers.push(sensors::ProviderReport {
            provider: sensors::Provider::Aida64,
            state: sensors::ProviderState::ProviderError,
            detail: "Sensor block temporarily unreadable".into(),
        });
        assert!(optional_failure.failure_reason().is_none(), "an external provider cannot invalidate native data");

        let mut b3 = Vec::new();
        assert!(append_aida_b3(&snap, &mut b3));
        app.accept_sensors(snap.clone());
        let vm = app.sensors_vm();
        assert!(vm.aida.as_ref().unwrap().connected);
        assert!(vm.cooling.iter().any(|row| row.value.starts_with("956 ") && row.origin.contains("FCHA4")));
        assert!(vm.cooling.iter().any(|row| row.value.starts_with("1062 ") && row.origin.contains("FWPUMP")));
        assert!(vm.board_voltages.iter().any(|row| row.value.starts_with("1.436 ") && row.origin.contains("VVDD2")));
        for id in ["TDIMMTS2", "TDIMMTS4"] {
            assert!(vm.dimm_temperatures.iter().any(|row| row.origin.contains(id)));
        }
        assert_ne!(vm.dimm_temperatures[0].origin, vm.dimm_temperatures[1].origin);
        app.apply(Action::ShowSensorDetails);
        assert!(app.sensors_details_open);
        assert!(!app.powerlab.open);
        assert!(b3.iter().any(|row| row.label == "+12 V · AIDA64"));
        assert!(b3.iter().any(|row| row.label == "CPU Package · AIDA64"));
        assert!(!b3.iter().any(|row| row.label.contains("TDP")));
        assert_eq!(sensors::summarize(&snap.sensors).mismatches.len(), 0);

        let shown = Json::parse(&app.powerlab.presentation_receipt()).unwrap();
        let aida_readings = frame.metrics.iter().filter(|metric| metric.source == "AIDA64");
        assert_eq!(aida_readings.clone().count(), 10);
        for metric in aida_readings.clone() {
            let row = shown.as_array().unwrap().iter()
                .find(|row| row.get("id").and_then(|v| v.as_str()) == Some(&metric.id))
                .expect("PowerLab presents each published channel");
            assert_eq!(row.get("timestamp_ms").and_then(|v| v.as_int()), Some(metric.timestamp_ms as i64));
            assert_eq!(row.get("raw_value").and_then(|v| v.as_f64()), metric.value);
        }

        app.accept_sensors(snap);
        app.finalize_report_if_idle();
        let (_, evidence) = report_sensor_json(&app.package);
        let json = Json::parse(&evidence).unwrap();
        let metadata = json.get("hardware_support").unwrap();
        let metrics = metadata.get("metrics").and_then(|v| v.as_array()).unwrap();
        assert_eq!(metadata.get("sample_timestamp_ms").and_then(|v| v.as_int()), Some(frame.timestamp_ms as i64));
        assert_eq!(metadata.get("session_id").and_then(|v| v.as_str()), Some("aida-session"));
        for metric in aida_readings {
            let expected = powerlab_core::ipc::metric_to_json(metric).render();
            assert!(metrics.iter().any(|value| value.render() == expected), "ZIP dropped {}", metric.id);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

}
