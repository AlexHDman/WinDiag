//! A9 is a view of read-only stages, independent of servicing controls.
use super::*;
#[derive(Default)]
pub(super) struct Monitor {
    pub index: Option<usize>,
    pub visible: bool,
    pub minimized: bool,
    pub stop: bool,
    pub pct: Option<f64>,
    pub phase: Option<u8>,
    pub target: String,
    stdout: String,
    stderr: String,
    details: bool,
    samples: std::collections::VecDeque<(f64, f64)>,
    last: Option<Instant>,
    exit: Option<i64>,
    finished: bool,
}
fn stamp(t: u64) -> String {
    format!("{:02}:{:02}", t / 60, t % 60)
}
impl Monitor {
    pub fn track(&mut self, tracker: &ExpcSubStageTracker) {
        if let Some(i @ 10..=12) = tracker.active_index
            && tracker.status[i] == SubStageStatus::Running
            && self.index != Some(i)
        {
            *self = Self {
                index: Some(i),
                visible: self.visible,
                minimized: self.minimized,
                stop: self.stop,
                details: self.visible,
                ..Default::default()
            };
        }
    }
    fn observe(&mut self, t: f64, v: Option<f64>, phase: Option<u8>) {
        let v = v.filter(|x| x.is_finite() && (0.0..=100.).contains(x));
        if self.phase != phase || v < self.pct {
            self.samples.clear();
        }
        self.phase = phase;
        if v != self.pct || self.samples.is_empty() {
            if let Some(p) = v {
                self.samples.push_back((t, p));
                if self.samples.len() > 24 {
                    self.samples.pop_front();
                }
            }
            self.pct = v;
        }
    }
    pub(super) fn eta(&self, t: f64) -> Option<u64> {
        let (t0, p0) = *self.samples.front()?;
        let (t1, p1) = *self.samples.back()?;
        if self.index == Some(12)
            || self.samples.len() < 4
            || t1 - t0 < 8.
            || p1 - p0 < 3.
            || !(5.0..97.).contains(&p1)
            || t - t1 > 12.
            || self.finished
        {
            return None;
        }
        let seconds = (100. - p1) * (t1 - t0) / (p1 - p0);
        (seconds < 86400.).then_some((seconds / 5.).ceil() as u64 * 5)
    }
    pub fn feed(&mut self, line: &str, tracker: &ExpcSubStageTracker) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            return;
        };
        let Some(i) = self.index else { return };
        let label = v["label"].as_str().unwrap_or_default();
        if !label
            .to_ascii_uppercase()
            .starts_with(["SFC", "DISM", "CHKDSK"][i - 10])
        {
            return;
        }
        self.target = label.to_owned();
        let t = tracker.started[i].map_or(0., |s| s.elapsed().as_secs_f64());
        let phase = v["phase"].as_u64().and_then(|p| u8::try_from(p).ok());
        if self.target.starts_with("CHKDSK") && self.phase != phase {
            self.samples.clear()
        }
        self.observe(t, v["pct"].as_f64(), phase);
        self.last = Some(Instant::now());
        self.finished = v["end"].as_bool() == Some(true);
        self.exit = v["code"].as_i64();
        for (k, b) in [("out", &mut self.stdout), ("err", &mut self.stderr)] {
            if let Some(txt) = v[k].as_str() {
                if v["reset"].as_bool() == Some(true) {
                    b.clear()
                }
                b.push_str(txt);
                if b.len() > 512000 {
                    b.drain(..b.ceil_char_boundary(b.len() - 400000));
                }
            }
        }
    }
    pub fn show_output(&mut self) {
        self.visible = true;
        self.details = true;
    }
    pub fn shown(&self) -> Option<u32> {
        self.pct.map(|v| v.round().min(99.) as u32)
    }
    pub fn draw(&mut self, ctx: &egui::Context, tr: &ExpcSubStageTracker, running: bool, ru: bool) {
        let Some(i) = self.index else { return };
        if !self.visible {
            return;
        }
        let t = |a, b| if ru { a } else { b };
        let active = running && tr.status[i] == SubStageStatus::Running;
        let elapsed = tr.durations[i]
            .or_else(|| tr.started[i].map(|s| s.elapsed()))
            .unwrap_or_default();
        let final_ok = tr.status[i] == SubStageStatus::Done;
        let known = self.shown();
        let pct = if final_ok { Some(100) } else { known };
        let name = ["SFC /verifyonly", "DISM /ScanHealth", "CHKDSK"][i - 10];
        let state = if !active {
            if final_ok {
                t("Этап завершён", "Stage completed")
            } else {
                t("Проверка не завершена", "Check incomplete")
            }
        } else if self.stop {
            t(
                "Остановка после текущей проверки",
                "Stopping after current check",
            )
        } else if self.finished || self.pct == Some(100.) {
            t("Обработка результата", "Finalizing")
        } else if self.last.is_some_and(|s| s.elapsed().as_secs() > 12) {
            t(
                "Ожидание нового вывода процесса",
                "Waiting for process output",
            )
        } else {
            t("Выполняется проверка", "Checking")
        };
        let mut hide = false;
        let mut open = true;
        egui::Window::new(t("Ход проверки", "Check progress"))
            .id(egui::Id::new("wd-a9-live"))
            .open(&mut open)
            .movable(true)
            .resizable(true)
            .default_size(egui::vec2(640., 360.))
            .vscroll(true)
            .frame(
                egui::Frame::window(&ctx.global_style())
                    .inner_margin(16)
                    .corner_radius(12)
                    .stroke(egui::Stroke::new(1.5, crate::ui::satin::CYAN)),
            )
            .show(ctx, |ui| {
                ui.set_min_width(200.);
                ui.horizontal_wrapped(|ui| {
                    ui.heading(
                        egui::RichText::new(format!(
                            "A9 · {:02}   {}",
                            i + 1,
                            if self.target.is_empty() {
                                name
                            } else {
                                &self.target
                            }
                        ))
                        .color(crate::ui::satin::CYAN),
                    );
                    if let Some(n) = self.phase {
                        ui.strong(format!("{} {n}", t("Этап", "Phase")));
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(pct.map_or("…".to_owned(), |x| format!("{x}%")))
                            .size(32.),
                    );
                    ui.label(state);
                    if let Some(code) = self.exit {
                        ui.monospace(format!("Exit {code}"));
                    }
                });
                if let Some(p) = pct {
                    let f = ctx.animate_value_with_time(
                        ui.id().with((i, self.phase)),
                        p as f32 / 100.,
                        0.18,
                    );
                    ui.add(egui::ProgressBar::new(f.min(p as f32 / 100.)).desired_height(10.));
                } else if active {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.label(t("Процент пока недоступен", "Percentage not yet available"));
                    });
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "{} {}",
                        t("Прошло", "Elapsed"),
                        stamp(elapsed.as_secs())
                    ));
                    if active {
                        ui.label(format!(
                            "{} {}",
                            t("Осталось", "Remaining"),
                            self.eta(elapsed.as_secs_f64())
                                .map_or_else(|| t("рассчитывается", "estimating").into(), stamp)
                        ));
                    }
                });
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.toggle_value(&mut self.details, t("Подробности", "Details"));
                    if ui.button(t("Копировать", "Copy")).clicked() {
                        ctx.copy_text(format!("{}\n{}", self.stdout, self.stderr))
                    }
                    if active
                        && ui
                            .add_enabled(!self.stop, egui::Button::new(t("Остановить", "Stop")))
                            .clicked()
                    {
                        self.stop = true;
                    }
                    if ui
                        .button(if active {
                            t("Свернуть в A9", "Minimize to A9")
                        } else {
                            t("Закрыть", "Close")
                        })
                        .clicked()
                    {
                        hide = true
                    }
                });
                if self.details {
                    egui::ScrollArea::vertical()
                        .max_height((ctx.content_rect().height() - 300.).clamp(48., 310.))
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            ui.monospace(self.stdout.replace("\r\n", "\n").replace('\r', "\n"));
                            if !self.stderr.is_empty() {
                                ui.monospace(&self.stderr);
                            }
                        });
                }
            });
        if !open || hide {
            self.visible = false;
            self.minimized = active;
        }
        if active {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn input_timer_and_phase_reset() {
        let mut a = Monitor::default();
        let mut t = ExpcSubStageTracker::default();
        t.update(62, EXPC_STEP_LABELS[10]);
        a.track(&t);
        assert!(!a.visible, "A9 must never steal focus");
        for k in 0..5 {
            a.observe(3. * k as f64, Some((10 + k) as f64), None);
        }
        assert!(a.eta(13.).is_some());
        assert!(a.eta(60.).is_none());
        a.visible = false;
        a.minimized = true;
        t.update(80, EXPC_STEP_LABELS[11]);
        a.track(&t);
        assert!(!a.visible);
        a.feed(
            r#"{"label":"DISM /ScanHealth","pct":37.5,"out":"37,5%"}"#,
            &t,
        );
        assert_eq!(a.shown(), Some(38));
        assert_eq!(a.pct, Some(37.5));
        a.observe(0., Some(100.), Some(1));
        assert_eq!(a.shown(), Some(99));
        a.observe(1., None, Some(2));
        assert_eq!(a.shown(), None);
        assert_eq!(a.eta(5.), None)
    }
}
