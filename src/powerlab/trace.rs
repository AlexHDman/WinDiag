//! Opt-in, local acceptance trace. Normal monitoring creates no trace file.
use powerlab_core::{ipc::Sample, json::Json as J};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::Write,
    path::PathBuf,
};

const MAX_BYTES: usize = 24 * 1024 * 1024;

#[derive(Default)]
pub(super) struct Trace {
    file: Option<File>,
    initialized: bool,
    bytes: usize,
    last_drawn: BTreeMap<&'static str, (u64, u32)>,
}

impl Trace {
    fn enabled(&mut self) -> bool {
        if !self.initialized {
            self.initialized = true;
            if !cfg!(test)
                && let Some(path) = std::env::var_os("WINDIAG_POWERLAB_TRACE").map(PathBuf::from)
                && path.is_absolute()
            {
                // A trace is scoped to one launched instance and keeps any earlier evidence.
                self.file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .ok();
            }
        }
        self.file.is_some()
    }

    fn record(&mut self, fields: Vec<(String, J)>) {
        let line = J::Object(fields).render();
        let bytes = line.len() + 1;
        if bytes > MAX_BYTES.saturating_sub(self.bytes)
            || self
                .file
                .as_mut()
                .is_none_or(|file| writeln!(file, "{line}").is_err())
        {
            self.file = None;
        } else {
            self.bytes += bytes;
        }
    }

    pub(super) fn sample(&mut self, frame: &Sample, generation: u64) {
        if !self.enabled() {
            return;
        }
        let readings = frame
            .metrics
            .iter()
            .map(|metric| {
                J::Object(vec![
                    ("id".into(), J::str(&metric.id)),
                    ("unit".into(), J::str(&metric.unit)),
                    ("ts".into(), J::Float(metric.timestamp_ms as f64)),
                    ("value".into(), metric.value.map_or(J::Null, J::Float)),
                    ("state".into(), J::str(metric.state.as_str())),
                ])
            })
            .collect();
        self.record(vec![
            ("event".into(), J::str("sample")),
            ("frame_ms".into(), J::Float(frame.timestamp_ms as f64)),
            ("at_ms".into(), J::Float(super::channels::now_ms() as f64)),
            ("window_ms".into(), J::Float(frame.window_ms)),
            ("generation".into(), J::Float(generation as f64)),
            ("index".into(), J::int(i64::from(frame.index))),
            ("readings".into(), J::Array(readings)),
        ]);
    }

    pub(super) fn visible_window(
        &mut self,
        surface: &'static str,
        frame: &Sample,
        generation: u64,
        caption: &str,
    ) {
        let identity = (generation, frame.index);
        if !self.enabled() || self.last_drawn.get(surface) == Some(&identity) {
            return;
        }
        self.last_drawn.insert(surface, identity);
        self.record(vec![
            ("event".into(), J::str(surface)),
            ("frame_ms".into(), J::Float(frame.timestamp_ms as f64)),
            ("at_ms".into(), J::Float(super::channels::now_ms() as f64)),
            ("generation".into(), J::Float(generation as f64)),
            ("index".into(), J::int(i64::from(frame.index))),
            ("caption".into(), J::str(caption)),
        ]);
    }
}
