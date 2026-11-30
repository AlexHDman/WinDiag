//! Slow native CIM/Storage queries run only inside their own supervised worker.
use powerlab_core::{
    ipc::{self, Group, Metric, MetricState},
    json::Json,
};
use std::{
    io::Read,
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
const SCRIPT: &str = include_str!("windows_facts.ps1");
pub struct Facts {
    section: String,
    last: Option<Instant>,
    rows: Vec<Metric>,
}
impl Facts {
    pub fn new(section: &str) -> Self {
        Self {
            section: section.into(),
            last: None,
            rows: vec![],
        }
    }
    pub fn metrics(&mut self, now: u64) -> Vec<Metric> {
        let ttl = if self.section == "facts" {
            Duration::from_secs(3600)
        } else {
            Duration::from_secs(30)
        };
        if self.last.is_none_or(|t| t.elapsed() >= ttl) {
            self.rows = match read(&self.section) {
                Ok(rows) => rows,
                Err(reason) => {
                    let mut m = Metric::unavailable(
                        &format!("{}.query", self.section),
                        &self.section,
                        Group::System,
                        "",
                        MetricState::Error,
                        reason,
                        "Windows/CIM",
                    );
                    m.timestamp_ms = now;
                    vec![m]
                }
            };
            self.last = Some(Instant::now());
        }
        self.rows.clone() // Original source timestamp is retained for cached facts.
    }
}
fn read(section: &str) -> Result<Vec<Metric>, String> {
    let mut system = [0u16; 32768];
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let n = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if n == 0 || n >= system.len() {
        return Err("GetSystemDirectoryW failed".into());
    }
    let exe = std::path::PathBuf::from(String::from_utf16_lossy(&system[..n]))
        .join("WindowsPowerShell/v1.0/powershell.exe");
    let code = format!("$PowerLabSection='{section}';\n{SCRIPT}");
    let mut child = Command::new(exe)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &code,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(0x0800_0000)
        .spawn()
        .map_err(|e| format!("Windows facts start: {e}"))?;
    let errpipe = child.stderr.take().ok_or("stderr missing")?;
    let errors = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = errpipe.take(65537).read_to_end(&mut b);
        b
    });
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .ok_or("stdout missing")?
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 1_048_576 {
        let _ = child.kill();
        return Err("Windows facts exceeded 1 MiB limit".into());
    }
    let status = child.wait().map_err(|e| e.to_string())?; // Bounded by parent supervisor, including the entire job.
    let errors = errors.join().map_err(|_| "stderr reader failed")?;
    if !status.success() || bytes.is_empty() {
        return Err(format!(
            "Windows facts exit {}; output bytes={}; stderr={}",
            status,
            bytes.len(),
            String::from_utf8_lossy(&errors)
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| "Windows facts output was not UTF-8")?;
    let root =
        Json::parse(text.trim_start_matches('\u{feff}').trim()).map_err(|e| e.to_string())?;
    let rows = root
        .as_object()
        .and_then(|o| o.iter().find(|(k, _)| k == "metrics"))
        .and_then(|(_, v)| v.as_array())
        .ok_or("facts metrics missing")?;
    if rows.len() > 2000 {
        return Err("facts metric count exceeds limit".into());
    }
    rows.iter()
        .map(|v| ipc::metric_from_json(v).map_err(|e| e.to_string()))
        .collect()
}
