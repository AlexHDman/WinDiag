//! Measurements are written outside the renderer thread, without diagnostic payloads.
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
    process::Command,
    sync::{OnceLock, mpsc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SESSION_ENV: &str = "WINDIAG_LIFECYCLE_SESSION";
const LOG_LIMIT: u64 = 256 * 1024;
static TRACE: OnceLock<Trace> = OnceLock::new();
static CLEAN_SHUTDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn set_shutdown_complete() {
    CLEAN_SHUTDOWN.store(true, std::sync::atomic::Ordering::Release);
}

pub(crate) fn shutdown_complete() -> bool {
    CLEAN_SHUTDOWN.load(std::sync::atomic::Ordering::Acquire)
}

#[derive(Clone, Copy)]
pub(crate) enum Log {
    Startup,
    Shutdown,
}

impl Log {
    fn file(self) -> &'static str {
        match self {
            Self::Startup => "startup.log",
            Self::Shutdown => "shutdown.log",
        }
    }
}

struct Trace {
    session: String,
    role: &'static str,
    started: Instant,
    tx: mpsc::SyncSender<Message>,
}

enum Message {
    Event(Log, String),
    Checkpoint(&'static str),
    Graphics(String),
    Finish(bool, mpsc::Sender<()>),
}

fn utc_us() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros()
}

fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() < 48 && value.bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

pub(crate) fn begin(role: &'static str, renderer: bool) {
    let started = Instant::now();
    let pid = std::process::id();
    let session = std::env::var(SESSION_ENV)
        .ok()
        .filter(|s| renderer && valid_id(s))
        .unwrap_or_else(|| format!("{}-{pid}", utc_us()));
    let (tx, rx) = mpsc::sync_channel(256);
    let root = crate::app_paths::data_root(Path::new("")).join("Logs");
    let worker_session = session.clone();
    if std::thread::Builder::new()
        .name("lifecycle-log".into())
        .spawn(move || write_loop(&root, &worker_session, renderer, rx))
        .is_ok()
    {
        let _ = TRACE.set(Trace {
            session,
            role,
            started,
            tx,
        });
        event(Log::Startup, "process-entry", "begin", None);
    }
}

pub(crate) fn active() -> bool {
    TRACE.get().is_some()
}

pub(crate) fn graphics_line(line: String) -> bool {
    if let Some(trace) = TRACE.get() {
        let _ = trace.tx.try_send(Message::Graphics(line));
        true
    } else {
        false
    }
}

pub(crate) fn propagate(cmd: &mut Command) {
    if let Some(trace) = TRACE.get() {
        cmd.env(SESSION_ENV, &trace.session);
    }
}

pub(crate) fn event(
    log: Log,
    phase: &'static str,
    status: &'static str,
    elapsed: Option<Duration>,
) {
    let Some(trace) = TRACE.get() else {
        return;
    };
    let timing = elapsed.map_or(String::new(), |t| format!(" duration_us={}", t.as_micros()));
    let line = format!(
        "utc_us={} session={} pid={} role={} since_entry_us={} stage={phase} status={status}{timing}\n",
        utc_us(),
        trace.session,
        std::process::id(),
        trace.role,
        trace.started.elapsed().as_micros(),
    );
    let _ = trace.tx.try_send(Message::Event(log, line));
}

pub(crate) fn mark(log: Log, phase: &'static str) {
    event(log, phase, "observed", None);
}

pub(crate) fn checkpoint(phase: &'static str) {
    if let Some(trace) = TRACE.get() {
        let _ = trace.tx.try_send(Message::Checkpoint(phase));
    }
}

pub(crate) fn measure<T>(log: Log, phase: &'static str, work: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    event(log, phase, "begin", None);
    let result = work();
    event(log, phase, "end", Some(started.elapsed()));
    result
}

pub(crate) fn slow(phase: &'static str, started: Instant) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SLOW_COUNT: AtomicU32 = AtomicU32::new(0);
    let duration = started.elapsed();
    if duration >= Duration::from_millis(100) && SLOW_COUNT.fetch_add(1, Ordering::Relaxed) < 64 {
        event(Log::Startup, phase, "slow", Some(duration));
    }
}

pub(crate) fn finish(clean: bool) {
    if let Some(trace) = TRACE.get() {
        let (tx, rx) = mpsc::channel();
        if trace.tx.try_send(Message::Finish(clean, tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_millis(120));
        }
    }
}

fn write_loop(root: &Path, session: &str, renderer: bool, rx: mpsc::Receiver<Message>) {
    if fs::create_dir_all(root).is_err() {
        return;
    }
    let marker = if renderer {
        record_interrupted(root);
        let pid = std::process::id();
        process_birth(pid).ok().flatten().map(|birth| {
            (
                root.join(format!("lifecycle-{pid}-{session}.active")),
                birth,
            )
        })
    } else {
        None
    };
    let record = |phase| {
        if let Some((path, birth)) = &marker
            && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(file, "{birth} {} {phase}", utc_us());
        }
    };
    if renderer {
        record("renderer-entry");
    }
    for message in rx {
        match message {
            Message::Event(log, line) => {
                let _ = append(root, log, &line, LOG_LIMIT);
            }
            Message::Checkpoint(phase) => record(phase),
            Message::Graphics(line) => {
                let _ = append_named(root, "startup_graphics.log", &line, 512 * 1024, ".old");
            }
            Message::Finish(clean, tx) => {
                if clean && let Some((path, _)) = &marker {
                    record("closed");
                    let _ = fs::remove_file(path);
                }
                let _ = tx.send(());
                break;
            }
        }
    }
}

fn append(root: &Path, log: Log, line: &str, limit: u64) -> io::Result<()> {
    append_named(root, log.file(), line, limit, ".1")
}

pub(crate) fn append_named(
    root: &Path,
    name: &str,
    line: &str,
    limit: u64,
    suffix: &str,
) -> io::Result<()> {
    // Serialize rotation across renderer attempts and concurrent launches.
    #[cfg(windows)]
    let _lock = {
        use std::os::windows::fs::OpenOptionsExt;
        let mut tries = 0;
        loop {
            match OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(root.join("lifecycle.lock"))
            {
                Ok(file) => break file,
                Err(e) if e.raw_os_error() == Some(32) && tries < 4 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
    };
    let path = root.join(name);
    let size = fs::metadata(&path).map_or(0, |meta| meta.len());
    if size != 0 && size + line.len() as u64 > limit {
        fs::rename(&path, root.join(format!("{name}{suffix}")))?;
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(line.as_bytes())
}

fn record_interrupted(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("lifecycle-") && name.ends_with(".active"))
        })
        .take(128)
    {
        let filename = entry.file_name();
        let Some((pid, id)) = filename
            .to_str()
            .and_then(|s| s.strip_prefix("lifecycle-"))
            .and_then(|s| s.strip_suffix(".active"))
            .and_then(|s| s.split_once('-'))
        else {
            continue;
        };
        let Ok(pid) = pid.parse::<u32>() else {
            continue;
        };
        if pid == std::process::id()
            || !valid_id(id)
            || !entry.file_type().is_ok_and(|t| t.is_file())
            || !entry.metadata().is_ok_and(|m| m.len() <= 8192)
        {
            continue;
        }
        let path = entry.path();
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let Some((birth, time, stage)) = content.lines().rev().find_map(|row| {
            let mut fields = row.split_ascii_whitespace();
            let birth = fields.next()?.parse::<u64>().ok()?;
            let time = fields.next()?.parse::<u128>().ok()?;
            let stage = fields.next()?;
            (fields.next().is_none()
                && stage.len() < 64
                && stage.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
            .then_some((birth, time, stage))
        }) else {
            continue;
        };
        // PID reuse is distinguishable from a live renderer. Access denied stays unknown.
        if !matches!(process_birth(pid), Ok(current) if current != Some(birth)) {
            continue;
        }
        if stage != "closed" {
            let line = format!(
                "utc_us={} session={id} pid={pid} stage=previous-session-interrupted last_stage={stage} last_utc_us={time}\n",
                utc_us()
            );
            if append(root, Log::Shutdown, &line, LOG_LIMIT).is_err() {
                continue;
            }
        }
        let _ = fs::remove_file(path);
    }
}

#[cfg(windows)]
fn process_birth(pid: u32) -> io::Result<Option<u64>> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME},
        System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    // SAFETY: read-only process handle, closed once. All outputs are writable.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(87) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let time = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        let error = io::Error::last_os_error();
        CloseHandle(handle);
        if time == 0 {
            Err(error)
        } else if exit.dwHighDateTime != 0 || exit.dwLowDateTime != 0 {
            Ok(None)
        } else {
            Ok(Some(
                (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime),
            ))
        }
    }
}

#[cfg(not(windows))]
fn process_birth(_pid: u32) -> io::Result<Option<u64>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn interrupted_marker_classifies_exited_renderer_without_touching_live_pid() {
        let root =
            std::env::temp_dir().join(format!("windiag-lifecycle-marker-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let status = Command::new("cmd.exe")
            .args(["/D", "/C", "exit", "0"])
            .spawn()
            .unwrap();
        let mut child = status;
        let pid = child.id();
        child.wait().unwrap();
        let expired = root.join(format!("lifecycle-{pid}-123-456.active"));
        let alive = root.join(format!("lifecycle-{}-123-456.active", std::process::id()));
        fs::write(
            &expired,
            "1 123456 finish-markdown
",
        )
        .unwrap();
        fs::write(
            &alive,
            "1 123456 dashboard-ready
",
        )
        .unwrap();
        record_interrupted(&root);
        let recovered = fs::read_to_string(root.join("shutdown.log")).unwrap();
        assert!(
            recovered.contains("stage=previous-session-interrupted last_stage=finish-markdown")
        );
        assert!(!expired.exists());
        assert!(alive.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn lifecycle_logs_keep_one_generation() {
        let root =
            std::env::temp_dir().join(format!("windiag-lifecycle-log-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        for line in ["first\n", "second\n", "third\n", "fourth\n"] {
            append(&root, Log::Startup, line, 9).unwrap();
        }
        assert_eq!(
            fs::read_to_string(root.join("startup.log")).unwrap(),
            "fourth\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("startup.log.1")).unwrap(),
            "third\n"
        );
        assert!(!root.join("shutdown.log").exists());
        fs::remove_dir_all(root).unwrap();
    }
}
