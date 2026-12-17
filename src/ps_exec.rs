//! Shared helpers to run read-only collectors (PowerShell scripts and
//! command-line tools such as cdb.exe) hidden, inside this WinStateDiag's
//! own process tree, with a hard time limit (v0.4.4).

use std::io::Read;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Why a collector produced no output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    Spawn(String),
    TimedOut,
    Io(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Spawn(e) => write!(f, "could not start: {e}"),
            RunError::TimedOut => write!(f, "timed out"),
            RunError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

/// `-EncodedCommand` payload: base64 of the UTF-16LE script.
pub fn encoded_command(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64_bytes(&bytes)
}

fn base64_bytes(bytes: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Runs `cmd` (stdout captured, stdin/stderr closed) and returns its stdout.
/// The process tree is killed when `timeout` expires.
pub fn run_capture(cmd: Command, timeout: Duration) -> Result<Vec<u8>, RunError> {
    run_capture_with_cancel(cmd, timeout, &std::sync::atomic::AtomicBool::new(false))
}

fn run_capture_with_cancel(
    mut cmd: Command,
    timeout: Duration,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<Vec<u8>, RunError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut guard =
        crate::engine::ProcessGuard::spawn(cmd).map_err(|e| RunError::Spawn(e.to_string()))?;
    let Some(mut stdout) = guard.child_mut().stdout.take() else {
        return Err(RunError::Io("no stdout".into()));
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let result = stdout.read_to_end(&mut buf).map(|_| buf);
        let _ = tx.send(result);
    });
    let waited = guard.wait_or_cancel(cancel, Some(timeout));
    drop(guard);
    match waited {
        Ok(_) => rx
            .recv_timeout(Duration::from_secs(2))
            .map_err(|_| RunError::Io("diagnostic stdout did not close".into()))?
            .map_err(|e| RunError::Io(e.to_string())),
        Err(crate::engine::WaitEnd::TimedOut) => Err(RunError::TimedOut),
        Err(crate::engine::WaitEnd::Cancelled) => {
            Err(RunError::Io("cancelled during shutdown".into()))
        }
        Err(crate::engine::WaitEnd::Io(e)) => Err(RunError::Io(e.to_string())),
    }
}

/// v1.0: like [`run_capture`] (hidden, own process tree, hard timeout) but
/// stdout AND stderr are merged and every line is handed to `observer`
/// while the tool is still running — used for real stage feedback of the
/// cdb analysis and the WinDbg installer (no invented percentages). Returns
/// the complete captured text; on a timeout the partial text is returned
/// with `timed_out = true`.
#[cfg(test)]
pub fn run_capture_observed(
    cmd: Command,
    timeout: Duration,
    observer: impl FnMut(&str) + Send + 'static,
) -> Result<(String, bool), RunError> {
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let (text, exit) = run_capture_observed_controlled(cmd, timeout, &cancel, observer)?;
    Ok((text, !matches!(exit, CaptureExit::Exited(_))))
}

#[derive(Debug)]
pub(crate) enum CaptureExit {
    Exited(std::process::ExitStatus),
    TimedOut,
    Cancelled,
}

pub(crate) fn run_capture_observed_controlled(
    mut cmd: Command,
    timeout: Duration,
    cancel: &std::sync::atomic::AtomicBool,
    mut observer: impl FnMut(&str) + Send + 'static,
) -> Result<(String, CaptureExit), RunError> {
    use std::io::BufRead;
    use std::sync::{Arc, Mutex};
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut guard =
        crate::engine::ProcessGuard::spawn(cmd).map_err(|e| RunError::Spawn(e.to_string()))?;
    let stdout = guard.child_mut().stdout.take();
    let stderr = guard.child_mut().stderr.take();
    let text = Arc::new(Mutex::new(String::new()));
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let mut readers = Vec::new();
    let spawn_reader = |pipe: Box<dyn Read + Send>, tx: std::sync::mpsc::Sender<String>| {
        std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(pipe);
            let mut buf = Vec::new();
            loop {
                let chunk = match reader.fill_buf() {
                    Ok(chunk) if !chunk.is_empty() => chunk,
                    _ => break,
                };
                // Winget can redraw a progress line with only a carriage return.
                let delimiter = chunk.iter().position(|byte| matches!(byte, b'\n' | b'\r'));
                let count = delimiter.map_or(chunk.len(), |index| index + 1);
                buf.extend_from_slice(&chunk[..count]);
                reader.consume(count);
                if delimiter.is_some() {
                    if tx.send(String::from_utf8_lossy(&buf).into_owned()).is_err() {
                        return;
                    }
                    buf.clear();
                }
            }
            if !buf.is_empty() {
                let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
            }
        })
    };
    if let Some(out) = stdout {
        readers.push(spawn_reader(Box::new(out), tx.clone()));
    }
    if let Some(err) = stderr {
        readers.push(spawn_reader(Box::new(err), tx.clone()));
    }
    drop(tx);
    let collected = Arc::clone(&text);
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        for line in rx {
            let message = line.trim_end_matches(['\r', '\n']);
            if !message.trim().is_empty() {
                observer(message);
            }
            if let Ok(mut t) = collected.lock() {
                t.push_str(&line);
            }
        }
        let _ = done_tx.send(());
    });
    let end = guard.wait_or_cancel(cancel, Some(timeout));
    drop(guard);
    // A grandchild that inherited the pipe must never block us: the drain
    // of the remaining output is bounded.
    let _ = done_rx.recv_timeout(Duration::from_secs(5));
    drop(readers);
    let out = text.lock().map(|t| t.clone()).unwrap_or_default();
    match end {
        Ok(status) => Ok((out, CaptureExit::Exited(status))),
        Err(crate::engine::WaitEnd::TimedOut) => Ok((out, CaptureExit::TimedOut)),
        Err(crate::engine::WaitEnd::Cancelled) => Ok((out, CaptureExit::Cancelled)),
        Err(crate::engine::WaitEnd::Io(e)) => Err(RunError::Io(e.to_string())),
    }
}

/// Prepended to every collector script (see [`run_powershell`]).
pub const PS_PRELUDE: &str = "$ProgressPreference = 'SilentlyContinue'; try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }\n";

/// Runs a read-only PowerShell script with `host` (`powershell.exe` on
/// Windows) and returns its stdout as text.
pub fn run_powershell(host: &str, script: &str, timeout: Duration) -> Result<String, RunError> {
    run_powershell_with_cancel(
        host,
        script,
        timeout,
        &std::sync::atomic::AtomicBool::new(false),
    )
}

pub(crate) fn run_powershell_with_cancel(
    host: &str,
    script: &str,
    timeout: Duration,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<String, RunError> {
    // v1.0: UTF-8 output (Cyrillic event / title text was decoded lossily
    // from the OEM code page) and no CLIXML progress records in a hidden,
    // console-less host. Every caller passes a plain script body or an
    // `& { … } -Args` call, never a top-level `param()` block.
    let script = format!("{PS_PRELUDE}{script}");
    let mut cmd = Command::new(host);
    // v1.0: started from a PowerShell 7 session, the inherited
    // PSModulePath points Windows PowerShell 5.1 at PS7's own modules
    // (Microsoft.PowerShell.Security fails to load → Get-AuthenticodeSignature
    // silently missing). The child computes its default path instead.
    cmd.env_remove("PSModulePath");
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
    ])
    .arg(encoded_command(&script));
    run_capture_with_cancel(cmd, timeout, cancel).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Large embedded support scripts remain inside the immutable executable; gzip
/// keeps the Windows command line bounded, without executing a mutable .ps1.
pub fn compact_command(script: &str) -> Result<String, String> {
    use std::io::Write;
    let mut zip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    zip.write_all(format!("{PS_PRELUDE}{script}").as_bytes())
        .map_err(|e| e.to_string())?;
    let data = base64_bytes(&zip.finish().map_err(|e| e.to_string())?);
    let command = format!(
        "$b=[Convert]::FromBase64String('{data}');$m=[IO.MemoryStream]::new($b);$z=[IO.Compression.GZipStream]::new($m,[IO.Compression.CompressionMode]::Decompress);$r=[IO.StreamReader]::new($z,[Text.Encoding]::UTF8);try {{$s=$r.ReadToEnd()}} finally {{$r.Dispose();$z.Dispose();$m.Dispose()}};& ([scriptblock]::Create($s))"
    );
    if command.len() > 28000 {
        return Err("Hardware support command exceeds Windows limit".into());
    }
    Ok(command)
}
pub fn run_powershell_compact(
    host: &str,
    script: &str,
    timeout: Duration,
) -> Result<String, RunError> {
    let mut command = Command::new(host);
    command
        .env_remove("PSModulePath")
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
        .arg(compact_command(script).map_err(RunError::Spawn)?);
    run_capture(command, timeout).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// The line after `marker` in a collector's output (collectors print one
/// `MARKER <json>` line so stray host output never breaks parsing).
pub fn marked_line<'a>(stdout: &'a str, marker: &str) -> Option<&'a str> {
    stdout
        .lines()
        .find_map(|l| l.trim_start_matches('\u{feff}').strip_prefix(marker))
        .map(str::trim)
}

/// PowerShell host for tests: Windows PowerShell on Windows, otherwise
/// `WSD_PWSH` (pwsh) when provided.
#[cfg(test)]
pub fn test_host() -> Option<String> {
    if cfg!(windows) {
        Some("powershell.exe".into())
    } else {
        std::env::var("WSD_PWSH").ok()
    }
}

/// Hardware readers finish their current transaction on EOF. Never force-kill a
/// protected read; a named interlock in the reader prevents another reader.
pub fn run_powershell_hardware(
    host: &str,
    script: &str,
    timeout: Duration,
) -> Result<String, RunError> {
    use std::io::Write;
    let mut cmd = Command::new(host);
    cmd.env_remove("PSModulePath")
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
        .arg(compact_command(script).map_err(RunError::Spawn)?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x09000000);
    }
    let spawned = cmd.spawn();
    #[cfg(windows)]
    let spawned = match spawned {
        Err(e) if e.raw_os_error() == Some(5) => {
            // An enclosing job refuses breakaway: reduce capabilities, never
            // bypass containment or run protected I/O in a killable worker.
            cmd.env("WSD_HARDWARE_RESTRICTED", "1")
                .creation_flags(0x08000000);
            cmd.spawn()
        }
        other => other,
    };
    let mut child = spawned.map_err(|e| RunError::Spawn(e.to_string()))?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| RunError::Io("missing reader stdin".into()))?;
    input
        .write_all(b"start\n")
        .map_err(|e| RunError::Io(e.to_string()))?;
    let output = child
        .stdout
        .take()
        .ok_or_else(|| RunError::Io("missing reader stdout".into()))?;
    let errpipe = child.stderr.take();
    let errors = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(pipe) = errpipe {
            let _ = pipe.take(65536).read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    });
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = output.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes);
        let status = child.wait().and_then(|s| {
            if s.success() {
                Ok(())
            } else {
                Err(std::io::Error::other(format!(
                    "hardware reader exit {s}; {}",
                    errors.join().unwrap_or_default()
                )))
            }
        });

        let result = if bytes.len() > 8 * 1024 * 1024 {
            Err(RunError::Io("sensor output cap exceeded".into()))
        } else {
            read.and(status)
                .map(|_| String::from_utf8_lossy(&bytes).into_owned())
                .map_err(|e| RunError::Io(e.to_string()))
        };
        let _ = tx.send(result);
    });
    let result = rx.recv_timeout(timeout).unwrap_or(Err(RunError::TimedOut));
    drop(input); // EOF requests cooperative stop, including when the GUI is closed.
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_command_is_utf16le_base64() {
        assert_eq!(encoded_command("A"), "QQA=");
        assert_eq!(encoded_command("ab"), "YQBiAA==");
        assert_eq!(encoded_command("abc"), "YQBiAGMA");
    }

    #[test]
    fn observed_capture_streams_every_line_hidden_and_returns_the_text() {
        let Some(host) = test_host() else {
            return;
        };
        let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen = std::sync::Arc::clone(&lines);
        let mut cmd = Command::new(host);
        cmd.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "'one'; [Console]::Error.WriteLine('two'); 'three'",
        ]);
        let (text, timed_out) = run_capture_observed(cmd, Duration::from_secs(60), move |l| {
            seen.lock().unwrap().push(l.to_string());
        })
        .unwrap();
        assert!(!timed_out);
        let got = lines.lock().unwrap().clone();
        for want in ["one", "two", "three"] {
            assert!(got.iter().any(|l| l == want), "{got:?}");
            assert!(text.contains(want));
        }
    }

    #[test]
    fn observed_capture_delivers_carriage_return_progress_before_the_next_line() {
        let Some(host) = test_host() else { return };
        let mut command = Command::new(host);
        command.args([
            "-NoProfile", "-NonInteractive", "-Command",
            "[Console]::Write('first' + [char]13); [Console]::Out.Flush(); Start-Sleep -Milliseconds 1600; [Console]::WriteLine('last')",
        ]);
        let (tx, rx) = std::sync::mpsc::channel();
        let (out, timed_out) =
            run_capture_observed(command, Duration::from_secs(30), move |line| {
                let _ = tx.send((line.to_owned(), std::time::Instant::now()));
            })
            .unwrap();
        assert!(!timed_out);
        let (first, at_first) = rx.try_recv().unwrap();
        let (last, at_last) = rx.try_recv().unwrap();
        assert_eq!((first.as_str(), last.as_str()), ("first", "last"));
        assert!(
            at_last.duration_since(at_first) >= Duration::from_millis(900),
            "{out:?}"
        );
        assert!(out.contains("first\rlast"));
    }

    #[test]
    fn security_cmdlets_load_even_when_started_from_powershell_7() {
        let Some(host) = test_host() else {
            return;
        };
        let out = run_powershell(
            &host,
            "'WSD_S ' + [string](Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue).Name",
            Duration::from_secs(60),
        )
        .unwrap();
        if cfg!(windows) {
            assert_eq!(
                marked_line(&out, "WSD_S "),
                Some("Get-AuthenticodeSignature")
            );
        }
    }

    #[test]
    fn collector_output_is_utf8_cyrillic_intact() {
        let Some(host) = test_host() else {
            return;
        };
        let out = run_powershell(
            &host,
            "'WSD_T ' + [string][char]0x0416 + 'урнал'",
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(marked_line(&out, "WSD_T "), Some("Журнал"), "{out:?}");
        assert!(!out.contains("CLIXML"));
    }

    #[test]
    fn marked_line_finds_the_payload() {
        let out = "noise\n\u{feff}WSD_X {\"a\":1}\nmore";
        assert_eq!(marked_line(out, "WSD_X "), Some("{\"a\":1}"));
        assert_eq!(marked_line(out, "WSD_Y "), None);
    }
}
