//! PowerLab sampler process.
//!
//! This binary is the **only** component that touches hardware. It reads a small
//! configuration from the command line, writes one JSON message per line to a
//! stream, and reads host commands from another. It is designed to be started,
//! supervised and, when it misbehaves, **terminated** by a parent process: a provider
//! stuck inside a synchronous Windows call cannot be interrupted, so the process
//! boundary is what makes a hang controllable.
//!
//! Nothing here writes to hardware. There is no port I/O, no MSR write, no SMBus
//! transaction, no driver load, and no protected Windows setting is touched.

mod battery;
mod ffi;
mod hostinfo;
#[allow(dead_code)]
mod job;
#[allow(dead_code)] // Retained tested parser; protected helper launch is disabled.
mod lhm;
mod memory;
mod mux;
mod nvml;
mod pdh;
mod provider;
#[allow(dead_code)]
mod supervisor;
mod windows_facts;

use std::io::{BufRead, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use powerlab_core::ipc::{self, HostMessage, Notice, SamplerMessage, PROTOCOL_VERSION};

/// The sampler's own version, reported in `hello` so a stale binary is visible.
const SAMPLER_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION_MAJOR"),
    ".",
    env!("CARGO_PKG_VERSION_MINOR")
);

#[derive(Debug)]
struct Options {
    interval: Duration,
    provider: String,
    /// Zero means "run until the host stops us".
    duration: Duration,
    /// A token the host must echo. A sampler whose token was never attached stays
    /// inert instead of measuring for an unknown reader.
    session_token: String,
    /// How long to wait for the attach before giving up.
    attach_timeout: Duration,
    /// Write the protocol here instead of stdout: a GUI started without a console
    /// has no useful stdout, so the pipe path is always chosen explicitly.
    out_path: Option<String>,
    /// Read host commands here instead of stdin, for the same reason.
    in_path: Option<String>,
    /// Deliberately break one provider. Only the acceptance harness sets this; the
    /// GUI never does.
    fault: Option<String>,
    /// Deliberately hang before the handshake, to exercise the host's startup timeout.
    /// A value of `"never-hello"` makes the sampler inert: it announces nothing and
    /// waits for ever, which is the shape of a provider stuck inside startup.
    hang: Option<String>,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(reason) => {
            // Best effort: even if the host never reads this, the exit code carries
            // the fact that startup failed.
            let _ = writeln!(
                std::io::stdout(),
                "{}",
                ipc::encode_sampler(&SamplerMessage::Fatal {
                    version: PROTOCOL_VERSION,
                    reason,
                })
            );
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let options = parse_args(std::env::args().skip(1))?;

    // The startup-hang fixture: announce nothing and never open a provider, so the
    // host's handshake deadline is what ends this process. This is the fixture for
    // "startup never completes", the one case where a provider is wedged before any
    // sampling could begin.
    if options.hang.as_deref() == Some("never-hello") {
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }

    let mut writer: Box<dyn Write> = match &options.out_path {
        Some(path) => Box::new(
            std::fs::File::create(path)
                .map_err(|err| format!("не удалось создать файл вывода {path}: {err}"))?,
        ),
        None => Box::new(std::io::stdout()),
    };
    let mut reader: Box<dyn BufRead> = match &options.in_path {
        Some(path) => Box::new(std::io::BufReader::new(
            std::fs::File::open(path)
                .map_err(|err| format!("не удалось открыть файл команд {path}: {err}"))?,
        )),
        None => Box::new(std::io::BufReader::new(std::io::stdin())),
    };

    // Announce ourselves before touching hardware, so a host can reject a contract
    // version it does not speak without paying for provider startup.
    send(
        &mut writer,
        &SamplerMessage::Hello {
            version: PROTOCOL_VERSION,
            sampler_version: SAMPLER_VERSION.to_string(),
            session_token: options.session_token.clone(),
            started_ms: provider::now_ms(),
            interval_ms: options.interval.as_millis() as u64,
            kind: if options.fault.is_some() {
                "fault-injection".to_string()
            } else {
                "hardware".to_string()
            },
        },
    )?;

    // Wait for the attach. This is the crash-isolation boundary: if the host died
    // between spawn and attach, the sampler exits instead of polling hardware for a
    // reader that will never arrive.
    //
    // Readiness is about the channel the commands actually come from, not about this
    // process's stdin. With `--in` the commands are a file and stdin may be an unrelated
    // pipe the parent happens to hold open; probing `STD_INPUT_HANDLE` there answers a
    // question about a different stream and reports "nothing waiting" for a file that is
    // not even consulted, so a host that drives the sampler through `--in` never
    // attaches. A file never blocks, so the pipe probe is used for a pipe and skipped
    // for a file.
    let mut commands = CommandChannel::new(options.in_path.is_none());
    let attached = match commands.wait_for_attach(&mut *reader, &options) {
        Ok(attached) => attached,
        Err(reason) => {
            // A handshake that cannot be decoded is reported on the stream the host reads,
            // not on a console it may not have, and the exit code carries the refusal.
            let _ = send(
                &mut writer,
                &SamplerMessage::Fatal {
                    version: PROTOCOL_VERSION,
                    reason,
                },
            );
            return Ok(ExitCode::from(2));
        }
    };
    if !attached {
        send(
            &mut writer,
            &SamplerMessage::Fatal {
                version: PROTOCOL_VERSION,
                reason: format!(
                    "хост не подтвердил сессию за {} мс; опрос оборудования не начат",
                    options.attach_timeout.as_millis()
                ),
            },
        )?;
        return Ok(ExitCode::from(3));
    }

    if options.provider == "all"
        && (options.fault.is_none()
            || options
                .fault
                .as_deref()
                .is_some_and(|f| f.starts_with("mux:")))
    {
        return mux::run(&options, &mut writer, &mut *reader, &mut commands);
    }

    // Warm the providers up for a **full** interval, so the first counted window covers a
    // real interval instead of the shortened startup window.
    let mut sampler = provider::HardwareSampler::open_selected(options.interval, &options.provider);
    // `open` returns immediately after the priming collect, which is where the warm-up
    // interval ended.
    let primed_at = Instant::now();
    // No protected helper is executable in the audited baseline.
    let mut hardware_helper: Option<lhm::Helper> = None;
    if let Some(fault) = &options.fault {
        sampler.force_fault(provider::Fault::parse(fault));
    }
    let sources = sampler.sources();
    send(
        &mut writer,
        &SamplerMessage::Providers {
            version: PROTOCOL_VERSION,
            providers: sources.providers,
        },
    )?;
    for line in sources.source_lines {
        send(
            &mut writer,
            &SamplerMessage::Notice {
                version: PROTOCOL_VERSION,
                notice: Notice {
                    level: "info".to_string(),
                    text: line,
                },
            },
        )?;
    }

    let mut stopped = false;

    // The first counted window must be a **full** interval: the handshake above consumes
    // part of the interval the providers were primed for, so the remainder is waited out
    // here, before the run clock starts. Without this the first sample reported a window of
    // a few dozen milliseconds and was marked as warm-up, which is what the live check
    // showed.
    if let Some(remaining) = options.interval.checked_sub(primed_at.elapsed()) {
        if !remaining.is_zero() {
            trace(&format!(
                "waiting {} ms so the first window is a full interval",
                remaining.as_millis()
            ));
            sleep_checked(remaining, &mut commands, &mut *reader, &mut stopped)?;
        }
    }

    let started = Instant::now();
    let mut index: u32 = 0;
    let mut deadline = started;

    loop {
        // A stop is checked between samples, so the loop never starts a new poll
        // after the host asked it to finish.
        match commands.poll(&mut *reader) {
            Ok(Some(_)) => stopped = true,
            Ok(None) => {}
            Err(reason) => {
                // A protocol error is reported on the stream the host is reading; a console
                // it may not have is not a channel.
                let _ = send(
                    &mut writer,
                    &SamplerMessage::Fatal {
                        version: PROTOCOL_VERSION,
                        reason: reason.clone(),
                    },
                );
                return Ok(ExitCode::from(2));
            }
        }
        if stopped {
            send(
                &mut writer,
                &SamplerMessage::Bye {
                    version: PROTOCOL_VERSION,
                    reason: "остановлено хостом".to_string(),
                    samples: index,
                    clean: true,
                },
            )?;
            return Ok(ExitCode::SUCCESS);
        }
        if !options.duration.is_zero() && started.elapsed() >= options.duration {
            send(
                &mut writer,
                &SamplerMessage::Bye {
                    version: PROTOCOL_VERSION,
                    reason: "заданная длительность истекла".to_string(),
                    samples: index,
                    clean: true,
                },
            )?;
            return Ok(ExitCode::SUCCESS);
        }

        index += 1;
        trace(&format!("sample {index} begin"));
        let cycle = Instant::now();
        if options.fault.as_deref() == Some("crash") {
            std::process::exit(19);
        }
        if options.fault.as_deref() == Some("malformed") {
            writeln!(writer, "not-json").map_err(|e| e.to_string())?;
            writer.flush().map_err(|e| e.to_string())?;
        }
        let mut sample = sampler.sample(index);
        if let Some(helper) = hardware_helper.as_mut() {
            sample.metrics.extend(helper.metrics(provider::now_ms()));
        }
        trace(&format!(
            "sample {index} collected in {} ms",
            cycle.elapsed().as_millis()
        ));
        sample.elapsed_ms = cycle.elapsed().as_secs_f64() * 1000.0;
        // The window is what the sampler actually averaged over, measured from PDH's own
        // counter stamps. Substituting the configured interval here (what the reviewed
        // version did) made the report claim an interval no counter ever covered.
        if sample.window_ms <= 0.0 {
            // No usable PDH stamp — for instance when no EMI counter set exists at all.
            // The configured interval is then the honest fallback, and the first such
            // sample is a warm-up.
            sample.window_ms = options.interval.as_secs_f64() * 1000.0;
            sample.warmup = index == 1;
        } else {
            // The warm-up rule: a window shorter than 75 % of the interval is not a full
            // measurement, so it is marked and excluded from every statistic downstream.
            sample.warmup = sample.window_ms < options.interval.as_secs_f64() * 1000.0 * 0.75;
        }

        if let Err(err) = send(
            &mut writer,
            &SamplerMessage::Sample {
                version: PROTOCOL_VERSION,
                sample,
            },
        ) {
            // The host went away, which is a normal end rather than a crash.
            trace(&format!("host closed the channel: {err}"));
            return Ok(ExitCode::SUCCESS);
        }
        trace(&format!("sample {index} sent"));

        deadline += options.interval;
        let now = Instant::now();
        if deadline > now {
            sleep_checked(deadline - now, &mut commands, &mut *reader, &mut stopped)?;
        } else {
            // Resynchronise instead of bursting to catch up.
            deadline = now;
        }
    }
}

/// Sleep in slices, checking for a stop so the sampler stops promptly.
fn sleep_checked(
    total: Duration,
    commands: &mut CommandChannel,
    reader: &mut dyn BufRead,
    stopped: &mut bool,
) -> Result<(), String> {
    const SLICE: Duration = Duration::from_millis(50);
    let mut remaining = total;
    while !remaining.is_zero() {
        let slice = remaining.min(SLICE);
        std::thread::sleep(slice);
        remaining = remaining.saturating_sub(slice);
        if commands.poll(reader)?.is_some() {
            *stopped = true;
            return Ok(());
        }
    }
    Ok(())
}

/// What one non-blocking peek at the command channel produced.
enum Peeked {
    /// One complete command line was consumed.
    Command(String),
    /// Nothing is waiting; the caller must not block.
    Nothing,
    /// The channel is closed and cannot produce another command.
    Eof,
}

/// The host's command channel, with a bounded partial-line buffer.
///
/// Reading a pipe is **blocking** while its write end is open, and the host keeps its
/// write end open for the whole run. A plain read here therefore stalled the sampler at
/// the very first check — before it had produced a single sample — which is exactly what
/// the live GUI run showed: hello, providers and the notices arrived, then nothing. So the
/// channel is polled with `PeekNamedPipe`, which answers "are there bytes waiting?"
/// without waiting for them. That question is only meaningful for a pipe, and only for
/// **this** channel: `is_pipe` is false when the commands come from `--in`, where the
/// stdin handle describes a stream nobody reads and `fill_buf` cannot block.
///
/// A command can also arrive in pieces, because a pipe delivers bytes rather than
/// messages. `BufReader::fill_buf` alone is not enough for that: it keeps a partial line in
/// its own buffer and never appends the next arrival to it, so a command split across two
/// writes was never seen and the sampler waited for ever. The bytes are therefore taken
/// **out** of the reader and accumulated here, and the accumulation is capped so a peer
/// cannot make the sampler buffer an unbounded line.
struct CommandChannel {
    refresh_hardware: bool,
    sample_now: bool,
    pending: Vec<u8>,
    /// Does this channel need the non-blocking pipe probe before a buffered read?
    is_pipe: bool,
}

impl CommandChannel {
    fn new(is_pipe: bool) -> CommandChannel {
        CommandChannel {
            refresh_hardware: false,
            sample_now: false,
            pending: Vec::new(),
            is_pipe,
        }
    }

    /// Consume one complete command, without ever blocking for one that is not there.
    fn poll(&mut self, reader: &mut dyn BufRead) -> Result<Option<String>, String> {
        match self.peek(reader)? {
            Peeked::Command(text) => match ipc::decode_host(&text) {
                Ok(HostMessage::Stop { .. }) => Ok(Some("остановлено хостом".to_string())),
                Ok(HostMessage::Attach { .. }) => Ok(None),
                Ok(HostMessage::RefreshHardware { .. }) => {
                    self.refresh_hardware = true;
                    Ok(None)
                }
                Ok(HostMessage::SampleNow { .. }) => {
                    self.sample_now = true;
                    Ok(None)
                }
                Err(err) => Err(format!("некорректная команда хоста: {err}")),
            },
            // A closed command channel is not a reason to stop sampling by itself: the
            // write path notices a dead host on the next sample, and a host that closes
            // only stdin is still reading.
            Peeked::Nothing | Peeked::Eof => Ok(None),
        }
    }

    /// Wait for the attach that proves the host is alive and owns this channel.
    ///
    /// The reviewed version called a **blocking** `read_line` here and never looked at the
    /// configured deadline: the audit measured a sampler still alive 700 ms after a 150 ms
    /// attach timeout. The wait is now a non-blocking peek loop bounded by
    /// `--attach-timeout-ms`, so a host that never attaches ends the process instead of
    /// leaving it polling hardware for a reader that will never arrive.
    fn wait_for_attach(
        &mut self,
        reader: &mut dyn BufRead,
        options: &Options,
    ) -> Result<bool, String> {
        let deadline = Instant::now() + options.attach_timeout;
        loop {
            match self.peek(reader)? {
                Peeked::Command(text) => match ipc::decode_host(&text) {
                    Ok(HostMessage::Attach { session_token, .. }) => {
                        return Ok(session_token == options.session_token);
                    }
                    Ok(HostMessage::Stop { .. }) => return Ok(false),
                    Ok(HostMessage::RefreshHardware { .. } | HostMessage::SampleNow { .. }) => return Ok(false),
                    Err(err) => return Err(format!("некорректное подтверждение сессии: {err}")),
                },
                Peeked::Eof => return Ok(false),
                Peeked::Nothing => {}
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// One non-blocking look at the channel.
    fn peek(&mut self, reader: &mut dyn BufRead) -> Result<Peeked, String> {
        // A complete line may already be buffered from an earlier look.
        if let Some(ready) = self.take_line() {
            return Ok(ready);
        }

        let mut is_pipe = false;
        if self.is_pipe {
            let handle = unsafe { ffi::GetStdHandle(ffi::STD_INPUT_HANDLE) };
            if !handle.is_null() {
                let mut available: ffi::DWORD = 0;
                let ok = unsafe {
                    ffi::PeekNamedPipe(
                        handle,
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        &mut available,
                        std::ptr::null_mut(),
                    )
                };
                if ok != 0 {
                    is_pipe = true;
                    if available == 0 {
                        return Ok(Peeked::Nothing);
                    }
                }
                // A failed peek means the handle is not a pipe (a console or a file); the
                // buffered read below cannot block on those.
            }
        }

        let bytes = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(err) => return Err(format!("ошибка чтения команд хоста: {err}")),
        };
        if bytes.is_empty() {
            // The host closed the channel. Bytes of an incomplete command are not a
            // command, so they are dropped rather than executed.
            self.pending.clear();
            return Ok(Peeked::Eof);
        }
        let taken = bytes.len();
        self.pending.extend_from_slice(bytes);
        reader.consume(taken);
        if self.pending.len() > ipc::MAX_LINE_BYTES {
            // Fail closed: an over-long command is refused before it can grow further.
            return Err(format!(
                "команда хоста превысила {} байт и была отклонена",
                ipc::MAX_LINE_BYTES
            ));
        }
        if let Some(ready) = self.take_line() {
            return Ok(ready);
        }
        // No terminator yet. On a pipe more bytes may still arrive; from a file or console
        // this was the last data, so it is reported as the end rather than as a wait that
        // can never finish.
        Ok(if is_pipe {
            Peeked::Nothing
        } else {
            Peeked::Eof
        })
    }

    /// Split off the first complete line, if the buffer holds one.
    fn take_line(&mut self) -> Option<Peeked> {
        let position = self.pending.iter().position(|byte| *byte == b'\n')?;
        let line: Vec<u8> = self.pending.drain(..=position).collect();
        let text = String::from_utf8_lossy(&line[..line.len().saturating_sub(1)])
            .trim()
            .to_string();
        if text.is_empty() {
            return Some(Peeked::Nothing);
        }
        Some(Peeked::Command(text))
    }
}

fn send(writer: &mut dyn Write, message: &SamplerMessage) -> Result<(), String> {
    let line = ipc::encode_sampler(message);
    writeln!(writer, "{line}").map_err(|err| format!("ошибка записи в канал: {err}"))?;
    writer
        .flush()
        .map_err(|err| format!("ошибка сброса канала: {err}"))
}

/// Set from `POWERLAB_TRACE=<path>`: write the trace to a file instead of stderr.
///
/// A GUI-spawned sampler has no console of its own, so a trace file is the only way
/// to see its progress when the host itself is the thing under investigation.
static TRACE_FILE: std::sync::OnceLock<Option<std::sync::Mutex<std::fs::File>>> =
    std::sync::OnceLock::new();

/// Opt-in tracing of the sampler's own progress.
///
/// The host channel carries the protocol only, so the trace goes to **stderr** (or to
/// `POWERLAB_TRACE`). Keeping diagnostics off stdout is deliberate: a stray write
/// there would corrupt the protocol and the supervisor would report a decode error
/// where a sample should be.
fn trace(text: &str) {
    let enabled = std::env::var_os("POWERLAB_DEBUG").is_some()
        || std::env::var_os("POWERLAB_TRACE").is_some();
    if !enabled {
        return;
    }
    let sink = TRACE_FILE.get_or_init(|| {
        std::env::var_os("POWERLAB_TRACE").and_then(|path| {
            std::fs::File::create(std::path::PathBuf::from(path))
                .ok()
                .map(std::sync::Mutex::new)
        })
    });
    match sink {
        Some(file) => {
            if let Ok(mut file) = file.lock() {
                let _ = writeln!(file, "[powerlab-sampler] {text}");
                let _ = file.flush();
            }
        }
        None => eprintln!("[powerlab-sampler] {text}"),
    }
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Options, String> {
    let mut interval_ms: u64 = 1000;
    let mut provider = "all".to_string();
    let mut duration_s: u64 = 0;
    let mut session_token = String::new();
    let mut attach_ms: u64 = 5000;
    let mut out_path = None;
    let mut in_path = None;
    let mut fault = None;
    let mut hang = None;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--provider" => {
                provider = iter.next().ok_or("--provider needs a value")?;
                if ![
                    "all",
                    "pdh",
                    "nvml",
                    "battery",
                    "facts",
                    "battery-detail",
                    "storage",
                ]
                .contains(&provider.as_str())
                {
                    return Err("unknown provider selection".into());
                }
            }
            "--interval-ms" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "для --interval-ms требуется значение".to_string())?;
                interval_ms = value
                    .parse()
                    .map_err(|_| format!("некорректный интервал: {value}"))?;
            }
            "--duration-s" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "для --duration-s требуется значение".to_string())?;
                duration_s = value
                    .parse()
                    .map_err(|_| format!("некорректная длительность: {value}"))?;
            }
            "--session-token" => {
                session_token = iter
                    .next()
                    .ok_or_else(|| "для --session-token требуется значение".to_string())?;
            }
            "--attach-timeout-ms" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "для --attach-timeout-ms требуется значение".to_string())?;
                attach_ms = value
                    .parse()
                    .map_err(|_| format!("некорректный тайм-аут: {value}"))?;
            }
            "--out" => {
                out_path = Some(
                    iter.next()
                        .ok_or_else(|| "для --out требуется значение".to_string())?,
                );
            }
            "--in" => {
                in_path = Some(
                    iter.next()
                        .ok_or_else(|| "для --in требуется значение".to_string())?,
                );
            }
            "--fault" => {
                fault = Some(
                    iter.next()
                        .ok_or_else(|| "для --fault требуется значение".to_string())?,
                );
            }
            "--hang" => {
                hang = Some(
                    iter.next()
                        .ok_or_else(|| "для --hang требуется значение".to_string())?,
                );
            }
            "--version" => {
                println!("{SAMPLER_VERSION}");
                return Ok(Options {
                    interval: Duration::from_millis(1000),
                    provider: "all".into(),
                    duration: Duration::ZERO,
                    session_token: "version".to_string(),
                    attach_timeout: Duration::from_millis(1),
                    out_path: None,
                    in_path: None,
                    fault: Some("none".to_string()),
                    hang: None,
                });
            }
            other => return Err(format!("неизвестный аргумент: {other}")),
        }
    }

    if session_token.is_empty() {
        return Err(
            "--session-token обязателен: без него сессия не подтверждается и опрос не начинается"
                .to_string(),
        );
    }
    // An interval below 100 ms would hammer the providers; above an hour makes the
    // window meaningless.
    let interval_ms = interval_ms.clamp(100, 3_600_000);
    if attach_ms == 0 || attach_ms > 60_000 {
        return Err("--attach-timeout-ms должен быть в диапазоне 1..60000".to_string());
    }

    Ok(Options {
        interval: Duration::from_millis(interval_ms),
        provider,
        duration: Duration::from_secs(duration_s),
        session_token,
        attach_timeout: Duration::from_millis(attach_ms),
        out_path,
        in_path,
        fault,
        hang,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_session_token_is_required() {
        let err = parse_args(args(&["--interval-ms", "500"])).expect_err("must be refused");
        assert!(err.contains("session-token"), "{err}");
    }

    #[test]
    fn the_documented_command_line_parses() {
        let options = parse_args(args(&[
            "--interval-ms",
            "1000",
            "--duration-s",
            "60",
            "--session-token",
            "abc",
            "--out",
            "out.txt",
            "--in",
            "in.txt",
        ]))
        .expect("parses");
        assert_eq!(options.interval, Duration::from_millis(1000));
        assert_eq!(options.duration, Duration::from_secs(60));
        assert_eq!(options.session_token, "abc");
        assert_eq!(options.out_path.as_deref(), Some("out.txt"));
        assert_eq!(options.in_path.as_deref(), Some("in.txt"));
        assert!(options.fault.is_none());
    }

    #[test]
    fn an_interval_outside_the_bounds_is_clamped_not_rejected() {
        let fast =
            parse_args(args(&["--session-token", "x", "--interval-ms", "1"])).expect("parses");
        assert_eq!(fast.interval, Duration::from_millis(100));
        let slow = parse_args(args(&["--session-token", "x", "--interval-ms", "99999999"]))
            .expect("parses");
        assert_eq!(slow.interval, Duration::from_millis(3_600_000));
    }

    #[test]
    fn an_attach_timeout_of_zero_is_refused() {
        let err = parse_args(args(&["--session-token", "x", "--attach-timeout-ms", "0"]))
            .expect_err("must be refused");
        assert!(err.contains("attach-timeout-ms"), "{err}");
    }

    #[test]
    fn an_unknown_argument_is_refused_rather_than_ignored() {
        let err =
            parse_args(args(&["--session-token", "x", "--wat"])).expect_err("must be refused");
        assert!(err.contains("неизвестный аргумент"), "{err}");
    }

    #[test]
    fn a_malformed_numeric_argument_is_refused() {
        assert!(parse_args(args(&["--session-token", "x", "--interval-ms", "abc"])).is_err());
        assert!(parse_args(args(&["--session-token", "x", "--duration-s", "-5"])).is_err());
    }

    #[test]
    fn a_missing_value_is_refused() {
        assert!(parse_args(args(&["--session-token"])).is_err());
        assert!(parse_args(args(&["--out"])).is_err());
    }

    /// A command file, removed when the test ends.
    struct TempCommands(std::path::PathBuf);

    impl TempCommands {
        fn write(name: &str, body: &str) -> TempCommands {
            let path = std::env::temp_dir().join(format!(
                "powerlab-sampler-{}-{}.jsonl",
                std::process::id(),
                name
            ));
            std::fs::write(&path, body).expect("a command file is written");
            TempCommands(path)
        }
    }

    impl Drop for TempCommands {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn file_reader(commands: &TempCommands) -> Box<dyn BufRead> {
        Box::new(std::io::BufReader::new(
            std::fs::File::open(&commands.0).expect("the command file opens"),
        ))
    }

    #[test]
    fn an_attach_from_a_command_file_is_read_without_peeking_at_stdin() {
        // `--in` moves the commands to a file while stdin stays open as an unrelated
        // pipe. Readiness must follow the reader that is actually read: probing
        // `STD_INPUT_HANDLE` here answers "nothing waiting" for a stream nobody reads and
        // the valid attach below was never seen.
        let commands = TempCommands::write(
            "attach",
            "{\"v\":1,\"t\":\"attach\",\"session_token\":\"audit-token\"}\n",
        );
        let mut channel = CommandChannel::new(false);
        let options = parse_args(args(&["--session-token", "audit-token"])).expect("options");
        let mut reader = file_reader(&commands);
        assert!(
            channel
                .wait_for_attach(&mut *reader, &options)
                .expect("readable"),
            "the attach in the file confirms the session"
        );
    }

    #[test]
    fn a_command_file_without_an_attach_is_refused_at_the_deadline() {
        let commands = TempCommands::write("empty", "");
        let mut channel = CommandChannel::new(false);
        let options = parse_args(args(&[
            "--session-token",
            "audit-token",
            "--attach-timeout-ms",
            "20",
        ]))
        .expect("options");
        let mut reader = file_reader(&commands);
        assert!(
            !channel
                .wait_for_attach(&mut *reader, &options)
                .expect("readable"),
            "an exhausted command file is not an attach"
        );
    }

    #[test]
    fn an_attach_with_a_foreign_token_is_not_accepted() {
        let commands = TempCommands::write(
            "foreign",
            "{\"v\":1,\"t\":\"attach\",\"session_token\":\"someone-else\"}\n",
        );
        let mut channel = CommandChannel::new(false);
        let options = parse_args(args(&["--session-token", "audit-token"])).expect("options");
        let mut reader = file_reader(&commands);
        assert!(
            !channel
                .wait_for_attach(&mut *reader, &options)
                .expect("readable"),
            "a token that is not ours must not confirm the session"
        );
    }

    #[test]
    fn a_damaged_command_from_a_file_is_reported_rather_than_ignored() {
        let commands = TempCommands::write("damaged", "{ this is not json }\n");
        let mut channel = CommandChannel::new(false);
        let mut reader = file_reader(&commands);
        let err = channel
            .poll(&mut *reader)
            .expect_err("a damaged command must be refused");
        assert!(err.contains("некорректная команда"), "{err}");
    }

    #[test]
    fn a_stop_from_a_command_file_is_a_stop() {
        let commands = TempCommands::write("stop", "{\"v\":1,\"t\":\"stop\"}\n");
        let mut channel = CommandChannel::new(false);
        let mut reader = file_reader(&commands);
        assert!(
            channel.poll(&mut *reader).expect("readable").is_some(),
            "a stop must end the run"
        );
    }
}
