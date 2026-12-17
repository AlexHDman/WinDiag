use super::{EvidenceFile, Published, Report, SessionIdentity};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::AtomicBool, mpsc},
    thread,
};

enum Work {
    #[cfg(test)]
    Restore(Vec<EvidenceFile>),
    Record(Vec<EvidenceFile>),
    Contributed(Vec<String>, Option<String>),
    RunStarted(&'static str),
    Output {
        incomplete: bool,
        manual_zip: bool,
        reply: mpsc::Sender<io::Result<()>>,
    },
    Snapshot {
        pending: bool,
        copy: Option<PathBuf>,
        cancel: Arc<AtomicBool>,
        reply: mpsc::Sender<io::Result<(PathBuf, Published)>>,
    },
    Finish(bool),
    Barrier(mpsc::Sender<()>),
}

#[derive(Default)]
struct State {
    usable: bool,
    error: Option<String>,
}

pub(crate) struct Writer {
    path: PathBuf,
    tx: mpsc::Sender<Work>,
    state: Arc<Mutex<State>>,
}

fn disconnected() -> io::Error {
    io::Error::other("Не удалось связаться с фоновым экспортом Markdown")
}

impl Writer {
    pub fn new(root: &Path, base: &str, session: &SessionIdentity) -> io::Result<Self> {
        let mut report = Report::new(root, base, session)?;
        let path = report.path().to_owned();
        let state = Arc::new(Mutex::new(State::default()));
        let published = Arc::clone(&state);
        let (tx, rx) = mpsc::channel();
        thread::Builder::new()
            .name("windiag-markdown".into())
            .spawn(move || {
                for command in rx {
                    let mut output_reply = None;
                    let result = match command {
                        #[cfg(test)]
                        Work::Restore(files) => {
                            report.restore_dispatch(&files);
                            continue;
                        }
                        Work::Record(files) => report.record(&files),
                        Work::Contributed(names, operation) => {
                            report.remember_contribution(names, operation);
                            continue;
                        }
                        Work::RunStarted(mode) => report.begin_run(mode),
                        Work::Output {
                            incomplete,
                            manual_zip,
                            reply,
                        } => {
                            output_reply = Some(reply);
                            report.set_output(true, incomplete, manual_zip)
                        }
                        Work::Snapshot {
                            pending,
                            copy,
                            cancel,
                            reply,
                        } => {
                            let result = report
                                .snapshot_cancellable(pending, copy.as_deref(), &cancel)
                                .and_then(|path| {
                                    report
                                        .publication()
                                        .map(|receipt| (path, receipt))
                                        .ok_or_else(|| {
                                            io::Error::other("Markdown publication has no receipt")
                                        })
                                });
                            let outcome = result
                                .as_ref()
                                .map(|_| ())
                                .map_err(|e| io::Error::other(e.to_string()));
                            let _ = reply.send(result);
                            outcome
                        }
                        Work::Finish(pending) => report.finish(pending),
                        Work::Barrier(reply) => {
                            let _ = reply.send(());
                            continue;
                        }
                    };
                    let mut latest = published
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    latest.usable = report.usable();
                    if let Err(error) = &result {
                        latest.error = Some(error.to_string());
                    }
                    drop(latest);
                    if let Some(reply) = output_reply {
                        let _ = reply.send(result);
                    }
                }
            })?;
        Ok(Self { path, tx, state })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn usable(&self) -> bool {
        self.state.lock().is_ok_and(|view| view.usable)
    }
    pub fn take_error(&self) -> Option<String> {
        self.state.lock().ok()?.error.take()
    }
    #[cfg(test)]
    pub fn replay_dispatch(&self, files: Vec<EvidenceFile>) -> io::Result<()> {
        self.tx
            .send(Work::Restore(files))
            .map_err(|_| disconnected())
    }
    pub fn contributed(&self, names: Vec<String>, operation: Option<String>) -> io::Result<()> {
        self.tx
            .send(Work::Contributed(names, operation))
            .map_err(|_| disconnected())
    }

    pub fn record(&self, files: Vec<EvidenceFile>) -> io::Result<()> {
        self.tx
            .send(Work::Record(files))
            .map_err(|_| disconnected())
    }
    pub fn set_run_started(&self, mode: &'static str) -> io::Result<()> {
        self.tx
            .send(Work::RunStarted(mode))
            .map_err(|_| disconnected())
    }
    pub fn set_output(&self, incomplete: bool, manual_zip: bool) -> io::Result<()> {
        let (reply, ready) = mpsc::channel();
        self.tx
            .send(Work::Output {
                incomplete,
                manual_zip,
                reply,
            })
            .map_err(|_| disconnected())?;
        ready.recv().map_err(|_| disconnected())?
    }
    pub fn wait(&self) -> io::Result<()> {
        let (reply, ready) = mpsc::channel();
        self.tx
            .send(Work::Barrier(reply))
            .map_err(|_| disconnected())?;
        ready.recv().map_err(|_| disconnected())
    }
    pub fn snapshot(
        &self,
        pending: bool,
        copy: Option<&Path>,
        cancel: Arc<AtomicBool>,
    ) -> io::Result<(PathBuf, Published)> {
        let (reply, ready) = mpsc::channel();
        self.tx
            .send(Work::Snapshot {
                pending,
                copy: copy.map(Path::to_path_buf),
                cancel,
                reply,
            })
            .map_err(|_| disconnected())?;
        let result = ready.recv().map_err(|_| disconnected())?;
        self.wait()?;
        result
    }
    pub fn queue_finish(&self, pending: bool) -> io::Result<()> {
        self.tx
            .send(Work::Finish(pending))
            .map_err(|_| disconnected())
    }

    pub fn finish(&self, pending: bool) -> io::Result<()> {
        self.queue_finish(pending)?;
        let (reply, ready) = mpsc::channel();
        self.tx
            .send(Work::Barrier(reply))
            .map_err(|_| disconnected())?;
        ready
            .recv_timeout(std::time::Duration::from_secs(3))
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Фоновый экспорт Markdown не подтвердил запись",
                ),
                mpsc::RecvTimeoutError::Disconnected => disconnected(),
            })
    }
}
