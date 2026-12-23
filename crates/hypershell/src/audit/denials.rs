//! Keep optional diagnostics off the mandatory audit and notification paths.
use super::*;
use hypershell_backend_linux::{DenialEvent, DenialObserver, ReplyStatus};
use std::{
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc::{self, Receiver, SyncSender},
        Arc, OnceLock,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Default, Debug)]
struct Stats {
    active: AtomicBool,
    problem: OnceLock<String>,
    sent: AtomicU64,
    written: AtomicU64,
    overflow: AtomicU64,
    cancelled: AtomicU64,
    failed: AtomicU64,
}

// Only the job owns a sender. Dropping its last reference closes the
// channel even if the queue is full. The CLI retains only the counters.
#[derive(Debug)]
struct Recorder {
    stats: Arc<Stats>,
    sender: SyncSender<DenialEvent>,
}
impl DenialObserver for Recorder {
    fn active(&self) {
        self.stats.active.store(true, Relaxed);
    }
    fn unavailable(&self, reason: String) {
        let _ = self.stats.problem.set(reason);
    }
    fn replied(&self, status: ReplyStatus) {
        let counter = match status {
            ReplyStatus::Sent => &self.stats.sent,
            ReplyStatus::Cancelled => &self.stats.cancelled,
            ReplyStatus::Failed => &self.stats.failed,
        };
        counter.fetch_add(1, Relaxed);
    }
    fn record(&self, event: DenialEvent) {
        if let Some(count) = event.overflow {
            self.stats.overflow.fetch_add(count, Relaxed);
        }
        if self.sender.try_send(event).is_err() {
            self.unavailable("diagnostics queue full or closed".into());
        }
    }
}

impl Audit {
    pub(crate) fn configure_notify(&mut self, path: Option<&Path>, disabled: bool) {
        self.denials = path.map(|path| Session {
            path: path.to_owned(),
            disabled,
            ..Session::default()
        });
    }

    pub(crate) fn denial_observer(
        &mut self,
        snapshot: &PolicySnapshot,
    ) -> Option<Arc<dyn DenialObserver>> {
        let session = self.denials.as_mut()?;
        if session.disabled {
            return None;
        }
        let stats = Arc::new(Stats::default());
        session.stats = Some(stats.clone());
        let policy = &snapshot.declaration().audit;
        if session
            .path
            .file_name()
            .is_some_and(|name| name == "diagnostics.jsonl")
        {
            let _ = stats
                .problem
                .set("diagnostics path equals main audit".into());
            return None;
        }
        if !policy.should_record_denied() {
            let _ = stats.problem.set("disabled by audit policy".into());
            return None;
        }
        let (sender, receiver) = mpsc::sync_channel(512);
        session.receiver = Some(receiver);
        Some(Arc::new(Recorder { stats, sender }))
    }
}

#[derive(Default)]
pub(super) struct Session {
    path: PathBuf,
    disabled: bool,
    stats: Option<Arc<Stats>>,
    receiver: Option<Receiver<DenialEvent>>,
    done: Option<Receiver<()>>,
}
impl Session {
    pub fn start(&mut self, job: JobId, hash: &str) {
        let (Some(stats), Some(rx)) = (&self.stats, self.receiver.take()) else {
            return;
        };
        if stats.problem.get().is_some() {
            return;
        }
        let path = self.path.with_file_name("diagnostics.jsonl");
        let state = stats.clone();
        let policy_hash = hash.to_owned();
        let (finished, done) = mpsc::channel();
        match thread::Builder::new()
            .name("hs-audit-log".into())
            .spawn(move || {
                if let Err(e) = write_events(&path, job, &policy_hash, &state, rx) {
                    let _ = state.problem.set(format!("diagnostics: {e}"));
                }
                let _ = finished.send(());
            }) {
            Ok(_) => self.done = Some(done),
            Err(e) => {
                let _ = stats.problem.set(e.to_string());
            }
        }
    }
    pub fn status(&self) -> Value {
        let empty = Stats::default();
        let r = self.stats.as_deref().unwrap_or(&empty);
        let written = r.written.load(Relaxed);
        let sent = r.sent.load(Relaxed);
        json!({"requested":!self.disabled,"active":r.active.load(Relaxed),"error":r.problem.get(),
            "sent":sent,"written":written,"unwritten":sent.saturating_sub(written),
            "overflow":r.overflow.load(Relaxed),"cancelled":r.cancelled.load(Relaxed),"failed":r.failed.load(Relaxed)})
    }
    pub fn finish(&mut self) -> Value {
        if let (Some(done), Some(stats)) = (self.done.take(), &self.stats) {
            if done.recv_timeout(Duration::from_millis(100)).is_err() {
                let _ = stats.problem.set("diagnostics flush incomplete".into());
            }
        }
        self.status()
    }
}

#[derive(serde::Serialize)]
struct Record<'a> {
    schema: u8,
    runtime_pid: u32,
    job_id: JobId,
    policy_hash: &'a str,
    source: &'static str,
    event: &'static str,
    sequence: u64,
    timestamp_ms: u128,
    data: &'a DenialEvent,
}

fn create_diagnostics_file(path: &Path) -> io::Result<(File, u64)> {
    // Never append to an arbitrary pre-existing sibling of --audit-log.
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(AUDIT_OPEN_FLAGS)
        .open(path)?;
    let file = finish_audit_file(file)?;
    let meta = file.metadata()?;
    if meta.nlink() != 1 || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("unsafe diagnostics file"));
    }
    Ok((file, meta.len()))
}

fn write_events(
    path: &Path,
    job: JobId,
    hash: &str,
    state: &Stats,
    rx: Receiver<DenialEvent>,
) -> io::Result<()> {
    let Ok(first) = rx.recv() else {
        return Ok(());
    };
    let (mut target, mut bytes) = create_diagnostics_file(path)?;
    for (sequence, event) in (1..).zip(std::iter::once(first).chain(rx)) {
        let mut line = serde_json::to_vec(&Record {
            schema: 1,
            runtime_pid: std::process::id(),
            job_id: job,
            policy_hash: hash,
            source: "syscall-denials",
            event: "decision",
            sequence,
            timestamp_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            data: &event,
        })?;
        line.push(b'\n');
        bytes += line.len() as u64;
        if bytes > 32 * 1024 * 1024 || line.len() > 4096 {
            return Err(io::Error::other("diagnostics size limit"));
        }
        target.write_all(&line)?;
        state.written.fetch_add(event.count, Relaxed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_are_counted_before_the_group_is_written() {
        let stats = Arc::new(Stats::default());
        let (sender, _receiver) = mpsc::sync_channel(1);
        let recorder = Recorder {
            stats: stats.clone(),
            sender,
        };
        let session = Session {
            stats: Some(stats),
            ..Session::default()
        };
        recorder.replied(ReplyStatus::Sent);
        recorder.replied(ReplyStatus::Sent);
        recorder.replied(ReplyStatus::Cancelled);
        recorder.replied(ReplyStatus::Failed);
        let status = session.status();
        assert_eq!(status["sent"], 2);
        assert_eq!(status["written"], 0);
        assert_eq!(status["unwritten"], 2);
        assert_eq!(status["cancelled"], 1);
        assert_eq!(status["failed"], 1);
    }
}
