//! Keep optional diagnostics off the main audit and notification paths.
use super::*;
use hypershell_backend_linux::{DenialEvent, DenialObserver, ReplyStatus};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc::{self, Receiver, SyncSender},
        Arc, OnceLock,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

// Includes the terminating newline.
pub(super) const MAX_LINE_BYTES: usize = 4096;

#[derive(Default, Debug)]
pub(super) struct Stats {
    pub(super) scan_deadline: OnceLock<Instant>,
    pub(super) rotations: AtomicU64,
    pub(super) pruned_bytes: AtomicU64,
    fallback_written: AtomicU64,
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
        self.stats.enqueue(&self.sender, event);
    }
}

impl Stats {
    fn enqueue<T>(&self, sender: &SyncSender<T>, event: T) {
        if sender.try_send(event).is_err() {
            self.problem
                .get_or_init(|| "diagnostics queue full or closed".into());
        }
    }
}

impl Audit {
    pub(crate) fn denial_observer(&mut self) -> Option<Arc<dyn DenialObserver>> {
        let session = self.denials.as_mut()?;
        if session.disabled {
            return None;
        }
        let stats = Arc::new(Stats::default());
        session.stats = Some(stats.clone());
        if self
            .destination
            .as_ref()
            .and_then(|d| d.path.file_name())
            .is_some_and(|name| name == "diagnostics.jsonl")
        {
            let _ = stats
                .problem
                .set("diagnostics path equals main audit".into());
            return None;
        }
        if !session.record_denied {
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
    record_denied: bool,
    redact: bool,
    disabled: bool,
    stats: Option<Arc<Stats>>,
    receiver: Option<Receiver<DenialEvent>>,
    done: Option<Receiver<()>>,
}
impl Session {
    pub fn new(policy: &hypershell_core::policy::v1::Audit, disabled: bool) -> Self {
        Self {
            disabled,
            record_denied: policy.should_record_denied(),
            redact: policy.redact_secrets,
            ..Self::default()
        }
    }

    pub fn start(&mut self, job: JobId, hash: &str, main: Option<&Destination>) {
        let (Some(stats), Some(rx)) = (&self.stats, self.receiver.take()) else {
            return;
        };
        if stats.problem.get().is_some() {
            return;
        }
        let destination = main.cloned().map(|mut d| {
            d.path.set_file_name("diagnostics.jsonl");
            d
        });
        let redact = self.redact;
        let state = stats.clone();
        let policy_hash = hash.to_owned();
        let (finished, done) = mpsc::channel();
        match thread::Builder::new()
            .name("hs-audit-log".into())
            .spawn(move || {
                if let Err(e) =
                    write_events(destination.as_ref(), job, &policy_hash, &state, rx, redact)
                {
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
            "fallback_written":r.fallback_written.load(Relaxed),"rotations":r.rotations.load(Relaxed),
            "pruned_bytes":r.pruned_bytes.load(Relaxed),
            "overflow":r.overflow.load(Relaxed),"cancelled":r.cancelled.load(Relaxed),"failed":r.failed.load(Relaxed)})
    }
    pub fn finish(&mut self) -> Value {
        if let (Some(done), Some(stats)) = (self.done.take(), &self.stats) {
            let timeout = Duration::from_millis(100);
            // Reserve the last third for draining pending events to stderr.
            let _ = stats.scan_deadline.set(Instant::now() + timeout * 2 / 3);
            if done.recv_timeout(timeout).is_err() {
                let _ = stats.problem.set("diagnostics flush incomplete".into());
                let mut status = self.status();
                status["flush_complete"] = json!(false);
                return status;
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

fn write_events(
    destination: Option<&Destination>,
    job: JobId,
    hash: &str,
    state: &Stats,
    rx: Receiver<DenialEvent>,
    redact: bool,
) -> io::Result<()> {
    let mut writer = destination.map(|d| super::rotation::DenialWriter::new(d, state));
    let mut fallback = Fallback::new("diagnostics");
    let mut line = Vec::new();
    for (sequence, event) in (1..).zip(rx) {
        if !hypershell_core::audit::encode_line(
            &mut line,
            &Record {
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
            },
            redact,
            MAX_LINE_BYTES,
        )? {
            state
                .problem
                .get_or_init(|| "diagnostics record too large".into());
            continue;
        }
        if fallback.ready() {
            if let Some(writer) = &mut writer {
                match writer.write_line(sequence, &line) {
                    Ok(()) => {
                        fallback.recovered();
                        state.written.fetch_add(event.count, Relaxed);
                        continue;
                    }
                    Err(e) => {
                        state.problem.get_or_init(|| format!("diagnostics: {e}"));
                        fallback.fail(&e, writer.damaged || storage::invalid_target(&e));
                    }
                }
            } else {
                state
                    .problem
                    .get_or_init(|| "no safe diagnostics directory".into());
                fallback.fail(&io::Error::other("no safe directory"), true);
            }
        }
        if fallback.emit(&line) {
            state.fallback_written.fetch_add(event.count, Relaxed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flush_timeout_is_visible_even_after_a_previous_error() {
        let stats = Arc::new(Stats::default());
        stats.problem.set("storage error".into()).unwrap();
        let (_tx, done) = mpsc::channel();
        let mut session = Session {
            stats: Some(stats),
            done: Some(done),
            ..Session::default()
        };
        let status = session.finish();
        assert_eq!(status["error"], "storage error");
        assert_eq!(status["flush_complete"], false);
    }

    #[test]
    fn queue_full_keeps_denial_counts() {
        let stats = Arc::new(Stats::default());
        let (sender, rx) = mpsc::sync_channel(512);
        let session = Session {
            stats: Some(stats.clone()),
            ..Session::default()
        };
        for _ in 0..600 {
            stats.sent.fetch_add(1, Relaxed);
            stats.enqueue(&sender, 1u64);
        }
        drop(sender);
        for count in rx {
            stats.written.fetch_add(count, Relaxed);
        }
        let result = session.status();
        assert_eq!(result["written"], 512);
        assert_eq!(result["unwritten"], 88);
        assert_eq!(result["overflow"], 0);
        assert_eq!(result["error"], "diagnostics queue full or closed");
    }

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
