//! Replayable views of bounded, captured job output.

use super::{lock, ExecutionError, JobHandle};
use crate::backend::{OutputStream, TaskOutcome};
use std::{
    sync::{Condvar, Mutex},
    time::Duration,
};

#[derive(Debug, PartialEq, Eq)]
pub struct OutputBatch {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_offset: usize,
    pub stderr_offset: usize,
    pub eof: bool,
}

impl OutputBatch {
    fn from_slices(
        stdout: &[u8],
        stderr: &[u8],
        stdout_offset: usize,
        stderr_offset: usize,
        max_bytes: usize,
        finished: bool,
    ) -> Result<Self, ExecutionError> {
        let (Some(out), Some(err)) = (stdout.get(stdout_offset..), stderr.get(stderr_offset..))
        else {
            return Err(ExecutionError::Rejected(
                "output offset exceeds captured stream length".into(),
            ));
        };
        // Share the page when both pipes are busy. Give unused space to the other pipe.
        let reserve_err = if max_bytes == 1 && stderr_offset < stdout_offset {
            err.len().min(1)
        } else {
            err.len().min(max_bytes / 2)
        };
        let nout = out.len().min(max_bytes - reserve_err);
        let nerr = err.len().min(max_bytes - nout);
        Ok(Self {
            stdout: out[..nout].to_vec(),
            stderr: err[..nerr].to_vec(),
            stdout_offset: stdout_offset + nout,
            stderr_offset: stderr_offset + nerr,
            eof: finished && nout == out.len() && nerr == err.len(),
        })
    }
}

#[derive(Default)]
struct Captured {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Owns the captured bytes until sealing transfers them to the final result.
pub(crate) struct LiveOutput {
    captured: Mutex<Option<Captured>>,
    changed: Condvar,
    #[cfg(test)]
    waiting: Option<std::sync::mpsc::Sender<()>>,
}

impl Default for LiveOutput {
    fn default() -> Self {
        Self {
            captured: Mutex::new(Some(Captured::default())),
            changed: Condvar::new(),
            #[cfg(test)]
            waiting: None,
        }
    }
}

impl LiveOutput {
    pub(crate) fn publish(&self, stream: OutputStream, bytes: &[u8], limit: usize) -> usize {
        if bytes.is_empty() {
            return 0;
        }
        let mut guard = lock(&self.captured);
        // A detached pipe reader after a cleanup failure cannot append past EOF.
        let Some(data) = guard.as_mut() else { return 0 };
        let remaining = limit.saturating_sub(data.stdout.len() + data.stderr.len());
        let keep = remaining.min(bytes.len());
        if keep != 0 {
            let dest = match stream {
                OutputStream::Stdout => &mut data.stdout,
                OutputStream::Stderr => &mut data.stderr,
            };
            dest.extend_from_slice(&bytes[..keep]);
            self.changed.notify_all();
        }
        keep
    }

    pub(super) fn finish(&self, outcome: &mut TaskOutcome) {
        if let Some(data) = lock(&self.captured).take() {
            // Preserve every published byte, including a prefix from a failed pipe.
            outcome.stdout = data.stdout;
            outcome.stderr = data.stderr;
        }
        self.changed.notify_all();
    }
}

impl JobHandle {
    /// Read a bounded page starting at two independent raw byte offsets.
    /// Timeout returns an empty page and never changes the execution deadline.
    pub fn read_output(
        &self,
        stdout_offset: usize,
        stderr_offset: usize,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<OutputBatch, ExecutionError> {
        let Some(output) = &self.shared.control.output else {
            return Err(ExecutionError::Rejected(
                "job.run did not enable stream_output".into(),
            ));
        };
        if max_bytes == 0 {
            return Err(ExecutionError::Rejected(
                "max_bytes must be positive".into(),
            ));
        }
        let (guard, _) = output
            .changed
            .wait_timeout_while(lock(&output.captured), timeout, |live| {
                let pending = live.as_ref().is_some_and(|data| {
                    data.stdout.len() == stdout_offset && data.stderr.len() == stderr_offset
                });
                // Signal under the lock so the test cannot publish before the wait.
                #[cfg(test)]
                if pending {
                    if let Some(waiting) = &output.waiting {
                        let _ = waiting.send(());
                    }
                }
                pending
            })
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(data) = guard.as_ref() {
            return OutputBatch::from_slices(
                &data.stdout,
                &data.stderr,
                stdout_offset,
                stderr_offset,
                max_bytes,
                false,
            );
        }
        // collect() seals the output while holding progress. Never hold both
        // locks in the opposite order, and never clone a full result per page.
        drop(guard);
        let progress = lock(&self.shared.progress);
        let result = progress.result.as_ref().expect("sealed job has a result");
        OutputBatch::from_slices(
            &result.stdout,
            &result.stderr,
            stdout_offset,
            stderr_offset,
            max_bytes,
            true,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{CapturedStream, PreparationReport, TaskControl};
    use crate::execution::{
        CleanupReport, CleanupScope, JobId, JobProgress, JobResult, JobShared, TerminationReason,
    };
    use std::sync::{mpsc, Arc};

    #[test]
    fn pages_share_one_budget_and_replay_both_binary_streams() {
        let read =
            |out, err, max| OutputBatch::from_slices(b"\xffab", b"\x00cd", out, err, max, true);
        for size in 1..=7 {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            loop {
                let page = read(stdout.len(), stderr.len(), size).unwrap();
                assert_eq!(page, read(stdout.len(), stderr.len(), size).unwrap());
                assert!((1..=size).contains(&(page.stdout.len() + page.stderr.len())));
                stdout.extend(page.stdout);
                stderr.extend(page.stderr);
                assert_eq!(
                    (page.stdout_offset, page.stderr_offset),
                    (stdout.len(), stderr.len())
                );
                if page.eof {
                    break;
                }
            }
            assert_eq!(stdout, b"\xffab");
            assert_eq!(stderr, b"\x00cd");
        }
        assert!(read(3, 3, 1).unwrap().eof);
        assert!(read(usize::MAX, 0, 1).is_err());
        assert!(read(0, 4, 1).is_err());
    }

    fn failed_outcome() -> TaskOutcome {
        TaskOutcome {
            pid: None,
            reason: TerminationReason::RuntimeError {
                message: "pipe".into(),
            },
            exit_code: 125,
            stdout: Vec::new(),
            stderr: Vec::new(),
            elapsed: Duration::ZERO,
            queue_duration: Duration::ZERO,
            cleanup_completed: false,
            details: serde_json::Value::Null,
        }
    }

    #[test]
    #[cfg(windows)]
    fn forward_reports_final_offsets_without_retaining_output() {
        let task = TaskControl::new(None, 0, false);
        let outcome = failed_outcome();
        let usage = crate::execution::OutputUsage {
            stdout: u32::MAX as u64 + 1,
            stderr: 7,
        };
        task.finish_forwarding(usage);
        assert_eq!(task.output_usage(&outcome), usage);
        assert!(outcome.stdout.is_empty() && outcome.stderr.is_empty());
    }

    #[test]
    fn sealing_after_a_pipe_failure_preserves_delivered_bytes_and_blocks_late_writes() {
        let mut task = TaskControl::new(None, 3, false);
        task.output = Some(Box::default());
        let live = task.output.as_ref().unwrap();
        let mut out = CapturedStream::default();
        let mut err = CapturedStream::default();
        out.append(Some(&task), OutputStream::Stdout, b"ab");
        err.append(Some(&task), OutputStream::Stderr, b"cd");
        assert_eq!((out.len(), err.len()), (2, 1));
        out.append(Some(&task), OutputStream::Stdout, b"full");
        assert_eq!(out.len(), 2);
        let mut outcome = failed_outcome();
        live.finish(&mut outcome);
        err.append(Some(&task), OutputStream::Stderr, b"late");
        assert_eq!(err.len(), 1);
        assert_eq!(live.publish(OutputStream::Stderr, b"late", 8), 0);
        assert!(lock(&live.captured).is_none());
        assert_eq!(outcome.stdout, b"ab");
        assert_eq!(outcome.stderr, b"c");
        assert_eq!(
            task.output_usage(&outcome),
            crate::execution::OutputUsage {
                stdout: 2,
                stderr: 1
            }
        );
    }

    #[test]
    fn waiting_reader_wakes_on_publish_and_seal_and_can_replay_the_last_page() {
        let (waiting, ready) = mpsc::channel();
        let mut control = TaskControl::new(None, 8, false);
        control.output = Some(Box::new(LiveOutput {
            waiting: Some(waiting),
            ..Default::default()
        }));
        let job = JobHandle {
            shared: Arc::new(JobShared {
                id: JobId(1),
                owner: 1,
                control: Arc::new(control),
                progress: Mutex::new(JobProgress {
                    history: vec![],
                    result: None,
                }),
                completed: Condvar::new(),
            }),
        };
        let live = job.shared.control.output.as_ref().unwrap();
        let poll = |offset, timeout| job.read_output(offset, 0, 8, timeout).unwrap();
        let empty = poll(0, Duration::from_millis(1));
        assert!(!empty.eof && empty.stdout.is_empty());
        // Consume the timeout poll's signals before starting each blocking read.
        let start_read = |offset| {
            ready.try_iter().for_each(drop);
            let reader = job.clone();
            let (send, receive) = mpsc::channel();
            std::thread::spawn(move || {
                let page = reader
                    .read_output(offset, 0, 8, Duration::from_secs(10))
                    .unwrap();
                let _ = send.send(page);
            });
            ready.recv_timeout(Duration::from_secs(2)).unwrap();
            receive
        };
        let first = start_read(0);
        assert_eq!(live.publish(OutputStream::Stdout, b"ab", 8), 2);
        let first = first.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(first.stdout, b"ab");
        assert!(!first.eof);

        let end = start_read(2);
        let mut outcome = failed_outcome();
        let mut progress = lock(&job.shared.progress);
        live.finish(&mut outcome);
        let scope = CleanupScope::ProcessTree;
        progress.result = Some(JobResult {
            id: job.id(),
            pid: None,
            generation: 1,
            profile_hash: String::new(),
            output_usage: job.shared.control.output_usage(&outcome),
            reason: outcome.reason,
            exit_code: outcome.exit_code,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            elapsed: Duration::ZERO,
            preparation_duration: Duration::ZERO,
            queue_duration: Duration::ZERO,
            max_output_bytes: 8,
            reaped: false,
            cleanup: CleanupReport {
                scope,
                completed: false,
            },
            state_history: vec![],
            enforcement_installed: false,
            workload_executed: false,
            cgroup_stats: None,
            enforcement: PreparationReport {
                backend: "test",
                cleanup_scope: scope,
                controls: Default::default(),
                details: serde_json::Value::Null,
            },
            execution: outcome.details,
        });
        drop(progress);
        let end = end.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(end.eof && end.stdout.is_empty());
        let replay = poll(1, Duration::ZERO);
        assert!(replay.eof);
        assert_eq!(replay.stdout, b"b");
    }
}
