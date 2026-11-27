//! CLI transport for the shared JSONL format. Only the main thread writes.

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::OpenOptionsExt,
    },
    path::Path,
};

use hypershell_core::{
    audit::{AuditEvent, AuditSink, Context, JsonlSink, Resource},
    backend::{BackendProbe, PreparationReport},
    execution::{JobId, JobResult, TerminationReason},
    policy::PolicySnapshot,
};

use crate::run_cmd::{fd_stat, InterruptibleWriter};

enum Destination {
    Stderr(InterruptibleWriter),
    File(File),
}

pub(crate) struct Audit {
    // One serialized record at a time. Started is drained without blocking the
    // job's control loop; no borrowed policy/result survives in this queue.
    encoder: JsonlSink<Vec<u8>>,
    destination: Destination,
    offset: usize,
    failed: bool,
}

impl Audit {
    pub(crate) fn new(path: Option<&Path>) -> io::Result<Self> {
        let destination = match path {
            None => Destination::Stderr(InterruptibleWriter::new(libc::STDERR_FILENO)?),
            Some(path) => {
                let mut file = OpenOptions::new()
                    .append(true)
                    .create(true)
                    .mode(0o600)
                    .custom_flags(
                        libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY,
                    )
                    .open(path)?;
                if file.as_raw_fd() < 3 {
                    // Preserve closed stdio holes rather than turning the audit
                    // descriptor into a capability inherited as stdio.
                    // SAFETY: file is live and fcntl returns a new owned fd.
                    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
                    if fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    // SAFETY: the fresh fd belongs exclusively to this File.
                    file = unsafe { File::from_raw_fd(fd) };
                }
                let actual = fd_stat(file.as_raw_fd())?;
                if actual.st_mode & libc::S_IFMT != libc::S_IFREG {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "audit log must be a regular file",
                    ));
                }
                for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
                    if fd_stat(fd).is_ok_and(|stdio| {
                        (stdio.st_dev, stdio.st_ino) == (actual.st_dev, actual.st_ino)
                    }) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "audit log must be separate from stdout and stderr",
                        ));
                    }
                }
                Destination::File(file)
            }
        };
        Ok(Self {
            encoder: JsonlSink::new(Vec::new()),
            destination,
            offset: 0,
            failed: false,
        })
    }

    pub(crate) fn record(&mut self, context: Context<'_>, event: AuditEvent<'_>) -> io::Result<()> {
        self.flush_pending()?;
        self.enqueue(context, event)?;
        self.flush_pending()
    }

    pub(crate) fn enqueue(
        &mut self,
        context: Context<'_>,
        event: AuditEvent<'_>,
    ) -> io::Result<()> {
        if self.failed || !self.encoder.writer_mut().is_empty() {
            return Err(io::Error::other(
                "audit sink failed or has a pending record",
            ));
        }
        self.encoder.record(context, event)
    }

    /// One bounded attempt while the workload is live. WouldBlock leaves the
    /// record pending so signals, timeout observation and PTY relay keep moving.
    pub(crate) fn pump(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("audit sink failed"));
        }
        let pending = &self.encoder.writer_mut()[self.offset..];
        if pending.is_empty() {
            return Ok(());
        }
        let result = match &mut self.destination {
            Destination::Stderr(writer) => writer.try_write(pending),
            Destination::File(writer) => writer.write(pending),
        };
        match result {
            Ok(0) => {
                self.failed = true;
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "audit sink closed",
                ));
            }
            Ok(count) => self.offset += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => {
                self.failed = true;
                return Err(error);
            }
        }
        if self.offset == self.encoder.writer_mut().len() {
            self.encoder.writer_mut().clear();
            self.offset = 0;
        }
        Ok(())
    }

    fn flush_pending(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("audit sink failed"));
        }
        let pending = &self.encoder.writer_mut()[self.offset..];
        let result = match &mut self.destination {
            Destination::Stderr(writer) => writer.write_all(pending).and_then(|()| writer.flush()),
            Destination::File(writer) => writer.write_all(pending).and_then(|()| writer.flush()),
        };
        if let Err(error) = result {
            self.failed = true;
            return Err(error);
        }
        self.encoder.writer_mut().clear();
        self.offset = 0;
        Ok(())
    }

    pub(crate) fn after_cleanup(&mut self) {
        if let Destination::Stderr(writer) = &mut self.destination {
            writer.allow_signal_replay();
        }
    }

    pub(crate) fn policy(
        &mut self,
        scope: &str,
        snapshot: &PolicySnapshot,
        probe: &BackendProbe,
        prepared: Option<(&PreparationReport, &str, JobId)>,
        error: Option<&str>,
    ) -> io::Result<()> {
        let mut context = Context::policy(scope, snapshot);
        if let Some((_, hash, id)) = prepared {
            context = context.with_policy_hash(hash).with_job(id, None);
        }
        self.record(context, AuditEvent::ProbeResult { probe })?;
        self.record(
            context,
            AuditEvent::PolicyApplied {
                preparation: prepared.map(|(report, _, _)| report),
                limits: snapshot.limits(),
                policy_compiled: true,
                execution_policy_compiled: prepared.is_some(),
                enforcement_installed: false,
                workload_executed: false,
                error,
            },
        )
    }

    pub(crate) fn exited(
        &mut self,
        snapshot: &PolicySnapshot,
        result: &JobResult,
    ) -> io::Result<()> {
        let context = || {
            Context::policy("run", snapshot)
                .with_policy_hash(&result.profile_hash)
                .with_job(result.id, result.pid)
        };
        for (resource, hit, limit, observed) in [
            (
                Resource::Timeout,
                matches!(result.reason, TerminationReason::Timeout),
                snapshot.limits().timeout_ms(),
                None,
            ),
            (
                Resource::Output,
                matches!(result.reason, TerminationReason::OutputLimit),
                Some(output_limit_hit(snapshot, result)),
                Some((result.stdout.len() + result.stderr.len()) as u64),
            ),
        ] {
            if hit {
                self.record(
                    context(),
                    AuditEvent::ResourceLimit {
                        resource,
                        limit,
                        observed,
                    },
                )?;
            }
        }
        self.record(
            context(),
            AuditEvent::SandboxExited {
                reason: &result.reason,
                exit_code: result.exit_code,
                reaped: result.reaped,
                elapsed_ms: result.elapsed.as_millis().try_into().unwrap_or(u64::MAX),
            },
        )
    }
}

/// The output constraint that actually fired, for the `ResourceLimit` event.
/// A per-stream policy ceiling (`resources.stdout_max`/`stderr_max`) can be
/// tighter than the job-level `max_output_bytes`; reporting the job aggregate
/// while enforcing a stream ceiling misstates the observed behavior. Falls
/// back to the job limit when no captured length provably reached a ceiling
/// (the payload was killed mid-flight before the pipes drained).
fn output_limit_hit(snapshot: &PolicySnapshot, result: &JobResult) -> u64 {
    let resources = &snapshot.declaration().resources;
    let stdout = result.stdout.len() as u64;
    let stderr = result.stderr.len() as u64;
    [
        (stdout >= resources.stdout_max, resources.stdout_max),
        (stderr >= resources.stderr_max, resources.stderr_max),
        (
            stdout + stderr >= result.max_output_bytes,
            result.max_output_bytes,
        ),
    ]
    .into_iter()
    .filter(|(hit, _)| *hit)
    .map(|(_, limit)| limit)
    .min()
    .unwrap_or(result.max_output_bytes)
}
