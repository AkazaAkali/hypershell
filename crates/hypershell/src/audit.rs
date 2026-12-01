//! CLI transport for the shared JSONL format. Only the main thread writes.

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use hypershell_core::{
    audit::{AuditEvent, AuditSink, Context, JsonlSink, Resource},
    backend::{BackendProbe, PreparationReport},
    execution::{JobId, JobResult, TerminationReason},
    policy::PolicySnapshot,
};

#[cfg(unix)]
use crate::run_cmd::fd_stat;
#[cfg(unix)]
use std::os::{
    fd::{AsRawFd, FromRawFd},
    unix::fs::OpenOptionsExt,
};

/// File-open flags shared by the explicit and default audit destinations.
#[cfg(unix)]
const AUDIT_OPEN_FLAGS: i32 =
    libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;

pub(crate) struct Audit {
    // One serialized record at a time. Started is drained without blocking the
    // job's control loop; no borrowed policy/result survives in this queue.
    encoder: JsonlSink<Vec<u8>>,
    file: File,
    // Set when the destination was chosen by default: the path is announced
    // on stderr so interactive terminals stay payload-clean.
    path: Option<PathBuf>,
    offset: usize,
    failed: bool,
}

impl Audit {
    pub(crate) fn new(path: Option<&Path>) -> io::Result<Self> {
        let (file, path) = match path {
            None => {
                // The default sink is a private per-run file, not the
                // terminal: audit events stay complete without burying the
                // payload's output.
                let (file, path) = private_temporary_audit()?;
                (file, Some(path))
            }
            Some(path) => (explicit_audit_file(path)?, None),
        };
        Ok(Self {
            encoder: JsonlSink::new(Vec::new()),
            file,
            path,
            offset: 0,
            failed: false,
        })
    }

    /// One stderr line pointing at the default audit file so the events stay
    /// discoverable. Explicit `--audit-log` destinations are not announced.
    pub(crate) fn announce(&self) -> io::Result<()> {
        match &self.path {
            Some(path) => {
                writeln!(io::stderr().lock(), "hypershell: audit: {}", path.display())
            }
            None => Ok(()),
        }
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
    #[cfg(unix)]
    pub(crate) fn pump(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("audit sink failed"));
        }
        let pending = &self.encoder.writer_mut()[self.offset..];
        if pending.is_empty() {
            return Ok(());
        }
        let result = self.file.write(pending);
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
        let result = self
            .file
            .write_all(pending)
            .and_then(|()| self.file.flush());
        if let Err(error) = result {
            self.failed = true;
            return Err(error);
        }
        self.encoder.writer_mut().clear();
        self.offset = 0;
        Ok(())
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

#[cfg(unix)]
fn explicit_audit_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(AUDIT_OPEN_FLAGS)
        .open(path)?;
    finish_audit_file(file)
}

#[cfg(windows)]
fn explicit_audit_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

/// The default destination: a fresh 0600 file under the system temporary
/// directory. Retention follows the directory's normal cleanup policy.
fn private_temporary_audit() -> io::Result<(File, PathBuf)> {
    let directory = std::env::temp_dir();
    let pid = std::process::id();
    for attempt in 0..64u32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|since| since.as_nanos())
            .unwrap_or_default();
        let path = directory.join(format!(
            "hypershell-audit-{pid:x}-{nanos:x}-{attempt:x}.jsonl"
        ));
        let mut options = OpenOptions::new();
        options.append(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600).custom_flags(AUDIT_OPEN_FLAGS);
        let opened = options.open(&path);
        match opened {
            Ok(file) => return finish_audit_file(file).map(|file| (file, path)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(
        "cannot create a private audit file in the temporary directory",
    ))
}

#[cfg(unix)]
fn finish_audit_file(mut file: File) -> io::Result<File> {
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
        if fd_stat(fd)
            .is_ok_and(|stdio| (stdio.st_dev, stdio.st_ino) == (actual.st_dev, actual.st_ino))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "audit log must be separate from stdout and stderr",
            ));
        }
    }
    Ok(file)
}

#[cfg(windows)]
fn finish_audit_file(file: File) -> io::Result<File> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "audit log must be a regular file",
        ));
    }
    Ok(file)
}
