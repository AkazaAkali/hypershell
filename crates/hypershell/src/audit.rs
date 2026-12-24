//! CLI transport for the shared JSONL format. Only the main thread writes.

#[cfg(target_os = "linux")]
mod denials;
use serde_json::{json, Value};
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    path::Path,
};

use hypershell_core::{
    audit::{AuditEvent, AuditSink, Context, JsonlSink, Resource},
    backend::{BackendProbe, PreparationReport},
    execution::{ExecutionError, JobId, JobResult, OutputUsage, TerminationReason},
    policy::{ExpansionEntry, PolicySnapshot},
};

/// A prepared plan: its report, policy hash, job id and the additions it kept.
pub(crate) type Prepared<'a> = (
    &'a PreparationReport,
    &'a str,
    JobId,
    Option<&'a [ExpansionEntry]>,
);

#[cfg(unix)]
use crate::run_cmd::fd_stat;
#[cfg(unix)]
use std::os::{
    fd::{AsRawFd, FromRawFd},
    unix::fs::OpenOptionsExt,
};

/// File-open flags for the explicit audit destination.
#[cfg(unix)]
const AUDIT_OPEN_FLAGS: i32 =
    libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;

pub(crate) struct Audit {
    // One serialized record at a time. Started is drained without blocking the
    // job's control loop; no borrowed policy/result survives in this queue.
    encoder: JsonlSink<Vec<u8>>,
    file: Option<File>,
    offset: usize,
    failed: bool,
    #[cfg(target_os = "linux")]
    denials: Option<denials::Session>,
}

impl Audit {
    pub(crate) fn new(path: Option<&Path>) -> io::Result<Self> {
        let file = path.map(explicit_audit_file).transpose()?;
        Ok(Self {
            encoder: JsonlSink::new(Vec::new()),
            file,
            offset: 0,
            failed: false,
            #[cfg(target_os = "linux")]
            denials: None,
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
        if self.file.is_none() {
            return Ok(());
        }
        if self.failed || !self.encoder.writer_mut().is_empty() {
            return Err(io::Error::other(
                "audit sink failed or has a pending record",
            ));
        }
        #[cfg(target_os = "linux")]
        if matches!(event, AuditEvent::SandboxStarted) {
            if let Some(session) = &self.denials {
                let detail = json!({"seccomp_notify":session.status()});
                return self
                    .encoder
                    .record(context.with_audit_detail(Some(&detail)), event);
            }
        }
        self.encoder.record(context, event)
    }

    /// One bounded attempt while the workload is live. WouldBlock leaves the
    /// record pending so signals, timeout observation and PTY relay keep moving.
    #[cfg(unix)]
    pub(crate) fn pump(&mut self) -> io::Result<()> {
        let Some(file) = &mut self.file else {
            return Ok(());
        };
        if self.failed {
            return Err(io::Error::other("audit sink failed"));
        }
        let pending = &self.encoder.writer_mut()[self.offset..];
        if pending.is_empty() {
            return Ok(());
        }
        let result = file.write(pending);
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
        let Some(file) = &mut self.file else {
            return Ok(());
        };
        if self.failed {
            return Err(io::Error::other("audit sink failed"));
        }
        let pending = &self.encoder.writer_mut()[self.offset..];
        let result = file.write_all(pending).and_then(|()| file.flush());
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
        prepared: Option<Prepared<'_>>,
        error: Option<&ExecutionError>,
    ) -> io::Result<()> {
        if self.file.is_none() {
            return Ok(());
        }
        let mut context = Context::policy(scope, snapshot);
        if let Some((_, hash, id, _)) = prepared {
            context = context.with_policy_hash(hash).with_job(id, None);
            #[cfg(target_os = "linux")]
            if let Some(session) = &mut self.denials {
                session.start(id, hash);
            }
        }
        self.record(context, AuditEvent::ProbeResult { probe })?;
        // Only a prepared plan applies additions, and only those it kept.
        if let Some((_, _, _, Some(entries))) = prepared {
            self.record(context, AuditEvent::ExpansionApplied { entries })?;
        }
        let audit = &snapshot.declaration().audit;
        let detail = match error {
            Some(ExecutionError::CommandPermissionDenied { rule_index })
                if audit.should_record_denied() =>
            {
                Some(
                    json!({"decision":"entry_denied","source":if rule_index.is_some() {"exec_rules.denylist"} else {"exec_rules.default"},"rule_index":rule_index}),
                )
            }
            Some(ExecutionError::CommandPermissionDenied { .. }) => None,
            Some(ExecutionError::Io(e)) => {
                Some(json!({"decision":"preparation_failed","errno":e.raw_os_error()}))
            }
            Some(_) => Some(json!({"decision":"preparation_failed"})),
            None => prepared.map(|(report, _, _, _)| preparation_detail(&report.details)),
        };
        let message = error.map(ToString::to_string);
        self.record(
            context.with_audit_detail(detail.as_ref()),
            AuditEvent::PolicyApplied {
                preparation: prepared.map(|(report, _, _, _)| report),
                limits: snapshot.limits(),
                policy_compiled: true,
                execution_policy_compiled: prepared.is_some(),
                enforcement_installed: false,
                workload_executed: false,
                error: message.as_deref(),
            },
        )
    }

    pub(crate) fn exited(
        &mut self,
        snapshot: &PolicySnapshot,
        result: &JobResult,
        timeout: Option<std::time::Duration>,
    ) -> io::Result<()> {
        if self.file.is_none() {
            return Ok(());
        }
        let context = || {
            Context::policy("run", snapshot)
                .with_policy_hash(&result.profile_hash)
                .with_job(result.id, result.pid)
        };
        if matches!(result.reason, TerminationReason::Timeout) {
            self.record(
                context(),
                AuditEvent::ResourceLimit {
                    resource: Resource::Timeout,
                    limit: timeout.map(|t| t.as_millis() as u64),
                    observed: None,
                },
            )?;
        }
        if matches!(result.reason, TerminationReason::OutputLimit) {
            let resources = &snapshot.declaration().resources;
            let (limit, source, observed) = output_limit_hit(
                result.output_usage,
                resources.stdout_max,
                resources.stderr_max,
                result.max_output_bytes,
            );
            self.record(
                context().with_audit_detail(Some(&json!({"source":source}))),
                AuditEvent::ResourceLimit {
                    resource: Resource::Output,
                    limit: Some(limit),
                    observed: Some(observed),
                },
            )?;
        }
        let mut detail = json!({"preparation_ms":result.preparation_duration.as_millis(),"queue_ms":result.queue_duration.as_millis(),
            "workload_executed":result.workload_executed,"cleanup": result.cleanup});
        if let Some(stats) = &result.cgroup_stats {
            detail["cgroup_stats"] = stats.clone();
        }
        #[cfg(target_os = "linux")]
        if let Some(session) = &mut self.denials {
            detail["seccomp_notify"] = session.finish();
        }
        self.record(
            context().with_audit_detail(Some(&detail)),
            AuditEvent::SandboxExited {
                reason: &result.reason,
                exit_code: result.exit_code,
                reaped: result.reaped,
                elapsed_ms: result.elapsed.as_millis().try_into().unwrap_or(u64::MAX),
            },
        )
    }
}

fn preparation_detail(d: &Value) -> Value {
    let mut detail = json!({"decision":"prepared"});
    if let Some(isolation) = d.get("filesystem_isolation") {
        let count = |v: &Value| v.as_array().map(Vec::len);
        detail["filesystem"] = json!({
            "isolation": isolation,
            "directory_grants": count(&d["directory_grants"]),
            "aliases": count(&d["filesystem_aliases"]),
            "masked": count(&d["filesystem_deny"]["masked"]),
            "ignored_missing": count(&d["filesystem_deny"]["ignored_missing"]),
            "skipped_missing": count(&d["filesystem_read_only_if_exists"]["skipped_missing"]),
        });
    }
    detail
}

/// The output constraint that actually fired, for the `ResourceLimit` event.
/// A per-stream policy ceiling (`resources.stdout_max`/`stderr_max`) can be
/// tighter than the job-level `max_output_bytes`; reporting the job aggregate
/// while enforcing a stream ceiling misstates the observed behavior. Falls
/// back to the job limit when no measured length provably reached a ceiling
/// (the payload was killed mid-flight before the pipes drained).
fn output_limit_hit(
    usage: OutputUsage,
    stdout_max: u64,
    stderr_max: u64,
    aggregate: u64,
) -> (u64, Option<&'static str>, u64) {
    let observed = usage.stdout.saturating_add(usage.stderr);
    let mut hits = [
        ("stdout", usage.stdout, stdout_max),
        ("stderr", usage.stderr, stderr_max),
        ("aggregate", observed, aggregate),
    ]
    .into_iter()
    .filter(|&(_, bytes, bound)| bound > 0 && bytes >= bound);
    let Some((source, _, limit)) = hits.next() else {
        return (aggregate, None, observed);
    };
    match hits.map(|(_, _, limit)| limit).min() {
        Some(other) => (limit.min(other), None, observed),
        None => (limit, Some(source), observed),
    }
}

#[test]
fn output_limit_uses_raw_counts_even_without_retained_output() {
    let usage = OutputUsage {
        stdout: 7,
        stderr: 3,
    };
    assert_eq!(output_limit_hit(usage, 7, 8, 15), (7, Some("stdout"), 10));
    assert_eq!(output_limit_hit(usage, 0, 3, 0), (3, Some("stderr"), 10));
    assert_eq!(
        output_limit_hit(usage, 0, 0, 10),
        (10, Some("aggregate"), 10)
    );
    assert_eq!(output_limit_hit(usage, 7, 8, 10), (7, None, 10));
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
