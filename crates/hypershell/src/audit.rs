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
    capabilities::{
        assess, AuditEvent as CapabilityEvent, CapabilityAssessment, ProbeIssue, ProbeReport,
        Readiness, ResidualRisk,
    },
    enforcement::KernelEnforcementReport,
    execution::{JobResult, TerminationReason},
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
        probe: &ProbeReport,
        report: Option<&KernelEnforcementReport>,
        error: Option<&str>,
        job_id: Option<hypershell_core::execution::JobId>,
    ) -> io::Result<()> {
        let context = || {
            let context = Context::policy(scope, snapshot);
            job_id.map_or(context, |id| context.with_job(id, None))
        };
        self.record(context(), AuditEvent::ProbeResult { probe })?;
        let mut assessment = report.map_or_else(
            || assess(probe, snapshot.requirements()),
            |report| report.assessment.clone(),
        );
        if let Some(error) = error {
            assessment.status = Readiness::FailClosed;
            assessment.blockers.push(ProbeIssue {
                stage: "execution_prepare".into(),
                error: error.into(),
            });
            assessment.degradations.clear();
            assessment.audit_events.clear();
            assessment
                .residual_risks
                .retain(|risk| *risk != ResidualRisk::NoCgroupResourceLimits);
        }
        self.record(
            context(),
            AuditEvent::PolicyApplied {
                assessment: &assessment,
                limits: snapshot.limits(),
                policy_compiled: true,
                execution_policy_compiled: report.is_some(),
                enforcement_installed: false,
                workload_executed: false,
                error,
            },
        )?;
        if error.is_none() && report.is_some() {
            self.assessment(context(), &assessment)?;
        }
        Ok(())
    }

    pub(crate) fn assessment(
        &mut self,
        context: Context<'_>,
        assessment: &CapabilityAssessment,
    ) -> io::Result<()> {
        for event in &assessment.audit_events {
            match event {
                CapabilityEvent::DegradeUsed {
                    degradation,
                    reason,
                } => self.record(
                    context,
                    AuditEvent::DegradeUsed {
                        degradation: *degradation,
                        reason,
                    },
                )?,
            }
        }
        if !assessment.residual_risks.is_empty() {
            self.record(
                context,
                AuditEvent::ResidualRisks {
                    risks: &assessment.residual_risks,
                },
            )?;
        }
        Ok(())
    }

    pub(crate) fn exited(
        &mut self,
        snapshot: &PolicySnapshot,
        result: &JobResult,
    ) -> io::Result<()> {
        let context = || Context::policy("run", snapshot).with_job(result.id, result.pid);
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
                Some(result.max_output_bytes),
                Some((result.stdout.len() + result.stderr.len()) as u64),
            ),
            (
                Resource::Memory,
                matches!(result.reason, TerminationReason::Oom)
                    || result
                        .cgroup_stats
                        .is_some_and(|events| events.memory_oom > 0 || events.memory_oom_kill > 0),
                snapshot.limits().max_memory(),
                result
                    .cgroup_stats
                    .map(|events| events.memory_oom.max(events.memory_oom_kill)),
            ),
            (
                Resource::Pids,
                result
                    .cgroup_stats
                    .is_some_and(|events| events.pids_max > 0),
                snapshot.limits().max_processes(),
                result.cgroup_stats.map(|events| events.pids_max),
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
