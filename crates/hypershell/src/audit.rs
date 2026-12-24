//! CLI transport for the shared JSONL format. Only the main thread writes.

#[cfg(target_os = "linux")]
mod denials;
#[cfg(target_os = "linux")]
mod rotation;
mod storage;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};
use storage::{Destination, Fallback};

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

pub(crate) struct Audit {
    // One serialized record at a time. Started is drained without blocking the
    // job's control loop; no borrowed policy/result survives in this queue.
    encoder: JsonlSink<Vec<u8>>,
    file: Option<File>,
    offset: usize,
    retry_len: Option<u64>,
    destination: Option<Destination>,
    fallback: Fallback,
    enabled: bool,
    #[cfg(target_os = "linux")]
    denials: Option<denials::Session>,
}

impl Audit {
    pub(crate) fn probe(path: Option<&Path>) -> io::Result<Self> {
        Self::open(path.map(Destination::explicit).map(Ok), true)
    }

    pub(crate) fn for_policy(
        snapshot: &PolicySnapshot,
        path: Option<&Path>,
        no_notify: bool,
    ) -> io::Result<Self> {
        let policy = &snapshot.declaration().audit;
        let destination = policy.enabled.then(|| match path {
            Some(path) => Ok(Destination::explicit(path)),
            None => Destination::for_run(snapshot),
        });
        let audit = Self::open(destination, policy.redact_secrets)?;
        #[cfg(target_os = "linux")]
        let audit = Self {
            denials: policy
                .enabled
                .then(|| denials::Session::new(policy, no_notify)),
            ..audit
        };
        #[cfg(not(target_os = "linux"))]
        let _ = no_notify;
        Ok(audit)
    }

    fn open(target: Option<io::Result<Destination>>, redact: bool) -> io::Result<Self> {
        let mut audit = Self {
            enabled: target.is_some(),
            file: None,
            destination: None,
            encoder: JsonlSink::new(Vec::new()).with_redaction(redact),
            offset: 0,
            retry_len: None,
            fallback: Fallback::new("audit"),
            #[cfg(target_os = "linux")]
            denials: None,
        };
        if let Some(target) = target {
            match target {
                Err(err) => audit.fallback.fail(&err, true),
                Ok(dest) => {
                    match dest.open() {
                        Ok(file) => audit.file = Some(file),
                        Err(e) if !dest.managed && storage::invalid_target(&e) => return Err(e),
                        Err(e) => audit.fallback.fail(&e, false),
                    }
                    audit.destination = Some(dest);
                }
            }
        }
        Ok(audit)
    }

    pub(crate) fn record(&mut self, context: Context<'_>, event: AuditEvent<'_>) -> io::Result<()> {
        self.drain(true);
        self.enqueue(context, event)?;
        self.drain(true);
        Ok(())
    }

    pub(crate) fn enqueue(
        &mut self,
        context: Context<'_>,
        event: AuditEvent<'_>,
    ) -> io::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if !self.encoder.writer_mut().is_empty() {
            return Err(io::Error::other(
                "audit sink failed or has a pending record",
            ));
        }
        #[cfg(target_os = "linux")]
        let detail = self
            .denials
            .as_ref()
            .filter(|_| matches!(event, AuditEvent::SandboxStarted))
            .map(|session| json!({"seccomp_notify":session.status()}));
        #[cfg(target_os = "linux")]
        let context = if detail.is_some() {
            context.with_audit_detail(detail.as_ref())
        } else {
            context
        };
        if self.destination.as_ref().is_some_and(|d| !d.managed) {
            return self.encoder.record(context, event);
        }
        if !self.encoder.encode_optional(context, event)? {
            storage::warn_oversized();
        }
        Ok(())
    }

    /// Started is pumped once per iteration so signal handling can continue.
    #[cfg(unix)]
    pub(crate) fn pump(&mut self) {
        self.drain(false);
    }

    fn write_pending(&mut self, finish: bool) -> io::Result<bool> {
        let dest = self.destination.as_ref().expect("retryable audit path");
        if self.file.is_none() {
            self.file = Some(dest.open()?);
        }
        let file = self.file.as_mut().unwrap();
        if let Some(size) = self.retry_len {
            storage::check_retry(file, dest, size)?;
        }
        let line = self.encoder.writer_mut();
        while self.offset < line.len() {
            match file.write(&line[self.offset..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.offset += n,
                Err(e)
                    if !finish
                        && matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                {
                    return Ok(false)
                }
                Err(e) => return Err(e),
            }
            if !finish && self.offset < line.len() {
                return Ok(false);
            }
        }
        file.flush()?;
        self.retry_len = None;
        Ok(true)
    }

    fn drain(&mut self, finish: bool) {
        if self.encoder.writer_mut().is_empty() {
            return;
        }
        if self.fallback.ready() {
            match self.write_pending(finish) {
                Ok(false) => return,
                Ok(true) => self.fallback.recovered(),
                Err(e) => {
                    if self.retry_len.is_none() {
                        self.retry_len = self
                            .file
                            .as_ref()
                            .and_then(|f| f.metadata().ok())
                            .map(|m| m.len());
                    }
                    let uncertain =
                        self.offset != 0 || (self.file.is_some() && self.retry_len.is_none());
                    self.fallback
                        .fail(&e, uncertain || storage::invalid_target(&e));
                }
            }
        }
        let line = self.encoder.writer_mut();
        if self.fallback.retrying() {
            self.fallback.emit(line);
        }
        self.offset = 0;
        line.clear();
    }

    pub(crate) fn policy(
        &mut self,
        scope: &str,
        snapshot: &PolicySnapshot,
        probe: &BackendProbe,
        prepared: Option<Prepared<'_>>,
        error: Option<&ExecutionError>,
    ) -> io::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let mut context = Context::policy(scope, snapshot);
        if let Some((_, hash, id, _)) = prepared {
            context = context.with_policy_hash(hash).with_job(id, None);
            #[cfg(target_os = "linux")]
            if let Some(session) = &mut self.denials {
                session.start(id, hash, self.destination.as_ref());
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
        if !self.enabled {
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
