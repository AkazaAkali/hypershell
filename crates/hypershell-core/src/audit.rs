//! Typed, payload-free audit records and a fail-stop JSONL writer.
//!
//! These events describe observations made by the control plane. In particular,
//! policy compilation does not prove that the child installed enforcement.
//! The writer adds sequence numbers for ordering, not a tamper-proof hash chain.

use crate::{
    capabilities::{CapabilityAssessment, Degrade, ProbeReport, ResidualRisk},
    execution::{JobId, TerminationReason},
    policy::{Limits, PolicySnapshot},
};
use serde::Serialize;
use std::{
    io::{self, Write},
    time::{SystemTime, UNIX_EPOCH},
};

/// A record contains bounded control-plane metadata, never workload output.
pub const MAX_RECORD_BYTES: usize = 64 * 1024;

/// Identity shared by records from one command or job. Unknown values remain
/// null, including events emitted before policy selection or job acceptance.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Context<'a> {
    scope: &'a str,
    profile: Option<&'a str>,
    generation: Option<u64>,
    profile_hash: Option<&'a str>,
    job_id: Option<JobId>,
    pid: Option<u32>,
}

impl<'a> Context<'a> {
    pub fn new(scope: &'a str) -> Self {
        Self {
            scope,
            profile: None,
            generation: None,
            profile_hash: None,
            job_id: None,
            pid: None,
        }
    }

    pub fn policy(scope: &'a str, snapshot: &'a PolicySnapshot) -> Self {
        Self {
            profile: Some(snapshot.profile_name()),
            generation: Some(snapshot.generation()),
            profile_hash: Some(snapshot.profile_hash()),
            ..Self::new(scope)
        }
    }

    pub fn with_job(mut self, job_id: JobId, pid: Option<u32>) -> Self {
        self.job_id = Some(job_id);
        self.pid = pid;
        self
    }
}

/// Resource-limit observations use fixed identifiers rather than message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Resource {
    Timeout,
    Output,
    Memory,
    Pids,
}

/// No variant accepts argv, environment variables, stdin, or captured output.
/// `SandboxStarted` is emitted only after a confirmed successful exec handshake;
/// its record always carries `enforcement_installed: true`.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "event")]
pub enum AuditEvent<'a> {
    ProbeResult {
        probe: &'a ProbeReport,
    },
    PolicyApplied {
        assessment: &'a CapabilityAssessment,
        policy_compiled: bool,
        execution_policy_compiled: bool,
        enforcement_installed: bool,
        workload_executed: bool,
        error: Option<&'a str>,
        limits: &'a Limits,
    },
    SandboxStarted,
    ResourceLimit {
        resource: Resource,
        limit: Option<u64>,
        observed: Option<u64>,
    },
    SandboxExited {
        reason: &'a TerminationReason,
        exit_code: i32,
        reaped: bool,
        elapsed_ms: u64,
    },
    DegradeUsed {
        degradation: Degrade,
        reason: &'a str,
    },
    ResidualRisks {
        risks: &'a [ResidualRisk],
    },
}

/// A synchronous control-plane observer. Callers must handle errors before
/// allowing work to continue; this interface does not run inside a child or
/// the launcher's confinement handshake.
pub trait AuditSink {
    fn record(&mut self, context: Context<'_>, event: AuditEvent<'_>) -> io::Result<()>;
}

/// Each successful call writes and flushes exactly one complete JSON line.
/// After any failed call, including a partial write or flush failure, the sink
/// rejects later records so they cannot extend an incomplete record.
pub struct JsonlSink<W> {
    writer: W,
    next_sequence: u64,
    poisoned: bool,
}

impl<W: Write> JsonlSink<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            next_sequence: 1,
            poisoned: false,
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Access the transport owned by this sink. A buffered adapter may clear
    /// bytes only after it has delivered them; sequence numbers remain owned
    /// by the sink and are not reset by draining the transport.
    pub fn writer_mut(&mut self) -> &mut W {
        &mut self.writer
    }

    pub fn into_inner(self) -> W {
        self.writer
    }

    fn write_record(&mut self, context: Context<'_>, event: AuditEvent<'_>) -> io::Result<()> {
        #[derive(Serialize)]
        struct Record<'a, 'b> {
            schema: u32,
            timestamp_ms: u64,
            runtime_pid: u32,
            sequence: u64,
            #[serde(flatten)]
            context: Context<'a>,
            #[serde(flatten)]
            event: AuditEvent<'b>,
            #[serde(skip_serializing_if = "Option::is_none")]
            enforcement_installed: Option<bool>,
        }

        let next = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("audit sequence exhausted"))?;
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let record = Record {
            schema: 1,
            timestamp_ms,
            runtime_pid: std::process::id(),
            sequence: self.next_sequence,
            context,
            event,
            enforcement_installed: matches!(event, AuditEvent::SandboxStarted).then_some(true),
        };
        // Bound the serializer's buffer as well as the final transport frame.
        // Reserving one byte for LF keeps the complete record within the cap.
        struct Line(Vec<u8>);
        impl Write for Line {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if bytes.len() > MAX_RECORD_BYTES - 1 - self.0.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "audit record exceeds the 64 KiB metadata budget",
                    ));
                }
                self.0.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut line = Line(Vec::new());
        serde_json::to_writer(&mut line, &record).map_err(|error| {
            io::Error::new(
                error.io_error_kind().unwrap_or(io::ErrorKind::InvalidData),
                error,
            )
        })?;
        line.0.push(b'\n');
        self.writer.write_all(&line.0)?;
        self.writer.flush()?;
        self.next_sequence = next;
        Ok(())
    }
}

impl<W: Write> AuditSink for JsonlSink<W> {
    fn record(&mut self, context: Context<'_>, event: AuditEvent<'_>) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "audit sink is poisoned after an earlier record failure",
            ));
        }
        let result = self.write_record(context, event);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::{
        capabilities::{assess, CapabilityRequirements, NetMode},
        policy::{CompileContext, PolicyCompiler},
    };
    #[cfg(target_os = "linux")]
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    #[derive(Default)]
    struct Writer {
        bytes: Vec<u8>,
        writes: usize,
        flushes: usize,
        short: Option<usize>,
        fail_after: Option<usize>,
        fail_flush: bool,
    }

    impl Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            if self
                .fail_after
                .is_some_and(|limit| self.bytes.len() >= limit)
            {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "audit disk full",
                ));
            }
            let size = bytes.len().min(self.short.unwrap_or(usize::MAX));
            let size = size.min(
                self.fail_after
                    .map_or(usize::MAX, |limit| limit - self.bytes.len()),
            );
            self.bytes.extend_from_slice(&bytes[..size]);
            Ok(size)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            if self.fail_flush {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "audit flush failed",
                ));
            }
            Ok(())
        }
    }

    fn lines(bytes: &[u8]) -> Vec<serde_json::Value> {
        std::str::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn probe() -> ProbeReport {
        ProbeReport {
            abi: Some(3),
            namespace_ok: true,
            landlock_ok: true,
            nnp_ok: true,
            seccomp_ok: true,
            listener_ok: false,
            listener_errno: Some(libc::EBUSY),
            cgroup_writable: false,
            cgroup_delegated_path: None,
            wsl2: false,
            ptrace_scope: Some(1),
            issues: Vec::new(),
        }
    }

    #[test]
    fn escaped_strings_are_single_json_lines_with_ordered_envelope() {
        let mut sink = JsonlSink::new(Writer::default());
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        sink.record(
            Context::new("check"),
            AuditEvent::DegradeUsed {
                degradation: Degrade::NoCgroup,
                reason: "quote\" newline\nslash\\ unicode中文",
            },
        )
        .unwrap();
        sink.record(Context::new("run"), AuditEvent::SandboxStarted)
            .unwrap();
        let writer = sink.into_inner();
        assert_eq!(writer.flushes, 2);
        assert_eq!(writer.writes, 2);
        assert!(writer.bytes.ends_with(b"\n"));
        assert_eq!(
            writer.bytes.iter().filter(|byte| **byte == b'\n').count(),
            2
        );
        let records = lines(&writer.bytes);
        assert_eq!(records[0]["reason"], "quote\" newline\nslash\\ unicode中文");
        assert_eq!(records[0]["degradation"], "no_cgroup");
        assert_eq!(records[0]["schema"], 1);
        assert_eq!(records[0]["runtime_pid"], std::process::id());
        assert_eq!(records[0]["sequence"], 1);
        assert_eq!(records[1]["sequence"], 2);
        assert!(records[0]["timestamp_ms"].as_u64().unwrap() as u128 >= before);
        assert_eq!(records[0]["scope"], "check");
        assert!(records[0]["profile"].is_null());
        assert!(records[0]["job_id"].is_null());
        assert_eq!(records[1]["enforcement_installed"], true);
        assert!(records[0].get("hash").is_none());
        assert!(records[0].get("previous_hash").is_none());
    }

    #[test]
    fn short_writes_are_completed_before_flush() {
        let mut sink = JsonlSink::new(Writer {
            short: Some(3),
            ..Writer::default()
        });
        sink.record(Context::new("run"), AuditEvent::SandboxStarted)
            .unwrap();
        assert!(!sink.is_poisoned());
        let writer = sink.into_inner();
        assert!(writer.writes > 1);
        assert_eq!(writer.flushes, 1);
        assert_eq!(lines(&writer.bytes)[0]["event"], "SandboxStarted");
    }

    #[test]
    fn draining_a_buffer_keeps_the_sequence_for_the_next_frame() {
        let mut sink = JsonlSink::new(Vec::new());
        sink.record(Context::new("run"), AuditEvent::SandboxStarted)
            .unwrap();
        assert_eq!(lines(sink.writer_mut())[0]["sequence"], 1);
        sink.writer_mut().clear();
        sink.record(
            Context::new("run"),
            AuditEvent::ResourceLimit {
                resource: Resource::Pids,
                limit: Some(4),
                observed: Some(1),
            },
        )
        .unwrap();
        assert_eq!(lines(&sink.into_inner())[0]["sequence"], 2);
    }

    #[test]
    fn oversized_metadata_fails_without_writing_and_poisons_the_sink() {
        let mut sink = JsonlSink::new(Writer::default());
        let reason = "x".repeat(MAX_RECORD_BYTES);
        let error = sink
            .record(
                Context::new("run"),
                AuditEvent::DegradeUsed {
                    degradation: Degrade::NoCgroup,
                    reason: &reason,
                },
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(sink.is_poisoned());
        assert_eq!(sink.writer_mut().writes, 0);
        assert_eq!(sink.writer_mut().flushes, 0);
        assert!(sink
            .record(Context::new("run"), AuditEvent::SandboxStarted)
            .is_err());
    }

    #[test]
    fn partial_write_failure_poisoning_prevents_extending_a_corrupt_line() {
        let mut sink = JsonlSink::new(Writer {
            fail_after: Some(7),
            ..Writer::default()
        });
        assert_eq!(
            sink.record(Context::new("run"), AuditEvent::SandboxStarted)
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert!(sink.is_poisoned());
        let writes = sink.writer.writes;
        assert_eq!(
            sink.record(Context::new("run"), AuditEvent::SandboxStarted)
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(sink.writer.writes, writes);
        assert_eq!(sink.into_inner().bytes.len(), 7);
    }

    #[test]
    fn zero_length_write_and_flush_failure_also_poison() {
        let mut sink = JsonlSink::new(Writer {
            short: Some(0),
            ..Writer::default()
        });
        assert_eq!(
            sink.record(Context::new("run"), AuditEvent::SandboxStarted)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WriteZero
        );
        assert!(sink.is_poisoned());
        let mut sink = JsonlSink::new(Writer {
            fail_flush: true,
            ..Writer::default()
        });
        assert!(sink
            .record(Context::new("run"), AuditEvent::SandboxStarted)
            .is_err());
        assert!(sink.is_poisoned());
        let bytes = sink.writer.bytes.len();
        assert!(sink
            .record(Context::new("run"), AuditEvent::SandboxStarted)
            .is_err());
        assert_eq!(sink.writer.bytes.len(), bytes);
        assert_eq!(sink.writer.flushes, 1);
    }

    #[cfg(target_os = "linux")]
    struct Fixture(PathBuf);
    #[cfg(target_os = "linux")]
    impl Fixture {
        fn snapshot(&self) -> PolicySnapshot {
            let context = CompileContext {
                workspace: self.0.join("workspace"),
                job_scratch: self.0.join("scratch"),
                home: self.0.join("home"),
                uid: 12345,
            };
            for path in [&context.workspace, &context.job_scratch, &context.home] {
                fs::create_dir_all(path).unwrap();
            }
            PolicyCompiler::new(None)
                .compile_source(
                    "audit-test",
                    r#"
schema = 1
name = "audit-test"
abi_required = 3
supervisor_required = false
[fs]
writable = ["{job_scratch}"]
backend = "plain"
[net]
mode = "none"
[limits]
max_memory = "1M"
max_processes = 4
max_output_bytes = 1024
timeout = "1s"
[degrade]
allow = ["no_cgroup"]
"#,
                    &context,
                    None,
                )
                .unwrap()
        }
    }
    #[cfg(target_os = "linux")]
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn policy_and_probe_events_preserve_observations_without_claiming_execution() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "hypershell-audit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        let snapshot = fixture.snapshot();
        let report = probe();
        let assessment = assess(
            &report,
            &CapabilityRequirements {
                abi_required: 3,
                landlock: crate::capabilities::LandlockMode::Auto,
                net_mode: NetMode::None,
                supervisor_required: false,
                degrade_allow: vec![Degrade::NoCgroup],
            },
        );
        let context = Context::policy("check", &snapshot);
        let mut sink = JsonlSink::new(Vec::new());
        sink.record(context, AuditEvent::ProbeResult { probe: &report })
            .unwrap();
        sink.record(
            context,
            AuditEvent::PolicyApplied {
                assessment: &assessment,
                policy_compiled: true,
                execution_policy_compiled: false,
                enforcement_installed: false,
                workload_executed: false,
                error: Some("preflight only"),
                limits: snapshot.limits(),
            },
        )
        .unwrap();
        sink.record(
            context,
            AuditEvent::ResidualRisks {
                risks: &assessment.residual_risks,
            },
        )
        .unwrap();
        let records = lines(&sink.into_inner());
        assert_eq!(records[0]["profile"], snapshot.profile_name());
        assert_eq!(records[0]["generation"], snapshot.generation());
        assert_eq!(records[0]["profile_hash"], snapshot.profile_hash());
        assert_eq!(records[0]["probe"]["listener_errno"], libc::EBUSY);
        assert_eq!(records[1]["enforcement_installed"], false);
        assert_eq!(records[1]["workload_executed"], false);
        assert_eq!(records[1]["execution_policy_compiled"], false);
        assert_eq!(records[1]["limits"]["timeout_ms"], 1000);
        assert_eq!(records[1]["assessment"]["status"], "Degraded");
        assert_eq!(records[1]["error"], "preflight only");
        assert_eq!(
            records[2]["risks"],
            serde_json::to_value(&assessment.residual_risks).unwrap()
        );
    }

    #[test]
    fn typed_resource_and_exit_events_do_not_include_payloads() {
        let mut sink = JsonlSink::new(Vec::new());
        for resource in [
            Resource::Timeout,
            Resource::Output,
            Resource::Memory,
            Resource::Pids,
        ] {
            sink.record(
                Context::new("run"),
                AuditEvent::ResourceLimit {
                    resource,
                    limit: Some(1024),
                    observed: None,
                },
            )
            .unwrap();
        }
        sink.record(
            Context::new("run"),
            AuditEvent::SandboxExited {
                reason: &TerminationReason::Timeout,
                exit_code: 124,
                reaped: true,
                elapsed_ms: 1000,
            },
        )
        .unwrap();
        let records = lines(&sink.into_inner());
        for (record, expected) in records.iter().zip(["timeout", "output", "memory", "pids"]) {
            assert_eq!(record["resource"], expected);
            assert_eq!(record["limit"], 1024);
            assert!(record["observed"].is_null());
        }
        assert_eq!(records[4]["reason"]["kind"], "timeout");
        assert_eq!(records[4]["exit_code"], 124);
        assert_eq!(records[4]["reaped"], true);
        for record in records {
            for excluded in ["argv", "env", "stdin", "stdout", "stderr", "output"] {
                assert!(record.get(excluded).is_none());
            }
        }
    }
}
