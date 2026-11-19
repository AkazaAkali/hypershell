use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use crate::{
    audit::Audit,
    check_json::{merge_assessment, prepare_check, CheckReport, ProbeDocument, ProbeView},
    run_cmd::{InterruptibleWriter, SignalHandlers},
};
use hypershell_core::audit::{AuditEvent, Context};
use hypershell_core::capabilities::{assess, probe, ProbeReport, Readiness};
use hypershell_core::enforcement::{BACKEND, CLEANUP_SCOPE};
use serde::Serialize;

const SCOPE: &str = "policy_check";

pub fn run(
    selector: Option<&OsStr>,
    json: bool,
    options: &crate::profile::Options,
    audit_log: Option<&Path>,
) -> io::Result<ExitCode> {
    with_signals(|diagnostic| {
        let mut output = InterruptibleWriter::new(libc::STDOUT_FILENO)?;
        run_inner(&mut output, selector, json, options, audit_log, diagnostic)
    })
}

// Consume audit/cancellation failures before restoring handlers: falling back
// to main's ordinary stderr could block on the very sink that just failed.
fn with_signals(
    work: impl FnOnce(&mut InterruptibleWriter) -> io::Result<ExitCode>,
) -> io::Result<ExitCode> {
    let mut handlers = SignalHandlers::install()?;
    let result = match InterruptibleWriter::new(libc::STDERR_FILENO) {
        Ok(mut diagnostic) => match work(&mut diagnostic) {
            Ok(code) => code,
            Err(error) if crate::run_cmd::is_cancelled(&error) => {
                let signal = crate::run_cmd::interrupted_signal();
                ExitCode::from(u8::try_from(128 + signal).unwrap_or(125))
            }
            Err(error) => {
                let _ = writeln!(
                    diagnostic,
                    "hypershell: diagnostic probe or output failed: {error}"
                );
                ExitCode::from(125)
            }
        },
        Err(_) => ExitCode::from(125),
    };
    Ok(if handlers.restore().is_ok() {
        result
    } else {
        ExitCode::from(125)
    })
}

pub fn probe_run(json: bool, audit_log: Option<&Path>) -> io::Result<ExitCode> {
    with_signals(|_| {
        let mut output = InterruptibleWriter::new(libc::STDOUT_FILENO)?;
        let mut audit = Audit::new(audit_log)?;
        let report = probe()?;
        audit.record(
            Context::new("probe_only"),
            AuditEvent::ProbeResult { probe: &report },
        )?;
        if json {
            let document = ProbeDocument {
                backend: BACKEND,
                cleanup_scope: CLEANUP_SCOPE,
                hard_resource_limits: report.cgroup_writable,
                probe: ProbeView::linux(&report),
            };
            serde_json::to_writer(&mut output, &document)?;
            writeln!(output)?;
        } else {
            write_probe(&mut output, &report)?;
            writeln!(
                output,
                "Probe completed; policy feasibility has not been evaluated."
            )?;
        }
        output.flush()?;
        Ok(ExitCode::SUCCESS)
    })
}

fn run_inner(
    output: &mut impl Write,
    selector: Option<&OsStr>,
    json: bool,
    options: &crate::profile::Options,
    audit_log: Option<&Path>,
    diagnostic: &mut InterruptibleWriter,
) -> io::Result<ExitCode> {
    let mut audit = Audit::new(audit_log)?;
    let profile = match crate::profile::load(selector, options) {
        Ok(profile) => profile,
        Err(crate::profile::Error::Io(error)) => return Err(error),
        Err(crate::profile::Error::Rejected(error)) => {
            writeln!(diagnostic, "hypershell: profile rejected: {error}")?;
            return Ok(ExitCode::from(126));
        }
    };
    let report = probe()?;
    let mut assessment = assess(&report, profile.requirements());
    let (execution_enforcement, preparation_error) = if assessment.status != Readiness::FailClosed {
        prepare_check(&profile, &report)
    } else {
        (None, None)
    };
    assessment = merge_assessment(
        assessment,
        execution_enforcement.as_ref(),
        preparation_error.as_ref(),
    );

    // Preflight compilation is not installation. Even failed readiness gets a
    // PolicyApplied record with its blockers; no workload event is fabricated.
    let context = Context::policy(SCOPE, &profile);
    audit.record(context, AuditEvent::ProbeResult { probe: &report })?;
    audit.record(
        context,
        AuditEvent::PolicyApplied {
            assessment: &assessment,
            policy_compiled: true,
            execution_policy_compiled: execution_enforcement.is_some(),
            enforcement_installed: false,
            workload_executed: false,
            error: preparation_error.as_ref().map(|error| error.error.as_str()),
            limits: profile.limits(),
        },
    )?;
    audit.assessment(context, &assessment)?;

    if json {
        serde_json::to_writer(
            &mut *output,
            &CheckReport {
                backend: BACKEND,
                cleanup_scope: CLEANUP_SCOPE,
                hard_resource_limits: report.cgroup_writable,
                profile: profile.profile_name(),
                scope: SCOPE,
                execution_policy_compiled: execution_enforcement.is_some(),
                enforcement_installed: false,
                workload_executed: false,
                policy_compiled: true,
                snapshot: &profile,
                warnings: crate::profile::warnings(profile.profile_name()),
                requirements: profile.requirements(),
                probe: ProbeView::linux(&report),
                assessment: &assessment,
                execution_enforcement: execution_enforcement.as_ref(),
                preparation_error: preparation_error.as_ref(),
            },
        )?;
        writeln!(output)?;
    } else {
        writeln!(output, "profile: {}", profile.profile_name())?;
        writeln!(
            output,
            "Policy compiled; execution enforcement is not installed."
        )?;
        write_json_field(
            output,
            "execution_policy_compiled",
            &execution_enforcement.is_some(),
        )?;
        write_json_field(output, "enforcement_installed", &false)?;
        write_json_field(output, "workload_executed", &false)?;
        write_json_field(output, "execution_enforcement", &execution_enforcement)?;
        write_json_field(output, "preparation_error", &preparation_error)?;
        write_json_field(output, "snapshot", &profile)?;
        write_json_field(
            output,
            "warnings",
            &crate::profile::warnings(profile.profile_name()),
        )?;
        write_json_field(output, "requirements", profile.requirements())?;
        write_probe(output, &report)?;
        write_json_field(output, "status", &assessment.status)?;
        write_json_field(
            output,
            "required_compensations",
            &assessment.required_compensations,
        )?;
        write_json_field(output, "residual_risks", &assessment.residual_risks)?;
        writeln!(output, "blockers: {}", assessment.blockers.len())?;
        for blocker in &assessment.blockers {
            writeln!(output, "  {}: {}", blocker.stage, blocker.error)?;
        }
        write_json_field(output, "degradations", &assessment.degradations)?;
    }
    output.flush()?;
    Ok(if let Some(error) = preparation_error {
        ExitCode::from(u8::try_from(error.exit_code).unwrap_or(125))
    } else if assessment.status == Readiness::FailClosed {
        ExitCode::from(126)
    } else {
        ExitCode::SUCCESS
    })
}

fn write_json_field(
    output: &mut impl Write,
    label: &str,
    value: &impl Serialize,
) -> io::Result<()> {
    write!(output, "{label}: ")?;
    serde_json::to_writer(&mut *output, value)?;
    writeln!(output)
}

pub fn write_probe(output: &mut impl Write, report: &ProbeReport) -> io::Result<()> {
    writeln!(output, "abi: {:?}", report.abi)?;
    writeln!(output, "namespace_ok: {}", report.namespace_ok)?;
    writeln!(output, "landlock_ok: {}", report.landlock_ok)?;
    writeln!(output, "nnp_ok: {}", report.nnp_ok)?;
    writeln!(output, "seccomp_ok: {}", report.seccomp_ok)?;
    writeln!(output, "listener_ok: {}", report.listener_ok)?;
    writeln!(output, "listener_errno: {:?}", report.listener_errno)?;
    writeln!(output, "cgroup_writable: {}", report.cgroup_writable)?;
    writeln!(
        output,
        "cgroup_delegated_path: {:?}",
        report.cgroup_delegated_path
    )?;
    writeln!(output, "wsl2: {}", report.wsl2)?;
    writeln!(output, "ptrace_scope: {:?}", report.ptrace_scope)?;
    writeln!(output, "issues: {}", report.issues.len())?;
    for issue in &report.issues {
        writeln!(output, "  {}: {}", issue.stage, issue.error)?;
    }
    Ok(())
}
