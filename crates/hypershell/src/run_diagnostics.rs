//! Foreground diagnostics for outcomes that require user attention.

use hypershell_core::execution::{ExecutionError, JobResult, TerminationReason};
use std::io::{self, Write};

pub(crate) fn write_execution_failure(
    output: &mut impl Write,
    error: &ExecutionError,
) -> io::Result<()> {
    match error {
        ExecutionError::Unsupported(reason) => writeln!(
            output,
            "hypershell: sandbox failure: required native capabilities unavailable: {reason}"
        ),
        ExecutionError::CommandPermissionDenied { .. } => writeln!(output, "hypershell: {error}"),
        _ => writeln!(output, "hypershell: sandbox failure: {error}"),
    }
}

pub(crate) fn write_termination(mut output: &mut impl Write, result: &JobResult) -> io::Result<()> {
    if !result.cleanup.completed {
        writeln!(
            output,
            "hypershell: sandbox failure: process cleanup could not be confirmed"
        )?;
    }
    match &result.reason {
        TerminationReason::Exited { code: 0 } => {}
        TerminationReason::Exited { code } => {
            write!(output, "hypershell: child process exited with code {code}")?;
            if cfg!(windows) && u8::try_from(*code).is_err() {
                write!(output, " (0x{:08X})", *code as u32)?;
            }
            writeln!(output)?;
        }
        reason => {
            let category = match reason {
                TerminationReason::SetupFailed { .. } | TerminationReason::RuntimeError { .. } => {
                    "sandbox failure"
                }
                _ => "termination",
            };
            write!(output, "hypershell: {category}: ")?;
            serde_json::to_writer(&mut output, reason)?;
            writeln!(output)?;
        }
    }
    output.flush()
}
