use std::ffi::OsStr;
use std::io::{self, Write};
use std::process::ExitCode;

use hypershell_core::policy::PolicySnapshot;
use serde::Serialize;

pub fn reject(error: crate::profile::Error) -> io::Result<ExitCode> {
    match error {
        crate::profile::Error::Io(error) => Err(error),
        crate::profile::Error::Rejected(error) => {
            writeln!(io::stderr().lock(), "hypershell: profile rejected: {error}")?;
            Ok(ExitCode::from(126))
        }
    }
}

pub fn list(output: &mut impl Write, json: bool) -> io::Result<ExitCode> {
    let entries = match crate::profile::list() {
        Ok(entries) => entries,
        Err(error) => return reject(error),
    };
    if json {
        serde_json::to_writer(&mut *output, &entries)?;
        writeln!(output)?;
    } else {
        for entry in entries {
            writeln!(output, "{} ({})", entry.name, entry.origin)?;
            for warning in entry.warnings {
                writeln!(output, "  WARNING: {warning}")?;
            }
        }
    }
    output.flush()?;
    Ok(ExitCode::SUCCESS)
}

#[derive(Serialize)]
struct SourceReport<'a> {
    profile: &'a str,
    origin: &'static str,
    source: &'a str,
    warnings: Vec<&'static str>,
}

pub fn show(output: &mut impl Write, selector: &OsStr, json: bool) -> io::Result<ExitCode> {
    let (name, source, origin) = match crate::profile::source(selector) {
        Ok(source) => source,
        Err(error) => return reject(error),
    };
    if json {
        serde_json::to_writer(
            &mut *output,
            &SourceReport {
                profile: &name,
                origin,
                source: &source,
                warnings: crate::profile::warnings(&name),
            },
        )?;
        writeln!(output)?;
    } else {
        write!(output, "{source}")?;
        if !source.ends_with('\n') {
            writeln!(output)?;
        }
    }
    output.flush()?;
    Ok(ExitCode::SUCCESS)
}

#[derive(Serialize)]
struct ValidationReport<'a> {
    profile: &'a str,
    scope: &'static str,
    policy_compiled: bool,
    execution_policy_compiled: bool,
    snapshot: &'a PolicySnapshot,
    warnings: Vec<&'static str>,
}

pub fn validate(
    output: &mut impl Write,
    selector: &OsStr,
    json: bool,
    options: &crate::profile::Options,
) -> io::Result<ExitCode> {
    let snapshot = match crate::profile::load(Some(selector), options) {
        Ok(snapshot) => snapshot,
        Err(error) => return reject(error),
    };
    let report = ValidationReport {
        profile: snapshot.profile_name(),
        scope: "policy_validation",
        policy_compiled: true,
        execution_policy_compiled: false,
        snapshot: &snapshot,
        warnings: crate::profile::warnings(snapshot.profile_name()),
    };
    if json {
        serde_json::to_writer(&mut *output, &report)?;
        writeln!(output)?;
    } else {
        writeln!(output, "profile: {}", snapshot.profile_name())?;
        writeln!(
            output,
            "Policy compiled; execution enforcement is not installed."
        )?;
        for warning in &report.warnings {
            writeln!(output, "WARNING: {warning}")?;
        }
        write!(output, "snapshot: ")?;
        serde_json::to_writer(&mut *output, &snapshot)?;
        writeln!(output)?;
    }
    output.flush()?;
    Ok(ExitCode::SUCCESS)
}

pub fn init(
    output: &mut impl Write,
    name: &OsStr,
    from: Option<&OsStr>,
    json: bool,
) -> io::Result<ExitCode> {
    let report = match crate::profile::init(name, from) {
        Ok(report) => report,
        Err(error) => return reject(error),
    };
    if json {
        serde_json::to_writer(&mut *output, &report)?;
        writeln!(output)?;
    } else {
        writeln!(
            output,
            "created {} (from {} [{}])",
            report.path.display(),
            report.from,
            report.origin
        )?;
        if report.self_contained {
            writeln!(
                output,
                "Self-contained profile: edit it and run with `--profile {}`.",
                report.profile
            )?;
        } else {
            writeln!(
                output,
                "Note: this template copies `extends`, so it can only tighten the parent; use `--from python-code` for a fully editable template."
            )?;
        }
        writeln!(
            output,
            "Validate with `hypershell profile validate {}`.",
            report.profile
        )?;
    }
    output.flush()?;
    Ok(ExitCode::SUCCESS)
}
