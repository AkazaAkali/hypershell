use std::ffi::OsStr;
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;

use hypershell_core::{
    execution::{ExecutionBackend, JobSpec},
    policy::{v1::DevicesDefault, PolicyDeclaration, PolicyError},
};
use serde::Serialize;
use serde_json::{json, Value};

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

pub fn validate(
    output: &mut impl Write,
    selector: &OsStr,
    json: bool,
    options: &crate::profile::Options,
) -> io::Result<ExitCode> {
    policy_report(output, selector, json, false, options)
}

pub fn policy_report(
    output: &mut impl Write,
    selector: &OsStr,
    json_output: bool,
    explain: bool,
    options: &crate::profile::Options,
) -> io::Result<ExitCode> {
    let (name, source, origin) = match crate::profile::source(selector) {
        Ok(source) => source,
        Err(error) => return reject(error),
    };
    let declaration = match PolicyDeclaration::parse(&source) {
        Ok(declaration) => declaration,
        Err(PolicyError::Schema(errors)) if json_output => {
            let issues: Vec<_> = errors.issues.iter().map(|issue| json!({
                "path": issue.path, "message": issue.message, "suggestion": issue.suggestion,
            })).collect();
            write_report(
                output,
                &json!({"schema_valid": false, "issues": issues}),
                true,
            )?;
            return Ok(ExitCode::from(126));
        }
        Err(error) => return reject(error.into()),
    };
    let bindings = declaration.active_bindings();
    let missing_bindings: Vec<_> = bindings
        .iter()
        .copied()
        .filter(|name| match *name {
            "WORKSPACE" => options.workspace.is_none(),
            _ => false,
        })
        .collect();
    let document = declaration.document();
    let deferred = hypershell_core::policy::v1::CONTROL_NAMES
        .iter()
        .filter(|name| {
            matches!(
                **name,
                "execution" | "workspace" | "secrets" | "audit" | "updates"
            )
        });
    let mut dispositions = serde_json::Map::new();
    for name in deferred {
        dispositions.insert((*name).to_owned(), json!("deferred"));
    }
    if document
        .network
        .as_ref()
        .is_some_and(|network| !network.is_offline())
    {
        dispositions.insert("network".into(), json!("deferred"));
    }
    if document.resources.platform_limits {
        dispositions.insert("resources.disk_max".into(), json!("deferred"));
    }
    if document
        .backend
        .as_ref()
        .is_some_and(|backend| backend.microvm.is_some())
    {
        dispositions.insert("backend.microvm".into(), json!("deferred"));
    }
    let mut report = json!({
        "profile": name,
        "origin": origin,
        "registration": "unregistered",
        "generation": null,
        "schema_valid": true,
        "document_hash": declaration.document_hash(),
        "policy_hash": null,
        "runtime": document.runtime,
        "active_bindings": bindings,
        "missing_bindings": missing_bindings,
        "deferred": dispositions,
        "enforcement_installed": false,
        "task_context": if missing_bindings.is_empty() { "not_verified" } else { "unbound" },
        "execution": "not_verified",
    });
    if document.filesystem.devices_default == DevicesDefault::All {
        report["warnings"] = json!([
            "On Linux, filesystem.devices_default = \"all\" requests device passthrough from the host /dev tree"
        ]);
    }
    let preparation = if !explain {
        Ok(())
    } else if !missing_bindings.is_empty() {
        Err((
            126,
            format!("missing trusted bindings: {}", missing_bindings.join(", ")),
        ))
    } else {
        explain_preparation(&mut report, &name, &declaration, options)
    };
    let status = match preparation {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            report["execution"] = json!("unavailable");
            report["preparation_error"] = json!(message);
            ExitCode::from(code)
        }
    };
    write_report(output, &report, json_output)?;
    Ok(status)
}

fn explain_preparation(
    report: &mut Value,
    name: &str,
    declaration: &PolicyDeclaration,
    options: &crate::profile::Options,
) -> Result<(), (u8, String)> {
    let (compiler, context) = crate::profile::setup(options).map_err(|error| match error {
        crate::profile::Error::Rejected(message) => (126, message),
        crate::profile::Error::Io(error) => (125, error.to_string()),
    })?;
    let snapshot = compiler
        .prepare(name, declaration, &context, 0, &options.restrictions)
        .map_err(|error| (if error.is_io() { 125 } else { 126 }, error.to_string()))?;
    let (runtime, descriptor, probe) =
        crate::platform::runtime().map_err(|error| (125, error.to_string()))?;
    report["native_backend"] = json!(descriptor);
    report["probe"] = json!(probe);

    // Compile and discard a normal noninteractive job plan without launching
    // it. Some backends validate its executable as part of preparation.
    let argv = [declaration.document().preparation_entry()];
    report["preparation_argv"] = json!(argv);
    let prepared = runtime.prepare(&JobSpec::new(Arc::new(snapshot), argv));
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            runtime
                .shutdown()
                .map_err(|error| (125, error.to_string()))?;
            return Err((error.exit_code() as u8, error.to_string()));
        }
    };
    let hash = prepared.policy_hash().to_owned();
    let details = prepared.enforcement_report().clone();
    let discarded = prepared.discard();
    let shutdown = runtime.shutdown();
    discarded
        .and(shutdown)
        .map_err(|error| (125, error.to_string()))?;
    report["backend"] = json!(details.backend);
    report["preparation"] = json!(details);
    report["task_context"] = json!("bound");
    report["execution"] = json!("prepared");
    report["policy_hash"] = json!(hash);
    Ok(())
}

fn write_report(output: &mut impl Write, report: &Value, compact: bool) -> io::Result<()> {
    if compact {
        serde_json::to_writer(&mut *output, report)?;
    } else {
        serde_json::to_writer_pretty(&mut *output, report)?;
    }
    writeln!(output)?;
    output.flush()
}

pub fn init(
    output: &mut impl Write,
    name: &OsStr,
    from: Option<&OsStr>,
    workspace: Option<&OsStr>,
    json: bool,
) -> io::Result<ExitCode> {
    let report = match crate::profile::init(name, from, workspace) {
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
        if let Some(path) = &report.workspace {
            writeln!(
                output,
                "Bound ${{WORKSPACE}} placeholders to {}; the copy runs from any directory.",
                path.display()
            )?;
        }
        writeln!(
            output,
            "Validate with `hypershell policy check {}`.",
            report.profile
        )?;
    }
    output.flush()?;
    Ok(ExitCode::SUCCESS)
}
