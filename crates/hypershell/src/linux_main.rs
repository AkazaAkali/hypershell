// Hypershell CLI / runtime binary.
//
// Policy diagnostics and foreground execution through the shared Runtime.

#[cfg(target_os = "linux")]
mod audit;
mod check;
mod learn;
mod profile;
mod profile_cmd;
#[cfg(target_os = "linux")]
mod pty;
#[cfg(target_os = "linux")]
mod run_cmd;
#[cfg(target_os = "linux")]
mod serve;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: hypershell run [--profile NAME_OR_PATH] [--audit-log PATH] [--cwd PATH] [context options] -- CMD...\n\
                    \x20      hypershell learn --output DRAFT.toml [--timeout SECONDS] -- CMD...\n\
                    \x20      hypershell check [--profile NAME_OR_PATH] [--audit-log PATH] [--json]\n\
                    \x20      hypershell check --probe-only [--json] [--audit-log PATH]\n\
                    \x20      hypershell profile list [--json]\n\
                    \x20      hypershell profile show NAME_OR_PATH [--json]\n\
                    \x20      hypershell profile validate NAME_OR_PATH [--json]\n\
                    \x20      hypershell profile init NAME [--from NAME_OR_PATH] [--json]\n\
                    \x20      hypershell serve --stdio [--workspace PATH] [--project PATH]\n\
                    \x20      context options: [--workspace PATH] [--job-scratch PATH] [--project PATH]\n\
                    \x20      hypershell --version\n\
                    \x20      hypershell --help";

enum Command {
    Version,
    Help,
    Learn {
        output: std::path::PathBuf,
        timeout: u32,
        argv: Vec<OsString>,
    },

    Serve {
        options: profile::Options,
    },
    Run {
        profile: Option<OsString>,
        options: profile::Options,
        cwd: Option<std::path::PathBuf>,
        argv: Vec<OsString>,
        audit_log: Option<std::path::PathBuf>,
    },
    Probe {
        json: bool,
        audit_log: Option<std::path::PathBuf>,
    },
    Check {
        profile: Option<OsString>,
        json: bool,
        options: profile::Options,
        audit_log: Option<std::path::PathBuf>,
    },
    ProfileList {
        json: bool,
    },
    ProfileShow {
        selector: OsString,
        json: bool,
    },
    ProfileValidate {
        selector: OsString,
        json: bool,
        options: profile::Options,
    },
    ProfileInit {
        name: OsString,
        from: Option<OsString>,
        json: bool,
    },
}

fn value(flags: &mut std::slice::Iter<'_, OsString>) -> Result<OsString, &'static str> {
    let value = flags.next().ok_or("option requires a value")?;
    if value.is_empty() || value.to_string_lossy().starts_with('-') {
        Err("option requires a nonempty value")
    } else {
        Ok(value.clone())
    }
}

fn context_flag(
    flag: &OsString,
    flags: &mut std::slice::Iter<'_, OsString>,
    options: &mut profile::Options,
) -> Result<(), &'static str> {
    if flag == "--workspace" && options.workspace.is_none() {
        options.workspace = Some(value(flags)?.into());
    } else if flag == "--job-scratch" && options.job_scratch.is_none() {
        options.job_scratch = Some(value(flags)?.into());
    } else if flag == "--project" && options.project.is_none() {
        options.project = Some(value(flags)?.into());
    } else {
        return Err("unknown, duplicate, or trailing argument");
    }
    Ok(())
}

fn parse(args: &[OsString]) -> Result<Command, &'static str> {
    match args {
        [arg] if arg == "--version" || arg == "-V" => Ok(Command::Version),
        [arg] if arg == "--help" || arg == "-h" => Ok(Command::Help),
        [command, flags @ ..] if command == "learn" => {
            if flags == [OsString::from("--help")] || flags == [OsString::from("-h")] {
                return Ok(Command::Help);
            }
            let separator = flags
                .iter()
                .position(|flag| flag == "--")
                .ok_or("learn requires '--' before the trusted command")?;
            let argv = flags[separator + 1..].to_vec();
            if argv.first().is_none_or(|value| value.is_empty()) {
                return Err("learn requires a nonempty executable");
            }
            let mut output = None;
            let mut timeout = None;
            let mut flags = flags[..separator].iter();
            while let Some(flag) = flags.next() {
                if flag == "--output" && output.is_none() {
                    output = Some(value(&mut flags)?.into());
                } else if flag == "--timeout" && timeout.is_none() {
                    let number = value(&mut flags)?
                        .to_str()
                        .and_then(|value| value.parse::<u32>().ok())
                        .filter(|value| (1..=300).contains(value))
                        .ok_or("learn timeout must be 1..300 seconds")?;
                    timeout = Some(number);
                } else {
                    return Err("unknown or duplicate learn option");
                }
            }
            Ok(Command::Learn {
                output: output.ok_or("learn requires --output DRAFT.toml")?,
                timeout: timeout.unwrap_or(10),
                argv,
            })
        }
        [command, flags @ ..] if command == "serve" => {
            if flags == [OsString::from("--help")] || flags == [OsString::from("-h")] {
                return Ok(Command::Help);
            }
            let mut stdio = false;
            let mut options = profile::Options::default();
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                if flag == "--stdio" && !stdio {
                    stdio = true;
                } else if flag == "--workspace" || flag == "--project" {
                    context_flag(flag, &mut flags, &mut options)?;
                } else {
                    return Err("unknown or duplicate serve option");
                }
            }
            if !stdio {
                return Err("serve requires --stdio");
            }
            Ok(Command::Serve { options })
        }
        [command, flags @ ..] if command == "run" => {
            if flags == [OsString::from("--help")] || flags == [OsString::from("-h")] {
                return Ok(Command::Help);
            }
            let separator = flags
                .iter()
                .position(|flag| flag == "--")
                .ok_or("run requires '--' before the command")?;
            let argv = flags[separator + 1..].to_vec();
            if argv.first().is_none_or(|program| program.is_empty()) {
                return Err("run requires a nonempty executable after '--'");
            }
            let mut profile = None;
            let mut options = profile::Options::default();
            let mut cwd = None;
            let mut audit_log = None;
            let mut flags = flags[..separator].iter();
            while let Some(flag) = flags.next() {
                if flag == "--profile" && profile.is_none() {
                    profile = Some(value(&mut flags)?);
                } else if flag == "--cwd" && cwd.is_none() {
                    cwd = Some(value(&mut flags)?.into());
                } else if flag == "--audit-log" && audit_log.is_none() {
                    audit_log = Some(value(&mut flags)?.into());
                } else {
                    context_flag(flag, &mut flags, &mut options)?;
                }
            }
            Ok(Command::Run {
                profile,
                options,
                cwd,
                argv,
                audit_log,
            })
        }
        [command, flags @ ..] if command == "check" => {
            let mut probe_only = false;
            let mut json = false;
            let mut profile = None;
            let mut options = profile::Options::default();
            let mut audit_log = None;
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                if flag == "--probe-only" && !probe_only {
                    probe_only = true;
                } else if flag == "--json" && !json {
                    json = true;
                } else if flag == "--profile" && profile.is_none() {
                    profile = Some(value(&mut flags)?);
                } else if flag == "--audit-log" && audit_log.is_none() {
                    audit_log = Some(value(&mut flags)?.into());
                } else {
                    context_flag(flag, &mut flags, &mut options)?;
                }
            }
            if probe_only
                && (profile.is_some()
                    || options.workspace.is_some()
                    || options.job_scratch.is_some()
                    || options.project.is_some())
            {
                Err("--probe-only cannot select a profile or compilation context")
            } else if probe_only {
                Ok(Command::Probe { json, audit_log })
            } else {
                Ok(Command::Check {
                    profile,
                    json,
                    options,
                    audit_log,
                })
            }
        }
        [command, action, flags @ ..] if command == "profile" && action == "list" => match flags {
            [] => Ok(Command::ProfileList { json: false }),
            [flag] if flag == "--json" => Ok(Command::ProfileList { json: true }),
            _ => Err("unknown, duplicate, or trailing argument"),
        },
        [command, action, name, flags @ ..] if command == "profile" && action == "init" => {
            if name.is_empty() || name.to_string_lossy().starts_with('-') {
                return Err("profile init requires a name");
            }
            let mut json = false;
            let mut from = None;
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                if flag == "--json" && !json {
                    json = true;
                } else if flag == "--from" && from.is_none() {
                    from = Some(value(&mut flags)?);
                } else {
                    return Err("unknown, duplicate, or trailing argument");
                }
            }
            Ok(Command::ProfileInit {
                name: name.clone(),
                from,
                json,
            })
        }
        [command, action, selector, flags @ ..]
            if command == "profile" && (action == "show" || action == "validate") =>
        {
            if selector.is_empty() || selector.to_string_lossy().starts_with('-') {
                return Err("profile command requires a name or path");
            }
            let mut json = false;
            let mut options = profile::Options::default();
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                if flag == "--json" && !json {
                    json = true;
                } else if action == "validate" {
                    context_flag(flag, &mut flags, &mut options)?;
                } else {
                    return Err("unknown, duplicate, or trailing argument");
                }
            }
            if action == "show" {
                Ok(Command::ProfileShow {
                    selector: selector.clone(),
                    json,
                })
            } else {
                Ok(Command::ProfileValidate {
                    selector: selector.clone(),
                    json,
                    options,
                })
            }
        }
        _ => Err("unsupported command or arguments"),
    }
}

fn run(command: Command) -> io::Result<ExitCode> {
    let mut output = io::stdout().lock();
    match command {
        Command::Learn { output: draft, timeout, argv } => {
            drop(output);
            return learn::run(&draft, timeout, argv);
        }
        Command::Serve { options } => {
            drop(output);
            return serve::run(&options);
        }
        Command::Run { profile, options, cwd, argv, audit_log } => {
            drop(output);
            #[cfg(target_os = "linux")]
            return run_cmd::run(profile.as_deref(), &options, cwd.as_deref(), argv, audit_log.as_deref());
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (profile, options, cwd, argv, audit_log);
                writeln!(io::stderr().lock(), "hypershell: run requires Linux")?;
                return Ok(ExitCode::from(126));
            }
        }
        Command::Version => writeln!(output, "hypershell {}", env!("CARGO_PKG_VERSION"))?,
        Command::Help => writeln!(
            output,
            "Hypershell sandbox runtime and diagnostics\n\n{USAGE}\n\n\
             run/check default to the built-in python-code policy.\n\
             run uses null stdin and bounded captured output, or a private PTY for interactive profiles.\n\
             Interactive run requires terminal stdin/stdout; Ctrl+C targets the foreground job.\n\
             run forwards SIGINT/SIGTERM/SIGWINCH; noninteractive cancellation reaps before exit.\n\
             run/check emit JSONL audit to stderr or append to --audit-log PATH.\n\
             check prepares and discards execution resources without running a workload.\n\
             profile validate compiles without requiring kernel capabilities or cgroup delegation.\n\
             profile init scaffolds an editable user profile copied from an existing one.\n\
             Project hypershell.toml is discovered in the current directory and may only tighten policy.\n\
             Ready/Degraded exit 0; FailClosed or invalid profile exits 126.\n\
             Probe exit code 0 means diagnostics completed, even if capabilities are unavailable.\n\
             Infrastructure failure exits 125; run preserves payload exit codes and uses 124 for timeout.\n\
             Policy denial exits 126; missing executable exits 127; invalid arguments exit 2.\n\
             serve provides proto=2 framed stdio owned by its caller.\n\
             learn traces trusted host commands without sandboxing; it writes a manual-review draft only.\n\
             learn needs /usr/bin/strace, refuses existing output, and never enables observed permissions.\n\
             Interactive profiles require a terminal transport; serve/SDK currently use captured output."
        )?,
        Command::Probe { json, audit_log } => {
            drop(output);
            return check::probe_run(json, audit_log.as_deref());
        }
        Command::Check { profile, json, options, audit_log } => {
            drop(output);
            return check::run(profile.as_deref(), json, &options, audit_log.as_deref());
        }
        Command::ProfileList { json } => return profile_cmd::list(&mut output, json),
        Command::ProfileShow { selector, json } => return profile_cmd::show(&mut output, &selector, json),
        Command::ProfileValidate { selector, json, options } => return profile_cmd::validate(&mut output, &selector, json, &options),
        Command::ProfileInit { name, from, json } => return profile_cmd::init(&mut output, &name, from.as_deref(), json),
    }
    output.flush()?;
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let command = match parse(&args) {
        Ok(command) => command,
        Err(error) => {
            if writeln!(io::stderr().lock(), "hypershell: {error}\n{USAGE}").is_err() {
                return ExitCode::from(125);
            }
            return ExitCode::from(2);
        }
    };
    match run(command) {
        Ok(status) => status,
        Err(error) => {
            // stderr itself may be the failed audit/output sink. Preserve the
            // infrastructure exit code even when the diagnostic cannot be sent.
            if writeln!(
                io::stderr().lock(),
                "hypershell: diagnostic probe or output failed: {error}"
            )
            .is_err()
            {
                return ExitCode::from(125);
            }
            ExitCode::from(125)
        }
    }
}
