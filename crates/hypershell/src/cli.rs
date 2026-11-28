// Hypershell CLI / runtime binary.
//
// Policy diagnostics and foreground execution through the shared Runtime.

mod audit;
mod check;
mod profile;
mod profile_cmd;
mod run_cmd;
mod serve;
#[cfg(target_os = "linux")]
mod reexec;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: hypershell run [--profile NAME_OR_PATH] [--stdin] [--cwd PATH] [--timeout-ms N] [--max-output-bytes N] [--drop-capability NAME] [--deny-syscall NAME] [--restrictions JSON] [context options] [--] CMD...\n\
                    \x20      hypershell learn --output DRAFT.toml [--timeout SECONDS] [--] CMD...\n\
                    \x20      hypershell check [--profile NAME_OR_PATH] [--audit-log PATH] [--json]\n\
                    \x20      hypershell check --probe-only [--json] [--audit-log PATH]\n\
                    \x20      hypershell profile list [--json]\n\
                    \x20      hypershell profile show NAME_OR_PATH [--json]\n\
                    \x20      hypershell profile validate NAME_OR_PATH [--json]\n\
                    \x20      hypershell profile init NAME [--from NAME_OR_PATH] [--json]\n\
                    \x20      hypershell policy check|explain|inspect NAME_OR_PATH [--json] [context options]\n\
                    \x20      hypershell backend capabilities --profile NAME_OR_PATH [--json] [context options]\n\
                    \x20      hypershell serve --stdio [context options]\n\
                    \x20      context options: [--workspace ABSOLUTE_PATH (run/check default: current directory)] [--agent-state ABSOLUTE_PATH]\n\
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
        stdin: bool,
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
    PolicyReport {
        selector: OsString,
        json: bool,
        explain: bool,
        options: profile::Options,
    },
    ProfileInit {
        name: OsString,
        from: Option<OsString>,
        json: bool,
    },
}

fn value(flags: &mut std::slice::Iter<'_, OsString>) -> Result<OsString, String> {
    let value = flags.next().ok_or("option requires a value")?;
    if value.is_empty() || value.to_string_lossy().starts_with('-') {
        Err("option requires a nonempty value".into())
    } else {
        Ok(value.clone())
    }
}

/// Every run/learn option consumes exactly one value (boolean --stdin
/// aside), so the payload argv
/// starts at the first token that is neither an option nor its value. An
/// explicit `--` remains the boundary for payload argv that starts with a
/// dash; unknown dash-leading tokens stay usage errors instead of silently
/// becoming the payload. Returns `(options_end, payload_start)`.
fn payload_boundary(
    flags: &[OsString],
    valued: &[&str],
    boolean: &[&str],
) -> Result<(usize, usize), String> {
    let mut index = 0;
    while index < flags.len() {
        if flags[index] == "--" {
            return Ok((index, index + 1));
        }
        let token = flags[index].to_str();
        if token.is_some_and(|token| valued.contains(&token)) {
            // A value option at the end of the arguments is a missing value,
            // not an empty payload: report it as such.
            if index + 1 >= flags.len() {
                return Err(format!(
                    "option requires a value for {}",
                    flags[index].to_string_lossy()
                ));
            }
            index += 2;
            continue;
        }
        if token.is_some_and(|token| boolean.contains(&token)) {
            index += 1;
            continue;
        }
        if token.is_some_and(|token| token.starts_with('-')) {
            return Err(format!("unknown argument {}", flags[index].to_string_lossy()));
        }
        // A non-dash token (or non-UTF-8 argv) is the payload's program.
        return Ok((index, index));
    }
    Ok((flags.len(), flags.len()))
}

fn context_flag(
    flag: &OsString,
    flags: &mut std::slice::Iter<'_, OsString>,
    options: &mut profile::Options,
) -> Result<(), String> {
    if flag == "--workspace" && options.workspace.is_none() {
        options.workspace = Some(value(flags)?.into());
    } else if flag == "--agent-state" && options.agent_state.is_none() {
        options.agent_state = Some(value(flags)?.into());
    } else {
        return Err(format!(
            "unknown or duplicate argument {}",
            flag.to_string_lossy()
        ));
    }
    Ok(())
}

fn positive_value(flags: &mut std::slice::Iter<'_, OsString>) -> Result<u64, String> {
    value(flags)?
        .to_str()
        .and_then(|text| text.parse().ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| "option requires a positive integer".into())
}

fn parse(args: &[OsString]) -> Result<Command, String> {
    // A trailing --help/-h in the option region (before any `--` separator,
    // so payload arguments like `run -- /bin/echo --help` stay untouched)
    // wins over subcommand parsing: a typo'd flag must never shadow the
    // reflex. A non-final --help keeps the strict usage-error convention.
    let option_region = args.split(|arg| arg == "--").next().unwrap_or_default();
    if option_region
        .last()
        .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        return Ok(Command::Help);
    }
    match args {
        [arg] if arg == "--version" || arg == "-V" => Ok(Command::Version),
        [arg] if arg == "--help" || arg == "-h" || arg == "help" => Ok(Command::Help),
        [command, flags @ ..] if command == "learn" => {
            let (options_end, payload_start) =
                payload_boundary(flags, &["--output", "--timeout"], &[])?;
            let argv = flags[payload_start..].to_vec();
            if argv.first().is_none_or(|value| value.is_empty()) {
                return Err("learn requires a nonempty executable".into());
            }
            let mut output = None;
            let mut timeout = None;
            let mut flags = flags[..options_end].iter();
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
                    return Err("unknown or duplicate learn option".into());
                }
            }
            Ok(Command::Learn {
                output: output.ok_or("learn requires --output DRAFT.toml")?,
                timeout: timeout.unwrap_or(10),
                argv,
            })
        }
        [command, flags @ ..] if command == "serve" => {
            let mut stdio = false;
            let mut options = profile::Options::default();
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                if flag == "--stdio" && !stdio {
                    stdio = true;
                } else if flag == "--workspace" || flag == "--agent-state" {
                    context_flag(flag, &mut flags, &mut options)?;
                } else {
                    return Err("unknown or duplicate serve option".into());
                }
            }
            if !stdio {
                return Err("serve requires --stdio".into());
            }
            Ok(Command::Serve { options })
        }
        [command, flags @ ..] if command == "run" => {
            const RUN_VALUED: &[&str] = &[
                "--profile",
                "--cwd",
                "--audit-log",
                "--timeout-ms",
                "--max-output-bytes",
                "--restrictions",
                "--drop-capability",
                "--deny-syscall",
                "--workspace",
                "--agent-state",
            ];
            let (options_end, payload_start) = payload_boundary(flags, RUN_VALUED, &["--stdin"])?;
            let argv = flags[payload_start..].to_vec();
            if argv.first().is_none_or(|program| program.is_empty()) {
                return Err("run requires a nonempty executable".into());
            }
            let mut profile = None;
            let mut options = profile::Options::default();
            let mut stdin = false;
            let mut cwd = None;
            let mut audit_log = None;
            let mut restrictions = None;
            let mut flags = flags[..options_end].iter();
            while let Some(flag) = flags.next() {
                if flag == "--profile" && profile.is_none() {
                    profile = Some(value(&mut flags)?);
                } else if flag == "--stdin" && !stdin {
                    stdin = true;
                } else if flag == "--cwd" && cwd.is_none() {
                    cwd = Some(value(&mut flags)?.into());
                } else if flag == "--audit-log" && audit_log.is_none() {
                    audit_log = Some(value(&mut flags)?.into());
                } else if flag == "--timeout-ms" && options.timeout_ms.is_none() {
                    options.timeout_ms = Some(positive_value(&mut flags)?);
                } else if flag == "--max-output-bytes" && options.max_output_bytes.is_none() {
                    options.max_output_bytes = Some(positive_value(&mut flags)?);
                } else if flag == "--restrictions" && restrictions.is_none() {
                    let raw = value(&mut flags)?;
                    restrictions = Some(
                        serde_json::from_str::<hypershell_core::policy::JobRestrictions>(
                            raw.to_str().ok_or("restrictions must be UTF-8 JSON")?,
                        )
                        .map_err(|_| "invalid restrictions JSON")?,
                    );
                } else if flag == "--drop-capability" || flag == "--deny-syscall" {
                    let name = value(&mut flags)?
                        .into_string()
                        .map_err(|_| "restriction name must be UTF-8")?;
                    if flag == "--drop-capability" {
                        options.restrictions.capability_drop.push(name);
                    } else {
                        options.restrictions.additional_deny.push(name);
                    }
                } else {
                    context_flag(flag, &mut flags, &mut options)?;
                }
            }
            if let Some(mut restrictions) = restrictions {
                restrictions
                    .capability_drop
                    .append(&mut options.restrictions.capability_drop);
                restrictions
                    .additional_deny
                    .append(&mut options.restrictions.additional_deny);
                options.restrictions = restrictions;
            }
            Ok(Command::Run {
                profile,
                options,
                cwd,
                stdin,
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
                    || options.agent_state.is_some())
            {
                Err("--probe-only cannot select a profile or compilation context".into())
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
            _ => Err(format!(
                "unknown or duplicate argument {}",
                flags[0].to_string_lossy()
            )),
        },
        [command, action, name, flags @ ..] if command == "profile" && action == "init" => {
            if name.is_empty() || name.to_string_lossy().starts_with('-') {
                return Err("profile init requires a name".into());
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
                    return Err(format!(
                        "unknown or duplicate argument {}",
                        flag.to_string_lossy()
                    ));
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
                return Err("profile command requires a name or path".into());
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
                    return Err(format!(
                        "unknown or duplicate argument {}",
                        flag.to_string_lossy()
                    ));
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
        [command, action, selector, flags @ ..]
            if command == "policy"
                && matches!(action.to_str(), Some("check" | "explain" | "inspect")) =>
        {
            parse_policy_report(selector, flags, action != "check")
        }
        [command, action, key, selector, flags @ ..]
            if command == "backend" && action == "capabilities" && key == "--profile" =>
        {
            parse_policy_report(selector, flags, true)
        }
        [command, ..] => Err(format!("unknown command {}", command.to_string_lossy())),
        _ => Err("a subcommand is required".into()),
    }
}

fn parse_policy_report(
    selector: &OsString,
    flags: &[OsString],
    explain: bool,
) -> Result<Command, String> {
    if selector.is_empty() || selector.to_string_lossy().starts_with('-') {
        return Err("policy requires a name or path".into());
    }
    let mut json = false;
    let mut options = profile::Options::default();
    let mut flags = flags.iter();
    let mut backend_auto = false;
    while let Some(flag) = flags.next() {
        if flag == "--json" && !json {
            json = true;
        } else if flag == "--backend" && explain && !backend_auto {
            if value(&mut flags)? != "auto" {
                return Err("--backend accepts auto; choose a concrete backend in the policy".into());
            }
            backend_auto = true;
        } else {
            context_flag(flag, &mut flags, &mut options)?;
        }
    }
    Ok(Command::PolicyReport {
        selector: selector.clone(),
        json,
        explain,
        options,
    })
}

fn run(command: Command, workspace_defaulted: bool) -> io::Result<ExitCode> {
    let mut output = io::stdout().lock();
    match command {
        Command::Learn { output: draft, timeout, argv } => {
            drop(output);
            return platform::learn(&draft, timeout, argv);
        }
        Command::Serve { options } => {
            drop(output);
            return serve::run(&options);
        }
        Command::Run { profile, options, cwd, stdin, argv, audit_log } => {
            drop(output);
            return run_cmd::run(
                profile.as_deref(),
                &options,
                cwd.as_deref(),
                stdin,
                workspace_defaulted,
                argv,
                audit_log.as_deref(),
            );
        }
        Command::Version => writeln!(output, "hypershell {}", env!("CARGO_PKG_VERSION"))?,
        Command::Help => writeln!(
            output,
            "Hypershell sandbox runtime and diagnostics\n\n{USAGE}\n\n\
             run and check select the built-in python-code profile unless --profile\n\
             names a registered profile or a complete policy document.\n\n\
             run:       payload stdin stays closed unless --stdin; stdout and stderr\n\
                    \x20          are captured and bounded; SIGINT/SIGTERM/SIGWINCH are forwarded\n\
                    \x20          and cancellation reaps before exit.\n\
             check:     prepares and discards execution resources without running\n\
                    \x20          a workload; reports Ready/Degraded or the refusal.\n\
             profile:   validate compiles without kernel capabilities or cgroup\n\
                    \x20          delegation; init scaffolds an editable user profile copied\n\
                    \x20          from an existing one.\n\
             policy:    check validates a declaration; explain and inspect report\n\
                    \x20          the compiled semantics of one.\n\
             backend:   capabilities reports what this host can enforce for a profile.\n\
             serve:     proto=3 framed stdio owned by its caller; the Python SDK uses\n\
                    \x20          captured output.\n\
             learn:     traces trusted host commands without sandboxing; writes a\n\
                    \x20          manual-review draft only; needs /usr/bin/strace, refuses\n\
                    \x20          existing output, and never enables observed permissions.\n\n\
             run/check emit JSONL audit events to stderr, or append to --audit-log PATH.\n\n\
             exit codes: 0 success (check Ready/Degraded; probe completes even when\n\
                    \x20           capabilities are unavailable)\n\
                    \x20           2 invalid arguments    124 timeout    125 infrastructure failure\n\
                    \x20           126 profile or policy rejection    127 missing executable\n\
             run otherwise preserves the payload's exit code. For a custom sandbox\n\
             write a complete policy document, pass its path with --profile, and\n\
             validate it with `policy check`.\n\n\
             Documentation: docs/ in the source repository (cli.md, audit.md,\n\
             cgroup-delegate.md)."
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
        Command::PolicyReport { selector, json, explain, options } => return profile_cmd::policy_report(&mut output, &selector, json, explain, &options),
        Command::ProfileInit { name, from, json } => return profile_cmd::init(&mut output, &name, from.as_deref(), json),
    }
    output.flush()?;
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    if let Some(result) = platform::handle_native_helper() {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("hypershell: native helper: {error}");
                ExitCode::from(125)
            }
        };
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let mut command = match parse(&args) {
        Ok(command) => command,
        Err(error) => {
            if writeln!(io::stderr().lock(), "hypershell: {error}\n{USAGE}").is_err() {
                return ExitCode::from(125);
            }
            return ExitCode::from(2);
        }
    };
    // run/check bind the trusted workspace to the current directory when no
    // explicit --workspace is given; the same binding validation (ownership,
    // permissions, symlink resolution) applies to either source.
    let mut workspace_defaulted = false;
    if let Some(options) = match &mut command {
        Command::Run { options, .. } | Command::Check { options, .. } => Some(options),
        _ => None,
    } {
        if options.workspace.is_none() {
            match std::env::current_dir() {
                Ok(directory) => {
                    options.workspace = Some(directory);
                    workspace_defaulted = true;
                }
                Err(error) => {
                    eprintln!(
                        "hypershell: default --workspace from the current directory failed: {error}"
                    );
                    return ExitCode::from(2);
                }
            }
        }
    }
    // Workload commands need the delegated cgroup subtree; when started
    // outside it, enter the user manager first (Linux + systemd hosts).
    #[cfg(target_os = "linux")]
    if matches!(
        command,
        Command::Run { .. } | Command::Check { .. } | Command::Serve { .. } | Command::Learn { .. }
    ) {
        reexec::maybe_reexec(&args);
    }
    match run(command, workspace_defaulted) {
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

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn tokens(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn run_payload_starts_at_the_first_non_option_token() {
        let Command::Run { argv, .. } = parse(&tokens(&["run", "/bin/echo", "hello"])).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(argv, tokens(&["/bin/echo", "hello"]));

        let Command::Run {
            profile,
            options,
            argv,
            ..
        } = parse(&tokens(&[
            "run",
            "--profile",
            "python-code",
            "--timeout-ms",
            "2000",
            "/bin/sh",
            "-c",
            "true",
        ]))
        .unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(profile.as_deref(), Some(std::ffi::OsStr::new("python-code")));
        assert_eq!(options.timeout_ms, Some(2000));
        assert_eq!(argv, tokens(&["/bin/sh", "-c", "true"]));
    }

    #[test]
    fn run_explicit_separator_and_payload_owned_flags() {
        let Command::Run { argv, .. } =
            parse(&tokens(&["run", "--", "/bin/echo", "--help"])).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(argv, tokens(&["/bin/echo", "--help"]));

        // After the implicit boundary every token belongs to the payload.
        let Command::Run { argv, .. } =
            parse(&tokens(&["run", "/bin/echo", "--profile", "x"])).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(argv, tokens(&["/bin/echo", "--profile", "x"]));
    }

    #[test]
    fn run_stdin_is_a_boolean_flag_and_survives_the_boundary_scan() {
        let Command::Run { stdin, argv, .. } =
            parse(&tokens(&["run", "--stdin", "/bin/echo", "--stdin"])).unwrap()
        else {
            panic!("expected run");
        };
        // The option-region --stdin sets the flag; the trailing one is
        // payload argv.
        assert!(stdin);
        assert_eq!(argv, tokens(&["/bin/echo", "--stdin"]));
    }

    #[test]
    fn run_dash_leading_unknown_tokens_stay_usage_errors() {
        assert!(parse(&tokens(&["run", "--nope", "/bin/echo"])).is_err());
        assert!(parse(&tokens(&["run"])).is_err());
    }

    #[test]
    fn run_valueless_trailing_options_report_missing_values() {
        // A trailing option without its value must not be misreported as a
        // missing executable.
        assert_eq!(
            parse(&tokens(&["run", "--profile"])).err().as_deref(),
            Some("option requires a value for --profile")
        );
        assert_eq!(
            parse(&tokens(&["run", "--cwd", "--", "/bin/true"]))
                .err()
                .as_deref(),
            Some("option requires a nonempty value")
        );
        assert_eq!(
            parse(&tokens(&["learn", "--output"])).err().as_deref(),
            Some("option requires a value for --output")
        );
    }

    #[test]
    fn learn_payload_boundary_matches_run() {
        let Command::Learn {
            output,
            timeout,
            argv,
        } = parse(&tokens(&[
            "learn",
            "--output",
            "draft.toml",
            "--timeout",
            "30",
            "/usr/bin/strace",
            "echo",
        ]))
        .unwrap()
        else {
            panic!("expected learn");
        };
        assert_eq!(output, std::path::PathBuf::from("draft.toml"));
        assert_eq!(timeout, 30);
        assert_eq!(argv, tokens(&["/usr/bin/strace", "echo"]));
    }
}
