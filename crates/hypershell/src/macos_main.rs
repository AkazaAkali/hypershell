mod profile;
use crate::check_json::{
    merge_assessment, prepare_check, CheckReport, PreparationError, ProbeDocument, ProbeView,
};
use hypershell_core::{
    capabilities::{self, CapabilityAssessment, ProbeReport, Readiness},
    control::Controller,
    enforcement::{KernelEnforcementReport, BACKEND, CLEANUP_SCOPE},
    execution::{ExecutionBackend, JobSpec, Runtime},
    policy::PolicySnapshot,
};
use std::{ffi::OsString, io, sync::Arc};

/// Print the same cross-platform `check` JSON document used by Linux, for the
/// ready, fail-closed and preparation-error cases alike.
fn emit_check(
    snapshot: &PolicySnapshot,
    report: &ProbeReport,
    assessment: &CapabilityAssessment,
    execution_enforcement: Option<&KernelEnforcementReport>,
    preparation_error: Option<&PreparationError>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Prefer the prepared job's own evidence; fall back to the backend
    // descriptor constants only when preparation produced no report.
    let backend = execution_enforcement
        .map(|enforcement| enforcement.backend)
        .unwrap_or(BACKEND);
    let cleanup_scope = execution_enforcement
        .map(|enforcement| enforcement.cleanup_scope)
        .unwrap_or(CLEANUP_SCOPE);
    let hard_resource_limits = execution_enforcement
        .map(|enforcement| enforcement.resource_limits_enforced)
        .unwrap_or(false);
    let document = CheckReport {
        backend,
        cleanup_scope,
        hard_resource_limits,
        profile: snapshot.profile_name(),
        scope: "policy_check",
        execution_policy_compiled: execution_enforcement.is_some(),
        enforcement_installed: false,
        workload_executed: false,
        policy_compiled: true,
        snapshot,
        warnings: crate::profile::warnings(snapshot.profile_name()),
        requirements: snapshot.requirements(),
        probe: ProbeView::macos(report),
        assessment,
        execution_enforcement,
        preparation_error,
    };
    println!("{}", serde_json::to_string(&document)?);
    Ok(())
}

fn run() -> Result<i32, Box<dyn std::error::Error>> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|a| a == "__seatbelt_exec") {
        hypershell_core::enforcement::exec_helper(&args[1..]);
    }
    if args.first().is_some_and(|a| a == "__seatbelt_probe") {
        hypershell_core::enforcement::probe_helper()?;
        return Ok(0);
    }
    install_signals()?;
    if args.first().is_some_and(|a| a == "--version") {
        println!("hypershell {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    let command = args.first().and_then(|a| a.to_str()).unwrap_or("--help");
    if command == "--help" {
        println!("hypershell check [--probe-only] [--json] | run [--profile NAME] [--workspace PATH] [--cwd PATH] -- COMMAND | serve --stdio\nmacOS Seatbelt: offline, noninteractive, process-group cleanup only; no memory/pids limits");
        return Ok(0);
    }
    if !["check", "run", "serve"].contains(&command) {
        return Err(usage("unsupported macOS command"));
    }
    let mut options = profile::Options::default();
    let mut selected = None;
    let mut cwd = None;
    let mut probe_only = false;
    let mut stdio = false;
    let mut payload = Vec::new();
    let mut index = 1;
    while index < args.len() {
        let flag = args[index]
            .to_str()
            .ok_or_else(|| usage("non-UTF8 option"))?;
        if flag == "--" {
            payload = args[index + 1..].to_vec();
            break;
        }
        match flag {
            "--json" => {}
            "--probe-only" => probe_only = true,
            "--stdio" => stdio = true,
            "--profile" | "--workspace" | "--job-scratch" | "--project" | "--cwd" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| usage("missing option value"))?
                    .clone();
                match flag {
                    "--profile" => selected = Some(value),
                    "--workspace" => options.workspace = Some(value.into()),
                    "--job-scratch" => options.job_scratch = Some(value.into()),
                    "--project" => options.project = Some(value.into()),
                    _ => cwd = Some(value.into()),
                }
            }
            _ => return Err(usage(format!("unsupported macOS option: {flag}"))),
        }
        index += 1;
    }
    if probe_only
        && (selected.is_some()
            || options.workspace.is_some()
            || options.job_scratch.is_some()
            || options.project.is_some())
    {
        // Match Linux: --probe-only is a pure probe and must not silently
        // ignore a selected profile or compilation context. This is a usage
        // error, so exit 2 like the other argument errors.
        return Err(usage(
            "--probe-only cannot select a profile or compilation context",
        ));
    }
    let report = capabilities::probe()?;
    if probe_only {
        // Emit the same cross-platform probe schema as Linux. Seatbelt has no
        // Landlock/seccomp/cgroup/NNP observations, so those render as null
        // (not applicable) rather than always-false booleans.
        println!(
            "{}",
            serde_json::to_string(&ProbeDocument {
                backend: BACKEND,
                cleanup_scope: CLEANUP_SCOPE,
                hard_resource_limits: false,
                probe: ProbeView::macos(&report),
            })?
        );
        return Ok(0);
    }
    if command == "serve" {
        if !stdio {
            return Err(usage("macOS serve requires --stdio"));
        }
        if selected.is_some() || cwd.is_some() || !payload.is_empty() {
            return Err(usage(
                "macOS serve does not accept --profile, --cwd or a command payload; only workspace/project context options are supported",
            ));
        }
        let (compiler, context, project) = profile::setup(&options).map_err(profile_error)?;
        let control = Controller::new(Runtime::new(report.clone())?, compiler, context, project);
        let result = serve(&control, &report);
        let cleanup = control.shutdown();
        let code = result?;
        cleanup?;
        return Ok(code as i32);
    }
    let snapshot = profile::load(selected.as_deref(), &options).map_err(profile_error)?;
    let mut assessment = capabilities::assess(&report, snapshot.requirements());
    if command == "check" {
        // Same prepare/discard/shutdown flow as Linux: the report is generated
        // after cleanup, from the prepared job's own enforcement evidence.
        let (execution_enforcement, preparation_error) =
            if assessment.status != Readiness::FailClosed {
                prepare_check(&snapshot, &report)
            } else {
                (None, None)
            };
        assessment = merge_assessment(
            assessment,
            execution_enforcement.as_ref(),
            preparation_error.as_ref(),
        );
        emit_check(
            &snapshot,
            &report,
            &assessment,
            execution_enforcement.as_ref(),
            preparation_error.as_ref(),
        )?;
        let code = if let Some(error) = preparation_error {
            error.exit_code
        } else if assessment.status == Readiness::FailClosed {
            126
        } else {
            0
        };
        return Ok(code);
    }
    if assessment.status == Readiness::FailClosed {
        eprintln!("{}", serde_json::to_string(&assessment)?);
        return Ok(126);
    }
    let runtime = Runtime::new(report.clone())?;
    let mut spec = JobSpec::new(
        Arc::new(snapshot.clone()),
        if payload.is_empty() {
            return Err(usage("run requires -- COMMAND"));
        } else {
            payload
        },
    );
    spec.cwd = cwd;
    use hypershell_core::execution::{ExecutionError, TerminationReason};
    let prepared = runtime.prepare(&spec)?;
    let handle = runtime.execute(prepared)?;
    let mut interrupted = false;
    let mut deadline = None;
    let mut killed = false;
    let result = loop {
        if STOP.load(std::sync::atomic::Ordering::Relaxed) != 0 && !interrupted {
            let signal = STOP.load(std::sync::atomic::Ordering::Relaxed) as i32;
            crate::cli_control::forward_signal(&handle, if signal == libc::SIGHUP { libc::SIGTERM } else { signal })?;
            deadline = Some(std::time::Instant::now() + crate::cli_control::SIGNAL_GRACE);
            interrupted = true;
        }
        if deadline.is_some_and(|at| std::time::Instant::now() >= at) && !killed {
            runtime.terminate(handle.id(), TerminationReason::Killed)?;
            killed = true;
        }
        match runtime.wait(&handle, std::time::Duration::from_millis(50)) {
            Ok(result) => break result,
            Err(ExecutionError::WaitTimeout) => {}
            Err(error) => return Err(error.into()),
        }
    };
    use std::io::Write;
    ControlOutput(1).write_all(&result.stdout)?;
    ControlOutput(2).write_all(&result.stderr)?;
    writeln!(
        ControlOutput(2),
        "{}",
        serde_json::json!({"event":"SandboxExited", "backend":"macos-seatbelt","exit_code":result.exit_code,"reaped":result.reaped,"cleanup":result.cleanup})
    )?;
    runtime.shutdown()?;
    Ok(if interrupted {
        128 + STOP.load(std::sync::atomic::Ordering::Relaxed) as i32
    } else {
        result.exit_code
    })
}
fn serve(control: &Controller, report: &capabilities::ProbeReport) -> io::Result<u8> {
    crate::connection::serve(
        &mut ControlInput,
        &mut ControlOutput(1),
        control,
        {
            let mut hello = crate::connection::hello(report);
            hello["backend"] = "macos-seatbelt".into();
            hello["cleanup_scope"] = "process_group".into();
            hello
        },
    )
}

fn main() {
    let code = match run() {
        Ok(code) => code,
        Err(e) => {
            use std::io::Write;
            let signal = STOP.load(std::sync::atomic::Ordering::Relaxed);
            if signal != 0 {
                std::process::exit(128 + signal as i32);
            }
            let _ = writeln!(ControlOutput(2), "hypershell: {e}");
            e.downcast_ref::<hypershell_core::execution::ExecutionError>()
                .map(|e| e.exit_code())
                .or_else(|| e.downcast_ref::<CliFailure>().map(|e| e.0))
                .unwrap_or(125)
        }
    };
    std::process::exit(code);
}

static STOP: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
extern "C" fn stop(signal: i32) {
    let _ = STOP.compare_exchange(0, signal as u8, std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed);
}
fn install_signals() -> io::Result<()> {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = stop as *const () as usize;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
    }
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
struct ControlInput;
impl io::Read for ControlInput {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            if STOP.load(std::sync::atomic::Ordering::Relaxed) != 0 {
                return Ok(0);
            }
            let mut fd = libc::pollfd {
                fd: 0,
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut fd, 1, 50) };
            if result < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(io::Error::last_os_error());
            }
            if result == 0 {
                continue;
            }
            let count = unsafe { libc::read(0, bytes.as_mut_ptr().cast(), bytes.len()) };
            if count >= 0 {
                return Ok(count as usize);
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return Err(io::Error::last_os_error());
            }
        }
    }
}

#[derive(Debug)]
struct CliFailure(i32, String);
impl std::fmt::Display for CliFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}
impl std::error::Error for CliFailure {}
fn usage(message: impl Into<String>) -> Box<dyn std::error::Error> {
    // Argument/usage errors map to exit code 2, matching Linux and docs/cli.md.
    Box::new(CliFailure(2, message.into()))
}
fn profile_error(e: profile::Error) -> Box<dyn std::error::Error> {
    Box::new(match e {
        profile::Error::Rejected(s) => CliFailure(126, s),
        profile::Error::Io(e) => CliFailure(125, e.to_string()),
    })
}

// A pipe is writable only when PIPE_BUF bytes fit. Small writes after poll avoid
// blocking in write_all without changing inherited descriptors' status flags.
struct ControlOutput(i32);
impl io::Write for ControlOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            if STOP.load(std::sync::atomic::Ordering::Relaxed) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "output interrupted",
                ));
            }
            let mut fd = libc::pollfd {
                fd: self.0,
                events: libc::POLLOUT,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut fd, 1, 50) };
            if ready == 0 {
                continue;
            }
            let count = if ready < 0 {
                -1
            } else {
                unsafe { libc::write(self.0, bytes.as_ptr().cast(), bytes.len().min(512)) }
            };
            if count >= 0 {
                return Ok(count as usize);
            }
            let error = io::Error::last_os_error();
            if !matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                return Err(error);
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
