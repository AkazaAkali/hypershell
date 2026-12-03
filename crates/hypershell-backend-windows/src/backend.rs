use super::{capabilities, job::Job, launcher, probe_request, LaunchRequest};
use hypershell_core::{
    backend::{
        Backend, BackendDescriptor, BackendProbe, Boundary, ControlSupport, PreparationReport,
        PreparedTask, TaskControl, TaskOutcome, TaskStop,
    },
    execution::{CleanupScope, ExecutionError, JobSpec, TerminationReason},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs, io,
    io::Read,
    path::{Component, Path, PathBuf, Prefix},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const ID: &str = "windows.mxc";
const SCOPE: CleanupScope = CleanupScope::ProcessTree;

pub struct WindowsBackend;

fn controls() -> BTreeMap<String, ControlSupport> {
    ["identity", "filesystem", "network"]
        .into_iter()
        .map(|name| (name.into(), ControlSupport::Native))
        .collect()
}

fn text(value: &OsStr) -> Result<String, ExecutionError> {
    value
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| ExecutionError::Rejected("MXC requires Unicode task inputs".into()))
}

pub(crate) fn local_path(
    field: &str,
    path: &Path,
    allow_root: bool,
) -> Result<String, ExecutionError> {
    let rejected =
        || ExecutionError::Unsupported(format!("{field} requires a local Windows drive path"));
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(rejected());
    };
    let drive = match prefix.kind() {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
        _ => return Err(rejected()),
    };
    if parts.next() != Some(Component::RootDir)
        || (!allow_root && parts.as_path().as_os_str().is_empty())
    {
        return Err(rejected());
    }
    let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
    use windows_sys::Win32::{
        Storage::FileSystem::GetDriveTypeW,
        System::WindowsProgramming::{DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE},
    };
    // SAFETY: root is a NUL-terminated drive root and remains live for the call.
    if !matches!(
        unsafe { GetDriveTypeW(root.as_ptr()) },
        DRIVE_FIXED | DRIVE_RAMDISK | DRIVE_REMOVABLE
    ) {
        return Err(rejected());
    }
    for atom in parts {
        let Component::Normal(segment) = atom else {
            return Err(rejected());
        };
        let segment = text(segment)?;
        if segment.contains([':', '\0', '*', '?', '<', '>', '|', '"'])
            || segment.ends_with(['.', ' '])
        {
            return Err(rejected());
        }
    }
    text(path.as_os_str())
}

impl Backend for WindowsBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: ID,
            boundary: Boundary::Process,
            cleanup_scope: SCOPE,
        }
    }

    fn probe(&self) -> Result<BackendProbe, ExecutionError> {
        let native = capabilities()?;
        Ok(BackendProbe {
            controls: controls(),
            blockers: native.blocker.into_iter().collect(),
            details: json!({"psec_api_present": native.psec, "deny_paths": native.deny_paths, "policy_installation": "at_launch"}),
        })
    }

    fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        let native = capabilities().map_err(|error| {
            io::Error::other(format!("MXC native capability probe failed: {error}"))
        })?;
        if let Some(reason) = native.blocker {
            return Err(ExecutionError::Unsupported(reason));
        }
        let declaration = job.snapshot.declaration();
        let restrictions = job.snapshot.job_restrictions();
        for (field, declared) in [
            (
                "job.capability_drop",
                !restrictions.capability_drop.is_empty(),
            ),
            (
                "job.additional_deny",
                !restrictions.additional_deny.is_empty(),
            ),
        ] {
            if declared {
                return Err(ExecutionError::Unsupported(format!(
                    "{field} cannot be enforced by windows.mxc"
                )));
            }
        }
        if job.pool.is_some()
            || declaration.execution.process_model != "fresh"
            || declaration.execution.exec_paths.is_some()
            || declaration.execution.allow_child_processes.is_some()
        {
            return Err(ExecutionError::Unsupported(
                "unsupported Windows execution control".into(),
            ));
        }
        if !declaration
            .network
            .as_ref()
            .is_some_and(|policy| policy.is_offline())
        {
            return Err(ExecutionError::Unsupported(
                "MXC requires an offline policy".into(),
            ));
        }
        if !declaration.identity.clear_environment {
            return Err(ExecutionError::Unsupported(
                "MXC requires identity.clear_environment".into(),
            ));
        }
        let task = job
            .snapshot
            .task_policy()
            .ok_or(ExecutionError::WrongBackend)?;
        let mut env = BTreeMap::new();
        for (key, value) in task
            .inherited_environment
            .iter()
            .chain(&task.environment)
            .chain(&job.env)
        {
            env.insert(text(key)?.to_ascii_uppercase(), text(value)?);
        }
        let fs = job.snapshot.fs();
        if !native.deny_paths && (!fs.deny().is_empty() || !fs.missing_denies().is_empty()) {
            return Err(ExecutionError::Unsupported(
                "filesystem.deny requires native MXC deny-path support".into(),
            ));
        }
        let paths = |field, entries: &[PathBuf]| {
            entries
                .iter()
                .map(|path| {
                    let declared = local_path(field, path, false)?;
                    if path != job.snapshot.job_scratch_root() {
                        // Validate the destination of existing junctions without
                        // removing their spelling from MXC's precedence rules.
                        local_path(field, &fs::canonicalize(path)?, false)?;
                    }
                    Ok::<_, ExecutionError>(declared)
                })
                .collect::<Result<Vec<_>, _>>()
        };
        let mut request = LaunchRequest {
            argv: job
                .argv
                .iter()
                .map(|arg| text(arg))
                .collect::<Result<_, _>>()?,
            cwd: local_path("cwd", job.cwd.as_deref().unwrap_or(&task.cwd), true)?,
            environment: env.into_iter().collect(),
            read_only: paths("filesystem.read_only", fs.readonly())?,
            read_write: paths("filesystem.read_write", fs.writable())?,
            deny: fs
                .deny()
                .iter()
                .flat_map(|rule| [&rule.declared, &rule.resolved])
                .chain(fs.missing_denies())
                .map(|path| local_path("filesystem.deny", path, false))
                .collect::<Result<_, _>>()?,
        };
        let stdin = match &job.python {
            Some(python) => {
                let (argv, runtime_root, input) = crate::python::prepare(
                    python,
                    job.snapshot.workspace_root(),
                    job.stdin.as_deref(),
                )?;
                if restrictions
                    .filesystem
                    .as_ref()
                    .and_then(|fs| fs.read_only.as_ref())
                    .is_some()
                    && !fs.readonly().iter().any(|path| {
                        fs::canonicalize(path)
                            .is_ok_and(|allowed| Path::new(&runtime_root).starts_with(allowed))
                    })
                {
                    return Err(ExecutionError::Rejected(
                        "job.filesystem.read_only excludes the Python runtime installation".into(),
                    ));
                }
                request.argv = argv;
                request.read_only.push(runtime_root);
                request.read_only.sort_unstable();
                request.read_only.dedup();
                Some(input)
            }
            None => job.stdin.clone(),
        };
        let scratch = job.snapshot.job_scratch_root().to_owned();
        if !scratch.as_os_str().is_empty() {
            local_path("scratch", &scratch, false)?;
        }
        probe_request(&request)?;
        let job_object = Job::new()?;
        let report = PreparationReport {
            backend: ID,
            cleanup_scope: SCOPE,
            controls: controls(),
            details: json!({"request_capability_probe": "passed", "job_object": "created", "policy_installation": "at_launch"}),
        };
        let effective = json!({"backend": ID, "network": "offline", "filesystem": {
            "read_only": request.read_only, "read_write": request.read_write, "deny": request.deny
        }});
        if !scratch.as_os_str().is_empty() {
            fs::create_dir(&scratch)?;
        }
        Ok(Box::new(Prepared {
            request,
            job: job_object,
            stdin,
            stdout_max: declaration.resources.stdout_max,
            stderr_max: declaration.resources.stderr_max,
            scratch,
            report,
            effective,
        }))
    }
}

#[derive(Debug)]
struct Prepared {
    request: LaunchRequest,
    job: Job,
    stdin: Option<Vec<u8>>,
    stdout_max: u64,
    stderr_max: u64,
    scratch: PathBuf,
    report: PreparationReport,
    effective: Value,
}

fn remove_scratch(path: &std::path::Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        Ok(())
    } else {
        fs::remove_dir_all(path)
    }
}

fn capture(
    mut pipe: impl Read + Send + 'static,
    limit: usize,
    exceeded: Arc<AtomicBool>,
    budget: Arc<AtomicUsize>,
    handshake: Option<Arc<TaskControl>>,
) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || {
        if let Some(control) = handshake {
            let mut pid = [0; 4];
            if let Err(error) = pipe.read_exact(&mut pid) {
                return if error.kind() == io::ErrorKind::UnexpectedEof {
                    Ok(Vec::new())
                } else {
                    Err(error)
                };
            }
            let pid = u32::from_le_bytes(pid);
            if pid == launcher::LAUNCH_ERROR_PID {
                let mut message = Vec::new();
                pipe.take(launcher::LAUNCH_ERROR_MAX as u64)
                    .read_to_end(&mut message)?;
                return Err(io::Error::other(
                    String::from_utf8_lossy(&message).into_owned(),
                ));
            }
            control.mark_started(pid);
        }
        let mut captured = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            let n = pipe.read(&mut buffer)?;
            if n == 0 {
                return Ok(captured);
            }
            let requested = n.min(limit.saturating_sub(captured.len()));
            let mut remaining = budget.load(Ordering::Acquire);
            loop {
                match budget.compare_exchange_weak(
                    remaining,
                    remaining.saturating_sub(requested),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(current) => remaining = current,
                }
            }
            let keep = remaining.min(requested);
            captured.extend_from_slice(&buffer[..keep]);
            if keep < n {
                exceeded.store(true, Ordering::Release);
            }
        }
    })
}

impl PreparedTask for Prepared {
    fn report(&self) -> &PreparationReport {
        &self.report
    }
    fn effective_policy(&self) -> &Value {
        &self.effective
    }
    fn discard(self: Box<Self>) -> Result<(), ExecutionError> {
        Ok(remove_scratch(&self.scratch)?)
    }

    fn execute(self: Box<Self>, control: Arc<TaskControl>) -> Result<TaskOutcome, ExecutionError> {
        let started = Instant::now();
        let job = self.job;
        let mut child = match launcher::start(&job, &self.request, &self.stdin) {
            Ok(child) => child,
            Err(error) => {
                let drained = job.terminate_and_confirm(Duration::from_secs(5)).is_ok();
                let cleanup_completed = drained && remove_scratch(&self.scratch).is_ok();
                return Ok(TaskOutcome {
                    pid: None,
                    reason: TerminationReason::RuntimeError {
                        message: error.to_string(),
                    },
                    exit_code: 125,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    elapsed: started.elapsed(),
                    queue_duration: Duration::ZERO,
                    cleanup_completed,
                    details: json!({"job_drain_confirmed": drained}),
                });
            }
        };
        let exceeded = Arc::new(AtomicBool::new(false));
        let stdout = child.stdout.take().expect("launcher stdout is piped");
        let stderr = child.stderr.take().expect("launcher stderr is piped");
        let budget = Arc::new(AtomicUsize::new(control.output_limit()));
        let per_stream = |limit| usize::try_from(limit).unwrap_or(usize::MAX);
        let stdout = capture(
            stdout,
            per_stream(self.stdout_max),
            Arc::clone(&exceeded),
            Arc::clone(&budget),
            Some(Arc::clone(&control)),
        );
        let stderr = capture(
            stderr,
            per_stream(self.stderr_max),
            Arc::clone(&exceeded),
            budget,
            None,
        );
        let mut reason = loop {
            if let Some(stop) = control.stop_reason() {
                break match stop {
                    TaskStop::Killed => TerminationReason::Killed,
                    TaskStop::Revoked => TerminationReason::Revoked,
                };
            }
            if control.take_signals().any(|signal| {
                !matches!(signal, hypershell_core::backend::TaskSignal::WindowChanged)
            }) {
                break TerminationReason::Killed;
            }
            if control
                .timeout()
                .is_some_and(|timeout| started.elapsed() >= timeout)
            {
                break TerminationReason::Timeout;
            }
            if exceeded.load(Ordering::Acquire) {
                break TerminationReason::OutputLimit;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    break TerminationReason::Exited {
                        code: status.code().unwrap_or(125),
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    break TerminationReason::RuntimeError {
                        message: "MXC exit observation failed".into(),
                    }
                }
            }
            thread::sleep(Duration::from_millis(10));
        };
        let drained = job.terminate_and_confirm(Duration::from_secs(5));
        drop(job);
        let collect = |reader: thread::JoinHandle<io::Result<Vec<u8>>>| {
            if drained.is_err() && !reader.is_finished() {
                return Ok(Vec::new());
            }
            reader
                .join()
                .map_err(|_| io::Error::other("MXC pipe reader panicked"))?
        };
        let stdout = collect(stdout);
        let pid = control.started_pid();
        let (stdout, launch_error) = match stdout {
            Ok(output) => (output, None),
            Err(error) if pid.is_none() => (Vec::new(), Some(error.to_string())),
            Err(error) => return Err(error.into()),
        };
        let stderr = collect(stderr)?;
        if matches!(reason, TerminationReason::Exited { .. }) {
            if pid.is_none() {
                reason = TerminationReason::RuntimeError {
                    message: launch_error
                        .filter(|message| !message.is_empty())
                        .unwrap_or_else(|| "MXC launcher stopped before workload start".into()),
                };
            } else if exceeded.load(Ordering::Acquire) {
                reason = TerminationReason::OutputLimit;
            }
        }
        let cleanup_completed = drained.is_ok() && remove_scratch(&self.scratch).is_ok();
        let exit_code = match reason {
            TerminationReason::Exited { code } => code,
            TerminationReason::Timeout => 124,
            _ => 125,
        };
        Ok(TaskOutcome {
            pid,
            reason,
            exit_code,
            stdout,
            stderr,
            elapsed: started.elapsed(),
            queue_duration: Duration::ZERO,
            cleanup_completed,
            details: json!({"job_drain_confirmed": drained.is_ok()}),
        })
    }
}
