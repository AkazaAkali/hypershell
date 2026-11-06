use super::{
    super::{
        capture::{drain, nonblocking},
        LaunchControl, LaunchError, LaunchOutcome, LaunchReason, LaunchStopReason, Stage,
    },
    LaunchPlan,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub struct Launcher {
    gate: Mutex<()>,
    stopping: AtomicBool,
}
impl Launcher {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            gate: Mutex::new(()),
            stopping: AtomicBool::new(false),
        })
    }
    pub fn execute(&self, plan: LaunchPlan) -> Result<LaunchOutcome, LaunchError> {
        self.execute_controlled(plan, Arc::new(LaunchControl::default()))
    }
    pub fn shutdown(self) -> Result<(), LaunchError> {
        self.stopping.store(true, Ordering::Release);
        Ok(())
    }
    pub fn execute_controlled(
        &self,
        mut plan: LaunchPlan,
        control: Arc<LaunchControl>,
    ) -> Result<LaunchOutcome, LaunchError> {
        let queued = Instant::now();
        let _guard = self.gate.lock().map_err(|_| LaunchError::WorkerStopped)?;
        let queue_duration = queued.elapsed();
        if plan.enforcement_report().is_none() {
            return Err(LaunchError::Unsupported("Seatbelt plan was not compiled"));
        }
        let result = self.run(&mut plan, &control, queue_duration);
        // Group emptiness cannot prove descendant termination: forked children
        // can leave both the original PGID and SID before observation. Until
        // stronger containment exists, every spawned task is unconfirmed.
        if result.is_ok() && plan.active {
            return Err(io::Error::other(
                "descendant cleanup unconfirmed on macOS; process group checked but escaped descendants cannot be excluded; scratch retained",
            ).into());
        }
        // Unspawned tasks can still discard their prepared scratch safely.
        if result.is_ok() {
            plan.active = false;
            plan.cleanup()?;
        }
        result
    }
    fn run(
        &self,
        plan: &mut LaunchPlan,
        control: &LaunchControl,
        queue_duration: Duration,
    ) -> Result<LaunchOutcome, LaunchError> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(LaunchError::WorkerStopped);
        }
        if let Some(stop) = control.stop_reason() {
            let mut outcome = LaunchOutcome::unspawned(
                plan.generation(),
                match stop {
                    LaunchStopReason::Killed => LaunchReason::Killed,
                    LaunchStopReason::Revoked => LaunchReason::Revoked,
                },
            );
            outcome.queue_duration = queue_duration;
            return Ok(outcome);
        }
        let mut fds = [0; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut ready = unsafe { File::from_raw_fd(fds[0]) };
        let notify = unsafe { File::from_raw_fd(fds[1]) };
        nonblocking(ready.as_raw_fd())?;
        for fd in [ready.as_raw_fd(), notify.as_raw_fd()] {
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("__seatbelt_exec")
            .arg(&plan.profile)
            .arg(&plan.executable)
            .args(&plan.spec.argv)
            .current_dir(plan.spec.cwd.as_deref().unwrap_or(&plan.scratch))
            .env_clear()
            .env("PATH", super::super::command::DEFAULT_PATH)
            .envs(plan.spec.env.iter().map(|(key, value)| {
                let mut name = std::ffi::OsString::from(super::seatbelt::TARGET_ENV_PREFIX);
                name.push(key);
                (name, value)
            }))
            .env("TMPDIR", plan.scratch.join("tmp"))
            .env("TMP", plan.scratch.join("tmp"))
            .env("TEMP", plan.scratch.join("tmp"))
            .stdin(match plan.spec.stdin.as_deref() {
                Some(data) => Stdio::from(super::super::input::stdin_file(data)?),
                None => Stdio::null(),
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let read_fd = ready.as_raw_fd();
        let write_fd = notify.as_raw_fd();
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                libc::close(read_fd);
                if write_fd != 3 && libc::dup2(write_fd, 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if write_fd != 3 {
                    libc::close(write_fd);
                }
                if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = match cmd.spawn() {
            Ok(child) => child,
            Err(error) => {
                return Ok(LaunchOutcome {
                    pid: 0,
                    generation: plan.generation(),
                    reason: LaunchReason::SetupFailed {
                        stage: Stage::Chdir,
                        errno: error.raw_os_error().unwrap_or(libc::EIO),
                    },
                    exit_code: 125,
                    used_clone3: false,
                    cgroup_stats: None,
                    stdout: vec![],
                    stderr: vec![],
                    elapsed: Duration::ZERO,
                    queue_duration,
                })
            }
        };
        plan.active = true;
        drop(notify);
        let mut child = ChildGuard {
            child,
            reaped: false,
        };
        let pid = child.child.id();
        let stdout = child.child.stdout.take().unwrap();
        let stderr = child.child.stderr.take().unwrap();
        nonblocking(stdout.as_raw_fd())?;
        nonblocking(stderr.as_raw_fd())?;
        let start = Instant::now();
        let mut handshake = Vec::new();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut exceeded = false;
        let limit = control.output_limit(plan.snapshot.limits())?;
        let timeout = control.timeout(plan.snapshot.limits());
        let pump =
            |out: &mut Vec<u8>, err: &mut Vec<u8>, exceeded: &mut bool| -> io::Result<usize> {
                let mut consumed = drain(
                    stdout.as_raw_fd(),
                    out,
                    limit.saturating_sub(out.len() + err.len()),
                    exceeded,
                )?;
                if !*exceeded {
                    consumed += drain(
                        stderr.as_raw_fd(),
                        err,
                        limit.saturating_sub(out.len() + err.len()),
                        exceeded,
                    )?;
                }
                Ok(consumed)
            };
        let mut started = false;
        let mut eof = false;
        let exit = super::probe::exit_notification(pid)?;
        let mut readiness = super::super::capture::Readiness::new([
            stdout.as_raw_fd(),
            stderr.as_raw_fd(),
            ready.as_raw_fd(),
            exit.as_raw_fd(),
        ]);
        let reason = loop {
            pump(&mut out, &mut err, &mut exceeded)?;
            if exceeded {
                break LaunchReason::OutputLimit;
            }
            if !eof {
                let mut buffer = [0; 32];
                match ready.read(&mut buffer) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        if handshake.len() + n > 8 {
                            return Err(LaunchError::InvalidPlan("invalid exec handshake".into()));
                        }
                        handshake.extend_from_slice(&buffer[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
                if eof && handshake == b"R" {
                    control.mark_started(pid);
                    started = true;
                } else if eof {
                    break LaunchReason::SetupFailed {
                        stage: Stage::Exec,
                        errno: if handshake.len() == 6 && handshake[1] == b'E' {
                            i32::from_ne_bytes(handshake[2..6].try_into().unwrap())
                        } else {
                            libc::EPERM
                        },
                    };
                }
            }
            if let Some(stop) = control.stop_reason() {
                break match stop {
                    LaunchStopReason::Killed => LaunchReason::Killed,
                    LaunchStopReason::Revoked => LaunchReason::Revoked,
                };
            }
            for signal in control.take_signals() {
                unsafe {
                    libc::kill(-(pid as i32), signal);
                }
            }
            if started && timeout.is_some_and(|t| control.elapsed().unwrap_or_default() >= t) {
                break LaunchReason::TimedOut;
            }
            if !started && start.elapsed() > Duration::from_secs(3) {
                break LaunchReason::SetupFailed {
                    stage: Stage::Ready,
                    errno: libc::ETIMEDOUT,
                };
            }
            if started && exited(pid)? {
                break LaunchReason::Exited { code: 0 };
            }
            readiness.wait(if started {
                timeout.map(|t| t.saturating_sub(control.elapsed().unwrap_or_default()))
            } else {
                Some(Duration::from_secs(3).saturating_sub(start.elapsed()))
            })?;
        };
        // Signal while the unreaped leader still pins this process-group number.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
        let status = child.child.wait()?;
        child.reaped = true;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if unsafe { libc::kill(-(pid as i32), 0) } != 0 {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::ESRCH) => break,
                    Some(libc::EINTR) => continue,
                    _ => {
                        return Err(io::Error::other(format!(
                            "process group cleanup unconfirmed; scratch retained: {error}"
                        ))
                        .into())
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "process group cleanup unconfirmed; scratch retained",
                )
                .into());
            }
            thread::sleep(Duration::from_millis(10));
        }
        while !exceeded && pump(&mut out, &mut err, &mut exceeded)? > 0 {}
        let reason = if matches!(reason, LaunchReason::Exited { .. }) {
            if let Some(code) = status.code() {
                LaunchReason::Exited { code }
            } else {
                LaunchReason::Signaled {
                    signal: status.signal().unwrap_or(libc::SIGKILL),
                }
            }
        } else {
            reason
        };
        let reason = if exceeded
            && matches!(
                reason,
                LaunchReason::Exited { .. } | LaunchReason::Signaled { .. }
            ) {
            LaunchReason::OutputLimit
        } else {
            reason
        };
        let exit_code = reason.exit_code();
        Ok(LaunchOutcome {
            pid,
            generation: plan.generation(),
            reason,
            exit_code,
            used_clone3: false,
            cgroup_stats: None,
            stdout: out,
            stderr: err,
            elapsed: control.elapsed().unwrap_or_else(|| start.elapsed()),
            queue_duration,
        })
    }
}
pub(super) struct ChildGuard {
    pub(super) child: Child,
    pub(super) reaped: bool,
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !self.reaped {
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}

fn exited(pid: u32) -> io::Result<bool> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::waitid(
            libc::P_PID,
            pid,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(info.si_pid != 0)
}
/// Fresh helper: close inherited FDs, apply Seatbelt, then confirm target exec.
pub fn exec_helper(argv: &[std::ffi::OsString]) -> ! {
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        std::process::exit(125);
    }
    let mut notify = unsafe { File::from_raw_fd(3) };
    close_inherited_fds(3).unwrap_or_else(|_| std::process::exit(125));
    let setup = (|| {
        use std::os::unix::ffi::OsStrExt;
        if argv.len() < 3 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let profile = std::ffi::CString::new(argv[0].as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        super::seatbelt::apply(&profile)?;
        if unsafe { libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    setup.unwrap_or_else(|error| helper_failed(&mut notify, error, false));
    if notify.write_all(b"R").is_err() {
        std::process::exit(125);
    }
    // Payload-controlled loader/runtime variables only reach the confined target.
    let error = Command::new(&argv[1])
        .arg0(&argv[2])
        .args(&argv[3..])
        .env_clear()
        .env("PATH", super::super::command::DEFAULT_PATH)
        .envs(std::env::vars_os().filter_map(|(key, value)| {
            use std::os::unix::ffi::{OsStrExt, OsStringExt};
            let name = key
                .as_bytes()
                .strip_prefix(super::seatbelt::TARGET_ENV_PREFIX.as_bytes())?;
            Some((std::ffi::OsString::from_vec(name.to_vec()), value))
        }))
        .exec();
    helper_failed(&mut notify, error, true)
}

fn helper_failed(notify: &mut File, error: io::Error, ready: bool) -> ! {
    eprintln!("hypershell helper: {error}");
    let mut frame = *b"RE\0\0\0\0";
    frame[2..].copy_from_slice(&error.raw_os_error().unwrap_or(libc::EPERM).to_ne_bytes());
    let _ = notify.write_all(&frame[usize::from(ready)..]);
    std::process::exit(126)
}

pub(super) fn close_inherited_fds(keep_through: i32) -> io::Result<()> {
    // std::Command closes its own pipes, but does not close caller-inherited FDs.
    // Enumerate first so closing cannot invalidate the directory iterator.
    let inherited = std::fs::read_dir("/dev/fd").and_then(|entries| {
        entries
            .map(|entry| entry.map(|e| e.file_name().to_string_lossy().parse::<i32>().ok()))
            .collect::<io::Result<Vec<_>>>()
    });
    let inherited = inherited?;
    for fd in inherited
        .into_iter()
        .flatten()
        .filter(|fd| *fd > keep_through)
    {
        unsafe {
            libc::close(fd);
        }
    }
    Ok(())
}
