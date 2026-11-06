//! One-shot CLI execution through the same Runtime used by other clients.
//!
//! Captured jobs replay bounded output after cleanup. Interactive policies use
//! a private PTY with a live relay and foreground signal forwarding.

use std::{
    error::Error,
    ffi::{CString, OsStr, OsString},
    fmt, fs,
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use hypershell_core::{
    audit::{AuditEvent, Context},
    capabilities::{probe, ProbeReport},
    execution::{ExecutionBackend, ExecutionError, JobSpec, Runtime, TerminationReason},
};

use crate::{audit::Audit, profile};

const WAIT_SLICE: Duration = Duration::from_millis(50);
static INTERRUPTED: AtomicI32 = AtomicI32::new(0);
static PENDING_SIGNALS: AtomicU32 = AtomicU32::new(0);
static FORWARDING: AtomicBool = AtomicBool::new(false);

const INTERRUPT: u32 = 1;
const TERMINATE: u32 = 2;
const RESIZE: u32 = 4;
const HANGUP: u32 = 8;
use crate::cli_control::{forward_signal, SIGNAL_GRACE};

#[derive(Debug)]
struct OutputCancelled;

impl fmt::Display for OutputCancelled {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("CLI output cancelled by signal")
    }
}

impl Error for OutputCancelled {}

pub(crate) fn check_cancelled() -> io::Result<()> {
    if INTERRUPTED.load(Ordering::Relaxed) == 0 {
        Ok(())
    } else {
        // `write_all` retries ErrorKind::Interrupted indefinitely. A distinct
        // error carries cancellation through it without losing the signal.
        Err(io::Error::other(OutputCancelled))
    }
}

pub(crate) fn is_cancelled(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<OutputCancelled>())
}

/// Unbuffered output which can leave a full pipe/socket on cancellation.
///
/// O_NONBLOCK belongs to an open file description. Changing the inherited
/// stdio flags with fcntl would also change the shell's shared description, so
/// pipes and devices are reopened independently and verified before use.
pub(crate) struct InterruptibleWriter {
    fd: RawFd,
    _reopened: Option<OwnedFd>,
    socket: bool,
    replay_after_signal: bool,
}

impl InterruptibleWriter {
    pub(crate) fn new(fd: RawFd) -> io::Result<Self> {
        check_cancelled()?;
        // Reopening procfd must not upgrade a read-only or O_PATH capability
        // which the caller happened to assign to stdout/stderr.
        // SAFETY: F_GETFL observes flags without changing the shared OFD.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_ACCMODE == libc::O_RDONLY || flags & libc::O_PATH != 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        let original = fd_stat(fd)?;
        let kind = original.st_mode & libc::S_IFMT;
        if matches!(kind, libc::S_IFIFO | libc::S_IFCHR) {
            let path = CString::new(format!("/proc/self/fd/{fd}")).expect("numeric fd has no NUL");
            // SAFETY: path is NUL-terminated and open needs no creation mode.
            // Following this procfd link is intentional; identity is checked.
            let reopened = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
                )
            };
            if reopened < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: open returned a new descriptor owned only by this writer.
            let mut reopened = unsafe { OwnedFd::from_raw_fd(reopened) };
            if reopened.as_raw_fd() < 3 {
                // Preserve closed stdio holes, including a closed stdin.
                // SAFETY: the source is live and duplication creates ownership.
                let duplicated =
                    unsafe { libc::fcntl(reopened.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
                if duplicated < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: fcntl returned a fresh owned descriptor; assignment
                // closes the temporary descriptor which filled a stdio hole.
                reopened = unsafe { OwnedFd::from_raw_fd(duplicated) };
            }
            let actual = fd_stat(reopened.as_raw_fd())?;
            if (original.st_dev, original.st_ino, kind, original.st_rdev)
                != (
                    actual.st_dev,
                    actual.st_ino,
                    actual.st_mode & libc::S_IFMT,
                    actual.st_rdev,
                )
            {
                return Err(io::Error::other(
                    "stdio identity changed while reopening output",
                ));
            }
            Ok(Self {
                fd: reopened.as_raw_fd(),
                _reopened: Some(reopened),
                socket: false,
                replay_after_signal: false,
            })
        } else if matches!(kind, libc::S_IFSOCK | libc::S_IFREG | libc::S_IFBLK) {
            Ok(Self {
                fd,
                _reopened: None,
                socket: kind == libc::S_IFSOCK,
                replay_after_signal: false,
            })
        } else {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported CLI output descriptor",
            ))
        }
    }

    pub(crate) fn allow_signal_replay(&mut self) {
        self.replay_after_signal = true;
    }

    fn check_cancelled(&self) -> io::Result<()> {
        if !self.replay_after_signal {
            check_cancelled()?;
        }
        Ok(())
    }

    fn wait_writable(&self) -> io::Result<()> {
        loop {
            // A completed job may replay its signal-handler output into a
            // writable sink, but cancellation still breaks backpressure.
            check_cancelled()?;
            self.check_cancelled()?;
            let mut descriptor = libc::pollfd {
                fd: self.fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: descriptor is one live pollfd with valid writable storage.
            let ready = unsafe { libc::poll(&mut descriptor, 1, WAIT_SLICE.as_millis() as i32) };
            if ready > 0 {
                if descriptor.revents & libc::POLLNVAL != 0 {
                    return Err(io::Error::from_raw_os_error(libc::EBADF));
                }
                return Ok(());
            }
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }

    pub(crate) fn try_write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.check_cancelled()?;
        let bytes = &bytes[..bytes.len().min(16 * 1024)];
        // SAFETY: fd stays live and bytes is a readable borrowed slice.
        let written = unsafe {
            if self.socket {
                libc::send(
                    self.fd,
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            } else {
                libc::write(self.fd, bytes.as_ptr().cast(), bytes.len())
            }
        };
        if written < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(written as usize)
        }
    }
}

impl Write for InterruptibleWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            match self.try_write(bytes) {
                Ok(written) => return Ok(written),
                Err(error) => match error.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => self.wait_writable()?,
                    _ => return Err(error),
                },
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check_cancelled()
    }
}

pub(crate) fn fd_stat(fd: RawFd) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: fd is an observed stdio descriptor and stat is writable storage.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstat initialized the complete object.
    Ok(unsafe { stat.assume_init() })
}

// Signal context only records the first request. Allocation, Runtime access,
// signalling the job and waiting for cleanup all happen on the main thread.
extern "C" fn interrupted(signal: libc::c_int) {
    let bit = match signal {
        libc::SIGINT => INTERRUPT,
        libc::SIGTERM => TERMINATE,
        libc::SIGWINCH => RESIZE,
        libc::SIGHUP => HANGUP,
        _ => return,
    };
    PENDING_SIGNALS.fetch_or(bit, Ordering::SeqCst);
    if signal != libc::SIGWINCH && !FORWARDING.load(Ordering::SeqCst) {
        let _ = INTERRUPTED.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
    }
}

pub(crate) struct SignalHandlers {
    interrupt: libc::sigaction,
    terminate: libc::sigaction,
    resize: libc::sigaction,
    hangup: libc::sigaction,
    restored: bool,
}

impl SignalHandlers {
    pub(crate) fn install() -> io::Result<Self> {
        INTERRUPTED.store(0, Ordering::Relaxed);
        PENDING_SIGNALS.store(0, Ordering::Relaxed);
        FORWARDING.store(false, Ordering::Relaxed);
        // SAFETY: a zeroed sigaction has no live resources. sigemptyset below
        // initializes its platform-specific mask before it is passed to libc.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = interrupted as *const () as usize;
        // SAFETY: action owns a writable signal-set object.
        if unsafe { libc::sigemptyset(&mut action.sa_mask) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut interrupt = std::mem::MaybeUninit::uninit();
        // SAFETY: the action and old-action storage are valid, and the handler
        // is process-lifetime code using only a lock-free atomic.
        if unsafe { libc::sigaction(libc::SIGINT, &action, interrupt.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful sigaction initialized the old action.
        let interrupt = unsafe { interrupt.assume_init() };
        let mut terminate = std::mem::MaybeUninit::uninit();
        // SAFETY: as above, for the second cancellation signal.
        if unsafe { libc::sigaction(libc::SIGTERM, &action, terminate.as_mut_ptr()) } < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: restore the valid old action if installation was partial.
            unsafe { libc::sigaction(libc::SIGINT, &interrupt, std::ptr::null_mut()) };
            return Err(error);
        }
        // SAFETY: successful sigaction initialized the old action.
        let terminate = unsafe { terminate.assume_init() };
        let mut resize = std::mem::MaybeUninit::uninit();
        // SAFETY: as above, preserving the original resize action too.
        if unsafe { libc::sigaction(libc::SIGWINCH, &action, resize.as_mut_ptr()) } < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: roll back both successfully installed actions.
            unsafe {
                libc::sigaction(libc::SIGINT, &interrupt, std::ptr::null_mut());
                libc::sigaction(libc::SIGTERM, &terminate, std::ptr::null_mut());
            }
            return Err(error);
        }
        // SAFETY: successful sigaction initialized resize.
        let resize = unsafe { resize.assume_init() };
        let mut hangup = std::mem::MaybeUninit::uninit();
        // SAFETY: as above; terminal loss must pass through Runtime cleanup.
        if unsafe { libc::sigaction(libc::SIGHUP, &action, hangup.as_mut_ptr()) } < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: restore all successfully installed original actions.
            unsafe {
                libc::sigaction(libc::SIGINT, &interrupt, std::ptr::null_mut());
                libc::sigaction(libc::SIGTERM, &terminate, std::ptr::null_mut());
                libc::sigaction(libc::SIGWINCH, &resize, std::ptr::null_mut());
            }
            return Err(error);
        }
        Ok(Self {
            interrupt,
            terminate,
            // SAFETY: successful sigaction initialized the old action.
            resize,
            // SAFETY: successful sigaction initialized hangup.
            hangup: unsafe { hangup.assume_init() },
            restored: false,
        })
    }

    pub(crate) fn restore(&mut self) -> io::Result<()> {
        if self.restored {
            return Ok(());
        }
        // All restores are attempted even if an earlier one fails. No Runtime
        // threads or payload processes remain at the explicit restore point.
        // SAFETY: both old actions were initialized by successful sigaction.
        let interrupt =
            unsafe { libc::sigaction(libc::SIGINT, &self.interrupt, std::ptr::null_mut()) };
        let first_error = (interrupt < 0).then(io::Error::last_os_error);
        // SAFETY: as above, for SIGTERM.
        let terminate =
            unsafe { libc::sigaction(libc::SIGTERM, &self.terminate, std::ptr::null_mut()) };
        let second_error = (terminate < 0).then(io::Error::last_os_error);
        // SAFETY: resize is the initialized original action.
        let resize = unsafe { libc::sigaction(libc::SIGWINCH, &self.resize, std::ptr::null_mut()) };
        let third_error = (resize < 0).then(io::Error::last_os_error);
        // SAFETY: hangup is the initialized original action.
        let hangup = unsafe { libc::sigaction(libc::SIGHUP, &self.hangup, std::ptr::null_mut()) };
        let fourth_error = (hangup < 0).then(io::Error::last_os_error);
        self.restored = interrupt == 0 && terminate == 0 && resize == 0 && hangup == 0;
        match first_error
            .or(second_error)
            .or(third_error)
            .or(fourth_error)
        {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl Drop for SignalHandlers {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

pub fn run(
    selector: Option<&OsStr>,
    options: &profile::Options,
    cwd: Option<&Path>,
    argv: Vec<OsString>,
    audit_log: Option<&Path>,
) -> io::Result<ExitCode> {
    // Install before probe/Runtime creates any worker threads. The handler
    // remains live until explicit Runtime shutdown has completed on all paths.
    let mut signals = SignalHandlers::install()?;
    let mut error_output = match InterruptibleWriter::new(libc::STDERR_FILENO) {
        Ok(output) => output,
        Err(error) => {
            let code = if is_cancelled(&error) {
                interrupt_status().unwrap_or(exit_status(125))
            } else {
                exit_status(125)
            };
            return match signals.restore() {
                Ok(()) => Ok(code),
                Err(_) => Ok(exit_status(125)),
            };
        }
    };
    let result = InterruptibleWriter::new(libc::STDOUT_FILENO).and_then(|mut output| {
        let mut audit = Audit::new(audit_log)?;
        run_inner(
            selector,
            options,
            cwd,
            argv,
            &mut output,
            &mut error_output,
            &mut audit,
        )
    });
    let code = match result {
        Ok(code) => code,
        Err(error) if is_cancelled(&error) => interrupt_status().unwrap_or(exit_status(125)),
        Err(error) => {
            // Preserve real infrastructure failure even if cancellation arrives
            // while reporting it. Do not send this error back to main's ordinary
            // buffered stderr, which could block again after our handler ends.
            let _ = writeln!(error_output, "hypershell: {error}");
            exit_status(125)
        }
    };
    if signals.restore().is_err() {
        return Ok(exit_status(125));
    }
    Ok(code)
}

fn run_inner(
    selector: Option<&OsStr>,
    options: &profile::Options,
    cwd: Option<&Path>,
    argv: Vec<OsString>,
    output: &mut InterruptibleWriter,
    error_output: &mut InterruptibleWriter,
    audit: &mut Audit,
) -> io::Result<ExitCode> {
    let options = profile::Options {
        workspace: options.workspace.clone(),
        job_scratch: Some(match &options.job_scratch {
            Some(path) => path.clone(),
            None => automatic_scratch()?,
        }),
        project: options.project.clone(),
    };
    let snapshot = match profile::load(selector, &options) {
        Ok(snapshot) => snapshot,
        Err(profile::Error::Io(error)) => return Err(error),
        Err(profile::Error::Rejected(error)) => {
            writeln!(error_output, "hypershell: profile rejected: {error}")?;
            return Ok(exit_status(126));
        }
    };
    // Compatibility warnings apply to the selected policy even when prepare
    // later refuses an unsupported feature, such as an interactive profile.
    {
        for warning in profile::warnings(snapshot.profile_name()) {
            writeln!(error_output, "hypershell: WARNING: {warning}")?;
        }
        error_output.flush()?;
    }
    if let Some(status) = interrupt_status() {
        return Ok(status);
    }
    let observation = probe()?;
    if let Some(status) = interrupt_status() {
        return Ok(status);
    }
    let mut relay = if snapshot.process().interactive() {
        match crate::pty::Relay::new() {
            Ok(relay) => Some(relay),
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                audit.policy(
                    "run",
                    &snapshot,
                    &observation,
                    None,
                    Some(&error.to_string()),
                    None,
                )?;
                writeln!(error_output, "hypershell: {error}")?;
                return Ok(exit_status(126));
            }
            Err(error) => {
                audit.policy(
                    "run",
                    &snapshot,
                    &observation,
                    None,
                    Some(&error.to_string()),
                    None,
                )?;
                return Err(error);
            }
        }
    } else {
        None
    };
    let runtime = match Runtime::new(observation.clone()) {
        Ok(runtime) => runtime,
        Err(error) => {
            audit.policy(
                "run",
                &snapshot,
                &observation,
                None,
                Some(&error.to_string()),
                None,
            )?;
            return execution_failure(error_output, &error);
        }
    };
    let mut job = JobSpec::new(Arc::new(snapshot), argv);
    job.cwd = cwd.map(Path::to_path_buf);
    job.terminal = relay.as_ref().map(|relay| relay.terminal.clone());
    let result = run_job(
        &runtime,
        job,
        output,
        error_output,
        relay.as_mut(),
        audit,
        &observation,
    );
    // Even output/audit failures and cancellation pass through shutdown. A
    // cleanup failure is infrastructure failure regardless of the payload code.
    runtime.shutdown().map_err(io::Error::other)?;
    if let Some(relay) = &mut relay {
        relay.restore()?;
    }
    result
}

fn run_job(
    runtime: &Runtime,
    job: JobSpec,
    output: &mut InterruptibleWriter,
    error_output: &mut InterruptibleWriter,
    mut relay: Option<&mut crate::pty::Relay>,
    audit: &mut Audit,
    observation: &ProbeReport,
) -> io::Result<ExitCode> {
    let prepared = match runtime.prepare(&job) {
        Ok(prepared) => prepared,
        Err(error) => {
            audit.policy(
                "run",
                &job.snapshot,
                observation,
                None,
                Some(&error.to_string()),
                None,
            )?;
            return execution_failure(error_output, &error);
        }
    };
    if let Err(error) = audit.policy(
        "run",
        &job.snapshot,
        observation,
        Some(prepared.enforcement_report()),
        None,
        Some(prepared.id()),
    ) {
        // Failing the audit sink must prevent exec, while explicit discard
        // keeps failed lease cleanup observable instead of relying on Drop.
        prepared.discard().map_err(io::Error::other)?;
        return Err(error);
    }
    if let Some(status) = interrupt_status() {
        prepared.discard().map_err(io::Error::other)?;
        return Ok(status);
    }
    if let Some(relay) = &mut relay {
        relay.activate()?;
    }
    let mut forwarding = ForwardingGuard::new();
    let handle = match runtime.execute(prepared) {
        Ok(handle) => handle,
        Err(error) => return execution_failure(error_output, &error),
    };
    let mut deadline = None;
    let mut cancellation_requested = false;
    let mut completed = None;
    let mut started = false;
    let result = loop {
        // started_pid is published only after the successful exec handshake.
        // JobResult.pid alone is insufficient: setup failures also have a PID.
        if !started {
            if let Some(pid) = handle.pid() {
                audit.enqueue(
                    Context::policy("run", &job.snapshot).with_job(handle.id(), Some(pid)),
                    AuditEvent::SandboxStarted,
                )?;
                started = true;
            }
        }
        audit.pump()?;
        let pending = PENDING_SIGNALS.swap(0, Ordering::Relaxed);
        for (bit, signal) in [
            (INTERRUPT, libc::SIGINT),
            (TERMINATE, libc::SIGTERM),
            (RESIZE, libc::SIGWINCH),
            (HANGUP, libc::SIGHUP),
        ] {
            if pending & bit == 0 {
                continue;
            }
            if signal == libc::SIGWINCH {
                if let Some(relay) = &relay {
                    if !relay.terminal.is_finished() {
                        relay.resize()?;
                    }
                    continue;
                }
            }
            if completed.is_none() {
                forward_signal(
                    &handle,
                    if signal == libc::SIGHUP {
                        libc::SIGTERM
                    } else {
                        signal
                    },
                )?;
            }
            if signal == libc::SIGTERM || (signal == libc::SIGINT && relay.is_none()) {
                forwarding.exit_signal.get_or_insert(signal);
                deadline.get_or_insert_with(|| Instant::now() + SIGNAL_GRACE);
            }
            if signal == libc::SIGHUP {
                forwarding.exit_signal.get_or_insert(signal);
                deadline.get_or_insert_with(|| Instant::now() + SIGNAL_GRACE);
            }
            // A signal can also cancel replay after cleanup. An interactive
            // SIGINT while the job is live only addresses its foreground group.
            if completed.is_some() && signal != libc::SIGWINCH {
                forwarding.exit_signal.get_or_insert(signal);
            }
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline)
            && !cancellation_requested
            && completed.is_none()
        {
            runtime
                .terminate(handle.id(), TerminationReason::Killed)
                .map_err(io::Error::other)?;
            cancellation_requested = true;
        }
        if let Some(relay) = &mut relay {
            if relay.pump(output, completed.is_some())? {
                forwarding.exit_signal.get_or_insert(libc::SIGTERM);
                if deadline.is_none() {
                    if completed.is_none() {
                        forward_signal(&handle, libc::SIGTERM)?;
                    }
                    deadline = Some(Instant::now() + SIGNAL_GRACE);
                }
            }
        }
        if let Some(result) = completed.take() {
            if relay.as_ref().is_none_or(|relay| relay.drained())
                || (forwarding.exit_signal.is_some()
                    && relay.as_ref().is_some_and(|relay| relay.output_pending()))
            {
                break result;
            }
            completed = Some(result);
            std::thread::sleep(Duration::from_millis(2));
        } else {
            match runtime.wait(
                &handle,
                if relay.is_some() {
                    Duration::from_millis(5)
                } else {
                    WAIT_SLICE
                },
            ) {
                Ok(result) => completed = Some(result),
                Err(ExecutionError::WaitTimeout) => {}
                Err(error) => return execution_failure(error_output, &error),
            }
        }
    };
    if let Some(relay) = &mut relay {
        relay.restore()?;
    }
    forwarding.finish();
    output.replay_after_signal = true;
    error_output.replay_after_signal = true;
    audit.after_cleanup();
    audit.exited(&job.snapshot, &result)?;
    let stdout_result = if relay.is_none() {
        output
            .write_all(&result.stdout)
            .and_then(|()| output.flush())
    } else {
        Ok(())
    };
    let stderr_result = error_output
        .write_all(&result.stderr)
        .and_then(|()| error_output.flush());
    stdout_result?;
    stderr_result?;
    if !matches!(result.reason, TerminationReason::Exited { .. }) {
        write!(error_output, "hypershell: termination: ")?;
        serde_json::to_writer(&mut *error_output, &result.reason)?;
        writeln!(error_output)?;
        error_output.flush()?;
    }
    Ok(interrupt_status().unwrap_or_else(|| exit_status(result.exit_code)))
}

struct ForwardingGuard {
    exit_signal: Option<i32>,
    active: bool,
}

impl ForwardingGuard {
    fn new() -> Self {
        FORWARDING.store(true, Ordering::SeqCst);
        Self {
            exit_signal: None,
            active: true,
        }
    }

    fn finish(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        // The handler publishes its bit before observing FORWARDING. With this
        // order a concurrent request is caught either here or by INTERRUPTED;
        // none is lost between the last relay turn and restoring dispositions.
        FORWARDING.store(false, Ordering::SeqCst);
        let pending = PENDING_SIGNALS.swap(0, Ordering::SeqCst);
        for (bit, signal) in [
            (INTERRUPT, libc::SIGINT),
            (TERMINATE, libc::SIGTERM),
            (HANGUP, libc::SIGHUP),
        ] {
            if pending & bit != 0 {
                self.exit_signal.get_or_insert(signal);
            }
        }
        if let Some(signal) = self.exit_signal.take() {
            let _ = INTERRUPTED.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
        }
    }
}

impl Drop for ForwardingGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

fn execution_failure(
    output: &mut InterruptibleWriter,
    error: &ExecutionError,
) -> io::Result<ExitCode> {
    if let Err(write_error) = writeln!(output, "hypershell: {error}") {
        if !is_cancelled(&write_error) || error.exit_code() != 125 {
            return Err(write_error);
        }
    }
    Ok(exit_status(error.exit_code()))
}

fn exit_status(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(125))
}

fn interrupt_status() -> Option<ExitCode> {
    let signal = INTERRUPTED.load(Ordering::Relaxed);
    (signal != 0).then(|| exit_status(128 + signal))
}

pub(crate) fn interrupted_signal() -> i32 {
    INTERRUPTED.load(Ordering::Relaxed)
}

pub(crate) fn automatic_scratch() -> io::Result<PathBuf> {
    unique_scratch_under(&std::env::temp_dir())
}

fn unique_scratch_under(parent: &Path) -> io::Result<PathBuf> {
    // Use the resolved existing parent, so later no-symlink traversal sees
    // exactly the directory whose ownership and write permissions we checked.
    let parent = fs::canonicalize(parent).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "cannot resolve automatic scratch parent {}: {error}",
                parent.display()
            ),
        )
    })?;
    // SAFETY: geteuid has no arguments and does not mutate process state.
    let uid = unsafe { libc::geteuid() };
    for ancestor in parent.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        let reason = if !metadata.is_dir() {
            Some("must be a directory")
        } else if metadata.uid() != 0 && metadata.uid() != uid {
            Some("must be owned by root or the current effective uid")
        } else if metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0 {
            Some("group/other write bits must be clear (mode & 0022 == 0) unless the sticky bit is set")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("untrusted automatic scratch parent {} (mode={:04o}, uid={}, euid={uid}): {reason}",
                        ancestor.display(), metadata.mode() & 0o7777, metadata.uid()),
            ));
        }
    }
    for _ in 0..32 {
        let mut random = [0_u8; 16];
        let mut filled = 0;
        while filled < random.len() {
            check_cancelled()?;
            // SAFETY: getrandom writes only the remaining live byte slice.
            let count = unsafe {
                libc::getrandom(
                    random[filled..].as_mut_ptr().cast(),
                    random.len() - filled,
                    0,
                )
            };
            if count < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "getrandom returned no bytes",
                ));
            }
            filled += count as usize;
        }
        let suffix = u128::from_ne_bytes(random);
        let candidate = parent.join(format!(
            "hypershell-run-{uid}-{}-{suffix:032x}",
            std::process::id()
        ));
        match fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not choose an unused per-job scratch path",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn automatic_scratch_names_are_unique_missing_and_bound_to_checked_parent() {
        let first = automatic_scratch().unwrap();
        let second = automatic_scratch().unwrap();
        assert_ne!(first, second);
        assert!(!first.exists());
        assert!(!second.exists());
        assert_eq!(
            first.parent(),
            Some(fs::canonicalize(std::env::temp_dir()).unwrap().as_path())
        );
    }

    #[test]
    fn automatic_scratch_rejects_writable_nonsticky_ancestors() {
        let fixture = automatic_scratch().unwrap();
        fs::create_dir(&fixture).unwrap();
        let private = fixture.join("private");
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&fixture, fs::Permissions::from_mode(0o777)).unwrap();
        let rejected = unique_scratch_under(&private).unwrap_err();
        fs::remove_dir(&private).unwrap();
        fs::remove_dir(&fixture).unwrap();
        assert_eq!(rejected.kind(), io::ErrorKind::PermissionDenied);
        let message = rejected.to_string();
        assert!(message.contains(&format!("parent {} (mode=0777, uid=", fixture.display())));
        assert!(message.contains(&format!("uid={}", unsafe { libc::geteuid() })));
        assert!(message.contains("group/other write bits must be clear"));
    }

    #[test]
    fn automatic_scratch_reports_non_directory_parent_and_resolution_failure() {
        let fixture = automatic_scratch().unwrap();
        fs::write(&fixture, b"not a directory").unwrap();
        fs::set_permissions(&fixture, fs::Permissions::from_mode(0o600)).unwrap();
        let rejected = unique_scratch_under(&fixture).unwrap_err();
        fs::remove_file(&fixture).unwrap();
        assert_eq!(rejected.kind(), io::ErrorKind::PermissionDenied);
        assert!(rejected
            .to_string()
            .contains(&format!("parent {} (mode=0600, uid=", fixture.display())));
        assert!(rejected.to_string().contains("must be a directory"));
        let missing = unique_scratch_under(&fixture).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        assert!(missing.to_string().contains(&format!(
            "cannot resolve automatic scratch parent {}:",
            fixture.display()
        )));
    }
}
