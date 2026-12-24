//! A persistent thread owns every child from creation through final waitpid.
//!
//! Child descriptors, pointer arrays, and syscall arguments are allocated before
//! creation. The child branch immediately enters `child::run` and never unwinds.

use super::{
    capture::nonblocking,
    child::{self, ChildFds, ChildView},
    output::OutputCapture,
    reaper::{self, ProcessTree},
    LaunchControl, LaunchError, LaunchOutcome, LaunchPlan, LaunchReason, LaunchStopReason, Stage,
};
use std::{
    io::{self, Read},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::net::UnixStream,
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_SETUP_TIME: Duration = Duration::from_secs(3);
const WAIT_SLICE: Duration = Duration::from_millis(20);

struct Command {
    plan: LaunchPlan,
    response: mpsc::SyncSender<Result<LaunchOutcome, LaunchError>>,
    cancelled: Arc<AtomicBool>,
    control: Arc<LaunchControl>,
    enqueued: Instant,
    #[cfg(test)]
    observer: Option<mpsc::Sender<libc::pid_t>>,
    #[cfg(test)]
    heap_violation: bool,
}

/// Dropping or shutting down the owner interrupts the active job, reaps its
/// child, and joins the launcher. A caller must not reap these children itself.
pub struct Launcher {
    sender: Option<mpsc::Sender<Command>>,
    worker: Option<JoinHandle<()>>,
    stopping: Arc<AtomicBool>,
}

impl Launcher {
    pub fn new() -> io::Result<Self> {
        crate::kernel_compat::initialize();
        reaper::enable_subreaper()?;
        let (sender, receiver) = mpsc::channel::<Command>();
        let stopping = Arc::new(AtomicBool::new(false));
        let worker_stopping = Arc::clone(&stopping);
        let worker = thread::Builder::new()
            .name("hypershell-launcher".into())
            .spawn(move || {
                while let Ok(mut command) = receiver.recv() {
                    let queued = command.enqueued.elapsed();
                    let mut result = run_plan(
                        &mut command.plan,
                        &worker_stopping,
                        &command.cancelled,
                        &command.control,
                        #[cfg(test)]
                        command.observer.as_ref(),
                        #[cfg(test)]
                        command.heap_violation,
                    );
                    if let Ok(outcome) = &mut result {
                        outcome.queue_duration = queued;
                    }
                    // run_plan has already reaped the child, including when the
                    // caller abandoned its receiver while the job was running.
                    let _ = command.response.send(result);
                }
            })?;
        Ok(Self {
            sender: Some(sender),
            worker: Some(worker),
            stopping,
        })
    }

    pub fn execute(&self, plan: LaunchPlan) -> Result<LaunchOutcome, LaunchError> {
        self.execute_controlled(plan, Arc::new(LaunchControl::inherited()))
    }

    pub fn execute_controlled(
        &self,
        plan: LaunchPlan,
        control: Arc<LaunchControl>,
    ) -> Result<LaunchOutcome, LaunchError> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(LaunchError::WorkerStopped);
        }
        let (response, receiver) = mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let _cancel_on_return = CancelOnDrop(Arc::clone(&cancelled));
        let command = Command {
            plan,
            response,
            cancelled,
            control,
            enqueued: Instant::now(),
            #[cfg(test)]
            observer: None,
            #[cfg(test)]
            heap_violation: false,
        };
        self.sender
            .as_ref()
            .ok_or(LaunchError::WorkerStopped)?
            .send(command)
            .map_err(|_| LaunchError::WorkerStopped)?;
        receiver.recv().map_err(|_| LaunchError::WorkerStopped)?
    }

    pub fn shutdown(mut self) -> Result<(), LaunchError> {
        self.stop_worker()
    }

    fn stop_worker(&mut self) -> Result<(), LaunchError> {
        self.stopping.store(true, Ordering::Release);
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| LaunchError::WorkerStopped)?;
        }
        Ok(())
    }
}

impl Drop for Launcher {
    fn drop(&mut self) {
        let _ = self.stop_worker();
    }
}

struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn run_plan(
    plan: &mut LaunchPlan,
    stopping: &AtomicBool,
    cancelled: &AtomicBool,
    control: &LaunchControl,
    #[cfg(test)] observer: Option<&mpsc::Sender<libc::pid_t>>,
    #[cfg(test)] heap_violation: bool,
) -> Result<LaunchOutcome, LaunchError> {
    if effective_timeout(plan, control)
        .is_some_and(|timeout| Instant::now().checked_add(timeout).is_none())
    {
        return Err(LaunchError::InvalidPlan(
            "execution timeout overflows clock".into(),
        ));
    }
    let limit = control.output_limit(plan.snapshot.limits())?;
    let stdin = plan.stdin.clone();
    if let (Some(lease), Some(task)) = (&plan.terminal, &control.task) {
        task.attach_terminal(Arc::new(lease.terminal.clone()));
    }
    let mut output = OutputCapture::new(
        control.capture || plan.resource_budget.is_some() || plan.terminal.is_some(),
        limit as u64,
        plan.resource_budget,
        plan.terminal.as_mut(),
        stdin.as_deref(),
        control.task.clone(),
    )?;
    let mut result = run_plan_inner(
        plan,
        stopping,
        cancelled,
        control,
        &mut output,
        #[cfg(test)]
        observer,
        #[cfg(test)]
        heap_violation,
    );
    if let Some(lease) = &mut plan.managed_cgroup {
        // Cleanup is required for every return path, including worker stop,
        // setup errors, ordinary exit, and abandoned response receivers.
        let events = lease.cleanup_with_events().map_err(|error| {
            LaunchError::Io(io::Error::other(format!(
                "cgroup finalization failed; launch={result:?}; cleanup={error}"
            )))
        })?;
        if let Ok(outcome) = &mut result {
            outcome.cgroup_stats = Some(events);
            if events.memory_oom_kill > 0
                && !matches!(
                    outcome.reason,
                    LaunchReason::TimedOut
                        | LaunchReason::OutputLimit
                        | LaunchReason::Killed
                        | LaunchReason::Revoked
                )
            {
                outcome.reason = LaunchReason::Oom;
                outcome.exit_code = 137;
            }
        }
    }
    // Keep the original launch or supervision error even when a still-active
    // scratch lease correctly refuses deletion. Always finish I/O and networking.
    let cleanup = plan.filesystem.as_mut().map(|fs| fs.cleanup()).transpose();
    let finish = output.finish();
    if let Some(network) = plan.managed_network.as_mut() {
        network.finish();
    }
    if let Ok(outcome) = &mut result {
        cleanup?;
        finish?;
        if output.exceeded
            && matches!(
                outcome.reason,
                LaunchReason::Exited { .. } | LaunchReason::Signaled { .. }
            )
        {
            outcome.reason = LaunchReason::OutputLimit;
            outcome.exit_code = 125;
        }
        outcome.stdout = output.stdout.take_local();
        outcome.stderr = output.stderr.take_local();
        outcome.elapsed = control.elapsed().unwrap_or_default();
    }
    result
}

fn run_plan_inner(
    plan: &LaunchPlan,
    stopping: &AtomicBool,
    cancelled: &AtomicBool,
    control: &LaunchControl,
    output: &mut OutputCapture,
    #[cfg(test)] observer: Option<&mpsc::Sender<libc::pid_t>>,
    #[cfg(test)] heap_violation: bool,
) -> Result<LaunchOutcome, LaunchError> {
    let allowed = plan.enforcement_ready;
    #[cfg(test)]
    let allowed = allowed || plan.test_unconfined;
    if !allowed {
        return Err(LaunchError::Unsupported(
            "namespace/seccomp enforcement has not been compiled",
        ));
    }
    if let Some(reason) = control.stop_reason() {
        return Ok(unspawned_outcome(plan, stop_reason(reason)));
    }
    if interrupted(stopping, cancelled) {
        return Err(LaunchError::WorkerStopped);
    }
    check_reaping_contract()?;
    check_cgroup_stdio()?;
    check_unix_stdio(output.child_fds().is_some())?;
    let mut argv: Vec<_> = plan.argv.iter().map(|arg| arg.as_ptr()).collect();
    argv.push(ptr::null());
    let mut envp: Vec<_> = plan.envp.iter().map(|value| value.as_ptr()).collect();
    envp.push(ptr::null());
    let keep_fds: Vec<_> = plan
        .keep_fds
        .iter()
        .map(AsRawFd::as_raw_fd)
        .chain(
            plan.worker_packet
                .iter()
                .map(crate::worker::WorkerPacket::fd),
        )
        .collect();
    let (error_read, error_write) = pipe()?;
    let (ready_read, ready_write) = pipe()?;
    let (go_parent, go_child) = socketpair()?;
    let (mut ingress_parent, ingress_child) = if plan.ingress.is_some() {
        let (a, b) = socketpair_type(libc::SOCK_SEQPACKET)?;
        (Some(a), Some(b))
    } else {
        (None, None)
    };
    let (mut proxy_parent, mut proxy_child) = if plan.managed_network.is_some() {
        let (parent, child) = UnixStream::pair()?;
        parent.set_nonblocking(true)?;
        (
            Some(super::internal_fd(parent.into())?),
            Some(super::internal_fd(child.into())?),
        )
    } else {
        (None, None)
    };
    nonblocking(error_read.as_raw_fd())?;
    nonblocking(ready_read.as_raw_fd())?;
    let mut parent_close = vec![
        error_read.as_raw_fd(),
        ready_read.as_raw_fd(),
        go_parent.as_raw_fd(),
    ];
    parent_close.extend(ingress_parent.iter().map(AsRawFd::as_raw_fd));
    if let Some(proxy_parent) = &proxy_parent {
        parent_close.push(proxy_parent.as_raw_fd());
    }
    let handoff = super::denial_audit::Handoff::prepare(plan);
    if let Some(handoff) = &handoff {
        parent_close.push(handoff.parent.as_raw_fd());
    }
    // Retain the listener until after the child guard has reaped the tree.
    let mut listener = None;
    parent_close.extend(output.parent_fds());
    let mut supervision = if plan.separate_groups && plan.managed_cgroup.is_none() {
        let (parent, child) = socketpair()?;
        parent_close.push(parent.as_raw_fd());
        let socket = UnixStream::from(parent);
        socket.set_read_timeout(Some(plan.setup_timeout))?;
        Some((
            socket,
            child,
            super::seccomp::supervisor_guard(plan.snapshot.declaration().syscalls.action)?,
        ))
    } else {
        None
    };
    let mut signal_mask = SignalMask::block_all()?;
    let cgroup_before_fork = plan.cgroup.is_some()
        && (plan.ingress.is_some()
            || plan
                .namespace
                .as_ref()
                .is_some_and(|namespace| namespace.private_pid()));
    let view = ChildView {
        cgroup_before_fork,
        executable: &plan.executable,
        task_executables: &plan.task_executables,
        script_interpret: plan.script_interpret,
        worker_interpreter: plan
            .worker_packet
            .as_ref()
            .map(crate::worker::WorkerPacket::interpreter),
        umask: plan.umask,
        open_files_max: plan.open_files_max,
        cwd: &plan.cwd,
        argv: &argv,
        envp: &envp,
        keep_fds: &keep_fds,
        namespace: plan.namespace.as_ref(),
        ingress_control: ingress_child.as_ref().map(AsRawFd::as_raw_fd),
        proxy_control: proxy_child.as_ref().map(AsRawFd::as_raw_fd),
        landlock_fd: plan.landlock_fd.as_ref().map(AsRawFd::as_raw_fd),
        denial_channel: handoff
            .as_ref()
            .map(|h| (h.child.as_raw_fd(), h.filter.as_slice())),
        seccomp: &plan.seccomp,
        stdio: output.child_fds(),
        terminal: plan.terminal.is_some(),
        private_session: plan.private_session(),
        #[cfg(test)]
        test_unconfined: plan.test_unconfined,
        inject_failure: plan.inject_failure,
        original_signal_mask: signal_mask.original,
        #[cfg(test)]
        close_range_errno: plan.close_range_errno,
    };
    let fds = ChildFds {
        supervisor: supervision
            .as_mut()
            .map(|(_, fd, guard)| (fd.as_raw_fd(), guard.as_mut_slice())),
        error_write: error_write.as_raw_fd(),
        ready_write: ready_write.as_raw_fd(),
        go_read: go_child.as_raw_fd(),
        parent_close: &parent_close,
    };
    // No Rust allocation, formatting, lock, destructor, or panic is reachable
    // between creation in spawn_child and entry into child::run.
    let (mut child, used_clone3) = spawn_child(
        plan,
        &view,
        fds,
        #[cfg(test)]
        heap_violation,
    )?;
    signal_mask.restore()?;
    let mut supervisor = supervision.map(|(parent, _, _)| parent);
    output.after_spawn();
    #[cfg(test)]
    if let Some(observer) = observer {
        let _ = observer.send(child.pid);
    }
    drop(error_write);
    drop(ready_write);
    drop(go_child);
    drop(proxy_child.take());
    drop(ingress_child);
    let mut denial_rx = handoff.map(|h| h.parent);
    if plan.inject_failure == Some(Stage::CgroupAttach) {
        return finish_setup(
            &mut child,
            plan,
            used_clone3,
            Stage::CgroupAttach,
            libc::EIO,
        );
    }
    if !used_clone3 {
        if let Some(cgroup) = &plan.cgroup {
            if let Err(error) = attach_cgroup(cgroup.procs.as_raw_fd(), child.pid) {
                return finish_setup(
                    &mut child,
                    plan,
                    used_clone3,
                    Stage::CgroupAttach,
                    error.raw_os_error().unwrap_or(libc::EIO),
                );
            }
        }
    }
    if cgroup_before_fork {
        if let Err(error) = send_gate(go_parent.as_raw_fd(), b'C') {
            return finish_setup(
                &mut child,
                plan,
                used_clone3,
                Stage::CgroupAttach,
                error.raw_os_error().unwrap_or(libc::EIO),
            );
        }
    }
    if plan.inject_failure == Some(Stage::Protocol) {
        return finish_setup(&mut child, plan, used_clone3, Stage::Protocol, libc::EIO);
    }
    let setup_deadline = Instant::now() + plan.setup_timeout.min(MAX_SETUP_TIME);
    let timeout = effective_timeout(plan, control);
    let mut error_buffer = [0_u8; 8];
    let mut error_used = 0;
    let mut ready = false;
    let mut map_required = plan
        .namespace
        .as_ref()
        .is_some_and(|namespace| namespace.needs_controller_mapping());
    let mut go_sent = false;
    let mut execution_deadline = None;
    let mut proxy_received = proxy_parent.is_none();
    // Keep the bridge alive until the launcher returns: dropping it stops the
    // connection worker and closes any remaining handoff connections.
    let mut _proxy_bridge = None;
    let mut _ingress_guard = None;
    loop {
        if let Some(reason) = control.stop_reason() {
            child.kill_and_wait()?;
            return Ok(outcome(&child, plan, used_clone3, stop_reason(reason)));
        }
        if interrupted(stopping, cancelled) {
            child.kill_and_wait()?;
            return Err(LaunchError::WorkerStopped);
        }
        if Instant::now()
            >= execution_deadline.map_or(setup_deadline, |end: Instant| end.min(setup_deadline))
        {
            child.kill_and_wait()?;
            return Ok(outcome(&child, plan, used_clone3, LaunchReason::TimedOut));
        }
        match read_error(error_read.as_raw_fd(), &mut error_buffer, &mut error_used)? {
            ErrorRead::Failure(stage, errno) => {
                return finish_setup(&mut child, plan, used_clone3, stage, errno)
            }
            ErrorRead::Eof if go_sent => break,
            ErrorRead::Eof => {
                return finish_setup(&mut child, plan, used_clone3, Stage::Protocol, libc::EPIPE)
            }
            ErrorRead::Pending => {}
        }
        if !ready {
            match read_ready(ready_read.as_raw_fd())? {
                ReadyRead::Ready if !map_required => ready = true,
                ReadyRead::MapRequested if map_required => {
                    let mapped = child.pin_proc_directory().and_then(|directory| {
                        let namespace =
                            plan.namespace.as_ref().expect("mapping requires namespace");
                        namespace.write_controller_maps(directory.as_raw_fd())?;
                        send_gate(go_parent.as_raw_fd(), b'M')
                    });
                    if let Err(error) = mapped {
                        return finish_setup(
                            &mut child,
                            plan,
                            used_clone3,
                            Stage::Namespace,
                            error.raw_os_error().unwrap_or(libc::EIO),
                        );
                    }
                    map_required = false;
                }
                ReadyRead::Ready | ReadyRead::MapRequested => {
                    return finish_setup(
                        &mut child,
                        plan,
                        used_clone3,
                        Stage::Protocol,
                        libc::EPROTO,
                    );
                }
                ReadyRead::Invalid(errno) => {
                    // Drain the failure packet first: child exit closes both
                    // pipes, so a Ready HUP must not hide its real failure.
                    if let ErrorRead::Failure(stage, errno) =
                        read_error(error_read.as_raw_fd(), &mut error_buffer, &mut error_used)?
                    {
                        return finish_setup(&mut child, plan, used_clone3, stage, errno);
                    }
                    return finish_setup(&mut child, plan, used_clone3, Stage::Protocol, errno);
                }
                ReadyRead::Pending => {}
            }
        }
        if !proxy_received {
            match proxy_parent
                .as_ref()
                .map(|control| {
                    crate::network_bridge::receive_listener(
                        control,
                        hypershell_gateway::managed_proxy::SANDBOX_PROXY_PORT,
                    )
                })
                .transpose()
            {
                Ok(Some(listener)) => {
                    let target = plan
                        .managed_network
                        .as_ref()
                        .expect("proxy mode has managed network")
                        .bridge_target();
                    _proxy_bridge = Some(
                        crate::network_bridge::SandboxBridge::start(listener, target)
                            .map_err(LaunchError::Io)?,
                    );
                    proxy_parent.take();
                    proxy_received = true;
                }
                Ok(None) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    return finish_setup(
                        &mut child,
                        plan,
                        used_clone3,
                        Stage::Namespace,
                        error.raw_os_error().unwrap_or(libc::EIO),
                    )
                }
            }
        }
        if ready && proxy_received && !go_sent {
            if let Some(mut socket) = supervisor.take() {
                let mut bytes = [0; 4];
                socket.read_exact(&mut bytes)?;
                child.payload = Some(i32::from_ne_bytes(bytes));
                child.supervisor = Some(socket);
            }
            if let Some(channel) = denial_rx.take() {
                match super::denial_audit::Listener::start(channel, plan) {
                    Ok(active) => listener = active,
                    Err(error) => {
                        plan.denials
                            .as_ref()
                            .unwrap()
                            .unavailable(error.to_string());
                        return finish_setup(
                            &mut child,
                            plan,
                            used_clone3,
                            Stage::Seccomp,
                            error.raw_os_error().unwrap_or(libc::EIO),
                        );
                    }
                }
            }
            if let (Some(fd), Some(history)) = (ingress_parent.take(), plan.ingress.clone()) {
                _ingress_guard = Some(crate::network_bridge::ingress::start(
                    fd, child.pid, history,
                )?);
            }
            execution_deadline = timeout
                .map(|duration| {
                    Instant::now().checked_add(duration).ok_or_else(|| {
                        LaunchError::InvalidPlan("execution timeout overflows clock".into())
                    })
                })
                .transpose()?;
            if let Err(error) = send_go(go_parent.as_raw_fd()) {
                if let ErrorRead::Failure(stage, errno) =
                    read_error(error_read.as_raw_fd(), &mut error_buffer, &mut error_used)?
                {
                    return finish_setup(&mut child, plan, used_clone3, stage, errno);
                }
                return finish_setup(
                    &mut child,
                    plan,
                    used_clone3,
                    Stage::Go,
                    error.raw_os_error().unwrap_or(libc::EIO),
                );
            }
            go_sent = true;
        }
        let deadline = execution_deadline.map_or(setup_deadline, |end| end.min(setup_deadline));
        if Instant::now() >= deadline {
            child.kill_and_wait()?;
            return Ok(outcome(&child, plan, used_clone3, LaunchReason::TimedOut));
        }
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .min(WAIT_SLICE);
        let mut watched = vec![
            libc::pollfd {
                fd: error_read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if ready { -1 } else { ready_read.as_raw_fd() },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        if !proxy_received {
            watched.push(libc::pollfd {
                fd: proxy_parent.as_ref().map(AsRawFd::as_raw_fd).unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let count = unsafe {
            libc::poll(
                watched.as_mut_ptr(),
                watched.len() as libc::nfds_t,
                remaining.as_millis().max(1) as i32,
            )
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(LaunchError::Io(error));
            }
        }
        if watched.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
            return finish_setup(&mut child, plan, used_clone3, Stage::Protocol, libc::EBADF);
        }
        if !proxy_received
            && watched.last().is_some_and(|fd| {
                fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
            })
            && !watched
                .last()
                .is_some_and(|fd| fd.revents & libc::POLLIN != 0)
        {
            return finish_setup(&mut child, plan, used_clone3, Stage::Namespace, libc::EPIPE);
        }
    }
    // CLOEXEC EOF is accepted only after the Ready/Go handshake and a complete
    // empty failure stream. Program exit status remains independently observed.
    control.mark_started(child.payload.unwrap_or(child.pid) as u32);
    if plan.enforcement_ready && (plan.terminal.is_none() || plan.separate_groups) {
        child.fast_cgroup = plan.managed_cgroup.as_ref();
    }
    let mut readiness = super::capture::Readiness::new(
        output
            .parent_fds()
            .chain(child.pidfd.iter().map(AsRawFd::as_raw_fd)),
    );
    loop {
        if listener.as_mut().is_some_and(|audit| !audit.healthy()) {
            child.kill_and_wait()?;
            return Ok(outcome(&child, plan, used_clone3, LaunchReason::Killed));
        }
        output.pump()?;
        for signal in control.take_signals() {
            let foreground = plan
                .terminal
                .as_ref()
                .map(|lease| lease.terminal.foreground_group())
                .transpose()?
                .flatten();
            child
                .tree
                .as_mut()
                .ok_or_else(|| io::Error::other("missing process-tree identity"))?
                .signal(signal, foreground)?;
        }
        if let Some(reason) = control.stop_reason() {
            child.kill_and_wait()?;
            return Ok(outcome(&child, plan, used_clone3, stop_reason(reason)));
        }
        if output.exceeded {
            child.kill_and_wait()?;
            return Ok(outcome(
                &child,
                plan,
                used_clone3,
                LaunchReason::OutputLimit,
            ));
        }
        if let Some(status) = child.try_wait()? {
            let reason = if libc::WIFEXITED(status) {
                LaunchReason::Exited {
                    code: libc::WEXITSTATUS(status),
                }
            } else if libc::WIFSIGNALED(status) {
                LaunchReason::Signaled {
                    signal: libc::WTERMSIG(status),
                }
            } else {
                return Err(LaunchError::Io(io::Error::other(
                    "unexpected waitpid status",
                )));
            };
            child.kill_and_wait()?;
            return Ok(outcome(&child, plan, used_clone3, reason));
        }
        if interrupted(stopping, cancelled) {
            child.kill_and_wait()?;
            return Err(LaunchError::WorkerStopped);
        }
        if execution_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            child.kill_and_wait()?;
            return Ok(outcome(&child, plan, used_clone3, LaunchReason::TimedOut));
        }
        readiness.wait(
            execution_deadline.map(|deadline| deadline.saturating_duration_since(Instant::now())),
        )?;
    }
}

fn interrupted(stopping: &AtomicBool, cancelled: &AtomicBool) -> bool {
    stopping.load(Ordering::Acquire) || cancelled.load(Ordering::Acquire)
}

fn stop_reason(reason: LaunchStopReason) -> LaunchReason {
    match reason {
        LaunchStopReason::Killed => LaunchReason::Killed,
        LaunchStopReason::Revoked => LaunchReason::Revoked,
    }
}

fn effective_timeout(plan: &LaunchPlan, control: &LaunchControl) -> Option<Duration> {
    let timeout = control.timeout(plan.snapshot.limits());
    match plan.resource_budget.and_then(|budget| budget.wall_time()) {
        Some(policy) => Some(timeout.map_or(policy, |timeout| timeout.min(policy))),
        None => timeout,
    }
}

fn check_reaping_contract() -> Result<(), LaunchError> {
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: this is a read-only disposition query into valid output storage.
    if unsafe { libc::sigaction(libc::SIGCHLD, ptr::null(), action.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful sigaction initialized action.
    let action = unsafe { action.assume_init() };
    if action.sa_sigaction == libc::SIG_IGN || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(LaunchError::Unsupported(
            "launcher requires exclusive waitpid ownership; SIGCHLD auto-reaping is enabled",
        ));
    }
    Ok(())
}

fn check_cgroup_stdio() -> Result<(), LaunchError> {
    for fd in 0..3 {
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(fd, filesystem.as_mut_ptr()) } < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EBADF) {
                continue;
            }
            return Err(error.into());
        }
        if matches!(
            unsafe { filesystem.assume_init() }.f_type,
            0x6367_7270 | 0x27e0eb
        ) {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 {
                return Err(io::Error::last_os_error().into());
            }
            if flags & libc::O_ACCMODE != libc::O_RDONLY {
                return Err(LaunchError::Unsupported(
                    "writable cgroup control descriptors cannot be inherited as stdio",
                ));
            }
        }
    }
    Ok(())
}

fn check_unix_stdio(captured: bool) -> Result<(), LaunchError> {
    if captured {
        return Ok(());
    }
    for fd in 0..3 {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EBADF) {
                continue;
            }
            return Err(error.into());
        }
        if unsafe { stat.assume_init() }.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            continue;
        }
        let mut domain: libc::c_int = 0;
        let mut size = std::mem::size_of_val(&domain) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_DOMAIN,
                (&mut domain as *mut libc::c_int).cast(),
                &mut size,
            )
        } < 0
        {
            return Err(io::Error::last_os_error().into());
        }
        if size as usize != std::mem::size_of_val(&domain) || domain == libc::AF_UNIX {
            return Err(LaunchError::Unsupported(
                "unix deny cannot inherit Unix socket stdio; use captured execution",
            ));
        }
    }
    Ok(())
}

fn finish_setup(
    child: &mut ChildGuard,
    plan: &LaunchPlan,
    used_clone3: bool,
    stage: Stage,
    errno: i32,
) -> Result<LaunchOutcome, LaunchError> {
    child.kill_and_wait()?;
    Ok(outcome(
        child,
        plan,
        used_clone3,
        LaunchReason::SetupFailed { stage, errno },
    ))
}

fn outcome(
    child: &ChildGuard,
    plan: &LaunchPlan,
    used_clone3: bool,
    reason: LaunchReason,
) -> LaunchOutcome {
    let exit_code = reason.exit_code();
    LaunchOutcome {
        pid: child.payload.unwrap_or(child.pid) as u32,
        generation: plan.snapshot.generation(),
        reason,
        exit_code,
        used_clone3,
        cgroup_stats: None,
        stdout: Vec::new(),
        stderr: Vec::new(),
        elapsed: Duration::ZERO,
        queue_duration: Duration::ZERO,
    }
}

fn unspawned_outcome(plan: &LaunchPlan, reason: LaunchReason) -> LaunchOutcome {
    LaunchOutcome::unspawned(plan.generation(), reason)
}

#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

fn spawn_child<'a>(
    plan: &'a LaunchPlan,
    view: &ChildView<'_>,
    fds: ChildFds<'_>,
    #[cfg(test)] heap_violation: bool,
) -> Result<(ChildGuard<'a>, bool), LaunchError> {
    let parent_pid = unsafe { libc::getpid() };
    let parent_tid = unsafe { libc::syscall(libc::SYS_gettid) as libc::pid_t };
    #[cfg(test)]
    tests::guard_child_heap();
    let mut pidfd = -1;
    let group_kill = plan
        .managed_cgroup
        .as_ref()
        .map(|lease| lease.duplicate_kill_fd())
        .transpose()?;
    if let Some(cgroup) = &plan.cgroup {
        let args = CloneArgs {
            flags: 0x200000000 | 0x00001000,
            pidfd: (&mut pidfd as *mut i32) as u64,
            exit_signal: libc::SIGCHLD as u64,
            cgroup: cgroup.directory.as_raw_fd() as u64,
            ..CloneArgs::default()
        };
        let pid = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                &args as *const CloneArgs,
                std::mem::size_of::<CloneArgs>(),
            )
        };
        if pid == 0 {
            #[cfg(test)]
            if heap_violation {
                tests::force_heap_violation();
            }
            unsafe { child::run(view, fds, parent_pid, parent_tid) }
        }
        if pid > 0 {
            // Install the guard immediately, before any operation can unwind.
            let mut guard = ChildGuard {
                pid: pid as libc::pid_t,
                pidfd: if pidfd >= 0 {
                    Some(unsafe { OwnedFd::from_raw_fd(pidfd) })
                } else {
                    None
                },
                status: None,
                supervisor: None,
                payload: None,
                group_kill,
                fast_cgroup: None,
                reaped: false,
                tree: None,
                filesystem: plan.filesystem.as_ref(),
            };
            if let Some(filesystem) = guard.filesystem {
                filesystem.mark_active();
            }
            guard.tree = Some(ProcessTree::capture(guard.pid, plan.private_session())?);
            return Ok((guard, true));
        }
    }
    // Raw clone with fork-equivalent flags bypasses pthread_atfork handlers,
    // which could execute arbitrary allocating or locking code in the child.
    // x86_64 and AArch64 order the TLS/child-tid arguments differently; all
    // optional arguments are zero and no TLS/TID flags are used here.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone,
            libc::SIGCHLD as libc::c_ulong,
            0_usize,
            0_usize,
            0_usize,
            0_usize,
        ) as libc::pid_t
    };
    if pid == 0 {
        #[cfg(test)]
        if heap_violation {
            tests::force_heap_violation();
        }
        unsafe { child::run(view, fds, parent_pid, parent_tid) }
    }
    if pid < 0 {
        return Err(LaunchError::Io(io::Error::last_os_error()));
    }
    let mut guard = ChildGuard {
        pid,
        pidfd: None,
        status: None,
        supervisor: None,
        payload: None,
        group_kill,
        fast_cgroup: None,
        reaped: false,
        tree: None,
        filesystem: plan.filesystem.as_ref(),
    };
    if let Some(filesystem) = guard.filesystem {
        filesystem.mark_active();
    }
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd >= 0 {
        guard.pidfd = Some(unsafe { OwnedFd::from_raw_fd(fd as i32) });
    }
    guard.tree = Some(ProcessTree::capture(pid, plan.private_session())?);
    Ok((guard, false))
}

struct ChildGuard<'a> {
    pid: libc::pid_t,
    pidfd: Option<OwnedFd>,
    status: Option<i32>,
    supervisor: Option<UnixStream>,
    payload: Option<i32>,
    group_kill: Option<OwnedFd>,
    fast_cgroup: Option<&'a super::cgroup::CgroupLease>,
    reaped: bool,
    tree: Option<ProcessTree>,
    filesystem: Option<&'a crate::filesystem::PreparedFilesystem>,
}
impl ChildGuard<'_> {
    fn pin_proc_directory(&self) -> io::Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;

        let tree = self
            .tree
            .as_ref()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESRCH))?;
        // The child is blocked on the trusted mapping handshake. Retain a
        // proc-directory FD over the identity recheck; all map operations then
        // address that process, even if it dies before the writes finish.
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(format!("/proc/{}", self.pid))?;
        tree.verify_direct_child()?;
        Ok(directory)
    }

    fn try_wait(&mut self) -> Result<Option<i32>, LaunchError> {
        if self.status.is_some() {
            return Ok(self.status);
        }
        let mut options = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        if self.payload.is_some() {
            options |= libc::WSTOPPED;
        }
        loop {
            let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
            let result =
                unsafe { libc::waitid(libc::P_PID, self.pid as libc::id_t, &mut info, options) };
            if result == 0 {
                if unsafe { info.si_pid() } == 0 {
                    return Ok(None);
                }
                // A stopped subreaper cannot report even a completed payload.
                // Resume only our private supervisor, never a stopped user job.
                if info.si_code == libc::CLD_STOPPED {
                    self.tree
                        .as_ref()
                        .ok_or_else(|| io::Error::other("missing supervisor identity"))?
                        .resume_supervisor()?;
                    return Ok(None);
                }
                self.status = Some(reaper::wait_status(&info)?);
                return Ok(self.status);
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // Another reaper has violated the ownership contract. Never signal
            // a pid that may now have been recycled after ECHILD.
            if error.raw_os_error() == Some(libc::ECHILD) {
                self.status = Some(0);
                self.reaped = true;
            }
            return Err(LaunchError::Io(error));
        }
    }

    fn finish_supervisor(&mut self, mut socket: UnixStream) -> io::Result<()> {
        // EOF on the control socket also cancels if the launcher disappears.
        let _ = socket.shutdown(std::net::Shutdown::Write);
        let deadline = Instant::now() + reaper::CLEANUP_TIMEOUT;
        while self.try_wait().map_err(io::Error::other)?.is_none() {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "task supervisor did not exit",
                ));
            }
            thread::sleep(Duration::from_millis(1));
        }
        let mut done = [0; 4];
        socket.set_nonblocking(true)?;
        if socket.read(&mut done)? != done.len() {
            return Err(io::Error::other("task supervisor did not confirm cleanup"));
        }
        let error = i32::from_ne_bytes(done);
        if error != 0 {
            return Err(io::Error::other(format!(
                "task supervisor cleanup failed: {}",
                io::Error::from_raw_os_error(error)
            )));
        }
        Ok(())
    }

    fn kill_and_wait(&mut self) -> Result<(), LaunchError> {
        if let Some(cgroup) = self.fast_cgroup {
            cgroup.kill_and_wait()?;
            self.tree
                .as_ref()
                .ok_or_else(|| io::Error::other("missing process tree"))?
                .reap_cgroup(cgroup, &mut self.status, &mut self.reaped)?;
            self.fast_cgroup = None;
            if let Some(filesystem) = self.filesystem {
                filesystem.mark_quiescent();
            }
            return Ok(());
        }
        if self.reaped {
            return Ok(());
        }
        // A leader may already have exited while descendants remain. Kill the
        // private group first, but still signal/reap the leader: attach failure
        // can leave that child outside the otherwise empty group.
        let group_error = self
            .group_kill
            .as_ref()
            .and_then(|fd| write_cgroup_control(fd.as_raw_fd(), b"1\n").err());
        // Keep the unreaped leader as the process-group identity anchor until
        // subreaper adoption and exact-pid descendant reclamation are complete.
        let tree_error = match self.supervisor.take() {
            Some(socket) => self.finish_supervisor(socket).err().inspect(|_| {
                // Best effort within the anchored session. Never claim successful
                // cleanup of detached descendants when the supervisor was lost.
                if let Some(tree) = &mut self.tree {
                    let _ = tree.cleanup();
                }
            }),
            None => self.tree.as_mut().and_then(|tree| tree.cleanup().err()),
        };
        let cleanup_error = group_error.or(tree_error);
        let mut fallback = self.pidfd.is_none();
        if let Some(pidfd) = &self.pidfd {
            loop {
                let sent = unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        pidfd.as_raw_fd(),
                        libc::SIGKILL,
                        ptr::null::<libc::siginfo_t>(),
                        0,
                    )
                };
                if sent == 0 {
                    break;
                }
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                match error.raw_os_error() {
                    // The stable pidfd identifies a dead process. Never send
                    // a fallback signal to its possibly recycled numeric pid.
                    Some(libc::ESRCH) => break,
                    // An outer seccomp filter may deny pidfd_send_signal
                    // while permitting kill. The exclusive-reaping contract
                    // keeps a still-owned child pid from being recycled.
                    Some(libc::ENOSYS | libc::EINVAL | libc::EPERM) => {
                        fallback = true;
                        break;
                    }
                    _ => return Err(LaunchError::Io(error)),
                }
            }
        }
        if fallback {
            loop {
                if unsafe { libc::kill(self.pid, libc::SIGKILL) } == 0 {
                    break;
                }
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if error.raw_os_error() == Some(libc::ESRCH) {
                    break;
                }
                return Err(LaunchError::Io(error));
            }
        }
        let mut status = 0;
        loop {
            let result = unsafe { libc::waitpid(self.pid, &mut status, 0) };
            if result == self.pid {
                self.status = Some(status);
                self.reaped = true;
                if cleanup_error.is_none() {
                    if let Some(filesystem) = self.filesystem {
                        filesystem.mark_quiescent();
                    }
                }
                return cleanup_error.map_or(Ok(()), |error| Err(error.into()));
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.raw_os_error() == Some(libc::ECHILD) {
                self.status = Some(0);
                self.reaped = true;
            }
            return Err(LaunchError::Io(error));
        }
    }
}
impl Drop for ChildGuard<'_> {
    fn drop(&mut self) {
        let _ = self.kill_and_wait();
    }
}

// The kernel's rt signal-set size is eight bytes on the supported Linux
// targets, unlike libc's larger sigset_t. Using the raw syscall also blocks
// libc-reserved signals, closing the inherited-handler window after fork.
struct SignalMask {
    original: u64,
    active: bool,
}
impl SignalMask {
    fn block_all() -> io::Result<Self> {
        let mask = u64::MAX;
        let mut original = 0_u64;
        if unsafe {
            libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_BLOCK,
                &mask as *const u64,
                &mut original as *mut u64,
                8_usize,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            original,
            active: true,
        })
    }
    fn restore(&mut self) -> io::Result<()> {
        if self.active {
            if unsafe {
                libc::syscall(
                    libc::SYS_rt_sigprocmask,
                    libc::SIG_SETMASK,
                    &self.original as *const u64,
                    ptr::null_mut::<u64>(),
                    8_usize,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            self.active = false;
        }
        Ok(())
    }
}
impl Drop for SignalMask {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

pub(super) fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((super::internal_fd(read)?, super::internal_fd(write)?))
}

fn socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    socketpair_type(libc::SOCK_STREAM)
}
pub(super) fn socketpair_type(kind: i32) -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            kind | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let (parent, child) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((super::internal_fd(parent)?, super::internal_fd(child)?))
}

fn attach_cgroup(fd: RawFd, pid: libc::pid_t) -> io::Result<()> {
    let record = format!("{pid}\n");
    write_cgroup_control(fd, record.as_bytes())
}

fn write_cgroup_control(fd: RawFd, record: &[u8]) -> io::Result<()> {
    loop {
        let count = unsafe { libc::write(fd, record.as_ptr().cast(), record.len()) };
        if count == record.len() as isize {
            return Ok(());
        }
        if count >= 0 {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn send_go(fd: RawFd) -> io::Result<()> {
    send_gate(fd, b'G')
}

fn send_gate(fd: RawFd, byte: u8) -> io::Result<()> {
    loop {
        let count = unsafe { libc::send(fd, (&byte as *const u8).cast(), 1, libc::MSG_NOSIGNAL) };
        if count == 1 {
            return Ok(());
        }
        if count >= 0 {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

enum ErrorRead {
    Pending,
    Eof,
    Failure(Stage, i32),
}

fn read_error(fd: RawFd, bytes: &mut [u8; 8], used: &mut usize) -> io::Result<ErrorRead> {
    loop {
        if *used == bytes.len() {
            let stage = u32::from_ne_bytes(bytes[..4].try_into().expect("four stage bytes"));
            let errno = i32::from_ne_bytes(bytes[4..].try_into().expect("four errno bytes"));
            return Ok(match Stage::from_wire(stage) {
                Some(stage) if errno > 0 => ErrorRead::Failure(stage, errno),
                _ => ErrorRead::Failure(Stage::Protocol, libc::EPROTO),
            });
        }
        let count = unsafe {
            libc::read(
                fd,
                bytes.as_mut_ptr().add(*used).cast(),
                bytes.len() - *used,
            )
        };
        if count > 0 {
            *used += count as usize;
            continue;
        }
        if count == 0 {
            return Ok(if *used == 0 {
                ErrorRead::Eof
            } else {
                ErrorRead::Failure(Stage::Protocol, libc::EPROTO)
            });
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(ErrorRead::Pending);
        }
        return Err(error);
    }
}

enum ReadyRead {
    Pending,
    Ready,
    MapRequested,
    Invalid(i32),
}
fn read_ready(fd: RawFd) -> io::Result<ReadyRead> {
    let mut bytes = [0_u8; 2];
    loop {
        let count = unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), bytes.len()) };
        if count == 1 {
            return Ok(match bytes[0] {
                b'R' => ReadyRead::Ready,
                b'U' => ReadyRead::MapRequested,
                _ => ReadyRead::Invalid(libc::EPROTO),
            });
        }
        if count == 0 {
            return Ok(ReadyRead::Invalid(libc::EPIPE));
        }
        if count > 0 {
            return Ok(ReadyRead::Invalid(libc::EPROTO));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(ReadyRead::Pending);
        }
        return Err(error);
    }
}

#[cfg(test)]
mod tests {
    mod fd_cleanup {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/fd_cleanup.rs"
        ));
    }
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/support/time.rs"
    ));
    use super::*;
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        cell::Cell,
        ffi::CString,
        sync::atomic::{AtomicI32, AtomicU64, AtomicUsize},
    };

    static INITIAL_PDEATH_SIGNAL: AtomicI32 = AtomicI32::new(-1);
    static INITIAL_SIGNAL_MASK: AtomicU64 = AtomicU64::new(0);
    static INITIAL_USR1_HANDLER: AtomicUsize = AtomicUsize::new(usize::MAX);
    static INITIAL_KEEP_FD: AtomicI32 = AtomicI32::new(-2);
    static INITIAL_LEAK_FD: AtomicI32 = AtomicI32::new(-2);
    extern "C" fn capture_main_thread_pdeathsig() {
        if !unsafe { libc::getenv(c"HYPERSHELL_INTERNAL_CLOSED_STDIO_INIT".as_ptr()) }.is_null() {
            for fd in 0..3 {
                if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0
                    || unsafe { *libc::__errno_location() } != libc::EBADF
                {
                    unsafe { libc::_exit(125) }
                }
            }
            // libtest would write to stdout after the assertion; exit before
            // it starts so no library can reopen a closed standard descriptor.
            unsafe { libc::_exit(0) }
        }
        let mut signal = -1;
        if unsafe { libc::prctl(libc::PR_GET_PDEATHSIG, &mut signal) } != 0 {
            signal = -1;
        }
        INITIAL_PDEATH_SIGNAL.store(signal, Ordering::Relaxed);
        let mut mask = 0_u64;
        if unsafe {
            libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_SETMASK,
                ptr::null::<u64>(),
                &mut mask as *mut u64,
                8_usize,
            )
        } == 0
        {
            INITIAL_SIGNAL_MASK.store(mask, Ordering::Relaxed);
        }
        let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
        if unsafe { libc::sigaction(libc::SIGUSR1, ptr::null(), action.as_mut_ptr()) } == 0 {
            INITIAL_USR1_HANDLER.store(
                unsafe { action.assume_init() }.sa_sigaction,
                Ordering::Relaxed,
            );
        }
        INITIAL_KEEP_FD.store(
            initial_fd_state(c"HYPERSHELL_INTERNAL_KEEP_FD".as_ptr()),
            Ordering::Relaxed,
        );
        INITIAL_LEAK_FD.store(
            initial_fd_state(c"HYPERSHELL_INTERNAL_LEAK_FD".as_ptr()),
            Ordering::Relaxed,
        );
    }
    fn initial_fd_state(name: *const libc::c_char) -> i32 {
        let text = unsafe { libc::getenv(name) };
        if text.is_null() {
            return -2;
        }
        let fd = unsafe { libc::strtol(text, ptr::null_mut(), 10) as RawFd };
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            -unsafe { *libc::__errno_location() }
        } else {
            flags
        }
    }
    // libtest runs a test on a fresh thread, whose PDEATHSIG is correctly 0.
    // Capture the exec thread's value before libtest starts any worker threads.
    #[used]
    #[link_section = ".init_array"]
    static CAPTURE_MAIN_PDEATHSIG: extern "C" fn() = capture_main_thread_pdeathsig;

    thread_local! { static FORK_PARENT_PID: Cell<libc::pid_t> = const { Cell::new(0) }; }

    pub(super) fn guard_child_heap() {
        FORK_PARENT_PID.with(|pid| pid.set(unsafe { libc::getpid() }));
    }

    pub(super) fn force_heap_violation() {
        std::hint::black_box(Box::new(42_u64));
    }

    fn forbid_child_allocation() {
        let forbidden = FORK_PARENT_PID
            .try_with(|pid| pid.get() != 0 && pid.get() != unsafe { libc::getpid() })
            .unwrap_or(false);
        if forbidden {
            unsafe { libc::_exit(124) }
        }
    }

    struct ChildHeapGuard;
    #[global_allocator]
    static ALLOCATOR: ChildHeapGuard = ChildHeapGuard;
    unsafe impl GlobalAlloc for ChildHeapGuard {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            forbid_child_allocation();
            unsafe { System.alloc(layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            forbid_child_allocation();
            unsafe { System.alloc_zeroed(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            forbid_child_allocation();
            unsafe { System.dealloc(ptr, layout) }
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            forbid_child_allocation();
            unsafe { System.realloc(ptr, layout, size) }
        }
    }

    #[test]
    fn terminal_setup_uses_zero_heap_child_and_merged_bounded_capture() {
        let launcher = Launcher::new().unwrap();
        let terminal = super::super::TerminalIo::new(24, 80).unwrap();
        let mut plan = super::super::plan::test_plan(
            "/bin/sh",
            &[
                "sh",
                "-c",
                "test -t 0 && test -t 1 && test -t 2 && printf out && printf err >&2",
            ],
        );
        plan.terminal = Some(terminal.claim().unwrap());
        let result = launcher
            .execute_controlled(plan, Arc::new(LaunchControl::default()))
            .unwrap();
        assert_eq!(result.reason, LaunchReason::Exited { code: 0 });
        assert_eq!(result.stdout, b"outerr");
        assert!(result.stderr.is_empty());
        assert_eq!(terminal.read_output(128), b"outerr");
        assert!(terminal.is_finished());
        launcher.shutdown().unwrap();
    }

    #[test]
    fn real_exec_uses_zero_heap_child_and_reuses_launcher() {
        let launcher = Launcher::new().unwrap();
        for _ in 0..4 {
            let result = launcher
                .execute(super::super::plan::test_plan("/bin/true", &["/bin/true"]))
                .unwrap();
            assert_eq!(result.reason, LaunchReason::Exited { code: 0 });
            assert_eq!(result.exit_code, 0);
            assert!(result.generation >= 1);
        }
        launcher.shutdown().unwrap();
    }

    fn real_confined_plan(
        executable: &str,
        argv: &[&str],
        writable: &std::path::Path,
        inherit_pid: bool,
        interactive: bool,
    ) -> Option<LaunchPlan> {
        use crate::policy::{CompileContext, PolicyCompiler};
        let probe = crate::capabilities::probe().unwrap();
        if !probe.namespace_ok
            || !probe.nnp_ok
            || !probe.seccomp_ok
            || !probe.cgroup_writable
            || unsafe { libc::geteuid() } == 0
        {
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
                "required ordinary-user kernel and cgroup support unavailable: {probe:?}"
            );
            eprintln!("SKIP reason=ordinary-user kernel or cgroup support unavailable: {probe:?}");
            return None;
        }
        let readonly: Vec<_> = ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"]
            .into_iter()
            .filter(|path| std::fs::symlink_metadata(path).is_ok())
            .collect();
        let writable_path = writable.to_str().unwrap();
        let mut source =
            super::super::plan::test_policy_source(&readonly, &[writable_path], writable_path);
        if inherit_pid {
            source = source.replace("process_view = \"private\"", "process_view = \"inherit\"");
        }
        let snapshot = PolicyCompiler::new(None)
            .compile_source(
                "confined-unit",
                &source,
                &CompileContext {
                    workspace: "/".into(),
                    job_scratch: writable.into(),
                    agent_root: "/tmp".into(),
                    uid: unsafe { libc::getuid() },
                },
                None,
            )
            .unwrap();
        let mut spec = super::super::LaunchSpec::new(if argv.is_empty() {
            vec![executable]
        } else {
            argv.to_vec()
        });
        spec.cwd = Some(writable.to_owned());
        Some(
            LaunchPlan::prepare(Arc::new(snapshot), spec)
                .unwrap()
                .compile_for_stdio(&probe, interactive)
                .unwrap(),
        )
    }

    #[test]
    fn real_confined_exec_uses_the_zero_heap_child_path() {
        let dir = std::env::temp_dir().join(format!("hypershell-confined-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let Some(plan) = real_confined_plan("/bin/true", &[], &dir, false, false) else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let result = Launcher::new().unwrap().execute(plan).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(result.reason, LaunchReason::Exited { code: 0 });
        assert_reaped(result.pid as libc::pid_t);
    }

    #[test]
    fn real_confined_inherited_pid_closes_fds_when_close_range_is_unavailable() {
        fd_cleanup::in_isolated_process(
            "enforcement::launcher::tests::real_confined_inherited_pid_closes_fds_when_close_range_is_unavailable",
            |workspace, fd| {
                let payload = fd_cleanup::verify_descriptors(fd, false);
                let argv = ["/usr/bin/python3", "-I", "-S", "-c", &payload];
                let Some(mut plan) = real_confined_plan(argv[0], &argv, workspace, true, false) else {
                    return;
                };
                assert!(!plan.test_unconfined);
                plan.close_range_errno = Some(libc::ENOSYS);
                let result = Launcher::new()
                    .unwrap()
                    .execute_controlled(plan, Arc::new(LaunchControl::new(None, None)))
                    .unwrap();
                assert_eq!(result.reason, LaunchReason::Exited { code: 0 }, "{result:?}");
                assert_eq!(result.stdout, b"FD_CLEANUP_OK\n");
                assert_reaped(result.pid as libc::pid_t);
            },
        );
    }

    #[test]
    fn interactive_control_runs_the_payload_on_a_controlling_pty() {
        // The payload owns the PTY slave as its controlling terminal: it
        // setsid itself (ProcessGroup stage), claims the ctty (Stdio stage),
        // and reads /dev/tty — no background-group SIGTTOU stop, which is
        // what silenced TUI payloads behind raw descriptor passthrough.
        let dir = std::env::temp_dir().join(format!(
            "hypershell-interactive-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("ctty-record");
        let code = "import os, sys\n".to_owned()
            + r#"has_ctty = os.open("/dev/tty", os.O_RDWR) >= 0"#
            + "\n"
            + r#"open(sys.argv[1], "w").write("ctty=%s" % has_ctty)"#;
        let record_path = record.to_str().unwrap().to_owned();
        let argv: Vec<String> = vec![
            "/usr/bin/python3".into(),
            "-I".into(),
            "-S".into(),
            "-c".into(),
            code,
            record_path,
        ];
        let argv_ref: Vec<&str> = argv.iter().map(String::as_str).collect();
        let Some(plan) = real_confined_plan("/usr/bin/python3", &argv_ref, &dir, false, true)
        else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let result = Launcher::new().unwrap().execute(plan).unwrap();
        assert_eq!(result.reason, LaunchReason::Exited { code: 0 });
        let recorded = std::fs::read_to_string(&record).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(recorded, "ctty=True");
        assert_reaped(result.pid as libc::pid_t);
    }

    #[test]
    fn actual_landlock_and_seccomp_install_failures_never_exec_payload() {
        let root =
            std::env::temp_dir().join(format!("hypershell-install-fail-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let marker = root.join("payload-executed");
        let command = format!("touch {}", marker.display());
        for stage in [Stage::Namespace, Stage::Landlock, Stage::Seccomp] {
            let Some(mut plan) =
                real_confined_plan("/bin/sh", &["/bin/sh", "-c", &command], &root, false, false)
            else {
                return;
            };
            if stage == Stage::Namespace {
                plan.namespace = None;
            } else if stage == Stage::Landlock {
                plan.landlock_fd = Some(std::fs::File::open("/dev/null").unwrap().into());
            } else {
                plan.seccomp = vec![libc::sock_filter {
                    code: 0xff,
                    jt: 0,
                    jf: 0,
                    k: 0,
                }];
            }
            let result = Launcher::new().unwrap().execute(plan).unwrap();
            // Landlock path rules are added to the mount scaffold during
            // namespace installation (devices.install -> landlock_add_rule),
            // so an invalid ruleset fd surfaces as a Namespace-stage failure;
            // the Landlock stage itself only applies restrict_self.
            assert!(
                matches!(result.reason, LaunchReason::SetupFailed { stage: observed, errno }
                    if errno > 0 && (observed == stage
                        || (stage == Stage::Landlock && observed == Stage::Namespace))),
                "expected setup failure at {stage:?}, got {:?}",
                result.reason,
            );
            assert_eq!(result.exit_code, 125);
            assert!(!marker.exists(), "failed {stage:?} must not reach exec");
            assert_reaped(result.pid as libc::pid_t);
        }
    }

    #[test]
    fn absent_exec_returns_127_with_binary_failure_packet() {
        let launcher = Launcher::new().unwrap();
        let result = launcher
            .execute(super::super::plan::test_plan(
                "/hypershell-definitely-missing-executable",
                &[],
            ))
            .unwrap();
        assert_eq!(result.exit_code, 127);
        assert_eq!(
            result.reason,
            LaunchReason::SetupFailed {
                stage: Stage::Exec,
                errno: libc::ENOENT
            }
        );
    }

    #[test]
    fn every_setup_stage_reports_125_and_worker_stays_live() {
        let launcher = Launcher::new().unwrap();
        for stage in [
            Stage::ParentDeathSignal,
            Stage::ParentCheck,
            Stage::ProcessGroup,
            Stage::Signals,
            Stage::Stdio,
            Stage::Credentials,
            Stage::Namespace,
            Stage::Capabilities,
            Stage::Chdir,
            Stage::NoNewPrivs,
            Stage::Landlock,
            Stage::ResourceLimits,
            Stage::Seccomp,
            Stage::Ready,
            Stage::Go,
            Stage::CloseFds,
            Stage::Exec,
            Stage::CgroupAttach,
            Stage::Protocol,
        ] {
            let mut plan = super::super::plan::test_plan("/bin/true", &[]);
            plan.inject_failure = Some(stage);
            let result = launcher.execute(plan).unwrap();
            assert_eq!(result.exit_code, 125, "stage {stage:?}");
            assert_eq!(
                result.reason,
                LaunchReason::SetupFailed {
                    stage,
                    errno: libc::EIO
                },
                "stage {stage:?}"
            );
        }
        assert_eq!(
            launcher
                .execute(super::super::plan::test_plan("/bin/true", &[]))
                .unwrap()
                .exit_code,
            0
        );
    }

    #[test]
    fn setup_timeout_kills_and_reaps_before_return() {
        let launcher = Launcher::new().unwrap();
        let mut plan = super::super::plan::test_plan("/bin/true", &[]);
        plan.setup_timeout = Duration::ZERO;
        let result = launcher.execute(plan).unwrap();
        assert_eq!(result.reason, LaunchReason::TimedOut);
        assert_reaped(result.pid as libc::pid_t);
    }

    fn queue_sleep(
        launcher: &Launcher,
    ) -> (
        mpsc::Receiver<Result<LaunchOutcome, LaunchError>>,
        Arc<AtomicBool>,
        libc::pid_t,
    ) {
        let (response, receiver) = mpsc::sync_channel(1);
        let (observer, spawned) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let plan = super::super::plan::test_plan("/bin/sleep", &["/bin/sleep", "30"]);
        launcher
            .sender
            .as_ref()
            .unwrap()
            .send(Command {
                plan,
                response,
                cancelled: Arc::clone(&cancelled),
                control: Arc::new(LaunchControl::inherited()),
                enqueued: Instant::now(),
                observer: Some(observer),
                heap_violation: false,
            })
            .unwrap();
        (
            receiver,
            cancelled,
            spawned.recv_timeout(test_timeout(3)).unwrap(),
        )
    }

    fn assert_reaped(pid: libc::pid_t) {
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    fn cancelled_response_is_killed_and_reaped_before_next_job() {
        let launcher = Launcher::new().unwrap();
        let (receiver, cancelled, pid) = queue_sleep(&launcher);
        drop(receiver);
        cancelled.store(true, Ordering::Release);
        let start = Instant::now();
        assert_eq!(
            launcher
                .execute(super::super::plan::test_plan("/bin/true", &[]))
                .unwrap()
                .exit_code,
            0
        );
        assert!(start.elapsed() < test_timeout(2));
        assert_reaped(pid);
    }

    #[test]
    fn shutdown_waits_for_worker_to_kill_and_reap_active_job() {
        let launcher = Launcher::new().unwrap();
        let (_receiver, _cancelled, pid) = queue_sleep(&launcher);
        let start = Instant::now();
        launcher.shutdown().unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_reaped(pid);
    }

    #[test]
    fn failure_protocol_rejects_short_or_invalid_packets() {
        for bytes in [
            vec![1, 2, 3],
            [999_u32.to_ne_bytes(), libc::EIO.to_ne_bytes()].concat(),
        ] {
            let (read, write) = pipe().unwrap();
            nonblocking(read.as_raw_fd()).unwrap();
            assert_eq!(
                unsafe { libc::write(write.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) },
                bytes.len() as isize
            );
            drop(write);
            let mut packet = [0; 8];
            let mut used = 0;
            assert!(matches!(
                read_error(read.as_raw_fd(), &mut packet, &mut used).unwrap(),
                ErrorRead::Failure(Stage::Protocol, libc::EPROTO)
            ));
        }
    }

    #[test]
    fn zero_heap_sentinel_detects_allocation_and_early_eof_is_failure() {
        let launcher = Launcher::new().unwrap();
        let (response, receiver) = mpsc::sync_channel(1);
        launcher
            .sender
            .as_ref()
            .unwrap()
            .send(Command {
                plan: super::super::plan::test_plan("/bin/true", &[]),
                response,
                cancelled: Arc::new(AtomicBool::new(false)),
                control: Arc::new(LaunchControl::inherited()),
                enqueued: Instant::now(),
                observer: None,
                heap_violation: true,
            })
            .unwrap();
        let result = receiver
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
        assert_eq!(
            result.reason,
            LaunchReason::SetupFailed {
                stage: Stage::Protocol,
                errno: libc::EPIPE
            }
        );
        assert_eq!(result.exit_code, 125);
        assert_reaped(result.pid as libc::pid_t);
    }

    #[test]
    fn closed_go_peer_returns_epipe_without_sigpipe() {
        let (parent, child) = socketpair().unwrap();
        drop(child);
        assert_eq!(
            send_go(parent.as_raw_fd()).unwrap_err().raw_os_error(),
            Some(libc::EPIPE)
        );
    }

    #[test]
    fn real_cgroup_write_failure_kills_reaps_and_reports_attach_stage() {
        let launcher = Launcher::new().unwrap();
        let mut plan = super::super::plan::test_plan("/bin/true", &[]);
        plan.cgroup = Some(super::super::CgroupTarget {
            directory: std::fs::File::open("/dev/null").unwrap().into(),
            procs: std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap()
                .into(),
        });
        let result = launcher.execute(plan).unwrap();
        assert_eq!(
            result.reason,
            LaunchReason::SetupFailed {
                stage: Stage::CgroupAttach,
                errno: libc::ENOSPC
            }
        );
        assert_eq!(result.exit_code, 125);
        assert!(!result.used_clone3);
        assert_reaped(result.pid as libc::pid_t);
    }

    fn helper_plan() -> LaunchPlan {
        let executable = std::env::current_exe().unwrap();
        let path = executable.to_str().unwrap();
        super::super::plan::test_plan(
            path,
            &[
                path,
                "--exact",
                "enforcement::launcher::tests::pdeathsig_exec_helper",
                "--nocapture",
            ],
        )
    }

    #[test]
    fn exec_keeps_only_the_precomputed_fd_allowlist() {
        let keep: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        let leak: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        // Rust File opens CLOEXEC by default. Clear it on the unwanted fd
        // so this assertion actually depends on child fd sanitization.
        assert_eq!(
            unsafe { libc::fcntl(leak.as_raw_fd(), libc::F_SETFD, 0) },
            0
        );
        let mut plan = helper_plan();
        plan.envp = vec![
            CString::new(format!("HYPERSHELL_INTERNAL_KEEP_FD={}", keep.as_raw_fd())).unwrap(),
            CString::new(format!("HYPERSHELL_INTERNAL_LEAK_FD={}", leak.as_raw_fd())).unwrap(),
        ];
        plan.keep_fds.push(keep);
        plan.close_range_errno = Some(libc::ENOSYS);
        let result = Launcher::new().unwrap().execute(plan).unwrap();
        assert_eq!(result.reason, LaunchReason::Exited { code: 0 });
        assert!(unsafe { libc::fcntl(leak.as_raw_fd(), libc::F_GETFD) } >= 0);
    }

    #[test]
    fn denied_close_range_fails_closed_and_reaps() {
        for error in [libc::EPERM, libc::EACCES] {
            let mut plan = super::super::plan::test_plan("/bin/true", &[]);
            plan.close_range_errno = Some(error);
            let result = Launcher::new().unwrap().execute(plan).unwrap();
            assert_eq!(
                result.reason,
                LaunchReason::SetupFailed {
                    stage: Stage::CloseFds,
                    errno: error,
                }
            );
            assert_eq!(result.exit_code, 125);
            assert_reaped(result.pid as libc::pid_t);
        }
    }

    struct RestoreDisposition(libc::sigaction);
    impl Drop for RestoreDisposition {
        fn drop(&mut self) {
            unsafe {
                libc::sigaction(libc::SIGUSR1, &self.0, ptr::null_mut());
            }
        }
    }

    #[test]
    fn child_resets_inherited_ignored_signals_and_restores_original_mask() {
        let mut previous = std::mem::MaybeUninit::<libc::sigaction>::uninit();
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGUSR1, ptr::null(), previous.as_mut_ptr()) },
            0
        );
        let _restore = RestoreDisposition(unsafe { previous.assume_init() });
        let mut ignored: libc::sigaction = unsafe { std::mem::zeroed() };
        ignored.sa_sigaction = libc::SIG_IGN;
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGUSR1, &ignored, ptr::null_mut()) },
            0
        );
        let mask = 1_u64 << (libc::SIGUSR2 - 1);
        let mut previous_mask = 0_u64;
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_rt_sigprocmask,
                    libc::SIG_BLOCK,
                    &mask as *const u64,
                    &mut previous_mask as *mut u64,
                    8_usize,
                )
            },
            0
        );
        let mut restore_mask = SignalMask {
            original: previous_mask,
            active: true,
        };
        let launcher = Launcher::new().unwrap(); // worker inherits this thread's mask
        restore_mask.restore().unwrap();
        let mut plan = helper_plan();
        plan.envp = vec![CString::new("HYPERSHELL_INTERNAL_SIGNAL_TEST=1").unwrap()];
        let result = launcher.execute(plan).unwrap();
        assert_eq!(result.reason, LaunchReason::Exited { code: 0 });
    }

    #[test]
    fn parent_signal_mask_is_restored_after_the_fork_window() {
        let mut before = 0_u64;
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_rt_sigprocmask,
                    libc::SIG_SETMASK,
                    ptr::null::<u64>(),
                    &mut before as *mut u64,
                    8_usize,
                )
            },
            0
        );
        let mut guard = SignalMask::block_all().unwrap();
        assert_eq!(guard.original, before);
        guard.restore().unwrap();
        let mut after = 0_u64;
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_rt_sigprocmask,
                    libc::SIG_SETMASK,
                    ptr::null::<u64>(),
                    &mut after as *mut u64,
                    8_usize,
                )
            },
            0
        );
        assert_eq!(after, before);
    }

    #[test]
    fn pdeathsig_survives_exec_and_is_sigkill() {
        let mut plan = helper_plan();
        plan.envp = vec![CString::new("HYPERSHELL_INTERNAL_PDEATH_TEST=1").unwrap()];
        let result = Launcher::new().unwrap().execute(plan).unwrap();
        assert_eq!(result.reason, LaunchReason::Exited { code: 0 });
    }

    #[test]
    fn sigchld_auto_reaping_is_rejected_before_spawning() {
        // Change global dispositions only inside an isolated exec fixture.
        let mut plan = helper_plan();
        plan.envp = vec![CString::new("HYPERSHELL_INTERNAL_AUTOREAP_TEST=1").unwrap()];
        let result = Launcher::new().unwrap().execute(plan).unwrap();
        assert_eq!(result.reason, LaunchReason::Exited { code: 0 });
    }

    #[test]
    fn closed_stdio_stays_closed_and_internal_protocol_still_works() {
        let mut plan = helper_plan();
        plan.envp = vec![CString::new("HYPERSHELL_INTERNAL_CLOSED_STDIO_TEST=1").unwrap()];
        let result = Launcher::new().unwrap().execute(plan).unwrap();
        assert_eq!(result.reason, LaunchReason::Exited { code: 0 });
    }

    #[test]
    fn writable_cgroup_stdio_is_rejected_before_spawning() {
        let Some(mut lease) =
            super::super::cgroup::CgroupLease::create_for_current_user(None, None).unwrap()
        else {
            eprintln!("SKIP reason=cgroup stdio regression needs current-user delegation");
            return;
        };
        let path = lease.path().to_owned();
        let control = std::fs::OpenOptions::new()
            .write(true)
            .open(path.join("memory.max"))
            .unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "enforcement::launcher::tests::pdeathsig_exec_helper",
            ])
            .env("HYPERSHELL_CGROUP_STDIO_TEST", "1")
            .stdin(std::process::Stdio::from(control))
            .status()
            .unwrap();
        lease.cleanup().unwrap();
        assert!(status.success());
        assert!(!path.exists());
    }

    #[test]
    fn pidfd_eperm_falls_back_to_numeric_kill_and_reaps() {
        let mut plan = helper_plan();
        plan.envp = vec![CString::new("HYPERSHELL_INTERNAL_PIDFD_DENIED_TEST=1").unwrap()];
        let result = Launcher::new().unwrap().execute(plan).unwrap();
        assert_eq!(result.reason, LaunchReason::Exited { code: 0 });
    }

    fn exercise_pidfd_signal_denial() {
        use std::os::unix::process::ExitStatusExt;

        // This filter is installed only inside the isolated exec fixture and
        // rejects one native syscall. The numeric kill path remains available.
        let mut filter = [
            libc::sock_filter {
                code: 0x20, // BPF_LD | BPF_W | BPF_ABS: seccomp_data.nr
                jt: 0,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: 0x15, // BPF_JMP | BPF_JEQ | BPF_K
                jt: 0,
                jf: 1,
                k: libc::SYS_pidfd_send_signal as u32,
            },
            libc::sock_filter {
                code: 0x06, // BPF_RET | BPF_K: SECCOMP_RET_ERRNO
                jt: 0,
                jf: 0,
                k: 0x0005_0000 | libc::EPERM as u32,
            },
            libc::sock_filter {
                code: 0x06, // BPF_RET | BPF_K: SECCOMP_RET_ALLOW
                jt: 0,
                jf: 0,
                k: 0x7fff_0000,
            },
        ];
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        assert_eq!(
            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
            0
        );
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_seccomp, 1, 0, &program) },
            0
        );

        let mut sleeper = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = sleeper.id() as libc::pid_t;
        let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if descriptor < 0 {
            let error = io::Error::last_os_error();
            assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
            sleeper.wait().unwrap();
            panic!("regression fixture requires a real child pidfd: {error}");
        }
        let mut guard = ChildGuard {
            pid,
            pidfd: Some(unsafe { OwnedFd::from_raw_fd(descriptor as RawFd) }),
            status: None,
            supervisor: None,
            payload: None,
            group_kill: None,
            fast_cgroup: None,
            reaped: false,
            tree: None,
            filesystem: None,
        };
        let denied = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                descriptor,
                0,
                ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        let denial_error = io::Error::last_os_error();
        if let Err(error) = guard.kill_and_wait() {
            // Keep a failing implementation from stranding the sleep fixture.
            // No other reaper runs in this isolated process.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
            guard.status = Some(sleeper.wait().unwrap().into_raw());
            panic!("pidfd EPERM prevented numeric termination fallback: {error}");
        }
        assert_eq!(denied, -1);
        assert_eq!(denial_error.raw_os_error(), Some(libc::EPERM));
        let status = guard.status.expect("termination must reap the owned child");
        assert!(libc::WIFSIGNALED(status));
        assert_eq!(libc::WTERMSIG(status), libc::SIGKILL);
        assert_eq!(
            sleeper.wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert_reaped(pid);
    }

    #[test]
    fn pdeathsig_exec_helper() {
        // This test is also an executable fixture. The parent test's exact
        // filter and prebuilt environment activate the assertion after exec.
        if std::env::var_os("HYPERSHELL_CGROUP_STDIO_TEST").is_some() {
            let error = Launcher::new()
                .unwrap()
                .execute(super::super::plan::test_plan("/bin/true", &[]))
                .unwrap_err();
            assert!(
                matches!(error, LaunchError::Unsupported(message) if message.contains("stdio"))
            );
        }
        if std::env::var_os("HYPERSHELL_INTERNAL_CLOSED_STDIO_TEST").is_some() {
            // Only this isolated helper loses stdio. Its exec child checks
            // descriptors in init_array before libtest starts any threads.
            for fd in 0..3 {
                unsafe { libc::close(fd) };
            }
            let mut plan = helper_plan();
            plan.envp = vec![CString::new("HYPERSHELL_INTERNAL_CLOSED_STDIO_INIT=1").unwrap()];
            let result = Launcher::new().unwrap().execute(plan).unwrap();
            unsafe { libc::_exit(if result.exit_code == 0 { 0 } else { 125 }) }
        }
        if std::env::var_os("HYPERSHELL_INTERNAL_PDEATH_TEST").is_some() {
            assert_eq!(INITIAL_PDEATH_SIGNAL.load(Ordering::Relaxed), libc::SIGKILL);
        }
        if std::env::var_os("HYPERSHELL_INTERNAL_KEEP_FD").is_some() {
            assert_eq!(INITIAL_KEEP_FD.load(Ordering::Relaxed), 0);
            assert_eq!(INITIAL_LEAK_FD.load(Ordering::Relaxed), -libc::EBADF);
        }
        if std::env::var_os("HYPERSHELL_INTERNAL_SIGNAL_TEST").is_some() {
            assert_eq!(INITIAL_USR1_HANDLER.load(Ordering::Relaxed), libc::SIG_DFL);
            assert_ne!(
                INITIAL_SIGNAL_MASK.load(Ordering::Relaxed) & (1_u64 << (libc::SIGUSR2 - 1)),
                0
            );
        }
        if std::env::var_os("HYPERSHELL_INTERNAL_AUTOREAP_TEST").is_some() {
            let mut previous = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGCHLD, ptr::null(), previous.as_mut_ptr()) },
                0
            );
            for (handler, flags) in [(libc::SIG_IGN, 0), (libc::SIG_DFL, libc::SA_NOCLDWAIT)] {
                let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
                action.sa_sigaction = handler;
                action.sa_flags = flags;
                assert_eq!(
                    unsafe { libc::sigaction(libc::SIGCHLD, &action, ptr::null_mut()) },
                    0
                );
                let launcher = Launcher::new().unwrap();
                assert!(matches!(
                    launcher.execute(super::super::plan::test_plan("/bin/true", &[])),
                    Err(LaunchError::Unsupported(_))
                ));
                launcher.shutdown().unwrap();
            }
            let previous = unsafe { previous.assume_init() };
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGCHLD, &previous, ptr::null_mut()) },
                0
            );
        }
        if std::env::var_os("HYPERSHELL_INTERNAL_PIDFD_DENIED_TEST").is_some() {
            exercise_pidfd_signal_denial();
        }
    }
}
