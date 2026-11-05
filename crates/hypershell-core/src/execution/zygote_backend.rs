//! Shared Runtime collection for independently confined, one-use Python jobs.
use super::*;
use crate::enforcement::{output::OutputCapture, reaper::ProcessTree, ClonePolicy};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[derive(Default)]
pub(super) struct Pools(Mutex<BTreeMap<String, Arc<Pool>>>);
struct Pool {
    state: Mutex<PoolState>,
    available: Condvar,
}
struct PoolState {
    template: zygote::Template,
    workers: usize,
    busy: usize,
}

impl Pools {
    pub(super) fn ensure(&self, name: &str, workers: usize) -> Result<PoolInfo, ExecutionError> {
        if !(1..=32).contains(&workers)
            || name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        {
            return Err(LaunchError::InvalidPlan(
                "pool profile/workers invalid (workers 1..32)".into(),
            )
            .into());
        }
        let mut pools = lock(&self.0);
        if !pools.contains_key(name) {
            if pools.len() >= 16 {
                return Err(LaunchError::InvalidPlan("pool registry is full".into()).into());
            }
            pools.insert(
                name.to_owned(),
                Arc::new(Pool {
                    state: Mutex::new(PoolState {
                        template: zygote::Template::spawn()?,
                        workers,
                        busy: 0,
                    }),
                    available: Condvar::new(),
                }),
            );
        }
        let pool = pools.get(name).expect("registered pool");
        let mut state = lock(&pool.state);
        if workers < state.busy {
            return Err(LaunchError::InvalidPlan(
                "pool has more active jobs than requested workers".into(),
            )
            .into());
        }
        let idle = workers - state.busy;
        let spare_pids = state.template.ensure_spares(idle)?;
        state.workers = workers;
        pool.available.notify_all();
        Ok(PoolInfo {
            profile: name.to_owned(),
            workers,
            template_pid: state.template.pid(),
            spare_pids,
        })
    }
    pub(super) fn prepare(
        &self,
        job: &JobSpec,
        python: &PythonJob,
        spec: LaunchSpec,
        probe: &ProbeReport,
    ) -> Result<PreparedClone, ExecutionError> {
        python.validate()?;
        let name = job.pool.as_deref().unwrap_or("python-code");
        if !lock(&self.0).contains_key(name) {
            self.ensure(name, 2)?;
        }
        let pool = Arc::clone(
            lock(&self.0)
                .get(name)
                .ok_or(ExecutionError::RuntimeStopped)?,
        );
        let pid = lock(&pool.state).template.pid();
        let policy = ClonePolicy::prepare_spec(Arc::clone(&job.snapshot), probe, pid, spec)?;
        let configuration = match policy.configuration(python) {
            Ok(fd) => fd,
            Err(error) => {
                policy.cleanup()?;
                return Err(error.into());
            }
        };
        Ok(PreparedClone {
            policy,
            configuration,
            pool,
        })
    }
    pub(super) fn drop_pool(&self, name: &str) -> Result<(), ExecutionError> {
        let mut pools = lock(&self.0);
        if let Some(pool) = pools.get(name) {
            if Arc::strong_count(pool) > 1 {
                return Err(LaunchError::InvalidPlan(
                    "pool is in use; reap and forget its jobs first".into(),
                )
                .into());
            }
            lock(&pool.state).template.shutdown()?;
            pools.remove(name);
        }
        Ok(())
    }
    pub(super) fn shutdown(&self) -> Result<(), ExecutionError> {
        let mut errors = Vec::new();
        for (_, pool) in std::mem::take(&mut *lock(&self.0)) {
            if let Err(error) = lock(&pool.state).template.shutdown() {
                errors.push(error.to_string());
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(errors.join("; ")).into())
        }
    }
}

pub(super) struct PreparedClone {
    pub(super) policy: ClonePolicy,
    configuration: OwnedFd,
    pool: Arc<Pool>,
}
impl fmt::Debug for PreparedClone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedClone")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl PreparedClone {
    pub(super) fn run(
        mut self,
        control: Arc<LaunchControl>,
        timeout: Option<Duration>,
        limit: u64,
    ) -> Result<LaunchOutcome, LaunchError> {
        let begin = Instant::now();
        let generation = self.policy.generation();
        let mut output = OutputCapture::captured(limit, self.policy.stdin())?;
        let (spare, mut tree) = {
            let mut state = lock(&self.pool.state);
            while state.busy >= state.workers && control.stop_reason().is_none() {
                state = self
                    .pool
                    .available
                    .wait_timeout(state, Duration::from_millis(10))
                    .unwrap_or_else(|p| p.into_inner())
                    .0;
            }
            if control.stop_reason().is_some() {
                (None, None)
            } else {
                let spare = state.template.reserve()?;
                // Keep the same pool lock used by every template request until
                // identity capture. No other collector can trigger template
                // cleanup and reap this still-idle child before it is pinned.
                let tree = match ProcessTree::capture_clone(
                    spare.pid as i32,
                    self.policy.template_pid() as i32,
                ) {
                    Ok(tree) => tree,
                    Err(error) => {
                        let pid = spare.pid;
                        drop(spare);
                        state.template.reap(pid)?;
                        return Err(error.into());
                    }
                };
                state.busy += 1;
                (Some(spare), Some(tree))
            }
        };
        let pid = spare.as_ref().map_or(0, |spare| spare.pid);
        let mut setup_complete = false;
        let monitored = (|| -> Result<LaunchReason, LaunchError> {
            let Some(spare) = &spare else {
                return Ok(stop_reason(
                    control.stop_reason().expect("cancelled queued job"),
                ));
            };
            self.policy.attach(pid)?;
            let mut rights = Vec::from(self.policy.transfer_fds()?);
            rights.push(self.configuration.try_clone()?);
            for fd in output.child_fds().expect("captured stdio") {
                // SAFETY: OutputCapture owns this live descriptor; duplicate it.
                let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
                if raw < 0 {
                    return Err(io::Error::last_os_error().into());
                }
                rights.push(unsafe { OwnedFd::from_raw_fd(raw) });
            }
            let header=serde_json::to_vec(&serde_json::json!({"schema":1,"op":"run","id":u64::from(pid),"seccomp_instructions":self.policy.report().seccomp_instructions})).map_err(io::Error::other)?;
            let deadline = Instant::now() + Duration::from_secs(3);
            super::zygote_transport::send(spare.channel.as_raw_fd(), &header, &rights, deadline)?;
            drop(rights);
            output.after_spawn();
            let (marker, fds) =
                super::zygote_transport::receive(spare.channel.as_raw_fd(), 4096, deadline)?;
            if marker != b"C" || !fds.is_empty() {
                return Err(io::Error::other("invalid clone setup marker").into());
            }
            if !tree.as_ref().expect("clone tree").private_group()? {
                return Err(
                    io::Error::other("clone did not enter its private process group").into(),
                );
            }
            super::zygote_transport::send(spare.channel.as_raw_fd(), b"G", &[], deadline)?;
            control.mark_started(pid);
            setup_complete = true;
            loop {
                output.pump()?;
                for signal in control.take_signals() {
                    tree.as_ref().expect("clone tree").signal(signal, None)?;
                }
                if let Some(reason) = control.stop_reason() {
                    return Ok(stop_reason(reason));
                }
                if output.exceeded {
                    return Ok(LaunchReason::OutputLimit);
                }
                if tree.as_ref().expect("clone tree").exited()? {
                    return Ok(LaunchReason::Exited { code: 0 });
                }
                if timeout.is_some_and(|budget| {
                    control.elapsed().is_some_and(|elapsed| elapsed >= budget)
                }) {
                    return Ok(LaunchReason::TimedOut);
                }
                thread::sleep(Duration::from_millis(2));
            }
        })();
        drop(spare); // setup EOF fails closed; no Runtime control FD is exposed to user code.
        let mut errors = Vec::new();
        if let Err(error) = self.policy.kill() {
            errors.push(format!("clone cgroup kill: {error}"));
        }
        if let Some(tree) = &mut tree {
            if let Err(error) = tree.cleanup() {
                errors.push(format!("clone process tree: {error}"));
            }
        }
        let reaped = if pid != 0 {
            lock(&self.pool.state).template.reap(pid)
        } else {
            Ok(0)
        };
        if reaped.is_err() {
            if let Some(tree) = &tree {
                if let Err(error) = tree.reap_adopted_root() {
                    errors.push(format!("adopted clone reap: {error}"));
                }
            }
        }
        let events = self.policy.cleanup();
        if let Err(error) = output.finish() {
            errors.push(format!("clone output: {error}"));
        }
        if pid != 0 {
            let mut state = lock(&self.pool.state);
            state.busy -= 1;
            let idle = state.workers - state.busy;
            if let Err(error) = state.template.ensure_spares(idle) {
                errors.push(format!("clone replenish: {error}"));
            }
            self.pool.available.notify_all();
        }
        let status = match reaped {
            Ok(code) => code,
            Err(error) => {
                errors.push(format!("clone reap: {error}"));
                125
            }
        };
        let stats = match events {
            Ok(events) => Some(events),
            Err(error) => {
                errors.push(format!("clone cleanup: {error}"));
                None
            }
        };
        if !errors.is_empty() {
            return Err(io::Error::other(errors.join("; ")).into());
        }
        let mut reason = match monitored {
            Ok(LaunchReason::Exited { .. }) if status < 0 => {
                LaunchReason::Signaled { signal: -status }
            }
            Ok(LaunchReason::Exited { .. }) => LaunchReason::Exited { code: status },
            Ok(reason) => reason,
            Err(_) if !setup_complete => LaunchReason::SetupFailed {
                stage: Stage::Protocol,
                errno: libc::EPROTO,
            },
            Err(error) => return Err(error),
        };
        if output.exceeded
            && matches!(
                reason,
                LaunchReason::Exited { .. } | LaunchReason::Signaled { .. }
            )
        {
            reason = LaunchReason::OutputLimit;
        }
        if matches!(
            reason,
            LaunchReason::Exited { .. } | LaunchReason::Signaled { .. }
        ) && stats.is_some_and(|stats| stats.memory_oom_kill > 0)
        {
            reason = LaunchReason::Oom;
        }
        let elapsed = control.elapsed().unwrap_or_default();
        Ok(LaunchOutcome {
            pid,
            generation,
            exit_code: reason.exit_code(),
            reason,
            used_clone3: false,
            cgroup_stats: stats,
            stdout: std::mem::take(&mut output.stdout),
            stderr: std::mem::take(&mut output.stderr),
            elapsed,
            queue_duration: begin.elapsed().saturating_sub(elapsed),
        })
    }
}

fn stop_reason(reason: LaunchStopReason) -> LaunchReason {
    match reason {
        LaunchStopReason::Killed => LaunchReason::Killed,
        LaunchStopReason::Revoked => LaunchReason::Revoked,
    }
}

/// Direct Rust facade over the same lifecycle used by Runtime and IPC.
pub struct ZygoteBackend(ExecBackend);
impl ZygoteBackend {
    pub fn new(probe: ProbeReport) -> Result<Self, ExecutionError> {
        Ok(Self(ExecBackend::new(probe)?))
    }
    pub fn shutdown(self) -> Result<(), ExecutionError> {
        self.0.shutdown()
    }
}
impl ExecutionBackend for ZygoteBackend {
    fn prepare(&self, job: &JobSpec) -> Result<PreparedJob, ExecutionError> {
        if job.python.is_none() {
            return Err(LaunchError::Unsupported("ZygoteBackend requires a Python payload").into());
        }
        self.0.prepare(job)
    }
    fn execute(&self, job: PreparedJob) -> Result<JobHandle, ExecutionError> {
        self.0.execute(job)
    }
    fn wait(&self, job: &JobHandle, timeout: Duration) -> Result<JobResult, ExecutionError> {
        self.0.wait(job, timeout)
    }
    fn terminate(&self, id: JobId, reason: TerminationReason) -> Result<(), ExecutionError> {
        self.0.terminate(id, reason)
    }
}
