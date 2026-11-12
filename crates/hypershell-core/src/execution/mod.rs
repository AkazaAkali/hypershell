//! Control-plane lifecycle shared by the CLI and the later SDK server.
//!
//! A backend owns a persistent launcher. Job threads only submit prepared
//! plans and collect results; they never fork or apply restrictions themselves.

mod python;
pub use python::{PoolInfo, PythonJob};
#[cfg(target_os = "linux")]
pub mod zygote;
#[cfg(target_os = "linux")]
mod zygote_backend;
#[cfg(target_os = "linux")]
mod zygote_transport;
#[cfg(target_os = "linux")]
pub use zygote_backend::ZygoteBackend;

use crate::{
    capabilities::ProbeReport,
    enforcement::{
        CgroupEvents, KernelEnforcementReport, LaunchControl, LaunchError, LaunchOutcome,
        LaunchPlan, LaunchReason, LaunchSpec, LaunchStopReason, Launcher, Stage, TerminalIo,
    },
    policy::PolicySnapshot,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
    ffi::OsString,
    fmt, io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex, MutexGuard, Weak,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Captured output is always bounded, including policies without a requested
/// output limit. Explicit smaller policy/job budgets take precedence.
pub use crate::enforcement::DEFAULT_MAX_OUTPUT_BYTES;

#[derive(Debug, Clone)]
pub struct JobSpec {
    pub snapshot: Arc<PolicySnapshot>,
    pub argv: Vec<OsString>,
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<OsString, OsString>,
    /// `None` inherits the policy limit; a value can only tighten it.
    pub timeout: Option<Duration>,
    /// `None` inherits the policy limit or the capture safety budget.
    pub max_output_bytes: Option<u64>,
    /// Required exactly when the policy permits an interactive terminal.
    pub terminal: Option<TerminalIo>,
    pub python: Option<PythonJob>,
    pub pool: Option<String>,
    /// Optional finite stdin payload materialized as the child's fd 0.
    pub stdin: Option<Vec<u8>>,
}

impl JobSpec {
    pub fn new<I, S>(snapshot: Arc<PolicySnapshot>, argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        Self {
            snapshot,
            argv: argv.into_iter().map(Into::into).collect(),
            cwd: None,
            env: BTreeMap::new(),
            timeout: None,
            max_output_bytes: None,
            terminal: None,
            python: None,
            pool: None,
            stdin: None,
        }
    }
}

/// IDs are minted by the runtime, not deserialized from an untrusted result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct JobId(u64);

impl fmt::Display for JobId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum JobState {
    Accepted,
    Prepared,
    Running,
    Exited,
    TimedOut,
    CpuLimit,
    Oom,
    OutputLimit,
    Killed,
    Revoked,
    SetupFailed,
    RuntimeError,
    Denied,
    Reaped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum TerminationReason {
    Exited { code: i32 },
    Signaled { signal: i32 },
    Timeout,
    CpuLimit,
    Oom,
    OutputLimit,
    Killed,
    Revoked,
    SetupFailed { stage: Stage, errno: i32 },
    RuntimeError { message: String },
    Denied { mechanism: String },
}

impl TerminationReason {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Exited { code } => *code,
            Self::Signaled { signal } => 128 + signal,
            Self::Timeout => 124,
            Self::CpuLimit => 128 + libc::SIGXCPU,
            Self::Oom | Self::Killed | Self::Revoked => 128 + libc::SIGKILL,
            Self::SetupFailed {
                stage: Stage::Exec,
                errno: libc::ENOENT,
            } => 127,
            Self::SetupFailed {
                stage: Stage::Exec,
                errno: libc::EACCES | libc::EPERM,
            }
            | Self::Denied { .. } => 126,
            Self::SetupFailed { .. } | Self::OutputLimit | Self::RuntimeError { .. } => 125,
        }
    }

    fn state(&self) -> JobState {
        match self {
            Self::Exited { .. } | Self::Signaled { .. } => JobState::Exited,
            Self::Timeout => JobState::TimedOut,
            Self::CpuLimit => JobState::CpuLimit,
            Self::Oom => JobState::Oom,
            Self::OutputLimit => JobState::OutputLimit,
            Self::Killed => JobState::Killed,
            Self::Revoked => JobState::Revoked,
            Self::SetupFailed { .. } => JobState::SetupFailed,
            Self::RuntimeError { .. } => JobState::RuntimeError,
            Self::Denied { .. } => JobState::Denied,
        }
    }
}

#[derive(Debug)]
pub enum ExecutionError {
    Launch(LaunchError),
    WaitTimeout,
    UnknownJob,
    WrongBackend,
    InvalidTermination,
    RuntimeStopped,
    ShutdownFailed {
        jobs: Vec<JobId>,
        collector_failed: bool,
    },
}

impl ExecutionError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Launch(LaunchError::ExecutableNotFound) => 127,
            Self::Launch(LaunchError::ExecutableDenied) => 126,
            Self::Launch(LaunchError::InvalidPlan(_) | LaunchError::Unsupported(_)) => 126,
            _ => 125,
        }
    }
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Launch(error) => error.fmt(formatter),
            Self::WaitTimeout => formatter.write_str("wait budget expired; job continues running"),
            Self::UnknownJob => formatter.write_str("unknown job or released job handle"),
            Self::WrongBackend => {
                formatter.write_str("job belongs to a different execution backend")
            }
            Self::InvalidTermination => {
                formatter.write_str("control-plane termination must be killed or revoked")
            }
            Self::RuntimeStopped => formatter.write_str("execution runtime has stopped"),
            Self::ShutdownFailed { jobs, collector_failed } => write!(
                formatter,
                "runtime shutdown could not confirm cleanup: jobs={jobs:?}, collector_failed={collector_failed}"
            ),
        }
    }
}

impl Error for ExecutionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Launch(error) => Some(error),
            _ => None,
        }
    }
}

impl From<LaunchError> for ExecutionError {
    fn from(error: LaunchError) -> Self {
        Self::Launch(error)
    }
}

impl From<io::Error> for ExecutionError {
    fn from(error: io::Error) -> Self {
        Self::Launch(error.into())
    }
}

/// Scope is an explicit backend guarantee, not an inference from job completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum CleanupScope {
    ProcessTree,
    ProcessGroup,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct CleanupReport {
    pub scope: CleanupScope,
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobResult {
    pub id: JobId,
    pub pid: Option<u32>,
    pub generation: u64,
    pub profile_hash: String,
    pub reason: TerminationReason,
    pub exit_code: i32,
    #[serde(serialize_with = "serialize_output")]
    pub stdout: Vec<u8>,
    #[serde(serialize_with = "serialize_output")]
    pub stderr: Vec<u8>,
    pub elapsed: Duration,
    pub preparation_duration: Duration,
    pub queue_duration: Duration,
    pub max_output_bytes: u64,
    /// False means an infrastructure failure prevented confirmation of full
    /// cleanup. A completed result must not imply that descendants were reaped.
    pub reaped: bool,
    pub cleanup: CleanupReport,
    pub state_history: Vec<JobState>,
    pub cgroup_stats: Option<CgroupEvents>,
    pub enforcement: KernelEnforcementReport,
}

fn serialize_output<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&STANDARD.encode(bytes))
}

/// A prepared plan cannot be substituted across backend instances.
#[derive(Debug)]
pub struct PreparedJob {
    owner: u64,
    id: JobId,
    plan: PreparedPlan,
    accepted: Instant,
    prepared: Instant,
    timeout: Option<Duration>,
    max_output_bytes: u64,
    enforcement: KernelEnforcementReport,
}

#[derive(Debug)]
enum PreparedPlan {
    Exec(Box<LaunchPlan>),
    #[cfg(target_os = "linux")]
    Python(Box<zygote_backend::PreparedClone>),
}

impl PreparedPlan {
    fn generation(&self) -> u64 {
        match self {
            Self::Exec(plan) => plan.generation(),
            #[cfg(target_os = "linux")]
            Self::Python(plan) => plan.policy.generation(),
        }
    }
    fn profile_hash(&self) -> &str {
        match self {
            Self::Exec(plan) => plan.profile_hash(),
            #[cfg(target_os = "linux")]
            Self::Python(plan) => plan.policy.profile_hash(),
        }
    }
    fn discard(self) -> Result<(), LaunchError> {
        match self {
            Self::Exec(plan) => (*plan).discard_prepared(),
            #[cfg(target_os = "linux")]
            Self::Python(plan) => plan.policy.cleanup().map(|_| ()),
        }
    }
}

impl PreparedJob {
    pub fn id(&self) -> JobId {
        self.id
    }
    pub fn state(&self) -> JobState {
        JobState::Prepared
    }
    pub fn enforcement_report(&self) -> &KernelEnforcementReport {
        &self.enforcement
    }
    /// Abort before execution and report resource cleanup failures.
    pub fn discard(self) -> Result<(), ExecutionError> {
        self.plan.discard().map_err(Into::into)
    }
}

struct JobProgress {
    history: Vec<JobState>,
    result: Option<JobResult>,
}

struct JobShared {
    id: JobId,
    owner: u64,
    control: Arc<LaunchControl>,
    progress: Mutex<JobProgress>,
    completed: Condvar,
}

impl JobShared {
    fn sync_running(&self, progress: &mut JobProgress) {
        if self.control.started_pid().is_some()
            && progress.history.last() == Some(&JobState::Prepared)
        {
            progress.history.push(JobState::Running);
        }
    }
}

#[derive(Clone)]
pub struct JobHandle {
    shared: Arc<JobShared>,
}

impl fmt::Debug for JobHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JobHandle")
            .field("id", &self.id())
            .field("pid", &self.pid())
            .field("state", &self.state())
            .finish()
    }
}

impl JobHandle {
    pub fn id(&self) -> JobId {
        self.shared.id
    }
    pub fn pid(&self) -> Option<u32> {
        self.shared.control.started_pid()
    }
    pub fn state(&self) -> JobState {
        let mut progress = lock(&self.shared.progress);
        self.shared.sync_running(&mut progress);
        *progress
            .history
            .last()
            .expect("job always has accepted state")
    }
    pub fn history(&self) -> Vec<JobState> {
        let mut progress = lock(&self.shared.progress);
        self.shared.sync_running(&mut progress);
        progress.history.clone()
    }
    pub fn result(&self) -> Option<JobResult> {
        lock(&self.shared.progress).result.clone()
    }
    /// Forward a supported control signal through this job's owning launcher.
    pub fn signal(&self, signal: i32) -> Result<(), ExecutionError> {
        let progress = lock(&self.shared.progress);
        if progress.result.is_some() {
            return Err(ExecutionError::UnknownJob);
        }
        self.shared
            .control
            .request_signal(signal)
            .map_err(|error| LaunchError::InvalidPlan(error.to_string()).into())
    }
}

pub trait ExecutionBackend: Send + Sync {
    fn prepare(&self, job: &JobSpec) -> Result<PreparedJob, ExecutionError>;
    fn execute(&self, job: PreparedJob) -> Result<JobHandle, ExecutionError>;
    /// This is a waiting budget. Expiry does not change the job deadline.
    fn wait(&self, job: &JobHandle, timeout: Duration) -> Result<JobResult, ExecutionError>;
    fn terminate(&self, job_id: JobId, reason: TerminationReason) -> Result<(), ExecutionError>;
}

pub struct ExecBackend {
    owner: u64,
    probe: ProbeReport,
    launcher: Option<Arc<Launcher>>,
    jobs: Mutex<HashMap<JobId, Weak<JobShared>>>,
    collectors: Mutex<Vec<JoinHandle<()>>>,
    failed_jobs: Arc<Mutex<Vec<JobId>>>,
    collector_failed: AtomicBool,
    #[cfg(target_os = "linux")]
    pools: zygote_backend::Pools,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[allow(deprecated)] // Keep compatibility with the declared Rust 1.85 MSRV.
fn next_id() -> Result<u64, ExecutionError> {
    NEXT_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| ExecutionError::RuntimeStopped)
}

impl ExecBackend {
    pub fn new(probe: ProbeReport) -> Result<Self, ExecutionError> {
        Ok(Self {
            owner: next_id()?,
            probe,
            launcher: Some(Arc::new(Launcher::new()?)),
            jobs: Mutex::new(HashMap::new()),
            collectors: Mutex::new(Vec::new()),
            failed_jobs: Arc::new(Mutex::new(Vec::new())),
            collector_failed: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            pools: zygote_backend::Pools::default(),
        })
    }

    fn wait_inner(
        &self,
        job: &JobHandle,
        timeout: Option<Duration>,
    ) -> Result<JobResult, ExecutionError> {
        if job.shared.owner != self.owner {
            return Err(ExecutionError::WrongBackend);
        }
        let deadline = timeout
            .map(|timeout| {
                Instant::now().checked_add(timeout).ok_or_else(|| {
                    ExecutionError::Launch(LaunchError::InvalidPlan(
                        "wait budget overflows clock".into(),
                    ))
                })
            })
            .transpose()?;
        let mut progress = lock(&job.shared.progress);
        loop {
            job.shared.sync_running(&mut progress);
            if let Some(result) = &progress.result {
                return Ok(result.clone());
            }
            if let Some(deadline) = deadline {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(ExecutionError::WaitTimeout);
                };
                let (next, _) = job
                    .shared
                    .completed
                    .wait_timeout(progress, remaining)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                progress = next;
            } else {
                progress = job
                    .shared
                    .completed
                    .wait(progress)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
    }

    pub fn run(&self, job: JobSpec) -> Result<JobResult, ExecutionError> {
        let prepared = self.prepare(&job)?;
        let handle = self.execute(prepared)?;
        self.wait_inner(&handle, None)
    }

    pub fn shutdown(mut self) -> Result<(), ExecutionError> {
        self.stop_collectors()?;
        #[cfg(target_os = "linux")]
        self.pools.shutdown()?;
        let launcher = self.launcher.take().ok_or(ExecutionError::RuntimeStopped)?;
        Arc::try_unwrap(launcher)
            .map_err(|_| ExecutionError::RuntimeStopped)?
            .shutdown()?;
        Ok(())
    }

    fn stop_collectors(&self) -> Result<(), ExecutionError> {
        for shared in lock(&self.jobs).values().filter_map(Weak::upgrade) {
            shared.control.request_stop(LaunchStopReason::Killed);
        }
        let mut failed = self.collector_failed.load(Ordering::Acquire);
        for collector in lock(&self.collectors).drain(..) {
            failed |= collector.join().is_err();
        }
        self.collector_failed.store(failed, Ordering::Release);
        let jobs = lock(&self.failed_jobs).clone();
        if failed || !jobs.is_empty() {
            Err(ExecutionError::ShutdownFailed {
                jobs,
                collector_failed: failed,
            })
        } else {
            Ok(())
        }
    }
}

impl ExecutionBackend for ExecBackend {
    fn prepare(&self, job: &JobSpec) -> Result<PreparedJob, ExecutionError> {
        let accepted = Instant::now();
        let policy_timeout = job
            .snapshot
            .limits()
            .timeout_ms()
            .map(Duration::from_millis);
        let timeout = narrow(job.timeout, policy_timeout, "timeout")?;
        if timeout.is_some_and(|value| value.is_zero() || accepted.checked_add(value).is_none()) {
            return Err(LaunchError::InvalidPlan(
                "timeout must be positive and fit the monotonic clock".into(),
            )
            .into());
        }
        let max_output_bytes = narrow(
            job.max_output_bytes,
            job.snapshot.limits().max_output_bytes(),
            "max_output_bytes",
        )?
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
        if max_output_bytes == 0 || usize::try_from(max_output_bytes).is_err() {
            return Err(LaunchError::InvalidPlan(
                "max_output_bytes must be positive and fit usize".into(),
            )
            .into());
        }
        let mut spec = LaunchSpec::new(if job.python.is_some() {
            vec![OsString::from("/usr/bin/python3")]
        } else {
            job.argv.clone()
        });
        spec.cwd = job.cwd.clone();
        spec.env = job.env.clone();
        spec.terminal = job.terminal.clone();
        spec.stdin = job.stdin.clone();
        let (plan, enforcement) = if let Some(python) = &job.python {
            if !job.argv.is_empty() || job.terminal.is_some() {
                return Err(LaunchError::InvalidPlan(
                    "Python execution cannot include argv or terminal".into(),
                )
                .into());
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = python;
                return Err(
                    LaunchError::Unsupported("Python Zygote execution requires Linux").into(),
                );
            }
            #[cfg(target_os = "linux")]
            {
                let plan = self.pools.prepare(job, python, spec, &self.probe)?;
                let enforcement = plan.policy.report().clone();
                (PreparedPlan::Python(Box::new(plan)), enforcement)
            }
        } else {
            if job.pool.is_some() {
                return Err(
                    LaunchError::InvalidPlan("pool requires a Python payload".into()).into(),
                );
            }
            let plan = LaunchPlan::prepare(Arc::clone(&job.snapshot), spec)?
                .compile_enforcement(&self.probe)?;
            let enforcement = plan
                .enforcement_report()
                .expect("compiled enforcement")
                .clone();
            (PreparedPlan::Exec(Box::new(plan)), enforcement)
        };
        Ok(PreparedJob {
            owner: self.owner,
            id: JobId(next_id()?),
            plan,
            accepted,
            prepared: Instant::now(),
            timeout,
            max_output_bytes,
            enforcement,
        })
    }

    fn execute(&self, job: PreparedJob) -> Result<JobHandle, ExecutionError> {
        if job.owner != self.owner {
            return Err(ExecutionError::WrongBackend);
        }
        let control = Arc::new(LaunchControl::new(job.timeout, Some(job.max_output_bytes)));
        let shared = Arc::new(JobShared {
            id: job.id,
            owner: self.owner,
            control,
            progress: Mutex::new(JobProgress {
                history: vec![JobState::Accepted, JobState::Prepared],
                result: None,
            }),
            completed: Condvar::new(),
        });
        let mut jobs = lock(&self.jobs);
        jobs.retain(|_, shared| shared.strong_count() > 0);
        jobs.insert(job.id, Arc::downgrade(&shared));
        drop(jobs);
        let launcher = Arc::clone(
            self.launcher
                .as_ref()
                .ok_or(ExecutionError::RuntimeStopped)?,
        );
        let collector_shared = Arc::clone(&shared);
        let failed_jobs = Arc::clone(&self.failed_jobs);
        let collector = thread::Builder::new()
            .name(format!("hypershell-job-{}", job.id))
            .spawn(move || collect(launcher, collector_shared, job, failed_jobs))?;
        let mut collectors = lock(&self.collectors);
        let mut index = 0;
        while index < collectors.len() {
            if collectors[index].is_finished() {
                // The launcher boundary catches unwind so infrastructure
                // failures are delivered as results to waiting callers.
                if collectors.swap_remove(index).join().is_err() {
                    self.collector_failed.store(true, Ordering::Release);
                }
            } else {
                index += 1;
            }
        }
        collectors.push(collector);
        Ok(JobHandle { shared })
    }

    fn wait(&self, job: &JobHandle, timeout: Duration) -> Result<JobResult, ExecutionError> {
        self.wait_inner(job, Some(timeout))
    }

    fn terminate(&self, job_id: JobId, reason: TerminationReason) -> Result<(), ExecutionError> {
        let reason = match reason {
            TerminationReason::Killed => LaunchStopReason::Killed,
            TerminationReason::Revoked => LaunchStopReason::Revoked,
            _ => return Err(ExecutionError::InvalidTermination),
        };
        let shared = lock(&self.jobs)
            .get(&job_id)
            .and_then(Weak::upgrade)
            .ok_or(ExecutionError::UnknownJob)?;
        if lock(&shared.progress).result.is_none() {
            shared.control.request_stop(reason);
        }
        Ok(())
    }
}

impl Drop for ExecBackend {
    fn drop(&mut self) {
        // Drop cannot return a diagnostic; explicit shutdown reports failures.
        let _ = self.stop_collectors();
    }
}

fn collect(
    launcher: Arc<Launcher>,
    shared: Arc<JobShared>,
    job: PreparedJob,
    failed_jobs: Arc<Mutex<Vec<JobId>>>,
) {
    let generation = job.plan.generation();
    let profile_hash = job.plan.profile_hash().to_owned();
    let begin = Instant::now();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match job.plan {
        PreparedPlan::Exec(plan) => launcher.execute_controlled(*plan, Arc::clone(&shared.control)),
        #[cfg(target_os = "linux")]
        PreparedPlan::Python(plan) => plan.run(
            Arc::clone(&shared.control),
            job.timeout,
            job.max_output_bytes,
        ),
    }))
    .unwrap_or(Err(LaunchError::WorkerStopped));
    let (result, cleaned) = split_cleanup_result(result);
    let scope = if cfg!(target_os = "linux") {
        CleanupScope::ProcessTree
    } else {
        CleanupScope::ProcessGroup
    };
    let reaped = cleaned && scope == CleanupScope::ProcessTree;
    if !cleaned {
        // Retain only the ID, so releasing a failed handle cannot make shutdown
        // claim success and does not retain captured output in the backend.
        lock(&failed_jobs).push(job.id);
    }
    let (pid, reason, stdout, stderr, elapsed, queue_duration, cgroup_stats) = match result {
        Ok(LaunchOutcome {
            pid,
            reason,
            stdout,
            stderr,
            elapsed,
            queue_duration,
            cgroup_stats,
            ..
        }) => (
            (pid != 0).then_some(pid),
            TerminationReason::from(reason),
            stdout,
            stderr,
            elapsed,
            queue_duration,
            cgroup_stats,
        ),
        Err(error) => (
            shared.control.started_pid(),
            TerminationReason::RuntimeError {
                message: error.to_string(),
            },
            Vec::new(),
            Vec::new(),
            begin.elapsed(),
            Duration::ZERO,
            None,
        ),
    };
    let mut progress = lock(&shared.progress);
    shared.sync_running(&mut progress);
    record_terminal(&mut progress.history, &reason, reaped);
    progress.result = Some(JobResult {
        id: job.id,
        pid,
        generation,
        profile_hash,
        exit_code: reason.exit_code(),
        reason,
        stdout,
        stderr,
        elapsed,
        preparation_duration: job.prepared.duration_since(job.accepted),
        queue_duration,
        max_output_bytes: job.max_output_bytes,
        reaped,
        cleanup: CleanupReport {
            scope,
            completed: cleaned,
        },
        state_history: progress.history.clone(),
        cgroup_stats,
        enforcement: job.enforcement,
    });
    shared.completed.notify_all();
}

fn split_cleanup_result(
    result: Result<LaunchOutcome, LaunchError>,
) -> (Result<LaunchOutcome, LaunchError>, bool) {
    match result {
        Ok(outcome) => (Ok(outcome), true),
        #[cfg(target_os = "macos")]
        Err(LaunchError::CleanupUnconfirmed(outcome)) => (Ok(*outcome), false),
        Err(error) => (Err(error), false),
    }
}

fn record_terminal(history: &mut Vec<JobState>, reason: &TerminationReason, reaped: bool) {
    history.push(reason.state());
    if reaped {
        history.push(JobState::Reaped);
    }
}

impl From<LaunchReason> for TerminationReason {
    fn from(reason: LaunchReason) -> Self {
        match reason {
            LaunchReason::Exited { code } => TerminationReason::Exited { code },
            LaunchReason::Signaled { signal } => TerminationReason::Signaled { signal },
            LaunchReason::SetupFailed { stage, errno } => {
                TerminationReason::SetupFailed { stage, errno }
            }
            LaunchReason::TimedOut => TerminationReason::Timeout,
            LaunchReason::Oom => TerminationReason::Oom,
            LaunchReason::OutputLimit => TerminationReason::OutputLimit,
            LaunchReason::Killed => TerminationReason::Killed,
            LaunchReason::Revoked => TerminationReason::Revoked,
        }
    }
}

impl LaunchReason {
    pub fn exit_code(&self) -> i32 {
        TerminationReason::from(self.clone()).exit_code()
    }
}

fn narrow<T: Ord + Copy>(
    requested: Option<T>,
    policy: Option<T>,
    field: &str,
) -> Result<Option<T>, ExecutionError> {
    match (requested, policy) {
        (Some(requested), Some(policy)) if requested > policy => Err(LaunchError::InvalidPlan(
            format!("job {field} would broaden the policy limit"),
        )
        .into()),
        (Some(value), _) | (None, Some(value)) => Ok(Some(value)),
        (None, None) => Ok(None),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The same entry point is used by `run` and the future `serve` protocol.
pub struct Runtime {
    exec: ExecBackend,
}

impl Runtime {
    pub fn new(probe: ProbeReport) -> Result<Self, ExecutionError> {
        Ok(Self {
            exec: ExecBackend::new(probe)?,
        })
    }
    pub fn probe() -> Result<Self, ExecutionError> {
        Self::new(crate::capabilities::probe()?)
    }
    pub fn run(&self, job: JobSpec) -> Result<JobResult, ExecutionError> {
        self.exec.run(job)
    }
    pub fn signal(&self, job: &JobHandle, signal: i32) -> Result<(), ExecutionError> {
        if job.shared.owner != self.exec.owner {
            return Err(ExecutionError::WrongBackend);
        }
        job.signal(signal)
    }
    pub fn pool_ensure(&self, profile: &str, workers: usize) -> Result<PoolInfo, ExecutionError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (profile, workers);
            Err(LaunchError::Unsupported("Python pools require Linux").into())
        }
        #[cfg(target_os = "linux")]
        {
            self.exec.pools.ensure(profile, workers)
        }
    }
    pub fn pool_drop(&self, profile: &str) -> Result<(), ExecutionError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = profile;
            Err(LaunchError::Unsupported("Python pools require Linux").into())
        }
        #[cfg(target_os = "linux")]
        {
            self.exec.pools.drop_pool(profile)
        }
    }
    pub fn shutdown(self) -> Result<(), ExecutionError> {
        self.exec.shutdown()
    }
}

impl ExecutionBackend for Runtime {
    fn prepare(&self, job: &JobSpec) -> Result<PreparedJob, ExecutionError> {
        self.exec.prepare(job)
    }
    fn execute(&self, job: PreparedJob) -> Result<JobHandle, ExecutionError> {
        self.exec.execute(job)
    }
    fn wait(&self, job: &JobHandle, timeout: Duration) -> Result<JobResult, ExecutionError> {
        self.exec.wait(job, timeout)
    }
    fn terminate(&self, id: JobId, reason: TerminationReason) -> Result<(), ExecutionError> {
        self.exec.terminate(id, reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn unconfirmed_cleanup_retains_observed_execution_result() {
        let outcome = LaunchOutcome {
            pid: 42,
            generation: 1,
            reason: LaunchReason::Exited { code: 7 },
            exit_code: 7,
            used_clone3: false,
            cgroup_stats: None,
            stdout: b"output".to_vec(),
            stderr: b"diagnostic".to_vec(),
            elapsed: Duration::from_millis(4),
            queue_duration: Duration::ZERO,
        };
        let (result, cleaned) =
            split_cleanup_result(Err(LaunchError::CleanupUnconfirmed(Box::new(outcome))));
        let result = result.unwrap();
        assert!(!cleaned);
        assert_eq!(result.reason, LaunchReason::Exited { code: 7 });
        assert_eq!(result.stdout, b"output");
        assert_eq!(result.stderr, b"diagnostic");
    }

    #[test]
    fn preparation_io_not_found_is_distinct_from_missing_payload() {
        assert_eq!(
            ExecutionError::from(LaunchError::ExecutableNotFound).exit_code(),
            127
        );
        assert_eq!(
            ExecutionError::from(LaunchError::ExecutableDenied).exit_code(),
            126
        );
        assert_eq!(
            ExecutionError::from(io::Error::from_raw_os_error(libc::ENOENT)).exit_code(),
            125
        );
        assert_eq!(
            ExecutionError::from(io::Error::from_raw_os_error(libc::EACCES)).exit_code(),
            125
        );
        assert_eq!(
            ExecutionError::from(LaunchError::WorkerStopped).exit_code(),
            125
        );
        assert_eq!(
            TerminationReason::SetupFailed {
                stage: Stage::Exec,
                errno: libc::ENOENT
            }
            .exit_code(),
            127
        );
        assert_eq!(
            TerminationReason::SetupFailed {
                stage: Stage::Landlock,
                errno: libc::ENOENT
            }
            .exit_code(),
            125
        );
    }

    #[test]
    fn job_limits_can_only_tighten_policy_limits() {
        assert_eq!(narrow(Some(2), Some(3), "test").unwrap(), Some(2));
        assert_eq!(narrow(None, Some(3), "test").unwrap(), Some(3));
        assert_eq!(narrow(Some(2), None, "test").unwrap(), Some(2));
        assert_eq!(narrow::<u64>(None, None, "test").unwrap(), None);
        assert!(matches!(
            narrow(Some(4), Some(3), "test"),
            Err(ExecutionError::Launch(LaunchError::InvalidPlan(_)))
        ));
    }

    #[test]
    fn documented_exit_codes_distinguish_payload_and_runtime_failures() {
        let cases = [
            (TerminationReason::Exited { code: 1 }, 1),
            (
                TerminationReason::Signaled {
                    signal: libc::SIGTERM,
                },
                143,
            ),
            (TerminationReason::Timeout, 124),
            (TerminationReason::OutputLimit, 125),
            (
                TerminationReason::SetupFailed {
                    stage: Stage::Landlock,
                    errno: libc::EPERM,
                },
                125,
            ),
            (
                TerminationReason::SetupFailed {
                    stage: Stage::Exec,
                    errno: libc::ENOENT,
                },
                127,
            ),
            (
                TerminationReason::SetupFailed {
                    stage: Stage::Exec,
                    errno: libc::EACCES,
                },
                126,
            ),
            (
                TerminationReason::Denied {
                    mechanism: "policy".into(),
                },
                126,
            ),
            (
                TerminationReason::RuntimeError {
                    message: "test".into(),
                },
                125,
            ),
            (TerminationReason::Oom, 137),
            (TerminationReason::Revoked, 137),
        ];
        for (reason, code) in cases {
            assert_eq!(reason.exit_code(), code, "{reason:?}");
        }
    }

    #[test]
    fn signals_do_not_claim_unobserved_enforcement_events() {
        for signal in [libc::SIGSYS, libc::SIGXCPU] {
            assert_eq!(
                TerminationReason::from(LaunchReason::Signaled { signal }),
                TerminationReason::Signaled { signal },
            );
        }
    }

    #[test]
    fn reserved_termination_reasons_are_serializable() {
        assert_eq!(
            serde_json::to_value(TerminationReason::Revoked).unwrap()["kind"],
            "revoked"
        );
        assert_eq!(
            serde_json::to_value(TerminationReason::CpuLimit).unwrap()["kind"],
            "cpu_limit"
        );
    }

    #[test]
    fn infrastructure_failure_does_not_claim_confirmed_reaping() {
        let mut failed = vec![JobState::Accepted, JobState::Prepared, JobState::Running];
        record_terminal(
            &mut failed,
            &TerminationReason::RuntimeError {
                message: "cleanup failed".into(),
            },
            false,
        );
        assert_eq!(failed.last(), Some(&JobState::RuntimeError));
        assert!(!failed.contains(&JobState::Reaped));
        let mut successful = vec![JobState::Accepted, JobState::Prepared, JobState::Running];
        record_terminal(
            &mut successful,
            &TerminationReason::Exited { code: 0 },
            true,
        );
        assert_eq!(&successful[3..], &[JobState::Exited, JobState::Reaped]);
    }

    fn test_backend_and_snapshot() -> Option<(ExecBackend, Arc<PolicySnapshot>)> {
        let probe = crate::capabilities::probe().unwrap();
        if !probe.namespace_ok || !probe.nnp_ok || !probe.seccomp_ok {
            eprintln!("SKIP reason=lifecycle ownership test requires namespace/NNP/seccomp");
            return None;
        }
        let libraries = if cfg!(target_arch = "aarch64") {
            "/usr/lib"
        } else {
            "/usr/lib64"
        };
        let snapshot = crate::policy::PolicyCompiler::new(None)
            .compile_source(
                "lifecycle-ownership",
                &format!(
                    r#"schema=1
abi_required=1
landlock="auto"
[fs]
readonly=["/usr/bin", "{libraries}"]
backend="plain"
tmp="host"
[net]
mode="host"
[limits]
timeout="10s"
max_output_bytes=1024
[degrade]
allow=["no_cgroup"]
"#
                ),
                &crate::policy::CompileContext {
                    workspace: "/".into(),
                    job_scratch: "/tmp".into(),
                    home: "/tmp".into(),
                    uid: unsafe { libc::geteuid() },
                },
                None,
            )
            .unwrap();
        Some((ExecBackend::new(probe).unwrap(), Arc::new(snapshot)))
    }

    fn await_running(handle: &JobHandle) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while handle.pid().is_none() {
            assert!(Instant::now() < deadline, "job never started: {handle:?}");
            assert_ne!(handle.state(), JobState::Reaped, "{handle:?}");
            thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn backend_identity_prevents_foreign_plan_wait_and_termination() {
        let Some((first, snapshot)) = test_backend_and_snapshot() else {
            return;
        };
        let second = ExecBackend::new(first.probe.clone()).unwrap();
        let prepared = first
            .prepare(&JobSpec::new(snapshot.clone(), ["/bin/true"]))
            .unwrap();
        assert!(matches!(
            second.execute(prepared),
            Err(ExecutionError::WrongBackend)
        ));
        let job = first
            .execute(
                first
                    .prepare(&JobSpec::new(snapshot, ["/bin/sleep", "5"]))
                    .unwrap(),
            )
            .unwrap();
        await_running(&job);
        assert!(matches!(
            second.wait(&job, Duration::ZERO),
            Err(ExecutionError::WrongBackend)
        ));
        assert!(matches!(
            second.terminate(job.id(), TerminationReason::Killed),
            Err(ExecutionError::UnknownJob)
        ));
        assert!(matches!(
            first.terminate(job.id(), TerminationReason::Timeout),
            Err(ExecutionError::InvalidTermination)
        ));
        first
            .terminate(job.id(), TerminationReason::Killed)
            .unwrap();
        assert_eq!(
            first.wait(&job, Duration::from_secs(3)).unwrap().reason,
            TerminationReason::Killed
        );
        first.shutdown().unwrap();
        second.shutdown().unwrap();
    }

    #[test]
    fn queued_cancellation_never_claims_to_have_run_or_spawns_a_process() {
        let Some((backend, snapshot)) = test_backend_and_snapshot() else {
            return;
        };
        let first = backend
            .execute(
                backend
                    .prepare(&JobSpec::new(snapshot.clone(), ["/bin/sleep", "5"]))
                    .unwrap(),
            )
            .unwrap();
        await_running(&first);
        let queued = backend
            .execute(
                backend
                    .prepare(&JobSpec::new(snapshot, ["/bin/true"]))
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(queued.state(), JobState::Prepared);
        assert!(matches!(
            backend.wait(&queued, Duration::from_millis(10)),
            Err(ExecutionError::WaitTimeout)
        ));
        assert_eq!(queued.state(), JobState::Prepared);
        backend
            .terminate(queued.id(), TerminationReason::Revoked)
            .unwrap();
        backend
            .terminate(first.id(), TerminationReason::Killed)
            .unwrap();
        let result = backend.wait(&queued, Duration::from_secs(3)).unwrap();
        assert_eq!(result.reason, TerminationReason::Revoked);
        assert_eq!(result.pid, None);
        assert!(!result.state_history.contains(&JobState::Running));
        backend.shutdown().unwrap();
    }

    #[test]
    fn shutdown_reports_infrastructure_failure_after_failed_handle_is_released() {
        let Some((backend, snapshot)) = test_backend_and_snapshot() else {
            return;
        };
        let mut prepared = backend
            .prepare(&JobSpec::new(snapshot.clone(), ["/bin/true"]))
            .unwrap();
        // Internal fault injection: replacing the compiled plan with a pending
        // one forces a launcher infrastructure refusal before any spawn.
        prepared.plan = PreparedPlan::Exec(Box::new(
            LaunchPlan::prepare(snapshot, LaunchSpec::new(["/bin/true"])).unwrap(),
        ));
        let handle = backend.execute(prepared).unwrap();
        let id = handle.id();
        let result = backend.wait(&handle, Duration::from_secs(3)).unwrap();
        assert!(matches!(
            result.reason,
            TerminationReason::RuntimeError { .. }
        ));
        assert!(!result.reaped);
        assert_eq!(handle.state(), JobState::RuntimeError);
        drop(handle);
        assert!(
            matches!(backend.shutdown(), Err(ExecutionError::ShutdownFailed { jobs, collector_failed: false }) if jobs == vec![id])
        );
    }

    #[test]
    fn payload_exit_and_confirmed_setup_failure_do_not_fail_shutdown() {
        let Some((backend, snapshot)) = test_backend_and_snapshot() else {
            return;
        };
        let exited = backend
            .run(JobSpec::new(snapshot.clone(), ["/bin/false"]))
            .unwrap();
        assert_eq!(exited.reason, TerminationReason::Exited { code: 1 });
        assert!(exited.reaped);
        let mut bad_cwd = JobSpec::new(snapshot, ["/bin/true"]);
        bad_cwd.cwd = Some("/hypershell-cwd-that-does-not-exist".into());
        let failed = backend.run(bad_cwd).unwrap();
        assert!(matches!(
            failed.reason,
            TerminationReason::SetupFailed {
                stage: Stage::Chdir,
                ..
            }
        ));
        assert!(failed.reaped);
        backend.shutdown().unwrap();
    }
}
