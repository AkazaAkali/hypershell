//! Linux implementation of the portable backend contract.

use crate::{
    capabilities::{self, NetMode, ProbeReport},
    enforcement::{
        CgroupResourceLimits, LaunchControl, LaunchError, LaunchPlan, LaunchReason, LaunchSpec,
        Launcher, Stage,
    },
};
use hypershell_core::{
    backend::{
        Backend, BackendDescriptor, BackendProbe, Boundary, ControlSupport, PreparationReport,
        PreparedTask, TaskControl, TaskOutcome, EXPANSION_CONTROL,
    },
    execution::{CleanupScope, ExecutionError, JobSpec, TerminationReason},
};
use hypershell_gateway::managed_proxy::{ManagedProxyJob, ProxyProcessLease};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

static NEXT_JOB_ID: AtomicU64 = AtomicU64::new(1);

pub struct LinuxBackend {
    probe: ProbeReport,
    launcher: Arc<Launcher>,
    denials: std::sync::Mutex<Option<Arc<dyn crate::DenialObserver>>>,
    _proxy_process_lease: ProxyProcessLease,
}

impl LinuxBackend {
    pub fn new() -> Result<Self, ExecutionError> {
        let probe = capabilities::probe().map_err(|error| {
            std::io::Error::other(format!("native capability probe failed: {error}"))
        })?;
        let launcher = Arc::new(Launcher::new()?);
        let _proxy_process_lease = ProxyProcessLease::acquire();
        Ok(Self {
            probe,
            launcher,
            denials: Default::default(),
            _proxy_process_lease,
        })
    }
}

impl LinuxBackend {
    /// Attach only to the next prepared job. A reusable backend must never
    /// deliver a later job's decisions to a previous audit destination.
    pub fn with_denial_audit(mut self, recorder: Arc<dyn crate::DenialObserver>) -> Self {
        self.denials = std::sync::Mutex::new(Some(recorder));
        self
    }

    fn validate_job(job: &JobSpec) -> Result<Option<CgroupResourceLimits>, ExecutionError> {
        if job.pool.is_some() {
            return Err(ExecutionError::Unsupported(
                "reusable Python pools and warm templates are deferred".into(),
            ));
        }
        CgroupResourceLimits::for_job(
            &job.snapshot.declaration().resources,
            job.resources,
            job.snapshot
                .task_policy()
                .is_some_and(|task| task.pid_private),
        )
        .map_err(backend_error)
    }

    fn probe_options(&self, external_resources: bool) -> Result<BackendProbe, ExecutionError> {
        let probe = &self.probe;
        let managed_network = probe.namespaces.network && probe.seccomp_ok;
        let controls = [
            ("identity", supported(probe.namespaces.user && probe.nnp_ok)),
            ("filesystem", supported(probe.namespaces.mount)),
            // Carve-outs nested in added writable grants are read-only bind
            // mounts over the parent, so Job additions need the mount view.
            (EXPANSION_CONTROL, supported(probe.namespaces.mount)),
            (
                "isolation",
                supported(probe.namespaces.user && probe.namespaces.mount),
            ),
            ("capabilities.linux", supported(probe.namespace_ok)),
            ("syscalls", supported(probe.seccomp_ok)),
            ("network", supported(managed_network)),
            ("resources", ControlSupport::Partial),
            ("execution", ControlSupport::Unsupported),
            ("workspace", ControlSupport::Unsupported),
            ("secrets", ControlSupport::Unsupported),
            ("audit", ControlSupport::Unsupported),
            ("updates", ControlSupport::Unsupported),
        ];
        let mut blockers = Vec::new();
        for (available, requirement) in [
            (probe.namespace_ok, "user and mount namespace"),
            (probe.nnp_ok, "no_new_privs"),
            (probe.seccomp_ok, "seccomp"),
            (
                probe.cgroup_writable || external_resources,
                "cgroup v2 lifecycle delegation",
            ),
        ] {
            if !available {
                let stage = match requirement {
                    "user and mount namespace" => "namespace",
                    "no_new_privs" => "no_new_privs",
                    "seccomp" => "seccomp_filter",
                    _ => "cgroup",
                };
                let error = probe.issues.iter().find(|issue| issue.stage == stage);
                blockers.push(match error {
                    Some(error) => format!("{requirement} unavailable ({})", error.error),
                    None => format!("{requirement} unavailable"),
                });
            }
        }
        let mut details = json!(probe);
        details["resource_mode"] = json!(if external_resources {
            "external"
        } else {
            "required"
        });
        details["default_network_mode"] = json!(NetMode::Host);
        details["network_modes"] = if managed_network {
            json!(["offline", "proxy"])
        } else {
            json!([])
        };
        details["proxy_backends"] = if managed_network {
            json!(hypershell_gateway::managed_proxy::available_backends())
        } else {
            json!([])
        };
        Ok(BackendProbe {
            controls: controls
                .into_iter()
                .map(|(name, state)| (name.into(), state))
                .collect(),
            blockers,
            details,
        })
    }
}

fn supported(available: bool) -> ControlSupport {
    if available {
        ControlSupport::Native
    } else {
        ControlSupport::Unsupported
    }
}

impl Backend for LinuxBackend {
    fn supports_output_streaming(&self) -> bool {
        true
    }

    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: "linux.process",
            boundary: Boundary::Process,
            cleanup_scope: CleanupScope::ProcessTree,
        }
    }

    fn probe(&self) -> Result<BackendProbe, ExecutionError> {
        self.probe_options(false)
    }
    fn probe_for_policy(
        &self,
        policy: &hypershell_core::policy::PolicySnapshot,
    ) -> Result<BackendProbe, ExecutionError> {
        self.probe_options(
            policy.declaration().resources.mode == hypershell_policy::v1::ResourceMode::External,
        )
    }

    fn preflight_credentials(&self, job: &JobSpec) -> Result<(), ExecutionError> {
        Self::validate_job(job)?;
        let task = job
            .snapshot
            .task_policy()
            .ok_or(ExecutionError::WrongBackend)?;
        // The grant cannot set PATH. Reuse candidate construction on a
        // disposable spec without probing executables or starting a proxy.
        let mut spec = LaunchSpec::new(job.argv.clone());
        spec.resources = job.resources;
        spec.cwd = job.cwd.clone();
        spec.prepare_task_command(task).map_err(backend_error)?;
        Ok(())
    }

    fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        let cgroup_limits = Self::validate_job(job)?;
        let mut spec = match &job.python {
            Some(python) => crate::worker::launch_spec(python).map_err(backend_error)?,
            None => LaunchSpec::new(job.argv.clone()),
        };
        spec.resources = job.resources;
        spec.cwd = job.cwd.clone();
        spec.env = job.env.clone();
        spec.stdin = job.stdin.clone();
        if let Some(network) = job
            .snapshot
            .declaration()
            .network
            .as_ref()
            .filter(|network| !network.is_offline())
        {
            let container_id = format!(
                "hypershell-{}-{}",
                job.snapshot.generation(),
                NEXT_JOB_ID.fetch_add(1, Ordering::Relaxed)
            );
            let managed = ManagedProxyJob::prepare(
                network,
                container_id,
                job.snapshot.declaration().audit.record_allowed,
            )
            .map_err(network_error)?;
            for (key, value) in managed.env() {
                spec.env.insert(key.clone(), value.clone());
            }
            spec.managed_network = Some(managed);
        }
        let plan = LaunchPlan::prepare_with_limits(Arc::clone(&job.snapshot), spec, cgroup_limits)
            .map_err(backend_error)?;
        let plan = match &job.python {
            Some(python) => plan.with_worker_packet(python).map_err(backend_error)?,
            None => plan,
        };
        let mut plan = plan
            .compile_enforcement(&self.probe)
            .map_err(backend_error)?;
        if job.interactive_stdio && plan.inherits_procfs() {
            return Err(ExecutionError::Unsupported(
                "inherited procfs requires noninteractive fixed-process-group cleanup".into(),
            ));
        }
        let controls: BTreeMap<_, _> = self.probe_for_policy(&job.snapshot)?.controls;
        let mut details = json!(plan.enforcement_report());
        if job.python.is_some() {
            details["python_worker"] = crate::worker::definition();
        }
        let report = PreparationReport {
            backend: self.descriptor().id,
            cleanup_scope: self.descriptor().cleanup_scope,
            controls,
            details,
        };
        if let Some(audit) = self.denials.lock().ok().and_then(|mut slot| slot.take()) {
            let policy = &job.snapshot.declaration().audit;
            if !policy.should_record_denied() {
                audit.unavailable("disabled by audit policy".into());
            } else if !self.probe.listener_ok {
                audit.unavailable(format!(
                    "NEW_LISTENER unavailable: {:?}",
                    self.probe.listener_errno
                ));
            } else {
                plan.denials = Some(audit);
            }
        }
        Ok(Box::new(LinuxTask {
            launcher: Arc::clone(&self.launcher),
            plan,
            report,
        }))
    }
}

struct LinuxTask {
    launcher: Arc<Launcher>,
    plan: LaunchPlan,
    report: PreparationReport,
}

impl fmt::Debug for LinuxTask {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LinuxTask")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

impl PreparedTask for LinuxTask {
    fn report(&self) -> &PreparationReport {
        &self.report
    }

    fn effective_policy(&self) -> &Value {
        self.plan.effective_policy()
    }

    fn execute(self: Box<Self>, control: Arc<TaskControl>) -> Result<TaskOutcome, ExecutionError> {
        let control = Arc::new(LaunchControl::for_task(control));
        let ingress = self.plan.ingress.clone();
        let network_audit_handle = self
            .plan
            .managed_network
            .as_ref()
            .map(ManagedProxyJob::audit_handle);
        let execution = self
            .launcher
            .execute_controlled(self.plan, Arc::clone(&control))
            .map_err(backend_error);
        let network_audit = network_audit_handle
            .map(|capture| {
                capture
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone()
            })
            .unwrap_or_default();
        let outcome = execution?;
        let reason = portable_reason(outcome.reason);
        // Ready plus exec confirmation establishes that the child verified
        // all five capability sets before launching the executable.
        let exec_confirmed = control.started_pid().is_some();
        let verified_capabilities =
            exec_confirmed.then(|| &self.report.details["capability_target"]);
        let applied_hostname = exec_confirmed.then(|| &self.report.details["requested_hostname"]);
        let mut details = json!({
            "used_clone3": outcome.used_clone3,
            "cgroup_stats": outcome.cgroup_stats,
            "capabilities_verified_before_exec": verified_capabilities,
            "resource_limits_installed": exec_confirmed && self.report.details["resource_limits_enforced"] == true,
            "applied_hostname": applied_hostname,
        });
        if exec_confirmed {
            if let Some(setup) = self.report.resource_setup_after_exec() {
                details["resource_setup"] = setup;
            }
        }
        if let Some(history) = ingress {
            details["network_ingress"] = json!(*history.lock().unwrap());
        }
        details["network_proxy_audit"] = json!(network_audit.entries);
        details["network_proxy_audit_errors"] = json!(network_audit.errors);
        Ok(TaskOutcome {
            pid: (outcome.pid != 0).then_some(outcome.pid),
            reason,
            exit_code: outcome.exit_code,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            elapsed: outcome.elapsed,
            queue_duration: outcome.queue_duration,
            cleanup_completed: true,
            details,
        })
    }

    fn discard(self: Box<Self>) -> Result<(), ExecutionError> {
        self.plan.discard_prepared().map_err(backend_error)
    }
}

pub(crate) fn portable_reason(reason: LaunchReason) -> TerminationReason {
    match reason {
        LaunchReason::Exited { code } => TerminationReason::Exited { code },
        LaunchReason::Signaled { signal } => TerminationReason::Signaled { signal },
        LaunchReason::SetupFailed { stage, errno } => TerminationReason::SetupFailed {
            stage: portable_stage(stage),
            errno,
        },
        LaunchReason::TimedOut => TerminationReason::Timeout,
        LaunchReason::Killed => TerminationReason::Killed,
        LaunchReason::Revoked => TerminationReason::Revoked,
        LaunchReason::Oom => TerminationReason::Oom,
        LaunchReason::OutputLimit => TerminationReason::OutputLimit,
    }
}

fn portable_stage(stage: Stage) -> hypershell_core::backend::Stage {
    use hypershell_core::backend::Stage as Portable;
    match stage {
        Stage::ParentDeathSignal => Portable::ParentDeathSignal,
        Stage::ParentCheck => Portable::ParentCheck,
        Stage::Chdir => Portable::Chdir,
        Stage::NoNewPrivs => Portable::NoNewPrivs,
        Stage::Landlock => Portable::Landlock,
        Stage::Seccomp => Portable::Seccomp,
        Stage::Ready => Portable::Ready,
        Stage::Go => Portable::Go,
        Stage::CloseFds => Portable::CloseFds,
        Stage::Exec => Portable::Exec,
        Stage::CgroupAttach => Portable::CgroupAttach,
        Stage::Protocol => Portable::Protocol,
        Stage::Signals => Portable::Signals,
        Stage::ProcessGroup => Portable::ProcessGroup,
        Stage::Stdio => Portable::Stdio,
        Stage::Namespace => Portable::Namespace,
        Stage::ScriptPath => Portable::ScriptPath,
        Stage::Credentials => Portable::Credentials,
        Stage::Capabilities => Portable::Capabilities,
        Stage::ResourceLimits => Portable::ResourceLimits,
        Stage::ProcfsMount => Portable::ProcfsMount,
    }
}

fn backend_error(error: LaunchError) -> ExecutionError {
    match error {
        LaunchError::InvalidPlan(message) => ExecutionError::Rejected(message),
        LaunchError::Unsupported(message) => ExecutionError::Unsupported(message.into()),
        LaunchError::ExecutableNotFound => ExecutionError::ExecutableNotFound,
        LaunchError::ExecutableDenied => ExecutionError::ExecutableDenied,
        LaunchError::Io(error) => error.into(),
        LaunchError::WorkerStopped => ExecutionError::WorkerStopped,
    }
}

fn network_error(error: hypershell_gateway::managed_proxy::NetworkError) -> ExecutionError {
    match error {
        hypershell_gateway::managed_proxy::NetworkError::Io(error) => ExecutionError::Io(error),
        error => ExecutionError::Unsupported(format!("managed network: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_limits_are_rejected_before_proxy_allocation() {
        use hypershell_core::policy::{CompileContext, PolicyCompiler};

        let root = std::env::temp_dir().canonicalize().unwrap();
        let context = CompileContext {
            workspace: root.clone(),
            job_scratch: root,
            agent_root: Default::default(),
            uid: unsafe { libc::geteuid() },
        };
        let snapshot = PolicyCompiler::new(None)
            .compile_source(
                "proxy-limits",
                include_str!("../../../tests/linux-network-proxy-local.toml"),
                &context,
                None,
            )
            .unwrap();
        assert!(!snapshot
            .declaration()
            .network
            .as_ref()
            .unwrap()
            .is_offline());
        let backend = LinuxBackend::new().unwrap();
        let mut job = JobSpec::new(Arc::new(snapshot), ["/bin/true"]);
        job.resources.max_memory_bytes = Some(1);
        // A proxy container ID is allocated immediately before proxy setup.
        let next_id = NEXT_JOB_ID.load(Ordering::Relaxed);
        assert!(
            matches!(backend.prepare(&job), Err(ExecutionError::Rejected(message))
            if message.contains("max_memory_bytes"))
        );
        assert_eq!(NEXT_JOB_ID.load(Ordering::Relaxed), next_id);
    }

    #[test]
    fn probe_resource_mode_preserves_observations_and_required_controls() {
        let launcher = Arc::new(Launcher::new().unwrap());
        for writable in [false, true] {
            for seccomp_ok in [false, true] {
                let probe = ProbeReport {
                    abi: None,
                    namespace_ok: true,
                    namespaces: Default::default(),
                    landlock_ok: false,
                    nnp_ok: true,
                    seccomp_ok,
                    listener_ok: false,
                    listener_errno: None,
                    cgroup_writable: writable,
                    cgroup_delegated_path: None,
                    wsl2: false,
                    ptrace_scope: None,
                    issues: Vec::new(),
                };
                let backend = LinuxBackend {
                    probe: probe.clone(),
                    launcher: Arc::clone(&launcher),
                    denials: Default::default(),
                    _proxy_process_lease: ProxyProcessLease::acquire(),
                };
                let required = backend.probe().unwrap();
                let external = backend.probe_options(true).unwrap();
                assert_eq!(required.details["resource_mode"], "required");
                assert_eq!(external.details["resource_mode"], "external");
                for report in [&required, &external] {
                    for (key, value) in serde_json::to_value(&probe).unwrap().as_object().unwrap() {
                        assert_eq!(&report.details[key], value, "{key}");
                    }
                    assert_eq!(
                        report
                            .blockers
                            .iter()
                            .any(|item| item.starts_with("seccomp")),
                        !seccomp_ok
                    );
                }
                assert_eq!(required.controls, external.controls);
                assert_eq!(
                    required
                        .blockers
                        .iter()
                        .any(|item| item.starts_with("cgroup")),
                    !writable
                );
                assert!(!external
                    .blockers
                    .iter()
                    .any(|item| item.starts_with("cgroup")));
            }
        }
    }
}
