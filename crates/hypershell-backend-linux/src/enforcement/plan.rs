use super::{
    cgroup::{CgroupLease, CgroupResourceLimits},
    namespace::RuntimeReadOnlyRoot,
    resource_budget::ResourceBudget,
    terminal::TerminalLease,
    LaunchError, LaunchSpec, Stage,
};
use crate::{
    capabilities::{
        assess, CapabilityAssessment, CapabilityRequirements, LandlockMode, NamespaceObservations,
        NetMode, ProbeReport, Readiness,
    },
    filesystem,
    policy::PolicySnapshot,
};
use hypershell_gateway::managed_proxy::ManagedProxyJob;
use hypershell_policy::v1::ResourceMode;
use serde::Serialize;
use std::{
    ffi::{CStr, CString, OsString},
    fs::{self, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

/// Low-level cgroup transport descriptors. Production plans create their own
/// private managed leaf; external targets cannot substitute limit enforcement.
#[derive(Debug)]
pub struct CgroupTarget {
    pub(super) directory: OwnedFd,
    pub(super) procs: OwnedFd,
}

impl CgroupTarget {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let directory = super::internal_fd(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(path)?
                .into(),
        )?;
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: a valid live directory descriptor and writable statfs storage.
        if unsafe { libc::fstatfs(directory.as_raw_fd(), stat.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful fstatfs initialized stat.
        if unsafe { stat.assume_init() }.f_type != 0x6367_7270 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cgroup target is not cgroup v2",
            ));
        }
        // SAFETY: the directory remains alive and the static name is NUL terminated.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                c"cgroup.procs".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a fresh uniquely owned descriptor.
        let procs = super::internal_fd(unsafe { OwnedFd::from_raw_fd(fd) })?;
        Ok(Self { directory, procs })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockRuleSpec {
    pub path: PathBuf,
    pub writable: bool,
}

/// One directory grant after nested-mount screening.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DirectoryGrantReport {
    pub path: String,
    /// Submounts present under this grant at preparation, excluding the grant itself.
    pub nested_mount_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FilesystemAliasReport {
    pub path: String,
    pub target: String,
    pub access: &'static str,
    pub presentation: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OptionalReadOnlyReport {
    pub active: Vec<String>,
    pub skipped_missing: Vec<String>,
}

/// Parent compilation evidence, not proof that a child has installed it.
/// Actual restrict/filter installation errors are reported before exec.
#[derive(Debug, Clone, Serialize)]
pub struct KernelEnforcementReport {
    pub filesystem_isolation: &'static str,
    pub network_mode: NetMode,
    pub network_ingress: String,
    pub network_proxy: Option<serde_json::Value>,
    pub namespace_views: NamespaceObservations,
    pub requested_hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub procfs_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_cleanup: Option<serde_json::Value>,
    /// Required values checked in the confined child before it becomes ready.
    pub no_new_privileges_required: bool,
    pub capability_target: Vec<&'static str>,
    pub identity: serde_json::Value,
    /// Directory grants clone and tighten their mounted subtree. Always true
    /// for a compiled Linux namespace plan.
    pub directory_grants_recursive: bool,
    pub direct_script_paths: &'static str,
    pub directory_grants: Vec<DirectoryGrantReport>,
    pub filesystem_aliases: Vec<FilesystemAliasReport>,
    pub filesystem_read_only_if_exists: OptionalReadOnlyReport,
    pub filesystem_deny: serde_json::Value,
    pub filesystem_devices: serde_json::Value,
    pub landlock_mode: LandlockMode,
    pub landlock_enabled: bool,
    pub landlock_reason: Option<String>,
    pub observed_abi: u32,
    pub enforced_abi: u32,
    pub assessment: CapabilityAssessment,
    pub outer_listener_conflict: bool,
    pub seccomp_instructions: usize,
    pub resource_limits_enforced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_setup: Option<serde_json::Value>,
    pub cgroup_limits: CgroupResourceLimits,
    #[serde(serialize_with = "serialize_optional_limit")]
    pub open_files_max: u64,
    pub resource_budget: serde_json::Value,
    pub disk_quota: serde_json::Value,
    pub syscall_rules: serde_json::Value,
}

/// Owns every byte and fd needed by the child. Raw argv/envp pointer arrays are
/// formed only on the launcher thread, immediately before fork, from this data.
#[derive(Debug)]
pub struct LaunchPlan {
    pub(super) snapshot: Arc<PolicySnapshot>,
    pub(super) executable: CString,
    pub(super) task_executables: Vec<CString>,
    /// Policy opt-in for launching a #! script through its interpreter.
    pub(super) script_interpret: bool,
    pub(super) umask: Option<libc::mode_t>,
    pub(super) argv: Vec<CString>,
    pub(super) envp: Vec<CString>,
    pub(super) cwd: CString,
    pub(super) keep_fds: Vec<OwnedFd>,
    pub(super) worker_packet: Option<crate::worker::WorkerPacket>,
    pub(super) cgroup: Option<CgroupTarget>,
    pub(super) managed_cgroup: Option<CgroupLease>,
    pub(super) open_files_max: Option<u64>,
    pub(super) resource_budget: Option<ResourceBudget>,
    pub(super) filesystem: Option<filesystem::PreparedFilesystem>,
    pub(super) namespace: Option<super::namespace::NamespacePlan>,
    pub(super) terminal: Option<TerminalLease>,
    pub(super) separate_groups: bool,
    pub(super) stdin: Option<Vec<u8>>,
    pub(crate) ingress: Option<crate::network_bridge::ingress::History>,
    cgroup_limits: Option<CgroupResourceLimits>,
    pub(crate) managed_network: Option<ManagedProxyJob>,
    landlock_rules: Vec<LandlockRuleSpec>,
    pub(super) landlock_fd: Option<OwnedFd>,
    pub(crate) denials: Option<Arc<dyn crate::DenialObserver>>,
    pub(super) seccomp: Vec<libc::sock_filter>,
    pub(super) effective: serde_json::Value,
    pub(super) enforcement_ready: bool,
    enforcement_report: Option<KernelEnforcementReport>,
    #[cfg(test)]
    pub(super) test_unconfined: bool,
    pub(super) inject_failure: Option<Stage>,
    pub(super) setup_timeout: Duration,
    #[cfg(test)]
    pub(super) close_range_errno: Option<i32>,
}

impl LaunchPlan {
    pub(super) fn private_session(&self) -> bool {
        self.terminal.is_some() || self.separate_groups
    }

    pub fn prepare(snapshot: Arc<PolicySnapshot>, spec: LaunchSpec) -> Result<Self, LaunchError> {
        let cgroup_limits = CgroupResourceLimits::for_job(
            &snapshot.declaration().resources,
            spec.resources,
            snapshot.task_policy().is_some_and(|task| task.pid_private),
        )?;
        Self::prepare_with_limits(snapshot, spec, cgroup_limits)
    }

    // The adapter resolves limits before allocating the managed proxy.
    pub(crate) fn prepare_with_limits(
        snapshot: Arc<PolicySnapshot>,
        mut spec: LaunchSpec,
        cgroup_limits: Option<CgroupResourceLimits>,
    ) -> Result<Self, LaunchError> {
        if snapshot.process().interactive() && spec.terminal.is_none() {
            return Err(LaunchError::Unsupported(
                "interactive policy requires an exclusively allocated PTY; IPC/SDK terminal transport is not implemented",
            ));
        }
        if !snapshot.process().interactive() && spec.terminal.is_some() {
            return Err(invalid(
                "terminal requires process.interactive=true in the policy",
            ));
        }
        if spec.terminal.is_some() && spec.stdin.is_some() {
            return Err(invalid(
                "stdin cannot be combined with an interactive terminal",
            ));
        }
        let (executable, task_executables, script_interpret, umask) =
            if let Some(policy) = snapshot.task_policy() {
                let candidates = spec.prepare_task_command(policy)?;
                let executable = candidates[0].clone();
                let candidates = candidates
                    .iter()
                    .map(|path| cstring(path.as_os_str().as_bytes(), "executable contains NUL"))
                    .collect::<Result<_, _>>()?;
                (
                    executable,
                    candidates,
                    policy.interpret_scripts,
                    Some(policy.umask),
                )
            } else {
                (spec.resolve_command(&snapshot)?, Vec::new(), false, None)
            };
        let cwd = spec.cwd.as_ref().unwrap();
        let env = &spec.env;
        let argv = spec
            .argv
            .iter()
            .map(|value| cstring(value.as_bytes(), "argv contains NUL"))
            .collect::<Result<Vec<_>, _>>()?;
        let envp = env
            .iter()
            .map(|(key, value)| {
                let mut bytes = key.as_bytes().to_vec();
                bytes.push(b'=');
                bytes.extend_from_slice(value.as_bytes());
                cstring(&bytes, "environment contains NUL")
            })
            .collect::<Result<Vec<_>, _>>()?;
        if spec.keep_fds.iter().any(|fd| fd.as_raw_fd() < 3) {
            return Err(invalid(
                "keep_fds must not take ownership of stdin/stdout/stderr",
            ));
        }
        let mut landlock_rules = Vec::new();
        for (paths, writable) in [
            (snapshot.fs().readonly(), false),
            (snapshot.fs().writable(), true),
        ] {
            landlock_rules.extend(
                paths
                    .iter()
                    .cloned()
                    .map(|path| LandlockRuleSpec { path, writable }),
            );
        }
        Ok(Self {
            snapshot,
            executable: cstring(executable.as_os_str().as_bytes(), "executable contains NUL")?,
            task_executables,
            script_interpret,
            umask,
            argv,
            envp,
            cwd: cstring(cwd.as_os_str().as_bytes(), "cwd contains NUL")?,
            keep_fds: spec.keep_fds,
            worker_packet: None,
            cgroup: spec.cgroup,
            managed_cgroup: None,
            open_files_max: None,
            resource_budget: None,
            filesystem: None,
            namespace: None,
            separate_groups: false,
            terminal: spec
                .terminal
                .map(|terminal| {
                    terminal
                        .claim()
                        .map_err(|error| invalid(&error.to_string()))
                })
                .transpose()?,
            stdin: spec.stdin,
            ingress: None,
            cgroup_limits,
            managed_network: spec.managed_network,
            landlock_rules,
            landlock_fd: None,
            denials: None,
            seccomp: Vec::new(),
            effective: serde_json::Value::Null,
            enforcement_ready: false,
            enforcement_report: None,
            #[cfg(test)]
            test_unconfined: false,
            inject_failure: None,
            setup_timeout: Duration::from_secs(3),
            #[cfg(test)]
            close_range_errno: None,
        })
    }

    /// Retain one sealed, backend-owned request until the fixed Python bootstrap.
    pub(crate) fn with_worker_packet(
        mut self,
        job: &hypershell_core::execution::PythonJob,
    ) -> Result<Self, LaunchError> {
        let packet =
            crate::worker::WorkerPacket::new(job, &self.envp, self.snapshot.workspace_root())?;
        self.argv
            .push(CString::new(packet.fd().to_string()).expect("numeric descriptor"));
        // The bootstrap restores the effective environment after closing the
        // packet, so dynamic loader/environment hooks cannot run before it.
        self.envp.clear();
        self.worker_packet = Some(packet);
        Ok(self)
    }

    /// Compile supported kernel policy and resource limits in the parent. No caller thread
    /// is restricted. Successful child installation is still mandatory.
    pub fn compile_enforcement(self, probe: &ProbeReport) -> Result<Self, LaunchError> {
        self.compile_for_stdio(probe, false)
    }

    pub(crate) fn compile_for_stdio(
        mut self,
        probe: &ProbeReport,
        interactive: bool,
    ) -> Result<Self, LaunchError> {
        self.validate_enforcement_scope()?;
        let task = self.snapshot.task_policy().ok_or(LaunchError::Unsupported(
            "Linux backend requires a v1 task policy",
        ))?;
        let declaration = self.snapshot.declaration();
        let resource_mode = declaration.resources.mode;
        let external_resources = resource_mode == ResourceMode::External;
        crate::kernel_compat::initialize();
        let inherited_procfs = external_resources
            && !task.pid_private
            && self
                .snapshot
                .fs()
                .readonly()
                .iter()
                .any(|path| path == std::path::Path::new("/proc"));
        if inherited_procfs && (interactive || self.terminal.is_some()) {
            return Err(LaunchError::Unsupported(
                "external resources with inherited PID and read-only /proc require noninteractive execution",
            ));
        }
        if external_resources && !(task.pid_private || inherited_procfs) {
            return Err(LaunchError::Unsupported(
                "external resources require a private PID namespace or an explicit read-only /proc grant with inherited PID",
            ));
        }
        let net_mode = match &declaration.network {
            None => NetMode::Host,
            Some(network) if network.is_offline() => NetMode::None,
            Some(_) => NetMode::Proxy,
        };
        if net_mode == NetMode::Proxy && self.managed_network.is_none() {
            return Err(LaunchError::InvalidPlan(
                "managed proxy mode has no prepared policy".into(),
            ));
        }
        // Decide before compiling the namespace and seccomp filter. Only a
        // successfully leased PTY grants job control. Otherwise keep capture.
        if interactive
            && self.terminal.is_none()
            && self.stdin.is_none()
            && self.snapshot.limits().max_output_bytes().is_none()
            && net_mode == NetMode::Host
        {
            self.terminal = super::terminal::TerminalIo::new(24, 80)
                .and_then(|terminal| terminal.claim())
                .ok();
        }
        let namespace_flags = super::namespace::NamespacePlan::task_flags(
            task,
            matches!(net_mode, NetMode::None | NetMode::Proxy),
        );
        let namespace_views = NamespaceObservations {
            user: true,
            mount: true,
            pid: namespace_flags & libc::CLONE_NEWPID != 0,
            network: namespace_flags & libc::CLONE_NEWNET != 0,
            ipc: namespace_flags & libc::CLONE_NEWIPC != 0,
            uts: namespace_flags & libc::CLONE_NEWUTS != 0,
        };
        let subject = crate::identity::Subject::prepare(&self.snapshot, namespace_flags)?;
        let syscalls = crate::syscalls::for_task(&self.snapshot)?;
        self.separate_groups = !task.pid_private
            && ["setsid", "setpgid"]
                .iter()
                .any(|name| syscalls.session_allowed(name, self.terminal.is_some()));
        let resources = &declaration.resources;
        let cgroup_limits = self.cgroup_limits;
        self.open_files_max = (resources.open_files_max != 0)
            .then(|| file_descriptor_limit(resources.open_files_max))
            .transpose()?;
        self.resource_budget = Some(ResourceBudget::new(resources)?);
        for (name, requested, available) in [
            ("pid", namespace_views.pid, probe.namespaces.pid),
            ("network", namespace_views.network, probe.namespaces.network),
            ("ipc", namespace_views.ipc, probe.namespaces.ipc),
            ("uts", namespace_views.uts, probe.namespaces.uts),
        ] {
            if requested && !available {
                return Err(invalid(&format!(
                    "required {name} namespace is unavailable"
                )));
            }
        }
        let mut filesystem = filesystem::prepare(&self.snapshot)?;
        let runtime_read_only = match self.managed_network.as_ref() {
            Some(network) if network.terminates_tls() => {
                let path = network
                    .ca_runtime_root()
                    .ok_or_else(|| invalid("managed proxy CA runtime root is missing"))?;
                vec![RuntimeReadOnlyRoot {
                    path: path.to_path_buf(),
                }]
            }
            _ => Vec::new(),
        };
        if subject.switched {
            filesystem.set_scratch_owner(subject.uid, subject.gid)?;
        }
        self.filesystem = Some(filesystem);
        if self.cgroup.is_some() {
            return Err(LaunchError::Unsupported(
                "execution requires a fresh private cgroup; external targets cannot supply resource enforcement",
            ));
        }
        validate_cgroup_grants(self.snapshot.fs().writable())?;
        let filesystem = self.filesystem.as_ref().unwrap();
        let mut namespace = super::namespace::NamespacePlan::prepare_task(
            filesystem,
            namespace_flags,
            task.hostname.clone(),
            inherited_procfs,
            &runtime_read_only,
        )?;
        namespace.configure_identity(&subject)?;
        namespace.configure_devices(
            filesystem,
            self.terminal
                .as_ref()
                .and_then(|terminal| terminal.slave.as_ref())
                .map(std::os::fd::AsRawFd::as_raw_fd),
            cgroup_limits.map(|limits| limits.memory_max),
        )?;
        self.namespace = Some(namespace);
        let mut requirements = CapabilityRequirements::for_network_mode(net_mode);
        requirements.ingress = declaration
            .network
            .as_ref()
            .is_some_and(|n| n.allows_ingress());
        if requirements.ingress && !namespace_views.pid {
            return Err(LaunchError::Unsupported(
                "ingress requires a private PID namespace",
            ));
        }
        self.ingress = requirements.ingress.then(Default::default);
        let network_ingress = if requirements.ingress || net_mode == NetMode::Host {
            "allow"
        } else {
            "deny"
        };
        if resource_mode != ResourceMode::Required {
            requirements
                .degrade_allow
                .push(crate::capabilities::Degrade::NoCgroup);
        }
        let mode = requirements.landlock;
        let mut effective_probe = probe.clone();
        // Probe reports are observations, not installation authority. Optional
        // Landlock is selected using a fresh, isolated restrict_self test. Once
        // selected, every compile/install failure remains fatal. Off never
        // queries or installs Landlock during plan compilation.
        if mode != LandlockMode::Off {
            let actual = crate::capabilities::kernel::probe()?;
            effective_probe.abi = actual.abi;
            effective_probe.landlock_ok = actual.landlock_ok;
            effective_probe.nnp_ok = actual.nnp_ok;
            effective_probe.seccomp_ok = actual.seccomp_ok;
            effective_probe.issues.extend(actual.issues);
        }
        let observed = effective_probe.abi.unwrap_or(0);
        let candidate_abi = observed.min(3);
        let enable_landlock = mode != LandlockMode::Off
            && effective_probe.landlock_ok
            && candidate_abi >= requirements.abi_required;
        let abi = if enable_landlock { candidate_abi } else { 0 };
        let landlock_reason = if mode == LandlockMode::Off {
            Some("disabled by policy".to_owned())
        } else if !enable_landlock {
            Some(format!(
                "Landlock unavailable or below requested ABI {}; observed ABI {:?}, implementation supports ABI <= 3",
                requirements.abi_required, effective_probe.abi
            ))
        } else {
            None
        };
        // Assessment must describe the layer we can actually install, not
        // newer features merely supported by the host kernel.
        effective_probe.abi = (candidate_abi > 0).then_some(candidate_abi);
        // Check unrelated requirements before creating any cgroup resources.
        effective_probe.cgroup_writable = true;
        let prerequisites = assess(&effective_probe, &requirements);
        if prerequisites.status == Readiness::FailClosed {
            return Err(invalid(&format!(
                "kernel enforcement refused: {:?}",
                prerequisites.blockers
            )));
        }
        if let Some(limits) = cgroup_limits {
            let lease = CgroupLease::create_limited_for_current_user(limits)?.ok_or(
                LaunchError::Unsupported(
                    "resource limits require current-user cgroup v2 delegation",
                ),
            )?;
            let (directory, procs) = lease.duplicate_target_fds()?;
            self.cgroup = Some(CgroupTarget { directory, procs });
            self.managed_cgroup = Some(lease);
        }
        // Neither probe booleans nor its path confer delegation authority.
        effective_probe.cgroup_writable = self.managed_cgroup.is_some();
        let assessment = assess(&effective_probe, &requirements);
        if assessment.status == Readiness::FailClosed {
            return Err(invalid(&format!(
                "kernel enforcement refused: {:?}",
                assessment.blockers
            )));
        }
        self.namespace.as_mut().unwrap().configure_landlock(abi);
        let filesystem_devices = self.namespace.as_ref().unwrap().devices_report();
        let ruleset = if enable_landlock {
            Some(super::landlock::compile(
                self.namespace.as_ref().unwrap(),
                abi,
            )?)
        } else {
            None
        };
        // Namespace read-only mounts enforce truncation in every mode.
        let mut program = super::seccomp::compile(
            requirements.net_mode,
            requirements.ingress,
            declaration
                .network
                .as_ref()
                .is_some_and(|network| network.unix_socket_clients == "allow"),
            false,
            self.terminal.is_some(),
            &syscalls,
        )?;
        if let Some(sockets) = &declaration.syscalls.sockets {
            super::seccomp::socket_rules(&mut program, syscalls.action(), sockets)?;
        }
        let directory_grants = self
            .namespace
            .as_ref()
            .expect("compiled namespace")
            .directory_grant_counts()
            .into_iter()
            .map(|(path, nested_mount_count)| DirectoryGrantReport {
                path,
                nested_mount_count,
            })
            .collect();
        let namespace = self.namespace.as_ref().expect("compiled namespace");
        let masked = namespace.masked_denies().collect::<Vec<_>>();
        let aliases = namespace
            .filesystem_aliases()
            .map(
                |(path, target, writable, readonly_mount)| FilesystemAliasReport {
                    path: path.display().to_string(),
                    target: target.display().to_string(),
                    access: if writable { "read_write" } else { "read_only" },
                    presentation: if readonly_mount {
                        "read_only_mount"
                    } else {
                        "symlink"
                    },
                },
            )
            .collect();
        let display_paths = |paths: &[PathBuf]| {
            paths
                .iter()
                .map(|path| path.display().to_string())
                .collect()
        };
        let optional_readonly = OptionalReadOnlyReport {
            active: display_paths(self.snapshot.fs().active_readonly_if_exists()),
            skipped_missing: display_paths(self.snapshot.fs().missing_readonly_if_exists()),
        };
        let path_hex = |path: &Path| -> String {
            path.as_os_str()
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        };
        let deny_report = serde_json::json!({
            "masked": masked.iter().map(|path| path.to_string_lossy()).collect::<Vec<_>>(),
            "ignored_missing": self.snapshot.fs().missing_denies().iter().map(|path| path.to_string_lossy()).collect::<Vec<_>>(),
            "warnings": self.snapshot.fs().missing_deny_warnings().collect::<Vec<_>>(),
        });
        let process_cleanup = inherited_procfs.then(|| {
            if self.separate_groups {
                return serde_json::json!({
                    "scope": "task-subreaper",
                    "session": "private-noninteractive",
                    "group_membership_trust": "direct-children-and-adoptees",
                    "supervisor_crash_cleanup": "outer-lifecycle-required",
                });
            }
            serde_json::json!({
                "scope": "fixed-process-group",
                "session": "inherited-noninteractive",
                "group_membership_trust": "outer-session-peers-must-not-join",
                "supervisor_crash_cleanup": "outer-lifecycle-required",
            })
        });
        let resource_setup = external_resources.then(|| {
            let mut limits = serde_json::json!({});
            if let Some(limit) = self.open_files_max {
                limits["open_files_max"] = limit.into();
            }
            serde_json::json!({
                "requested_mode": "external",
                "effective_owner": "external",
                "cgroup_version": null,
                "requested_limits": limits,
                "installed_limits": {},
                "outer_limits_verified": false,
                "cleanup_status": "not_needed",
                "fallback_reason": null,
                "fallback_stage": null,
            })
        });
        self.enforcement_report = Some(KernelEnforcementReport {
            filesystem_isolation: "namespace",
            network_mode: net_mode,
            network_ingress: network_ingress.into(),
            network_proxy: self.managed_network.as_ref().map(ManagedProxyJob::report),
            namespace_views: namespace_views.clone(),
            requested_hostname: task.hostname.clone(),
            procfs_mode: inherited_procfs.then_some("inherit-readonly"),
            process_cleanup: process_cleanup.clone(),
            no_new_privileges_required: true,
            capability_target: subject.capabilities.requested.clone(),
            identity: serde_json::json!(&subject),
            directory_grants_recursive: true,
            direct_script_paths: "exact_file_on_private_scaffold",
            directory_grants,
            filesystem_aliases: aliases,
            filesystem_read_only_if_exists: optional_readonly,
            filesystem_deny: deny_report,
            landlock_mode: mode,
            landlock_enabled: enable_landlock,
            landlock_reason,
            observed_abi: observed,
            enforced_abi: abi,
            assessment,
            outer_listener_conflict: probe.listener_errno == Some(libc::EBUSY),
            seccomp_instructions: program.len(),
            resource_limits_enforced: self.managed_cgroup.is_some(),
            resource_setup: resource_setup.clone(),
            cgroup_limits: cgroup_limits.unwrap_or_default(),
            open_files_max: self.open_files_max.unwrap_or(0),
            resource_budget: serde_json::json!(self.resource_budget),
            disk_quota: serde_json::json!({
                "limit_bytes": resources.disk_max,
                "status": "deferred",
                "reason": "requires a managed workspace quota",
            }),
            filesystem_devices: filesystem_devices.clone(),
            syscall_rules: syscalls.report_for_stdio(self.terminal.is_some()),
        });
        let mut effective_devices = filesystem_devices;
        effective_devices
            .as_object_mut()
            .unwrap()
            .remove("warnings");
        self.effective = serde_json::json!({
            "backend_revision": 10,
            "filesystem_devices": effective_devices,
            "architecture": std::env::consts::ARCH,
            "abi": "native",
            "identity": {
                "uid": subject.uid,
                "gid": subject.gid,
                "groups": &subject.groups,
            },
            "no_new_privileges": true,
            "user_namespace": true,
            "mount_namespace": true,
            "pid_namespace": namespace_views.pid,
            "network_namespace": namespace_views.network,
            "ipc_namespace": namespace_views.ipc,
            "uts_namespace": namespace_views.uts,
            "network_mode": net_mode,
            "network_ingress":network_ingress,
            "network_proxy_revision": self.managed_network.as_ref().map(|_| 3),
            "network_proxy_backend": self
                .managed_network
                .as_ref()
                .map(|job| job.backend().as_str()),
            "hostname": task.hostname,
            "landlock_abi": abi,
            "filesystem_deny": {
                "masked_paths_hex": masked.into_iter().map(path_hex).collect::<Vec<_>>(),
            },
            "filesystem_aliases": namespace.filesystem_aliases()
                .map(|(path, target, writable, readonly_mount)| serde_json::json!({
                    "path_hex": path_hex(path),
                    "target_hex": path_hex(target),
                    "writable": writable,
                    "readonly_mount": readonly_mount,
                })).collect::<Vec<_>>(),
            "capabilities": {
                "scope": subject.capabilities.scope,
                "initial_set": &subject.capabilities.requested,
            },
            "cgroup_limits": cgroup_limits,
            "open_files_max": self.open_files_max,
            "resource_budget": self.resource_budget,
            "syscall_rules_digest": syscalls.effective_digest(self.terminal.is_some()),
        });
        if let Some(sockets) = &declaration.syscalls.sockets {
            self.effective["socket_policy"] = serde_json::json!(sockets);
        }
        if let Some(report) = resource_setup {
            self.effective["resource_setup"] = report;
        }
        if inherited_procfs {
            self.effective["procfs_mode"] = "inherit-readonly".into();
            self.effective["process_cleanup"] = serde_json::json!(process_cleanup);
        }
        if declaration.syscalls.linux != Default::default() {
            self.effective["linux_syscall_policy"] = serde_json::json!(&declaration.syscalls.linux);
        }
        if self.worker_packet.is_some() {
            self.effective["python_worker"] = crate::worker::definition();
        }
        self.landlock_fd = ruleset;
        self.seccomp = program;
        self.enforcement_ready = true;
        #[cfg(test)]
        {
            self.test_unconfined = false;
        }
        Ok(self)
    }

    fn validate_enforcement_scope(&self) -> Result<(), LaunchError> {
        if !self.keep_fds.is_empty() {
            return Err(LaunchError::Unsupported(
                "extra inherited fd capabilities are not supported by enforcement",
            ));
        }
        Ok(())
    }

    pub fn with_cgroup(mut self, target: CgroupTarget) -> Self {
        // Replacing a target cannot retain a previously compiled proof.
        self.enforcement_ready = false;
        self.enforcement_report = None;
        self.cgroup = Some(target);
        self
    }
    /// Release a never-executed plan with observable cleanup errors.
    pub fn discard_prepared(mut self) -> Result<(), LaunchError> {
        let cgroup = self.managed_cgroup.as_mut().map(|lease| lease.cleanup());
        let filesystem = self
            .filesystem
            .as_mut()
            .map(|filesystem| filesystem.cleanup());
        let mut errors = Vec::new();
        if let Some(Err(error)) = cgroup {
            errors.push(format!("cgroup discard: {error}"));
        }
        if let Some(Err(error)) = filesystem {
            errors.push(format!("filesystem discard: {error}"));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(errors.join("; ")).into())
        }
    }
    pub fn cgroup_path(&self) -> Option<&Path> {
        self.managed_cgroup.as_ref().map(CgroupLease::path)
    }
    pub fn executable(&self) -> &CStr {
        &self.executable
    }
    pub fn argv(&self) -> &[CString] {
        &self.argv
    }
    pub fn environment(&self) -> &[CString] {
        &self.envp
    }
    pub fn cwd(&self) -> &CStr {
        &self.cwd
    }
    pub fn generation(&self) -> u64 {
        self.snapshot.generation()
    }
    pub fn landlock_rules(&self) -> &[LandlockRuleSpec] {
        &self.landlock_rules
    }
    pub fn enforcement_ready(&self) -> bool {
        self.enforcement_ready
    }
    pub fn effective_policy(&self) -> &serde_json::Value {
        &self.effective
    }

    /// Observe actual loopback mappings, including fallback ports, during execution.
    pub fn ingress_publications(&self) -> impl Fn() -> Vec<serde_json::Value> + use<> {
        let history = self.ingress.clone();
        move || {
            history
                .as_ref()
                .map(|h| h.lock().unwrap().published.clone())
                .unwrap_or_default()
        }
    }

    pub fn enforcement_report(&self) -> Option<&KernelEnforcementReport> {
        self.enforcement_report.as_ref()
    }
}

fn serialize_optional_limit<S: serde::Serializer>(
    value: &u64,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    std::num::NonZeroU64::new(*value).serialize(serializer)
}

fn invalid(message: &str) -> LaunchError {
    LaunchError::InvalidPlan(message.into())
}

fn file_descriptor_limit(limit: u64) -> Result<u64, LaunchError> {
    if limit == 0 || u128::from(limit) >= u128::from(libc::RLIM_INFINITY) {
        return Err(invalid(
            "resources.open_files_max is not a finite Linux limit",
        ));
    }
    let mut inherited = std::mem::MaybeUninit::uninit();
    // SAFETY: getrlimit writes one rlimit into the live output storage.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, inherited.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful getrlimit initialized the structure.
    let inherited = unsafe { inherited.assume_init() };
    if u128::from(limit) > u128::from(inherited.rlim_max) {
        return Err(invalid(&format!(
            "resources.open_files_max {limit} exceeds inherited Linux hard limit {}",
            inherited.rlim_max
        )));
    }
    Ok(limit)
}

fn validate_cgroup_grants(writable: &[PathBuf]) -> Result<(), LaunchError> {
    use std::os::unix::ffi::OsStringExt;
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    for line in mounts.lines() {
        let (fields, filesystem) = line
            .split_once(" - ")
            .ok_or_else(|| invalid("malformed mountinfo while protecting cgroups"))?;
        if filesystem.split_whitespace().next() != Some("cgroup2") {
            continue;
        }
        let encoded = fields
            .split_whitespace()
            .nth(4)
            .ok_or_else(|| invalid("missing cgroup mount point"))?
            .as_bytes();
        let mut decoded = Vec::new();
        let mut index = 0;
        while index < encoded.len() {
            if encoded[index] == b'\\' {
                let digits = encoded
                    .get(index + 1..index + 4)
                    .ok_or_else(|| invalid("invalid mount point escape"))?;
                if digits.iter().any(|byte| !(b'0'..=b'7').contains(byte)) {
                    return Err(invalid("invalid mount point escape"));
                }
                let value = (digits[0] - b'0') as u16 * 64
                    + (digits[1] - b'0') as u16 * 8
                    + (digits[2] - b'0') as u16;
                if value == 0 || value > 255 {
                    return Err(invalid("invalid mount point byte"));
                }
                decoded.push(value as u8);
                index += 4;
            } else {
                decoded.push(encoded[index]);
                index += 1;
            }
        }
        let mount = PathBuf::from(OsString::from_vec(decoded));
        if writable.iter().any(|root| {
            // A root grant gets a separate, filtered sysfs view.
            !(root == Path::new("/") && mount.starts_with("/sys"))
                && (root.starts_with(&mount) || mount.starts_with(root))
        }) {
            return Err(invalid(
                "writable grant overlaps cgroup2 controls and could escape resource limits",
            ));
        }
    }
    Ok(())
}
fn cstring(bytes: &[u8], message: &str) -> Result<CString, LaunchError> {
    CString::new(bytes).map_err(|_| invalid(message))
}

#[cfg(test)]
pub(super) fn test_policy_source(readonly: &[&str], writable: &[&str], cwd: &str) -> String {
    include_str!("../../../../profiles/default.toml")
        .lines()
        .filter_map(|line| {
            if line.starts_with("read_only = ") {
                Some(format!("read_only = {readonly:?}"))
            } else if line.starts_with("read_write = ") {
                Some(format!("read_write = {writable:?}"))
            } else if line.starts_with("working_directory = ") {
                Some(format!("working_directory = {cwd:?}"))
            } else if line.starts_with("TMPDIR = ") || line.starts_with("read_only_if_exists = ") {
                None
            } else {
                Some(line.to_owned())
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
pub(super) fn test_plan(executable: &str, argv: &[&str]) -> LaunchPlan {
    use crate::policy::{CompileContext, JobRestrictions, PolicyCompiler, PolicyDeclaration};
    let declaration = PolicyDeclaration::parse(&test_policy_source(&[], &[], "/")).unwrap();
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "launch-test",
            &declaration,
            &CompileContext {
                workspace: "/".into(),
                job_scratch: "/tmp/hypershell-launch-test".into(),
                agent_root: "/tmp".into(),
                uid: 1000,
            },
            1,
            &JobRestrictions::default(),
        )
        .unwrap();
    let mut spec = LaunchSpec::new(if argv.is_empty() {
        vec![executable]
    } else {
        argv.to_vec()
    });
    spec.cwd = Some("/".into());
    let mut plan = LaunchPlan::prepare(Arc::new(snapshot), spec).unwrap();
    plan.executable = CString::new(executable).unwrap();
    plan.task_executables.clear();
    plan.umask = None;
    plan.test_unconfined = true;
    plan
}
