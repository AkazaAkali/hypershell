use crate::{controls, launcher::Launcher, BACKEND, CLEANUP_SCOPE};
use hypershell_core::policy::v1::{
    seatbelt::{Scope, SeatbeltPolicy},
    PolicyDocumentV1,
};
use hypershell_core::{
    backend::{PreparationReport, PreparedTask, TaskControl, TaskOutcome},
    execution::{ExecutionError, JobSpec},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    ffi::{c_char, c_int, CStr, OsStr, OsString},
    fs, io,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
};

pub(super) const TARGET_ENV_PREFIX: &str = "HYPERSHELL_TARGET_ENV_";

#[link(name = "sandbox")]
unsafe extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(error: *mut c_char);
}

// Only in the fresh helper image, never in the Runtime or a post-fork hook.
pub(super) fn apply(profile: &CStr) -> io::Result<()> {
    let mut error = std::ptr::null_mut();
    let result = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) };
    let message =
        (!error.is_null()).then(|| unsafe { CStr::from_ptr(error).to_string_lossy().into_owned() });
    unsafe {
        sandbox_free_error(error);
    }
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::other(
            message.unwrap_or_else(|| "Seatbelt initialization failed".into()),
        ))
    }
}

#[derive(Debug)]
pub(super) struct LaunchSpec {
    pub argv: Vec<OsString>,
    pub cwd: PathBuf,
    pub env: BTreeMap<OsString, OsString>,
    pub stdin: Option<Vec<u8>>,
    pub umask: u32,
    pub stdout_max: usize,
    pub stderr_max: usize,
}

#[derive(Debug)]
pub(super) struct LaunchPlan {
    launcher: Arc<Launcher>,
    pub spec: LaunchSpec,
    pub executable: PathBuf,
    pub profile: String,
    pub scratch: PathBuf,
    lease: Option<crate::scratch::Scratch>,
    pub active: bool,
    pub descendants_possible: bool,
    report: PreparationReport,
    effective_policy: Value,
}

impl LaunchPlan {
    pub(super) fn prepare(job: &JobSpec, launcher: Arc<Launcher>) -> Result<Self, ExecutionError> {
        if job.resources != Default::default() {
            return Err(ExecutionError::Unsupported(
                "Seatbelt cannot enforce per-job resource limits".into(),
            ));
        }
        let snapshot = &job.snapshot;
        let document = snapshot.declaration();
        // The v1 isolation fields are explicit requirements, including when
        // the domain is absent from runtime.required_controls.
        let isolation = &document.isolation;
        let native = native_policy(document);
        let descendants_possible = document.execution.allow_child_processes.unwrap_or(true);
        validate_operations(document, native)?;
        if isolation.process_view == "private"
            || isolation.ipc_scope == "private"
            || isolation.hostname_scope == "private"
        {
            return Err(ExecutionError::Unsupported(
                "Seatbelt cannot provide v1 private process, IPC or hostname views".into(),
            ));
        }
        let local_network = native.and_then(|policy| policy.network.as_ref());
        let network_mode = match (&document.network, local_network) {
            (None, None) => "host",
            (None, Some(_)) => "localhost_tcp",
            (Some(_), Some(_)) => {
                return Err(ExecutionError::Unsupported(
                    "[network] conflicts with [backend.macos.seatbelt.network]".into(),
                ));
            }
            (Some(network), None) if network.is_offline() => "offline",
            (Some(_), None) => {
                return Err(ExecutionError::Unsupported(
                    "Seatbelt supports only an offline public network policy".into(),
                ));
            }
        };
        let host_network = network_mode == "host";
        if document.execution.process_model != "fresh" || job.python.is_some() || job.pool.is_some()
        {
            return Err(ExecutionError::Unsupported(
                "Seatbelt supports captured fresh-process jobs only".into(),
            ));
        }
        if !document.syscalls.additional_deny.is_empty()
            || !document.syscalls.notify.is_empty()
            || !snapshot.job_restrictions().additional_deny.is_empty()
            || document.syscalls.preset == hypershell_core::policy::syscalls::Preset::Custom
            || document.syscalls.preset == hypershell_core::policy::syscalls::Preset::Strict
            || document.syscalls.action == hypershell_core::policy::syscalls::Action::KillProcess
        {
            return Err(ExecutionError::Unsupported(
                "Seatbelt cannot enforce requested syscall rules or action".into(),
            ));
        }
        if !snapshot.job_restrictions().capability_drop.is_empty() {
            return Err(ExecutionError::Unsupported(
                "Linux capability restrictions are unavailable on Seatbelt".into(),
            ));
        }
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        if uid == 0 || unsafe { libc::getuid() != uid || libc::getgid() != gid } {
            return Err(ExecutionError::Unsupported("Seatbelt requires an ordinary process with matching real and effective credentials".into()));
        }
        let identity = &document.identity;
        if identity.mode == "dedicated_user"
            && (identity.uid, identity.gid) != (Some(uid), Some(gid))
        {
            return Err(ExecutionError::Unsupported(
                "Seatbelt cannot switch identity to another user or group".into(),
            ));
        }
        let task = snapshot
            .task_policy()
            .ok_or_else(|| invalid("no normalized task policy"))?;
        let filesystem = snapshot.fs();
        let scratch = snapshot.job_scratch_root().to_owned();
        if scratch.as_os_str().is_empty() {
            return Err(ExecutionError::Unsupported(
                "Seatbelt requires a task-private SANDBOX_TMP binding".into(),
            ));
        }
        let canonicalize = |paths: &[PathBuf]| -> Result<Vec<PathBuf>, ExecutionError> {
            paths
                .iter()
                .map(|path| {
                    if path.starts_with(&scratch) {
                        Ok(path.clone())
                    } else {
                        Ok(fs::canonicalize(path)?)
                    }
                })
                .collect()
        };
        let readonly = canonicalize(filesystem.readonly())?;
        for path in filesystem.optional_writable_files() {
            use std::os::unix::fs::MetadataExt;

            let metadata = fs::symlink_metadata(path)?;
            let workspace = job.snapshot.workspace_root();
            let relative = path.strip_prefix(workspace).map_err(|_| {
                invalid("filesystem.read_write_files_if_exists requires a workspace file")
            })?;
            if !metadata.is_file()
                || metadata.nlink() != 1
                || fs::canonicalize(path)? != fs::canonicalize(workspace)?.join(relative)
            {
                return Err(invalid(
                    "filesystem.read_write_files_if_exists requires a regular, singly linked workspace file with no symlinks below the workspace root",
                ));
            }
        }
        let writable = canonicalize(filesystem.writable())?;
        let mut deny: Vec<_> = filesystem
            .deny()
            .iter()
            .flat_map(|rule| [rule.declared.clone(), rule.resolved.clone()])
            .collect();
        deny.sort();
        deny.dedup();
        let resources = &document.resources;
        let mut plan = Self {
            launcher,
            spec: LaunchSpec {
                argv: job.argv.clone(),
                cwd: PathBuf::new(),
                env: BTreeMap::new(),
                stdin: job.stdin.clone(),
                umask: task.umask,
                stdout_max: usize::try_from(resources.stdout_max).unwrap_or(usize::MAX),
                stderr_max: usize::try_from(resources.stderr_max).unwrap_or(usize::MAX),
            },
            executable: PathBuf::new(),
            profile: String::new(),
            scratch,
            lease: None,
            active: false,
            descendants_possible,
            report: PreparationReport {
                backend: BACKEND,
                cleanup_scope: CLEANUP_SCOPE,
                controls: controls(native.is_some()),
                details: json!({
                    "rules": "seatbelt",
                    "resource_budget": { "wall_time_ms": resources.wall_time_ms() },
                    "rule_revision": "seatbelt-v1",
                    "installation": "not_attempted",
                    "network": network_mode,
                    "filesystem": "path_access",
                    "host_process_visibility": "restricted",
                    "kill_scope": "process_group",
                    "descendant_cleanup": if descendants_possible {
                        "unconfirmed"
                    } else {
                        "not_applicable_no_fork"
                    },
                }),
            },
            effective_policy: Value::Null,
        };
        fs::DirBuilder::new().mode(0o700).create(&plan.scratch)?;
        plan.lease = Some(crate::scratch::Scratch::pin(&plan.scratch)?);
        let is_allowed = |candidate: &Path| {
            !deny.iter().any(|path| candidate.starts_with(path))
                && readonly
                    .iter()
                    .chain(&writable)
                    .any(|path| candidate.starts_with(path))
        };
        let cwd = job.cwd.as_deref().unwrap_or(&task.cwd);
        if !cwd.is_absolute() || cwd.components().any(|part| part == Component::ParentDir) {
            return Err(invalid("task cwd must be absolute and normalized"));
        }
        let cwd = fs::canonicalize(cwd)?;
        if !cwd.is_dir() || !is_allowed(&cwd) {
            return Err(invalid(
                "task cwd must be a directory in the allowed file view",
            ));
        }
        let mut env = task.inherited_environment.clone();
        env.extend(task.environment.clone());
        for (key, value) in &job.env {
            if !valid_environment(key, value) {
                return Err(invalid("invalid task environment name or value"));
            }
            if task
                .environment
                .get(key)
                .is_some_and(|fixed| fixed != value)
            {
                return Err(invalid(
                    "task environment conflicts with a fixed policy value",
                ));
            }
            env.insert(key.clone(), value.clone());
        }
        let executable = resolve(&job.argv, &cwd, &env, is_allowed)?;
        let helper = fs::canonicalize(std::env::current_exe()?)?;
        plan.profile = generate_profile(
            &readonly,
            &writable,
            &deny,
            &helper,
            &executable,
            document,
            !host_network,
        )?;
        if let Some(ipc) = &document.operations.ipc {
            for (paths, operation, endpoint) in [
                (&ipc.unix_connect_paths, "network-outbound", "remote"),
                (&ipc.unix_bind_paths, "network-bind", "local"),
            ] {
                let Some(paths) = paths else { continue };
                if host_network {
                    plan.profile += &format!("(deny {operation} ({endpoint} unix-socket))\n");
                }
                for path in paths {
                    let path = match path.strip_prefix("${SANDBOX_TMP}/") {
                        Some(relative) if !Path::new(relative).is_absolute() => {
                            plan.scratch.join(relative)
                        }
                        _ => PathBuf::from(path),
                    };
                    if !path.is_absolute()
                        || path.components().any(|part| part == Component::ParentDir)
                        || path.as_os_str().as_bytes().iter().any(u8::is_ascii_control)
                    {
                        return Err(invalid(
                            "Unix socket grants require normalized absolute paths",
                        ));
                    }
                    let leaf = path
                        .file_name()
                        .ok_or_else(|| invalid("missing Unix socket name"))?;
                    let parent = fs::canonicalize(path.parent().unwrap())?;
                    let path = parent.join(leaf);
                    if operation == "network-bind"
                        && (!writable.iter().any(|root| path.starts_with(root))
                            || deny.iter().any(|root| path.starts_with(root)))
                    {
                        return Err(invalid(
                            "ipc.unix_bind_paths requires an allowed writable path",
                        ));
                    }
                    let escaped = quoted_path(&path, "non-UTF8 Unix socket path")?;
                    plan.profile += &format!(
                        "(allow {operation} ({endpoint} unix-socket (literal {escaped})))\n"
                    );
                }
            }
        }
        plan.spec.cwd = cwd;
        plan.spec.env = env;
        plan.executable = executable;
        let encode_paths = |paths: &[PathBuf]| {
            paths
                .iter()
                .map(|path| stable_path(path, &plan.scratch))
                .collect::<Vec<_>>()
        };
        let policy_env: BTreeMap<_, _> = task
            .environment
            .iter()
            .map(|(key, value)| {
                let bytes = value.as_bytes();
                let scratch = plan.scratch.as_os_str().as_bytes();
                (hex(key.as_bytes()), stable_environment(bytes, scratch))
            })
            .collect();
        plan.effective_policy = json!({
            "backend": BACKEND,
            "abi": "native",
            "architecture": std::env::consts::ARCH,
            "kernel_build_hex": hex(&crate::compiled::kernel_build()?),
            "rule_revision": "seatbelt-v1",
            "read_only": encode_paths(&readonly),
            "read_write": encode_paths(&writable),
            "deny": encode_paths(&deny),
            "helper_path": stable_path(&helper, &plan.scratch),
            "network": network_mode,
            "uid": uid.to_string(),
            "gid": gid.to_string(),
            "supplementary_groups": supplemental_groups()?,
            "umask": task.umask.to_string(),
            "clear_environment": identity.clear_environment,
            "inherit_environment": identity.inherit_environment,
            "environment": policy_env,
        });
        plan.effective_policy["seatbelt"] = json!({
            "rules": plan.profile.replace(plan.scratch.to_str().ok_or_else(|| invalid("non-UTF8 scratch path"))?, "${SANDBOX_TMP}"),
            "wall_time_ms": resources.wall_time_ms(),
            "stdout_max": resources.stdout_max,
            "stderr_max": resources.stderr_max,
        });
        Ok(plan)
    }

    fn cleanup(&mut self) -> Result<(), ExecutionError> {
        if let Some(lease) = &self.lease {
            lease.cleanup()?;
            self.lease = None;
        }
        Ok(())
    }
}

impl Drop for LaunchPlan {
    fn drop(&mut self) {
        if !self.active {
            let _ = self.cleanup();
        }
    }
}

impl PreparedTask for LaunchPlan {
    fn report(&self) -> &PreparationReport {
        &self.report
    }
    fn effective_policy(&self) -> &Value {
        &self.effective_policy
    }
    fn execute(
        mut self: Box<Self>,
        control: Arc<TaskControl>,
    ) -> Result<TaskOutcome, ExecutionError> {
        let launcher = Arc::clone(&self.launcher);
        let result = launcher.execute(&mut self, &control);
        if !self.active {
            self.cleanup()?;
        }
        result
    }
    fn discard(mut self: Box<Self>) -> Result<(), ExecutionError> {
        self.cleanup()
    }
}

fn invalid(message: &str) -> ExecutionError {
    ExecutionError::Rejected(message.into())
}

fn valid_environment(name: &OsStr, value: &OsStr) -> bool {
    !name.is_empty()
        && !name.as_bytes().contains(&b'=')
        && !name.as_bytes().contains(&0)
        && !value.as_bytes().contains(&0)
}

fn resolve(
    argv: &[OsString],
    cwd: &Path,
    environment: &BTreeMap<OsString, OsString>,
    is_allowed: impl Fn(&Path) -> bool,
) -> Result<PathBuf, ExecutionError> {
    let program = argv
        .first()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid("argv must contain an executable"))?;
    if argv.iter().any(|value| value.as_bytes().contains(&0)) {
        return Err(invalid("task argv contains a NUL byte"));
    }
    let candidates = if program.as_bytes().contains(&b'/') {
        vec![cwd.join(program)]
    } else {
        let path = environment
            .get(OsStr::new("PATH"))
            .ok_or_else(|| invalid("bare executable requires task PATH"))?;
        std::env::split_paths(path)
            .map(|directory| {
                if !directory.is_absolute() {
                    return Err(invalid(
                        "every task PATH entry must be an absolute directory",
                    ));
                }
                Ok(directory.join(program))
            })
            .collect::<Result<_, _>>()?
    };
    let mut denied = false;
    for candidate in candidates {
        match fs::canonicalize(candidate) {
            Ok(path) if is_allowed(&path) => {
                let metadata = fs::metadata(&path)?;
                if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
                    return Ok(path);
                }
                denied = true;
            }
            Ok(_) => denied = true,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => denied = true,
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(if denied {
        ExecutionError::ExecutableDenied
    } else {
        ExecutionError::ExecutableNotFound
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn stable_path(path: &Path, scratch: &Path) -> Value {
    if let Ok(relative) = path.strip_prefix(scratch) {
        json!({"sandbox_tmp_relative_hex": hex(relative.as_os_str().as_bytes())})
    } else {
        json!({"absolute_hex": hex(path.as_os_str().as_bytes())})
    }
}

fn stable_environment(mut value: &[u8], scratch: &[u8]) -> Value {
    let mut segments = Vec::new();
    while let Some(position) = value
        .windows(scratch.len())
        .position(|window| window == scratch)
    {
        segments.push(json!({"hex": hex(&value[..position])}));
        segments.push(json!({"sandbox_tmp": true}));
        value = &value[position + scratch.len()..];
    }
    segments.push(json!({"hex": hex(value)}));
    json!(segments)
}

fn supplemental_groups() -> io::Result<Vec<String>> {
    // SAFETY: first getgroups queries length, the second writes that many gids.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut groups = vec![0; count as usize];
    let actual = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    if actual < 0 {
        return Err(io::Error::last_os_error());
    }
    groups.truncate(actual as usize);
    groups.sort_unstable();
    groups.dedup();
    Ok(groups.into_iter().map(|gid| gid.to_string()).collect())
}

fn native_policy(document: &PolicyDocumentV1) -> Option<&SeatbeltPolicy> {
    document
        .backend
        .as_ref()?
        .macos
        .as_ref()
        .map(|macos| &macos.seatbelt)
}

fn validate_operations(
    document: &PolicyDocumentV1,
    native: Option<&SeatbeltPolicy>,
) -> Result<(), ExecutionError> {
    let default = SeatbeltPolicy::default();
    let policy = native.unwrap_or(&default);
    for (field, values) in [
        ("mach.register_local", &policy.mach.register_local),
        (
            "iokit.open_service_classes",
            &policy.iokit.open_service_classes,
        ),
        (
            "desktop.preference_read_domains",
            &policy.desktop.preference_read_domains,
        ),
        (
            "desktop.preference_write_domains",
            &policy.desktop.preference_write_domains,
        ),
        (
            "desktop.darwin_notification_post",
            &policy.desktop.darwin_notification_post,
        ),
        (
            "desktop.apple_event_destinations",
            &policy.desktop.apple_event_destinations,
        ),
    ] {
        if !values.is_empty() {
            return Err(ExecutionError::Unsupported(format!(
                "Seatbelt cannot enforce backend.macos.seatbelt.{field} grants"
            )));
        }
    }
    for path in [
        &document.execution.exec_paths,
        &policy.filesystem.metadata_only,
        &policy.filesystem.executable_map_roots,
    ]
    .into_iter()
    .flatten()
    .flatten()
    {
        let path = Path::new(path);
        if !path.is_absolute()
            || path == Path::new("/")
            || path.components().any(|part| part == Component::ParentDir)
        {
            return Err(invalid(
                "Seatbelt grants require normalized absolute paths narrower than /",
            ));
        }
    }
    Ok(())
}

fn generate_profile(
    readonly: &[PathBuf],
    writable: &[PathBuf],
    deny: &[PathBuf],
    executable: &Path,
    entry: &Path,
    document: &PolicyDocumentV1,
    offline: bool,
) -> Result<String, ExecutionError> {
    let native = native_policy(document);
    let default_files = Default::default();
    let files = native.map_or(&default_files, |policy| &policy.filesystem);
    let process = native.and_then(|policy| policy.process.as_ref());
    let sysctl = document
        .operations
        .system
        .as_ref()
        .and_then(|system| system.sysctl_read.as_deref());
    let mut profile = String::from("(version 1)\n(deny default)\n(deny process-info*)\n");
    if !offline {
        profile += "(allow network*)\n";
    }
    if let Some(network) = native.and_then(|policy| policy.network.as_ref()) {
        for port in &network.localhost_tcp_connect_ports {
            profile += &format!("(allow network-outbound (remote tcp \"localhost:{port}\"))\n");
        }
    }
    profile += if document.execution.allow_child_processes.unwrap_or(true) {
        "(allow process-fork)\n"
    } else {
        "(deny process-fork)\n"
    };
    if process.and_then(|p| p.signal_scope) == Some(Scope::Deny) {
        profile += "(deny signal)\n";
    } else {
        profile += "(allow signal (target same-sandbox))\n";
    }
    if process.and_then(|p| p.info_scope) != Some(Scope::Deny) {
        profile += "(allow process-info* (target same-sandbox))\n";
    }
    if let Some(paths) = &document.execution.exec_paths {
        profile += "(deny process-exec)\n";
        let mut entry_allowed = false;
        for path in paths {
            let path = fs::canonicalize(path)?;
            if !path.is_file() {
                return Err(invalid("exec_paths requires exact files"));
            }
            entry_allowed |= path == entry;
            rule(&mut profile, "process-exec", &path, false)?;
        }
        if !entry_allowed {
            return Err(invalid("entry executable is outside exec_paths"));
        }
    } else {
        profile += "(allow process-exec)\n";
    }
    if files.executable_map_roots.is_some() {
        profile += "(deny file-map-executable)\n";
    }
    for (paths, operation, subtree) in [
        (&files.executable_map_roots, "file-map-executable", true),
        (&files.metadata_only, "file-read-metadata", false),
    ] {
        for path in paths.iter().flatten() {
            rule(&mut profile, operation, Path::new(path), subtree)?;
        }
    }
    for (names, operation, filter) in [
        (sysctl.unwrap_or_default(), "sysctl-read", "sysctl-name"),
        (
            native
                .map(|policy| policy.mach.lookup_global.as_slice())
                .unwrap_or_default(),
            "mach-lookup",
            "global-name",
        ),
        (
            native
                .map(|policy| policy.iokit.open_user_client_classes.as_slice())
                .unwrap_or_default(),
            "iokit-open-user-client",
            "iokit-user-client-class",
        ),
    ] {
        for name in names {
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err(invalid("invalid Seatbelt service, class or sysctl name"));
            }
            profile += &format!("(allow {operation} ({filter} {name:?}))\n");
        }
    }
    if let Some(ipc) = &document.operations.ipc {
        for (names, operation) in [
            (&ipc.shm_read, "ipc-posix-shm-read-data"),
            (&ipc.shm_write, "ipc-posix-shm*"),
            (&ipc.semaphore_names, "ipc-posix-sem*"),
        ] {
            for name in names.iter().flatten() {
                if name.is_empty() || name.chars().any(char::is_control) {
                    return Err(invalid("invalid Seatbelt POSIX IPC name"));
                }
                let escaped = serde_json::to_string(name).unwrap();
                profile += &format!("(allow {operation} (ipc-posix-name {escaped}))\n");
            }
        }
    }
    if sysctl.is_none() {
        // In particular, do not grant kern.procargs[2]: those sysctls can
        // expose another same-UID process's arguments and environment.
        for name in [
            "hw.activecpu",
            "hw.availcpu",
            "hw.ncpu",
            "hw.logicalcpu",
            "hw.logicalcpu_max",
            "hw.physicalcpu",
            "hw.physicalcpu_max",
            "hw.memsize",
            "hw.pagesize",
            "hw.pagesize_compat",
            "hw.cachelinesize",
            "hw.cputype",
            "hw.cpusubtype",
            "hw.cpufamily",
            "hw.machine",
            "hw.model",
            "hw.optional.arm64",
            "kern.ostype",
            "kern.osrelease",
            "kern.osversion",
            // Darwin uname(3) also reads the hostname and kernel version.
            // Python ctypes calls os.uname() while importing on macOS.
            "kern.hostname",
            "kern.version",
            "kern.osproductversion",
            "kern.argmax",
        ] {
            profile += &format!("(allow sysctl-read (sysctl-name {name:?}))\n");
        }
    }
    profile += "(allow file-read* (literal \"/\") (literal \"/dev/fd\"))\n";
    if native.is_none() {
        for service in ["com.apple.cfprefsd.daemon", "com.apple.system.logger"] {
            profile += &format!("(allow mach-lookup (global-name {service:?}))\n");
        }
    }
    for p in readonly.iter().chain(writable) {
        rule(&mut profile, "file-read*", p, true)?;
    }
    rule(&mut profile, "file-read*", executable, false)?;
    // A read-only grant nested in a writable one is a carve-out. SBPL lets the
    // last matching rule win, so emit write allows and carve-out denies from
    // the shallowest path to the deepest.
    let mut writes: Vec<(&PathBuf, bool)> = writable.iter().map(|p| (p, true)).collect();
    writes.extend(
        readonly
            .iter()
            .filter(|p| writable.iter().any(|w| p.starts_with(w) && *p != w))
            .map(|p| (p, false)),
    );
    writes.sort_by_key(|(p, _)| p.components().count());
    for (p, allow) in writes {
        if allow {
            rule(&mut profile, "file-write*", p, true)?;
        } else {
            let escaped = quoted_path(&fs::canonicalize(p)?, "non-UTF8 Seatbelt carve-out")?;
            profile += &format!("(deny file-write* (subpath {escaped}))\n");
        }
    }
    for p in ["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"] {
        let path = Path::new(p);
        if !deny.iter().any(|deny| path.starts_with(deny)) {
            rule(&mut profile, "file-read*", path, false)?;
            rule(&mut profile, "file-write*", path, false)?;
        }
    }
    profile += "(allow file-read-metadata (literal \"/\") (literal \"/private\") (literal \"/tmp\") (literal \"/var\") (literal \"/etc\") (literal \"/private/var\") (literal \"/private/tmp\"))\n";
    // Seatbelt's explicit denials also cover implicit device, helper and
    // ancestor-metadata grants. Never let backend plumbing override deny.
    for path in deny {
        let escaped = quoted_path(path, "non-UTF8 Seatbelt deny")?;
        profile += &format!("(deny file-read* file-write* (subpath {escaped}))\n");
        if document.execution.exec_paths.is_some() || files.executable_map_roots.is_some() {
            profile += &format!("(deny process-exec file-map-executable (subpath {escaped}))\n");
        }
    }
    let mut seen = std::collections::HashSet::new();
    Ok(profile
        .lines()
        .filter(|line| seen.insert(*line))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n")
}

fn rule(
    profile: &mut String,
    access: &str,
    path: &Path,
    subtree: bool,
) -> Result<(), ExecutionError> {
    let canonical = fs::canonicalize(path)?;
    if access == "file-write*" && canonical == Path::new("/") {
        return Err(invalid(
            "filesystem.read_write must not grant the host root",
        ));
    }
    let escaped = quoted_path(&canonical, "non-UTF8 Seatbelt path")?;
    profile.push_str(&format!(
        "(allow {access} ({} {escaped}))\n",
        if subtree && canonical.is_dir() {
            "subpath"
        } else {
            "literal"
        }
    ));
    for node in canonical.ancestors().skip(1).chain(path.ancestors()) {
        if !node.as_os_str().is_empty() {
            let escaped = quoted_path(node, "non-UTF8 Seatbelt ancestor")?;
            profile.push_str(&format!("(allow file-read-metadata (literal {escaped}))\n"));
        }
    }
    Ok(())
}

fn quoted_path(path: &Path, error: &str) -> Result<String, ExecutionError> {
    let path = path.to_str().ok_or_else(|| invalid(error))?;
    Ok(serde_json::to_string(path).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn generated(denies: &[&str], offline: bool) -> String {
        generate_profile(
            &[PathBuf::from("/System"), PathBuf::from("/usr")],
            &[],
            &denies.iter().map(PathBuf::from).collect::<Vec<_>>(),
            &std::env::current_exe().unwrap(),
            Path::new("/usr/bin/true"),
            &PolicyDocumentV1::parse(include_str!("../../../tests/macos/private-views.toml"))
                .unwrap(),
            offline,
        )
        .unwrap()
    }
    #[test]
    fn named_posix_ipc_grants_compile() {
        let source = concat!(
            include_str!("../../../tests/macos/private-views.toml"),
            "\n[ipc]\n",
            "shm_read = [\"/hs-read\"]\n",
            "shm_write = [\"/hs-write\"]\n",
            "semaphore_names = [\"/hs-sem\"]\n",
        );
        let document = PolicyDocumentV1::parse(source).unwrap();
        validate_operations(&document, native_policy(&document)).unwrap();
        let profile = generate_profile(
            &[PathBuf::from("/System"), PathBuf::from("/usr")],
            &[],
            &[],
            &std::env::current_exe().unwrap(),
            Path::new("/usr/bin/true"),
            &document,
            true,
        )
        .unwrap();
        for rule in [
            r#"(allow ipc-posix-shm-read-data (ipc-posix-name "/hs-read"))"#,
            r#"(allow ipc-posix-shm* (ipc-posix-name "/hs-write"))"#,
            r#"(allow ipc-posix-sem* (ipc-posix-name "/hs-sem"))"#,
        ] {
            assert!(profile.lines().any(|line| line == rule));
        }
        compile_profile(&profile);
    }

    fn compile_profile(profile: &str) {
        #[link(name = "sandbox")]
        unsafe extern "C" {
            fn sandbox_compile_string(
                source: *const c_char,
                params: *mut std::ffi::c_void,
                error: *mut *mut c_char,
            ) -> *mut crate::compiled::Profile;
            fn sandbox_free_profile(profile: *mut crate::compiled::Profile);
        }
        let source = std::ffi::CString::new(profile).unwrap();
        let mut error = std::ptr::null_mut();
        let compiled =
            unsafe { sandbox_compile_string(source.as_ptr(), std::ptr::null_mut(), &mut error) };
        let message = if error.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned()
        };
        unsafe {
            sandbox_free_error(error);
        }
        assert!(!compiled.is_null(), "generated Seatbelt profile: {message}");
        unsafe {
            sandbox_free_profile(compiled);
        }
    }
    #[test]
    fn sysctl_reads_require_exact_allowlisted_names() {
        let profile = generated(&[], true);
        assert!(!profile.contains("(allow sysctl-read)"));
        assert!(!profile.contains("sysctl-name-prefix"));
        assert!(!profile.contains("kern.proc"));
        assert!(profile.contains("(deny process-info*)"));
        assert!(profile.contains("(allow process-info* (target same-sandbox))"));
        assert!(profile.contains("(sysctl-name \"hw.ncpu\")"));
        assert!(profile.contains("(sysctl-name \"kern.osversion\")"));
        assert!(profile.contains("(sysctl-name \"kern.hostname\")"));
        assert!(profile.contains("(sysctl-name \"kern.version\")"));
        compile_profile(&profile);
    }
    #[test]
    fn omitted_network_policy_inherits_network_access() {
        let profile = generated(&[], false);
        assert!(profile.contains("(allow network*)"));
        compile_profile(&profile);

        let offline = generated(&[], true);
        assert!(!offline.contains("(allow network*)"));
        compile_profile(&offline);
    }

    #[test]
    fn explicit_denials_override_implicit_device_and_metadata_grants() {
        for denies in [&["/dev/null"][..], &["/dev"][..]] {
            let profile = generated(denies, true);
            assert!(!profile.contains("(allow file-read* file-write* (literal \"/dev/null\"))"));
            assert!(profile.contains("(deny file-read* file-write* (subpath \"/dev"));
            compile_profile(&profile);
        }
    }
}
