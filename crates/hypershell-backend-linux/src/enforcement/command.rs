//! Common launch request, environment construction and executable selection.
use super::CgroupTarget;
use super::{LaunchError, TerminalIo};
use hypershell_gateway::managed_proxy::ManagedProxyJob;
use std::os::fd::OwnedFd;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs, io,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Component, Path, PathBuf},
};

pub(super) const DEFAULT_PATH: &str = "/usr/bin:/bin";

fn invalid(message: &str) -> LaunchError {
    LaunchError::InvalidPlan(message.into())
}
#[derive(Debug)]
pub struct LaunchSpec {
    pub argv: Vec<OsString>,
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<OsString, OsString>,
    pub keep_fds: Vec<OwnedFd>,
    pub cgroup: Option<CgroupTarget>,
    pub terminal: Option<TerminalIo>,
    pub stdin: Option<Vec<u8>>,
    pub resources: hypershell_core::execution::JobResourceLimits,
    pub managed_network: Option<ManagedProxyJob>,
}

impl LaunchSpec {
    /// Resolve paths and environment once, before platform resource allocation.
    pub(super) fn resolve_command(
        &mut self,
        snapshot: &crate::policy::PolicySnapshot,
    ) -> Result<PathBuf, LaunchError> {
        self.validate_inputs()?;
        let default_cwd = if snapshot.fs().backend() == crate::policy::FsBackend::Scratch {
            snapshot.job_scratch_root()
        } else {
            snapshot.workspace_root()
        };
        let cwd = absolute(self.cwd.as_deref().unwrap_or(default_cwd))?;
        let mut env = if snapshot.process().clean_env() {
            BTreeMap::new()
        } else {
            std::env::vars_os().collect()
        };
        env.extend(self.env.clone());
        if snapshot.fs().tmp() == crate::policy::TmpMode::Private {
            for name in ["TMPDIR", "TMP", "TEMP"] {
                env.insert(
                    name.into(),
                    snapshot.job_scratch_root().join("tmp").into_os_string(),
                );
            }
        }
        let path = env
            .get(OsStr::new("PATH"))
            .map(|v| v.as_os_str())
            .unwrap_or(OsStr::new(DEFAULT_PATH));
        let executable = resolve(&self.argv[0], &cwd, path)?;
        self.cwd = Some(cwd);
        self.env = env;
        Ok(executable)
    }

    fn validate_inputs(&self) -> Result<(), LaunchError> {
        if self.argv.is_empty() || self.argv[0].is_empty() {
            return Err(invalid("argv must contain a nonempty executable"));
        }
        if self.argv.iter().any(|a| a.as_bytes().contains(&0))
            || self.env.iter().any(|(key, value)| {
                key.is_empty()
                    || key.as_bytes().contains(&b'=')
                    || key.as_bytes().contains(&0)
                    || value.as_bytes().contains(&0)
            })
            || self
                .cwd
                .as_ref()
                .is_some_and(|p| p.as_os_str().as_bytes().contains(&0))
        {
            return Err(invalid("invalid argv, environment or cwd"));
        }
        Ok(())
    }

    /// Prepare candidates without inspecting the host filesystem. The child
    /// selects one inside the installed filesystem view with its final identity.
    pub(crate) fn prepare_task_command(
        &mut self,
        policy: &crate::policy::TaskPolicy,
    ) -> Result<Vec<PathBuf>, LaunchError> {
        self.validate_inputs()?;
        let cwd = self.cwd.as_ref().unwrap_or(&policy.cwd);
        if !cwd.is_absolute() {
            return Err(invalid("task cwd must be absolute"));
        }
        let cwd = absolute(cwd)?;

        let mut env = policy.inherited_environment.clone();
        env.extend(policy.environment.clone());
        for (key, value) in std::mem::take(&mut self.env) {
            if policy
                .environment
                .get(&key)
                .is_some_and(|fixed| *fixed != value)
            {
                return Err(LaunchError::InvalidPlan(format!(
                    "Job environment variable {:?} conflicts with the fixed policy value",
                    key,
                )));
            }
            env.insert(key, value);
        }
        let program = &self.argv[0];
        let candidates = if program.as_bytes().contains(&b'/') {
            // Keep a relative command relative to the directory actually
            // entered by the child, including if the cwd resolved a link.
            vec![PathBuf::from(program)]
        } else {
            let path = env
                .get(OsStr::new("PATH"))
                .filter(|path| !path.is_empty())
                .ok_or_else(|| invalid("bare executable requires a nonempty task PATH"))?;
            std::env::split_paths(path)
                .map(|directory| {
                    if !directory.is_absolute() {
                        return Err(invalid(
                            "every task PATH entry must be an absolute directory",
                        ));
                    }
                    Ok(directory.join(program))
                })
                .collect::<Result<_, LaunchError>>()?
        };
        self.cwd = Some(cwd);
        self.env = env;
        Ok(candidates)
    }

    pub fn new<I, S>(argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        Self {
            argv: argv.into_iter().map(Into::into).collect(),
            cwd: None,
            env: BTreeMap::new(),
            keep_fds: Vec::new(),
            cgroup: None,
            terminal: None,
            stdin: None,
            resources: Default::default(),
            managed_network: None,
        }
    }
}

pub(super) fn absolute(path: &Path) -> Result<PathBuf, LaunchError> {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    if path
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(invalid("parent traversal in launch path"));
    }
    Ok(path)
}

fn resolve(program: &OsStr, cwd: &Path, path: &OsStr) -> Result<PathBuf, LaunchError> {
    let candidate = Path::new(program);
    // Absolute names remain explicit: a missing executable is reported by the
    // child's execve error pipe, not confused with a PATH search failure.
    if candidate.is_absolute() {
        return absolute(candidate);
    }
    if program.as_bytes().contains(&b'/') {
        return absolute(&cwd.join(candidate));
    }
    let mut denied = false;
    for directory in std::env::split_paths(path) {
        if !directory.is_absolute() {
            return Err(invalid(
                "PATH entries must be absolute; implicit cwd lookup is forbidden",
            ));
        }
        let candidate = directory.join(program);
        match fs::metadata(&candidate) {
            Ok(metadata) if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 => {
                return Ok(fs::canonicalize(candidate)?);
            }
            Ok(_) => denied = true,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => denied = true,
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(if denied {
        LaunchError::ExecutableDenied
    } else {
        LaunchError::ExecutableNotFound
    })
}
