//! Common launch request, environment construction and executable selection.
#[cfg(target_os = "linux")]
use super::CgroupTarget;
use super::{LaunchError, TerminalIo};
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs, io,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Component, Path, PathBuf},
};

#[cfg(target_os = "linux")]
pub(super) const DEFAULT_PATH: &str = "/usr/bin:/bin";
#[cfg(target_os = "macos")]
pub(super) const DEFAULT_PATH: &str = "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin";

fn invalid(message: &str) -> LaunchError {
    LaunchError::InvalidPlan(message.into())
}
#[derive(Debug)]
#[cfg_attr(target_os = "macos", derive(Clone))]
pub struct LaunchSpec {
    pub argv: Vec<OsString>,
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<OsString, OsString>,
    #[cfg(target_os = "linux")]
    pub keep_fds: Vec<OwnedFd>,
    #[cfg(target_os = "linux")]
    pub cgroup: Option<CgroupTarget>,
    pub terminal: Option<TerminalIo>,
    pub stdin: Option<Vec<u8>>,
}

impl LaunchSpec {
    /// Resolve paths and environment once, before platform resource allocation.
    pub(super) fn resolve_command(
        &mut self,
        snapshot: &crate::policy::PolicySnapshot,
    ) -> Result<PathBuf, LaunchError> {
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
    pub fn new<I, S>(argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        Self {
            argv: argv.into_iter().map(Into::into).collect(),
            cwd: None,
            env: BTreeMap::new(),
            #[cfg(target_os = "linux")]
            keep_fds: Vec::new(),
            #[cfg(target_os = "linux")]
            cgroup: None,
            terminal: None,
            stdin: None,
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
