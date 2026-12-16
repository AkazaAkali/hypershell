//! Parent-side filesystem preparation contracts.
//!
//! A prepared filesystem describes the paths that a launch may grant. It does
//! not install namespaces or Landlock, or prove that a child is confined; the launcher's
//! enforcement compilation and setup handshake provide that evidence.

use crate::{
    enforcement::LaunchError,
    policy::{DirectoryDeny, FsBackend as BackendKind, PolicySnapshot, TmpMode},
};
use std::{
    fs, io,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};

mod scratch;
use scratch::ScratchLease;

/// An effective filesystem configuration owned by one prepared launch.
/// Fields remain private so callers cannot add grants after policy compilation.
#[derive(Debug)]
pub struct PreparedFilesystem {
    backend: BackendKind,
    workspace_root: PathBuf,
    readonly: Vec<PathBuf>,
    writable: Vec<PathBuf>,
    denied: Vec<DirectoryDeny>,
    missing_denies: Vec<PathBuf>,
    readonly_narrowed: bool,
    scratch: Option<ScratchLease>,
    private_tmp: Option<PathBuf>,
    devices_default: hypershell_core::policy::v1::DevicesDefault,
    devices_allow: Vec<PathBuf>,
}

impl PreparedFilesystem {
    pub fn backend(&self) -> BackendKind {
        self.backend
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn readonly(&self) -> &[PathBuf] {
        &self.readonly
    }

    pub fn writable(&self) -> &[PathBuf] {
        &self.writable
    }

    pub(crate) fn devices(&self) -> (hypershell_core::policy::v1::DevicesDefault, &[PathBuf]) {
        (self.devices_default, &self.devices_allow)
    }

    pub(crate) fn denied(&self) -> &[DirectoryDeny] {
        &self.denied
    }

    pub(crate) fn denies_path(&self, path: &Path) -> bool {
        self.denied
            .iter()
            .any(|deny| path.starts_with(&deny.declared) || path.starts_with(&deny.resolved))
            || self
                .missing_denies
                .iter()
                .any(|deny| path.starts_with(deny))
    }

    pub(crate) fn validate_readonly_link(
        &self,
        declared: &Path,
        source: &Path,
    ) -> Result<(), LaunchError> {
        for path in [declared, source] {
            if self.denies_path(path) {
                return Err(LaunchError::InvalidPlan(format!(
                    "read-only file {} targets denied path {}",
                    declared.display(),
                    path.display()
                )));
            }
        }
        // A Job can narrow a directory grant to a file. Its link must not
        // make a different source visible after that narrowing was compiled.
        if self.readonly_narrowed && !self.readonly.iter().any(|path| path == source) {
            return Err(LaunchError::InvalidPlan(format!(
                "narrowed read-only file {} requires an exact grant for {}",
                declared.display(),
                source.display()
            )));
        }
        Ok(())
    }

    pub fn scratch_path(&self) -> Option<&Path> {
        self.scratch.as_ref().map(ScratchLease::path)
    }

    pub fn private_tmp_path(&self) -> Option<&Path> {
        self.private_tmp.as_deref()
    }

    pub(crate) fn pin_scratch_grant(&self, path: &Path) -> Result<Option<OwnedFd>, LaunchError> {
        match &self.scratch {
            Some(scratch) if path.starts_with(scratch.path()) => scratch.pin_grant(path).map(Some),
            _ => Ok(None),
        }
    }

    pub(crate) fn set_scratch_owner(&mut self, uid: u32, gid: u32) -> Result<(), LaunchError> {
        if let Some(scratch) = &mut self.scratch {
            scratch.set_owner(uid, gid)?;
        }
        Ok(())
    }

    pub(crate) fn mark_active(&self) {
        if let Some(scratch) = &self.scratch {
            scratch.mark_active();
        }
    }

    pub(crate) fn mark_quiescent(&self) {
        if let Some(scratch) = &self.scratch {
            scratch.mark_quiescent();
        }
    }

    pub(crate) fn cleanup(&mut self) -> Result<(), LaunchError> {
        match &mut self.scratch {
            Some(scratch) => scratch.cleanup(),
            None => Ok(()),
        }
    }
}

fn prepare_plain(snapshot: &PolicySnapshot) -> Result<PreparedFilesystem, LaunchError> {
    let (scratch, private_tmp) = if snapshot.task_policy().is_some() {
        let root = snapshot.job_scratch_root();
        let scratch = (!root.as_os_str().is_empty())
            .then(|| ScratchLease::create(root))
            .transpose()?;
        (scratch, None)
    } else {
        prepare_private_tmp(snapshot)?
    };
    Ok(PreparedFilesystem {
        backend: BackendKind::Plain,
        workspace_root: snapshot.workspace_root().to_owned(),
        readonly: snapshot.fs().readonly().to_vec(),
        writable: snapshot.fs().writable().to_vec(),
        denied: snapshot.fs().deny().to_vec(),
        missing_denies: snapshot.fs().missing_denies().to_vec(),
        readonly_narrowed: readonly_narrowed(snapshot),
        scratch,
        private_tmp,
        devices_default: snapshot.fs().devices_default(),
        devices_allow: snapshot.fs().devices_allow().to_vec(),
    })
}

fn prepare_scratch(snapshot: &PolicySnapshot) -> Result<PreparedFilesystem, LaunchError> {
    let root = snapshot.job_scratch_root();
    if snapshot
        .fs()
        .writable()
        .iter()
        .any(|path| !path.starts_with(root))
    {
        return Err(LaunchError::InvalidPlan(
            "scratch writable grants must be contained in job_scratch_root".into(),
        ));
    }
    validate_private_tmp(snapshot)?;
    let mut scratch = ScratchLease::create(root)?;
    let private_tmp = if snapshot.fs().tmp() == TmpMode::Private {
        Some(scratch.create_private_tmp()?)
    } else {
        None
    };
    Ok(PreparedFilesystem {
        backend: BackendKind::Scratch,
        workspace_root: root.to_owned(),
        readonly: snapshot.fs().readonly().to_vec(),
        writable: snapshot.fs().writable().to_vec(),
        denied: snapshot.fs().deny().to_vec(),
        missing_denies: snapshot.fs().missing_denies().to_vec(),
        readonly_narrowed: readonly_narrowed(snapshot),
        scratch: Some(scratch),
        private_tmp,
        devices_default: snapshot.fs().devices_default(),
        devices_allow: snapshot.fs().devices_allow().to_vec(),
    })
}

fn readonly_narrowed(snapshot: &PolicySnapshot) -> bool {
    snapshot
        .job_restrictions()
        .filesystem
        .as_ref()
        .is_some_and(|job| job.read_only.is_some())
}

fn prepare_private_tmp(
    snapshot: &PolicySnapshot,
) -> Result<(Option<ScratchLease>, Option<PathBuf>), LaunchError> {
    if snapshot.fs().tmp() == TmpMode::Host {
        return Ok((None, None));
    }
    validate_private_tmp(snapshot)?;
    let mut scratch = ScratchLease::create(snapshot.job_scratch_root())?;
    let private_tmp = scratch.create_private_tmp()?;
    Ok((Some(scratch), Some(private_tmp)))
}

fn validate_private_tmp(snapshot: &PolicySnapshot) -> Result<(), LaunchError> {
    if snapshot.fs().tmp() == TmpMode::Host {
        return Ok(());
    }
    let tmp = snapshot.job_scratch_root().join("tmp");
    if !snapshot
        .fs()
        .writable()
        .iter()
        .any(|grant| tmp.starts_with(grant))
    {
        return Err(LaunchError::InvalidPlan(
            "private tmp must be covered by an existing writable policy grant".into(),
        ));
    }
    for host in ["/tmp", "/var/tmp", "/dev/shm"] {
        let root = canonical_host_root(Path::new(host))?;
        if snapshot
            .fs()
            .readonly()
            .iter()
            .chain(snapshot.fs().writable())
            .any(|grant| root.starts_with(grant))
        {
            return Err(LaunchError::InvalidPlan(format!(
                "private tmp cannot coexist with a grant covering host temporary root {}",
                root.display()
            )));
        }
    }
    Ok(())
}

/// Account for aliases even when a standard temporary directory is absent:
/// resolve its existing ancestor and append only the missing path components.
fn canonical_host_root(path: &Path) -> io::Result<PathBuf> {
    let mut ancestor = path.to_owned();
    let mut missing = Vec::new();
    loop {
        match fs::symlink_metadata(&ancestor) {
            Ok(_) => {
                let mut resolved = fs::canonicalize(&ancestor)?;
                for component in missing.iter().rev() {
                    resolved.push(component);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let component = ancestor.file_name().ok_or(error)?.to_owned();
                missing.push(component);
                ancestor.pop();
            }
            Err(error) => return Err(error),
        }
    }
}

pub fn prepare(snapshot: &PolicySnapshot) -> Result<PreparedFilesystem, LaunchError> {
    match snapshot.fs().backend() {
        BackendKind::Plain => prepare_plain(snapshot),
        BackendKind::Scratch => prepare_scratch(snapshot),
        BackendKind::Workspace => Err(LaunchError::Unsupported(
            "workspace filesystem backend is not implemented",
        )),
    }
}
