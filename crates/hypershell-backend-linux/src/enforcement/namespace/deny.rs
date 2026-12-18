//! Deny masks and mount points that keep protected paths in place.
use super::{
    alias, cvt, devices, relative, set_attributes, stat_fd, Grant, AT_EMPTY_PATH, AT_RECURSIVE,
    MAX_MOUNTS, MOUNT_ATTR_NODEV, MOUNT_ATTR_NOSUID, MOUNT_ATTR_RDONLY, MOVE_MOUNT_EMPTY,
};
use crate::enforcement::LaunchError;
use hypershell_core::policy::DirectoryDeny;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString, OsStr},
    os::{
        fd::{AsRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
};

const MOUNT_ATTR_NOEXEC: u64 = 0x08;
const MASK_FLAGS: u64 =
    MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC;

#[derive(Debug, Default)]
pub(super) struct DenyMounts {
    anchors: Vec<Mountpoint>,
    masks: Vec<Mountpoint>,
}

#[derive(Debug)]
pub(super) struct Mountpoint {
    path: PathBuf,
    target: CString,
    host: OwnedFd,
    kind: MountTarget,
}

#[derive(Debug)]
enum MountTarget {
    Directory,
    File,
    Link { destination: OwnedFd },
}

impl DenyMounts {
    pub(super) fn prepare(
        denies: &[DirectoryDeny],
        grants: &[Grant],
        root_access: bool,
        links: Vec<Mountpoint>,
    ) -> Result<Self, LaunchError> {
        let paths: BTreeSet<_> = denies.iter().map(|deny| deny.resolved.as_path()).collect();

        let mut masks: Vec<Mountpoint> = Vec::new();
        let mut anchors = BTreeMap::new();
        for path in paths {
            if root_access && super::reserved_tree(path) {
                return Err(super::invalid(format!(
                    "deny {path:?} conflicts with a reserved view"
                )));
            }
            if masks.iter().any(|mask| path.starts_with(&mask.path)) {
                continue;
            }
            let Some((_, source)) = visible_source(path, grants) else {
                // A directory outside all grants is already hidden by default.
                continue;
            };
            // The compiler admits file denies by profile. A narrowed job
            // still needs these masks even when its effective root_access is false.
            masks.push(Mountpoint::pin(path, &source, true)?);
        }
        // A writable root also exposes the parents of read-only grants.
        // Keep those parents in place just as we do for deny masks.
        let protected = grants
            .iter()
            .filter(|g| root_access && !g.writable && !super::reserved_tree(&g.path));
        for path in masks
            .iter()
            .chain(&links)
            .map(|m| &m.path)
            .chain(protected.map(|g| &g.path))
        {
            for ancestor in path.ancestors().skip(1) {
                let Some((grant, source)) = visible_source(ancestor, grants) else {
                    break;
                };
                if ancestor != grant.path && grant.writable && !anchors.contains_key(ancestor) {
                    anchors.insert(
                        ancestor.to_owned(),
                        Mountpoint::pin(ancestor, &source, false)?,
                    );
                }
            }
        }
        if grants.len() + anchors.len() + links.len() + masks.len() > MAX_MOUNTS {
            return Err(LaunchError::Unsupported(
                "filesystem deny mount count exceeds supported limit",
            ));
        }
        Ok(Self {
            anchors: anchors.into_values().chain(links).collect(),
            masks,
        })
    }

    pub(super) fn paths(&self) -> impl Iterator<Item = &Path> {
        self.masks.iter().map(|entry| entry.path.as_path())
    }

    pub(super) fn needs_mask_file(&self) -> bool {
        self.masks
            .iter()
            .any(|mask| matches!(mask.kind, MountTarget::File))
    }

    /// Called after the grants are visible in the disposable child. All
    /// path strings and descriptors were prepared before fork.
    pub(super) unsafe fn install(
        &self,
        root: RawFd,
        scaffold: RawFd,
        mask_source: &CStr,
    ) -> Result<(), i32> {
        unsafe {
            for anchor in &self.anchors {
                let target = anchor.reopen(root)?;
                // A mount point cannot be unlinked or renamed. Keep submounts
                // on ancestors, but bind the link itself without following it.
                let flags = if matches!(anchor.kind, MountTarget::Link { .. }) {
                    libc::AT_SYMLINK_NOFOLLOW as u32
                } else {
                    AT_RECURSIVE
                };
                let tree = devices::clone_mount(target, flags)?;
                anchor.attach(root, tree, target)?;
            }
            for mask in &self.masks {
                let target = mask.reopen(root)?;
                let hidden = if matches!(mask.kind, MountTarget::Directory) {
                    devices::fs_mount(c"tmpfs", &[(c"mode", Some(c"0000"))], MASK_FLAGS)?
                } else {
                    // An empty mode-000 file on the private scaffold matches
                    // the target type. Seal the bind before entering the view.
                    let file = devices::open(scaffold, mask_source)?;
                    let tree = devices::clone_mount(file, 0)?;
                    libc::close(file);
                    tree
                };
                mask.attach(root, hidden, target)?;
            }
        }
        Ok(())
    }
}

/// Find just the source of the named path under its closest directory grant.
/// No other paths that happen to expose the same source are considered.
fn visible_source<'a>(path: &Path, grants: &'a [Grant]) -> Option<(&'a Grant, PathBuf)> {
    grants.iter().rev().find_map(|grant| {
        if grant.runtime || !grant.directory {
            return None;
        }
        let suffix = path.strip_prefix(&grant.path).ok()?;
        let source = Path::new(OsStr::from_bytes(grant.host_path.to_bytes()));
        Some((grant, source.join(suffix)))
    })
}

impl Mountpoint {
    pub(super) fn link(
        path: PathBuf,
        host: OwnedFd,
        destination: OwnedFd,
    ) -> Result<Self, LaunchError> {
        Ok(Self {
            target: relative(&path)?,
            path,
            host,
            kind: MountTarget::Link { destination },
        })
    }

    fn pin(path: &Path, source: &Path, allow_file: bool) -> Result<Self, LaunchError> {
        let host = super::super::landlock::open_path(source).map_err(|error| {
            LaunchError::InvalidPlan(format!("cannot pin filesystem deny path {path:?}: {error}"))
        })?;
        let kind = match stat_fd(host.as_raw_fd())?.st_mode & libc::S_IFMT {
            libc::S_IFDIR => MountTarget::Directory,
            libc::S_IFREG if allow_file => MountTarget::File,
            _ => {
                return Err(LaunchError::Unsupported(
                    "unexpected filesystem.deny target type",
                ))
            }
        };
        Ok(Self {
            path: path.to_owned(),
            target: relative(path)?,
            host,
            kind,
        })
    }

    unsafe fn open(&self, root: RawFd) -> Result<RawFd, i32> {
        if matches!(self.kind, MountTarget::Link { .. }) {
            unsafe { alias::open_link(root, &self.target) }
        } else {
            unsafe { devices::open(root, &self.target) }
        }
    }

    unsafe fn reopen(&self, root: RawFd) -> Result<RawFd, i32> {
        let target = unsafe { self.open(root)? };
        // Verify the exact mount target across preparation and installation.
        // This comparison does not extend the rule to any other name.
        same_object(target, self.host.as_raw_fd())?;
        Ok(target)
    }

    unsafe fn attach(&self, root: RawFd, tree: RawFd, target: RawFd) -> Result<(), i32> {
        unsafe {
            cvt(libc::syscall(
                libc::SYS_move_mount,
                tree,
                c"".as_ptr(),
                target,
                c"".as_ptr(),
                MOVE_MOUNT_EMPTY,
            ))?;
            let installed = self.open(root)?;
            same_object(installed, tree)?;
            if let MountTarget::Link { destination } = &self.kind {
                // A bind and its source share an inode. Verify the actual mount.
                if crate::kernel_compat::mount_id(installed)?
                    != crate::kernel_compat::mount_id(tree)?
                {
                    return Err(libc::ESTALE);
                }
                alias::verify_destination(root, &self.target, destination.as_raw_fd())?;
                libc::close(destination.as_raw_fd());
            } else if matches!(self.kind, MountTarget::File) {
                set_attributes(installed, MASK_FLAGS, AT_EMPTY_PATH)?;
            }
            libc::close(installed);
            libc::close(tree);
            libc::close(target);
            libc::close(self.host.as_raw_fd());
        }
        Ok(())
    }
}

pub(super) fn same_object(left: RawFd, right: RawFd) -> Result<(), i32> {
    let stat = |fd| stat_fd(fd).map_err(|error| error.raw_os_error().unwrap_or(libc::EIO));
    let (left, right) = (stat(left)?, stat(right)?);
    if (left.st_dev, left.st_ino) != (right.st_dev, right.st_ino) {
        return Err(libc::ESTALE);
    }
    Ok(())
}
