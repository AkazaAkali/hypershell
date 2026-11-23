//! Directory denies in a private mount namespace.
use super::{
    cvt, relative, stat_fd, Grant, OpenHow, AT_EMPTY_PATH, AT_RECURSIVE, MAX_MOUNTS,
    MOUNT_ATTR_NODEV, MOUNT_ATTR_NOSUID, MOUNT_ATTR_RDONLY, MOVE_MOUNT_EMPTY, OPEN_TREE_CLONE,
};
use crate::enforcement::LaunchError;
use hypershell_core::policy::DirectoryDeny;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsStr},
    os::{
        fd::{AsRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
};

const MOUNT_ATTR_NOEXEC: u64 = 0x08;

#[derive(Debug, Default)]
pub(super) struct DenyMounts {
    anchors: Vec<Mountpoint>,
    masks: Vec<Mountpoint>,
}

#[derive(Debug)]
struct Mountpoint {
    path: PathBuf,
    target: CString,
    host: OwnedFd,
}

impl DenyMounts {
    pub(super) fn prepare(denies: &[DirectoryDeny], grants: &[Grant]) -> Result<Self, LaunchError> {
        let mut paths = BTreeSet::new();
        for deny in denies {
            paths.insert(deny.resolved.as_path());
            // Explicit system alias grants can present the host symlink's
            // spelling as an actual mount path. Cover that spelling only when
            // it was explicitly denied as well.
            if deny.declared != deny.resolved
                && visible_source(&deny.declared, grants)
                    .is_some_and(|(_, source)| source == deny.resolved)
            {
                paths.insert(deny.declared.as_path());
            }
        }

        let mut masks: Vec<Mountpoint> = Vec::new();
        let mut anchors = BTreeMap::new();
        for path in paths {
            if masks.iter().any(|mask| path.starts_with(&mask.path)) {
                continue;
            }
            let Some((_, source)) = visible_source(path, grants) else {
                // A directory outside all grants is already hidden by default.
                continue;
            };
            masks.push(Mountpoint::pin(path, &source)?);
            for ancestor in path.ancestors().skip(1) {
                let Some((grant, source)) = visible_source(ancestor, grants) else {
                    break;
                };
                if ancestor != grant.path && grant.writable && !anchors.contains_key(ancestor) {
                    anchors.insert(ancestor.to_owned(), Mountpoint::pin(ancestor, &source)?);
                }
            }
        }
        if grants.len() + anchors.len() + masks.len() > MAX_MOUNTS {
            return Err(LaunchError::Unsupported(
                "filesystem deny mount count exceeds supported limit",
            ));
        }
        Ok(Self {
            anchors: anchors.into_values().collect(),
            masks,
        })
    }

    pub(super) fn paths(&self) -> impl Iterator<Item = &Path> {
        self.masks.iter().map(|entry| entry.path.as_path())
    }

    /// Called after the grants are visible in the disposable child. All
    /// path strings and descriptors were prepared before fork.
    pub(super) unsafe fn install(&self, root: RawFd) -> Result<(), i32> {
        unsafe {
            for anchor in &self.anchors {
                let target = anchor.reopen(root)?;
                // Keep a writable ancestor at its current path in this
                // namespace. A recursive clone retains its approved submounts.
                let tree = cvt(libc::syscall(
                    libc::SYS_open_tree,
                    target,
                    c"".as_ptr(),
                    OPEN_TREE_CLONE | libc::O_CLOEXEC as u32 | AT_EMPTY_PATH | AT_RECURSIVE,
                ))? as RawFd;
                anchor.attach(root, tree, target)?;
            }
            for mask in &self.masks {
                let target = mask.reopen(root)?;
                let context = cvt(libc::syscall(libc::SYS_fsopen, c"tmpfs".as_ptr(), 1))? as RawFd;
                cvt(libc::syscall(
                    libc::SYS_fsconfig,
                    context,
                    1,
                    c"mode".as_ptr(),
                    c"0000".as_ptr(),
                    0,
                ))?;
                cvt(libc::syscall(
                    libc::SYS_fsconfig,
                    context,
                    6,
                    std::ptr::null::<libc::c_char>(),
                    std::ptr::null::<libc::c_char>(),
                    0,
                ))?;
                let hidden = cvt(libc::syscall(
                    libc::SYS_fsmount,
                    context,
                    1,
                    MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
                ))? as RawFd;
                libc::close(context);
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
        if !grant.directory {
            return None;
        }
        let suffix = path.strip_prefix(&grant.path).ok()?;
        let source = Path::new(OsStr::from_bytes(grant.host_path.to_bytes()));
        Some((grant, source.join(suffix)))
    })
}

impl Mountpoint {
    fn pin(path: &Path, source: &Path) -> Result<Self, LaunchError> {
        let host = super::super::landlock::open_path(source).map_err(|error| {
            LaunchError::InvalidPlan(format!("cannot pin filesystem deny path {path:?}: {error}"))
        })?;
        if stat_fd(host.as_raw_fd())?.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(LaunchError::Unsupported(
                "filesystem.deny supports directory targets only",
            ));
        }
        Ok(Self {
            path: path.to_owned(),
            target: relative(path)?,
            host,
        })
    }

    unsafe fn reopen(&self, root: RawFd) -> Result<RawFd, i32> {
        let target = unsafe { self.open_in(root)? };
        // Verify the exact mount target across preparation and installation.
        // This comparison does not extend the rule to any other name.
        same_object(target, self.host.as_raw_fd())?;
        Ok(target)
    }

    unsafe fn open_in(&self, root: RawFd) -> Result<RawFd, i32> {
        let how = OpenHow {
            flags: (libc::O_PATH | libc::O_CLOEXEC | libc::O_DIRECTORY) as u64,
            mode: 0,
            resolve: 0x0e, // RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS
        };
        unsafe {
            cvt(libc::syscall(
                libc::SYS_openat2,
                root,
                self.target.as_ptr(),
                &how,
                std::mem::size_of::<OpenHow>(),
            ))
            .map(|fd| fd as RawFd)
        }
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
            let installed = self.open_in(root)?;
            same_object(installed, tree)?;
            libc::close(installed);
            libc::close(tree);
            libc::close(target);
            libc::close(self.host.as_raw_fd());
        }
        Ok(())
    }
}

fn same_object(left: RawFd, right: RawFd) -> Result<(), i32> {
    let stat = |fd| stat_fd(fd).map_err(|error| error.raw_os_error().unwrap_or(libc::EIO));
    let (left, right) = (stat(left)?, stat(right)?);
    if (left.st_dev, left.st_ino) != (right.st_dev, right.st_ino) {
        return Err(libc::ESTALE);
    }
    Ok(())
}
