//! Filesystem grant path resolution and explicit final-component aliases.

use super::{
    check_mount_kind, cstring, cvt,
    deny::{same_object, Mountpoint},
    devices, filesystem_type, invalid, relative, set_attributes, stat_fd, validate_path, Grant,
    OpenHow, AT_EMPTY_PATH, AT_RECURSIVE, MOUNT_ATTR_NODEV, MOUNT_ATTR_NOSUID, MOUNT_ATTR_RDONLY,
    MOVE_MOUNT_EMPTY,
};
use crate::enforcement::{internal_fd, landlock, LaunchError};
use hypershell_core::policy::DirectoryDeny;
use std::{
    ffi::{CStr, CString},
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
};

const NO_MAGICLINKS: u64 = 0x02;
const NO_SYMLINKS: u64 = 0x04;
const BENEATH: u64 = 0x08;
const IN_ROOT: u64 = 0x10;
const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x0020_0000;

#[derive(Debug)]
pub(super) struct RequestedAlias {
    pub(super) path: PathBuf,
    target: PathBuf,
    source: OwnedFd,
    writable: bool,
    directory: bool,
}

#[derive(Debug)]
pub(super) struct Alias {
    pub(super) path: PathBuf,
    pub(super) target: PathBuf,
    pub(super) source: OwnedFd,
    pub(super) writable: bool,
    pub(super) directory: bool,
    pub(super) readonly_mount: bool,
    path_relative: CString,
    target_relative: CString,
    target_absolute: CString,
}

/// Open the named object without traversing any alias. O_PATH and O_NOFOLLOW
/// allow inspecting a link at the final component itself.
pub(super) fn open_declared(path: &Path) -> Result<OwnedFd, LaunchError> {
    open_grant(path, false).map(|(fd, _)| fd)
}

/// Only an exact read-only file grant can use a regular link in a parent
/// component. Preserve the declared mount point and pin the resolved source.
pub(super) fn open_grant(
    path: &Path,
    readonly: bool,
) -> Result<(OwnedFd, Option<PathBuf>), LaunchError> {
    let name = cstring(path.as_os_str().as_bytes())?;
    let open = |resolve| open_owned(libc::AT_FDCWD, &name, libc::O_NOFOLLOW, resolve);
    let pin_error = |error: io::Error| {
        invalid(format!(
            "cannot pin namespace grant {}: {error}",
            path.display()
        ))
    };
    match open(NO_MAGICLINKS | NO_SYMLINKS) {
        Ok(source) => Ok((source, None)),
        Err(error) if readonly && error.raw_os_error() == Some(libc::ELOOP) => {
            let source = open(NO_MAGICLINKS).map_err(pin_error)?;
            if stat_fd(source.as_raw_fd())?.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(pin_error(error));
            }
            let resolved = pinned_path(&source)?;
            let reopened = open_declared(&resolved)?;
            same_object(source.as_raw_fd(), reopened.as_raw_fd())
                .map_err(io::Error::from_raw_os_error)?;
            Ok((source, Some(resolved)))
        }
        Err(error) => Err(pin_error(error)),
    }
}

impl RequestedAlias {
    pub(super) fn resolve(
        path: &Path,
        link: &OwnedFd,
        writable: bool,
        private_pid: bool,
    ) -> Result<Self, LaunchError> {
        check_mount_kind(
            path,
            filesystem_type(link.as_raw_fd())?,
            writable,
            private_pid,
        )?;
        let source = resolve_link(path, link).map_err(|error| {
            invalid(format!(
                "cannot resolve filesystem alias {}: {error}",
                path.display()
            ))
        })?;
        // The kernel gives us the absolute spelling of the pinned final object,
        // including any normal links in the alias target. A later reopen checks
        // that this spelling really names the same object inside the sandbox.
        let target = pinned_path(&source)?;
        validate_path(&target, writable, private_pid)?;
        check_mount_kind(
            &target,
            filesystem_type(source.as_raw_fd())?,
            writable,
            private_pid,
        )?;
        if target.to_str().is_none() {
            return Err(invalid(format!(
                "filesystem alias target is not UTF-8: {target:?}"
            )));
        }
        let stat = stat_fd(source.as_raw_fd())?;
        let directory = stat.st_mode & libc::S_IFMT == libc::S_IFDIR;
        if !directory && stat.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(invalid(format!(
                "unsupported filesystem alias target {target:?}"
            )));
        }
        let reopened = landlock::open_path(&target)?;
        same_object(source.as_raw_fd(), reopened.as_raw_fd())
            .map_err(io::Error::from_raw_os_error)?;
        Ok(Self {
            path: path.to_owned(),
            target,
            source,
            writable,
            directory,
        })
    }

    // The root clone already contains the link. Never create or replace a
    // host entry, or silently treat a writable target as a read-only alias.
    pub(super) fn inherited_anchor(
        self,
        link: OwnedFd,
        grants: &[Grant],
    ) -> Result<Option<Mountpoint>, LaunchError> {
        let target = grants
            .iter()
            .rev()
            .find(|g| self.target.starts_with(&g.path));
        if super::reserved_tree(&self.target)
            || !target.is_some_and(|g| g.writable == self.writable)
        {
            return Err(invalid(format!(
                "grant the canonical target of {} explicitly: {}",
                self.path.display(),
                self.target.display()
            )));
        }
        if self.writable {
            return Ok(None);
        }
        Mountpoint::link(self.path, link, self.source).map(Some)
    }

    pub(super) fn compile(
        self,
        grants: &[Grant],
        denies: &[DirectoryDeny],
    ) -> Result<Alias, LaunchError> {
        if grants
            .iter()
            .any(|grant| self.path.starts_with(&grant.path) || grant.path.starts_with(&self.path))
        {
            return Err(invalid(format!(
                "filesystem alias {} conflicts with a direct grant on its path",
                self.path.display()
            )));
        }
        if denies.iter().any(|deny| {
            self.target.starts_with(&deny.declared) || self.target.starts_with(&deny.resolved)
        }) {
            return Err(invalid(format!(
                "filesystem alias {} targets denied path {}",
                self.path.display(),
                self.target.display()
            )));
        }
        // A deny can be declared using the alias spelling. Verify that the
        // target we pinned agrees with the core's earlier resolution of that
        // deny, before it is installed under its resolved spelling.
        for deny in denies {
            let Ok(suffix) = deny.declared.strip_prefix(&self.path) else {
                continue;
            };
            if suffix.as_os_str().is_empty() {
                continue;
            }
            let verified = open_owned(
                self.source.as_raw_fd(),
                &cstring(suffix.as_os_str().as_bytes())?,
                libc::O_DIRECTORY,
                NO_MAGICLINKS,
            )
            .and_then(|fd| pinned_path(&fd));
            if !verified.is_ok_and(|path| path == deny.resolved) {
                return Err(invalid(format!(
                    "filesystem alias {} changed the target of deny {}",
                    self.path.display(),
                    deny.declared.display()
                )));
            }
        }
        let grant = grants
            .iter()
            .rev()
            .find(|grant| {
                self.target == grant.path
                    || (grant.directory && self.target.starts_with(&grant.path))
            })
            .ok_or_else(|| {
                invalid(format!(
                    "filesystem alias {} requires a direct grant covering {}",
                    self.path.display(),
                    self.target.display()
                ))
            })?;
        if self.writable && !grant.writable {
            return Err(invalid(format!(
                "writable filesystem alias {} targets readonly grant {}",
                self.path.display(),
                grant.path.display()
            )));
        }
        // A writable ancestor can let the payload replace an intervening name.
        // A writable descendant would also defeat a readonly alias unless the
        // projected tree is recursively readonly.
        let readonly_mount = !self.writable
            && grants.iter().any(|grant| {
                grant.writable
                    && (self.target.starts_with(&grant.path)
                        || (self.directory && grant.path.starts_with(&self.target)))
            });
        Ok(Alias {
            path_relative: relative(&self.path)?,
            target_relative: relative(&self.target)?,
            target_absolute: cstring(self.target.as_os_str().as_bytes())?,
            path: self.path,
            target: self.target,
            source: self.source,
            writable: self.writable,
            directory: self.directory,
            readonly_mount,
        })
    }
}

impl Alias {
    /// Create links only on the private scaffold, before any source is mounted.
    pub(super) unsafe fn create_link(&self, root: RawFd) -> Result<(), i32> {
        if !self.readonly_mount {
            unsafe {
                cvt(libc::symlinkat(
                    self.target_absolute.as_ptr(),
                    root,
                    self.path_relative.as_ptr(),
                ) as libc::c_long)?;
            }
        }
        Ok(())
    }

    /// Verify the selected target in the installed namespace. A readonly view
    /// clones this already-masked tree so denied descendants stay hidden.
    pub(super) unsafe fn install(&self, root: RawFd) -> Result<(), i32> {
        unsafe {
            let source = open_in_root(root, &self.target_relative)?;
            same_object(source, self.source.as_raw_fd())?;
            if self.readonly_mount {
                let extra_flags = if self.directory { AT_RECURSIVE } else { 0 };
                let tree = devices::clone_mount(source, extra_flags)?;
                // An internal symlink could resolve back through the writable
                // spelling of this tree, so traversal in a readonly view stops
                // at symlinks. The original mount retains its own attributes.
                if !crate::kernel_compat::legacy_mounts() {
                    set_attributes(
                        tree,
                        MOUNT_ATTR_RDONLY
                            | MOUNT_ATTR_NOSUID
                            | MOUNT_ATTR_NODEV
                            | MOUNT_ATTR_NOSYMFOLLOW,
                        AT_EMPTY_PATH | extra_flags,
                    )?;
                }
                let target = open_in_root(root, &self.path_relative)?;
                cvt(libc::syscall(
                    libc::SYS_move_mount,
                    tree,
                    c"".as_ptr(),
                    target,
                    c"".as_ptr(),
                    MOVE_MOUNT_EMPTY,
                ))?;
                if crate::kernel_compat::legacy_mounts() {
                    set_attributes(
                        tree,
                        MOUNT_ATTR_RDONLY
                            | MOUNT_ATTR_NOSUID
                            | MOUNT_ATTR_NODEV
                            | MOUNT_ATTR_NOSYMFOLLOW,
                        AT_EMPTY_PATH | extra_flags,
                    )?;
                }
                libc::close(tree);
                libc::close(target);
            }
            libc::close(source);
        }
        Ok(())
    }
}

fn resolve_link(path: &Path, link: &OwnedFd) -> io::Result<OwnedFd> {
    let parent = landlock::open_path(path.parent().expect("validated absolute alias path"))?;
    let name = CString::new(path.file_name().expect("validated alias name").as_bytes())?;
    let reopened = open_owned(
        parent.as_raw_fd(),
        &name,
        libc::O_NOFOLLOW,
        NO_MAGICLINKS | NO_SYMLINKS,
    )?;
    same_object(link.as_raw_fd(), reopened.as_raw_fd()).map_err(io::Error::from_raw_os_error)?;
    // The empty pathname reads the pinned symlink itself, including when the
    // directory entry is replaced concurrently.
    let mut raw = [0u8; libc::PATH_MAX as usize];
    let len = unsafe {
        libc::readlinkat(
            link.as_raw_fd(),
            c"".as_ptr(),
            raw.as_mut_ptr().cast(),
            raw.len(),
        )
    };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize == raw.len() {
        return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    let target = CString::new(&raw[..len as usize])?;
    open_owned(parent.as_raw_fd(), &target, 0, NO_MAGICLINKS)
}

fn pinned_path(source: &OwnedFd) -> io::Result<PathBuf> {
    fs::read_link(format!("/proc/self/fd/{}", source.as_raw_fd()))
}

fn open_owned(parent: RawFd, path: &CStr, flags: libc::c_int, resolve: u64) -> io::Result<OwnedFd> {
    let fd = unsafe { open_path_at(parent, path, flags, resolve) }
        .map_err(io::Error::from_raw_os_error)?;
    internal_fd(unsafe { OwnedFd::from_raw_fd(fd) })
}

unsafe fn open_in_root(root: RawFd, path: &CStr) -> Result<RawFd, i32> {
    unsafe { open_path_at(root, path, 0, BENEATH | NO_MAGICLINKS | NO_SYMLINKS) }
}

pub(super) unsafe fn open_link(root: RawFd, path: &CStr) -> Result<RawFd, i32> {
    unsafe {
        open_path_at(
            root,
            path,
            libc::O_NOFOLLOW,
            BENEATH | NO_MAGICLINKS | NO_SYMLINKS,
        )
    }
}

// Resolve absolute and relative link targets in the installed task view.
pub(super) unsafe fn verify_destination(
    root: RawFd,
    path: &CStr,
    expected: RawFd,
) -> Result<(), i32> {
    let fd = unsafe { open_path_at(root, path, 0, IN_ROOT | NO_MAGICLINKS)? };
    same_object(fd, expected)?;
    let mount =
        super::MountIdentity::read(fd).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    unsafe { libc::close(fd) };
    if mount.flags & libc::ST_RDONLY == 0 {
        return Err(libc::ESTALE);
    }
    Ok(())
}

unsafe fn open_path_at(
    parent: RawFd,
    path: &CStr,
    flags: libc::c_int,
    resolve: u64,
) -> Result<RawFd, i32> {
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC | flags) as u64,
        mode: 0,
        resolve,
    };
    unsafe {
        cvt(libc::syscall(
            libc::SYS_openat2,
            parent,
            path.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        ))
        .map(|fd| fd as RawFd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::symlink, time::SystemTime};

    #[test]
    fn explicit_alias_checks_backing_grants_and_denies() {
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }

        let temp = fs::canonicalize(std::env::temp_dir()).unwrap();
        let time = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let fixture = Fixture(temp.join(format!("hypershell-alias-{}-{time}", std::process::id())));
        let root = &fixture.0;
        let target = root.join("target");
        let previous = root.join("previous");
        let link = root.join("alias");
        fs::create_dir_all(target.join("private")).unwrap();
        fs::create_dir_all(previous.join("private")).unwrap();
        fs::create_dir_all(target.join("cache")).unwrap();
        symlink("target", root.join("middle")).unwrap();
        symlink("middle", &link).unwrap();

        let prepare = |writable| {
            let fd = open_declared(&link).unwrap();
            RequestedAlias::resolve(&link, &fd, writable, false).unwrap()
        };
        let grant = |path: &Path, writable| {
            let source = open_declared(path).unwrap();
            Grant {
                path: path.to_owned(),
                host_path: cstring(path.as_os_str().as_bytes()).unwrap(),
                relative: relative(path).unwrap(),
                identity: super::super::MountIdentity::read(source.as_raw_fd()).unwrap(),
                source,
                writable,
                directory: true,
                device: false,
                runtime: false,
                nested_mounts: Vec::new(),
            }
        };
        let readonly = grant(&target, false);
        let alias = prepare(false)
            .compile(std::slice::from_ref(&readonly), &[])
            .unwrap();
        assert_eq!(alias.target, target);
        assert!(!alias.readonly_mount);
        let mismatch = prepare(true)
            .compile(std::slice::from_ref(&readonly), &[])
            .unwrap_err();
        assert!(mismatch.to_string().contains("targets readonly grant"));
        let missing = prepare(false).compile(&[], &[]).unwrap_err();
        assert!(missing.to_string().contains("requires a direct grant"));

        let mismatch = prepare(false)
            .inherited_anchor(open_declared(&link).unwrap(), &[grant(root, true)])
            .unwrap_err();
        assert!(mismatch.to_string().contains("grant the canonical target"));

        let deny = DirectoryDeny {
            declared: link.join("private"),
            resolved: previous.join("private"),
        };
        let stale = prepare(false)
            .compile(std::slice::from_ref(&readonly), &[deny])
            .unwrap_err();
        assert!(stale.to_string().contains("changed the target of deny"));

        let nested = grant(&target.join("cache"), true);
        let alias = prepare(false).compile(&[readonly, nested], &[]).unwrap();
        assert!(alias.readonly_mount);

        let magic = root.join("magic");
        symlink(
            format!("/proc/self/fd/{}", alias.source.as_raw_fd()),
            &magic,
        )
        .unwrap();
        let fd = open_declared(&magic).unwrap();
        assert_eq!(
            resolve_link(&magic, &fd).unwrap_err().raw_os_error(),
            Some(libc::ELOOP)
        );

        fs::write(target.join("data"), b"data").unwrap();
        symlink("absent", root.join("dangling")).unwrap();
        symlink("cycle", root.join("cycle")).unwrap();
        for rejected in [
            magic.join("data"),
            root.join("dangling/data"),
            root.join("cycle/data"),
            link.join("cache"),
        ] {
            assert!(open_grant(&rejected, true).is_err(), "{rejected:?}");
        }
        assert!(open_grant(&link.join("data"), false).is_err());
    }
}
