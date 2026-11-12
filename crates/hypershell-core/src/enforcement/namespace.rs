//! Mandatory Linux filesystem boundary, independent of Landlock.
//!
//! Parent preparation pins every source. The fork child builds a detached,
//! empty tmpfs, attaches only those sources, pivots away from the old root, and
//! drops all namespace capabilities. Nothing on the post-fork path allocates.

use super::LaunchError;
use crate::filesystem::PreparedFilesystem;
use serde::Serialize;
use std::{
    ffi::{CString, OsString},
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const AT_EMPTY_PATH: u32 = 0x1000;
const OPEN_TREE_CLONE: u32 = 1;
const MOVE_MOUNT_EMPTY: u32 = 0x44;
const MOUNT_ATTR_RDONLY: u64 = 1;
const MOUNT_ATTR_NOSUID: u64 = 2;
const MOUNT_ATTR_NODEV: u64 = 4;
const MAX_MOUNTS: usize = 245;

#[derive(Debug, Serialize)]
pub(crate) struct NamespaceSpec {
    schema: u32,
    uid: u32,
    gid: u32,
    pub mounts: Vec<MountSpec>,
    aliases: Vec<AliasSpec>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MountSpec {
    path: String,
    writable: bool,
    directory: bool,
    device: bool,
}

#[derive(Debug, Serialize)]
struct AliasSpec {
    path: String,
    target: String,
}

#[derive(Debug)]
struct Grant {
    path: PathBuf,
    /// Absolute host path, built before fork. The child reopens this path
    /// after its mount namespace is private; the pre-unshare descriptor is
    /// only an identity check.
    host_path: CString,
    relative: CString,
    source: OwnedFd,
    writable: bool,
    directory: bool,
    device: bool,
}

#[derive(Debug)]
struct Scaffold {
    path: CString,
    directory: bool,
}

#[derive(Debug)]
struct Alias {
    path: CString,
    target: CString,
}

#[derive(Debug)]
pub(crate) struct NamespacePlan {
    spec: NamespaceSpec,
    staging: Staging,
    grants: Vec<Grant>,
    scaffold: Vec<Scaffold>,
    aliases: Vec<Alias>,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
}

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

impl NamespacePlan {
    pub(crate) fn prepare(filesystem: &PreparedFilesystem) -> Result<Self, LaunchError> {
        let mountpoints = mountpoints()?;
        let mut grants = Vec::new();
        for (paths, writable) in [
            (filesystem.readonly(), false),
            (filesystem.writable(), true),
        ] {
            for path in paths {
                // /bin, /sbin, /lib and /lib64 are symlinks into /usr on
                // merged-usr systems. Mount the real directory and let the
                // alias pass recreate the standard name. Following any other
                // symlink would grant a different object than the policy named.
                let resolved = resolve_standard_alias(path)?;
                let path = resolved.as_path();
                validate_path(path)?;
                let source = match filesystem.pin_scratch_grant(path)? {
                    Some(fd) => fd,
                    None => super::landlock::open_path(path).map_err(|error| {
                        invalid(format!(
                            "cannot pin namespace grant {}: {error}",
                            path.display()
                        ))
                    })?,
                };
                let stat = stat_fd(source.as_raw_fd())?;
                let directory = stat.st_mode & libc::S_IFMT == libc::S_IFDIR;
                let device = match path.to_str() {
                    Some("/dev/null") => is_device(&stat, 1, 3),
                    Some("/dev/tty") => is_device(&stat, 5, 0),
                    _ => false,
                };
                if matches!(path.to_str(), Some("/dev/null" | "/dev/tty")) && !device {
                    return Err(invalid(format!(
                        "namespace standard device has the wrong identity: {}",
                        path.display()
                    )));
                }
                if !directory && stat.st_mode & libc::S_IFMT != libc::S_IFREG && !device {
                    return Err(invalid(format!(
                        "unsupported namespace grant object {}",
                        path.display()
                    )));
                }
                let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
                // SAFETY: source owns a live descriptor and info is writable.
                if unsafe { libc::fstatfs(source.as_raw_fd(), info.as_mut_ptr()) } < 0 {
                    return Err(io::Error::last_os_error().into());
                }
                // Pseudo-filesystems expose authority beyond ordinary files.
                let kind = unsafe { info.assume_init() }.f_type as u64;
                if matches!(
                    kind,
                    0x9fa0
                        | 0x6265_6572
                        | 0x27e0_eb
                        | 0x6367_7270
                        | 0x6462_6720
                        | 0x7472_6163
                        | 0x7363_6673
                        | 0xf97c_ff8c
                        | 0xde5e_81e4
                        | 0xcafe_4a11
                        | 0x1cd1
                        | 0x6e73_6673
                        | 0x534f_434b
                        | 0x5049_5045
                        | 0x0904_1934
                        | 0x1980_0202
                ) {
                    return Err(invalid(format!(
                        "pseudo-filesystem grant is unsupported: {}",
                        path.display()
                    )));
                }
                if directory
                    && mountpoints
                        .iter()
                        .any(|mount| mount != path && mount.starts_with(path))
                {
                    return Err(invalid(format!(
                        "namespace directory grant contains a nested mount: {}",
                        path.display()
                    )));
                }
                grants.push(Grant {
                    path: path.to_path_buf(),
                    host_path: CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                        invalid(format!(
                            "namespace grant path contains an interior NUL: {}",
                            path.display()
                        ))
                    })?,
                    relative: relative(path)?,
                    source,
                    writable,
                    directory,
                    device,
                });
            }
        }
        grants = dedup_grants(grants);
        // Parent mounts first. Opening a later nested target uses NO_SYMLINKS
        // beneath the already mounted parent; missing targets fail closed.
        grants.sort_by(|left, right| {
            left.path
                .components()
                .count()
                .cmp(&right.path.components().count())
                .then_with(|| left.path.cmp(&right.path))
                .then_with(|| left.writable.cmp(&right.writable))
        });
        if grants.len() > MAX_MOUNTS {
            return Err(invalid("namespace grant count exceeds transport limit"));
        }
        Self::from_grants(grants)
    }

    fn from_grants(grants: Vec<Grant>) -> Result<Self, LaunchError> {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        if uid != unsafe { libc::geteuid() } || gid != unsafe { libc::getegid() } {
            return Err(invalid(
                "namespace setup requires matching real and effective identities",
            ));
        }
        let mut scaffold = std::collections::BTreeMap::<PathBuf, bool>::new();
        for grant in &grants {
            let mut path = grant.path.clone();
            scaffold.insert(path.clone(), grant.directory);
            while path.pop() && path != Path::new("/") {
                scaffold.insert(path.clone(), true);
            }
        }
        let mut aliases = Vec::new();
        let mut alias_specs = Vec::new();
        for name in ["/bin", "/sbin", "/lib", "/lib64"] {
            let path = Path::new(name);
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => {}
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            }
            let target = fs::canonicalize(path)?;
            if !grants
                .iter()
                .any(|grant| target.starts_with(&grant.path) || grant.path.starts_with(&target))
            {
                continue;
            }
            if scaffold.contains_key(path) {
                return Err(invalid(
                    "namespace grant conflicts with a standard system alias",
                ));
            }
            aliases.push(Alias {
                path: relative(path)?,
                target: cstring(target.as_os_str().as_bytes())?,
            });
            alias_specs.push(AliasSpec {
                path: name.to_owned(),
                target: utf8(&target)?.to_owned(),
            });
        }
        let mounts = grants
            .iter()
            .map(|grant| {
                Ok(MountSpec {
                    path: utf8(&grant.path)?.to_owned(),
                    writable: grant.writable,
                    directory: grant.directory,
                    device: grant.device,
                })
            })
            .collect::<Result<Vec<_>, LaunchError>>()?;
        let scaffold = scaffold
            .into_iter()
            .map(|(path, directory)| {
                Ok(Scaffold {
                    path: relative(&path)?,
                    directory,
                })
            })
            .collect::<Result<Vec<_>, LaunchError>>()?;
        Ok(Self {
            spec: NamespaceSpec {
                schema: 1,
                uid,
                gid,
                mounts,
                aliases: alias_specs,
            },
            staging: Staging::new()?,
            grants,
            scaffold,
            aliases,
            uid_map: format!("{uid} {uid} 1\n").into_bytes(),
            gid_map: format!("{gid} {gid} 1\n").into_bytes(),
        })
    }

    pub(crate) fn spec(&self) -> &NamespaceSpec {
        &self.spec
    }

    pub(crate) fn transfer_fds(&self) -> Result<Vec<OwnedFd>, LaunchError> {
        let mut result = Vec::with_capacity(self.grants.len() + 1);
        result.push(self.staging.directory.try_clone()?);
        for grant in &self.grants {
            result.push(grant.source.try_clone()?);
        }
        Ok(result)
    }

    pub(super) fn grants(&self) -> impl Iterator<Item = (&Path, bool, RawFd)> {
        self.grants.iter().map(|grant| {
            (
                grant.path.as_path(),
                grant.writable,
                grant.source.as_raw_fd(),
            )
        })
    }

    /// # Safety
    /// Only called in a disposable, freshly forked child, before untrusted code.
    /// The caller must exit immediately on error; descriptors created here are
    /// intentionally not wrapped in destructors on the post-fork path.
    pub(crate) unsafe fn install(&self) -> Result<(), i32> {
        unsafe {
            if self.grants.len() > MAX_MOUNTS {
                return Err(libc::E2BIG);
            }
            let mut detached = [-1i32; MAX_MOUNTS];
            cvt(libc::syscall(
                libc::SYS_unshare,
                libc::CLONE_NEWUSER | libc::CLONE_NEWNS,
            ))?;
            write_map(c"/proc/self/setgroups", b"deny\n")?;
            write_map(c"/proc/self/uid_map", &self.uid_map)?;
            write_map(c"/proc/self/gid_map", &self.gid_map)?;
            cvt(libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_PRIVATE | libc::MS_REC,
                std::ptr::null(),
            ) as libc::c_long)?;
            // Clone only after the new mount namespace is private. A clone
            // taken in the host namespace stays in that shared peer group, and
            // moving it then publishes the mount back to the host. The
            // pre-unshare O_PATH fd itself cannot be cloned after CLONE_NEWNS
            // (EINVAL); reopen the same inode by path and fail closed if it
            // was replaced.
            for (index, grant) in self.grants.iter().enumerate() {
                let mut flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                if grant.directory {
                    flags |= libc::O_DIRECTORY;
                }
                let reopened =
                    cvt(libc::open(grant.host_path.as_ptr(), flags) as libc::c_long)? as RawFd;
                let mut current = std::mem::MaybeUninit::<libc::stat>::uninit();
                let mut pinned = std::mem::MaybeUninit::<libc::stat>::uninit();
                if libc::fstat(reopened, current.as_mut_ptr()) < 0
                    || libc::fstat(grant.source.as_raw_fd(), pinned.as_mut_ptr()) < 0
                {
                    return Err(errno());
                }
                let current = current.assume_init();
                let pinned = pinned.assume_init();
                if current.st_dev != pinned.st_dev || current.st_ino != pinned.st_ino {
                    return Err(libc::EXDEV);
                }
                detached[index] = cvt(libc::syscall(
                    libc::SYS_open_tree,
                    reopened,
                    c"".as_ptr(),
                    OPEN_TREE_CLONE | libc::O_CLOEXEC as u32 | AT_EMPTY_PATH,
                ))? as RawFd;
                libc::close(reopened);
            }

            let context = cvt(libc::syscall(libc::SYS_fsopen, c"tmpfs".as_ptr(), 1))? as RawFd;
            cvt(libc::syscall(
                libc::SYS_fsconfig,
                context,
                1,
                c"mode".as_ptr(),
                c"0755".as_ptr(),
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
            let root = cvt(libc::syscall(
                libc::SYS_fsmount,
                context,
                1,
                MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
            ))? as RawFd;
            libc::close(context);

            // All creation occurs in the empty tmpfs, before any source mount.
            for entry in &self.scaffold {
                if entry.directory {
                    cvt(libc::mkdirat(root, entry.path.as_ptr(), 0o755) as libc::c_long)?;
                } else {
                    let fd = cvt(libc::openat(
                        root,
                        entry.path.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o600,
                    ) as libc::c_long)?;
                    libc::close(fd as RawFd);
                }
            }
            for alias in &self.aliases {
                cvt(
                    libc::symlinkat(alias.target.as_ptr(), root, alias.path.as_ptr())
                        as libc::c_long,
                )?;
            }
            // The directory fd pinned before unshare still refers to the old
            // mount namespace, and move_mount onto it returns EINVAL. Reopen
            // the same inode by path. Attach the scaffold before any grant:
            // kernel 6.8 rejects move_mount of a cloned tree onto a file or
            // directory that still lives in a detached fsmount. The mount is
            // private, so the parent still sees the original empty directory.
            let attached = cvt(libc::open(
                self.staging.path.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ) as libc::c_long)? as RawFd;
            let mut attached_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            if libc::fstat(attached, attached_stat.as_mut_ptr()) < 0 {
                return Err(errno());
            }
            let attached_stat = attached_stat.assume_init();
            if attached_stat.st_dev != self.staging.device
                || attached_stat.st_ino != self.staging.inode
            {
                return Err(libc::EXDEV);
            }
            cvt(libc::syscall(
                libc::SYS_move_mount,
                root,
                c"".as_ptr(),
                attached,
                c"".as_ptr(),
                MOVE_MOUNT_EMPTY,
            ))?;
            for (index, grant) in self.grants.iter().enumerate() {
                // The detached clone was taken before unshare and does not
                // include submounts, so a later host mount cannot appear here.
                let tree = detached[index];
                let attributes = MOUNT_ATTR_NOSUID
                    | if grant.device { 0 } else { MOUNT_ATTR_NODEV }
                    | if grant.writable { 0 } else { MOUNT_ATTR_RDONLY };
                set_attributes(tree, attributes)?;
                let how = OpenHow {
                    flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
                    mode: 0,
                    resolve: 0x0e,
                };
                let target = cvt(libc::syscall(
                    libc::SYS_openat2,
                    root,
                    grant.relative.as_ptr(),
                    &how,
                    std::mem::size_of::<OpenHow>(),
                ))? as RawFd;
                cvt(libc::syscall(
                    libc::SYS_move_mount,
                    tree,
                    c"".as_ptr(),
                    target,
                    c"".as_ptr(),
                    MOVE_MOUNT_EMPTY,
                ))?;
                libc::close(target);
                libc::close(tree);
            }
            // fchdir on the pre-mount fd stays on the underlying directory, so
            // enter the new mount with a path lookup.
            cvt(libc::chdir(self.staging.path.as_ptr()) as libc::c_long)?;
            cvt(libc::mkdir(c"old".as_ptr(), 0o700) as libc::c_long)?;
            cvt(libc::syscall(
                libc::SYS_pivot_root,
                c".".as_ptr(),
                c"old".as_ptr(),
            ))?;
            cvt(libc::umount2(c"old".as_ptr(), libc::MNT_DETACH) as libc::c_long)?;
            cvt(
                libc::unlinkat(libc::AT_FDCWD, c"old".as_ptr(), libc::AT_REMOVEDIR) as libc::c_long,
            )?;
            // Seal only the scaffold mount after the pivot directory is gone.
            // Explicit writable mounts keep the attributes set above.
            set_attributes(
                root,
                MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
            )?;
            cvt(libc::chdir(c"/".as_ptr()) as libc::c_long)?;
            libc::close(attached);
            libc::close(root);
            drop_capabilities()?;
            // These O_PATH descriptors bypass the new pathname boundary. Never
            // leave them available to code in either exec or non-exec backends.
            for grant in &self.grants {
                libc::close(grant.source.as_raw_fd());
            }
            libc::close(self.staging.directory.as_raw_fd());
            libc::close(self.staging.parent.as_raw_fd());
            Ok(())
        }
    }
}

unsafe fn set_attributes(fd: RawFd, attributes: u64) -> Result<(), i32> {
    let attr = MountAttr {
        attr_set: attributes,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    unsafe {
        cvt(libc::syscall(
            libc::SYS_mount_setattr,
            fd,
            c"".as_ptr(),
            AT_EMPTY_PATH,
            &attr,
            std::mem::size_of::<MountAttr>(),
        ))
        .map(|_| ())
    }
}

unsafe fn write_map(path: &std::ffi::CStr, data: &[u8]) -> Result<(), i32> {
    unsafe {
        let fd = cvt(libc::open(
            path.as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        ) as libc::c_long)? as RawFd;
        let count = libc::write(fd, data.as_ptr().cast(), data.len());
        let error = if count < 0 { errno() } else { libc::EIO };
        libc::close(fd);
        if count == data.len() as isize {
            Ok(())
        } else {
            Err(error)
        }
    }
}

unsafe fn drop_capabilities() -> Result<(), i32> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    unsafe {
        // Lock out UID-0 special handling, including across subsequent exec.
        cvt(libc::syscall(
            libc::SYS_prctl,
            libc::PR_SET_SECUREBITS,
            15,
            0,
            0,
            0,
        ))?;
        cvt(libc::syscall(
            libc::SYS_prctl,
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        ))?;
        for capability in 0..64 {
            if libc::syscall(libc::SYS_prctl, libc::PR_CAPBSET_DROP, capability, 0, 0, 0) < 0
                && errno() != libc::EINVAL
            {
                return Err(errno());
            }
        }
        let header = Header {
            version: 0x2008_0522,
            pid: 0,
        };
        let data = [
            Data {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            Data {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        cvt(libc::syscall(libc::SYS_capset, &header, data.as_ptr()))?;
        Ok(())
    }
}

fn resolve_standard_alias(path: &Path) -> Result<PathBuf, LaunchError> {
    const NAMES: [&str; 4] = ["/bin", "/sbin", "/lib", "/lib64"];
    if !NAMES.iter().any(|name| Path::new(name) == path) {
        return Ok(path.to_path_buf());
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let target = fs::canonicalize(path)?;
            validate_path(&target)?;
            Ok(target)
        }
        Ok(_) => Ok(path.to_path_buf()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(path.to_path_buf()),
        Err(error) => Err(error.into()),
    }
}

fn dedup_grants(grants: Vec<Grant>) -> Vec<Grant> {
    let mut unique: Vec<Grant> = Vec::new();
    for grant in grants {
        if let Some(existing) = unique
            .iter_mut()
            .find(|existing| existing.path == grant.path)
        {
            if grant.writable {
                existing.writable = true;
            }
            continue;
        }
        unique.push(grant);
    }
    unique
}

fn validate_path(path: &Path) -> Result<(), LaunchError> {
    if !path.is_absolute()
        || path == Path::new("/")
        || path.starts_with("/proc")
        || path.starts_with("/sys")
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(invalid(format!(
            "unsafe namespace grant path {}",
            path.display()
        )));
    }
    utf8(path)?;
    Ok(())
}

fn utf8(path: &Path) -> Result<&str, LaunchError> {
    path.to_str()
        .ok_or_else(|| invalid("namespace grant paths must be UTF-8"))
}
fn relative(path: &Path) -> Result<CString, LaunchError> {
    cstring(
        path.strip_prefix("/")
            .map_err(|_| invalid("namespace path must be absolute"))?
            .as_os_str()
            .as_bytes(),
    )
}
fn cstring(bytes: &[u8]) -> Result<CString, LaunchError> {
    CString::new(bytes).map_err(|_| invalid("namespace path contains NUL"))
}
fn invalid(message: impl Into<String>) -> LaunchError {
    LaunchError::InvalidPlan(message.into())
}
fn is_device(stat: &libc::stat, major: u32, minor: u32) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFCHR
        && libc::major(stat.st_rdev) == major
        && libc::minor(stat.st_rdev) == minor
}
fn stat_fd(fd: RawFd) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}
unsafe fn errno() -> i32 {
    unsafe { *libc::__errno_location() }
}
unsafe fn cvt(result: libc::c_long) -> Result<libc::c_long, i32> {
    if result < 0 {
        Err(unsafe { errno() })
    } else {
        Ok(result)
    }
}

fn mountpoints() -> Result<Vec<PathBuf>, LaunchError> {
    let mut result = Vec::new();
    for line in fs::read_to_string("/proc/self/mountinfo")?.lines() {
        let encoded = line
            .split_whitespace()
            .nth(4)
            .ok_or_else(|| invalid("malformed namespace mountinfo"))?
            .as_bytes();
        let mut decoded = Vec::new();
        let mut offset = 0;
        while offset < encoded.len() {
            if encoded[offset] == b'\\' {
                let digits = encoded
                    .get(offset + 1..offset + 4)
                    .ok_or_else(|| invalid("invalid mountinfo escape"))?;
                if digits.iter().any(|byte| !(b'0'..=b'7').contains(byte)) {
                    return Err(invalid("invalid mountinfo escape"));
                }
                let byte = (digits[0] - b'0') as u16 * 64
                    + (digits[1] - b'0') as u16 * 8
                    + (digits[2] - b'0') as u16;
                if byte == 0 || byte > 255 {
                    return Err(invalid("invalid mountinfo byte"));
                }
                decoded.push(byte as u8);
                offset += 4;
            } else {
                decoded.push(encoded[offset]);
                offset += 1;
            }
        }
        result.push(PathBuf::from(OsString::from_vec(decoded)));
    }
    Ok(result)
}

/// Parent-owned empty mountpoint. Cleanup never traverses payload-controlled
/// trees: the parent sees only the original empty directory, not child mounts.
#[derive(Debug)]
struct Staging {
    parent: OwnedFd,
    directory: OwnedFd,
    name: CString,
    /// Absolute path, built before fork. The child reopens it after `unshare`
    /// because the pre-unshare directory descriptor is not a valid `move_mount`
    /// target in the new mount namespace.
    path: CString,
    device: libc::dev_t,
    inode: libc::ino_t,
}
impl Staging {
    fn new() -> Result<Self, LaunchError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let parent = super::landlock::open_path(Path::new("/tmp"))?;
        for _ in 0..128 {
            let name = cstring(
                format!(
                    ".hypershell-ns-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                )
                .as_bytes(),
            )?;
            if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(error.into());
            }
            let raw = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let directory = super::internal_fd(unsafe { OwnedFd::from_raw_fd(raw) })?;
            let stat = stat_fd(directory.as_raw_fd())?;
            let mut path = b"/tmp/".to_vec();
            path.extend_from_slice(name.to_bytes());
            let path = CString::new(path).map_err(|_| invalid("namespace staging path"))?;
            let staging = Self {
                parent,
                directory,
                name,
                path,
                device: stat.st_dev,
                inode: stat.st_ino,
            };
            if stat.st_uid != unsafe { libc::geteuid() } || stat.st_mode & 0o7777 != 0o700 {
                return Err(invalid(
                    "namespace staging must be owned by the current user with mode 0700",
                ));
            }
            return Ok(staging);
        }
        Err(invalid(
            "cannot reserve private namespace staging directory",
        ))
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            return;
        }
        let stat = unsafe { stat.assume_init() };
        if stat.st_dev == self.device
            && stat.st_ino == self.inode
            && stat.st_mode & libc::S_IFMT == libc::S_IFDIR
        {
            unsafe {
                libc::unlinkat(
                    self.parent.as_raw_fd(),
                    self.name.as_ptr(),
                    libc::AT_REMOVEDIR,
                );
            }
        }
    }
}

/// Install the real empty-root workflow in a disposable child. Feature failure
/// returns its errno; infrastructure failure (fork, timeout, report, reap) is IO.
pub(crate) fn probe() -> io::Result<Result<(), i32>> {
    // A real file mount exercises open_tree/openat2/move_mount as well as root
    // construction; an empty plan would miss missing or filtered mount APIs.
    let source = super::landlock::open_path(Path::new("/dev/null"))?;
    if !is_device(&stat_fd(source.as_raw_fd())?, 1, 3) {
        return Ok(Err(libc::ENODEV));
    }
    let plan = NamespacePlan::from_grants(vec![Grant {
        path: PathBuf::from("/dev/null"),
        host_path: CString::new("/dev/null").unwrap(),
        relative: CString::new("dev/null").unwrap(),
        source,
        writable: false,
        directory: false,
        device: true,
    }])
    .map_err(io::Error::other)?;
    let mut pipe = [-1; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let read = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
    let write = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
    let parent = unsafe { libc::getpid() };
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        unsafe {
            libc::close(read.as_raw_fd());
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0
                || libc::getppid() != parent
            {
                libc::_exit(1);
            }
            let result = plan.install().err().unwrap_or(0);
            // Credential changes during user-namespace setup can clear the
            // death signal. Re-establish it before reporting success.
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0
                || libc::getppid() != parent
            {
                libc::_exit(1);
            }
            let bytes = result.to_ne_bytes();
            let count = libc::write(write.as_raw_fd(), bytes.as_ptr().cast(), bytes.len());
            libc::_exit(if count == bytes.len() as isize { 0 } else { 1 });
        }
    }
    let mut child = ProbeChild { pid, reaped: false };
    drop(write);
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut bytes = [0u8; 4];
    let mut offset = 0;
    while offset < bytes.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "namespace probe timed out",
            ));
        }
        let mut poll = libc::pollfd {
            fd: read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut poll, 1, remaining.as_millis().max(1) as i32) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if rc == 0 {
            continue;
        }
        let count = unsafe {
            libc::read(
                read.as_raw_fd(),
                bytes[offset..].as_mut_ptr().cast(),
                bytes.len() - offset,
            )
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(error);
        }
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "namespace probe report missing",
            ));
        }
        offset += count as usize;
    }
    loop {
        let mut status = 0;
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if result == pid {
            child.reaped = true;
            if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
                return Err(io::Error::other("namespace probe child failed"));
            }
            let error = i32::from_ne_bytes(bytes);
            return Ok(if error == 0 { Ok(()) } else { Err(error) });
        }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "namespace probe reap timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
struct ProbeChild {
    pid: libc::pid_t,
    reaped: bool,
}
impl Drop for ProbeChild {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        unsafe {
            // Preserve wait ownership before signaling. An embedding caller
            // that reaped this child must not turn cleanup into a signal to a
            // subsequently reused, unrelated PID.
            loop {
                let result = libc::waitpid(self.pid, std::ptr::null_mut(), libc::WNOHANG);
                if result == self.pid {
                    return;
                }
                if result == 0 {
                    break;
                }
                if errno() != libc::EINTR {
                    return;
                }
            }
            libc::kill(self.pid, libc::SIGKILL);
        }
        loop {
            let result = unsafe { libc::waitpid(self.pid, std::ptr::null_mut(), 0) };
            if result >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}
