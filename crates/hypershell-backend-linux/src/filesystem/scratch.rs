//! Owned scratch directory creation and descriptor-relative cleanup.
//!
//! The payload may change names, modes and links under its writable root. We
//! therefore never walk a payload pathname from the host root during cleanup.

use crate::enforcement::LaunchError;
use std::{
    ffi::{CStr, CString},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    device: libc::dev_t,
    inode: libc::ino_t,
    owner: libc::uid_t,
}

impl Identity {
    fn of(stat: &libc::stat) -> Self {
        Self {
            device: stat.st_dev,
            inode: stat.st_ino,
            owner: stat.st_uid,
        }
    }
}

/// A directory exclusively created for one launch. An active lease is retained
/// on cleanup failure: deleting files while unconfirmed descendants still run
/// would violate the process-before-filesystem teardown order.
#[derive(Debug)]
pub(super) struct ScratchLease {
    path: PathBuf,
    name: CString,
    parent: OwnedFd,
    root: OwnedFd,
    identity: Identity,
    private_tmp: Option<(OwnedFd, Identity)>,
    active: AtomicBool,
    cleaned: bool,
}

impl ScratchLease {
    pub(super) fn create(path: &Path) -> Result<Self, LaunchError> {
        let name = path
            .file_name()
            .ok_or_else(|| invalid("scratch root must have a leaf name"))?;
        let name =
            CString::new(name.as_bytes()).map_err(|_| invalid("scratch root contains NUL"))?;
        let parent_path = path
            .parent()
            .ok_or_else(|| invalid("scratch root must have an existing parent"))?;
        let parent = open_directory(parent_path)?;
        // SAFETY: parent pins a live directory and name is one NUL-terminated
        // component. mkdirat is exclusive: an existing object is never adopted.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
            return Err(LaunchError::InvalidPlan(format!(
                "cannot exclusively create scratch root {}: {}",
                path.display(),
                io::Error::last_os_error()
            )));
        }
        let created = (|| {
            let root = open_at(parent.as_raw_fd(), &name, libc::O_PATH | libc::O_DIRECTORY)?;
            let stat = stat_fd(root.as_raw_fd())?;
            // SAFETY: geteuid takes no arguments and does not mutate state.
            if stat.st_uid != unsafe { libc::geteuid() } {
                return Err(io::Error::other(
                    "scratch root owner changed during creation",
                ));
            }
            restore_directory_mode(root.as_raw_fd(), &stat)?;
            Ok((root, Identity::of(&stat)))
        })();
        let (root, identity) = match created {
            Ok(created) => created,
            Err(error) => {
                // SAFETY: removal only targets the one freshly created name;
                // AT_REMOVEDIR never follows a replacement link or walks files.
                if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) }
                    < 0
                {
                    return Err(io::Error::other(format!(
                        "scratch creation failed: {error}; empty-root rollback failed: {}",
                        io::Error::last_os_error()
                    ))
                    .into());
                }
                return Err(error.into());
            }
        };
        Ok(Self {
            path: path.to_owned(),
            name,
            parent,
            root,
            identity,
            private_tmp: None,
            active: AtomicBool::new(false),
            cleaned: false,
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn set_owner(&mut self, uid: u32, gid: u32) -> Result<(), LaunchError> {
        self.verify_name()?;
        crate::identity::set_resource_owner(self.root.as_raw_fd(), uid, gid)?;
        let observed = stat_fd(self.root.as_raw_fd())?;
        self.identity = Identity::of(&observed);
        if observed.st_uid != uid || observed.st_gid != gid {
            return Err(invalid(
                "task scratch ownership did not match the selected credentials",
            ));
        }
        Ok(())
    }

    pub(super) fn create_private_tmp(&mut self) -> Result<PathBuf, LaunchError> {
        self.verify_name()?;
        if self.private_tmp.is_some() {
            return Err(invalid("private tmp was already prepared"));
        }
        // SAFETY: root pins our exclusively created directory. The fixed name
        // is one component, and mkdirat never adopts an existing tmp object.
        if unsafe { libc::mkdirat(self.root.as_raw_fd(), c"tmp".as_ptr(), 0o700) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let tmp = open_at(
            self.root.as_raw_fd(),
            c"tmp",
            libc::O_PATH | libc::O_DIRECTORY,
        )?;
        let stat = stat_fd(tmp.as_raw_fd())?;
        if stat.st_uid != self.identity.owner
            || Identity::of(&stat) != Identity::of(&stat_at(self.root.as_raw_fd(), c"tmp")?)
        {
            return Err(invalid("private tmp identity changed during preparation"));
        }
        restore_directory_mode(tmp.as_raw_fd(), &stat)?;
        self.private_tmp = Some((tmp, Identity::of(&stat)));
        Ok(self.path.join("tmp"))
    }

    pub(super) fn pin_grant(&self, path: &Path) -> Result<OwnedFd, LaunchError> {
        self.verify_name()?;
        let mut relative = path
            .strip_prefix(&self.path)
            .map_err(|_| invalid("scratch grant lies outside its owned root"))?;
        let tmp_path = self.path.join("tmp");
        let mut directory = self.root.as_raw_fd();
        if let Some((tmp, identity)) = &self.private_tmp {
            if let Ok(tmp_relative) = path.strip_prefix(&tmp_path) {
                if Identity::of(&stat_at(self.root.as_raw_fd(), c"tmp")?) != *identity {
                    return Err(invalid("private tmp was replaced before grant compilation"));
                }
                directory = tmp.as_raw_fd();
                relative = tmp_relative;
            }
        }
        let mut current = open_at(directory, c".", libc::O_PATH | libc::O_DIRECTORY)?;
        let mut components = relative.components().peekable();
        while let Some(component) = components.next() {
            let name = match component {
                Component::CurDir => continue,
                Component::Normal(name) => CString::new(name.as_bytes())
                    .map_err(|_| invalid("scratch grant contains NUL"))?,
                _ => return Err(invalid("scratch grant contains parent traversal")),
            };
            let flags = libc::O_PATH
                | if components.peek().is_some() {
                    libc::O_DIRECTORY
                } else {
                    0
                };
            current = open_at(current.as_raw_fd(), &name, flags)?;
        }
        if stat_fd(current.as_raw_fd())?.st_mode & libc::S_IFMT == libc::S_IFLNK {
            return Err(io::Error::from_raw_os_error(libc::ELOOP).into());
        }
        Ok(current)
    }

    pub(super) fn mark_active(&self) {
        self.active.store(true, Ordering::Release);
    }

    pub(super) fn mark_quiescent(&self) {
        self.active.store(false, Ordering::Release);
    }

    pub(super) fn cleanup(&mut self) -> Result<(), LaunchError> {
        if self.cleaned {
            return Ok(());
        }
        if self.active.load(Ordering::Acquire) {
            return Err(invalid(
                "scratch cleanup requires confirmed process-tree reaping",
            ));
        }
        self.verify_name()?;
        let stat = stat_fd(self.root.as_raw_fd())?;
        restore_directory_mode(self.root.as_raw_fd(), &stat)?;
        remove_contents(self.root.as_raw_fd(), self.identity)?;
        // Recheck after walking: a renamed/replaced pathname cannot authorize
        // removing a different directory in the pinned original parent.
        self.verify_name()?;
        // SAFETY: the parent fd and checked single-component name remain live.
        // This final call removes only an empty directory, never foreign files.
        if unsafe {
            libc::unlinkat(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        } < 0
        {
            return Err(io::Error::last_os_error().into());
        }
        self.cleaned = true;
        Ok(())
    }

    fn verify_name(&self) -> Result<(), LaunchError> {
        let stat = stat_at(self.parent.as_raw_fd(), &self.name)?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR || Identity::of(&stat) != self.identity {
            return Err(invalid(
                "scratch root was renamed, replaced, or changed owner",
            ));
        }
        Ok(())
    }
}

impl Drop for ScratchLease {
    fn drop(&mut self) {
        // Explicit launch finalization propagates errors. Drop handles a plan
        // abandoned before spawn, but must never delete an active job's files.
        if !self.active.load(Ordering::Acquire) {
            let _ = self.cleanup();
        }
    }
}

fn invalid(message: &str) -> LaunchError {
    LaunchError::InvalidPlan(message.into())
}

fn internal(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() >= 3 {
        return Ok(fd);
    }
    // SAFETY: fd is live and F_DUPFD_CLOEXEC returns independent ownership.
    let duplicated = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl returned a new owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

fn open_at(parent: RawFd, name: &CStr, flags: i32) -> io::Result<OwnedFd> {
    // SAFETY: parent is live, name is NUL-terminated, and no mode is needed.
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new owned descriptor.
    internal(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_directory(path: &Path) -> io::Result<OwnedFd> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scratch parent must be absolute",
        ));
    }
    let mut directory = open_at(libc::AT_FDCWD, c"/", libc::O_PATH | libc::O_DIRECTORY)?;
    for component in path.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => CString::new(name.as_bytes()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "scratch path contains NUL")
            })?,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "scratch path contains parent traversal",
                ));
            }
        };
        directory = open_at(
            directory.as_raw_fd(),
            &name,
            libc::O_PATH | libc::O_DIRECTORY,
        )?;
    }
    Ok(directory)
}

fn stat_fd(fd: RawFd) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: fd is live and stat points to valid writable storage.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstat initialized stat.
    Ok(unsafe { stat.assume_init() })
}

fn stat_at(parent: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: parent is live, name is terminated, and stat is writable.
    if unsafe {
        libc::fstatat(
            parent,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatat initialized stat.
    Ok(unsafe { stat.assume_init() })
}

fn restore_directory_mode(fd: RawFd, stat: &libc::stat) -> io::Result<()> {
    if stat.st_mode & 0o700 == 0o700 {
        return Ok(());
    }
    // Linux generic UAPI; libc 0.2.190 omits this AArch64 musl binding.
    #[cfg(target_arch = "aarch64")]
    const FCHMODAT2: libc::c_long = 452;
    #[cfg(not(target_arch = "aarch64"))]
    const FCHMODAT2: libc::c_long = libc::SYS_fchmodat2;
    // SAFETY: fd pins a verified directory. AT_EMPTY_PATH changes that fixed
    // object, including O_PATH fds, without following any payload symlinks.
    // Linux 6.6 is the production baseline; older/outer-blocked kernels fail
    // cleanup explicitly when this recovery is necessary.
    if unsafe { libc::syscall(FCHMODAT2, fd, c"".as_ptr(), 0o700, libc::AT_EMPTY_PATH) } < 0 {
        return Err(io::Error::other(format!(
            "cannot restore scratch directory owner permissions: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

struct DirectoryStream(*mut libc::DIR);

impl DirectoryStream {
    fn open(directory: RawFd) -> io::Result<Self> {
        // Open a new file description rather than dup: directory offsets must
        // not be shared with the root lease or another cleanup attempt.
        let readable = open_at(directory, c".", libc::O_RDONLY | libc::O_DIRECTORY)?;
        let fd = readable.into_raw_fd();
        // SAFETY: fd owns an independent readable directory description.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: failed fdopendir did not consume the descriptor.
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
            return Err(error);
        }
        Ok(Self(stream))
    }

    fn next(&mut self) -> io::Result<Option<CString>> {
        loop {
            // SAFETY: errno is thread-local; this live stream is used only by
            // this parent thread. A null result with errno=0 means EOF.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: the directory stream is live and exclusively borrowed.
            let entry = unsafe { libc::readdir(self.0) };
            if entry.is_null() {
                let error = io::Error::last_os_error();
                return if error.raw_os_error() == Some(0) {
                    Ok(None)
                } else {
                    Err(error)
                };
            }
            // SAFETY: readdir provides a NUL-terminated d_name valid until the
            // next stream operation; copy it before that operation occurs.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if name.to_bytes() != b"." && name.to_bytes() != b".." {
                return Ok(Some(name.to_owned()));
            }
        }
    }

    fn close(mut self) -> io::Result<()> {
        let stream = std::mem::replace(&mut self.0, std::ptr::null_mut());
        // SAFETY: stream is live and its ownership is consumed exactly once.
        if unsafe { libc::closedir(stream) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for DirectoryStream {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this is the one remaining owner of the live stream.
            unsafe { libc::closedir(self.0) };
        }
    }
}

struct WalkFrame {
    directory: OwnedFd,
    stream: DirectoryStream,
    name: Option<CString>,
    identity: Identity,
}

impl WalkFrame {
    fn new(directory: OwnedFd, name: Option<CString>, identity: Identity) -> io::Result<Self> {
        let stream = DirectoryStream::open(directory.as_raw_fd())?;
        Ok(Self {
            directory,
            stream,
            name,
            identity,
        })
    }
}

fn remove_contents(root: RawFd, identity: Identity) -> io::Result<()> {
    let directory = open_at(root, c".", libc::O_PATH | libc::O_DIRECTORY)?;
    let mut stack = vec![WalkFrame::new(directory, None, identity)?];
    // Use a heap stack: an adversarial directory depth cannot overflow the
    // Runtime's native call stack. Resource exhaustion remains a reported error.
    while let Some(frame) = stack.last_mut() {
        if let Some(name) = frame.stream.next()? {
            let entry = open_at(frame.directory.as_raw_fd(), &name, libc::O_PATH)?;
            let stat = stat_fd(entry.as_raw_fd())?;
            if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
                if stat.st_dev != identity.device || stat.st_uid != identity.owner {
                    return Err(io::Error::other(
                        "scratch child crosses device or owner boundary",
                    ));
                }
                restore_directory_mode(entry.as_raw_fd(), &stat)?;
                stack.push(WalkFrame::new(entry, Some(name), Identity::of(&stat))?);
            } else {
                // SAFETY: this unlinks only the immediate entry. It never
                // follows symlinks, chmods files, or opens file contents.
                if unsafe { libc::unlinkat(frame.directory.as_raw_fd(), name.as_ptr(), 0) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        } else {
            let completed = stack.pop().expect("the current frame exists");
            completed.stream.close()?;
            if let Some(parent) = stack.last() {
                let name = completed.name.as_ref().expect("a child frame has a name");
                let stat = stat_at(parent.directory.as_raw_fd(), name)?;
                if stat.st_mode & libc::S_IFMT != libc::S_IFDIR
                    || Identity::of(&stat) != completed.identity
                {
                    return Err(io::Error::other(
                        "scratch child was replaced during cleanup",
                    ));
                }
                // SAFETY: the checked child name is relative to its pinned
                // parent; only an empty directory can be removed.
                if unsafe {
                    libc::unlinkat(
                        parent.directory.as_raw_fd(),
                        name.as_ptr(),
                        libc::AT_REMOVEDIR,
                    )
                } < 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, MetadataExt, PermissionsExt},
        sync::atomic::AtomicU64,
    };

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "hypershell-scratch-lease-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn job(&self) -> PathBuf {
            self.0.join("job")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn creation_is_exclusive_and_an_abandoned_plan_cleans_its_directory() {
        let fixture = Fixture::new();
        let lease = ScratchLease::create(&fixture.job()).unwrap();
        assert_eq!(lease.path(), fixture.job());
        assert_eq!(fs::metadata(fixture.job()).unwrap().mode() & 0o777, 0o700);
        assert!(ScratchLease::create(&fixture.job()).is_err());
        drop(lease);
        assert!(!fixture.job().exists());
        fs::create_dir(fixture.job()).unwrap();
        assert!(ScratchLease::create(&fixture.job()).is_err());
        assert!(fixture.job().is_dir());
    }

    #[test]
    fn creation_rejects_symlink_parents_and_existing_leaf_links() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("real")).unwrap();
        symlink("real", fixture.0.join("link")).unwrap();
        assert!(ScratchLease::create(&fixture.0.join("link/job")).is_err());
        symlink("real", fixture.job()).unwrap();
        assert!(ScratchLease::create(&fixture.job()).is_err());
        assert!(fixture.0.join("real").is_dir());
        assert!(ScratchLease::create(Path::new("relative/job")).is_err());
        assert!(ScratchLease::create(&fixture.0.join("real/../absent")).is_err());
    }

    #[test]
    fn cleanup_unlinks_links_without_reading_or_chmodding_their_targets() {
        let fixture = Fixture::new();
        let outside = fixture.0.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("precious"), b"preserve").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o751)).unwrap();
        let mut lease = ScratchLease::create(&fixture.job()).unwrap();
        symlink(&outside, fixture.job().join("escape")).unwrap();
        symlink(outside.join("precious"), fixture.job().join("file-link")).unwrap();
        fs::hard_link(
            outside.join("precious"),
            fixture.job().join("file-hardlink"),
        )
        .unwrap();
        fs::create_dir(fixture.job().join("nested")).unwrap();
        fs::write(fixture.job().join("nested/file"), b"delete").unwrap();
        lease.cleanup().unwrap();
        lease.cleanup().unwrap();
        assert!(!fixture.job().exists());
        assert_eq!(fs::read(outside.join("precious")).unwrap(), b"preserve");
        assert_eq!(fs::metadata(&outside).unwrap().mode() & 0o777, 0o751);
    }

    #[test]
    fn scratch_grants_are_pinned_without_following_links_or_replacement_roots() {
        let fixture = Fixture::new();
        let lease = ScratchLease::create(&fixture.job()).unwrap();
        fs::create_dir(fixture.job().join("nested")).unwrap();
        fs::write(fixture.job().join("nested/file"), b"owned").unwrap();
        let root = lease.pin_grant(&fixture.job()).unwrap();
        assert_eq!(
            Identity::of(&stat_fd(root.as_raw_fd()).unwrap()),
            lease.identity
        );
        assert!(lease.pin_grant(&fixture.job().join("nested/file")).is_ok());
        symlink("nested", fixture.job().join("link")).unwrap();
        assert!(lease.pin_grant(&fixture.job().join("link")).is_err());
        assert!(lease.pin_grant(&fixture.job().join("link/file")).is_err());
        assert!(lease
            .pin_grant(&fixture.job().join("nested/../nested/file"))
            .is_err());
        assert!(lease.pin_grant(&fixture.0.join("outside")).is_err());
        fs::rename(fixture.job(), fixture.0.join("moved")).unwrap();
        fs::create_dir(fixture.job()).unwrap();
        assert!(lease.pin_grant(&fixture.job()).is_err());
        assert!(lease.pin_grant(&fixture.job().join("nested/file")).is_err());
    }

    #[test]
    fn private_tmp_creation_pins_its_identity_and_cleanup_owns_only_the_lease() {
        let fixture = Fixture::new();
        let mut lease = ScratchLease::create(&fixture.job()).unwrap();
        let tmp = lease.create_private_tmp().unwrap();
        assert_eq!(tmp, fixture.job().join("tmp"));
        assert_eq!(fs::metadata(&tmp).unwrap().mode() & 0o777, 0o700);
        assert!(lease.create_private_tmp().is_err());
        fs::write(tmp.join("file"), b"delete").unwrap();
        assert!(lease.pin_grant(&tmp).is_ok());
        assert!(lease.pin_grant(&tmp.join("file")).is_ok());
        fs::rename(&tmp, fixture.job().join("moved-tmp")).unwrap();
        fs::create_dir(&tmp).unwrap();
        assert!(lease.pin_grant(&tmp).is_err());
        lease.cleanup().unwrap();
        assert!(!fixture.job().exists());
    }

    #[test]
    fn private_tmp_creation_refuses_existing_links_or_directory_entries() {
        let fixture = Fixture::new();
        let mut lease = ScratchLease::create(&fixture.job()).unwrap();
        fs::create_dir(fixture.0.join("outside")).unwrap();
        symlink(fixture.0.join("outside"), fixture.job().join("tmp")).unwrap();
        assert!(lease.create_private_tmp().is_err());
        lease.cleanup().unwrap();
        assert!(fixture.0.join("outside").is_dir());
    }

    #[test]
    fn cleanup_recovers_owner_permissions_on_its_pinned_directories() {
        let fixture = Fixture::new();
        let mut lease = ScratchLease::create(&fixture.job()).unwrap();
        fs::create_dir_all(fixture.job().join("a/b")).unwrap();
        fs::write(fixture.job().join("a/b/file"), b"delete").unwrap();
        for path in [
            fixture.job().join("a/b"),
            fixture.job().join("a"),
            fixture.job(),
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o0)).unwrap();
        }
        lease.cleanup().unwrap();
        assert!(!fixture.job().exists());
    }

    #[test]
    fn cleanup_never_deletes_a_replacement_root_or_its_target() {
        let fixture = Fixture::new();
        let mut lease = ScratchLease::create(&fixture.job()).unwrap();
        fs::write(fixture.job().join("original"), b"owned").unwrap();
        fs::rename(fixture.job(), fixture.0.join("moved")).unwrap();
        fs::create_dir(fixture.job()).unwrap();
        fs::write(fixture.job().join("foreign"), b"preserve").unwrap();
        assert!(lease.cleanup().is_err());
        drop(lease);
        assert_eq!(
            fs::read(fixture.job().join("foreign")).unwrap(),
            b"preserve"
        );
        assert_eq!(
            fs::read(fixture.0.join("moved/original")).unwrap(),
            b"owned"
        );
    }

    #[test]
    fn cleanup_is_anchored_when_an_ancestor_is_renamed_and_replaced() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("parent")).unwrap();
        let original = fixture.0.join("parent/job");
        let mut lease = ScratchLease::create(&original).unwrap();
        fs::write(original.join("owned"), b"delete").unwrap();
        fs::rename(fixture.0.join("parent"), fixture.0.join("old-parent")).unwrap();
        fs::create_dir_all(&original).unwrap();
        fs::write(original.join("foreign"), b"preserve").unwrap();
        lease.cleanup().unwrap();
        assert!(!fixture.0.join("old-parent/job").exists());
        assert_eq!(fs::read(original.join("foreign")).unwrap(), b"preserve");
    }

    #[test]
    fn active_leases_require_quiescence_and_drop_retains_unconfirmed_jobs() {
        let fixture = Fixture::new();
        let mut lease = ScratchLease::create(&fixture.job()).unwrap();
        lease.mark_active();
        assert!(lease.cleanup().is_err());
        assert!(fixture.job().is_dir());
        lease.mark_quiescent();
        lease.cleanup().unwrap();
        assert!(!fixture.job().exists());
        let lease = ScratchLease::create(&fixture.job()).unwrap();
        lease.mark_active();
        drop(lease);
        assert!(fixture.job().is_dir());
    }

    #[test]
    fn cleanup_handles_deep_trees_without_recursive_rust_calls() {
        let fixture = Fixture::new();
        let mut lease = ScratchLease::create(&fixture.job()).unwrap();
        let mut directory = open_directory(&fixture.job()).unwrap();
        for _ in 0..300 {
            // SAFETY: the fixed child name is valid and parent is live.
            assert_eq!(
                unsafe { libc::mkdirat(directory.as_raw_fd(), c"d".as_ptr(), 0o700) },
                0
            );
            directory = open_at(
                directory.as_raw_fd(),
                c"d",
                libc::O_PATH | libc::O_DIRECTORY,
            )
            .unwrap();
        }
        drop(directory);
        lease.cleanup().unwrap();
        assert!(!fixture.job().exists());
    }
}
