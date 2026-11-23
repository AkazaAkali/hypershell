//! Descriptor-relative cleanup of the task-owned tree after group teardown.
use std::{
    ffi::{CStr, CString},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity(libc::dev_t, libc::ino_t, libc::uid_t);
impl Identity {
    fn of(stat: &libc::stat) -> Self {
        Self(stat.st_dev, stat.st_ino, stat.st_uid)
    }
}

#[derive(Debug)]
pub(super) struct Scratch {
    parent: File,
    root: File,
    name: CString,
    identity: Identity,
}
impl Scratch {
    pub fn pin(path: &Path) -> io::Result<Self> {
        let parent = open(
            libc::AT_FDCWD,
            &CString::new(path.parent().ok_or_else(invalid)?.as_os_str().as_bytes())?,
        )?;
        let name = CString::new(path.file_name().ok_or_else(invalid)?.as_bytes())?;
        let root = open(parent.as_raw_fd(), &name)?;
        let stat = stat_fd(root.as_raw_fd())?;
        if stat.st_uid != unsafe { libc::geteuid() } {
            return Err(invalid());
        }
        Ok(Self {
            parent,
            root,
            name,
            identity: Identity::of(&stat),
        })
    }
    pub fn cleanup(&self) -> io::Result<()> {
        check(self.parent.as_raw_fd(), &self.name, self.identity)?;
        // The root descriptor was pinned before running any payload.
        if unsafe { libc::fchmod(self.root.as_raw_fd(), 0o700) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut stack = vec![Frame::new(
            open(self.root.as_raw_fd(), c".")?,
            None,
            self.identity,
        )?];
        while let Some(frame) = stack.last_mut() {
            if let Some(name) = frame.stream.next()? {
                let parent = frame.directory.as_raw_fd();
                let stat = stat_at(parent, &name)?;
                if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
                    let identity = Identity::of(&stat);
                    if identity.0 != self.identity.0 || identity.2 != self.identity.2 {
                        return Err(invalid());
                    }
                    // Recover only verified owned directories, relative to a
                    // pinned parent; never follow a payload's symlink.
                    if stat.st_mode & 0o700 != 0o700
                        && unsafe {
                            libc::fchmodat(parent, name.as_ptr(), 0o700, libc::AT_SYMLINK_NOFOLLOW)
                        } < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    let directory = open(parent, &name)?;
                    if Identity::of(&stat_fd(directory.as_raw_fd())?) != identity {
                        return Err(invalid());
                    }
                    stack.push(Frame::new(directory, Some(name), identity)?);
                } else if unsafe { libc::unlinkat(parent, name.as_ptr(), 0) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            } else {
                let completed = stack.pop().expect("current cleanup frame");
                let name = completed.name.as_ref();
                if let (Some(parent), Some(name)) = (stack.last(), name) {
                    check(parent.directory.as_raw_fd(), name, completed.identity)?;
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
        check(self.parent.as_raw_fd(), &self.name, self.identity)?;
        if unsafe {
            libc::unlinkat(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
fn invalid() -> io::Error {
    io::Error::other("scratch directory identity, device or owner changed; retained")
}
fn open(parent: RawFd, name: &CStr) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn stat_fd(fd: RawFd) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}
fn stat_at(parent: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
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
    Ok(unsafe { stat.assume_init() })
}
fn check(parent: RawFd, name: &CStr, identity: Identity) -> io::Result<()> {
    let stat = stat_at(parent, name)?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR || Identity::of(&stat) != identity {
        return Err(invalid());
    }
    Ok(())
}
struct Stream(*mut libc::DIR);
impl Stream {
    fn new(fd: RawFd) -> io::Result<Self> {
        use std::os::fd::IntoRawFd;
        let fd = open(fd, c".")?.into_raw_fd();
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            drop(unsafe { File::from_raw_fd(fd) });
            return Err(error);
        }
        Ok(Self(stream))
    }
    fn next(&mut self) -> io::Result<Option<CString>> {
        loop {
            unsafe {
                *libc::__error() = 0;
            }
            let entry = unsafe { libc::readdir(self.0) };
            if entry.is_null() {
                let error = io::Error::last_os_error();
                return if error.raw_os_error() == Some(0) {
                    Ok(None)
                } else {
                    Err(error)
                };
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if name != c"." && name != c".." {
                return Ok(Some(name.to_owned()));
            }
        }
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}
struct Frame {
    directory: File,
    stream: Stream,
    name: Option<CString>,
    identity: Identity,
}
impl Frame {
    fn new(directory: File, name: Option<CString>, identity: Identity) -> io::Result<Self> {
        let stream = Stream::new(directory.as_raw_fd())?;
        Ok(Self {
            directory,
            stream,
            name,
            identity,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    };
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "hypershell-mac-scratch-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
        fn lease(&self) -> Scratch {
            fs::create_dir(self.0.join("scratch")).unwrap();
            Scratch::pin(&self.0.join("scratch")).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn cleanup_recovers_zero_permissions_and_preserves_link_targets() {
        let f = Fixture::new();
        let lease = f.lease();
        let outside = f.0.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), b"keep").unwrap();
        fs::set_permissions(outside.join("keep"), fs::Permissions::from_mode(0o640)).unwrap();
        fs::create_dir_all(f.0.join("scratch/a/b")).unwrap();
        fs::write(f.0.join("scratch/a/b/file"), b"remove").unwrap();
        symlink(&outside, f.0.join("scratch/link")).unwrap();
        fs::hard_link(outside.join("keep"), f.0.join("scratch/hardlink")).unwrap();
        for path in ["scratch/a/b", "scratch/a", "scratch"] {
            fs::set_permissions(f.0.join(path), fs::Permissions::from_mode(0o0)).unwrap();
        }
        lease.cleanup().unwrap();
        assert!(!f.0.join("scratch").exists());
        assert_eq!(fs::read(outside.join("keep")).unwrap(), b"keep");
        assert_eq!(
            fs::metadata(outside.join("keep")).unwrap().mode() & 0o777,
            0o640
        );
    }
    #[test]
    fn cleanup_refuses_replaced_roots_and_is_anchored_to_renamed_parents() {
        let f = Fixture::new();
        let lease = f.lease();
        fs::rename(f.0.join("scratch"), f.0.join("owned")).unwrap();
        fs::create_dir(f.0.join("scratch")).unwrap();
        fs::write(f.0.join("scratch/keep"), b"foreign").unwrap();
        assert!(lease.cleanup().is_err());
        assert_eq!(fs::read(f.0.join("scratch/keep")).unwrap(), b"foreign");
        let f = Fixture::new();
        let lease = f.lease();
        let moved = f.0.with_extension("moved");
        fs::rename(&f.0, &moved).unwrap();
        fs::create_dir_all(f.0.join("scratch")).unwrap();
        fs::write(f.0.join("scratch/keep"), b"foreign").unwrap();
        lease.cleanup().unwrap();
        assert!(!moved.join("scratch").exists());
        assert_eq!(fs::read(f.0.join("scratch/keep")).unwrap(), b"foreign");
        fs::remove_dir_all(moved).unwrap();
    }
    #[test]
    fn cleanup_uses_a_heap_stack_for_deep_trees() {
        let f = Fixture::new();
        let lease = f.lease();
        let mut dir = open(lease.root.as_raw_fd(), c".").unwrap();
        for _ in 0..128 {
            assert_eq!(
                unsafe { libc::mkdirat(dir.as_raw_fd(), c"d".as_ptr(), 0o700) },
                0
            );
            dir = open(dir.as_raw_fd(), c"d").unwrap();
        }
        drop(dir);
        lease.cleanup().unwrap();
        assert!(!f.0.join("scratch").exists());
    }
}
