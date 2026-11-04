//! Parent-only Landlock ruleset construction. No restriction is applied here.
//!
//! The ABI 3 production contract deliberately excludes later network, ioctl,
//! scope and audit fields, even when the current kernel supports them.
//! Writable directories allow normal file/directory, FIFO, socket and symlink
//! creation. New character/block device nodes remain denied even with root's
//! CAP_MKNOD; explicit access to existing devices is a caller-granted capability.

use super::LaunchError;
use crate::filesystem::PreparedFilesystem;
use std::{
    ffi::CString,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
};

const ACCESS_EXECUTE: u64 = 1 << 0;
const ACCESS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_READ_FILE: u64 = 1 << 2;
const ACCESS_READ_DIR: u64 = 1 << 3;
const ACCESS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_REFER: u64 = 1 << 13;
const ACCESS_TRUNCATE: u64 = 1 << 14;
const ACCESS_ABI_1: u64 = (1 << 13) - 1;
const RULE_PATH_BENEATH: u32 = 1;
const READONLY: u64 = ACCESS_EXECUTE | ACCESS_READ_FILE | ACCESS_READ_DIR;
const FILE_ACCESS: u64 = ACCESS_EXECUTE | ACCESS_WRITE_FILE | ACCESS_READ_FILE | ACCESS_TRUNCATE;
const DEVICE_CREATION: u64 = ACCESS_MAKE_CHAR | ACCESS_MAKE_BLOCK;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

// The kernel UAPI is packed: no Rust/C trailing alignment padding is supplied.
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

pub(super) fn compile(
    filesystem: &PreparedFilesystem,
    actual_abi: u32,
) -> Result<OwnedFd, LaunchError> {
    let handled = handled_access(actual_abi)?;
    let attributes = RulesetAttr {
        handled_access_fs: handled,
    };
    // SAFETY: the initialized attribute exactly matches the ABI 1-3 UAPI.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attributes,
            std::mem::size_of::<RulesetAttr>(),
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful create_ruleset returns a fresh owned descriptor.
    let ruleset = super::internal_fd(unsafe { OwnedFd::from_raw_fd(fd as i32) })?;
    for (paths, writable) in [
        (filesystem.readonly(), false),
        (filesystem.writable(), true),
    ] {
        for path in paths {
            let opened = match filesystem.pin_scratch_grant(path)? {
                Some(opened) => opened,
                None => open_path(path).map_err(|error| {
                    LaunchError::InvalidPlan(format!(
                        "cannot open Landlock path {} without symlinks: {error}",
                        path.display()
                    ))
                })?,
            };
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: the path fd is live and stat points to writable storage.
            if unsafe { libc::fstat(opened.as_raw_fd(), stat.as_mut_ptr()) } < 0 {
                return Err(io::Error::last_os_error().into());
            }
            // SAFETY: successful fstat initialized all fields.
            let stat = unsafe { stat.assume_init() };
            if path == Path::new("/dev/null") {
                validate_null_device(&stat).map_err(|error| {
                    LaunchError::InvalidPlan(format!("invalid /dev/null capability: {error}"))
                })?;
            }
            let directory = stat.st_mode & libc::S_IFMT == libc::S_IFDIR;
            let attributes = PathBeneathAttr {
                allowed_access: allowed_access(handled, writable, directory),
                parent_fd: opened.as_raw_fd(),
            };
            // SAFETY: the packed attribute contains a live O_PATH descriptor;
            // the ruleset keeps its own object reference after this call.
            if unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset.as_raw_fd(),
                    RULE_PATH_BENEATH,
                    &attributes,
                    0,
                )
            } < 0
            {
                return Err(LaunchError::InvalidPlan(format!(
                    "cannot add Landlock path {}: {}",
                    path.display(),
                    io::Error::last_os_error()
                )));
            }
        }
    }
    Ok(ruleset)
}

fn handled_access(actual_abi: u32) -> Result<u64, LaunchError> {
    match actual_abi {
        0 => Err(LaunchError::Unsupported(
            "Landlock ABI 1 or newer is required",
        )),
        1 => Ok(ACCESS_ABI_1),
        2 => Ok(ACCESS_ABI_1 | ACCESS_REFER),
        _ => Ok(ACCESS_ABI_1 | ACCESS_REFER | ACCESS_TRUNCATE),
    }
}

/// Validate the same pinned object used by landlock_add_rule, never a pathname
/// lookup that could diverge from the granted object before installation.
fn validate_null_device(stat: &libc::stat) -> io::Result<()> {
    if stat.st_mode & libc::S_IFMT != libc::S_IFCHR
        || libc::major(stat.st_rdev) != 1
        || libc::minor(stat.st_rdev) != 3
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "/dev/null must be character device 1:3",
        ));
    }
    Ok(())
}

fn allowed_access(handled: u64, writable: bool, directory: bool) -> u64 {
    let allowed = if writable {
        // Keep device creation handled but never grant it through a generic
        // writable root: a new device could expose data outside that hierarchy.
        handled & !DEVICE_CREATION
    } else {
        READONLY & handled
    };
    if directory {
        allowed
    } else {
        allowed & FILE_ACCESS
    }
}

/// Pin each component rather than resolving symlinks again after policy
/// compilation. A concurrent symlink replacement therefore fails closed.
/// Landlock grants attach to these opened objects, including across renames;
/// this does not promise immutable names in a concurrently modified hierarchy.
fn open_path(path: &Path) -> io::Result<OwnedFd> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Landlock path is not absolute",
        ));
    }
    // SAFETY: a static valid pathname and no mode argument is needed for O_PATH.
    let root = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if root < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: open returned a fresh uniquely owned descriptor.
    let mut current = super::internal_fd(unsafe { OwnedFd::from_raw_fd(root) })?;
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => CString::new(name.as_bytes()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "Landlock path contains NUL")
            })?,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Landlock path contains parent traversal",
                ))
            }
        };
        let mut flags = libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        if components.peek().is_some() {
            flags |= libc::O_DIRECTORY;
        }
        // SAFETY: current pins the already validated ancestor; name is a single
        // NUL-terminated component and O_NOFOLLOW excludes redirecting links.
        let next = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags) };
        if next < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful openat returned a fresh uniquely owned descriptor.
        current = super::internal_fd(unsafe { OwnedFd::from_raw_fd(next) })?;
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // O_PATH|O_NOFOLLOW opens the final symlink itself, so reject that object.
    // SAFETY: current is live and stat points to writable storage.
    if unsafe { libc::fstat(current.as_raw_fd(), stat.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstat initialized all fields.
    if unsafe { stat.assume_init() }.st_mode & libc::S_IFMT == libc::S_IFLNK {
        return Err(io::Error::from_raw_os_error(libc::ELOOP));
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{CompileContext, PolicyCompiler};
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn null_device_identity_rejects_files_directories_and_other_devices() {
        // SAFETY: libc::stat is a C integer record, and fstat initializes it.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let pinned = open_path(Path::new("/dev/null")).unwrap();
        // SAFETY: pinned owns a live descriptor, and stat is writable storage.
        assert_eq!(unsafe { libc::fstat(pinned.as_raw_fd(), &mut stat) }, 0);
        validate_null_device(&stat).unwrap();
        for kind in [libc::S_IFREG, libc::S_IFDIR, libc::S_IFLNK, libc::S_IFBLK] {
            stat.st_mode = kind;
            assert!(validate_null_device(&stat).is_err());
        }
        stat.st_mode = libc::S_IFCHR;
        for (major, minor) in [(1, 5), (5, 3), (0, 0)] {
            stat.st_rdev = libc::makedev(major, minor);
            assert!(validate_null_device(&stat).is_err());
        }
    }

    #[test]
    fn masks_cap_new_kernels_at_production_abi_3() {
        assert!(handled_access(0).is_err());
        assert_eq!(handled_access(1).unwrap(), (1 << 13) - 1);
        assert_eq!(handled_access(2).unwrap(), (1 << 14) - 1);
        assert_eq!(handled_access(3).unwrap(), (1 << 15) - 1);
        assert_eq!(handled_access(7).unwrap(), handled_access(3).unwrap());
        assert_eq!(
            handled_access(u32::MAX).unwrap(),
            handled_access(3).unwrap()
        );
    }

    #[test]
    fn non_directory_rules_never_request_directory_rights() {
        for abi in 1..=7 {
            let handled = handled_access(abi).unwrap();
            assert_eq!(allowed_access(handled, false, true), READONLY);
            assert_eq!(
                allowed_access(handled, false, false),
                ACCESS_EXECUTE | ACCESS_READ_FILE
            );
            assert_eq!(
                allowed_access(handled, true, true),
                handled & !DEVICE_CREATION
            );
            assert_eq!(allowed_access(handled, true, false), handled & FILE_ACCESS);
            assert_eq!(handled & DEVICE_CREATION, DEVICE_CREATION);
            assert_eq!(allowed_access(handled, true, true) & DEVICE_CREATION, 0);
            // MAKE_DIR, MAKE_REG, MAKE_SOCK, MAKE_FIFO and MAKE_SYM remain
            // available; root callers do not need CAP_MKNOD for those objects.
            let ordinary_creation = (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 12);
            assert_eq!(
                allowed_access(handled, true, true) & ordinary_creation,
                ordinary_creation
            );
        }
        assert_eq!(std::mem::size_of::<RulesetAttr>(), 8);
        assert_eq!(std::mem::size_of::<PathBeneathAttr>(), 12);
    }

    #[test]
    fn path_open_rejects_missing_relative_and_replaced_symlinks() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-landlock-path-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("real")).unwrap();
        fs::write(root.join("real/file"), b"data").unwrap();
        symlink("real", root.join("directory-link")).unwrap();
        symlink("real/file", root.join("file-link")).unwrap();
        assert!(open_path(Path::new("/")).unwrap().as_raw_fd() >= 3);
        assert!(open_path(&root.join("real/file")).is_ok());
        assert!(open_path(&root.join("directory-link/file")).is_err());
        assert!(open_path(&root.join("file-link")).is_err());
        assert!(open_path(&root.join("absent")).is_err());
        assert!(open_path(Path::new("relative")).is_err());
        assert!(open_path(&root.join("real/../real")).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn kernel_accepts_directory_and_file_rules_without_restricting_parent() {
        // SAFETY: VERSION takes no attributes and does not change the caller.
        let actual_abi = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<RulesetAttr>(),
                0,
                1,
            )
        };
        if actual_abi < 1 {
            eprintln!(
                "SKIP reason=Landlock rule construction unavailable: {}",
                io::Error::last_os_error()
            );
            return;
        }
        let root =
            std::env::temp_dir().join(format!("hypershell-landlock-kernel-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("scratch")).unwrap();
        fs::write(root.join("read-file"), b"read").unwrap();
        fs::write(root.join("write-file"), b"write").unwrap();
        let context = CompileContext {
            workspace: root.clone(),
            home: root.clone(),
            job_scratch: root.join("scratch"),
            uid: unsafe { libc::getuid() },
        };
        let mut compiler = PolicyCompiler::new(None);
        let snapshot = compiler
            .compile_source(
                "landlock-test",
                r#"
schema = 1
abi_required = 1
[fs]
readonly = ["{workspace}/read-file"]
writable = ["{job_scratch}", "{workspace}/write-file"]
tmp = "host"
"#,
                &context,
                None,
            )
            .unwrap();
        let filesystem = crate::filesystem::prepare(&snapshot).unwrap();
        for abi in 1..=(actual_abi as u32).min(3) {
            let ruleset = compile(&filesystem, abi).unwrap();
            assert!(ruleset.as_raw_fd() >= 3);
            // SAFETY: the ruleset descriptor is live; F_GETFD has no argument.
            let flags = unsafe { libc::fcntl(ruleset.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0);
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
            // Creating a ruleset must not restrict the parent control plane.
            fs::write(root.join("parent-outside"), b"unrestricted").unwrap();
        }
        fs::remove_file(root.join("read-file")).unwrap();
        assert!(matches!(
            compile(&filesystem, actual_abi as u32),
            Err(LaunchError::InvalidPlan(_))
        ));
        fs::remove_dir_all(root).unwrap();
    }
}
