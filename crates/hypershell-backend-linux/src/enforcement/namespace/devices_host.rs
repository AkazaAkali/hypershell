//! Parent-side screening and presentation of the launcher's /dev view.

use super::super::{
    alias, filesystem_type, invalid, mountpoints, reject_pseudo, stat_fd, MOUNT_ATTR_NOSUID,
    MOUNT_ATTR_RDONLY,
};
use super::{Entry, Link, Source, MOUNT_ATTR_NOEXEC};
use crate::enforcement::LaunchError;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsString},
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Path, PathBuf},
};

const PTS: &str = "/dev/pts";
const PTMX: &str = "/dev/ptmx";
const SHM: &str = "/dev/shm";
const MQUEUE: &str = "/dev/mqueue";
const HUGEPAGES: &str = "/dev/hugepages";
const CONSOLE: &str = "/dev/console";
const TMPFS_MAGIC: u64 = 0x0102_1994;
const MQUEUE_MAGIC: u64 = 0x1980_0202;
const MAX_PROJECTED_ENTRIES: usize = 4096;
const MAX_SCANNED_ENTRIES: usize = 65_536;

#[derive(Debug)]
pub(super) struct HostPlan {
    pub(super) sources: Vec<Source>,
    pub(super) entries: Vec<Entry>,
    pub(super) links: Vec<Link>,
    pub(super) masks: Vec<Entry>,
    pub(super) expected: Vec<Source>,
    pub(super) mountpoints: Vec<CString>,
    pub(super) live: bool,
    pub(super) bind_ptmx: bool,
    pub(super) passthrough: Vec<PathBuf>,
    pub(super) masked: Vec<PathBuf>,
    pub(super) absent: Vec<PathBuf>,
    pub(super) warnings: Vec<String>,
}

struct Node {
    fd: OwnedFd,
    stat: libc::stat,
}

impl Node {
    fn pin(path: &Path) -> Result<Self, LaunchError> {
        let fd = alias::open_declared(path)?;
        let stat = stat_fd(fd.as_raw_fd())?;
        Ok(Self { fd, stat })
    }

    fn optional(path: &Path) -> Result<Option<Self>, LaunchError> {
        match fs::symlink_metadata(path) {
            Ok(_) => Self::pin(path).map(Some),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn kind(&self) -> libc::mode_t {
        self.stat.st_mode & libc::S_IFMT
    }

    fn directory(&self) -> bool {
        self.kind() == libc::S_IFDIR
    }

    fn device_number(&self) -> Option<(u32, u32)> {
        (self.kind() == libc::S_IFCHR).then(|| {
            (
                libc::major(self.stat.st_rdev),
                libc::minor(self.stat.st_rdev),
            )
        })
    }

    fn link_target(&self) -> Result<OsString, LaunchError> {
        let mut bytes = vec![0; libc::PATH_MAX as usize];
        let count = unsafe {
            libc::readlinkat(
                self.fd.as_raw_fd(),
                c"".as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if count as usize == bytes.len() {
            return Err(invalid("host /dev symbolic link target is too long"));
        }
        bytes.truncate(count as usize);
        Ok(OsString::from_vec(bytes))
    }

    fn mount_id(&self) -> io::Result<u64> {
        let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
        let status = unsafe {
            libc::statx(
                self.fd.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                libc::STATX_MNT_ID,
                stat.as_mut_ptr(),
            )
        };
        if status < 0 {
            return Err(io::Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        if stat.stx_mask & libc::STATX_MNT_ID == 0 {
            return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
        }
        Ok(stat.stx_mnt_id)
    }

    fn source(&self, path: &Path, recursive: bool, attributes: u64) -> Result<Source, LaunchError> {
        // Keep the object that was screened rather than reopening its name.
        let raw = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if raw < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Source::from_fd(path, path, fd, recursive, attributes)
    }

    fn fd_path(&self) -> CString {
        CString::new(format!("/proc/self/fd/{}", self.fd.as_raw_fd())).unwrap()
    }

    fn require_public_directory(&self, path: &Path) -> Result<(), LaunchError> {
        let fd_path = self.fd_path();
        let size = unsafe {
            libc::getxattr(
                fd_path.as_ptr(),
                c"system.posix_acl_access".as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        if size < 0 {
            let error = io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::ENODATA | libc::ENOTSUP)) {
                return Err(error.into());
            }
        }
        if self.stat.st_mode & 0o555 != 0o555 || size >= 0 {
            return Err(invalid(format!(
                "cannot synthesize host /dev directory {} without widening access",
                path.display()
            )));
        }
        Ok(())
    }
}

pub(super) fn prepare(
    private_shm: bool,
    private_ipc: bool,
    console: bool,
) -> Result<HostPlan, LaunchError> {
    let root = Path::new("/dev");
    let root_node = Node::pin(root)?;
    if !root_node.directory() {
        return Err(invalid("host /dev is not a directory"));
    }
    reject_pseudo(root, filesystem_type(root_node.fd.as_raw_fd())?)?;
    let mut observed: Vec<_> = mountpoints()?
        .into_iter()
        .filter(|path| path != root && path.starts_with(root))
        .collect();
    observed.sort();
    let mut mountpoints = observed
        .iter()
        .map(|path| CString::new(path.as_os_str().as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid("host /dev mountpoint contains NUL"))?;
    if mountpoints.len() > super::MAX_DEVICE_MOUNTPOINTS {
        return Err(invalid(
            "host /dev mount topology exceeds the supported size",
        ));
    }
    mountpoints.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));

    let pts = Node::optional(Path::new(PTS))?;
    let ptmx = Node::optional(Path::new(PTMX))?;
    let shm = Node::optional(Path::new(SHM))?;
    let host_console = Node::optional(Path::new(CONSOLE))?;
    let mqueue = Node::optional(Path::new(MQUEUE))?;
    let hugepages = Node::optional(Path::new(HUGEPAGES))?;
    let bind_ptmx = ptmx
        .as_ref()
        .is_some_and(|node| node.device_number() == Some((5, 2)));
    // A link in the live host filesystem can be retargeted by the host
    // after launch. For link layouts use the projected view and own ptmx.
    let live = pts.as_ref().is_some_and(Node::directory)
        && bind_ptmx
        && shm.as_ref().is_none_or(Node::directory)
        && (!private_shm || shm.is_some())
        && [&mqueue, &hugepages].into_iter().all(|node| {
            node.as_ref()
                .is_none_or(|node| node.kind() != libc::S_IFLNK)
        })
        && match &host_console {
            Some(node) => node.kind() != libc::S_IFLNK && (!console || !node.directory()),
            None => !console,
        };
    let mut plan = HostPlan {
        sources: Vec::new(),
        entries: Vec::new(),
        links: Vec::new(),
        masks: Vec::new(),
        expected: Vec::new(),
        mountpoints,
        live,
        bind_ptmx: live && bind_ptmx,
        passthrough: Vec::new(),
        masked: Vec::new(),
        absent: Vec::new(),
        warnings: vec![
            "filesystem.devices_default=all exposes the launcher's device view".into(),
            "/dev/pts and /dev/ptmx use a task-private devpts instance".into(),
        ],
    };
    let mut replaced = BTreeSet::from([PathBuf::from(PTS), PathBuf::from(PTMX)]);
    if private_shm {
        replaced.insert(PathBuf::from(SHM));
        plan.warnings
            .push("/dev/shm uses a task-private tmpfs".into());
    }
    if console {
        replaced.insert(PathBuf::from(CONSOLE));
    }

    let mut blocked = BTreeMap::new();
    let root_mount_id = root_node.mount_id().ok();
    for (name, node, allowed_magic) in [
        (MQUEUE, mqueue, (!private_ipc).then_some(MQUEUE_MAGIC)),
        (SHM, shm, (!private_shm).then_some(TMPFS_MAGIC)),
        (HUGEPAGES, hugepages, None),
    ] {
        let path = Path::new(name);
        if replaced.contains(path) {
            continue;
        }
        let Some(node) = node else {
            if allowed_magic.is_some() {
                plan.absent.push(path.to_owned());
            }
            continue;
        };
        let can_pass = allowed_magic.is_some_and(|magic| {
            observed.iter().any(|mountpoint| mountpoint == path)
                && node.directory()
                && root_mount_id.is_some_and(|root_id| {
                    node.mount_id().is_ok_and(|mount_id| mount_id != root_id)
                })
                && filesystem_type(node.fd.as_raw_fd())
                    .is_ok_and(|kind| kind & 0xffff_ffff == magic)
        });
        if can_pass {
            plan.passthrough.push(path.to_owned());
            if live {
                plan.expected.push(node.source(path, false, 0)?);
            } else {
                plan.sources
                    .push(node.source(path, true, MOUNT_ATTR_NOSUID)?);
            }
            if name == MQUEUE {
                plan.warnings.push(
                    "/dev/mqueue passes through the launcher's mount and may expose another IPC namespace's queues".into(),
                );
            }
        } else {
            blocked.insert(path.to_owned(), node.directory());
        }
    }
    if let Some(node) = host_console.filter(|_| !console) {
        blocked.insert(PathBuf::from(CONSOLE), node.directory());
    }
    for path in &observed {
        if covered(&replaced, path)
            || blocked.keys().any(|root| path.starts_with(root))
            || plan.passthrough.contains(path)
        {
            continue;
        }
        // mountinfo includes mounts hidden under an overmount of /dev.
        // Those entries are absent from both its live view and its clone.
        if let Some(node) = Node::optional(path)? {
            blocked.insert(path.clone(), node.directory());
        }
    }

    if live {
        // The child clones the root recursively and verifies the complete mount
        // topology before applying the prepared replacement mounts and masks.
        plan.sources.push(root_node.source(
            root,
            true,
            MOUNT_ATTR_NOSUID | MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC,
        )?);
    } else {
        root_node.require_public_directory(root)?;
        plan.warnings.push(
            "filesystem.devices_default=all is using a private projection of the host /dev layout"
                .into(),
        );
    }

    let mut entries = 0;
    scan_directory(
        root,
        &root_node,
        &replaced,
        &mut blocked,
        &mut entries,
        &mut plan,
    )?;
    for (path, directory) in blocked {
        if live
            || plan
                .passthrough
                .iter()
                .any(|parent| path.starts_with(parent))
        {
            let node = Node::pin(&path)?;
            if node.kind() == libc::S_IFLNK || node.directory() != directory {
                return Err(invalid(format!(
                    "host /dev mask target changed or is a symbolic link: {}",
                    path.display()
                )));
            }
            plan.expected.push(node.source(&path, false, 0)?);
            plan.masks.push(Entry::new(&path, directory)?);
        }
        plan.warnings.push(format!("host {path:?} was masked"));
        plan.masked.push(path);
    }
    Ok(plan)
}

fn covered(roots: &BTreeSet<PathBuf>, path: &Path) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

fn scan_directory(
    parent: &Path,
    parent_node: &Node,
    replaced: &BTreeSet<PathBuf>,
    blocked: &mut BTreeMap<PathBuf, bool>,
    entries: &mut usize,
    plan: &mut HostPlan,
) -> Result<(), LaunchError> {
    let fd_path = parent_node.fd_path();
    let directory = Path::new(std::ffi::OsStr::from_bytes(fd_path.as_bytes()));
    let mut names = fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort_unstable();
    for name in names {
        *entries += 1;
        let limit = if plan.live {
            MAX_SCANNED_ENTRIES
        } else {
            MAX_PROJECTED_ENTRIES
        };
        if *entries > limit {
            return Err(invalid(
                "host /dev view exceeds the supported traversal size",
            ));
        }
        let path = parent.join(name);
        if replaced.contains(&path) || blocked.contains_key(&path) {
            continue;
        }
        let node = Node::pin(&path)?;
        if matches!(node.device_number(), Some((5, 1) | (4, 0..=63))) {
            blocked.insert(path, false);
            continue;
        }
        let passthrough_root = plan.passthrough.contains(&path);
        let covered_by_passthrough = plan.passthrough.iter().any(|root| path.starts_with(root));
        if !plan.live && !covered_by_passthrough {
            if node.directory() {
                node.require_public_directory(&path)?;
                plan.entries.push(Entry::new(&path, true)?);
            } else if node.kind() == libc::S_IFLNK {
                plan.links.push(Link::new(&path, &node.link_target()?)?);
            } else {
                plan.entries.push(Entry::new(&path, false)?);
                plan.sources.push(node.source(
                    &path,
                    false,
                    MOUNT_ATTR_NOSUID | MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC,
                )?);
            }
        } else if !plan.live && passthrough_root {
            plan.entries.push(Entry::new(&path, true)?);
        }
        if node.directory() {
            scan_directory(&path, &node, replaced, blocked, entries, plan)?;
        }
    }
    Ok(())
}
