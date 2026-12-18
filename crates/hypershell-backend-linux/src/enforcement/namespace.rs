//! Mandatory Linux filesystem boundary, independent of Landlock.
//!
//! Parent preparation pins and validates every mount source.
//! The fork child builds a detached, empty tmpfs, attaches those
//! sources — directories as recursive subtrees — pivots away from the old
//! root, and drops all namespace capabilities. Nothing on the post-fork path
//! allocates.

use super::LaunchError;
use crate::filesystem::PreparedFilesystem;
use hypershell_policy::v1::DevicesDefault;
use std::{
    ffi::{CStr, CString, OsStr, OsString},
    fs, io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

mod alias;
mod deny;
mod devices;
use alias::{Alias, RequestedAlias};
use deny::DenyMounts;
use devices::DevicePlan;

const AT_EMPTY_PATH: u32 = 0x1000;
/// `linux/fcntl.h` `AT_RECURSIVE`. Directory clones and attribute updates use it.
const AT_RECURSIVE: u32 = 0x8000;
const OPEN_TREE_CLONE: u32 = 1;
const MOVE_MOUNT_EMPTY: u32 = 0x44;
const MOUNT_ATTR_RDONLY: u64 = 1;
const MOUNT_ATTR_NOSUID: u64 = 2;
const MOUNT_ATTR_NODEV: u64 = 4;
const MAX_MOUNTS: usize = 245;

/// A trusted runtime root projected read-only into the task's mount view.
///
/// The host and sandbox path are identical. The path is not part of the user
/// policy and is appended after user filesystem policy compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimeReadOnlyRoot {
    pub path: PathBuf,
}

#[derive(Debug)]
struct Grant {
    path: PathBuf,
    /// Absolute host path, built before fork. The child reopens this path
    /// after its mount namespace is private and compares against the pinned
    /// descriptor also used to construct optional Landlock rules.
    host_path: CString,
    relative: CString,
    source: OwnedFd,
    writable: bool,
    directory: bool,
    device: bool,
    runtime: bool,
    identity: MountIdentity,
    nested_mounts: Vec<(CString, MountIdentity)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MountIdentity {
    device: libc::dev_t,
    inode: libc::ino_t,
    kind: u64,
    flags: libc::c_ulong,
}

impl MountIdentity {
    fn read(fd: RawFd) -> io::Result<Self> {
        let stat = stat_fd(fd)?;
        let mut mount = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(fd, mount.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            device: stat.st_dev,
            inode: stat.st_ino,
            kind: filesystem_type(fd)?,
            flags: unsafe { mount.assume_init() }.f_flag as libc::c_ulong,
        })
    }
}

#[derive(Debug)]
struct Scaffold {
    path: CString,
    directory: bool,
}

#[derive(Debug)]
pub(crate) struct NamespacePlan {
    uid: u32,
    gid: u32,
    controller_uid: u32,
    controller_gid: u32,
    task_groups: Vec<u32>,
    cap_mask: u64,
    staging: Staging,
    grants: Vec<Grant>,
    deny_mounts: DenyMounts,
    devices: DevicePlan,
    landlock_abi: u32,
    scaffold: Vec<Scaffold>,
    aliases: Vec<Alias>,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
    isolation: libc::c_int,
    hostname: Option<String>,
    /// Old-root staging path for the procfs visibility bind, computed in
    /// the parent: the trusted child path must not allocate.
    proc_staging: CString,
    inherited_procfs: bool,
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
    pub(super) fn task_flags(task: &crate::policy::TaskPolicy, network: bool) -> libc::c_int {
        [
            (task.pid_private, libc::CLONE_NEWPID),
            (network, libc::CLONE_NEWNET),
            (task.ipc_private, libc::CLONE_NEWIPC),
            (task.uts_private, libc::CLONE_NEWUTS),
        ]
        .into_iter()
        .filter(|(required, _)| *required)
        .fold(0, |flags, (_, flag)| flags | flag)
    }

    #[cfg(test)]
    pub(crate) fn prepare(filesystem: &PreparedFilesystem) -> Result<Self, LaunchError> {
        Self::prepare_with_isolation(filesystem, 0, None, false, &[])
    }

    pub(crate) fn prepare_task(
        filesystem: &PreparedFilesystem,
        isolation: libc::c_int,
        hostname: Option<String>,
        inherited_procfs: bool,
        runtime_read_only: &[RuntimeReadOnlyRoot],
    ) -> Result<Self, LaunchError> {
        if hostname.is_some() && isolation & libc::CLONE_NEWUTS == 0 {
            return Err(invalid(
                "setting a hostname requires a private UTS namespace",
            ));
        }
        if inherited_procfs && isolation & libc::CLONE_NEWPID != 0 {
            return Err(invalid("inherited procfs requires inherited PID namespace"));
        }
        Self::prepare_with_isolation(
            filesystem,
            isolation,
            hostname,
            inherited_procfs,
            runtime_read_only,
        )
    }

    fn prepare_with_isolation(
        filesystem: &PreparedFilesystem,
        isolation: libc::c_int,
        hostname: Option<String>,
        inherited_procfs: bool,
        runtime_read_only: &[RuntimeReadOnlyRoot],
    ) -> Result<Self, LaunchError> {
        crate::kernel_compat::initialize();
        let mountpoints = mountpoints()?;
        let private_pid = isolation & libc::CLONE_NEWPID != 0;
        let (devices_mode, devices_allow) = filesystem.devices();
        let has_device_view = devices_mode != DevicesDefault::Deny || !devices_allow.is_empty();
        let host_shm = if isolation & libc::CLONE_NEWIPC != 0
            || devices::requests_private_shm(devices_mode, devices_allow)
        {
            match fs::canonicalize("/dev/shm") {
                Ok(path) => Some(path),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            }
        } else {
            None
        };
        let mut grants = Vec::new();
        let mut requested_aliases = Vec::new();
        let root_access = filesystem
            .writable()
            .iter()
            .any(|path| path == Path::new("/"));
        if root_access && !runtime_read_only.is_empty() {
            return Err(invalid(
                "writable root conflicts with private runtime mounts",
            ));
        }
        for (paths, writable) in [
            (filesystem.readonly(), false),
            (filesystem.writable(), true),
        ] {
            for path in paths {
                let root = writable && path == Path::new("/");
                if !root {
                    validate_path(path, writable, private_pid)?;
                }
                if path.starts_with("/dev") && (has_device_view || path == Path::new("/dev/null")) {
                    return Err(invalid(format!(
                        "filesystem grant {} conflicts with the device view",
                        path.display()
                    )));
                }
                let (source, resolved) = match filesystem.pin_scratch_grant(path)? {
                    Some(fd) => (fd, None),
                    None => alias::open_grant(path, !writable)?,
                };
                let host_path = resolved.as_deref().unwrap_or(path);
                if resolved.is_some() {
                    validate_path(host_path, false, private_pid)?;
                    if ["/dev", "/proc"]
                        .iter()
                        .any(|root| host_path.starts_with(root) || path.starts_with(root))
                    {
                        return Err(invalid(format!(
                            "read-only file {} conflicts with a reserved view",
                            path.display()
                        )));
                    }
                    filesystem.validate_readonly_link(path, host_path)?;
                }
                let stat = stat_fd(source.as_raw_fd())?;
                let proc_root = path == Path::new("/proc");
                if stat.st_mode & libc::S_IFMT == libc::S_IFLNK {
                    if proc_root {
                        return Err(invalid("/proc must be the caller's procfs"));
                    }
                    let alias = RequestedAlias::resolve(path, &source, writable, private_pid)?;
                    let inherited = root_access && !reserved_tree(path);
                    requested_aliases.push((alias, inherited.then_some(source)));
                    continue;
                }
                if !root
                    && host_shm.as_ref().is_some_and(|shm| {
                        [path, host_path].iter().any(|candidate| {
                            shm.starts_with(candidate) || candidate.starts_with(shm)
                        })
                    })
                {
                    return Err(invalid(format!(
                        "private IPC cannot expose host shared memory through {}",
                        path.display()
                    )));
                }
                let directory = stat.st_mode & libc::S_IFMT == libc::S_IFDIR;
                if !directory && stat.st_mode & libc::S_IFMT != libc::S_IFREG {
                    return Err(invalid(format!(
                        "unsupported namespace grant object {}",
                        path.display()
                    )));
                }
                let identity = MountIdentity::read(source.as_raw_fd())?;
                check_mount_kind(path, identity.kind, writable, private_pid)?;
                if proc_root {
                    if !directory
                        || filesystem_type(source.as_raw_fd())? != libc::PROC_SUPER_MAGIC as u64
                    {
                        return Err(invalid("/proc must be the caller's procfs"));
                    }
                    super::reaper::verify_proc_view_at(source.as_raw_fd())?;
                }
                let nested_mounts = if directory {
                    prepare_nested_mounts(path, &mountpoints, |mount, kind| {
                        if proc_root && inherited_procfs && kind != libc::PROC_SUPER_MAGIC as u64 {
                            reject_pseudo(mount, kind)
                        } else {
                            check_mount_kind(mount, kind, writable, private_pid)
                        }
                    })?
                } else {
                    Vec::new()
                };
                grants.push(Grant {
                    path: path.to_path_buf(),
                    host_path: cstring(host_path.as_os_str().as_bytes())?,
                    relative: if root {
                        c"view".into()
                    } else {
                        relative(path)?
                    },
                    source,
                    writable,
                    directory,
                    device: false,
                    runtime: false,
                    identity,
                    nested_mounts,
                });
            }
        }
        append_runtime_read_only_grants(
            &mut grants,
            filesystem,
            &mountpoints,
            runtime_read_only,
            private_pid,
        )?;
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
        if let Some(pair) = grants.windows(2).find(|pair| pair[0].path == pair[1].path) {
            return Err(invalid(format!(
                "duplicate namespace grant destination {}",
                pair[0].path.display()
            )));
        }
        for grant in grants.iter().filter(|grant| !grant.directory) {
            if grants
                .iter()
                .any(|other| other.path != grant.path && other.path.starts_with(&grant.path))
            {
                return Err(invalid(format!(
                    "file grant {} has a child destination",
                    grant.path.display()
                )));
            }
        }
        if grants.len() + requested_aliases.len() > MAX_MOUNTS {
            return Err(invalid("namespace grant count exceeds transport limit"));
        }
        let mut aliases: Vec<Alias> = Vec::new();
        let mut readonly_links = Vec::new();
        for (requested, link) in requested_aliases {
            if let Some(link) = link {
                if let Some(anchor) = requested.inherited_anchor(link, &grants)? {
                    readonly_links.push(anchor);
                }
                continue;
            }
            if aliases.iter().any(|alias| {
                requested.path.starts_with(&alias.path) || alias.path.starts_with(&requested.path)
            }) {
                return Err(invalid(format!(
                    "filesystem alias {} conflicts with another alias",
                    requested.path.display()
                )));
            }
            aliases.push(requested.compile(&grants, filesystem.denied())?);
        }
        let deny_mounts =
            DenyMounts::prepare(filesystem.denied(), &grants, root_access, readonly_links)?;
        let mut plan = Self::from_grants(grants, aliases, root_access)?;
        plan.deny_mounts = deny_mounts;
        plan.isolation = isolation;
        plan.hostname = hostname;
        plan.inherited_procfs = inherited_procfs;
        // Unique per launch, not per process: one launcher process serves
        // concurrent jobs (worker threads, parallel tests), and a shared
        // staging path would race their bind/move pairs. The child path
        // stays allocation-free: only the parent builds this.
        static STAGING_SEQUENCE: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let sequence = STAGING_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        plan.proc_staging = CString::new(format!(
            "/tmp/hypershell-proc-{}-{}",
            std::process::id(),
            sequence
        ))
        .map_err(|_| invalid("procfs staging path contains an interior NUL"))?;
        Ok(plan)
    }

    fn from_grants(
        grants: Vec<Grant>,
        aliases: Vec<Alias>,
        root_access: bool,
    ) -> Result<Self, LaunchError> {
        crate::kernel_compat::initialize();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        if uid != unsafe { libc::geteuid() } || gid != unsafe { libc::getegid() } {
            return Err(invalid(
                "namespace setup requires matching real and effective identities",
            ));
        }
        let mut scaffold = std::collections::BTreeMap::<PathBuf, bool>::new();
        if root_access {
            scaffold.insert(PathBuf::from("/view"), true);
        }
        let scaffold_paths = grants
            .iter()
            .map(|grant| (&grant.path, Some(grant.directory)))
            .chain(
                aliases
                    .iter()
                    .map(|alias| (&alias.path, alias.readonly_mount.then_some(alias.directory))),
            );
        for (path, directory) in scaffold_paths {
            if root_access && !reserved_tree(path) {
                continue;
            }
            let mut path = path.clone();
            if let Some(directory) = directory {
                scaffold.insert(path.clone(), directory);
            }
            while path.pop() && path != Path::new("/") {
                scaffold.insert(path.clone(), true);
            }
        }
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
            uid,
            gid,
            controller_uid: uid,
            controller_gid: gid,
            task_groups: Vec::new(),
            cap_mask: 0,
            staging: Staging::new()?,
            grants,
            deny_mounts: DenyMounts::default(),
            devices: DevicePlan::default(),
            landlock_abi: 0,
            scaffold,
            aliases,
            uid_map: format!("{uid} {uid} 1\n").into_bytes(),
            gid_map: format!("{gid} {gid} 1\n").into_bytes(),
            isolation: 0,
            hostname: None,
            proc_staging: c"/tmp/hypershell-proc".to_owned(),
            inherited_procfs: false,
        })
    }

    pub(super) fn configure_devices(
        &mut self,
        filesystem: &PreparedFilesystem,
        terminal: Option<RawFd>,
        memory_max: Option<u64>,
    ) -> Result<(), LaunchError> {
        let (mode, explicit) = filesystem.devices();
        self.devices = DevicePlan::prepare(
            mode,
            explicit,
            self.isolation & libc::CLONE_NEWIPC != 0,
            filesystem.private_tmp_path().is_some(),
            terminal,
            memory_max,
        )?;
        if self.devices.requires_procfs() {
            // Resolving /proc/self during policy compilation identifies the launcher,
            // while the device links resolve it in the workload.
            if filesystem.denies_path(Path::new("/proc/self/fd")) {
                return Err(invalid(
                    "explicit /dev/fd and standard stream links conflict with a deny on /proc/self/fd or its ancestors",
                ));
            }
            let procfs = self
                .grants
                .iter()
                .any(|grant| grant.path == Path::new("/proc") && !grant.writable);
            if !self.private_pid() && !procfs {
                return Err(invalid("explicit /dev/fd and standard stream links require a private PID namespace or read-only /proc"));
            }
        }
        Ok(())
    }

    pub(super) fn configure_landlock(&mut self, abi: u32) {
        self.landlock_abi = abi;
    }

    pub(super) fn devices_report(&self) -> serde_json::Value {
        let mut report = self.devices.report();
        if let Some(report) = report.as_object_mut() {
            if self.inherited_procfs {
                report.insert("inherited_procfs_readonly".into(), true.into());
            }
            report.insert(
                "private_procfs".into(),
                serde_json::Value::from(self.private_pid()),
            );
        }
        report
    }

    pub(crate) fn directory_grant_counts(&self) -> Vec<(String, usize)> {
        self.grants
            .iter()
            .filter(|grant| grant.directory && !grant.runtime)
            .map(|grant| {
                (
                    grant
                        .path
                        .to_str()
                        .expect("namespace directory grant is UTF-8")
                        .to_owned(),
                    grant.nested_mounts.len(),
                )
            })
            .collect()
    }

    pub(super) fn grants(&self) -> impl Iterator<Item = (&Path, bool, RawFd)> {
        self.grants
            .iter()
            .map(|grant| {
                (
                    grant.path.as_path(),
                    grant.writable,
                    grant.source.as_raw_fd(),
                )
            })
            .chain(
                self.aliases
                    .iter()
                    .filter(|alias| alias.readonly_mount)
                    .map(|alias| (alias.path.as_path(), false, alias.source.as_raw_fd())),
            )
    }

    pub(super) fn filesystem_aliases(&self) -> impl Iterator<Item = (&Path, &Path, bool, bool)> {
        self.aliases.iter().map(|alias| {
            (
                alias.path.as_path(),
                alias.target.as_path(),
                alias.writable,
                alias.readonly_mount,
            )
        })
    }

    pub(crate) fn configure_identity(
        &mut self,
        subject: &crate::identity::Subject,
    ) -> Result<(), LaunchError> {
        if subject.switched {
            crate::identity::set_resource_owner(
                self.staging.directory.as_raw_fd(),
                subject.uid,
                subject.gid,
            )?;
        }
        self.uid = subject.uid;
        self.gid = subject.gid;
        self.controller_uid = subject.controller_uid;
        self.controller_gid = subject.controller_gid;
        self.task_groups.clone_from(&subject.groups);
        self.cap_mask = subject.capabilities.mask;
        self.uid_map = format!("{} {} 1\n", self.uid, self.uid).into_bytes();
        self.gid_map = format!("{} {} 1\n", self.gid, self.gid).into_bytes();
        Ok(())
    }

    pub(crate) fn needs_controller_mapping(&self) -> bool {
        (self.controller_uid, self.controller_gid) != (self.uid, self.gid)
    }

    pub(crate) fn write_controller_maps(&self, proc_dir: RawFd) -> io::Result<()> {
        if !self.needs_controller_mapping() {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        unsafe {
            write_map_at(proc_dir, c"setgroups", b"deny\n")
                .and_then(|()| write_map_at(proc_dir, c"uid_map", &self.uid_map))
                .and_then(|()| write_map_at(proc_dir, c"gid_map", &self.gid_map))
        }
        .map_err(io::Error::from_raw_os_error)
    }

    pub(crate) fn controller_signal_probe_allowed(&self) -> bool {
        self.uid == self.controller_uid
    }

    pub(crate) unsafe fn switch_identity(&self) -> Result<(), i32> {
        unsafe {
            crate::identity::switch_identity(
                (self.controller_uid, self.controller_gid),
                (self.uid, self.gid),
                &self.task_groups,
                self.cap_mask,
            )
        }
    }

    pub(crate) unsafe fn install_capabilities(&self) -> Result<(), i32> {
        unsafe { crate::identity::install_capabilities(self.cap_mask) }
    }

    /// Mount the private read-only procfs from the workload branch, after
    /// pid_namespace::enter made this task a member of the namespace (pid
    /// at least 2). The kernel refuses new procfs instances from the task that
    /// only unshared CLONE_NEWPID (it has no PID there), and from any task
    /// outside the namespace. Runs before the capability drop and Landlock
    /// restriction so the mount and its ruleset entry both succeed.
    ///
    /// Read-only keeps /proc/sys untouchable; the pid namespace bounds the
    /// process list to the task's own processes. Residual risk in the same
    /// class as unrestricted host networking: /proc/net exposes host socket
    /// tables there, which the network grant treats as observation rather
    /// than traffic. Masking is not compositional (/proc/<pid>/net exists
    /// per pid), so it is not attempted.
    pub(super) unsafe fn mount_procfs(&self, ruleset: Option<RawFd>) -> Result<(), i32> {
        if !self.private_pid() {
            return Ok(());
        }
        const MOUNT_ATTR_NOEXEC: u64 = 8;
        unsafe {
            // The new API also enforces mount visibility constraints. A
            // successful fsopen/fsconfig does not imply fsmount permission;
            // preserve the failure rather than reveal masked outer entries.
            let context = cvt(libc::syscall(libc::SYS_fsopen, c"proc".as_ptr(), 1))? as RawFd;
            let created = libc::syscall(
                libc::SYS_fsconfig,
                context,
                6,
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<libc::c_char>(),
                0,
            );
            let attributes =
                MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC;
            let mounted = if created < 0 {
                Err(errno())
            } else {
                cvt(libc::syscall(libc::SYS_fsmount, context, 1, attributes))
            };
            let create_error = if created < 0 { errno() } else { 0 };
            libc::close(context);
            let mount = mounted? as RawFd;
            if create_error != 0 {
                return Err(create_error);
            }
            let attached = (|| -> Result<(), i32> {
                let target = cvt(
                    libc::open(c"/proc".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) as libc::c_long,
                )? as RawFd;
                let moved = cvt(libc::syscall(
                    libc::SYS_move_mount,
                    mount,
                    c"".as_ptr(),
                    target,
                    c"".as_ptr(),
                    MOVE_MOUNT_EMPTY,
                ));
                libc::close(target);
                moved.map(|_| ())
            })();
            libc::close(mount);
            attached?;
            // Cover the fresh mount in the ruleset before restriction.
            let opened = libc::open(c"/proc".as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
            if opened < 0 {
                let error = errno();
                libc::umount2(c"/proc".as_ptr(), libc::MNT_DETACH);
                return Err(error);
            }
            let rule = super::landlock::add_device_path(
                ruleset.unwrap_or(-1),
                opened,
                super::landlock::DeviceAccess::Tree,
                self.landlock_abi,
            );
            libc::close(opened);
            if ruleset.is_some() {
                rule?;
            }
            Ok(())
        }
    }

    pub(crate) fn private_pid(&self) -> bool {
        self.isolation & libc::CLONE_NEWPID != 0
    }

    pub(super) fn masked_denies(&self) -> impl Iterator<Item = &Path> {
        self.deny_mounts.paths()
    }

    pub(super) fn authorizes_directory(&self, resolved: &[u8]) -> bool {
        let path = Path::new(std::ffi::OsStr::from_bytes(resolved));
        self.grants
            .iter()
            .any(|grant| grant.directory && path.starts_with(&grant.path))
            || self.aliases.iter().any(|alias| {
                alias.readonly_mount && alias.directory && path.starts_with(&alias.path)
            })
    }

    /// A file mounted directly on the private scaffold keeps its original
    /// pathname even if its host entry is renamed. A directory grant instead
    /// exposes live directory entries, including the target of nested mounts.
    pub(super) fn pins_script_path(&self, script: &CStr) -> bool {
        let script = Path::new(std::ffi::OsStr::from_bytes(script.to_bytes()));
        let exact_mount = |script: &Path| {
            self.grants.iter().any(|grant| {
                !grant.directory && !grant.device && script.as_os_str() == grant.path.as_os_str()
            }) && !self
                .grants
                .iter()
                .any(|grant| grant.directory && script.starts_with(&grant.path))
        };
        exact_mount(script)
            || self.aliases.iter().any(|alias| {
                !alias.directory
                    && alias.path == script
                    && (alias.readonly_mount || exact_mount(&alias.target))
            })
    }

    unsafe fn verify_mount_topology(&self) -> Result<(), i32> {
        let mut counts = [0_usize; MAX_MOUNTS];
        let result = unsafe {
            let fd = cvt(libc::open(
                c"/proc/self/mountinfo".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            ) as libc::c_long)? as RawFd;
            let result = crate::kernel_compat::scan_mounts(fd, |id, parent, path| {
                let path_bytes = path.to_bytes();
                for (index, grant) in self.grants.iter().enumerate() {
                    let base = grant.host_path.to_bytes();
                    let nested = grant.directory
                        && path_bytes != base
                        && (base == b"/"
                            || path_bytes
                                .strip_prefix(base)
                                .is_some_and(|tail| tail.first() == Some(&b'/')));
                    if !nested
                        || (base == b"/" && reserved_tree(Path::new(OsStr::from_bytes(path_bytes))))
                    {
                        continue;
                    }
                    let Some(mount) =
                        crate::kernel_compat::open_visible_mount(libc::AT_FDCWD, path, id, parent)?
                    else {
                        continue;
                    };
                    let at = grant
                        .nested_mounts
                        .binary_search_by(|(expected, _)| expected.as_bytes().cmp(path_bytes))
                        .map_err(|_| libc::ESTALE)?;
                    let observed = MountIdentity::read(mount.as_raw_fd())
                        .map_err(|error| error.raw_os_error().unwrap_or(libc::EIO))?;
                    if grant.nested_mounts[at].1 != observed {
                        return Err(libc::ESTALE);
                    }
                    counts[index] += 1;
                }
                Ok(())
            });
            libc::close(fd);
            result
        };
        result?;
        if self
            .grants
            .iter()
            .zip(counts)
            .any(|(grant, count)| grant.nested_mounts.len() != count)
        {
            return Err(libc::ESTALE);
        }
        Ok(())
    }

    /// # Safety
    /// Only called in a disposable, freshly forked child, before untrusted code.
    /// The caller must exit immediately on error; descriptors created here are
    /// intentionally not wrapped in destructors on the post-fork path.
    pub(crate) unsafe fn install(&self) -> Result<(), i32> {
        unsafe { self.install_with_mapping(None, || Err(libc::ENOSYS)) }
    }

    pub(crate) unsafe fn install_with_mapping(
        &self,
        landlock: Option<RawFd>,
        controller_mapping: impl FnOnce() -> Result<(), i32>,
    ) -> Result<(), i32> {
        unsafe { self.install_with_ingress(landlock, None, controller_mapping) }
    }

    pub(crate) unsafe fn install_with_ingress(
        &self,
        landlock: Option<RawFd>,
        ingress: Option<RawFd>,
        controller_mapping: impl FnOnce() -> Result<(), i32>,
    ) -> Result<(), i32> {
        unsafe {
            if self.grants.len() > MAX_MOUNTS {
                return Err(libc::E2BIG);
            }
            let mut detached = [-1i32; MAX_MOUNTS];
            cvt(libc::syscall(
                libc::SYS_unshare,
                libc::CLONE_NEWUSER | libc::CLONE_NEWNS,
            ))?;
            if self.needs_controller_mapping() {
                controller_mapping()?;
            } else {
                write_map(c"/proc/self/setgroups", b"deny\n")?;
                write_map(c"/proc/self/uid_map", &self.uid_map)?;
                write_map(c"/proc/self/gid_map", &self.gid_map)?;
            }
            crate::identity::verify_identity(self.uid, self.gid)?;
            for flag in [
                libc::CLONE_NEWNET,
                libc::CLONE_NEWIPC,
                libc::CLONE_NEWUTS,
                libc::CLONE_NEWPID,
            ] {
                if self.isolation & flag != 0 {
                    cvt(libc::syscall(libc::SYS_unshare, flag))?;
                    if flag == libc::CLONE_NEWNET {
                        if let Some(fd) = ingress {
                            super::pid_namespace::start_factory(fd)?;
                        }
                    }
                }
            }
            if let Some(hostname) = &self.hostname {
                // This child entered the task UTS namespace before changing its name.
                cvt(libc::syscall(
                    libc::SYS_sethostname,
                    hostname.as_ptr(),
                    hostname.len(),
                ))?;
            }
            cvt(libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_PRIVATE | libc::MS_REC,
                std::ptr::null(),
            ) as libc::c_long)?;
            // Recheck the now-private mount topology. A submount created
            // between parent preparation and unshare must not slip into a
            // recursive grant even if its source directory inode stayed put.
            self.verify_mount_topology()?;
            // Clone after making the new mount namespace private, so sources
            // do not retain shared peer relationships with host mounts. The
            // pre-unshare O_PATH fd belongs to the old mount namespace and
            // cannot be cloned here (EINVAL). Reopen the compiled path in this
            // namespace and require the same pinned inode.
            for (index, grant) in self.grants.iter().enumerate() {
                let mut flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                if grant.directory {
                    flags |= libc::O_DIRECTORY;
                }
                let how = OpenHow {
                    flags: flags as u64,
                    mode: 0,
                    resolve: 0x06, // RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS
                };
                let reopened = cvt(libc::syscall(
                    libc::SYS_openat2,
                    libc::AT_FDCWD,
                    grant.host_path.as_ptr(),
                    &how,
                    std::mem::size_of::<OpenHow>(),
                ))? as RawFd;
                let current = MountIdentity::read(reopened)
                    .map_err(|error| error.raw_os_error().unwrap_or(libc::EIO))?;
                if current != grant.identity {
                    return Err(libc::ESTALE);
                }
                // Directory grants capture the submounts still attached to this
                // tree. File and device grants have no subtree. A missing
                // AT_RECURSIVE is a hard failure, not a non-recursive fallback.
                let mut clone_flags = OPEN_TREE_CLONE | libc::O_CLOEXEC as u32 | AT_EMPTY_PATH;
                if grant.directory {
                    clone_flags |= AT_RECURSIVE;
                }
                detached[index] = cvt(libc::syscall(
                    libc::SYS_open_tree,
                    reopened,
                    c"".as_ptr(),
                    clone_flags,
                ))? as RawFd;
                libc::close(reopened);
            }

            let root = devices::fs_mount(
                c"tmpfs",
                &[(c"mode", Some(c"0755"))],
                MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
            )?;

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
                alias.create_link(root)?;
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
            // Ordinary destinations already exist in the root clone. Build
            // kernel and device views only on the private scaffold.
            let mut view = root;
            for (index, grant) in self.grants.iter().enumerate() {
                // Private propagation was set above, so mounts created on the
                // host after this clone cannot appear in the sandbox. Directory
                // clones already contain the submounts screened at preparation.
                // Attributes only tighten: attr_clr stays 0, so a read-only
                // submount under a writable grant stays read-only.
                let tree = detached[index];
                let attributes = MOUNT_ATTR_NOSUID
                    | if grant.device { 0 } else { MOUNT_ATTR_NODEV }
                    | if grant.writable { 0 } else { MOUNT_ATTR_RDONLY };
                let attr_flags = if grant.directory {
                    AT_EMPTY_PATH | AT_RECURSIVE
                } else {
                    AT_EMPTY_PATH
                };
                if !crate::kernel_compat::legacy_mounts() {
                    set_attributes(tree, attributes, attr_flags)?;
                }
                let parent = if reserved_tree(&grant.path) {
                    root
                } else {
                    view
                };
                let target = devices::open(parent, &grant.relative)?;
                if parent != root {
                    deny::same_object(target, grant.source.as_raw_fd())?;
                }
                cvt(libc::syscall(
                    libc::SYS_move_mount,
                    tree,
                    c"".as_ptr(),
                    target,
                    c"".as_ptr(),
                    MOVE_MOUNT_EMPTY,
                ))?;
                if crate::kernel_compat::legacy_mounts() {
                    set_attributes(tree, attributes, attr_flags)?;
                }
                libc::close(target);
                if grant.path == Path::new("/") {
                    view = tree;
                } else {
                    libc::close(tree);
                }
            }
            let mask_source = self.staging.name.as_c_str();
            let needs_mask_file =
                self.devices.needs_mask_file() || self.deny_mounts.needs_mask_file();
            if needs_mask_file {
                let fd = cvt(libc::openat(
                    root,
                    mask_source.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o000,
                ) as libc::c_long)? as RawFd;
                libc::close(fd);
            }
            self.devices
                .install(root, landlock, self.landlock_abi, mask_source)?;
            if self.private_pid() {
                // Pre-create the mountpoint: the scaffold root is sealed
                // read-only right after this. The mount itself happens in
                // the workload branch (mount_procfs), where the task is a
                // member of the private pid namespace and the kernel
                // accepts a new procfs instance from it.
                self.devices.create_proc_directory(root)?;
                // A new procfs instance cannot be created before the
                // pivot (the unshare caller has no PID in the namespace
                // yet) and the workload's fsmount is only permitted when a
                // procfs mount is already visible in the namespace
                // (mnt_already_visible). Bridge both: bind the host procfs
                // recursively in the old root, move that bind onto the
                // scaffold mountpoint, and let the workload's fresh
                // read-only procfs cover it at the same path. The covered
                // bind pins the host superblock but has no reachable path,
                // and the workload holds no capability to unmount its
                // covering instance.
                // The staging path is per-launcher-process (computed in
                // the parent, allocation-free here): concurrent launchers
                // cannot collide, and sequential children of one launcher
                // reuse it strictly in turn.
                let staging = self.proc_staging.as_c_str();
                libc::mkdir(c"/tmp".as_ptr(), 0o755);
                cvt(libc::mkdir(staging.as_ptr(), 0o000) as libc::c_long).or_else(|error| {
                    if error == libc::EEXIST {
                        // Fail closed: the only tolerable pre-existing entry
                        // is our own directory left over from a crashed run
                        // (same uid, real directory). A hostile local user
                        // who pre-created the name — possibly a symlink, so
                        // the bind would follow it — gets refused instead of
                        // hosting the host-procfs bind.
                        let mut existing: libc::stat = std::mem::zeroed();
                        let inspected = libc::fstatat(
                            libc::AT_FDCWD,
                            staging.as_ptr(),
                            &mut existing,
                            libc::AT_SYMLINK_NOFOLLOW,
                        );
                        if inspected == 0
                            && existing.st_mode & libc::S_IFMT == libc::S_IFDIR
                            && existing.st_uid == libc::getuid()
                        {
                            Ok(0)
                        } else {
                            Err(libc::EEXIST)
                        }
                    } else {
                        Err(error)
                    }
                })?;
                cvt(libc::mount(
                    c"/proc".as_ptr(),
                    staging.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REC,
                    std::ptr::null(),
                ) as libc::c_long)?;
                let moved = cvt(libc::syscall(
                    libc::SYS_move_mount,
                    libc::AT_FDCWD,
                    staging.as_ptr(),
                    root,
                    c"proc".as_ptr(),
                    0,
                ));
                // The staging bind only serves the move; on either outcome
                // the old-root scratch path disappears with the pivot.
                libc::umount2(staging.as_ptr(), libc::MNT_DETACH);
                libc::rmdir(staging.as_ptr());
                moved.map(|_| ())?;
            }
            self.deny_mounts.install(view, root, mask_source)?;
            if needs_mask_file {
                cvt(libc::unlinkat(root, mask_source.as_ptr(), 0) as libc::c_long)?;
            }
            for alias in &self.aliases {
                alias.install(root)?;
            }
            if view != root {
                // No grant means an empty, sealed directory, never a host view.
                for path in RESERVED_DIRS {
                    if libc::mkdirat(root, path.as_ptr(), 0o755) < 0 && errno() != libc::EEXIST {
                        return Err(errno());
                    }
                }
            }
            // Seal only the scaffold mount. Dot/dot pivot needs no temporary
            // directory and cannot collide with a policy grant such as /old.
            // Explicit writable mounts keep the attributes set above.
            // Non-recursive: this must not reapply RDONLY to grants already moved
            // onto the scaffold, including writable directory trees.
            set_attributes(
                root,
                MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
                AT_EMPTY_PATH,
            )?;
            if view != root {
                for path in RESERVED_DIRS {
                    let source = devices::open(root, path)?;
                    let tree = devices::clone_mount(source, AT_RECURSIVE)?;
                    libc::close(source);
                    libc::close(devices::attach(view, path, tree)?);
                }
                libc::close(root);
            }
            cvt(libc::fchdir(view) as libc::c_long)?;
            cvt(libc::syscall(
                libc::SYS_pivot_root,
                c".".as_ptr(),
                c".".as_ptr(),
            ))?;
            // The old root is now stacked above the current directory.
            cvt(libc::umount2(c".".as_ptr(), libc::MNT_DETACH) as libc::c_long)?;
            cvt(libc::chdir(c"/".as_ptr()) as libc::c_long)?;
            libc::close(attached);
            libc::close(view);
            // These O_PATH descriptors bypass the new pathname boundary. Never
            // leave them available to code in either exec or non-exec backends.
            for grant in &self.grants {
                libc::close(grant.source.as_raw_fd());
            }
            for alias in &self.aliases {
                libc::close(alias.source.as_raw_fd());
            }
            self.devices.close_sources();
            libc::close(self.staging.directory.as_raw_fd());
            libc::close(self.staging.parent.as_raw_fd());
            Ok(())
        }
    }
}

unsafe fn set_attributes(fd: RawFd, attributes: u64, flags: u32) -> Result<(), i32> {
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
            flags,
            &attr,
            std::mem::size_of::<MountAttr>(),
        ))
        .map(|_| ())
        .or_else(|error| {
            if error == libc::ENOSYS && crate::kernel_compat::legacy_mounts() {
                crate::kernel_compat::attributes(fd, attributes, flags)
            } else {
                Err(error)
            }
        })
    }
}

unsafe fn write_map(path: &CStr, data: &[u8]) -> Result<(), i32> {
    unsafe { write_map_at(libc::AT_FDCWD, path, data) }
}

unsafe fn write_map_at(directory: RawFd, path: &CStr, data: &[u8]) -> Result<(), i32> {
    unsafe {
        let fd = cvt(libc::openat(
            directory,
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

fn append_runtime_read_only_grants(
    grants: &mut Vec<Grant>,
    filesystem: &PreparedFilesystem,
    mountpoints: &[MountPoint],
    runtime_read_only: &[RuntimeReadOnlyRoot],
    private_pid: bool,
) -> Result<(), LaunchError> {
    for root in runtime_read_only {
        let path = &root.path;
        validate_path(path, false, private_pid)?;
        if ["/dev", "/proc"]
            .iter()
            .any(|reserved| path.starts_with(reserved))
        {
            return Err(invalid(format!(
                "runtime read-only root {} conflicts with a reserved view",
                path.display()
            )));
        }
        if let Some(grant) = grants.iter().find(|grant| {
            grant.path == *path
                || (path.starts_with(&grant.path) && !grant.directory)
                || grant.path.starts_with(path)
        }) {
            return Err(invalid(format!(
                "runtime read-only root {} conflicts with filesystem policy path {}",
                path.display(),
                grant.path.display()
            )));
        }
        for deny in filesystem.denied() {
            for deny_path in [&deny.declared, &deny.resolved] {
                if path.starts_with(deny_path) {
                    let masks_runtime = grants
                        .iter()
                        .any(|grant| grant.directory && deny_path.starts_with(&grant.path));
                    if masks_runtime {
                        return Err(invalid(format!(
                            "runtime read-only root {} is hidden by filesystem deny {}",
                            path.display(),
                            deny_path.display()
                        )));
                    }
                } else if deny_path.starts_with(path) {
                    return Err(invalid(format!(
                        "filesystem deny {} targets runtime read-only root {}",
                        deny_path.display(),
                        path.display()
                    )));
                }
            }
        }

        let source = super::landlock::open_path(path)?;
        let stat = stat_fd(source.as_raw_fd())?;
        let kind = stat.st_mode & libc::S_IFMT;
        let directory = kind == libc::S_IFDIR;
        if !directory && kind != libc::S_IFREG {
            return Err(invalid(format!(
                "runtime read-only source {} is not a file or directory",
                path.display()
            )));
        }
        let identity = MountIdentity::read(source.as_raw_fd())?;
        check_mount_kind(path, identity.kind, false, private_pid)?;
        let nested_mounts = if directory {
            prepare_nested_mounts(path, mountpoints, |nested, _| {
                Err(invalid(format!(
                    "runtime read-only root {} contains an unexpected nested mount {}",
                    path.display(),
                    nested.display()
                )))
            })?
        } else {
            Vec::new()
        };
        grants.push(Grant {
            path: path.clone(),
            host_path: cstring(path.as_os_str().as_bytes())?,
            relative: relative(path)?,
            source,
            writable: false,
            directory,
            device: false,
            runtime: true,
            identity,
            nested_mounts,
        });
    }
    Ok(())
}

const RESERVED_DIRS: [&CStr; 3] = [c"dev", c"proc", c"sys"];

fn reserved_tree(path: &Path) -> bool {
    path.strip_prefix("/").is_ok_and(|relative| {
        RESERVED_DIRS
            .iter()
            .any(|dir| relative.starts_with(OsStr::from_bytes(dir.to_bytes())))
    })
}

fn validate_path(path: &Path, writable: bool, private_pid: bool) -> Result<(), LaunchError> {
    if !path.is_absolute()
        || path == Path::new("/")
        || (writable && reserved_tree(path))
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(invalid(format!(
            "unsafe namespace grant path {}",
            path.display()
        )));
    }
    if private_pid && path.starts_with("/proc") {
        return Err(invalid(format!(
            "filesystem grant {} conflicts with private process_view",
            path.display()
        )));
    }
    Ok(())
}

fn check_mount_kind(
    path: &Path,
    kind: u64,
    writable: bool,
    private_pid: bool,
) -> Result<(), LaunchError> {
    if private_pid && kind == libc::PROC_SUPER_MAGIC as u64 {
        return Err(invalid(format!(
            "outer procfs at {} conflicts with private process_view",
            path.display()
        )));
    }
    if writable
        || matches!(
            pseudo_filesystem(kind),
            Some(
                "nsfs"
                    | "mqueue"
                    | "sockfs"
                    | "pipefs"
                    | "anon_inode"
                    | "devpts"
                    | "debugfs"
                    | "tracefs"
            )
        )
    {
        reject_pseudo(path, kind)?;
    }
    Ok(())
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

#[allow(clippy::unnecessary_cast)] // libc f_type differs between glibc and musl.
fn filesystem_type(fd: RawFd) -> io::Result<u64> {
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fd is live and info is writable storage.
    if unsafe { libc::fstatfs(fd, info.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Kernel magics above 0x7fffffff are sign-extended into the signed f_type.
    Ok(unsafe { info.assume_init() }.f_type as u64)
}

fn pseudo_filesystem(kind: u64) -> Option<&'static str> {
    match kind & 0xffff_ffff {
        0x9fa0 => Some("procfs"),
        0x6265_6572 => Some("sysfs"),
        0x0027_e0eb => Some("cgroup"),
        0x6367_7270 => Some("cgroup2"),
        0x6462_6720 => Some("debugfs"),
        0x7472_6163 => Some("tracefs"),
        0x7363_6673 => Some("securityfs"),
        0xf97c_ff8c => Some("selinuxfs"),
        0xde5e_81e4 => Some("efivarfs"),
        0xcafe_4a11 => Some("bpf"),
        0x1cd1 => Some("devpts"),
        0x6e73_6673 => Some("nsfs"),
        0x534f_434b => Some("sockfs"),
        0x5049_5045 => Some("pipefs"),
        0x0904_1934 => Some("anon_inode"),
        0x1980_0202 => Some("mqueue"),
        _ => None,
    }
}

fn reject_pseudo(path: &Path, kind: u64) -> Result<(), LaunchError> {
    let Some(name) = pseudo_filesystem(kind) else {
        return Ok(());
    };
    let magic = kind & 0xffff_ffff;
    Err(invalid(format!(
        "namespace grant contains unsupported pseudo-filesystem at {}: {name} (f_type=0x{magic:x})",
        path.display()
    )))
}

fn screening_failed(path: &Path, error: io::Error) -> LaunchError {
    invalid(format!(
        "namespace grant mount screening failed at {}: {error}",
        path.display()
    ))
}

fn prepare_nested_mounts(
    grant: &Path,
    mounts: &[MountPoint],
    check: impl Fn(&Path, u64) -> Result<(), LaunchError>,
) -> Result<Vec<(CString, MountIdentity)>, LaunchError> {
    let mut nested = Vec::new();
    for mount in mounts
        .iter()
        .filter(|mount| mount.path != grant && mount.path.starts_with(grant))
    {
        // Only the separately prepared views survive the pivot. Do not
        // require search permission on e.g. tracefs under the host /sys.
        if grant == Path::new("/") && reserved_tree(&mount.path) {
            continue;
        }
        if grant == Path::new("/") && mount.unbindable {
            return Err(invalid(format!(
                "cannot clone unbindable mount {}",
                mount.path.display()
            )));
        }
        let name = cstring(mount.path.as_os_str().as_bytes())?;
        let Some(fd) =
            crate::kernel_compat::open_visible_mount(libc::AT_FDCWD, &name, mount.id, mount.parent)
                .map_err(|error| {
                    screening_failed(&mount.path, io::Error::from_raw_os_error(error))
                })?
        else {
            continue;
        };
        let identity = MountIdentity::read(fd.as_raw_fd())
            .map_err(|error| screening_failed(&mount.path, error))?;
        check(&mount.path, identity.kind)?;
        nested.push((name, identity));
    }
    nested.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(nested)
}

/// Read only the fifth field of each mountinfo line. Long overlay filesystem
/// options after that field need no buffer or allocation in the fork child.
unsafe fn scan_mountpoints(
    fd: RawFd,
    mut visit: impl FnMut(&CStr) -> Result<(), i32>,
) -> Result<(), i32> {
    unsafe { crate::kernel_compat::scan_mounts(fd, |_, _, path| visit(path)) }
}

struct MountPoint {
    path: PathBuf,
    id: u64,
    parent: u64,
    unbindable: bool,
}

fn mountpoints() -> Result<Vec<MountPoint>, LaunchError> {
    fs::read_to_string("/proc/self/mountinfo")?
        .lines()
        .map(|line| {
            let mut fields = line.split_whitespace();
            let mut number = || {
                fields
                    .next()
                    .and_then(|field| field.parse().ok())
                    .ok_or_else(|| invalid("invalid mount identity"))
            };
            let id = number()?;
            let parent = number()?;
            let path = fields
                .nth(2)
                .ok_or_else(|| invalid("malformed namespace mountinfo"))?;
            Ok(MountPoint {
                path: decode_mount_path(path)?,
                unbindable: fields
                    .skip(1)
                    .take_while(|f| *f != "-")
                    .any(|f| f == "unbindable"),
                id,
                parent,
            })
        })
        .collect()
}

fn decode_mount_path(encoded: &str) -> Result<PathBuf, LaunchError> {
    let encoded = encoded.as_bytes();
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
    Ok(PathBuf::from(OsString::from_vec(decoded)))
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
    let plan = NamespacePlan::from_grants(
        vec![Grant {
            path: PathBuf::from("/dev/null"),
            host_path: CString::new("/dev/null").unwrap(),
            relative: CString::new("dev/null").unwrap(),
            identity: MountIdentity::read(source.as_raw_fd())?,
            source,
            writable: false,
            directory: false,
            device: true,
            runtime: false,
            nested_mounts: Vec::new(),
        }],
        Vec::new(),
        false,
    )
    .map_err(io::Error::other)?;
    probe_attempt(|| unsafe { plan.install().and_then(|()| plan.install_capabilities()) })
}

/// Observe each optional process/resource view independently, so an outer
/// filter that denies one flag does not hide the status of the others.
pub(crate) fn probe_view(flag: libc::c_int) -> io::Result<Result<(), i32>> {
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let uid_map = format!("{uid} {uid} 1\n");
    let gid_map = format!("{gid} {gid} 1\n");
    probe_attempt(|| unsafe {
        cvt(libc::syscall(libc::SYS_unshare, libc::CLONE_NEWUSER))?;
        write_map(c"/proc/self/setgroups", b"deny\n")?;
        write_map(c"/proc/self/uid_map", uid_map.as_bytes())?;
        write_map(c"/proc/self/gid_map", gid_map.as_bytes())?;
        if flag == libc::CLONE_NEWUSER {
            return crate::identity::verify_identity(uid, gid);
        }
        cvt(libc::syscall(libc::SYS_unshare, flag))?;
        if flag == libc::CLONE_NEWPID {
            // unshare alone only changes the next child's namespace.
            super::pid_namespace::probe_first_process()?;
        }
        Ok(())
    })
}

fn probe_attempt(install: impl FnOnce() -> Result<(), i32>) -> io::Result<Result<(), i32>> {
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
            let result = install().err().unwrap_or(0);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        filesystem,
        policy::{CompileContext, PolicyCompiler},
    };

    #[test]
    fn root_screening_rejects_uninspectable_and_unbindable_mounts() {
        // A regular file in the parent position reliably fails lookup, even as root.
        let mut mount = MountPoint {
            path: std::env::current_exe().unwrap().join("child"),
            id: 1,
            parent: 0,
            unbindable: false,
        };
        let reject = |mount: &MountPoint| {
            prepare_nested_mounts(Path::new("/"), std::slice::from_ref(mount), |_, _| Ok(()))
                .unwrap_err()
                .to_string()
        };
        let error = reject(&mount);
        assert!(error.contains("mount screening failed at"), "{error}");
        assert!(error.contains(mount.path.to_str().unwrap()));
        mount.unbindable = true;
        assert!(reject(&mount).contains("cannot clone unbindable mount"));
    }

    #[test]
    fn mountinfo_decodes_octal_escapes_and_rejects_bad_ones() {
        assert_eq!(
            decode_mount_path("/usr/lib").unwrap(),
            PathBuf::from("/usr/lib")
        );
        assert_eq!(
            decode_mount_path("/tmp/a\\040b").unwrap(),
            PathBuf::from("/tmp/a b")
        );
        assert!(decode_mount_path("/tmp/\\04").is_err());
        assert!(decode_mount_path("/tmp/\\048").is_err());
        assert!(decode_mount_path("/tmp/\\000").is_err());
    }

    #[test]
    fn pseudo_filesystem_names_cover_sign_extended_magics() {
        assert_eq!(pseudo_filesystem(0x9fa0), Some("procfs"));
        assert_eq!(pseudo_filesystem(0xffff_ffff_f97c_ff8c), Some("selinuxfs"));
        assert_eq!(pseudo_filesystem(0xf97c_ff8c), Some("selinuxfs"));
        assert_eq!(pseudo_filesystem(0xde5e_81e4), Some("efivarfs"));
        assert_eq!(pseudo_filesystem(0xcafe_4a11), Some("bpf"));
        assert_eq!(pseudo_filesystem(0x1cd1), Some("devpts"));
        assert_eq!(pseudo_filesystem(0xef53), None);
    }

    #[test]
    fn proc_and_devpts_fail_pseudo_screening() {
        let proc = check_mount_kind(Path::new("/proc"), 0x9fa0, true, false)
            .unwrap_err()
            .to_string();
        assert!(proc.contains("/proc"), "{proc}");
        assert!(proc.contains("procfs"), "{proc}");
        assert!(proc.contains("f_type=0x9fa0"), "{proc}");
        if Path::new("/dev/pts").is_dir() {
            let pts = check_mount_kind(Path::new("/dev/pts"), 0x1cd1, false, false)
                .unwrap_err()
                .to_string();
            assert!(pts.contains("/dev/pts"), "{pts}");
            assert!(pts.contains("devpts"), "{pts}");
            assert!(pts.contains("f_type=0x1cd1"), "{pts}");
        }
    }

    #[test]
    fn readonly_mount_kinds_keep_debug_and_tracing_out() {
        for (kind, name) in [(0x6462_6720, "debugfs"), (0x7472_6163, "tracefs")] {
            let error = check_mount_kind(Path::new("/test-mount"), kind, false, false)
                .unwrap_err()
                .to_string();
            assert!(error.contains(name), "{error}");
        }
        for kind in [
            0xef53,
            0x9fa0,
            0x6265_6572,
            0x0027_e0eb,
            0x6367_7270,
            0x7363_6673,
            0xf97c_ff8c,
            0xde5e_81e4,
            0xcafe_4a11,
        ] {
            assert!(check_mount_kind(Path::new("/test-mount"), kind, false, false).is_ok());
        }
    }

    #[test]
    fn usr_data_submounts_prepare_instead_of_a_nested_mount_refusal() {
        let mounts = mountpoints().unwrap();
        let nested = prepare_nested_mounts(Path::new("/usr"), &mounts, |_, _| Ok(())).unwrap();
        if nested.is_empty() {
            eprintln!("SKIP reason=/usr has no nested mounts on this host");
            return;
        }
        if nested
            .iter()
            .any(|(_, mount)| pseudo_filesystem(mount.kind).is_some())
        {
            eprintln!("SKIP reason=/usr contains a pseudo-filesystem submount");
            return;
        }
        let root = std::env::temp_dir().join(format!(
            "hypershell-ns-usr-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("workspace")).unwrap();
        fs::create_dir_all(root.join("scratch")).unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        let context = CompileContext {
            workspace: root.join("workspace"),
            job_scratch: root.join("scratch"),
            agent_root: root.join("home"),
            uid: unsafe { libc::getuid() },
        };
        let source = super::super::plan::test_policy_source(
            &["/usr"],
            &[context.workspace.to_str().unwrap()],
            context.workspace.to_str().unwrap(),
        );
        let snapshot = PolicyCompiler::new(None)
            .compile_source("usr-submounts", &source, &context, None)
            .unwrap();
        let filesystem = filesystem::prepare(&snapshot).unwrap();
        let plan = NamespacePlan::prepare(&filesystem).unwrap_or_else(|error| {
            panic!("data submounts under /usr must prepare: {error}");
        });
        let counts = plan.directory_grant_counts();
        let (_, count) = counts
            .iter()
            .find(|(path, _)| path == "/usr")
            .expect("missing /usr directory grant");
        assert_eq!(*count, nested.len(), "counts={counts:?}");
        drop(plan);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn shipped_python_code_profile_prepares_usr_subtree() {
        let mounts = mountpoints().unwrap();
        let nested = prepare_nested_mounts(Path::new("/usr"), &mounts, |_, _| Ok(())).unwrap();
        if nested.is_empty() {
            eprintln!("SKIP reason=/usr has no nested mounts on this host");
            return;
        }
        let root = std::env::temp_dir().join(format!(
            "hypershell-ns-profile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("workspace")).unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        let source = include_str!("../../../../profiles/python-code.toml");
        let mut compiler = PolicyCompiler::new(None);
        compiler.register_builtin("python-code", source).unwrap();
        let snapshot = compiler
            .compile(
                "python-code",
                &CompileContext {
                    workspace: root.join("workspace"),
                    job_scratch: root.clone(),
                    agent_root: root.join("home"),
                    uid: unsafe { libc::geteuid() },
                },
                None,
            )
            .unwrap();
        let filesystem = filesystem::prepare(&snapshot).unwrap();
        let task = snapshot.task_policy().unwrap();
        let flags = NamespacePlan::task_flags(task, true);
        let plan =
            NamespacePlan::prepare_task(&filesystem, flags, task.hostname.clone(), false, &[])
                .unwrap_or_else(|error| {
                    panic!("shipped python-code must prepare despite /usr submounts: {error}");
                });
        let counts = plan.directory_grant_counts();
        let (_, count) = counts
            .iter()
            .find(|(path, _)| path == "/usr")
            .expect("shipped profile did not keep the /usr directory grant");
        assert_eq!(*count, nested.len(), "counts={counts:?}");
        drop(plan);
        drop(filesystem);
        let _ = fs::remove_dir_all(&root);
    }
}
