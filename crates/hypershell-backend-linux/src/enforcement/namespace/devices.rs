//! Device views are planned separately from ordinary file grants.

use super::{
    alias, cvt, errno, filesystem_type, invalid, relative, scan_mountpoints, set_attributes,
    stat_fd, LaunchError, OpenHow, AT_EMPTY_PATH, AT_RECURSIVE, MOUNT_ATTR_NODEV,
    MOUNT_ATTR_NOSUID, MOUNT_ATTR_RDONLY, MOVE_MOUNT_EMPTY, OPEN_TREE_CLONE,
};
use crate::enforcement::landlock::{add_device_path, DeviceAccess};
use hypershell_core::policy::v1::DevicesDefault;
use std::{
    ffi::{CStr, CString, OsStr},
    fs, io,
    os::{
        fd::{AsRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
};

#[path = "devices_host.rs"]
mod host;

const SHM_LIMIT_BYTES: u64 = 64 * 1024 * 1024;
const FD_LINKS: &[(&str, &str)] = &[
    ("/dev/fd", "/proc/self/fd"),
    ("/dev/stdin", "/proc/self/fd/0"),
    ("/dev/stdout", "/proc/self/fd/1"),
    ("/dev/stderr", "/proc/self/fd/2"),
];

const STANDARD: &[(&str, u32, u32)] = &[
    ("/dev/null", 1, 3),
    ("/dev/zero", 1, 5),
    ("/dev/full", 1, 7),
    ("/dev/random", 1, 8),
    ("/dev/urandom", 1, 9),
    ("/dev/tty", 5, 0),
];
const MOUNT_ATTR_NOEXEC: u64 = 8;
const MAX_DEVICE_MOUNTPOINTS: usize = 4096;
const PRIVATE_DEVICE_TREE: u64 = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NOEXEC | MOUNT_ATTR_NODEV;
const DEVICE_ATTRIBUTES: u64 = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NOEXEC;

#[derive(Debug)]
pub(super) struct Entry {
    path: CString,
    directory: bool,
}

impl Entry {
    fn new(path: &Path, directory: bool) -> Result<Self, LaunchError> {
        Ok(Self {
            path: relative(path)?,
            directory,
        })
    }

    unsafe fn create(&self, root: RawFd) -> Result<(), i32> {
        unsafe {
            if self.directory {
                create_directory(root, &self.path)
            } else {
                create_file(root, &self.path)
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct Link {
    path: CString,
    target: CString,
}

impl Link {
    fn new(path: &Path, target: &OsStr) -> Result<Self, LaunchError> {
        Ok(Self {
            path: relative(path)?,
            target: CString::new(target.as_bytes())
                .map_err(|_| invalid("device symlink contains an interior NUL"))?,
        })
    }
}

#[derive(Debug)]
pub(super) struct Source {
    path: CString,
    target: CString,
    fd: OwnedFd,
    recursive: bool,
    attributes: u64,
}

impl Source {
    fn pin(
        host: &Path,
        target: &Path,
        recursive: bool,
        attributes: u64,
    ) -> Result<Self, LaunchError> {
        let fd = alias::open_declared(host)?;
        Self::from_fd(host, target, fd, recursive, attributes)
    }

    fn from_fd(
        host: &Path,
        target: &Path,
        fd: OwnedFd,
        recursive: bool,
        attributes: u64,
    ) -> Result<Self, LaunchError> {
        Ok(Self {
            path: CString::new(host.as_os_str().as_bytes())
                .map_err(|_| invalid("device source contains an interior NUL"))?,
            target: relative(target)?,
            fd,
            recursive,
            attributes,
        })
    }

    unsafe fn verify_target(&self, root: RawFd) -> Result<(), i32> {
        unsafe {
            let target = open(root, &self.target)?;
            let result = same_object(self.fd.as_raw_fd(), target);
            libc::close(target);
            result
        }
    }

    unsafe fn reopen(&self) -> Result<RawFd, i32> {
        unsafe {
            // Cloning an fd from the old mount namespace can fail with EINVAL.
            // Compare the new namespace's name against the originally pinned inode.
            let opened = open(libc::AT_FDCWD, &self.path)?;
            if let Err(error) = same_object(self.fd.as_raw_fd(), opened) {
                libc::close(opened);
                return Err(error);
            }
            Ok(opened)
        }
    }

    unsafe fn install(&self, root: RawFd) -> Result<(), i32> {
        unsafe {
            let opened = self.reopen()?;
            let tree = clone_mount(opened, if self.recursive { AT_RECURSIVE } else { 0 })?;
            libc::close(opened);
            if crate::kernel_compat::legacy_mounts() {
                let installed = attach(root, &self.target, tree)?;
                if self.recursive {
                    set_attributes(
                        installed,
                        self.attributes & !(MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC),
                        AT_EMPTY_PATH | AT_RECURSIVE,
                    )?;
                }
                set_attributes(installed, self.attributes, AT_EMPTY_PATH)?;
                libc::close(installed);
                return Ok(());
            }
            if self.recursive {
                // Inherited IPC submounts keep their original read/write attributes.
                set_attributes(
                    tree,
                    self.attributes & !(MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC),
                    AT_EMPTY_PATH | AT_RECURSIVE,
                )?;
            }
            set_attributes(tree, self.attributes, AT_EMPTY_PATH)?;
            libc::close(attach(root, &self.target, tree)?);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct DevicePlan {
    mode: DevicesDefault,
    devices: Vec<Source>,
    directories: Vec<Entry>,
    links: Vec<Link>,
    console: Option<Source>,
    host: Option<host::HostPlan>,
    private_shm: bool,
    shm_limit: Option<CString>,
}

impl Default for DevicePlan {
    fn default() -> Self {
        Self {
            mode: DevicesDefault::Deny,
            devices: Vec::new(),
            directories: Vec::new(),
            links: Vec::new(),
            console: None,
            host: None,
            private_shm: false,
            shm_limit: None,
        }
    }
}

pub(super) fn requests_private_shm(mode: DevicesDefault, explicit: &[PathBuf]) -> bool {
    mode == DevicesDefault::Deny && explicit.iter().any(|path| path == Path::new("/dev/shm"))
}

impl DevicePlan {
    pub(super) fn prepare(
        mode: DevicesDefault,
        explicit: &[PathBuf],
        private_ipc: bool,
        private_tmp: bool,
        terminal: Option<RawFd>,
        memory_max: Option<u64>,
    ) -> Result<Self, LaunchError> {
        let mut plan = Self {
            mode,
            ..Self::default()
        };
        if mode == DevicesDefault::All && !explicit.is_empty() {
            return Err(invalid(
                "filesystem.devices_allow must be empty in all mode",
            ));
        }
        if mode == DevicesDefault::Deny && explicit.is_empty() {
            return Ok(plan);
        }
        let mut shm_limit = memory_max;
        if mode == DevicesDefault::All {
            plan.private_shm = private_ipc || private_tmp;
            let host = host::prepare(plan.private_shm, private_ipc, terminal.is_some())?;
            plan.host = Some(host);
        } else if mode == DevicesDefault::Allow && memory_max.is_some() {
            // The standard device tree otherwise shares an unsized tmpfs
            // with /dev/shm. Keep external mode's existing mount layout.
            plan.private_shm = true;
        } else if requests_private_shm(mode, explicit) {
            plan.private_shm = true;
            // A zero tmpfs size disables the limit. Required budgets are page-aligned.
            let limit = memory_max.unwrap_or(SHM_LIMIT_BYTES).min(SHM_LIMIT_BYTES);
            if limit == 0 {
                return Err(invalid("private /dev/shm requires a positive memory limit"));
            }
            shm_limit = Some(limit);
        }
        if plan.private_shm {
            plan.shm_limit =
                shm_limit.map(|limit| CString::new(limit.to_string()).expect("decimal has no NUL"));
        }
        if mode == DevicesDefault::Allow {
            for &(name, major, minor) in STANDARD {
                let path = Path::new(name);
                let source = Source::pin(path, path, false, DEVICE_ATTRIBUTES)?;
                let stat = stat_fd(source.fd.as_raw_fd())?;
                if !super::is_device(&stat, major, minor) {
                    return Err(invalid(format!(
                        "standard device {name} has the wrong identity"
                    )));
                }
                plan.devices.push(source);
            }
            for &(name, target) in FD_LINKS {
                plan.links
                    .push(Link::new(Path::new(name), OsStr::new(target))?);
            }
            plan.links.push(Link::new(
                Path::new("/dev/core"),
                OsStr::new("/proc/kcore"),
            )?);
        }
        let mut directories = std::collections::BTreeSet::new();
        for path in explicit {
            if !path.starts_with("/dev")
                || path == Path::new("/dev")
                || path.starts_with("/dev/pts")
                || path.starts_with("/dev/ptmx")
            {
                return Err(invalid(format!(
                    "invalid explicit device path {}",
                    path.display()
                )));
            }
            if mode == DevicesDefault::Allow
                && STANDARD.iter().any(|entry| path == Path::new(entry.0))
            {
                continue;
            }
            if mode == DevicesDefault::Deny && plan.prepare_private_entry(path, explicit)? {
                continue;
            }
            let source = Source::pin(path, path, false, DEVICE_ATTRIBUTES)?;
            let stat = stat_fd(source.fd.as_raw_fd())?;
            if !matches!(stat.st_mode & libc::S_IFMT, libc::S_IFCHR | libc::S_IFBLK) {
                return Err(invalid(format!(
                    "{} is not a character or block device",
                    path.display()
                )));
            }
            if filesystem_type(source.fd.as_raw_fd())? & 0xffff_ffff == 0x1cd1 {
                return Err(invalid(format!(
                    "{} belongs to host devpts",
                    path.display()
                )));
            }
            directories.extend(
                path.ancestors()
                    .skip(1)
                    .take_while(|path| *path != Path::new("/dev"))
                    .map(Path::to_owned),
            );
            plan.devices.push(source);
        }
        for path in directories {
            plan.directories.push(Entry::new(&path, true)?);
        }
        if mode != DevicesDefault::Deny {
            if let Some(terminal) = terminal {
                let path = fs::read_link(format!("/proc/self/fd/{terminal}"))?;
                let source =
                    Source::pin(&path, Path::new("/dev/console"), false, DEVICE_ATTRIBUTES)?;
                unsafe { same_object(terminal, source.fd.as_raw_fd()) }
                    .map_err(io::Error::from_raw_os_error)?;
                plan.console = Some(source);
            }
        }
        Ok(plan)
    }

    // Private entries use sandbox targets only, never the host's device or symlink.
    fn prepare_private_entry(
        &mut self,
        path: &Path,
        explicit: &[PathBuf],
    ) -> Result<bool, LaunchError> {
        if let Some(&(_, target)) = FD_LINKS.iter().find(|(name, _)| path == Path::new(name)) {
            self.links.push(Link::new(path, OsStr::new(target))?);
        } else if path != Path::new("/dev/shm") {
            return Ok(false);
        }
        if explicit
            .iter()
            .any(|child| child != path && child.starts_with(path))
        {
            return Err(invalid(format!(
                "{} cannot contain device grants",
                path.display()
            )));
        }
        Ok(true)
    }

    fn needs_pts(&self) -> bool {
        self.mode != DevicesDefault::Deny
    }

    pub(super) fn requires_procfs(&self) -> bool {
        self.mode == DevicesDefault::Deny && !self.links.is_empty()
    }

    /// Pre-create the procfs mountpoint in the scaffold. The mount itself
    /// happens later, from the workload branch: see namespace.mount_procfs.
    pub(super) fn create_proc_directory(&self, root: RawFd) -> Result<(), i32> {
        unsafe { create_directory(root, c"proc") }
    }

    pub(super) fn report(&self) -> serde_json::Value {
        fn display(paths: &[PathBuf]) -> Vec<std::borrow::Cow<'_, str>> {
            paths.iter().map(|path| path.to_string_lossy()).collect()
        }
        let host = self.host.as_ref();
        let mut report = serde_json::json!({
            "mode": self.mode,
            "devices": self.devices.iter().map(|source| format!("/{}", source.target.to_string_lossy())).collect::<Vec<_>>(),
            "private_devpts": self.needs_pts(),
            "private_shm": self.private_shm || self.mode == DevicesDefault::Allow,
            "console": self.console.is_some(),
            "host_layout": host.map(|plan| if plan.live { "recursive_bind" } else { "read_only_projection" }),
            "passthrough": host.map(|plan| display(&plan.passthrough)),
            "masked": host.map(|plan| display(&plan.masked)),
            "absent": host.map(|plan| display(&plan.absent)),
            "warnings": host.map(|plan| plan.warnings.as_slice()).unwrap_or_default(),
        });
        if self.requires_procfs() {
            report["fd_links"] = serde_json::json!(self
                .links
                .iter()
                .map(|link| format!("/{}", link.path.to_string_lossy()))
                .collect::<Vec<_>>());
        }
        if self.mode == DevicesDefault::Deny {
            if let Some(limit) = &self.shm_limit {
                report["shm_mount_option"] = format!("size={}", limit.to_string_lossy()).into();
            }
        }
        report
    }

    pub(super) unsafe fn install(
        &self,
        root: RawFd,
        landlock: Option<RawFd>,
        abi: u32,
        mask_source: &CStr,
    ) -> Result<(), i32> {
        if self.mode == DevicesDefault::Deny
            && self.devices.is_empty()
            && self.links.is_empty()
            && !self.private_shm
        {
            return Ok(());
        }
        unsafe {
            create_directory(root, c"dev")?;
            let live = self.host.as_ref().is_some_and(|plan| plan.live);
            if !live {
                libc::close(attach(root, c"dev", tmpfs(c"0755", None)?)?);
                for entry in &self.directories {
                    entry.create(root)?;
                }
                if let Some(plan) = &self.host {
                    for entry in &plan.entries {
                        entry.create(root)?;
                    }
                }
                if self.needs_pts() {
                    create_directory(root, c"dev/pts")?;
                    cvt(
                        libc::symlinkat(c"pts/ptmx".as_ptr(), root, c"dev/ptmx".as_ptr())
                            as libc::c_long,
                    )?;
                }
                if self.mode == DevicesDefault::Allow || self.private_shm {
                    create_directory(root, c"dev/shm")?;
                }
                if self.console.is_some() {
                    create_file(root, c"dev/console")?;
                }
            }
            if let Some(plan) = &self.host {
                verify_mountpoints(&plan.mountpoints)?;
                for source in &plan.expected {
                    libc::close(source.reopen()?);
                }
                for source in &plan.sources {
                    source.install(root)?;
                }
                if live {
                    // Recursive clones must actually contain the IPC mounts selected
                    // by the plan, even on hosts that mark child mounts unbindable.
                    for inherited in plan.expected.iter().take(plan.passthrough.len()) {
                        inherited.verify_target(root)?;
                    }
                }
                for mask in &plan.masks {
                    let tree = if mask.directory {
                        tmpfs(c"0000", None)?
                    } else {
                        let empty = open(root, mask_source)?;
                        let tree = clone_mount(empty, 0)?;
                        libc::close(empty);
                        tree
                    };
                    if crate::kernel_compat::legacy_mounts() {
                        let installed = attach(root, &mask.path, tree)?;
                        set_attributes(
                            installed,
                            PRIVATE_DEVICE_TREE | MOUNT_ATTR_RDONLY,
                            AT_EMPTY_PATH,
                        )?;
                        libc::close(installed);
                    } else {
                        set_attributes(
                            tree,
                            PRIVATE_DEVICE_TREE | MOUNT_ATTR_RDONLY,
                            AT_EMPTY_PATH,
                        )?;
                        libc::close(attach(root, &mask.path, tree)?);
                    }
                }
            }
            for link in self
                .links
                .iter()
                .chain(self.host.iter().flat_map(|plan| &plan.links))
            {
                cvt(
                    libc::symlinkat(link.target.as_ptr(), root, link.path.as_ptr()) as libc::c_long,
                )?;
            }
            for source in &self.devices {
                create_file(root, &source.target)?;
                source.install(root)?;
                add_rule(root, &source.target, landlock, abi, DeviceAccess::Device)?;
            }
            if self.needs_pts() {
                let pts = fs_mount(
                    c"devpts",
                    &[
                        (c"newinstance", None),
                        (c"ptmxmode", Some(c"0666")),
                        (c"mode", Some(c"0620")),
                    ],
                    DEVICE_ATTRIBUTES,
                )?;
                libc::close(attach(root, c"dev/pts", pts)?);
                if self.host.as_ref().is_some_and(|plan| plan.bind_ptmx) {
                    let ptmx = open(root, c"dev/pts/ptmx")?;
                    let tree = clone_mount(ptmx, 0)?;
                    libc::close(ptmx);
                    libc::close(attach(root, c"dev/ptmx", tree)?);
                    add_rule(root, c"dev/ptmx", landlock, abi, DeviceAccess::Device)?;
                }
                // Verify the allocator entry and the private instance agree.
                let private_ptmx = open(root, c"dev/pts/ptmx")?;
                let device_ptmx = open_flags(root, c"dev/ptmx", 0x12)?; // IN_ROOT | NO_MAGICLINKS
                same_object(private_ptmx, device_ptmx)?;
                libc::close(private_ptmx);
                libc::close(device_ptmx);
                add_rule(root, c"dev/pts", landlock, abi, DeviceAccess::Tree)?;
            }
            if self.private_shm {
                libc::close(attach(
                    root,
                    c"dev/shm",
                    tmpfs(c"1777", self.shm_limit.as_deref())?,
                )?);
            }
            if self.mode == DevicesDefault::Allow || self.private_shm {
                add_rule(root, c"dev/shm", landlock, abi, DeviceAccess::Tree)?;
            }
            if let Some(console) = &self.console {
                console.install(root)?;
                add_rule(root, c"dev/console", landlock, abi, DeviceAccess::Device)?;
            }
            let access = if self.mode == DevicesDefault::All {
                DeviceAccess::Tree
            } else {
                DeviceAccess::DirectoryList
            };
            if !live && self.mode != DevicesDefault::Allow {
                let device_root = open(root, c"dev")?;
                set_attributes(
                    device_root,
                    PRIVATE_DEVICE_TREE | MOUNT_ATTR_RDONLY,
                    AT_EMPTY_PATH,
                )?;
                libc::close(device_root);
            }
            add_rule(root, c"dev", landlock, abi, access)?;
        }
        Ok(())
    }

    pub(super) fn needs_mask_file(&self) -> bool {
        self.host
            .as_ref()
            .is_some_and(|plan| plan.masks.iter().any(|mask| !mask.directory))
    }

    pub(super) unsafe fn close_sources(&self) {
        for source in self.devices.iter().chain(self.console.iter()).chain(
            self.host
                .iter()
                .flat_map(|plan| plan.sources.iter().chain(&plan.expected)),
        ) {
            unsafe { libc::close(source.fd.as_raw_fd()) };
        }
    }
}

unsafe fn create_directory(root: RawFd, path: &CStr) -> Result<(), i32> {
    unsafe { cvt(libc::mkdirat(root, path.as_ptr(), 0o755) as libc::c_long).map(|_| ()) }
}

unsafe fn create_file(root: RawFd, path: &CStr) -> Result<(), i32> {
    unsafe {
        let fd = cvt(libc::openat(
            root,
            path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o444,
        ) as libc::c_long)?;
        libc::close(fd as RawFd);
    }
    Ok(())
}

unsafe fn verify_mountpoints(expected: &[CString]) -> Result<(), i32> {
    unsafe {
        let fd = cvt(libc::open(
            c"/proc/self/mountinfo".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        ) as libc::c_long)? as RawFd;
        let mut counts = [0_u16; MAX_DEVICE_MOUNTPOINTS];
        let result = scan_mountpoints(fd, |path| {
            if path.to_bytes().starts_with(b"/dev/") {
                let first = expected.partition_point(|known| known.as_bytes() < path.to_bytes());
                if expected
                    .get(first)
                    .is_none_or(|known| known.as_c_str() != path)
                {
                    return Err(libc::ESTALE);
                }
                counts[first] = counts[first].checked_add(1).ok_or(libc::ESTALE)?;
            }
            Ok(())
        });
        libc::close(fd);
        result?;
        let mut first = 0;
        for group in expected.chunk_by(|left, right| left == right) {
            if usize::from(counts[first]) != group.len() {
                return Err(libc::ESTALE);
            }
            first += group.len();
        }
        Ok(())
    }
}

unsafe fn add_rule(
    root: RawFd,
    path: &CStr,
    ruleset: Option<RawFd>,
    abi: u32,
    access: DeviceAccess,
) -> Result<(), i32> {
    if let Some(ruleset) = ruleset {
        unsafe {
            let fd = open(root, path)?;
            let result = add_device_path(ruleset, fd, access, abi);
            libc::close(fd);
            result?;
        }
    }
    Ok(())
}

unsafe fn same_object(first: RawFd, second: RawFd) -> Result<(), i32> {
    unsafe {
        let mut a = std::mem::MaybeUninit::<libc::stat>::uninit();
        let mut b = std::mem::MaybeUninit::<libc::stat>::uninit();
        if libc::fstat(first, a.as_mut_ptr()) < 0 || libc::fstat(second, b.as_mut_ptr()) < 0 {
            return Err(errno());
        }
        let (a, b) = (a.assume_init(), b.assume_init());
        if (a.st_dev, a.st_ino, a.st_mode & libc::S_IFMT)
            != (b.st_dev, b.st_ino, b.st_mode & libc::S_IFMT)
        {
            return Err(libc::EXDEV);
        }
        Ok(())
    }
}

pub(super) unsafe fn open(parent: RawFd, path: &CStr) -> Result<RawFd, i32> {
    let resolve = if path.to_bytes().starts_with(b"/") {
        0x06
    } else {
        0x0e
    };
    unsafe { open_flags(parent, path, resolve) }
}

unsafe fn open_flags(parent: RawFd, path: &CStr, resolve: u64) -> Result<RawFd, i32> {
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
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

pub(super) unsafe fn clone_mount(source: RawFd, flags: u32) -> Result<RawFd, i32> {
    unsafe {
        cvt(libc::syscall(
            libc::SYS_open_tree,
            source,
            c"".as_ptr(),
            OPEN_TREE_CLONE | libc::O_CLOEXEC as u32 | AT_EMPTY_PATH | flags,
        ))
        .map(|fd| fd as RawFd)
    }
}

pub(super) unsafe fn attach(root: RawFd, path: &CStr, mount: RawFd) -> Result<RawFd, i32> {
    unsafe {
        let target = open(root, path)?;
        cvt(libc::syscall(
            libc::SYS_move_mount,
            mount,
            c"".as_ptr(),
            target,
            c"".as_ptr(),
            MOVE_MOUNT_EMPTY,
        ))?;
        libc::close(target);
        let installed = open(root, path)?;
        same_object(mount, installed)?;
        libc::close(mount);
        Ok(installed)
    }
}

unsafe fn tmpfs(mode: &CStr, limit: Option<&CStr>) -> Result<RawFd, i32> {
    let options = [(c"mode", Some(mode)), (c"size", limit)];
    unsafe {
        fs_mount(
            c"tmpfs",
            &options[..if limit.is_some() { 2 } else { 1 }],
            PRIVATE_DEVICE_TREE,
        )
    }
}

pub(super) unsafe fn fs_mount(
    filesystem: &CStr,
    options: &[(&CStr, Option<&CStr>)],
    attributes: u64,
) -> Result<RawFd, i32> {
    unsafe {
        let context = cvt(libc::syscall(libc::SYS_fsopen, filesystem.as_ptr(), 1))? as RawFd;
        for &(name, value) in options {
            cvt(libc::syscall(
                libc::SYS_fsconfig,
                context,
                u32::from(value.is_some()),
                name.as_ptr(),
                value.map_or(std::ptr::null(), CStr::as_ptr),
                0,
            ))?;
        }
        cvt(libc::syscall(
            libc::SYS_fsconfig,
            context,
            6,
            std::ptr::null::<libc::c_char>(),
            std::ptr::null::<libc::c_char>(),
            0,
        ))?;
        let mount = cvt(libc::syscall(libc::SYS_fsmount, context, 1, attributes))? as RawFd;
        libc::close(context);
        Ok(mount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforcement::{landlock, namespace};

    fn available() -> bool {
        match namespace::probe().unwrap() {
            Ok(()) => true,
            Err(error) => {
                eprintln!(
                    "SKIP reason=mount namespaces unavailable: {}",
                    io::Error::from_raw_os_error(error)
                );
                false
            }
        }
    }

    unsafe fn check_open(path: &CStr, flags: libc::c_int) -> Result<(), i32> {
        unsafe {
            let fd = cvt(libc::open(path.as_ptr(), flags | libc::O_CLOEXEC) as libc::c_long)?;
            libc::close(fd as RawFd);
            Ok(())
        }
    }

    #[test]
    fn explicit_shm_is_bounded_and_cannot_contain_device_grants() {
        let prepare = |paths: &[&str], limit| {
            let paths: Vec<_> = paths.iter().map(PathBuf::from).collect();
            DevicePlan::prepare(DevicesDefault::Deny, &paths, false, false, None, limit)
        };
        for limit in [None, Some(32 << 20), Some(128 << 20)] {
            let plan = prepare(&["/dev/shm"], limit).unwrap();
            assert!(plan.private_shm && plan.host.is_none() && !plan.needs_pts());
            assert!(!plan.requires_procfs());
            let expected = limit.unwrap_or(64 << 20).min(64 << 20);
            assert_eq!(
                plan.report()["shm_mount_option"],
                format!("size={expected}")
            );
        }
        assert!(prepare(&["/dev/shm"], Some(0)).is_err());
        assert!(prepare(&["/dev/shm", "/dev/shm/nested"], None).is_err());
        assert!(prepare(&["/dev/fd", "/dev/fd/0"], None).is_err());
    }

    #[test]
    fn device_modes_install_and_work_with_landlock() {
        if !available() {
            return;
        }
        let kernel = crate::capabilities::kernel::probe().unwrap();
        let abi = if kernel.landlock_ok {
            kernel.abi.unwrap_or(0).min(3)
        } else {
            0
        };
        for &(mode, explicit) in &[
            (DevicesDefault::Deny, false),
            (DevicesDefault::Deny, true),
            (DevicesDefault::Allow, false),
            (DevicesDefault::All, false),
        ] {
            let explicit_paths = if explicit {
                vec![PathBuf::from("/dev/null")]
            } else {
                Vec::new()
            };
            let mut plan =
                namespace::NamespacePlan::from_grants(Vec::new(), Vec::new(), false).unwrap();
            plan.devices =
                DevicePlan::prepare(mode, &explicit_paths, false, false, None, None).unwrap();
            plan.configure_landlock(abi);
            let ruleset = (abi > 0).then(|| landlock::compile(&plan, abi).unwrap());
            let result = namespace::probe_attempt(|| unsafe {
                plan.install_with_mapping(ruleset.as_ref().map(AsRawFd::as_raw_fd), || {
                    Err(libc::ENOSYS)
                })?;
                if let Some(ruleset) = &ruleset {
                    cvt(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as libc::c_long)?;
                    cvt(libc::syscall(
                        libc::SYS_landlock_restrict_self,
                        ruleset.as_raw_fd(),
                        0,
                    ))?;
                }
                if mode == DevicesDefault::Deny && !explicit {
                    return if libc::access(c"/dev".as_ptr(), libc::F_OK) < 0
                        && errno() == libc::ENOENT
                    {
                        Ok(())
                    } else {
                        Err(libc::EEXIST)
                    };
                }
                check_open(c"/dev/null", libc::O_RDWR)?;
                if mode == DevicesDefault::All {
                    let mut attributes = std::mem::MaybeUninit::<libc::statvfs>::uninit();
                    cvt(libc::statvfs(c"/dev".as_ptr(), attributes.as_mut_ptr()) as libc::c_long)?;
                    if attributes.assume_init().f_flag & libc::ST_RDONLY == 0 {
                        return Err(libc::EROFS);
                    }
                }
                if mode == DevicesDefault::Deny {
                    if libc::access(c"/dev/tty".as_ptr(), libc::F_OK) == 0
                        || errno() != libc::ENOENT
                    {
                        return Err(libc::EEXIST);
                    }
                } else {
                    check_open(c"/dev/ptmx", libc::O_RDWR | libc::O_NOCTTY)?;
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(
                result,
                Ok(()),
                "mode={mode:?} explicit={explicit}, errno {:?}",
                result.err().map(io::Error::from_raw_os_error)
            );
        }
    }

    #[test]
    fn all_private_ipc_installs_an_independent_writable_shm() {
        if !available() || namespace::probe_view(libc::CLONE_NEWIPC).unwrap().is_err() {
            return;
        }
        use std::os::unix::fs::MetadataExt;
        let host_shm = fs::metadata("/dev/shm").ok().map(|metadata| metadata.dev());
        let host_mqueue = fs::metadata("/dev/mqueue")
            .ok()
            .map(|metadata| metadata.dev());
        let host_hugepages = fs::metadata("/dev/hugepages")
            .ok()
            .map(|metadata| metadata.dev());
        let unknown_mount_present = Path::new("/dev/vendor-cache/shared-object").exists();
        let mut plan =
            namespace::NamespacePlan::from_grants(Vec::new(), Vec::new(), false).unwrap();
        plan.isolation = libc::CLONE_NEWIPC;
        plan.devices = DevicePlan::prepare(
            DevicesDefault::All,
            &[],
            true,
            false,
            None,
            Some(8 * 1024 * 1024),
        )
        .unwrap();
        let result = namespace::probe_attempt(|| unsafe {
            plan.install()?;
            let shm = open(libc::AT_FDCWD, c"/dev/shm")?;
            let result = stat_fd(shm).map_err(|error| error.raw_os_error().unwrap_or(libc::EIO))?;
            libc::close(shm);
            if host_shm == Some(result.st_dev) {
                return Err(libc::EXDEV);
            }
            for (path, host_dev) in [
                (c"/dev/mqueue", host_mqueue),
                (c"/dev/hugepages", host_hugepages),
            ] {
                if let Some(host_dev) = host_dev {
                    match open(libc::AT_FDCWD, path) {
                        Ok(fd) => {
                            let info = stat_fd(fd)
                                .map_err(|error| error.raw_os_error().unwrap_or(libc::EIO))?;
                            libc::close(fd);
                            if info.st_dev == host_dev {
                                return Err(libc::EXDEV);
                            }
                        }
                        Err(libc::ENOENT) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            if unknown_mount_present {
                for path in [
                    c"/dev/vendor-cache/shared-object",
                    c"/dev/vendor-cache/covered-underlay",
                ] {
                    if libc::access(path.as_ptr(), libc::F_OK) == 0 {
                        return Err(libc::EEXIST);
                    }
                }
            }
            let fd = cvt(libc::open(
                c"/dev/shm/hypershell-device-test".as_ptr(),
                libc::O_CLOEXEC | libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                0o600,
            ) as libc::c_long)?;
            libc::close(fd as RawFd);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            result,
            Ok(()),
            "errno {:?}",
            result.err().map(io::Error::from_raw_os_error)
        );
    }

    #[test]
    fn all_projects_an_overmounted_device_view_without_disclosing_underlays() {
        use std::process::Command;

        let probe = match Command::new("unshare")
            .args(["--mount", "--propagation", "private", "--", "/bin/true"])
            .output()
        {
            Ok(probe) => probe,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                eprintln!("SKIP reason=unshare command unavailable");
                return;
            }
            Err(error) => panic!("cannot run mount namespace probe: {error}"),
        };
        if !probe.status.success() {
            eprintln!(
                "SKIP reason=mount fixture namespace unavailable: {}",
                String::from_utf8_lossy(&probe.stderr)
            );
            return;
        }
        let staging = namespace::Staging::new().unwrap();
        // The outer process has a private mount namespace before creating this
        // fixture, including the overmount of /dev. The host layout is untouched.
        let script = r#"
set -eu
mount -t tmpfs -o mode=0755 tmpfs "$1"
mkdir "$1/pts" "$1/vendor-cache"
touch "$1/null" "$1/vendor-cache/covered-underlay"
mount --bind /dev/null "$1/null"
ln -s /run/foreign-shm "$1/shm"
ln -s not-the-private-ptmx "$1/ptmx"
mount -t tmpfs -o mode=0755 tmpfs "$1/vendor-cache"
touch "$1/vendor-cache/shared-object"
mount --rbind "$1" /dev
exec "$2" --exact enforcement::namespace::devices::tests::all_private_ipc_installs_an_independent_writable_shm --nocapture
"#;
        let result = Command::new("unshare")
            .args([
                "--mount",
                "--propagation",
                "private",
                "--",
                "/bin/sh",
                "-c",
                script,
                "fixture",
            ])
            .arg(OsStr::from_bytes(staging.path.to_bytes()))
            .arg(std::env::current_exe().unwrap())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn allow_console_is_the_leased_pty() {
        if !available() {
            return;
        }
        let terminal = crate::enforcement::terminal::TerminalIo::new(24, 80)
            .unwrap()
            .claim()
            .unwrap();
        let slave = terminal.slave.as_ref().unwrap().as_raw_fd();
        let mut plan =
            namespace::NamespacePlan::from_grants(Vec::new(), Vec::new(), false).unwrap();
        plan.devices =
            DevicePlan::prepare(DevicesDefault::Allow, &[], false, false, Some(slave), None)
                .unwrap();
        let result = namespace::probe_attempt(|| unsafe {
            cvt(libc::setsid() as libc::c_long)?;
            cvt(libc::ioctl(slave, libc::TIOCSCTTY, 0) as libc::c_long)?;
            plan.install()?;
            let console = open(libc::AT_FDCWD, c"/dev/console")?;
            same_object(slave, console)?;
            libc::close(console);
            check_open(c"/dev/tty", libc::O_RDWR | libc::O_NOCTTY)
        })
        .unwrap();
        assert_eq!(
            result,
            Ok(()),
            "errno {:?}",
            result.err().map(io::Error::from_raw_os_error)
        );
    }
}
