//! Linux host credentials and task-local capability convergence.

use crate::enforcement::LaunchError;
use hypershell_core::policy::{v1::PolicyDocumentV1, JobRestrictions, PolicySnapshot};
use std::{collections::BTreeSet, io};

fn invalid(error: impl Into<String>) -> LaunchError {
    LaunchError::InvalidPlan(error.into())
}

fn unsupported(error: &'static str) -> LaunchError {
    LaunchError::Unsupported(error)
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct Subject {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub switched: bool,
    pub capabilities: CapabilityPlan,
    #[serde(skip)]
    pub controller_uid: u32,
    #[serde(skip)]
    pub controller_gid: u32,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct CapabilityPlan {
    pub starting: Vec<&'static str>,
    pub baseline: Vec<&'static str>,
    pub job_drop: Vec<String>,
    pub requested: Vec<&'static str>,
    pub scope: &'static str,
    #[serde(skip)]
    pub mask: u64,
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn header() -> CapHeader {
    CapHeader {
        version: 0x2008_0522,
        pid: 0,
    }
}

fn capability_data(mask: u64) -> [CapData; 2] {
    [mask as u32, (mask >> 32) as u32].map(|half| CapData {
        effective: half,
        permitted: half,
        inheritable: half,
    })
}

unsafe fn capget() -> Result<[CapData; 2], i32> {
    let mut sets = capability_data(0);
    if unsafe { libc::syscall(libc::SYS_capget, &header(), sets.as_mut_ptr()) } < 0 {
        return Err(errno());
    }
    Ok(sets)
}

fn combine(bits: [u32; 2]) -> u64 {
    u64::from(bits[0]) | (u64::from(bits[1]) << 32)
}

fn mask_names(mask: u64) -> Vec<&'static str> {
    LINUX_CAPABILITIES
        .iter()
        .enumerate()
        .filter_map(|(i, name)| ((mask & (1 << i)) != 0).then_some(*name))
        .collect()
}

fn errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

const SETGID: u64 = 1 << 6;
const SETUID: u64 = 1 << 7;
const NETWORK_CAPS: u64 = (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13);
const IPC_CAPS: u64 = (1 << 14) | (1 << 15);
const PROCESS_CAPS: u64 = (1 << 5) | (1 << 19);
const SYS_ADMIN: u64 = 1 << 21;

impl Subject {
    pub(crate) fn prepare(
        snapshot: &PolicySnapshot,
        namespace_flags: libc::c_int,
    ) -> Result<Self, LaunchError> {
        let document = snapshot.declaration();
        let (controller_uid, controller_gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        verify_identity(controller_uid, controller_gid).map_err(|error| {
            invalid(format!(
                "cannot verify controller credentials: {}",
                io::Error::from_raw_os_error(error)
            ))
        })?;
        let sets = unsafe { capget() }.map_err(io::Error::from_raw_os_error)?;
        let effective = combine(sets.map(|set| set.effective));
        let permitted = combine(sets.map(|set| set.permitted));
        let identity = &document.identity;
        let (uid, gid) = if identity.mode == "dedicated_user" {
            let (Some(uid), Some(gid)) = (identity.uid, identity.gid) else {
                return Err(invalid("dedicated_user requires both uid and gid"));
            };
            if uid == 0 || uid == u32::MAX || gid == u32::MAX {
                return Err(invalid(
                    "dedicated_user requires a non-root UID and a usable primary GID",
                ));
            }
            (uid, gid)
        } else {
            (controller_uid, controller_gid)
        };
        if uid == 0 && identity.mode == "unprivileged" {
            return Err(unsupported("identity requires a non-root task identity"));
        }
        let switched = (uid, gid) != (controller_uid, controller_gid);
        if switched
            && (effective & SETGID == 0 || (uid != controller_uid && effective & SETUID == 0))
        {
            return Err(unsupported(
                "dedicated_user cannot change identity with the controller's effective CAP_SETUID/CAP_SETGID",
            ));
        }
        let groups = if switched {
            Vec::new()
        } else {
            supplementary_groups()?
        };
        let capabilities = prepare_capabilities(
            document,
            snapshot.job_restrictions(),
            if switched { 0 } else { permitted },
            namespace_flags,
        )?;
        Ok(Self {
            uid,
            gid,
            groups,
            switched,
            capabilities,
            controller_uid,
            controller_gid,
        })
    }
}

fn supplementary_groups() -> Result<Vec<u32>, LaunchError> {
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut groups = vec![0; count as usize];
    let count = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    if count < 0 {
        return Err(io::Error::last_os_error().into());
    }
    groups.truncate(count as usize);
    groups.sort_unstable();
    groups.dedup();
    Ok(groups)
}

pub(crate) fn verify_identity(uid: u32, gid: u32) -> Result<(), i32> {
    let (mut ruid, mut euid, mut suid) = (0, 0, 0);
    let (mut rgid, mut egid, mut sgid) = (0, 0, 0);
    if unsafe {
        libc::getresuid(&mut ruid, &mut euid, &mut suid) < 0
            || libc::getresgid(&mut rgid, &mut egid, &mut sgid) < 0
    } {
        return Err(errno());
    }
    if [ruid, euid, suid] != [uid; 3] || [rgid, egid, sgid] != [gid; 3] {
        return Err(libc::EPERM);
    }
    Ok(())
}

/// Called only in a fresh child prior to creating the task user namespace.
pub(crate) unsafe fn switch_identity(
    controller: (u32, u32),
    target: (u32, u32),
    groups: &[u32],
    capability_mask: u64,
) -> Result<(), i32> {
    verify_identity(controller.0, controller.1)?;
    verify_requested_bounding(capability_mask)?;
    if target != controller {
        // Clear the real supplementary groups before the permanent
        // setgroups=deny namespace setting; setgid alone does not clear them.
        unsafe {
            if libc::syscall(libc::SYS_setgroups, 0_usize, std::ptr::null::<u32>()) < 0
                || libc::syscall(libc::SYS_setresgid, target.1, target.1, target.1) < 0
                || libc::syscall(libc::SYS_setresuid, target.0, target.0, target.0) < 0
            {
                return Err(errno());
            }
            if libc::getgroups(0, std::ptr::null_mut()) != 0 {
                return Err(libc::EPERM);
            }
        }
    } else {
        verify_supplementary_groups(groups)?;
    }
    verify_identity(target.0, target.1)
}

fn verify_supplementary_groups(expected: &[u32]) -> Result<(), i32> {
    // Linux supports at most NGROUPS_MAX entries. Keep fork-child scratch
    // storage uninitialized; only getgroups writes the available prefix.
    const MAX_GROUPS: usize = 65_536;
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        return Err(errno());
    }
    if count == 0 {
        return if expected.is_empty() {
            Ok(())
        } else {
            Err(libc::EPERM)
        };
    }
    if count as usize > MAX_GROUPS {
        return Err(libc::E2BIG);
    }
    let mut groups = std::mem::MaybeUninit::<[libc::gid_t; MAX_GROUPS]>::uninit();
    let pointer = groups.as_mut_ptr().cast::<libc::gid_t>();
    let actual = unsafe { libc::getgroups(count, pointer) };
    if actual < 0 {
        return Err(errno());
    }
    // SAFETY: getgroups initialized exactly actual elements of this buffer.
    let actual = unsafe { std::slice::from_raw_parts(pointer, actual as usize) };
    // The kernel returns a sorted group list. Duplicate occurrences carry
    // the same permissions and are canonicalized in the parent projection.
    let distinct = actual
        .iter()
        .enumerate()
        .filter_map(|(index, group)| (index == 0 || actual[index - 1] != *group).then_some(group));
    if !distinct.eq(expected) {
        return Err(libc::EPERM);
    }
    Ok(())
}

fn verify_requested_bounding(mask: u64) -> Result<(), i32> {
    let mut remaining = mask;
    while remaining != 0 {
        let bit = remaining.trailing_zeros();
        if unsafe { libc::syscall(libc::SYS_prctl, libc::PR_CAPBSET_READ, bit, 0, 0, 0) } != 1 {
            return Err(libc::EPERM);
        }
        remaining &= remaining - 1;
    }
    Ok(())
}

/// Change only a task-owned object pinned by an O_PATH descriptor.
pub(crate) fn set_resource_owner(fd: std::os::fd::RawFd, uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: the empty name addresses fd itself, never a mutable entry.
    let result = unsafe { libc::fchownat(fd, c"".as_ptr(), uid, gid, libc::AT_EMPTY_PATH) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn prepare_capabilities(
    document: &PolicyDocumentV1,
    job: &JobRestrictions,
    starting: u64,
    namespace_flags: libc::c_int,
) -> Result<CapabilityPlan, LaunchError> {
    let declaration = &document
        .capabilities
        .as_ref()
        .ok_or_else(|| invalid("capabilities.linux is required for Linux Process"))?
        .linux;
    let drop = checked_set("job.capability_drop", &job.capability_drop, |name| {
        name == "ALL" || linux_capability_number(name).is_some()
    })?;
    if drop.contains("ALL") && drop.len() != 1 {
        return Err(invalid("job.capability_drop: ALL must appear alone"));
    }
    let drop_mask = if declaration.drop.iter().any(|name| name == "ALL") {
        u64::MAX
    } else {
        capabilities_mask(declaration.drop.iter())
    };
    let baseline = (starting & !drop_mask) | capabilities_mask(declaration.add.iter());
    let mask = if drop.contains("ALL") {
        0
    } else {
        baseline & !capabilities_mask(drop.iter())
    };
    let requested = mask_names(mask);
    if requested.len() != mask.count_ones() as usize {
        return Err(unsupported(
            "the task would retain capability bits outside this runtime's supported table",
        ));
    }
    let registered = (1_u64 << LINUX_CAPABILITIES.len()) - 1;
    if mask & !registered != 0 {
        return Err(unsupported(
            "the final Linux capability target contains an unregistered kernel capability",
        ));
    }
    let pid_private = namespace_flags & libc::CLONE_NEWPID != 0;
    let net_private = namespace_flags & libc::CLONE_NEWNET != 0;
    let ipc_private = namespace_flags & libc::CLONE_NEWIPC != 0;
    let uts_private = namespace_flags & libc::CLONE_NEWUTS != 0;
    if (mask & NETWORK_CAPS != 0 && !net_private)
        || (mask & IPC_CAPS != 0 && !ipc_private)
        || (mask & PROCESS_CAPS != 0 && !pid_private)
        || (mask & SYS_ADMIN != 0 && !(pid_private && net_private && ipc_private && uts_private))
    {
        return Err(unsupported(
            "requested capabilities cannot be scoped to the selected private resource namespaces",
        ));
    }
    for bit in 0..64 {
        if mask & (1_u64 << bit) != 0 {
            let bounded =
                unsafe { libc::syscall(libc::SYS_prctl, libc::PR_CAPBSET_READ, bit, 0, 0, 0) };
            if bounded != 1 {
                let name = LINUX_CAPABILITIES
                    .get(bit as usize)
                    .copied()
                    .unwrap_or("unregistered bit");
                return Err(invalid(format!(
                    "requested capability {name} is unavailable in the controller Bounding set"
                )));
            }
        }
    }
    Ok(CapabilityPlan {
        starting: mask_names(starting),
        baseline: mask_names(baseline),
        job_drop: drop.into_iter().collect(),
        requested,
        scope: "task_user_namespace",
        mask,
    })
}

/// Reduce the task's namespace-local installation authority to exactly K.
/// Executable mounts are NOSUID; ambient K then survives the first normal exec.
pub(crate) unsafe fn install_capabilities(mask: u64) -> Result<(), i32> {
    unsafe {
        // SECBIT_NOROOT and SECBIT_NO_SETUID_FIXUP, each permanently locked.
        if libc::syscall(libc::SYS_prctl, libc::PR_SET_SECUREBITS, 15, 0, 0, 0) < 0
            || libc::syscall(
                libc::SYS_prctl,
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            ) < 0
        {
            return Err(errno());
        }
        for bit in 0..=64 {
            let bounded = libc::syscall(libc::SYS_prctl, libc::PR_CAPBSET_READ, bit, 0, 0, 0);
            if bounded < 0 {
                if errno() == libc::EINVAL && (bit == 64 || mask >> bit == 0) {
                    break;
                }
                return Err(errno());
            }
            if bit == 64 {
                return Err(libc::ENOSYS);
            }
            if mask & (1_u64 << bit) != 0 {
                if bounded != 1 {
                    return Err(libc::EPERM);
                }
            } else if bounded == 1
                && libc::syscall(libc::SYS_prctl, libc::PR_CAPBSET_DROP, bit, 0, 0, 0) < 0
            {
                return Err(errno());
            }
        }
        let target = capability_data(mask);
        if libc::syscall(libc::SYS_capset, &header(), target.as_ptr()) < 0 {
            return Err(errno());
        }
        for bit in 0..64 {
            if mask & (1_u64 << bit) != 0
                && libc::syscall(
                    libc::SYS_prctl,
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_RAISE,
                    bit,
                    0,
                    0,
                ) < 0
            {
                return Err(errno());
            }
        }
        let actual = capget()?;
        if combine(actual.map(|set| set.effective)) != mask
            || combine(actual.map(|set| set.permitted)) != mask
            || combine(actual.map(|set| set.inheritable)) != mask
        {
            return Err(libc::EPERM);
        }
        for bit in 0..64 {
            let bounded = libc::syscall(libc::SYS_prctl, libc::PR_CAPBSET_READ, bit, 0, 0, 0);
            if bounded < 0 {
                if errno() == libc::EINVAL && mask >> bit == 0 {
                    break;
                }
                return Err(errno());
            }
            let ambient = libc::syscall(
                libc::SYS_prctl,
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_IS_SET,
                bit,
                0,
                0,
            );
            let expected = ((mask >> bit) & 1) as libc::c_long;
            if bounded != expected || ambient != expected {
                return Err(libc::EPERM);
            }
        }
    }
    Ok(())
}

fn capabilities_mask<'a>(names: impl Iterator<Item = &'a String>) -> u64 {
    names
        .filter_map(|name| linux_capability_number(name))
        .fold(0, |mask, number| mask | (1_u64 << number))
}

fn checked_set(
    path: &str,
    input: &[String],
    valid: impl Fn(&str) -> bool,
) -> Result<BTreeSet<String>, LaunchError> {
    let mut names = BTreeSet::new();
    for (index, name) in input.iter().enumerate() {
        if !valid(name) {
            return Err(invalid(format!("{path}[{index}]: unknown name {name:?}")));
        }
        if !names.insert(name.clone()) {
            return Err(invalid(format!("{path}[{index}]: duplicate name {name:?}")));
        }
    }
    Ok(names)
}

const LINUX_CAPABILITIES: &[&str] = &[
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

fn linux_capability_number(name: &str) -> Option<u32> {
    LINUX_CAPABILITIES
        .iter()
        .position(|&cap| cap == name)
        .map(|i| i as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_numbers_cover_exactly_the_declared_capability_names() {
        let mut native = LINUX_CAPABILITIES.to_vec();
        native.sort_unstable();
        assert_eq!(native, hypershell_policy::v1::LINUX_CAPABILITY_NAMES);
    }

    #[test]
    fn unregistered_controller_bits_must_be_removed_before_execution() {
        let source = include_str!("../../../profiles/python-code.toml")
            .replace("drop = [\"ALL\"]", "drop = []");
        let declaration = hypershell_core::policy::PolicyDeclaration::parse(&source).unwrap();
        let starting = 1_u64 << LINUX_CAPABILITIES.len();
        let error = prepare_capabilities(
            declaration.document(),
            &JobRestrictions::default(),
            starting,
            0,
        )
        .unwrap_err();
        assert!(matches!(error, LaunchError::Unsupported(_)));

        let drop_all = JobRestrictions {
            capability_drop: vec!["ALL".into()],
            ..JobRestrictions::default()
        };
        let plan = prepare_capabilities(declaration.document(), &drop_all, starting, 0).unwrap();
        assert_eq!(plan.mask, 0);
    }
}
