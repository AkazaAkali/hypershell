//! Parent-owned policy and resource leases for one disposable Python clone.

use super::{CgroupEvents, KernelEnforcementReport, LaunchError, LaunchPlan, LaunchSpec};
use crate::{capabilities::ProbeReport, policy::PolicySnapshot};
use std::{
    fs::{self, File},
    io::{self, Seek, SeekFrom, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    sync::Arc,
};

/// A trusted, compiled policy for one clone of a particular clean template.
/// Runtime retains this lease through actual clone/group reap and cleanup.
#[derive(Debug)]
pub struct ClonePolicy {
    plan: LaunchPlan,
    template_pid: u32,
    attached: bool,
    cleaned: bool,
}

impl ClonePolicy {
    pub fn prepare(
        snapshot: Arc<PolicySnapshot>,
        probe: &ProbeReport,
        template_pid: u32,
    ) -> Result<Self, LaunchError> {
        Self::prepare_spec(
            snapshot,
            probe,
            template_pid,
            LaunchSpec::new(["/usr/bin/python3"]),
        )
    }

    pub(crate) fn prepare_spec(
        snapshot: Arc<PolicySnapshot>,
        probe: &ProbeReport,
        template_pid: u32,
        spec: LaunchSpec,
    ) -> Result<Self, LaunchError> {
        if template_pid <= 1 || template_pid > i32::MAX as u32 {
            return Err(invalid("invalid template PID"));
        }
        if snapshot.process().interactive() || !snapshot.process().clean_env() {
            return Err(LaunchError::Unsupported(
                "clone execution requires noninteractive clean-environment policy",
            ));
        }
        let plan = LaunchPlan::prepare(snapshot, spec)?.compile_enforcement(probe)?;
        let mut policy = Self {
            plan,
            template_pid,
            attached: false,
            cleaned: false,
        };
        if policy.plan.managed_cgroup.is_none() {
            return Err(invalid(
                "clone execution requires a private delegated cgroup",
            ));
        }
        policy.plan.protect_template(template_pid)?;
        Ok(policy)
    }

    pub fn template_pid(&self) -> u32 {
        self.template_pid
    }

    pub(crate) fn generation(&self) -> u64 {
        self.plan.generation()
    }
    pub(crate) fn profile_hash(&self) -> &str {
        self.plan.profile_hash()
    }
    pub(crate) fn configuration(
        &self,
        job: &impl serde::Serialize,
    ) -> Result<OwnedFd, LaunchError> {
        let mut env = std::collections::BTreeMap::new();
        for value in self.plan.environment() {
            let (key, value) = value
                .to_str()
                .map_err(|_| invalid("clone environment must be UTF-8"))?
                .split_once('=')
                .ok_or_else(|| invalid("invalid clone environment"))?;
            env.insert(key, value);
        }
        let data = serde_json::to_vec(&serde_json::json!({"cwd":self.plan.cwd().to_str().map_err(|_| invalid("clone cwd must be UTF-8"))?,"workspace":self.plan.snapshot.workspace_root(),"env":env,"job":job})).map_err(io::Error::other)?;
        if data.len() > 65536 {
            return Err(invalid("clone JSON payload exceeds 65536 bytes"));
        }
        sealed_bytes(&data)
    }
    pub(crate) fn kill(&self) -> io::Result<()> {
        self.plan
            .managed_cgroup
            .as_ref()
            .expect("private clone cgroup")
            .kill_all()
    }

    pub fn report(&self) -> &KernelEnforcementReport {
        self.plan
            .enforcement_report()
            .expect("compiled clone policy")
    }

    pub fn cgroup_path(&self) -> &Path {
        self.plan.cgroup_path().expect("private clone cgroup")
    }

    /// The caller retains the template's waitable child identity until reap.
    /// No job packet may be sent before attachment and membership readback.
    pub(crate) fn attach(&mut self, pid: u32) -> Result<(), LaunchError> {
        if self.attached || pid <= 1 || pid > i32::MAX as u32 || pid == self.template_pid {
            return Err(invalid("invalid or reused clone attachment"));
        }
        let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
        let parent = status.lines().find_map(|line| line.strip_prefix("PPid:"));
        if parent.and_then(|value| value.trim().parse::<u32>().ok()) != Some(self.template_pid) {
            return Err(invalid("clone is not a child of the bound template"));
        }
        if let Some(filesystem) = &self.plan.filesystem {
            filesystem.mark_active();
        }
        self.attached = true;
        let fd = self
            .plan
            .cgroup
            .as_ref()
            .expect("private clone cgroup")
            .procs
            .as_raw_fd();
        let record = format!("{pid}\n");
        loop {
            // SAFETY: the parent-owned cgroup descriptor and record are live.
            let count = unsafe { libc::write(fd, record.as_ptr().cast(), record.len()) };
            if count == record.len() as isize {
                break;
            }
            if count >= 0 {
                return Err(io::Error::other("partial clone cgroup attachment").into());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
        let relative = self
            .cgroup_path()
            .strip_prefix("/sys/fs/cgroup")
            .map_err(|_| invalid("clone cgroup is outside cgroup v2 mount"))?;
        let expected = format!("0::/{}", relative.display());
        let membership = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
        if membership.trim_end() != expected {
            return Err(invalid("clone cgroup membership readback failed"));
        }
        Ok(())
    }

    /// Transfer only the ruleset and immutable native BPF, never cgroup controls.
    pub(crate) fn transfer_fds(&self) -> Result<[OwnedFd; 2], LaunchError> {
        if !self.attached {
            return Err(invalid("clone policy transfer requires cgroup attachment"));
        }
        let ruleset = self
            .plan
            .landlock_fd
            .as_ref()
            .expect("compiled clone ruleset")
            .try_clone()?;
        Ok([ruleset, sealed_program(&self.plan.seccomp)?])
    }

    /// Called after the template confirms clone reaping. Every live descendant
    /// is killed and drained before scratch can be marked quiescent and removed.
    pub fn cleanup(mut self) -> Result<CgroupEvents, LaunchError> {
        let events = self
            .plan
            .managed_cgroup
            .as_mut()
            .expect("private clone cgroup")
            .cleanup_with_events()?;
        if let Some(filesystem) = &mut self.plan.filesystem {
            filesystem.mark_quiescent();
            filesystem.cleanup()?;
        }
        self.cleaned = true;
        Ok(events)
    }
}

impl Drop for ClonePolicy {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        if let Some(cgroup) = &mut self.plan.managed_cgroup {
            if let Err(error) = cgroup.cleanup() {
                eprintln!("hypershell: clone cgroup cleanup failed: {error}");
                return;
            }
        }
        if let Some(filesystem) = &mut self.plan.filesystem {
            filesystem.mark_quiescent();
            if let Err(error) = filesystem.cleanup() {
                eprintln!("hypershell: clone filesystem cleanup failed: {error}");
            }
        }
    }
}

fn sealed_program(program: &[libc::sock_filter]) -> Result<OwnedFd, LaunchError> {
    if program.is_empty() || program.len() > 4096 {
        return Err(invalid("invalid clone BPF instruction count"));
    }
    let mut bytes = Vec::with_capacity(program.len() * 8);
    for instruction in program {
        bytes.extend_from_slice(&instruction.code.to_ne_bytes());
        bytes.extend_from_slice(&[instruction.jt, instruction.jf]);
        bytes.extend_from_slice(&instruction.k.to_ne_bytes());
    }
    sealed_bytes(&bytes)
}

fn sealed_bytes(bytes: &[u8]) -> Result<OwnedFd, LaunchError> {
    // SAFETY: a static NUL-terminated name and supported Linux memfd flags.
    let raw = unsafe {
        libc::memfd_create(
            c"hypershell-zygote-bpf".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful memfd_create returned a fresh owned descriptor.
    let owned = super::internal_fd(unsafe { OwnedFd::from_raw_fd(raw) })?;
    let mut file = File::from(owned);
    file.write_all(bytes)?;
    file.seek(SeekFrom::Start(0))?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: file owns a live sealable memfd, with no writable mappings.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(file.into())
}

fn invalid(message: &str) -> LaunchError {
    LaunchError::InvalidPlan(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn transferred_bpf_is_exact_and_immutable() {
        let program = [libc::sock_filter {
            code: 6,
            jt: 0,
            jf: 0,
            k: 0x7fff0000,
        }];
        let fd = sealed_program(&program).unwrap();
        let mut file = File::from(fd);
        let mut data = Vec::new();
        file.read_to_end(&mut data).unwrap();
        assert_eq!(data, [6, 0, 0, 0, 0, 0, 255, 127]);
        assert_eq!(
            file.write(b"x").unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            file.set_len(0).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        // SAFETY: file owns the live descriptor inspected by fcntl.
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        assert_eq!(
            seals,
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE
        );
        assert!(sealed_program(&[]).is_err());
    }
}
