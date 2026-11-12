//! Minimal Linux UAPI probes. No host kernel headers or version heuristics.

use super::ProbeIssue;
use std::{
    io,
    mem::size_of,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    time::{Duration, Instant},
};

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const SECCOMP_SET_MODE_FILTER: u32 = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;

// An ABI1-sized structure works on newer kernels too.
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

// abi, abi_errno, nnp_errno, create_errno, restrict_errno, listener_errno,
// seccomp_errno. A skipped operation is gated by its prerequisites on decoding.
type WireReport = [i32; 7];
const WIRE_SIZE: usize = size_of::<WireReport>();

pub(crate) struct KernelProbe {
    pub abi: Option<u32>,
    pub nnp_ok: bool,
    pub landlock_ok: bool,
    pub seccomp_ok: bool,
    pub listener_ok: bool,
    pub listener_errno: Option<i32>,
    pub issues: Vec<ProbeIssue>,
}

pub(crate) fn probe() -> io::Result<KernelProbe> {
    let wire = isolated(child_probe, Duration::from_secs(3))?;
    Ok(decode_report(wire))
}

// Parent-only decoding is pure so unavailable features and inherited listener
// conflicts can be exercised without depending on the test host's kernel.
fn decode_report(wire: WireReport) -> KernelProbe {
    let stages = [
        "landlock_abi",
        "no_new_privs",
        "landlock_create_ruleset",
        "landlock_restrict_self",
        "seccomp_new_listener",
        "seccomp_filter",
    ];
    let issues = stages
        .into_iter()
        .zip(&wire[1..])
        .filter(|(_, errno)| **errno != 0)
        .map(|(stage, errno)| ProbeIssue {
            stage: stage.into(),
            error: io::Error::from_raw_os_error(*errno).to_string(),
        })
        .collect();
    KernelProbe {
        abi: (wire[0] > 0).then_some(wire[0] as u32),
        nnp_ok: wire[2] == 0,
        landlock_ok: wire[0] > 0 && wire[2] == 0 && wire[3] == 0 && wire[4] == 0,
        seccomp_ok: wire[2] == 0 && wire[6] == 0,
        listener_ok: wire[2] == 0 && wire[5] == 0,
        listener_errno: (wire[5] != 0).then_some(wire[5]),
        issues,
    }
}

type ChildFn = unsafe fn(RawFd, RawFd, libc::pid_t) -> !;

// The calling thread remains alive until its child has been reaped. Unlike an
// execution launcher, this child never execs or receives untrusted code.
fn isolated(child_fn: ChildFn, timeout: Duration) -> io::Result<WireReport> {
    let mut pipe = [-1; 2];
    // SAFETY: writable array of two descriptors; fresh pipe owned below.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 returned two uniquely owned descriptors.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(pipe[0]), OwnedFd::from_raw_fd(pipe[1])) };
    // SAFETY: getpid has no preconditions.
    let parent = unsafe { libc::getpid() };
    // SAFETY: the child uses only stack data and raw async-signal-safe syscalls;
    // it never returns into Rust allocation, destructors, or test machinery.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: descriptors remain valid in the forked process.
        unsafe { child_fn(read.as_raw_fd(), write.as_raw_fd(), parent) }
    }
    let mut child = ProbeChild { pid, reaped: false };
    drop(write);
    let deadline = Instant::now() + timeout;
    let mut wire = [0; 7];
    // SAFETY: i32 arrays have no padding, and all bit patterns are valid.
    let bytes =
        unsafe { std::slice::from_raw_parts_mut(wire.as_mut_ptr().cast::<u8>(), WIRE_SIZE) };
    let mut offset = 0;
    while offset < bytes.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "kernel probe child timed out",
            ));
        }
        let mut poll = libc::pollfd {
            fd: read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll points to one valid pollfd. Round up to avoid a busy loop.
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
        // SAFETY: destination covers the remaining initialized buffer.
        let n = unsafe {
            libc::read(
                read.as_raw_fd(),
                bytes[offset..].as_mut_ptr().cast(),
                bytes.len() - offset,
            )
        };
        if n < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(error);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "kernel probe child returned an incomplete report",
            ));
        }
        offset += n as usize;
    }
    // The report can arrive just before exit. A pidfd avoids a fixed 1 ms sleep;
    // older kernels or an outer filter retain the bounded polling fallback.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    let pidfd = (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw as RawFd) });
    loop {
        let mut status = 0;
        // SAFETY: pid is our unreaped child, status is writable.
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid {
            child.reaped = true;
            if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
                return Err(io::Error::other(format!(
                    "kernel probe child failed (wait status {status})"
                )));
            }
            return Ok(wire);
        }
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // ECHILD means an embedding caller's handler already reaped it.
            if error.raw_os_error() == Some(libc::ECHILD) {
                child.reaped = true;
            }
            return Err(error);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "kernel probe child did not exit",
            ));
        }
        if let Some(pidfd) = &pidfd {
            let mut event = libc::pollfd {
                fd: pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if unsafe { libc::poll(&mut event, 1, remaining.as_millis().max(1) as i32) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(1));
        }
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
        // SAFETY: probe() owns this child's wait lifecycle. Check for an
        // already-reaped child before signaling, including ECHILD if a caller
        // violated the exclusive-reaper contract. No process-wide handlers or
        // signal dispositions are changed by the probe.
        unsafe {
            loop {
                let rc = libc::waitpid(self.pid, std::ptr::null_mut(), libc::WNOHANG);
                if rc == self.pid {
                    return;
                }
                if rc == 0 {
                    break;
                }
                if *libc::__errno_location() != libc::EINTR {
                    return;
                }
            }
            libc::kill(self.pid, libc::SIGKILL);
            while libc::waitpid(self.pid, std::ptr::null_mut(), 0) < 0 {
                if *libc::__errno_location() != libc::EINTR {
                    break;
                }
            }
        }
    }
}

// SAFETY contract: fork-child only. Nothing below allocates or unwinds.
unsafe fn child_probe(read: RawFd, write: RawFd, parent: libc::pid_t) -> ! {
    unsafe {
        libc::close(read);
        if libc::syscall(
            libc::SYS_prctl,
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL,
            0,
            0,
            0,
        ) < 0
            || libc::getppid() != parent
        {
            libc::_exit(125);
        }
        let mut wire: WireReport = [0; 7];
        let abi = libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0,
            LANDLOCK_CREATE_RULESET_VERSION,
        );
        if abi < 0 {
            wire[1] = *libc::__errno_location();
        } else {
            wire[0] = abi as i32;
            if abi == 0 {
                wire[1] = libc::EOPNOTSUPP;
            }
        }
        if libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
            wire[2] = *libc::__errno_location();
        }
        if wire[0] > 0 && wire[2] == 0 {
            let attr = LandlockRulesetAttr {
                handled_access_fs: LANDLOCK_ACCESS_FS_READ_FILE,
            };
            let fd = libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr,
                size_of::<LandlockRulesetAttr>(),
                0,
            );
            if fd < 0 {
                wire[3] = *libc::__errno_location();
            } else {
                if libc::syscall(libc::SYS_landlock_restrict_self, fd, 0) < 0 {
                    wire[4] = *libc::__errno_location();
                }
                libc::close(fd as RawFd);
            }
        }
        if wire[2] == 0 {
            // Verify ordinary filter installation independently of USER_NOTIF.
            // A listener failure must not hide kernel-only seccomp support.
            let mut allow_filter = [libc::sock_filter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            }];
            let allow_program = libc::sock_fprog {
                len: allow_filter.len() as u16,
                filter: allow_filter.as_mut_ptr(),
            };
            if libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0,
                &allow_program,
            ) < 0
            {
                wire[6] = *libc::__errno_location();
            }
            // Real USER_NOTIF rule, on a syscall this child will not invoke.
            // All remaining write/close/exit operations are allowed. This is a
            // feature test, not the production sandbox deny filter.
            let mut filter = [
                libc::sock_filter {
                    code: BPF_LD_W_ABS,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                libc::sock_filter {
                    code: BPF_JMP_JEQ_K,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_getuid as u32,
                },
                libc::sock_filter {
                    code: BPF_RET_K,
                    jt: 0,
                    jf: 0,
                    k: SECCOMP_RET_USER_NOTIF,
                },
                libc::sock_filter {
                    code: BPF_RET_K,
                    jt: 0,
                    jf: 0,
                    k: SECCOMP_RET_ALLOW,
                },
            ];
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_mut_ptr(),
            };
            let fd = libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_NEW_LISTENER,
                &program,
            );
            if fd < 0 {
                wire[5] = *libc::__errno_location();
            } else {
                libc::close(fd as RawFd);
            }
        }
        write_report(write, &wire);
        libc::_exit(0);
    }
}

unsafe fn write_report(fd: RawFd, wire: &WireReport) {
    unsafe {
        let data = wire.as_ptr().cast::<u8>();
        let mut offset = 0;
        while offset < WIRE_SIZE {
            let n = libc::write(fd, data.add(offset).cast(), WIRE_SIZE - offset);
            if n < 0 && *libc::__errno_location() == libc::EINTR {
                continue;
            }
            if n <= 0 {
                libc::_exit(125);
            }
            offset += n as usize;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_probe_keeps_parent_nnp_unchanged() {
        // SAFETY: PR_GET_NO_NEW_PRIVS is a read-only query.
        let before = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        let seccomp_before = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
        let readable_before = std::fs::read("/proc/self/cgroup").unwrap();
        let report = probe().unwrap();
        let after = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        assert_eq!(before, after);
        assert_eq!(seccomp_before, unsafe {
            libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0)
        });
        assert_eq!(readable_before, std::fs::read("/proc/self/cgroup").unwrap());
        assert!(!report.landlock_ok || report.abi.is_some());
        assert!(!report.seccomp_ok || report.nnp_ok);
        assert!(!report.listener_ok || report.nnp_ok);
        assert_eq!(
            report.listener_ok,
            report.nnp_ok && report.listener_errno.is_none()
        );
    }

    #[test]
    fn missing_seccomp_syscall_is_an_observed_failure() {
        let report = decode_report([3, 0, 0, 0, 0, libc::ENOSYS, libc::ENOSYS]);
        assert!(report.landlock_ok);
        assert!(report.nnp_ok);
        assert!(!report.seccomp_ok);
        assert!(!report.listener_ok);
        assert_eq!(report.listener_errno, Some(libc::ENOSYS));
        assert_eq!(report.issues.len(), 2);
        assert!(report
            .issues
            .iter()
            .any(|issue| issue.stage == "seccomp_filter"));
        assert!(report
            .issues
            .iter()
            .any(|issue| issue.stage == "seccomp_new_listener"));
    }

    #[test]
    fn inherited_listener_conflict_preserves_kernel_only_support() {
        let report = decode_report([3, 0, 0, 0, 0, libc::EBUSY, 0]);
        assert!(report.seccomp_ok);
        assert!(!report.listener_ok);
        assert_eq!(report.listener_errno, Some(libc::EBUSY));
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].stage, "seccomp_new_listener");
    }

    #[test]
    fn listener_unavailability_does_not_imply_filter_unavailability() {
        let report = decode_report([3, 0, 0, 0, 0, libc::EINVAL, 0]);
        assert!(report.seccomp_ok);
        assert!(!report.listener_ok);
        assert_eq!(report.listener_errno, Some(libc::EINVAL));
    }

    #[test]
    fn nnp_failure_does_not_report_skipped_operations_as_successful() {
        let report = decode_report([3, 0, libc::EPERM, 0, 0, 0, 0]);
        assert_eq!(report.abi, Some(3));
        assert!(!report.nnp_ok);
        assert!(!report.landlock_ok);
        assert!(!report.seccomp_ok);
        assert!(!report.listener_ok);
        assert_eq!(report.listener_errno, None);
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].stage, "no_new_privs");
    }

    unsafe fn stall(_: RawFd, _: RawFd, _: libc::pid_t) -> ! {
        loop {
            unsafe {
                libc::pause();
            }
        }
    }

    #[test]
    fn stuck_child_is_killed_and_reaped() {
        for child in [stall as ChildFn, reported_stall] {
            let start = Instant::now();
            let error = isolated(child, Duration::from_millis(30)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(start.elapsed() < Duration::from_secs(2));
        }
    }

    unsafe fn reported_stall(read: RawFd, write: RawFd, parent: libc::pid_t) -> ! {
        unsafe {
            write_report(write, &[0; 7]);
            stall(read, write, parent)
        }
    }

    unsafe fn incomplete(_: RawFd, _: RawFd, _: libc::pid_t) -> ! {
        unsafe {
            libc::_exit(125);
        }
    }

    #[test]
    fn missing_child_report_is_an_error() {
        let error = isolated(incomplete, Duration::from_secs(1)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    unsafe fn failed(_: RawFd, write: RawFd, _: libc::pid_t) -> ! {
        unsafe {
            write_report(write, &[0; 7]);
            libc::_exit(125);
        }
    }

    #[test]
    fn failed_exit_does_not_look_like_a_capability_report() {
        assert!(isolated(failed, Duration::from_secs(1)).is_err());
    }
}
