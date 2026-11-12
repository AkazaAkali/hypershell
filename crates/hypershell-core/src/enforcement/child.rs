//! Fork-child path. Every input is borrowed from parent-prepared storage.
//!
//! Nothing here allocates, formats, locks, unwinds, reads the environment, or
//! returns into Rust cleanup. Failure reports use a fixed-size binary packet.

use super::{ChildFailure, Stage};
use std::{ffi::CStr, mem::size_of, os::fd::RawFd};

const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;

pub(super) struct ChildFds<'a> {
    pub error_write: RawFd,
    pub ready_write: RawFd,
    pub go_read: RawFd,
    pub parent_close: &'a [RawFd],
}

pub(super) struct ChildView<'a> {
    pub executable: &'a CStr,
    pub cwd: &'a CStr,
    pub argv: &'a [*const libc::c_char],
    pub envp: &'a [*const libc::c_char],
    pub keep_fds: &'a [RawFd],
    pub namespace: Option<&'a super::namespace::NamespacePlan>,
    pub landlock_fd: Option<RawFd>,
    pub seccomp: &'a [libc::sock_filter],
    pub stdio: Option<[RawFd; 3]>,
    pub terminal: bool,
    #[cfg(test)]
    pub test_unconfined: bool,
    pub inject_failure: Option<Stage>,
    pub original_signal_mask: u64,
    #[cfg(test)]
    pub close_range_errno: Option<i32>,
}

// This array drives the actual child execution, so reordering enforcement
// cannot diverge from the ordering assertion below. In particular Landlock
// must run before a seccomp program can deny its installation syscalls.
const SETUP_ORDER: [Stage; 14] = [
    Stage::ParentDeathSignal,
    Stage::ParentCheck,
    Stage::ProcessGroup,
    Stage::Signals,
    Stage::Stdio,
    Stage::Namespace,
    Stage::Chdir,
    Stage::NoNewPrivs,
    Stage::Landlock,
    Stage::Seccomp,
    Stage::Ready,
    Stage::Go,
    Stage::CloseFds,
    Stage::Exec,
];

/// # Safety
/// Called only in the freshly forked child of the launcher thread. All views
/// and pointer arrays must remain valid, argv/envp must be null-terminated, and
/// the descriptors must be uniquely assigned to their documented purposes.
/// All catchable kernel signals must have been blocked before the clone/fork.
pub(super) unsafe fn run(
    view: &ChildView<'_>,
    fds: ChildFds<'_>,
    parent_pid: libc::pid_t,
    parent_tid: libc::pid_t,
) -> ! {
    // SAFETY: the caller guarantees all prebuilt pointers and descriptors.
    // No child branch returns, so borrowed owners never run their destructors.
    unsafe {
        for stage in SETUP_ORDER {
            if view
                .inject_failure
                .is_some_and(|injected| injected as u32 == stage as u32)
            {
                fail(fds.error_write, stage, libc::EIO);
            }
            match stage {
                Stage::ParentDeathSignal => {
                    if libc::syscall(
                        libc::SYS_prctl,
                        libc::PR_SET_PDEATHSIG,
                        libc::SIGKILL,
                        0,
                        0,
                        0,
                    ) < 0
                    {
                        fail(fds.error_write, stage, errno());
                    }
                }
                Stage::ParentCheck => {
                    if libc::getppid() != parent_pid {
                        fail(fds.error_write, stage, libc::ESRCH);
                    }
                    // PDEATHSIG binds to the creating thread, whereas getppid
                    // identifies its process. Check both sides of that race.
                    if libc::syscall(libc::SYS_tgkill, parent_pid, parent_tid, 0) < 0 {
                        fail(fds.error_write, stage, errno());
                    }
                    for &fd in fds.parent_close {
                        if fd != fds.error_write
                            && fd != fds.ready_write
                            && fd != fds.go_read
                            && libc::close(fd) < 0
                        {
                            let error = errno();
                            // Linux releases an fd even when close reports
                            // EINTR; retrying could close a reused number.
                            if error != libc::EINTR {
                                fail(fds.error_write, Stage::Protocol, error);
                            }
                        }
                    }
                }
                Stage::ProcessGroup => {
                    let result = if view.terminal {
                        libc::syscall(libc::SYS_setsid)
                    } else {
                        libc::syscall(libc::SYS_setpgid, 0, 0)
                    };
                    if result < 0 {
                        fail(fds.error_write, stage, errno());
                    }
                }
                Stage::Stdio => {
                    if let Some(stdio) = view.stdio {
                        for (target, source) in stdio.into_iter().enumerate() {
                            // POSIX async-signal-safe. AArch64 has no dup2
                            // syscall; libc preserves its same-fd semantics
                            // using dup3/fcntl without allocation or locks.
                            if libc::dup2(source, target as i32) < 0 {
                                fail(fds.error_write, stage, errno());
                            }
                        }
                    }
                    if view.terminal {
                        if libc::syscall(libc::SYS_ioctl, 0, libc::TIOCSCTTY, 0) < 0 {
                            fail(fds.error_write, stage, errno());
                        }
                        let group = libc::getpid();
                        if libc::syscall(libc::SYS_ioctl, 0, libc::TIOCSPGRP, &group) < 0 {
                            fail(fds.error_write, stage, errno());
                        }
                    }
                }
                Stage::Signals => {
                    // A zeroed kernel sigaction selects SIG_DFL with no flags
                    // or blocked signals. Both x86_64 and AArch64 LP64 use
                    // handler/flags/restorer/mask (4 u64s) and an 8-byte kernel
                    // sigset. A size mismatch fails closed. libc::sigaction cannot reset
                    // libc-reserved signals such as 32/33, so use the syscall.
                    let action = [0_u64; 4];
                    for signal in 1..=64 {
                        if signal == libc::SIGKILL || signal == libc::SIGSTOP {
                            continue;
                        }
                        if libc::syscall(
                            libc::SYS_rt_sigaction,
                            signal,
                            action.as_ptr(),
                            std::ptr::null_mut::<libc::c_void>(),
                            8_usize,
                        ) < 0
                        {
                            fail(fds.error_write, stage, errno());
                        }
                    }
                }
                Stage::Namespace => {
                    if !test_only_skip(view) {
                        let namespace = match view.namespace {
                            Some(namespace) => namespace,
                            None => fail(fds.error_write, stage, libc::ENOSYS),
                        };
                        if let Err(error) = namespace.install() {
                            fail(fds.error_write, stage, error);
                        }
                        // Namespace credential changes may clear PDEATHSIG.
                        // Re-establish the thread-bound lifetime contract and
                        // close the parent-exit race before the ready barrier.
                        if libc::syscall(
                            libc::SYS_prctl,
                            libc::PR_SET_PDEATHSIG,
                            libc::SIGKILL,
                            0,
                            0,
                            0,
                        ) < 0
                        {
                            fail(fds.error_write, stage, errno());
                        }
                        if libc::getppid() != parent_pid {
                            fail(fds.error_write, stage, libc::ESRCH);
                        }
                        if libc::syscall(libc::SYS_tgkill, parent_pid, parent_tid, 0) < 0 {
                            fail(fds.error_write, stage, errno());
                        }
                    }
                }
                Stage::Chdir => {
                    if libc::chdir(view.cwd.as_ptr()) < 0 {
                        fail(fds.error_write, stage, errno());
                    }
                }
                Stage::NoNewPrivs => {
                    if libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                        fail(fds.error_write, stage, errno());
                    }
                }
                Stage::Landlock => {
                    if !test_only_skip(view) {
                        if let Some(fd) = view.landlock_fd {
                            if libc::syscall(libc::SYS_landlock_restrict_self, fd, 0) < 0 {
                                fail(fds.error_write, stage, errno());
                            }
                        }
                    }
                }
                Stage::Seccomp => {
                    if !test_only_skip(view) {
                        if view.seccomp.is_empty() {
                            fail(fds.error_write, stage, libc::ENOSYS);
                        }
                        if view.seccomp.len() > u16::MAX as usize {
                            fail(fds.error_write, stage, libc::E2BIG);
                        }
                        let program = libc::sock_fprog {
                            len: view.seccomp.len() as u16,
                            filter: view.seccomp.as_ptr().cast_mut(),
                        };
                        // MVP installs no listener: supervision is not implemented.
                        if libc::syscall(
                            libc::SYS_seccomp,
                            SECCOMP_SET_MODE_FILTER,
                            0,
                            &program as *const libc::sock_fprog,
                        ) < 0
                        {
                            fail(fds.error_write, stage, errno());
                        }
                    }
                }
                Stage::Ready => {
                    write_byte(fds.ready_write, b'R', fds.error_write, stage);
                }
                Stage::Go => loop {
                    let mut byte = 0_u8;
                    let count = libc::read(
                        fds.go_read,
                        (&mut byte as *mut u8).cast::<libc::c_void>(),
                        1,
                    );
                    if count == 1 {
                        if byte != b'G' {
                            fail(fds.error_write, stage, libc::EPROTO);
                        }
                        break;
                    }
                    if count < 0 {
                        let error = errno();
                        if error == libc::EINTR {
                            continue;
                        }
                        fail(fds.error_write, stage, error);
                    }
                    fail(fds.error_write, stage, libc::EPIPE);
                },
                Stage::CloseFds => close_fds(view, &fds),
                Stage::Exec => {
                    if view.executable.to_bytes().first() != Some(&b'/') {
                        fail(fds.error_write, stage, libc::EINVAL);
                    }
                    // Every disposition is now SIG_DFL, so unblocking before
                    // exec cannot invoke an inherited allocating Rust handler.
                    if libc::syscall(
                        libc::SYS_rt_sigprocmask,
                        libc::SIG_SETMASK,
                        &view.original_signal_mask as *const u64,
                        std::ptr::null_mut::<libc::c_void>(),
                        8_usize,
                    ) < 0
                    {
                        fail(fds.error_write, Stage::Signals, errno());
                    }
                    libc::execve(
                        view.executable.as_ptr(),
                        view.argv.as_ptr(),
                        view.envp.as_ptr(),
                    );
                    fail(fds.error_write, stage, errno());
                }
                // Parent-only stages can never appear in SETUP_ORDER.
                _ => fail(fds.error_write, Stage::Protocol, libc::EINVAL),
            }
        }
        fail(fds.error_write, Stage::Protocol, libc::EIO);
    }
}

fn test_only_skip(_view: &ChildView<'_>) -> bool {
    #[cfg(test)]
    {
        _view.test_unconfined
    }
    #[cfg(not(test))]
    {
        false
    }
}

unsafe fn close_fds(view: &ChildView<'_>, fds: &ChildFds<'_>) {
    unsafe {
        // Marking CLOEXEC keeps the error pipe usable until execve succeeds.
        #[cfg(test)]
        if let Some(error) = view.close_range_errno {
            fail(fds.error_write, Stage::CloseFds, error);
        }
        if libc::syscall(
            libc::SYS_close_range,
            3_u32,
            libc::c_uint::MAX,
            CLOSE_RANGE_CLOEXEC,
        ) < 0
        {
            // Our supported kernels have CLOSE_RANGE_CLOEXEC. Do not guess
            // a finite fd bound or relax confinement if an outer filter denies
            // it: either could silently leave inherited descriptors open.
            fail(fds.error_write, Stage::CloseFds, errno());
        }
        for &fd in view.keep_fds {
            if fd != fds.error_write && libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                fail(fds.error_write, Stage::CloseFds, errno());
            }
        }
        // Also cover a pipe assigned fd 0..2 when a caller closed stdio. The
        // error descriptor must never leak into an executed payload.
        if libc::fcntl(fds.error_write, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            fail(fds.error_write, Stage::CloseFds, errno());
        }
    }
}

unsafe fn write_byte(fd: RawFd, byte: u8, error_write: RawFd, stage: Stage) {
    unsafe {
        loop {
            let count = libc::write(fd, (&byte as *const u8).cast::<libc::c_void>(), 1);
            if count == 1 {
                return;
            }
            if count < 0 {
                let error = errno();
                if error == libc::EINTR {
                    continue;
                }
                fail(error_write, stage, error);
            }
            fail(error_write, stage, libc::EIO);
        }
    }
}

unsafe fn errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

unsafe fn fail(error_write: RawFd, stage: Stage, error: i32) -> ! {
    unsafe {
        let report = ChildFailure {
            stage: stage as u32,
            errno: error,
        };
        let bytes = (&report as *const ChildFailure).cast::<u8>();
        let mut written = 0;
        while written < size_of::<ChildFailure>() {
            let count = libc::write(
                error_write,
                bytes.add(written).cast::<libc::c_void>(),
                size_of::<ChildFailure>() - written,
            );
            if count > 0 {
                written += count as usize;
            } else if count < 0 && errno() == libc::EINTR {
                continue;
            } else {
                break;
            }
        }
        libc::_exit(
            if stage as u32 == Stage::Exec as u32 && error == libc::ENOENT {
                127
            } else {
                125
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_order_keeps_landlock_before_seccomp_and_go_before_exec() {
        assert_eq!(
            SETUP_ORDER.map(|stage| stage as u32),
            [1, 2, 14, 13, 15, 16, 3, 4, 5, 6, 7, 8, 9, 10]
        );
        assert_eq!(size_of::<ChildFailure>(), 8);
    }
}
