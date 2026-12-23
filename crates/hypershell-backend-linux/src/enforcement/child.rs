//! Fork-child path. Every input is borrowed from parent-prepared storage.
//!
//! Nothing here allocates, formats, locks, unwinds, reads the environment, or
//! returns into Rust cleanup. Failure reports use a fixed-size binary packet.

use super::{ChildFailure, Stage};
use std::{
    ffi::{CStr, CString},
    mem::{size_of, MaybeUninit},
    os::fd::{AsRawFd, OwnedFd, RawFd},
};

const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;

pub(super) struct ChildFds<'a> {
    pub supervisor: Option<(RawFd, &'a mut [libc::sock_filter])>,
    pub error_write: RawFd,
    pub ready_write: RawFd,
    pub go_read: RawFd,
    pub parent_close: &'a [RawFd],
}

pub(super) struct ChildView<'a> {
    pub executable: &'a CStr,
    pub task_executables: &'a [CString],
    /// Policy opt-in: launch a #! script argv[0] through its interpreter.
    pub script_interpret: bool,
    pub worker_interpreter: Option<crate::worker::InterpreterIdentity>,
    pub umask: Option<libc::mode_t>,
    pub open_files_max: Option<u64>,
    pub cgroup_before_fork: bool,
    pub cwd: &'a CStr,
    pub argv: &'a [*const libc::c_char],
    pub envp: &'a [*const libc::c_char],
    pub keep_fds: &'a [RawFd],
    pub namespace: Option<&'a super::namespace::NamespacePlan>,
    pub ingress_control: Option<RawFd>,
    pub proxy_control: Option<RawFd>,
    pub landlock_fd: Option<RawFd>,
    pub denial_channel: Option<(RawFd, &'a [libc::sock_filter])>,
    pub seccomp: &'a [libc::sock_filter],
    pub stdio: Option<[RawFd; 3]>,
    pub terminal: bool,
    pub private_session: bool,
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
const SETUP_ORDER: [Stage; 17] = [
    Stage::ParentDeathSignal,
    Stage::ParentCheck,
    Stage::ProcessGroup,
    Stage::Signals,
    Stage::Stdio,
    Stage::Credentials,
    Stage::Namespace,
    Stage::Capabilities,
    Stage::Chdir,
    Stage::NoNewPrivs,
    Stage::Landlock,
    Stage::ResourceLimits,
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
    mut fds: ChildFds<'_>,
    parent_pid: libc::pid_t,
    parent_tid: libc::pid_t,
) -> ! {
    // SAFETY: the caller guarantees all prebuilt pointers and descriptors.
    // No child branch returns, so borrowed owners never run their destructors.
    unsafe {
        // Script interpretation (policy opt-in) uses only stack storage:
        // the child never allocates after the fork.
        let mut interpreter_buf = [0_u8; 256];
        let mut argument_buf = [0_u8; 256];
        let mut interpreted_argv: [*const libc::c_char; 512] = [core::ptr::null(); 512];
        let mut interpreted_len = 0_usize;
        let mut selected = None;
        let mut fd_directory = None;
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
                    if view.cgroup_before_fork {
                        read_byte(&fds, b'C', Stage::CgroupAttach);
                    }
                }
                Stage::ProcessGroup => {
                    let result = if view.private_session {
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
                Stage::Credentials | Stage::Namespace | Stage::Capabilities => {
                    if test_only_skip(view) {
                        continue;
                    }
                    let namespace = match view.namespace {
                        Some(namespace) => namespace,
                        None => fail(fds.error_write, Stage::Namespace, libc::ENOSYS),
                    };
                    let result = match stage {
                        Stage::Credentials => namespace.switch_identity(),
                        Stage::Namespace => {
                            // Check the same range used at CloseFds while the
                            // inherited-PID child can still pin its own procfd.
                            // The final sweep also covers FDs opened by setup.
                            if !namespace.private_pid()
                                && mark_close_on_exec(view).is_err_and(cloexec_unavailable)
                            {
                                fd_directory = Some(crate::kernel_compat::open_fd_directory());
                            }
                            let result = namespace.install_with_ingress(
                                view.landlock_fd,
                                view.ingress_control,
                                || {
                                    // Cross-UID children cannot open their own
                                    // non-dumpable proc maps. The launcher pins this
                                    // exact trusted child and applies its prepared IDs.
                                    write_byte(fds.ready_write, b'U', fds.error_write, stage);
                                    read_byte(&fds, b'M', stage);
                                    Ok(())
                                },
                            );
                            if let (Ok(()), Some(control)) = (result, view.proxy_control) {
                                if let Err(error) =
                                    crate::network_bridge::install_sandbox_listener(control)
                                {
                                    fail(fds.error_write, stage, error);
                                }
                                Ok(())
                            } else {
                                result
                            }
                        }
                        Stage::Capabilities => {
                            // Enter the private pid namespace BEFORE the
                            // capability drop: the workload branch is then a
                            // namespace member and still holds installation
                            // authority for the private procfs mount. Every
                            // other branch drops its own copy inside enter.
                            // Rearm first, while this task's parent is still
                            // the launcher: the fork inside enter replaces
                            // the workload's parent with the trusted init,
                            // which arms the workload's death signal itself.
                            if namespace.private_pid() {
                                rearm_parent_death(
                                    fds.error_write,
                                    stage,
                                    parent_pid,
                                    parent_tid,
                                    namespace.controller_signal_probe_allowed(),
                                );
                                if let Err(error) =
                                    super::pid_namespace::enter(view.terminal, fds.error_write)
                                {
                                    fail(fds.error_write, stage, error);
                                }
                                if let Err(error) = namespace.mount_procfs(view.landlock_fd) {
                                    fail(fds.error_write, Stage::ProcfsMount, error);
                                }
                            }
                            namespace.install_capabilities()
                        }
                        _ => Err(libc::EINVAL),
                    };
                    if let Err(error) = result {
                        fail(fds.error_write, stage, error);
                    }
                    // UID/GID and namespace changes can clear PDEATHSIG. An
                    // explicitly changed UID cannot signal its old controller.
                    // It still checks its parent process and must get Go over
                    // the launcher thread's descriptor before entering code.
                    // The pid-namespace fork inside the Capabilities arm
                    // already rearmed in the pre-fork task: the workload's
                    // parent is the trusted init from then on, and it arms
                    // the workload's death signal itself.
                    let armed_in_arm = stage == Stage::Capabilities && namespace.private_pid();
                    if !armed_in_arm {
                        rearm_parent_death(
                            fds.error_write,
                            stage,
                            parent_pid,
                            parent_tid,
                            namespace.controller_signal_probe_allowed(),
                        );
                    }
                }
                Stage::Chdir => {
                    if !view.task_executables.is_empty() {
                        let namespace = match view.namespace {
                            Some(namespace) => namespace,
                            None => fail(fds.error_write, stage, libc::ENOSYS),
                        };
                        if let Err(error) = enter_task_cwd(view.cwd, namespace) {
                            fail(fds.error_write, stage, error);
                        }
                    } else if libc::chdir(view.cwd.as_ptr()) < 0 {
                        fail(fds.error_write, stage, errno());
                    }
                    if let Some(mask) = view.umask {
                        libc::umask(mask);
                    }
                }
                Stage::NoNewPrivs => {
                    if libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                        fail(fds.error_write, stage, errno());
                    }
                    match libc::syscall(libc::SYS_prctl, libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) {
                        1 => {}
                        result if result < 0 => fail(fds.error_write, stage, errno()),
                        _ => fail(fds.error_write, stage, libc::EPERM),
                    }
                    if let Some((channel, guard)) = fds.supervisor.take() {
                        let owner = libc::getpid();
                        if let Err(error) = super::supervisor::enter(channel, parent_pid) {
                            fail(fds.error_write, stage, error);
                        }
                        if let Err(error) = super::seccomp::bind_supervisor(guard, owner) {
                            fail(fds.error_write, Stage::Seccomp, error);
                        }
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
                Stage::ResourceLimits => {
                    if !view.task_executables.is_empty() {
                        selected = match select_executable(view.task_executables) {
                            Ok(target) => {
                                if let Some(expected) = view.worker_interpreter {
                                    match fd_stat(target.fd) {
                                        Ok(stat) if !target.script && expected.matches(&stat) => {}
                                        Ok(_) => fail(fds.error_write, Stage::Exec, libc::ESTALE),
                                        Err(error) => fail(fds.error_write, Stage::Exec, error),
                                    }
                                }
                                // The kernel's shebang interpreter reopens the
                                // script by name. Only an exact file mount on
                                // the private scaffold makes that name stable.
                                if target.script
                                    && !view
                                        .namespace
                                        .is_some_and(|ns| ns.pins_script_path(target.path))
                                {
                                    if !view.script_interpret {
                                        fail(fds.error_write, Stage::ScriptPath, libc::EOPNOTSUPP);
                                    }
                                    // The policy explicitly trusts script
                                    // interpretation: launch the shebang
                                    // interpreter with the script as an
                                    // argument, exactly like a caller-written
                                    // "/bin/sh SCRIPT".
                                    Some(interpret_script(
                                        view,
                                        target,
                                        &fds,
                                        &mut interpreter_buf,
                                        &mut argument_buf,
                                        &mut interpreted_argv,
                                        &mut interpreted_len,
                                    ))
                                } else {
                                    Some(target)
                                }
                            }
                            Err(error) => fail(fds.error_write, Stage::Exec, error),
                        };
                    }
                    // Acquire the executable FD before tightening the limit.
                    // Do this before seccomp, which may deny prlimit64.
                    if let Some(limit) = view.open_files_max {
                        if let Err(error) = install_open_files_limit(limit) {
                            fail(fds.error_write, stage, error);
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
                        if let Some((channel, audited)) = view.denial_channel {
                            let image = libc::sock_fprog {
                                len: audited.len() as u16,
                                filter: audited.as_ptr().cast_mut(),
                            };
                            let listener = install_listener(&image);
                            if listener >= 0 {
                                let fd = listener as RawFd;
                                if let Err(error) =
                                    crate::network_bridge::send_listener_descriptor(channel, fd)
                                {
                                    fail(fds.error_write, stage, error);
                                }
                                if libc::close(fd) < 0 || libc::close(channel) < 0 {
                                    fail(fds.error_write, stage, errno());
                                }
                                continue;
                            }
                            // No filter installed. Report the failed attempt, then
                            // require the original kernel-only program before Ready.
                            let reason = errno();
                            if libc::write(channel, (&reason as *const i32).cast(), 4) != 4
                                || libc::close(channel) < 0
                            {
                                fail(fds.error_write, stage, errno());
                            }
                        }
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
                Stage::Go => read_byte(&fds, b'G', stage),
                Stage::CloseFds => close_fds(view, &fds, fd_directory.take()),
                Stage::Exec => {
                    if selected.is_none() && view.executable.to_bytes().first() != Some(&b'/') {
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
                    let path = match selected {
                        Some(target) if !target.script => {
                            let argv = if interpreted_len > 0 {
                                interpreted_argv.as_ptr()
                            } else {
                                view.argv.as_ptr()
                            };
                            libc::syscall(
                                libc::SYS_execveat,
                                target.fd,
                                c"".as_ptr(),
                                argv,
                                view.envp.as_ptr(),
                                libc::AT_EMPTY_PATH,
                            );
                            fail(fds.error_write, stage, errno());
                        }
                        Some(target) => target.path,
                        None => view.executable,
                    };
                    libc::execve(path.as_ptr(), view.argv.as_ptr(), view.envp.as_ptr());
                    fail(fds.error_write, stage, errno());
                }
                // Parent-only stages can never appear in SETUP_ORDER.
                _ => fail(fds.error_write, Stage::Protocol, libc::EINVAL),
            }
        }
        fail(fds.error_write, Stage::Protocol, libc::EIO);
    }
}

// Probe flags rather than kernel versions, including on vendor backports.
// Only EINVAL (unsupported flags) permits another installation attempt.
unsafe fn install_listener(program: &libc::sock_fprog) -> libc::c_long {
    // Linux 7.4 UAPI, not yet defined by the pinned libc crate.
    const RESTART_BEFORE_RECV: libc::c_ulong = 1 << 6;
    const WAIT: libc::c_ulong = libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
    for flags in [RESTART_BEFORE_RECV | WAIT, WAIT, 0] {
        let fd = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_NEW_LISTENER | flags,
                program as *const libc::sock_fprog,
            )
        };
        if fd >= 0 || flags == 0 || unsafe { errno() } != libc::EINVAL {
            return fd;
        }
    }
    -1
}

/// Launch a #! script through its shebang interpreter, as an explicit policy
/// opt-in. The interpreter is opened and fd-verified like any native
/// executable; the script itself is data the interpreter opens inside the
/// sandbox — the same trust shape as a caller-written "/bin/sh SCRIPT".
/// Everything lives on the stack: the child never allocates after the fork.
unsafe fn interpret_script<'a>(
    view: &ChildView<'_>,
    target: Executable<'_>,
    fds: &ChildFds<'_>,
    interpreter_buf: &'a mut [u8; 256],
    argument_buf: &'a mut [u8; 256],
    argv_out: &mut [*const libc::c_char; 512],
    argv_len: &mut usize,
) -> Executable<'a> {
    unsafe {
        let line = match read_shebang(target.path) {
            Ok(line) => line,
            Err(error) => fail(fds.error_write, Stage::ScriptPath, error),
        };
        // Kernel shebang semantics: "#!" then the interpreter as one word
        // (it must contain '/'), then optionally a single argument covering
        // the rest of the line up to the newline.
        let mut cursor = 2;
        while line
            .get(cursor)
            .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
        {
            cursor += 1;
        }
        let start = cursor;
        while line
            .get(cursor)
            .is_some_and(|byte| *byte != b' ' && *byte != b'\t' && *byte != b'\n')
        {
            cursor += 1;
        }
        let interpreter = &line[start..cursor];
        if interpreter.is_empty() || !interpreter.contains(&b'/') {
            fail(fds.error_write, Stage::ScriptPath, libc::EINVAL);
        }
        let mut end = cursor;
        while line.get(end).is_some_and(|byte| *byte != b'\n') {
            end += 1;
        }
        let argument = line[cursor..end].trim_ascii();
        interpreter_buf[..interpreter.len()].copy_from_slice(interpreter);
        let interpreter_cstr =
            match CStr::from_bytes_with_nul(&interpreter_buf[..=interpreter.len()]) {
                Ok(cstr) => cstr,
                Err(_) => fail(fds.error_write, Stage::ScriptPath, libc::EINVAL),
            };
        let opened = match open_executable(interpreter_cstr) {
            Ok(opened) => opened,
            Err(error) => fail(fds.error_write, Stage::Exec, error),
        };
        if opened.script {
            // Like the kernel: an interpreter that is itself a script is
            // never recursed into.
            fail(fds.error_write, Stage::ScriptPath, libc::ELOOP);
        }
        // argv becomes [interpreter, (shebang argument), script, argv[1..]].
        let mut count = 0_usize;
        argv_out[count] = interpreter_cstr.as_ptr().cast::<libc::c_char>();
        count += 1;
        if !argument.is_empty() {
            argument_buf[..argument.len()].copy_from_slice(argument);
            let argument_cstr = match CStr::from_bytes_with_nul(&argument_buf[..=argument.len()]) {
                Ok(cstr) => cstr,
                Err(_) => fail(fds.error_write, Stage::ScriptPath, libc::EINVAL),
            };
            argv_out[count] = argument_cstr.as_ptr().cast::<libc::c_char>();
            count += 1;
        }
        argv_out[count] = target.path.as_ptr();
        count += 1;
        // view.argv is null-terminated: index 0 is the original program and
        // the last entry is the null.
        let original = view.argv.len() - 1;
        if count + original > argv_out.len() - 1 {
            fail(fds.error_write, Stage::Exec, libc::E2BIG);
        }
        for source in &view.argv[1..original] {
            argv_out[count] = *source;
            count += 1;
        }
        argv_out[count] = core::ptr::null();
        *argv_len = count + 1;
        opened
    }
}

unsafe fn read_shebang(path: &CStr) -> Result<[u8; 256], i32> {
    unsafe {
        let fd = open_in_view(path, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY)?;
        let mut line = [0_u8; 256];
        let count = libc::read(fd, line.as_mut_ptr().cast(), line.len());
        let read_error = if count < 0 { errno() } else { 0 };
        libc::close(fd);
        if read_error != 0 {
            return Err(read_error);
        }
        if count < 2 || line[0] != b'#' || line[1] != b'!' {
            return Err(libc::EINVAL);
        }
        Ok(line)
    }
}

unsafe fn rearm_parent_death(
    error_write: RawFd,
    stage: Stage,
    parent_pid: libc::pid_t,
    parent_tid: libc::pid_t,
    check_thread: bool,
) {
    unsafe {
        if libc::syscall(
            libc::SYS_prctl,
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL,
            0,
            0,
            0,
        ) < 0
        {
            fail(error_write, stage, errno());
        }
        if libc::getppid() != parent_pid {
            fail(error_write, stage, libc::ESRCH);
        }
        if check_thread && libc::syscall(libc::SYS_tgkill, parent_pid, parent_tid, 0) < 0 {
            fail(error_write, stage, errno());
        }
    }
}

unsafe fn enter_task_cwd(
    path: &CStr,
    namespace: &super::namespace::NamespacePlan,
) -> Result<(), i32> {
    unsafe {
        let fd = open_in_view(path, libc::O_PATH | libc::O_DIRECTORY)?;
        let changed = libc::fchdir(fd);
        let error = errno();
        libc::close(fd);
        if changed < 0 {
            return Err(error);
        }
        let mut resolved = [0_u8; libc::PATH_MAX as usize];
        let count = libc::syscall(libc::SYS_getcwd, resolved.as_mut_ptr(), resolved.len());
        if count < 0 {
            return Err(errno());
        }
        if count == 0 || !namespace.authorizes_directory(&resolved[..count as usize - 1]) {
            return Err(libc::EACCES);
        }
        Ok(())
    }
}

struct Executable<'a> {
    fd: RawFd,
    path: &'a CStr,
    script: bool,
}

unsafe fn select_executable(candidates: &[CString]) -> Result<Executable<'_>, i32> {
    let mut denied = false;
    for path in candidates {
        let result = unsafe { open_executable(path) };
        match result {
            Ok(target) => return Ok(target),
            Err(libc::EACCES) => denied = true,
            Err(libc::ENOENT | libc::ENOTDIR | libc::ELOOP) => {}
            Err(error) => return Err(error),
        }
    }
    Err(if denied { libc::EACCES } else { libc::ENOENT })
}

unsafe fn open_executable(path: &CStr) -> Result<Executable<'_>, i32> {
    unsafe {
        let fd = open_in_view(path, libc::O_PATH)?;
        match inspect_executable(path, fd) {
            Ok(target) => Ok(target),
            Err(error) => {
                libc::close(fd);
                Err(error)
            }
        }
    }
}

unsafe fn inspect_executable(path: &CStr, fd: RawFd) -> Result<Executable<'_>, i32> {
    unsafe {
        let stat = fd_stat(fd)?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(libc::EACCES);
        }
        if libc::syscall(
            libc::SYS_faccessat2,
            fd,
            c"".as_ptr(),
            libc::X_OK,
            libc::AT_EACCESS | libc::AT_EMPTY_PATH,
        ) < 0
        {
            return Err(errno());
        }
        let script = is_script(path, &stat)?;
        Ok(Executable { fd, path, script })
    }
}

unsafe fn is_script(path: &CStr, pinned: &libc::stat) -> Result<bool, i32> {
    unsafe {
        let fd = match open_in_view(path, libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY) {
            Ok(fd) => fd,
            // An execute-only native binary can still be invoked by fd.
            Err(libc::EACCES) => return Ok(false),
            Err(error) => return Err(error),
        };
        let mut magic = [0_u8; 2];
        let result = fd_stat(fd).and_then(|stat| {
            if !same_object(pinned, &stat) {
                return Err(libc::ESTALE);
            }
            let count = libc::read(fd, magic.as_mut_ptr().cast(), magic.len());
            if count < 0 {
                Err(errno())
            } else {
                Ok(count == 2 && magic == *b"#!")
            }
        });
        libc::close(fd);
        result
    }
}

unsafe fn open_in_view(path: &CStr, flags: i32) -> Result<RawFd, i32> {
    // open_how with RESOLVE_NO_MAGICLINKS. Ordinary links resolve in the
    // installed root; no lookup starts at a retained host descriptor.
    let how = [(flags | libc::O_CLOEXEC) as u64, 0, 0x02];
    unsafe {
        let fd = libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how,
            size_of::<[u64; 3]>(),
        );
        if fd < 0 {
            return Err(errno());
        }
        let fd = fd as RawFd;
        if fd >= 3 {
            return Ok(fd);
        }
        let elevated = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3);
        let error = errno();
        libc::close(fd);
        if elevated < 0 {
            Err(error)
        } else {
            Ok(elevated)
        }
    }
}

unsafe fn fd_stat(fd: RawFd) -> Result<libc::stat, i32> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    unsafe {
        if libc::fstat(fd, stat.as_mut_ptr()) < 0 {
            return Err(errno());
        }
        Ok(stat.assume_init())
    }
}

fn same_object(left: &libc::stat, right: &libc::stat) -> bool {
    left.st_dev == right.st_dev && left.st_ino == right.st_ino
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

unsafe fn install_open_files_limit(limit: u64) -> Result<(), i32> {
    let requested = libc::rlimit64 {
        rlim_cur: limit,
        rlim_max: limit,
    };
    let mut actual = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            &requested,
            std::ptr::null_mut::<libc::rlimit64>(),
        ) < 0
        {
            return Err(errno());
        }
        if libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut actual,
        ) < 0
        {
            return Err(errno());
        }
    }
    if actual.rlim_cur != limit || actual.rlim_max != limit {
        return Err(libc::EIO);
    }
    Ok(())
}

fn mark_close_on_exec(_view: &ChildView<'_>) -> Result<(), i32> {
    #[cfg(test)]
    if let Some(error) = _view.close_range_errno {
        return Err(error);
    }
    // SAFETY: the fixed flags and ordered unsigned range are valid. Marking
    // the inherited FDs keeps them open through setup and the exec handshake.
    if unsafe { libc::syscall(libc::SYS_close_range, 3_u32, u32::MAX, CLOSE_RANGE_CLOEXEC) } < 0 {
        Err(unsafe { errno() })
    } else {
        Ok(())
    }
}

fn cloexec_unavailable(error: i32) -> bool {
    matches!(error, libc::ENOSYS | libc::EINVAL)
}

unsafe fn close_fds(
    view: &ChildView<'_>,
    fds: &ChildFds<'_>,
    fd_directory: Option<Result<OwnedFd, i32>>,
) {
    unsafe {
        // Marking CLOEXEC keeps the error pipe usable until execve succeeds.
        if let Err(error) = mark_close_on_exec(view) {
            // Valid arguments make EINVAL a missing-flag signal on old
            // kernels. Permission denials remain hard failures.
            if cloexec_unavailable(error) {
                let result = fd_directory
                    .unwrap_or_else(crate::kernel_compat::open_fd_directory)
                    .and_then(|directory| crate::kernel_compat::cloexec(directory.as_raw_fd()));
                if let Err(error) = result {
                    fail(fds.error_write, Stage::CloseFds, error);
                }
            } else {
                fail(fds.error_write, Stage::CloseFds, error);
            }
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

unsafe fn read_byte(fds: &ChildFds<'_>, expected: u8, stage: Stage) {
    unsafe {
        loop {
            let mut byte = 0_u8;
            let count = libc::read(fds.go_read, (&mut byte as *mut u8).cast(), 1);
            match count {
                1 if byte == expected => return,
                1 => fail(fds.error_write, stage, libc::EPROTO),
                0 => fail(fds.error_write, stage, libc::EPIPE),
                _ => {
                    let error = errno();
                    if error != libc::EINTR {
                        fail(fds.error_write, stage, error);
                    }
                }
            }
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
    fn execution_order_keeps_landlock_and_limits_before_seccomp_and_go_before_exec() {
        assert_eq!(
            SETUP_ORDER.map(|stage| stage as u32),
            [1, 2, 14, 13, 15, 18, 16, 19, 3, 4, 5, 20, 6, 7, 8, 9, 10]
        );
        assert_eq!(size_of::<ChildFailure>(), 8);
        assert_eq!(Stage::from_wire(21), Some(Stage::ProcfsMount));
    }
}
