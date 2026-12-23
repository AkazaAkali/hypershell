//! Parent-built classic BPF. The child only installs this immutable image.
//!
//! Native little-endian LP64 x86_64 and AArch64 use their own syscall tables.
//! Compat ABIs cannot borrow native decisions; x86_64 also rejects x32 numbers.

use super::LaunchError;
use crate::capabilities::NetMode;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::syscalls::{Abi, Action, SyscallPlan};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnixMode {
    Deny,
    Host,
}

const LOAD: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const JUMP: u16 = 0x05; // BPF_JMP | BPF_JA
const EQUAL: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const GREATER: u16 = 0x25;
const AT_LEAST: u16 = 0x35;
const HAS_BITS: u16 = 0x45;
const RETURN: u16 = 0x06;
const KILL: u32 = 0x8000_0000; // SECCOMP_RET_KILL_PROCESS
const ALLOW: u32 = 0x7fff_0000;
const DENY: u32 = 0x0005_0000 | libc::EPERM as u32;
const NO_SYSCALL: u32 = 0x0005_0000 | libc::ENOSYS as u32;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_NATIVE: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_NATIVE: u32 = 0xc000_00b7;
#[cfg(target_arch = "x86_64")]
const X32_BIT: u32 = 0x4000_0000;
// These constants are stable UAPI values, independent of installed headers.
// Reserve CLONE_NEWTIME's low bit too, even though legacy clone normally uses
// that byte as an exit signal. Standard SIGCHLD/thread flags remain available.
const CLONE_NAMESPACES: u32 = 0x0000_0080
    | 0x0002_0000
    | 0x0200_0000
    | 0x0400_0000
    | 0x0800_0000
    | 0x1000_0000
    | 0x2000_0000
    | 0x4000_0000;

// The factory runs after fork. Keep construction allocation-free.
pub(super) fn install_factory_filter() -> bool {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return false;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut filter = [
            instruction(LOAD, 0, 0, 4),
            instruction(EQUAL, 1, 0, AUDIT_ARCH_NATIVE),
            instruction(RETURN, 0, 0, KILL),
            instruction(LOAD, 0, 0, 0),
            instruction(EQUAL, 6, 0, libc::SYS_recvfrom as u32),
            instruction(EQUAL, 5, 0, libc::SYS_socket as u32),
            instruction(EQUAL, 4, 0, libc::SYS_sendmsg as u32),
            instruction(EQUAL, 3, 0, libc::SYS_close as u32),
            instruction(EQUAL, 2, 0, libc::SYS_exit as u32),
            instruction(EQUAL, 1, 0, libc::SYS_exit_group as u32),
            instruction(RETURN, 0, 0, KILL),
            instruction(RETURN, 0, 0, ALLOW),
        ];
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                && libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    0,
                    &program,
                ) == 0
        }
    }
}

pub(super) fn compile(
    net_mode: NetMode,
    ingress: bool,
    allow_unix_socket_clients: bool,
    needs_truncate_compensation: bool,
    interactive: bool,
    syscalls: &SyscallPlan,
) -> Result<Vec<libc::sock_filter>, LaunchError> {
    if net_mode == NetMode::Restricted {
        return Err(LaunchError::Unsupported(
            "network restricted enforcement requires the future network backend",
        ));
    }
    syscalls
        .validate_for_linux()
        .map_err(LaunchError::Unsupported)?;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let kill_action = KILL;
        // SAFETY: GET_ACTION_AVAIL reads the address of one live u32.
        if unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_GET_ACTION_AVAIL,
                0_u32,
                &kill_action,
            )
        } < 0
        {
            return Err(LaunchError::Unsupported(
                "kernel does not expose the required seccomp KILL_PROCESS action",
            ));
        }
        let unix_mode = if net_mode == NetMode::Proxy && allow_unix_socket_clients {
            UnixMode::Host
        } else if matches!(net_mode, NetMode::None | NetMode::Proxy) {
            UnixMode::Deny
        } else {
            UnixMode::Host
        };
        Ok(build_with_plan(
            // Both paths have only loopback. Unix clients stay independently gated.
            if net_mode == NetMode::None && ingress {
                NetMode::Proxy
            } else {
                net_mode
            },
            unix_mode,
            needs_truncate_compensation,
            // SAFETY: getpid is parent-only and cannot fail.
            unsafe { libc::getpid() } as u32,
            // Runtime must retain this process group while jobs are running.
            unsafe { libc::getpgrp() } as u32,
            interactive,
            syscalls,
        ))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (needs_truncate_compensation, interactive, syscalls);
        Err(LaunchError::Unsupported(
            "seccomp execution supports native x86_64 or AArch64",
        ))
    }
}

// The supervisor PID only exists after clone. Build its short signal guard
// in the parent, then bind the four argument comparisons in the child's copy.
pub(super) fn supervisor_guard(action: Action) -> Result<Vec<libc::sock_filter>, LaunchError> {
    let mut guard = vec![instruction(LOAD, 0, 0, 0), instruction(RETURN, 0, 0, ALLOW)];
    protect_process(&mut guard, i32::MAX as u32, deny_action(action))?;
    Ok(guard)
}

pub(super) fn bind_supervisor(guard: &mut [libc::sock_filter], pid: i32) -> Result<(), i32> {
    let mut bound = 0;
    for op in guard
        .iter_mut()
        .filter(|op| op.code == EQUAL && op.k == i32::MAX as u32)
    {
        op.k = pid as u32;
        bound += 1;
    }
    if bound != 4 || pid <= 1 {
        return Err(libc::EINVAL);
    }
    let program = libc::sock_fprog {
        len: guard.len() as u16,
        filter: guard.as_mut_ptr(),
    };
    if unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0,
            &program,
        )
    } < 0
    {
        return Err(unsafe { *libc::__errno_location() });
    }
    Ok(())
}

fn deny_action(action: Action) -> u32 {
    match action {
        Action::Errno => DENY,
        Action::KillProcess => KILL,
    }
}

fn protect_process(
    program: &mut Vec<libc::sock_filter>,
    pid: u32,
    ordinary_action: u32,
) -> Result<(), LaunchError> {
    if pid <= 1 || pid > i32::MAX as u32 {
        return Err(LaunchError::InvalidPlan(
            "invalid protected template PID".into(),
        ));
    }
    if !program
        .last()
        .is_some_and(|op| op.code == RETURN && op.k == ALLOW)
    {
        return Err(LaunchError::InvalidPlan(
            "invalid compiled filter terminator".into(),
        ));
    }
    program.truncate(program.len() - 1);
    let first = program.len();
    for number in [
        libc::SYS_kill,
        libc::SYS_rt_sigqueueinfo,
        libc::SYS_tgkill,
        libc::SYS_rt_tgsigqueueinfo,
    ] {
        argument_rule(program, number, 0, EQUAL, pid);
    }
    encode_ordinary_action(&mut program[first..], ordinary_action);
    program.push(instruction(RETURN, 0, 0, ALLOW));
    Ok(())
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn build_with_plan(
    net: NetMode,
    unix: UnixMode,
    needs_truncate_compensation: bool,
    runtime_pid: u32,
    runtime_pgid: u32,
    interactive: bool,
    plan: &SyscallPlan,
) -> Vec<libc::sock_filter> {
    let abi = Abi::native().expect("native Linux ABI checked before filter build");
    let mut program = vec![
        instruction(LOAD, 0, 0, 4), // seccomp_data.arch
        instruction(EQUAL, 1, 0, AUDIT_ARCH_NATIVE),
        instruction(RETURN, 0, 0, KILL),
        instruction(LOAD, 0, 0, 0), // seccomp_data.nr
    ];
    #[cfg(target_arch = "x86_64")]
    program.extend([
        instruction(HAS_BITS, 0, 1, X32_BIT),
        instruction(RETURN, 0, 0, KILL),
        // Reject historical x32 numbers even without __X32_SYSCALL_BIT.
        instruction(AT_LEAST, 0, 2, 512),
        instruction(GREATER, 1, 0, 547),
        instruction(RETURN, 0, 0, KILL),
    ]);
    deny_unknown_syscalls(&mut program, abi);

    let mut ordinary_denials = plan.denied_numbers(abi);
    // Only a leased terminal implicitly grants job control. Job restrictions win.
    if !plan.session_allowed("setpgid", interactive) {
        ordinary_denials.insert(libc::SYS_setpgid as u32);
    }
    if needs_truncate_compensation {
        ordinary_denials.extend([libc::SYS_truncate as u32, libc::SYS_ftruncate as u32]);
    }
    for &number in &ordinary_denials {
        deny_syscall(&mut program, number, DENY);
    }
    // Both character (0020000) and block (0060000) device modes carry
    // S_IFCHR's bit. Ordinary files, FIFOs and socket nodes do not. Keep the
    // device-creation boundary even when the optional Landlock layer is off.
    argument_rule(&mut program, libc::SYS_mknodat, 2, HAS_BITS, libc::S_IFCHR);
    #[cfg(target_arch = "x86_64")]
    argument_rule(&mut program, libc::SYS_mknod, 1, HAS_BITS, libc::S_IFCHR);
    if needs_truncate_compensation {
        // Before ABI 3 even O_RDONLY|O_TRUNC changes a read-only file without
        // requiring WRITE_FILE. The openat2 pointer-based variant is handled
        // by the compatibility fallback after ordinary argument rules.
        #[cfg(target_arch = "x86_64")]
        argument_rule(
            &mut program,
            libc::SYS_open,
            1,
            HAS_BITS,
            libc::O_TRUNC as u32,
        );
        argument_rule(
            &mut program,
            libc::SYS_openat,
            2,
            HAS_BITS,
            libc::O_TRUNC as u32,
        );
    }
    argument_rule(&mut program, libc::SYS_clone, 0, HAS_BITS, CLONE_NAMESPACES);
    // Kernel pid_t/int/unsigned-int parameters discard the high 32 bits.
    // Comparing the complete u64 would let a caller choose a different high
    // word while the kernel still receives -1 or the forbidden ioctl number.
    for number in [libc::SYS_kill, libc::SYS_rt_sigqueueinfo] {
        if interactive {
            argument_rule(&mut program, number, 0, EQUAL, u32::MAX);
            argument_rule(&mut program, number, 0, EQUAL, runtime_pgid.wrapping_neg());
        } else {
            argument_rule(&mut program, number, 0, EQUAL, 0);
            argument_rule(&mut program, number, 0, HAS_BITS, 0x8000_0000);
        }
        argument_rule(&mut program, number, 0, EQUAL, runtime_pid);
    }
    for number in [libc::SYS_tgkill, libc::SYS_rt_tgsigqueueinfo] {
        argument_rule(&mut program, number, 0, EQUAL, runtime_pid);
        for argument in [0, 1] {
            argument_rule(&mut program, number, argument, EQUAL, u32::MAX);
        }
    }
    // These same-UID controls accept TIDs, including Runtime/template helper
    // threads that are not known when the filter is compiled. Only target 0
    // is provably the caller; enumerating protected PIDs cannot close this gap.
    for number in [
        libc::SYS_prlimit64,
        libc::SYS_sched_setparam,
        libc::SYS_sched_setscheduler,
        libc::SYS_sched_setaffinity,
        libc::SYS_sched_setattr,
    ] {
        argument_allowlist(&mut program, number, 0, &[0]);
    }
    // Linux UAPI PRIO_PROCESS is 0; libc exposes it as u32 on GNU and i32
    // on musl. Keep a fixed u32 for the BPF argument encoding.
    const PRIO_PROCESS: u32 = 0;
    // who=0 also means the caller's group/UID under other selectors, so both
    // arguments must be constrained. IOPRIO_WHO_PROCESS is stable Linux UAPI.
    for (number, process) in [
        (libc::SYS_setpriority, PRIO_PROCESS),
        (libc::SYS_ioprio_set, 1u32),
    ] {
        argument_allowlist(&mut program, number, 0, &[process]);
        argument_allowlist(&mut program, number, 1, &[0]);
    }
    // Async FD ownership is another signal-sending interface: F_SETOWN can
    // aim a pipe's SIGIO at Runtime without using kill. F_SETOWN_EX and the
    // socket ioctl equivalents take pointers, so rejecting the operations is
    // necessary rather than trusting mutable userspace target structures.
    for command in [8, 10, 15] {
        // F_SETOWN, F_SETSIG, F_SETOWN_EX (stable native Linux UAPI values).
        argument_rule(&mut program, libc::SYS_fcntl, 1, EQUAL, command);
    }
    // Stdio may already have an external async owner. Keep normal F_SETFL
    // (e.g. O_NONBLOCK), while preventing activation of inherited ownership.
    program.extend([
        instruction(EQUAL, 0, 5, libc::SYS_fcntl as u32),
        instruction(LOAD, 0, 0, 24), // arg1: command
        instruction(EQUAL, 0, 3, 4), // F_SETFL
        instruction(LOAD, 0, 0, 32), // arg2: flags
        instruction(HAS_BITS, 0, 1, libc::O_ASYNC as u32),
        instruction(RETURN, 0, 0, DENY),
        instruction(LOAD, 0, 0, 0),
    ]);
    for request in [0x5412, 0x541c, 0x5452, 0x8901, 0x8902] {
        // TIOCSTI, TIOCLINUX, FIOASYNC, FIOSETOWN, SIOCSPGRP.
        argument_rule(&mut program, libc::SYS_ioctl, 1, EQUAL, request);
    }
    if net == NetMode::None {
        // Default-deny every external address family, including families not
        // known to this version of the compiler. Unix clients are controlled
        // independently below; the explicit offline policy also uses unix=deny.
        argument_allowlist(&mut program, libc::SYS_socket, 0, &[libc::AF_UNIX as u32]);
    }
    if net == NetMode::Proxy {
        // IP sockets reach the isolated-loopback proxy bridge. AF_UNIX is
        // included only for the explicit sandboxed-agent IPC opt-in.
        let mut families = vec![libc::AF_INET as u32, libc::AF_INET6 as u32];
        if unix == UnixMode::Host {
            families.push(libc::AF_UNIX as u32);
        }
        argument_allowlist(&mut program, libc::SYS_socket, 0, &families);
    }
    if matches!(net, NetMode::None | NetMode::Proxy) || unix == UnixMode::Deny {
        // A datagram pair can change its peer or use sendto/sendmsg to reach
        // an external Unix service. Only connected, fixed-peer IPC is kept.
        argument_allowlist(
            &mut program,
            libc::SYS_socketpair,
            0,
            &[libc::AF_UNIX as u32],
        );
        let types: Vec<u32> = [libc::SOCK_STREAM, libc::SOCK_SEQPACKET]
            .into_iter()
            .flat_map(|kind| {
                [
                    0,
                    libc::SOCK_CLOEXEC,
                    libc::SOCK_NONBLOCK,
                    libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                ]
                .into_iter()
                .map(move |flags| (kind | flags) as u32)
            })
            .collect();
        argument_allowlist(&mut program, libc::SYS_socketpair, 1, &types);
    }
    if unix == UnixMode::Deny {
        argument_rule(
            &mut program,
            libc::SYS_socket,
            0,
            EQUAL,
            libc::AF_UNIX as u32,
        );
    }
    // These pointer-based calls cannot be inspected in classic BPF. ENOSYS
    // lets libc fall back to the argument-checked legacy clone/openat paths.
    // An explicit/fixed unconditional denial wins and removes that stub.
    for number in
        SyscallPlan::compatibility_numbers(abi, needs_truncate_compensation, &ordinary_denials)
    {
        deny_syscall(&mut program, number, NO_SYSCALL);
    }
    encode_ordinary_action(&mut program, deny_action(plan.action()));
    program.push(instruction(RETURN, 0, 0, ALLOW));
    program
}

/// Route only EPERM returns through a common tail. Reload nr because
/// argument predicates leave an argument in the accumulator. All jumps in
/// the original filter keep their offsets, including the ABI kill guards.
pub(super) fn with_denial_audit(program: &[libc::sock_filter]) -> Vec<libc::sock_filter> {
    let mut audited = program.to_vec();
    let tail = program.len();
    for (index, op) in audited.iter_mut().enumerate() {
        if op.code == RETURN && op.k == DENY {
            *op = instruction(JUMP, 0, 0, (tail - index - 1) as u32);
        }
    }
    audited.push(instruction(LOAD, 0, 0, 0));
    for (number, _, _) in crate::syscalls::audited_rules() {
        deny_syscall(&mut audited, number, libc::SECCOMP_RET_USER_NOTIF);
    }
    audited.push(instruction(RETURN, 0, 0, DENY));
    audited
}

/// Append explicitly selected socket restrictions after the existing denials.
pub(super) fn socket_rules(
    program: &mut Vec<libc::sock_filter>,
    action: Action,
    policy: &hypershell_policy::v1::LinuxSocketPolicy,
) -> Result<(), LaunchError> {
    if !program
        .last()
        .is_some_and(|op| op.code == RETURN && op.k == ALLOW)
    {
        return Err(LaunchError::InvalidPlan(
            "invalid compiled filter terminator".into(),
        ));
    }
    program.pop();
    let first = program.len();
    if let Some(families) = &policy.allowed_families {
        use hypershell_policy::v1::SocketFamily;
        let families: Vec<u32> = families
            .iter()
            .map(|family| match family {
                SocketFamily::Unix => libc::AF_UNIX,
                SocketFamily::Inet => libc::AF_INET,
                SocketFamily::Inet6 => libc::AF_INET6,
                SocketFamily::Netlink => libc::AF_NETLINK,
            } as u32)
            .collect();
        for number in [libc::SYS_socket, libc::SYS_socketpair] {
            argument_allowlist(program, number, 0, &families);
        }
    }
    // Both calls enter sock_create before socketpair support is checked.
    // Native int low words match Linux. Keep Netlink RAW and ordinary IPC;
    // unsupported type bits retain the kernel's normal validation/error.
    for number in [libc::SYS_socket, libc::SYS_socketpair] {
        if policy.deny_inet_raw {
            program.extend([
                instruction(EQUAL, 0, 9, number as u32),
                instruction(LOAD, 0, 0, 16),
                instruction(EQUAL, 1, 0, libc::AF_INET as u32),
                instruction(EQUAL, 0, 6, libc::AF_INET6 as u32),
                instruction(LOAD, 0, 0, 24),
                instruction(EQUAL, 3, 0, libc::SOCK_RAW as u32),
                instruction(EQUAL, 2, 0, (libc::SOCK_RAW | libc::SOCK_CLOEXEC) as u32),
                instruction(EQUAL, 1, 0, (libc::SOCK_RAW | libc::SOCK_NONBLOCK) as u32),
                instruction(
                    EQUAL,
                    0,
                    1,
                    (libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u32,
                ),
                instruction(RETURN, 0, 0, DENY),
                instruction(LOAD, 0, 0, 0),
            ]);
        }
        // Linux 5.10 __sock_create converts INET + SOCK_PACKET (UAPI 10)
        // to PF_PACKET. Cover that legacy alias as well as direct AF_PACKET.
        if policy.deny_legacy_inet_packet {
            program.extend([
                instruction(EQUAL, 0, 8, number as u32),
                instruction(LOAD, 0, 0, 16),
                instruction(EQUAL, 0, 6, libc::AF_INET as u32),
                instruction(LOAD, 0, 0, 24),
                instruction(EQUAL, 3, 0, 10),
                instruction(EQUAL, 2, 0, (10 | libc::SOCK_CLOEXEC) as u32),
                instruction(EQUAL, 1, 0, (10 | libc::SOCK_NONBLOCK) as u32),
                instruction(
                    EQUAL,
                    0,
                    1,
                    (10 | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u32,
                ),
                instruction(RETURN, 0, 0, DENY),
                instruction(LOAD, 0, 0, 0),
            ]);
        }
    }
    encode_ordinary_action(
        &mut program[first..],
        match action {
            Action::Errno => DENY,
            Action::KillProcess => KILL,
        },
    );
    program.push(instruction(RETURN, 0, 0, ALLOW));
    Ok(())
}

fn encode_ordinary_action(program: &mut [libc::sock_filter], action: u32) {
    for op in program
        .iter_mut()
        .filter(|op| op.code == RETURN && op.k == DENY)
    {
        op.k = action;
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn deny_unknown_syscalls(program: &mut Vec<libc::sock_filter>, abi: Abi) {
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for &(number, _) in abi.catalog() {
        match ranges.last_mut() {
            Some((_, end)) if *end + 1 == number => *end = number,
            _ => ranges.push((number, number)),
        }
    }
    let first = program.len();
    for (start, end) in ranges {
        program.push(instruction(AT_LEAST, 0, 2, start));
        program.push(instruction(GREATER, 1, 0, end));
        program.push(instruction(JUMP, 0, 0, 0)); // Known: continue to deny rules.
    }
    program.push(instruction(RETURN, 0, 0, NO_SYSCALL));
    let continuation = program.len();
    for index in (first + 2..continuation).step_by(3) {
        program[index].k = (continuation - index - 1) as u32;
    }
}

fn instruction(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

fn deny_syscall(program: &mut Vec<libc::sock_filter>, number: u32, action: u32) {
    program.push(instruction(EQUAL, 0, 1, number));
    program.push(instruction(RETURN, 0, 0, action));
}

fn argument_rule(
    program: &mut Vec<libc::sock_filter>,
    number: libc::c_long,
    argument: u32,
    comparison: u16,
    value: u32,
) {
    program.extend([
        instruction(EQUAL, 0, 3, number as u32),
        instruction(LOAD, 0, 0, 16 + argument * 8),
        instruction(comparison, 0, 1, value),
        instruction(RETURN, 0, 0, DENY),
        instruction(LOAD, 0, 0, 0),
    ]);
}

// Compare only the native int low word, exactly as the socket syscalls do.
// A match resumes the full program instead of granting an early ALLOW, so
// later independent rules remain effective.
fn argument_allowlist(
    program: &mut Vec<libc::sock_filter>,
    number: libc::c_long,
    argument: u32,
    allowed: &[u32],
) {
    let count = u8::try_from(allowed.len()).expect("small fixed syscall argument allowlist");
    assert!(count <= u8::MAX - 2);
    program.push(instruction(EQUAL, 0, count + 2, number as u32));
    program.push(instruction(LOAD, 0, 0, 16 + argument * 8));
    for (index, value) in allowed.iter().enumerate() {
        program.push(instruction(EQUAL, count - index as u8, 0, *value));
    }
    program.push(instruction(RETURN, 0, 0, DENY));
    program.push(instruction(LOAD, 0, 0, 0));
}

#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
mod tests {
    use super::*;
    use crate::syscalls::Preset;

    fn build_with_session(
        net: NetMode,
        unix: UnixMode,
        needs_truncate_compensation: bool,
        runtime_pid: u32,
        runtime_pgid: u32,
        interactive: bool,
    ) -> Vec<libc::sock_filter> {
        build_with_plan(
            net,
            unix,
            needs_truncate_compensation,
            runtime_pid,
            runtime_pgid,
            interactive,
            &SyscallPlan::default(),
        )
    }

    fn build(net: NetMode, unix: UnixMode, abi: u32, runtime_pid: u32) -> Vec<libc::sock_filter> {
        build_with_session(net, unix, abi < 3, runtime_pid, 4243, false)
    }

    // Interpret precisely the instruction subset emitted above, with actual
    // seccomp_data offsets. Bounds/jump mistakes fail tests before installation.
    fn evaluate(program: &[libc::sock_filter], arch: u32, number: u32, args: [u64; 6]) -> u32 {
        let mut data = [0_u8; 64];
        data[..4].copy_from_slice(&number.to_ne_bytes());
        data[4..8].copy_from_slice(&arch.to_ne_bytes());
        for (index, argument) in args.iter().enumerate() {
            data[16 + index * 8..24 + index * 8].copy_from_slice(&argument.to_ne_bytes());
        }
        let mut accumulator = 0;
        let mut position = 0;
        for _ in 0..program.len() {
            let op = &program[position];
            match op.code {
                LOAD => {
                    let offset = op.k as usize;
                    accumulator = u32::from_ne_bytes(data[offset..offset + 4].try_into().unwrap());
                }
                RETURN => return op.k,
                JUMP => position += op.k as usize,
                EQUAL | GREATER | AT_LEAST | HAS_BITS => {
                    let matched = match op.code {
                        EQUAL => accumulator == op.k,
                        GREATER => accumulator > op.k,
                        AT_LEAST => accumulator >= op.k,
                        HAS_BITS => accumulator & op.k != 0,
                        _ => unreachable!(),
                    };
                    position += usize::from(if matched { op.jt } else { op.jf });
                }
                _ => panic!("unsupported BPF instruction {}", op.code),
            }
            position += 1;
        }
        panic!("BPF did not terminate");
    }

    fn action(program: &[libc::sock_filter], number: libc::c_long, args: [u64; 6]) -> u32 {
        evaluate(program, AUDIT_ARCH_NATIVE, number as u32, args)
    }

    #[test]
    fn audit_tail_preserves_non_selected_actions_and_allows() {
        for net in [NetMode::None, NetMode::Proxy, NetMode::Host] {
            let original = build(net, UnixMode::Deny, 2, 1234);
            let audited = with_denial_audit(&original);
            let selected: std::collections::BTreeSet<_> =
                crate::syscalls::audited_rules().map(|r| r.0).collect();
            assert_eq!(selected.len(), 17);
            for nr in (0..550).chain([u32::MAX, 0x40000001]) {
                for args in [
                    [0; 6],
                    [u64::MAX; 6],
                    [1234, 1, 0, 0, 0, 0],
                    [2, 3, 1, 0, 0, 0],
                    [1, 1, 0, 0, 0, 0],
                ] {
                    let expected = evaluate(&original, AUDIT_ARCH_NATIVE, nr, args);
                    let expected = if expected == DENY && selected.contains(&nr) {
                        libc::SECCOMP_RET_USER_NOTIF
                    } else {
                        expected
                    };
                    assert_eq!(
                        evaluate(&audited, AUDIT_ARCH_NATIVE, nr, args),
                        expected,
                        "nr={nr} args={args:?}"
                    );
                    assert_eq!(evaluate(&audited, 0, nr, args), KILL);
                }
            }
        }
    }

    #[test]
    fn explicit_default_exceptions_preserve_guards_and_job_denials() {
        let names = [
            "setuid",
            "setreuid",
            "setresuid",
            "setfsuid",
            "setgid",
            "setregid",
            "setresgid",
            "setfsgid",
            "setgroups",
            "kcmp",
            "process_madvise",
            "process_mrelease",
            "quotactl_fd",
            "open_tree_attr",
        ];
        for action_value in ["errno", "kill_process"] {
            let mut value = serde_json::to_value(SyscallPlan::default()).unwrap();
            value["action"] = action_value.into();
            value["linux_policy"] = serde_json::json!({"allow_from_default":names});
            let mut plan: SyscallPlan = serde_json::from_value(value).unwrap();
            plan.validate_for_linux().unwrap();
            let compile = |plan: &SyscallPlan| {
                build_with_plan(
                    NetMode::Host,
                    UnixMode::Host,
                    false,
                    4242,
                    4242,
                    false,
                    plan,
                )
            };
            let program = compile(&plan);
            let abi = Abi::native().unwrap();
            for name in names {
                assert_eq!(
                    evaluate(
                        &program,
                        AUDIT_ARCH_NATIVE,
                        abi.number(name).unwrap(),
                        [0; 6]
                    ),
                    ALLOW,
                    "{name}"
                );
            }
            let deny = if action_value == "errno" { DENY } else { KILL };
            assert_eq!(action(&program, libc::SYS_mount, [0; 6]), deny);
            assert_eq!(action(&program, libc::SYS_setpgid, [0; 6]), deny);
            assert_eq!(action(&program, libc::SYS_setsid, [0; 6]), deny);
            assert_eq!(action(&program, libc::SYS_clone3, [0; 6]), NO_SYSCALL);
            assert_eq!(
                evaluate(&program, AUDIT_ARCH_NATIVE, 1000, [0; 6]),
                NO_SYSCALL
            );
            assert_eq!(evaluate(&program, 0, 1000, [0; 6]), KILL);
            #[cfg(target_arch = "x86_64")]
            assert_eq!(
                evaluate(&program, AUDIT_ARCH_NATIVE, X32_BIT | 1000, [0; 6]),
                KILL
            );
            plan.apply_job_additional_deny(
                &["setuid".into(), "setfsuid".into(), "setfsgid".into()].into(),
            );
            for number in [libc::SYS_setuid, libc::SYS_setfsuid, libc::SYS_setfsgid] {
                assert_eq!(action(&compile(&plan), number, [0; 6]), deny);
            }
        }
    }

    #[test]
    fn default_linux_options_do_not_change_filter_or_digest() {
        let original = SyscallPlan::default();
        let mut value = serde_json::to_value(&original).unwrap();
        value["linux_policy"] = serde_json::json!({"allow_from_default":[]});
        let explicit: SyscallPlan = serde_json::from_value(value).unwrap();
        let compile = |plan: &SyscallPlan| {
            build_with_plan(
                NetMode::Host,
                UnixMode::Host,
                false,
                4242,
                4242,
                false,
                plan,
            )
            .iter()
            .map(|op| (op.code, op.jt, op.jf, op.k))
            .collect::<Vec<_>>()
        };
        assert_eq!(compile(&original), compile(&explicit));
        assert_eq!(
            original.effective_digest(false),
            explicit.effective_digest(false)
        );
    }

    #[test]
    fn installed_exceptions_allow_same_identity_but_not_privilege_gain() {
        use hypershell_policy::v1::{LinuxSocketPolicy, SocketFamily};
        let root = unsafe { libc::geteuid() } == 0;
        for enabled in [false, true] {
            let mut plan = SyscallPlan::default();
            if enabled {
                plan.set_linux_policy(
                    &serde_json::from_value(serde_json::json!({
                        "allow_from_default": ["setuid", "setgid", "setfsuid", "setfsgid"]
                    }))
                    .unwrap(),
                )
                .unwrap();
            }
            let mut program = build_with_plan(
                NetMode::Host,
                UnixMode::Host,
                false,
                unsafe { libc::getpid() } as u32,
                0,
                false,
                &plan,
            );
            socket_rules(
                &mut program,
                Action::Errno,
                &LinuxSocketPolicy {
                    allowed_families: Some(vec![
                        SocketFamily::Unix,
                        SocketFamily::Inet,
                        SocketFamily::Inet6,
                        SocketFamily::Netlink,
                    ]),
                    deny_inet_raw: true,
                    deny_legacy_inet_packet: true,
                },
            )
            .unwrap();
            let filter = libc::sock_fprog {
                len: program.len() as u16,
                filter: program.as_mut_ptr(),
            };
            // No Rust allocation after fork. Identity changes affect only this
            // disposable child; ordinary users retain their existing identity.
            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child == 0 {
                unsafe {
                    if root
                        && (libc::syscall(libc::SYS_setgroups, 0, 0) != 0
                            || libc::syscall(libc::SYS_setresgid, 65534, 65534, 65534) != 0
                            || libc::syscall(libc::SYS_setresuid, 65534, 65534, 65534) != 0)
                    {
                        libc::_exit(10);
                    }
                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                        || libc::syscall(libc::SYS_seccomp, 1, 0, &filter) != 0
                    {
                        libc::_exit(11);
                    }
                    for (number, id) in [
                        (libc::SYS_setuid, libc::getuid()),
                        (libc::SYS_setgid, libc::getgid()),
                    ] {
                        let result = libc::syscall(number, id);
                        if enabled {
                            if result != 0 {
                                libc::_exit(12);
                            }
                        } else if result != -1 || *libc::__errno_location() != libc::EPERM {
                            libc::_exit(13);
                        }
                    }
                    for (number, id) in [
                        (libc::SYS_setfsuid, libc::getuid()),
                        (libc::SYS_setfsgid, libc::getgid()),
                    ] {
                        let previous = libc::syscall(number, id);
                        if enabled {
                            // These calls return the previous ID even on failure.
                            // An invalid ID queries the unchanged filesystem ID.
                            if previous != libc::c_long::from(id)
                                || libc::syscall(number, if id == 0 { 1_u32 } else { 0_u32 })
                                    != previous
                                || libc::syscall(number, u32::MAX) != previous
                                || libc::syscall(number, id) != previous
                            {
                                libc::_exit(16);
                            }
                        } else if previous != -1 || *libc::__errno_location() != libc::EPERM {
                            libc::_exit(17);
                        }
                    }
                    if libc::syscall(libc::SYS_setuid, 0) != -1
                        || *libc::__errno_location() != libc::EPERM
                    {
                        libc::_exit(14);
                    }
                    if libc::syscall(libc::SYS_socket, 38, 5, 0) != -1
                        || *libc::__errno_location() != libc::EPERM
                    {
                        libc::_exit(15);
                    }
                    libc::_exit(0);
                }
            }
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
            assert_eq!(status, 0, "enabled={enabled} wait status={status}");
        }
    }

    #[test]
    fn all_blocked_syscalls_are_eperm_and_basic_calls_are_allowed() {
        let program = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        for number in SyscallPlan::default().denied_numbers(Abi::native().unwrap()) {
            assert_eq!(
                evaluate(&program, AUDIT_ARCH_NATIVE, number, [0; 6]),
                DENY,
                "{number}"
            );
        }
        assert_eq!(action(&program, libc::SYS_setpgid, [0; 6]), DENY);
        for number in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_execve,
            libc::SYS_exit_group,
            libc::SYS_landlock_create_ruleset,
            libc::SYS_landlock_restrict_self,
            libc::SYS_seccomp,
        ] {
            assert_eq!(action(&program, number, [0; 6]), ALLOW, "{number}");
        }
        assert!(program.len() < 4096);
        assert!(!program
            .iter()
            .any(|op| op.code == RETURN && op.k == 0x7fc0_0000));
    }

    #[test]
    fn clone_filter_protects_template_and_runtime_with_high_word_aliases() {
        let mut program = build(NetMode::None, UnixMode::Deny, 3, 4242);
        protect_process(&mut program, 4343, DENY).unwrap();
        for target in [4242, 4343] {
            for high in [0, 1, u32::MAX] {
                let args = [(u64::from(high) << 32) | target, 1, 0, 0, 0, 0];
                for number in [
                    libc::SYS_kill,
                    libc::SYS_rt_sigqueueinfo,
                    libc::SYS_tgkill,
                    libc::SYS_rt_tgsigqueueinfo,
                    libc::SYS_prlimit64,
                ] {
                    assert_eq!(action(&program, number, args), DENY, "{number}");
                }
            }
        }
        assert_eq!(
            action(&program, libc::SYS_kill, [4444, 0, 0, 0, 0, 0]),
            ALLOW
        );
        assert_eq!(action(&program, libc::SYS_write, [0; 6]), ALLOW);
        assert!(program.len() < 4096);
        assert!(protect_process(&mut program, 0, DENY).is_err());
    }

    #[test]
    fn incompatible_and_unknown_architectures_cannot_borrow_native_decisions() {
        let program = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        for arch in [
            0x4000_0003, // i386
            0x4000_0028, // AArch32
            0xc000_003e, // x86_64
            0xc000_00b7, // AArch64 little endian
            0x8000_00b7, // AArch64 big endian
            0,
            u32::MAX,
        ] {
            if arch != AUDIT_ARCH_NATIVE {
                for number in [0, libc::SYS_write as u32, libc::SYS_execve as u32] {
                    assert_eq!(evaluate(&program, arch, number, [0; 6]), KILL);
                }
            }
        }
    }

    // Install the actual production image in a fixed fork child. All storage
    // and the fprog are prepared before fork; the child neither allocates nor
    // locks, unwinds, or returns through Rust destructors.
    fn installed_program_status(
        program: &[libc::sock_filter],
        workload: impl FnOnce() -> i32,
    ) -> i32 {
        let fprog = libc::sock_fprog {
            len: u16::try_from(program.len()).unwrap(),
            filter: program.as_ptr().cast_mut(),
        };
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the child uses only the bounded raw operations below and
        // _exit. The parent waits for exactly this child, not unrelated jobs.
        let pid = unsafe { libc::fork() };
        assert!(
            pid >= 0,
            "guard test fork: {}",
            std::io::Error::last_os_error()
        );
        if pid == 0 {
            unsafe {
                if libc::setrlimit(libc::RLIMIT_CORE, &no_core) < 0 {
                    libc::_exit(80);
                }
                if libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                    libc::_exit(81);
                }
                if libc::syscall(libc::SYS_seccomp, 1_u32, 0_u32, &fprog) < 0 {
                    libc::_exit(82);
                }
                libc::_exit(workload());
            }
        }
        let mut status = 0;
        loop {
            // SAFETY: status is writable and pid is our unreaped fixed child.
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited == pid {
                return status;
            }
            assert!(
                waited == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR),
                "guard test waitpid: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    #[test]
    fn factory_can_create_sockets_but_cannot_open_files() {
        let allow = [instruction(RETURN, 0, 0, ALLOW)];
        let status = installed_program_status(&allow, || unsafe {
            if !install_factory_filter() {
                return 1;
            }
            let socket = libc::socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_TCP);
            if socket < 0 || libc::close(socket) < 0 {
                return 2;
            }
            libc::syscall(
                libc::SYS_openat,
                libc::AT_FDCWD,
                c"/".as_ptr(),
                libc::O_RDONLY,
            );
            3
        });
        assert!(
            libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
            "{status}"
        );
    }

    fn installed_guard_status(program: &[libc::sock_filter]) -> i32 {
        installed_program_status(program, || {
            // SAFETY: getpid has no input pointers or memory requirements.
            if unsafe { libc::syscall(libc::SYS_getpid) } > 0 {
                0
            } else {
                83
            }
        })
    }

    #[test]
    fn production_audit_arch_guard_executes_in_the_kernel() {
        let mut program = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        let native = installed_guard_status(&program);
        // Capability absence must never turn this kernel proof into a pass,
        // including under HYPERSHELL_REQUIRE_KERNEL_TESTS test runs.
        assert!(
            libc::WIFEXITED(native) && libc::WEXITSTATUS(native) == 0,
            "native production filter control failed: wait status {native}; child setup exits 80=core limit, 81=NNP, 82=seccomp, 83=getpid"
        );
        assert_eq!((program[0].code, program[0].k), (LOAD, 4));
        assert_eq!((program[1].code, program[1].k), (EQUAL, AUDIT_ARCH_NATIVE));
        program[1].k = if AUDIT_ARCH_NATIVE == 0xc000_003e {
            0xc000_00b7
        } else {
            0xc000_003e
        };
        let foreign = installed_guard_status(&program);
        // This exercises the production guard's mismatch branch on the real
        // native kernel. It does not claim to execute a full compat32 payload.
        assert!(
            libc::WIFSIGNALED(foreign) && libc::WTERMSIG(foreign) == libc::SIGSYS,
            "foreign audit arch must kill the fixed child: wait status {foreign}"
        );
    }

    #[test]
    fn resource_controls_allow_only_self_with_native_integer_semantics() {
        for interactive in [false, true] {
            let program = build_with_session(
                NetMode::Host,
                UnixMode::Deny,
                false,
                4242,
                4243,
                interactive,
            );
            for high in [0, 1, u32::MAX] {
                // All guessed TIDs, whether alive or not, receive the same
                // denial. High-word aliases follow the kernel's int casts.
                for target in (0..=8192).chain([i32::MAX as u32, u32::MAX]) {
                    let target_arg = (u64::from(high) << 32) | u64::from(target);
                    let expected = if target == 0 { ALLOW } else { DENY };
                    for number in [
                        libc::SYS_prlimit64,
                        libc::SYS_sched_setparam,
                        libc::SYS_sched_setscheduler,
                        libc::SYS_sched_setaffinity,
                        libc::SYS_sched_setattr,
                    ] {
                        assert_eq!(
                            action(&program, number, [target_arg, 0, 0, 0, 0, 0]),
                            expected
                        );
                    }
                    for (number, process) in [(libc::SYS_setpriority, 0), (libc::SYS_ioprio_set, 1)]
                    {
                        for selector in [0, 1, 2, 3, u32::MAX] {
                            let selector_arg = (u64::from(high) << 32) | u64::from(selector);
                            assert_eq!(
                                action(&program, number, [selector_arg, target_arg, 0, 0, 0, 0]),
                                if selector == process { expected } else { DENY }
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn installed_filter_protects_nonleader_tid_and_rejects_tid_enumeration() {
        // A distinct live thread models Runtime's launcher/collector. Keep it
        // alive while its child tests actual kernel target lookup and filtering.
        std::thread::spawn(process_control_fixture).join().unwrap();
    }

    fn process_control_fixture() {
        let runtime_pid = unsafe { libc::getpid() };
        let runtime_tid = unsafe { libc::syscall(libc::SYS_gettid) };
        assert_ne!(runtime_tid, libc::c_long::from(runtime_pid));
        let mut limit = libc::rlimit64 {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // musl's sched_param carries deprecated sporadic-server fields. Zero
        // the whole value; the Linux syscall writes its leading priority field.
        let mut param = unsafe { std::mem::zeroed::<libc::sched_param>() };
        let mut affinity = unsafe { std::mem::zeroed::<libc::cpu_set_t>() };
        let mut attr = unsafe { std::mem::zeroed::<libc::sched_attr>() };
        unsafe {
            assert_eq!(
                libc::syscall(libc::SYS_prlimit64, 0, libc::RLIMIT_NOFILE, 0, &mut limit),
                0
            );
            // musl deliberately leaves the POSIX process-scheduler wrappers
            // as ENOSYS stubs; this test exercises Linux's per-thread syscalls.
            assert_eq!(libc::syscall(libc::SYS_sched_getparam, 0, &mut param), 0);
            assert_eq!(
                libc::sched_getaffinity(0, std::mem::size_of_val(&affinity), &mut affinity),
                0
            );
            assert_eq!(
                libc::syscall(
                    libc::SYS_sched_getattr,
                    0,
                    &mut attr,
                    std::mem::size_of::<libc::sched_attr>(),
                    0
                ),
                0
            );
        }
        let policy = unsafe { libc::syscall(libc::SYS_sched_getscheduler, 0) };
        let nice = unsafe { libc::syscall(libc::SYS_getpriority, 0, 0) };
        let ioprio = unsafe { libc::syscall(libc::SYS_ioprio_get, 1, 0) };
        assert!(policy >= 0 && nice >= 1 && ioprio >= 0);
        let calls: [(libc::c_long, usize, [u64; 6]); 7] = [
            (
                libc::SYS_prlimit64,
                0,
                [
                    0,
                    libc::RLIMIT_NOFILE as u64,
                    &limit as *const _ as u64,
                    0,
                    0,
                    0,
                ],
            ),
            (
                libc::SYS_sched_setparam,
                0,
                [0, &param as *const _ as u64, 0, 0, 0, 0],
            ),
            (
                libc::SYS_sched_setscheduler,
                0,
                [0, policy as u64, &param as *const _ as u64, 0, 0, 0],
            ),
            (
                libc::SYS_sched_setaffinity,
                0,
                [
                    0,
                    std::mem::size_of_val(&affinity) as u64,
                    &affinity as *const _ as u64,
                    0,
                    0,
                    0,
                ],
            ),
            (
                libc::SYS_sched_setattr,
                0,
                [0, &attr as *const _ as u64, 0, 0, 0, 0],
            ),
            (
                libc::SYS_setpriority,
                1,
                [0, 0, (20 - nice) as u64, 0, 0, 0],
            ),
            (libc::SYS_ioprio_set, 1, [1, 0, ioprio as u64, 0, 0, 0]),
        ];
        let program = build(NetMode::Host, UnixMode::Deny, 3, runtime_pid as u32);
        let fprog = libc::sock_fprog {
            len: u16::try_from(program.len()).unwrap(),
            filter: program.as_ptr().cast_mut(),
        };
        // All pointed-to storage is prepared before fork. Setters below
        // write back the existing values, never lower the parent's limits
        // or scheduling priority even if a future filter regression occurs.
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                for (index, (number, target, args)) in calls.iter().enumerate() {
                    let mut args = *args;
                    args[*target] = runtime_tid as u64;
                    if libc::syscall(
                        *number, args[0], args[1], args[2], args[3], args[4], args[5],
                    ) != 0
                    {
                        libc::_exit(10 + index as i32);
                    }
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                    libc::_exit(20);
                }
                if libc::syscall(libc::SYS_seccomp, 1_u32, 0_u32, &fprog) < 0 {
                    libc::_exit(21);
                }
                for (index, (number, target, args)) in calls.iter().enumerate() {
                    for high in [0, 1, u32::MAX] {
                        let mut denied_args = *args;
                        denied_args[*target] = (u64::from(high) << 32) | runtime_tid as u64;
                        if libc::syscall(
                            *number,
                            denied_args[0],
                            denied_args[1],
                            denied_args[2],
                            denied_args[3],
                            denied_args[4],
                            denied_args[5],
                        ) != -1
                            || *libc::__errno_location() != libc::EPERM
                        {
                            libc::_exit(30 + index as i32);
                        }
                    }
                    if libc::syscall(
                        *number, args[0], args[1], args[2], args[3], args[4], args[5],
                    ) != 0
                    {
                        libc::_exit(40 + index as i32);
                    }
                }
                // No /proc access is necessary to guess targets; even dead
                // or unknown TIDs must be rejected before kernel lookup.
                for tid in runtime_tid.saturating_sub(1024).max(1)..=runtime_tid + 1024 {
                    if libc::syscall(libc::SYS_prlimit64, tid, libc::RLIMIT_NOFILE, 0, 0) != -1
                        || *libc::__errno_location() != libc::EPERM
                    {
                        libc::_exit(50);
                    }
                }
                libc::_exit(0);
            }
        }
        let mut status = 0;
        loop {
            let result = unsafe { libc::waitpid(child, &mut status, 0) };
            if result == child {
                break;
            }
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINTR)
            );
        }
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "control fixture wait status {status}: exits 10..16=unfiltered TID setters, 20..21=filter setup, 30..36=TID denial, 40..46=self setters, 50=TID enumeration"
        );
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn all_x32_syscall_encodings_kill() {
        let program = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        for number in [0, libc::SYS_ptrace as u32, 511, 512, 547, 548, u32::MAX] {
            assert_eq!(
                evaluate(&program, AUDIT_ARCH_NATIVE, number | X32_BIT, [0; 6]),
                KILL
            );
        }
        for number in 512..=547 {
            assert_eq!(evaluate(&program, AUDIT_ARCH_NATIVE, number, [0; 6]), KILL);
        }
        for number in [511, 548] {
            assert_eq!(
                evaluate(&program, AUDIT_ARCH_NATIVE, number, [0; 6]),
                NO_SYSCALL
            );
        }
    }

    #[test]
    fn native_uapi_numbers_have_the_intended_meaning() {
        let program = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        #[cfg(target_arch = "x86_64")]
        let (allowed, blocked) = ([0, 1, 59, 231], [112, 165, 101, 320]);
        #[cfg(target_arch = "aarch64")]
        let (allowed, blocked) = ([63, 64, 221, 94], [157, 40, 117, 294]);
        // read/write/execve/exit_group vs setsid/mount/ptrace/kexec_file_load.
        for number in allowed {
            assert_eq!(evaluate(&program, AUDIT_ARCH_NATIVE, number, [0; 6]), ALLOW);
        }
        for number in blocked {
            assert_eq!(evaluate(&program, AUDIT_ARCH_NATIVE, number, [0; 6]), DENY);
        }
        #[cfg(target_arch = "aarch64")]
        for number in 512..=547 {
            // The x86 historical x32 range is not an AArch64 ABI marker.
            assert_eq!(
                evaluate(&program, AUDIT_ARCH_NATIVE, number, [0; 6]),
                NO_SYSCALL
            );
        }
    }

    #[test]
    fn ordinary_rejection_overrides_compatibility_for_both_actions() {
        let abi = Abi::native().unwrap();
        for (ordinary_action, expected) in [(Action::Errno, DENY), (Action::KillProcess, KILL)] {
            let mut plan = SyscallPlan::new(
                Preset::AgentDefault,
                ordinary_action,
                ["clone3".to_owned()].into(),
            );
            let no_job = build_with_plan(
                NetMode::Host,
                UnixMode::Deny,
                true,
                4242,
                4243,
                false,
                &plan,
            );
            assert_eq!(action(&no_job, libc::SYS_clone3, [0; 6]), expected);
            assert_eq!(action(&no_job, libc::SYS_openat2, [0; 6]), NO_SYSCALL);
            plan.apply_job_additional_deny(&["clone3".to_owned(), "openat2".to_owned()].into());
            let mut program = build_with_plan(
                NetMode::Host,
                UnixMode::Deny,
                true,
                4242,
                4243,
                false,
                &plan,
            );
            assert_eq!(action(&program, libc::SYS_clone3, [0; 6]), expected);
            assert_eq!(action(&program, libc::SYS_openat2, [0; 6]), expected);
            assert_eq!(action(&program, libc::SYS_mount, [0; 6]), expected);
            assert_eq!(
                action(
                    &program,
                    libc::SYS_clone,
                    [u64::from(CLONE_NAMESPACES), 0, 0, 0, 0, 0]
                ),
                expected
            );
            assert_eq!(evaluate(&program, 0, libc::SYS_clone3 as u32, [0; 6]), KILL);
            for number in 0..=500 {
                let known = abi
                    .catalog()
                    .binary_search_by_key(&number, |entry| entry.0)
                    .is_ok();
                if !known {
                    assert_eq!(
                        evaluate(&program, AUDIT_ARCH_NATIVE, number, [0; 6]),
                        NO_SYSCALL,
                        "{number}"
                    );
                }
            }
            protect_process(&mut program, 4343, expected).unwrap();
            assert_eq!(
                action(&program, libc::SYS_kill, [4343, 0, 0, 0, 0, 0]),
                expected
            );
        }
    }

    #[test]
    fn each_preset_runs_shell_and_only_agent_default_allows_memfd_create() {
        for preset in [Preset::AgentDefault, Preset::CodeExecution] {
            let plan = SyscallPlan::new(preset, Action::Errno, Default::default());
            let program = build_with_plan(
                NetMode::Host,
                UnixMode::Deny,
                false,
                4242,
                4243,
                false,
                &plan,
            );
            let workload = installed_program_status(&program, || {
                let argv = [
                    c"/bin/sh".as_ptr(),
                    c"-c".as_ptr(),
                    c"value=$(printf '%s' hypershell); test \"$value\" = hypershell".as_ptr(),
                    std::ptr::null(),
                ];
                // SAFETY: each array/string is valid and nul-terminated.
                unsafe { libc::execv(argv[0], argv.as_ptr()) };
                84
            });
            assert!(
                libc::WIFEXITED(workload) && libc::WEXITSTATUS(workload) == 0,
                "{preset:?}: {workload}"
            );
            let memfd = installed_program_status(&program, || {
                // SAFETY: name is a valid C string, descriptor is privately owned.
                unsafe {
                    let fd = libc::syscall(
                        libc::SYS_memfd_create,
                        c"hypershell-fixture".as_ptr(),
                        libc::MFD_CLOEXEC,
                    );
                    if fd >= 0 {
                        libc::close(fd as i32);
                        0
                    } else if *libc::__errno_location() == libc::EPERM {
                        1
                    } else {
                        2
                    }
                }
            });
            assert!(libc::WIFEXITED(memfd), "{preset:?}: {memfd}");
            assert_eq!(
                libc::WEXITSTATUS(memfd),
                i32::from(preset == Preset::CodeExecution)
            );
        }
    }

    #[test]
    fn pid_and_ioctl_argument_high_words_cannot_bypass_denials() {
        let program = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        for high in [0, 1, 0x7fff_ffff, u32::MAX] {
            for (number, argument) in [
                (libc::SYS_kill, 0),
                (libc::SYS_tgkill, 0),
                (libc::SYS_tgkill, 1),
                (libc::SYS_rt_sigqueueinfo, 0),
                (libc::SYS_rt_tgsigqueueinfo, 0),
                (libc::SYS_rt_tgsigqueueinfo, 1),
            ] {
                let mut args = [1; 6];
                args[argument] = (u64::from(high) << 32) | u64::from(u32::MAX);
                assert_eq!(action(&program, number, args), DENY);
                args[argument] = u64::from(high) << 32 | 123;
                assert_eq!(action(&program, number, args), ALLOW);
            }
            for request in [0x5412_u64, 0x541c, 0x5452, 0x8901, 0x8902] {
                let mut args = [0; 6];
                args[1] = (u64::from(high) << 32) | request;
                assert_eq!(action(&program, libc::SYS_ioctl, args), DENY);
                args[1] = (u64::from(high) << 32) | 0x5413; // TIOCGWINSZ
                assert_eq!(action(&program, libc::SYS_ioctl, args), ALLOW);
            }
        }
    }

    #[test]
    fn asynchronous_fd_signal_ownership_is_denied_with_integer_aliases() {
        let program = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        for high in [0, 1, 0x7fff_ffff, u32::MAX] {
            for command in [8, 10, 15] {
                let args = [0, (u64::from(high) << 32) | command, 4242, 0, 0, 0];
                assert_eq!(action(&program, libc::SYS_fcntl, args), DENY);
            }
            for command in [libc::F_GETFD, libc::F_SETFD, libc::F_GETFL, libc::F_SETFL] {
                let args = [0, (u64::from(high) << 32) | command as u64, 0, 0, 0, 0];
                assert_eq!(action(&program, libc::SYS_fcntl, args), ALLOW);
            }
        }
    }

    #[test]
    fn async_flags_are_rejected_only_with_the_setfl_command() {
        let program = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        for command_high in [0, 1, u32::MAX] {
            for flags_high in [0, 1, u32::MAX] {
                for command in [0_u64, 1, 2, 3, 4, 5] {
                    for flags in [
                        0,
                        libc::O_NONBLOCK,
                        libc::O_ASYNC,
                        libc::O_ASYNC | libc::O_NONBLOCK,
                    ] {
                        let args = [
                            0,
                            (u64::from(command_high) << 32) | command,
                            (u64::from(flags_high) << 32) | flags as u64,
                            0,
                            0,
                            0,
                        ];
                        assert_eq!(
                            action(&program, libc::SYS_fcntl, args),
                            if command == 4 && flags & libc::O_ASYNC != 0 {
                                DENY
                            } else {
                                ALLOW
                            }
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn group_kill_and_runtime_signal_targets_are_denied() {
        let program = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        for high in [0, 1, u32::MAX] {
            for pid in [0, u32::MAX, 0x8000_0000, (-123_i32) as u32, 4242] {
                let args = [(u64::from(high) << 32) | u64::from(pid), 0, 0, 0, 0, 0];
                for number in [libc::SYS_kill, libc::SYS_rt_sigqueueinfo] {
                    assert_eq!(action(&program, number, args), DENY);
                }
            }
            let args = [(u64::from(high) << 32) | 4242, 123, 0, 0, 0, 0];
            for number in [
                libc::SYS_tgkill,
                libc::SYS_rt_tgsigqueueinfo,
                libc::SYS_prlimit64,
            ] {
                assert_eq!(action(&program, number, args), DENY);
            }
            for pid in [0_u64, 123] {
                let args = [(u64::from(high) << 32) | pid, 0, 0, 0, 0, 0];
                assert_eq!(
                    action(&program, libc::SYS_prlimit64, args),
                    if pid == 0 { ALLOW } else { DENY }
                );
            }
        }
        assert_eq!(
            action(&program, libc::SYS_tkill, [123, 0, 0, 0, 0, 0]),
            DENY
        );
        assert_eq!(
            action(&program, libc::SYS_kill, [123, 0, 0, 0, 0, 0]),
            ALLOW
        );
        assert_eq!(
            action(&program, libc::SYS_tgkill, [123, 124, 0, 0, 0, 0]),
            ALLOW
        );
    }

    #[test]
    fn effective_rules_follow_session_permissions() {
        for preset in [Preset::AgentDefault, Preset::CodeExecution] {
            for (kind, denied) in [(Action::Errno, DENY), (Action::KillProcess, KILL)] {
                let mut digests = std::collections::BTreeSet::new();
                for names in [
                    vec![],
                    vec!["setsid"],
                    vec!["setpgid"],
                    vec!["setsid", "setpgid"],
                ] {
                    let mut plan = SyscallPlan::new(preset, kind, Default::default());
                    plan.set_linux_policy(&hypershell_policy::v1::LinuxSyscallPolicy {
                        allow_from_default: names.iter().map(|s| (*s).to_owned()).collect(),
                    })
                    .unwrap();
                    assert!(digests.insert(plan.effective_digest(false)));
                    assert_ne!(plan.effective_digest(false), plan.effective_digest(true));
                    for narrowed in [false, true] {
                        if narrowed {
                            plan.apply_job_additional_deny(
                                &["setsid".into(), "setpgid".into()].into(),
                            );
                        }
                        for interactive in [false, true] {
                            let program = build_with_plan(
                                NetMode::Host,
                                UnixMode::Deny,
                                false,
                                4242,
                                4243,
                                interactive,
                                &plan,
                            );
                            let report = plan.report_for_stdio(interactive);
                            assert_eq!(
                                report["effective_rules_digest"],
                                plan.effective_digest(interactive)
                            );
                            for (name, nr) in
                                [("setsid", libc::SYS_setsid), ("setpgid", libc::SYS_setpgid)]
                            {
                                let allowed = !narrowed
                                    && (names.contains(&name)
                                        || (interactive && name == "setpgid"));
                                assert_eq!(
                                    action(&program, nr, [0; 6]),
                                    if allowed { ALLOW } else { denied }
                                );
                                assert_eq!(
                                    report["rules"]
                                        .as_array()
                                        .unwrap()
                                        .iter()
                                        .any(|r| r["name"] == name && r["action"] == "ALLOWED"),
                                    allowed
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn setsid_exception_preserves_other_boundary_rules() {
        let mut plan = SyscallPlan::default();
        plan.set_linux_policy(&hypershell_policy::v1::LinuxSyscallPolicy {
            allow_from_default: vec!["setsid".into()],
        })
        .unwrap();
        let program = build_with_plan(
            NetMode::Host,
            UnixMode::Deny,
            false,
            4242,
            4243,
            false,
            &plan,
        );
        let numbers = plan.denied_numbers(Abi::native().unwrap());
        assert!(!numbers.contains(&(libc::SYS_setsid as u32)));
        assert_eq!(action(&program, libc::SYS_setsid, [0; 6]), ALLOW);
        // Only the setsid rule is lifted; the rest of the fixed boundary set
        // stays denied.
        assert!(numbers.contains(&(libc::SYS_setns as u32)));
        assert_eq!(action(&program, libc::SYS_setns, [0; 6]), DENY);
    }

    #[test]
    fn interactive_job_control_keeps_session_and_runtime_signal_guards() {
        let program = build_with_session(NetMode::Host, UnixMode::Deny, false, 4242, 4243, true);
        assert_eq!(action(&program, libc::SYS_setpgid, [0; 6]), ALLOW);
        assert_eq!(action(&program, libc::SYS_setsid, [0; 6]), DENY);
        for high in [0, 1, u32::MAX] {
            for number in [libc::SYS_kill, libc::SYS_rt_sigqueueinfo] {
                for pid in [0, 123, (-123_i32) as u32] {
                    let args = [(u64::from(high) << 32) | u64::from(pid), 0, 0, 0, 0, 0];
                    assert_eq!(action(&program, number, args), ALLOW);
                }
                for pid in [u32::MAX, 4242, (-4243_i32) as u32] {
                    let args = [(u64::from(high) << 32) | u64::from(pid), 0, 0, 0, 0, 0];
                    assert_eq!(action(&program, number, args), DENY);
                }
            }
            for number in [
                libc::SYS_tgkill,
                libc::SYS_rt_tgsigqueueinfo,
                libc::SYS_prlimit64,
            ] {
                let args = [(u64::from(high) << 32) | 4242, 123, 0, 0, 0, 0];
                assert_eq!(action(&program, number, args), DENY);
            }
        }
        assert_eq!(
            action(&program, libc::SYS_tkill, [123, 0, 0, 0, 0, 0]),
            DENY
        );
    }

    #[test]
    fn unix_deny_matches_truncated_domain_and_preserves_socketpair() {
        let deny = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        let host = build(NetMode::Host, UnixMode::Host, 3, 4242);
        for high in [0, 1, u32::MAX] {
            let args = [(u64::from(high) << 32) | 1, 1, 0, 0, 0, 0];
            assert_eq!(action(&deny, libc::SYS_socket, args), DENY);
            assert_eq!(action(&host, libc::SYS_socket, args), ALLOW);
            assert_eq!(action(&deny, libc::SYS_socketpair, args), ALLOW);
        }
        assert_eq!(action(&deny, libc::SYS_socket, [2, 1, 0, 0, 0, 0]), ALLOW);
    }

    #[test]
    fn network_none_denies_all_external_families_and_integer_aliases() {
        let deny = build(NetMode::None, UnixMode::Deny, 3, 4242);
        let host = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        let unix_host = build(NetMode::None, UnixMode::Host, 3, 4242);
        for high in [0, 1, 0x7fff_ffff, u32::MAX] {
            for family in 0..=255_u32 {
                let args = [(u64::from(high) << 32) | u64::from(family), 1, 0, 0, 0, 0];
                assert_eq!(action(&deny, libc::SYS_socket, args), DENY);
                assert_eq!(
                    action(&host, libc::SYS_socket, args),
                    if family == libc::AF_UNIX as u32 {
                        DENY
                    } else {
                        ALLOW
                    },
                );
                assert_eq!(
                    action(&unix_host, libc::SYS_socket, args),
                    if family == libc::AF_UNIX as u32 {
                        ALLOW
                    } else {
                        DENY
                    },
                );
            }
            for family in [0x7fff_ffff_u32, 0x8000_0000, u32::MAX] {
                let args = [(u64::from(high) << 32) | u64::from(family), 1, 0, 0, 0, 0];
                assert_eq!(action(&deny, libc::SYS_socket, args), DENY);
            }
        }
    }

    #[test]
    fn proxy_mode_allows_only_ip_sockets_and_fixed_peer_unix_pairs() {
        let proxy = build(NetMode::Proxy, UnixMode::Deny, 3, 4242);
        for high in [0, 1, u32::MAX] {
            for (family, expected) in [
                (libc::AF_INET as u32, ALLOW),
                (libc::AF_INET6 as u32, ALLOW),
                (libc::AF_UNIX as u32, DENY),
                (libc::AF_VSOCK as u32, DENY),
                (libc::AF_PACKET as u32, DENY),
                (u32::MAX, DENY),
            ] {
                let args = [(u64::from(high) << 32) | u64::from(family), 1, 0, 0, 0, 0];
                assert_eq!(action(&proxy, libc::SYS_socket, args), expected);
            }
        }
        assert_fixed_peer_pairs(&proxy);
    }

    #[test]
    fn proxy_mode_can_opt_in_to_unix_socket_clients() {
        let proxy = build(NetMode::Proxy, UnixMode::Host, 3, 4242);
        for family in [libc::AF_INET, libc::AF_INET6, libc::AF_UNIX] {
            let args = [family as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0];
            assert_eq!(action(&proxy, libc::SYS_socket, args), ALLOW);
        }
        for family in [libc::AF_VSOCK, libc::AF_PACKET] {
            let args = [family as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0];
            assert_eq!(action(&proxy, libc::SYS_socket, args), DENY);
        }
        assert_fixed_peer_pairs(&proxy);
    }

    #[test]
    fn offline_ingress_only_enables_ip_sockets() {
        let program = super::compile(
            NetMode::None,
            true,
            false,
            false,
            false,
            &SyscallPlan::default(),
        )
        .unwrap();
        for domain in [
            libc::AF_INET,
            libc::AF_INET6,
            libc::AF_UNIX,
            libc::AF_PACKET,
        ] {
            assert_eq!(
                action(&program, libc::SYS_socket, [domain as u64, 1, 0, 0, 0, 0]) == ALLOW,
                matches!(domain, libc::AF_INET | libc::AF_INET6)
            );
        }
    }

    #[test]
    fn network_none_and_unix_deny_keep_only_fixed_peer_unix_socketpairs() {
        for network in [NetMode::None, NetMode::Host] {
            let program = build(network, UnixMode::Deny, 3, 4242);
            assert_fixed_peer_pairs(&program);
        }
    }

    fn assert_fixed_peer_pairs(program: &[libc::sock_filter]) {
        for family_high in [0, 1, u32::MAX] {
            for type_high in [0, 1, u32::MAX] {
                for family in [
                    0,
                    libc::AF_UNIX,
                    libc::AF_INET,
                    libc::AF_INET6,
                    libc::AF_TIPC,
                ] {
                    for kind in 0..=15 {
                        for flags in [
                            0,
                            libc::SOCK_NONBLOCK,
                            libc::SOCK_CLOEXEC,
                            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                        ] {
                            let args = [
                                (u64::from(family_high) << 32) | family as u64,
                                (u64::from(type_high) << 32) | (kind | flags) as u64,
                                0,
                                0,
                                0,
                                0,
                            ];
                            assert_eq!(
                                action(program, libc::SYS_socketpair, args),
                                if family == libc::AF_UNIX
                                    && [libc::SOCK_STREAM, libc::SOCK_SEQPACKET].contains(&kind)
                                {
                                    ALLOW
                                } else {
                                    DENY
                                },
                            );
                        }
                    }
                }
            }
        }
        for kind in [u32::MAX, 0x8000_0001, 0x0100_0001] {
            assert_eq!(
                action(
                    program,
                    libc::SYS_socketpair,
                    [libc::AF_UNIX as u64, u64::from(kind), 0, 0, 0, 0]
                ),
                DENY,
            );
        }
        for number in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_connect,
            libc::SYS_sendto,
        ] {
            assert_eq!(action(program, number, [0; 6]), ALLOW);
        }
        assert!(program.len() < 4096);
    }

    #[test]
    fn namespace_clone_is_rejected_but_threads_and_fork_remain_usable() {
        let program = build(NetMode::Host, UnixMode::Deny, 3, 4242);
        for bit in 0..32 {
            let flag = 1_u64 << bit;
            if flag as u32 & CLONE_NAMESPACES != 0 {
                assert_eq!(
                    action(&program, libc::SYS_clone, [flag, 0, 0, 0, 0, 0]),
                    DENY
                );
            }
        }
        for flags in [libc::SIGCHLD as u64, 0x003d_0f00, 0x1_0000_0011] {
            assert_eq!(
                action(&program, libc::SYS_clone, [flags, 0, 0, 0, 0, 0]),
                ALLOW
            );
        }
        #[cfg(target_arch = "x86_64")]
        assert_eq!(action(&program, libc::SYS_fork, [0; 6]), ALLOW);
        assert_eq!(action(&program, libc::SYS_clone3, [0; 6]), NO_SYSCALL);
    }

    #[test]
    fn old_landlock_abis_require_truncate_compensation() {
        for abi in 1..=7 {
            let program = build(NetMode::Host, UnixMode::Deny, abi, 4242);
            for number in [libc::SYS_truncate, libc::SYS_ftruncate] {
                assert_eq!(
                    action(&program, number, [0; 6]),
                    if abi < 3 { DENY } else { ALLOW }
                );
            }
            assert_eq!(
                action(&program, libc::SYS_openat2, [0; 6]),
                if abi < 3 { NO_SYSCALL } else { ALLOW }
            );
            for high in [0, 1, u32::MAX] {
                let opens = [
                    #[cfg(target_arch = "x86_64")]
                    (libc::SYS_open, 1),
                    (libc::SYS_openat, 2),
                ];
                for (number, argument) in opens {
                    let mut args = [0; 6];
                    args[argument] = (u64::from(high) << 32) | libc::O_TRUNC as u64;
                    assert_eq!(
                        action(&program, number, args),
                        if abi < 3 { DENY } else { ALLOW }
                    );
                    args[argument] = u64::from(high) << 32 | libc::O_RDONLY as u64;
                    assert_eq!(action(&program, number, args), ALLOW);
                }
            }
        }
    }
    #[test]
    fn configured_sockets_preserve_normal_calls_and_upstream_denials() {
        let original = build_with_session(NetMode::Host, UnixMode::Host, false, 100, 100, false);
        let policy = hypershell_policy::v1::LinuxSocketPolicy {
            allowed_families: Some(vec![
                hypershell_policy::v1::SocketFamily::Unix,
                hypershell_policy::v1::SocketFamily::Inet,
                hypershell_policy::v1::SocketFamily::Inet6,
                hypershell_policy::v1::SocketFamily::Netlink,
            ]),
            deny_inet_raw: true,
            deny_legacy_inet_packet: true,
        };
        let mut guarded = original.clone();
        socket_rules(&mut guarded, Action::Errno, &policy).unwrap();
        for number in [libc::SYS_socket, libc::SYS_socketpair] {
            for family in 0..256_u64 {
                for extra in [0, 1_u64 << 32] {
                    let args = [family | extra, 1, 0, 0, 0, 0];
                    let expected = if [1, 2, 10, 16].contains(&family) {
                        action(&original, number, args)
                    } else {
                        DENY
                    };
                    assert_eq!(action(&guarded, number, args), expected, "family {family}");
                }
            }
            for family in [libc::AF_INET, libc::AF_INET6] {
                for flags in [
                    0,
                    libc::SOCK_CLOEXEC,
                    libc::SOCK_NONBLOCK,
                    libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                ] {
                    assert_eq!(
                        action(
                            &guarded,
                            number,
                            [family as u64, (libc::SOCK_RAW | flags) as u64, 0, 0, 0, 0]
                        ),
                        DENY
                    );
                    assert_eq!(
                        action(
                            &guarded,
                            number,
                            [
                                family as u64,
                                (libc::SOCK_STREAM | flags) as u64,
                                0,
                                0,
                                0,
                                0
                            ]
                        ),
                        ALLOW
                    );
                }
            }
            assert_eq!(action(&guarded, number, [2, 10, 0, 0, 0, 0]), DENY);
            assert_eq!(action(&guarded, number, [16, 3, 0, 0, 0, 0]), ALLOW);
        }
        // The additional rules must not bypass any original deny.
        for number in 0..460 {
            let old = action(&original, number, [0; 6]);
            if old != ALLOW {
                assert_eq!(action(&guarded, number, [0; 6]), old);
            }
        }
        let mut killed = original.clone();
        socket_rules(&mut killed, Action::KillProcess, &policy).unwrap();
        assert_eq!(action(&killed, libc::SYS_socket, [38, 1, 0, 0, 0, 0]), KILL);
    }
}
