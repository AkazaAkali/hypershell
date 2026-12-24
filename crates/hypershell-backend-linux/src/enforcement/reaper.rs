//! Process-group/session cleanup below cgroup.kill, without unrelated children.
//!
//! The scan-based path retains its direct child's waitable identity until cleanup
//! finishes; the private-cgroup fast path instead verifies each waitable child
//! against its still-owned cgroup. Ordinary children keep one fixed group.
//! Interactive children create a private session; job control may create groups
//! inside it, but the filter never permits the payload to leave that session.
//! These are necessary contracts: polling ancestry cannot attribute an orphan
//! that daemonizes between scans in a process shared with an embedding caller.

use std::{
    fs, io,
    io::Read,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr, thread,
    time::{Duration, Instant},
};

pub(super) const CLEANUP_TIMEOUT: Duration = Duration::from_secs(3);
const SCAN_INTERVAL: Duration = Duration::from_millis(2);

pub(super) fn verify_proc_view() -> io::Result<()> {
    verify_proc_view_at(fs::File::open("/proc")?.as_raw_fd())
}

pub(super) fn verify_proc_view_at(root: libc::c_int) -> io::Result<()> {
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: root is borrowed and the kernel initializes valid statfs storage.
    if unsafe { libc::fstatfs(root, filesystem.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // libc uses a signed f_type on glibc and an unsigned one on musl.
    #[allow(clippy::unnecessary_cast)]
    let magic = unsafe { filesystem.assume_init().f_type } as u64;
    if magic != libc::PROC_SUPER_MAGIC as u64 {
        return Err(invalid("cleanup requires real procfs"));
    }

    fn read(root: libc::c_int, path: &std::ffi::CStr) -> io::Result<Vec<u8>> {
        // The trusted procfs root is pinned; self resolves for this caller.
        let fd = unsafe { libc::openat(root, path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut text = Vec::new();
        unsafe { fs::File::from_raw_fd(fd) }
            .take(65536)
            .read_to_end(&mut text)?;
        Ok(text)
    }
    let stat = read(root, c"self/stat")?;
    let status = read(root, c"self/status")?;
    verify_proc_identity(&stat, &status, unsafe { libc::getpid() })
}

fn verify_proc_identity(stat: &[u8], status: &[u8], pid: libc::pid_t) -> io::Result<()> {
    let mut namespace_ids = status
        .split(|b| *b == b'\n')
        .find_map(|line| line.strip_prefix(b"NStgid:"))
        .unwrap_or(b"")
        .split(|b| b.is_ascii_whitespace())
        .filter(|id| !id.is_empty());
    if parse_stat(stat)?.pid != pid
        || namespace_ids
            .next()
            .and_then(|id| std::str::from_utf8(id).ok()?.parse::<libc::pid_t>().ok())
            != Some(pid)
        || namespace_ids.next().is_some()
    {
        return Err(invalid(
            "procfs does not match the launcher's PID namespace",
        ));
    }
    Ok(())
}

/// This process-wide setting remains enabled for the embedding process's life.
/// Disabling it on one launcher's drop would race other launchers and orphans.
pub(crate) fn enable_subreaper() -> io::Result<()> {
    // SAFETY: PR_SET_CHILD_SUBREAPER has a scalar argument and no pointers.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut enabled = 0;
    // SAFETY: GET_CHILD_SUBREAPER writes one int into valid parent storage.
    if unsafe { libc::prctl(libc::PR_GET_CHILD_SUBREAPER, &mut enabled, 0, 0, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if enabled != 1 {
        return Err(io::Error::other(
            "kernel did not retain child-subreaper mode",
        ));
    }
    Ok(())
}

/// The scan-based `cleanup` retains the waitable root as its group/session anchor.
/// The cgroup path may consume it early and records that before further waits.
pub(crate) struct ProcessTree {
    root: PinnedProcess,
    owner: libc::pid_t,
    private_session: bool,
}

impl ProcessTree {
    /// Only after private cgroup quiescence. A private session can span groups.
    /// Root consumption is recorded immediately: error recovery must not signal
    /// its numeric PID after reap. Keep the cgroup alive to verify every candidate.
    pub(super) fn reap_cgroup(
        &self,
        cgroup: &super::cgroup::CgroupLease,
        status: &mut Option<i32>,
        root_reaped: &mut bool,
    ) -> io::Result<()> {
        let deadline = Instant::now() + CLEANUP_TIMEOUT;
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "cgroup child reaping timed out",
                ));
            }
            let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
            let result = unsafe {
                libc::waitid(
                    libc::P_PGID,
                    self.root.identity.pid as _,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT | libc::__WALL,
                )
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::ECHILD) if *root_reaped => {
                        if self.private_session {
                            self.reap_other_groups(cgroup, deadline)?;
                        }
                        return Ok(());
                    }
                    _ => return Err(error),
                }
            }
            let pid = unsafe { info.si_pid() };
            if pid == 0 {
                thread::sleep(SCAN_INTERVAL);
                continue;
            }
            let stat = read_stat(pid)?.ok_or_else(|| invalid("waitable child vanished"))?;
            let process =
                PinnedProcess::capture(stat)?.ok_or_else(|| invalid("child identity changed"))?;
            if !cgroup.owns_process(pid)? {
                // Never consume a foreign event or claim complete cleanup,
                // including after root consumption or numeric PGID reuse.
                return Err(invalid("child cgroup mismatch"));
            }
            if let Some(value) = process.reap_adopted(self.owner)? {
                if pid == self.root.identity.pid {
                    *status = Some(value);
                    *root_reaped = true;
                }
            }
        }
    }

    // cgroup.events populated=0 excludes zombies. P_PGID above cannot
    // observe an adopted child which changed its group or session.
    fn reap_other_groups(
        &self,
        cgroup: &super::cgroup::CgroupLease,
        deadline: Instant,
    ) -> io::Result<()> {
        loop {
            let mut pending = false;
            for stat in scan_processes(|stat| stat.ppid == self.owner)? {
                let Some(child) = PinnedProcess::capture(stat)? else {
                    continue;
                };
                match cgroup.owns_process(stat.pid) {
                    Ok(false) => continue,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                    Ok(true) => {}
                }
                pending = true;
                child.reap_adopted(self.owner)?;
            }
            if !pending {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "cgroup descendants not reaped",
                ));
            }
            thread::sleep(SCAN_INTERVAL);
        }
    }

    /// Capture before Go. The child's setpgid/setsid stage may not have run yet.
    pub(crate) fn capture(root_pid: libc::pid_t, private_session: bool) -> io::Result<Self> {
        // SAFETY: getpid has no memory preconditions.
        let owner = unsafe { libc::getpid() };
        if root_pid <= 1 || root_pid == owner {
            return Err(invalid("cleanup requires a distinct direct child"));
        }
        // A procfs mounted for an ancestor PID namespace uses different
        // numbers. Refuse that view rather than inspecting/signaling a process
        // that merely shares the child's namespace-local numeric PID.
        verify_proc_view()?;
        let stat = read_stat(root_pid)?.ok_or_else(|| invalid("child vanished before capture"))?;
        if stat.ppid != owner {
            return Err(invalid("cleanup root is not the launcher's direct child"));
        }
        let root = PinnedProcess::capture(stat)?
            .ok_or_else(|| invalid("child identity changed during capture"))?;
        Ok(Self {
            root,
            owner,
            private_session,
        })
    }

    pub(super) fn verify_direct_child(&self) -> io::Result<()> {
        if self
            .root
            .verify()?
            .is_some_and(|root| root.ppid == self.owner && root.state != b'Z')
        {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(libc::ESRCH))
        }
    }

    pub(super) fn resume_supervisor(&self) -> io::Result<()> {
        self.root.signal(libc::SIGCONT, true)
    }

    /// Signal stable identities in this job's selected group. A terminal's
    /// foreground PGID is advisory: it is never passed to killpg after a proc
    /// check, because the last member could disappear and its PGID be reused.
    pub(crate) fn signal(&self, signal: i32, foreground: Option<i32>) -> io::Result<()> {
        if !matches!(signal, libc::SIGINT | libc::SIGTERM | libc::SIGWINCH) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported forwarded signal",
            ));
        }
        let root = self
            .root
            .verify()?
            .ok_or_else(|| invalid("signal root was reaped"))?;
        let pgid = if self.private_session {
            foreground.unwrap_or(root.pid)
        } else {
            root.pid
        };
        if pgid <= 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid foreground process group",
            ));
        }
        // Only this fixed group can use killpg safely: the unreaped root pins
        // its numeric ID even if every running member exits during delivery.
        if pgid == root.pid
            && root.pgid == root.pid
            && (!self.private_session || root.sid == root.pid)
        {
            return signal_group(root.pid, signal);
        }
        let mut error = None;
        for stat in self.scan()? {
            if stat.pgid != pgid {
                continue;
            }
            let Some(process) = PinnedProcess::capture(stat)? else {
                continue;
            };
            let Some(current) = process
                .verify()?
                .filter(|stat| self.contains(stat) && stat.pgid == pgid)
            else {
                continue;
            };
            if let Err(failure) = process.signal(signal, current.ppid == self.owner) {
                error = Some(failure);
            }
        }
        error.map_or(Ok(()), Err)
    }

    fn contains(&self, stat: &ProcStat) -> bool {
        if self.private_session {
            stat.sid == self.root.identity.pid
        } else {
            stat.pgid == self.root.identity.pid
        }
    }

    fn scan(&self) -> io::Result<Vec<ProcStat>> {
        scan_processes(|stat| self.contains(stat))
    }

    /// Kill this job's group/session and reap only its adopted descendants. The direct
    /// child's status is left untouched for the launcher to report and reap.
    pub(crate) fn cleanup(&mut self) -> io::Result<()> {
        let deadline = Instant::now() + CLEANUP_TIMEOUT;
        let mut signal_error = None;
        loop {
            let root = self.root.verify()?.ok_or_else(|| {
                invalid("launch child was reaped before process-tree cleanup finished")
            })?;
            // Keeping the original root waitable reserves its numeric PID. A
            // different process group cannot reuse that ID during this call.
            if root.pgid == root.pid {
                if let Err(error) = signal_group(root.pid, libc::SIGKILL) {
                    signal_error = Some(error);
                }
            }
            // A surrounding seccomp policy may block one signaling API while
            // allowing another. Still attempt stable per-process delivery and
            // judge success by the complete disappearance of descendants.
            if let Err(error) = self.root.kill(true) {
                signal_error = Some(error);
            }

            let mut descendants = false;
            for stat in self.scan()? {
                if stat.pid == root.pid {
                    if stat.starttime != root.starttime {
                        return Err(invalid("launch child identity changed during cleanup"));
                    }
                    continue;
                }
                let Some(process) = PinnedProcess::capture(stat)? else {
                    continue;
                };
                let Some(current) = process.verify()?.filter(|now| self.contains(now)) else {
                    continue;
                };
                descendants = true;
                // Fixed-group SIGKILL reaches ordinary descendants. Interactive
                // descendants may have other groups, so use stable pidfds or
                // kill successive adopted generations. A numeric fallback is
                // safe only for children whose wait statuses we own.
                let owned = current.ppid == self.owner;
                if let Err(error) = process.kill(owned) {
                    signal_error = Some(error);
                }
                process.reap_adopted(self.owner)?;
            }
            if !descendants && root.state == b'Z' {
                // A second complete scan closes fork-vs-first-scan races after
                // SIGKILL. Any remaining root is intentionally not reaped.
                if self.scan()?.iter().all(|stat| stat.pid == root.pid) {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "job process group/session remained after SIGKILL and adopted-child reaping; signal error: {signal_error:?}"
                    ),
                ));
            }
            thread::sleep(SCAN_INTERVAL);
        }
    }
}

struct PinnedProcess {
    identity: ProcStat,
    pidfd: Option<OwnedFd>,
}

impl PinnedProcess {
    fn capture(identity: ProcStat) -> io::Result<Option<Self>> {
        // SAFETY: pidfd_open takes a scalar PID and flags; ownership is acquired
        // exactly once below. A second stat rejects PID reuse during opening.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, identity.pid, 0) };
        let pidfd = if raw >= 0 {
            Some(unsafe { OwnedFd::from_raw_fd(raw as i32) })
        } else {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ESRCH) => return Ok(None),
                Some(libc::ENOSYS | libc::EINVAL | libc::EPERM) => None,
                _ => return Err(error),
            }
        };
        let process = Self { identity, pidfd };
        Ok(process.verify()?.map(|_| process))
    }

    fn verify(&self) -> io::Result<Option<ProcStat>> {
        Ok(read_stat_snapshot(self.identity.pid)?.filter(|stat| {
            stat.pid == self.identity.pid
                && stat.starttime == self.identity.starttime
                && stat.pgid > 0
                && stat.sid > 0
        }))
    }

    fn kill(&self, numeric_fallback_owned: bool) -> io::Result<()> {
        self.signal(libc::SIGKILL, numeric_fallback_owned)
    }

    fn signal(&self, signal: i32, numeric_fallback_owned: bool) -> io::Result<()> {
        if let Some(pidfd) = &self.pidfd {
            // SAFETY: pidfd is owned and live; null siginfo requests ordinary
            // signal delivery to this stable process identity.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    signal,
                    ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if result == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ESRCH) => return Ok(()),
                Some(libc::ENOSYS | libc::EINVAL | libc::EPERM) => {}
                _ => return Err(error),
            }
        }
        if numeric_fallback_owned && self.verify()?.is_some() {
            // This original identity is our unreaped child. No other process
            // can recycle its PID while the exclusive wait contract holds.
            if unsafe { libc::kill(self.identity.pid, signal) } < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
        }
        if !numeric_fallback_owned && signal != libc::SIGKILL {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "safe foreground signal forwarding requires pidfd support",
            ));
        }
        // Cleanup kills the root first. A non-adopted process without a usable
        // pidfd becomes an owned child as its parent is killed in a later scan.
        Ok(())
    }

    fn reap_adopted(&self, owner: libc::pid_t) -> io::Result<Option<i32>> {
        if let Some(pidfd) = &self.pidfd {
            let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
            // P_PIDFD selects this exact identity and cannot accidentally wait
            // for an unrelated child after numeric PID reuse. ECHILD means its
            // sandbox parent has not yet died/reaped it; scan again later.
            let result = unsafe {
                libc::waitid(
                    libc::P_PIDFD,
                    pidfd.as_raw_fd() as libc::id_t,
                    info.as_mut_ptr(),
                    libc::WEXITED | libc::WNOHANG | libc::__WALL,
                )
            };
            if result == 0 {
                let info = unsafe { info.assume_init() };
                return if unsafe { info.si_pid() } == 0 {
                    Ok(None)
                } else {
                    wait_status(&info).map(Some)
                };
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ECHILD | libc::ESRCH) => return Ok(None),
                Some(libc::EINTR) => return Ok(None),
                Some(libc::ENOSYS | libc::EINVAL | libc::EPERM) => {}
                _ => return Err(error),
            }
        }
        // The fallback does not use waitpid(-1). Verify this identity is an
        // adopted zombie owned by us before selecting its numeric PID.
        if self
            .verify()?
            .is_some_and(|stat| stat.ppid == owner && stat.state == b'Z')
        {
            let mut status = 0;
            let result = unsafe {
                libc::waitpid(self.identity.pid, &mut status, libc::WNOHANG | libc::__WALL)
            };
            if result > 0 {
                return Ok(Some(status));
            }
            if result < 0 {
                let error = io::Error::last_os_error();
                if !matches!(error.raw_os_error(), Some(libc::ECHILD | libc::EINTR)) {
                    return Err(error);
                }
            }
        }
        Ok(None)
    }
}

pub(super) fn wait_status(info: &libc::siginfo_t) -> io::Result<i32> {
    let value = unsafe { info.si_status() };
    match info.si_code {
        libc::CLD_EXITED => Ok(value << 8),
        libc::CLD_KILLED => Ok(value & 0x7f),
        libc::CLD_DUMPED => Ok((value & 0x7f) | 0x80),
        _ => Err(invalid("unexpected waitid event")),
    }
}

fn signal_group(pgid: libc::pid_t, signal: i32) -> io::Result<()> {
    if unsafe { libc::kill(-pgid, signal) } < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}

fn scan_processes(include: impl Fn(&ProcStat) -> bool) -> io::Result<Vec<ProcStat>> {
    let mut members = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        else {
            continue;
        };
        if let Some(stat) = read_stat_snapshot(pid)? {
            if include(&stat) {
                members.push(stat);
            }
        }
    }
    Ok(members)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcStat {
    pid: libc::pid_t,
    ppid: libc::pid_t,
    pgid: libc::pid_t,
    sid: libc::pid_t,
    starttime: u64,
    state: u8,
}

fn read_stat(pid: libc::pid_t) -> io::Result<Option<ProcStat>> {
    read_stat_snapshot(pid)?
        .map(require_group_identity)
        .transpose()
}

fn require_group_identity(stat: ProcStat) -> io::Result<ProcStat> {
    if stat.pgid <= 0 || stat.sid <= 0 {
        return Err(invalid("proc task no longer has a usable group identity"));
    }
    Ok(stat)
}

fn read_stat_snapshot(pid: libc::pid_t) -> io::Result<Option<ProcStat>> {
    match fs::read(format!("/proc/{pid}/stat")) {
        Ok(bytes) => {
            let stat = parse_stat(&bytes)?;
            if stat.pid != pid {
                return Err(invalid("proc stat PID does not match its directory"));
            }
            Ok(Some(stat))
        }
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn parse_stat(bytes: &[u8]) -> io::Result<ProcStat> {
    let open = bytes
        .iter()
        .position(|byte| *byte == b'(')
        .ok_or_else(|| invalid("missing proc comm"))?;
    let close = bytes
        .windows(2)
        .rposition(|pair| pair == b") ")
        .ok_or_else(|| invalid("unterminated proc comm"))?;
    if close <= open {
        return Err(invalid("invalid proc comm"));
    }
    let pid = number::<libc::pid_t>(&bytes[..open])?;
    let fields = bytes[close + 2..]
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if fields.len() < 20 || fields[0].len() != 1 || !fields[0][0].is_ascii_alphabetic() {
        return Err(invalid("short or malformed proc stat fields"));
    }
    if pid <= 0 {
        return Err(invalid("invalid proc PID"));
    }
    let ppid = number::<libc::pid_t>(fields[1])?;
    let pgid = number::<libc::pid_t>(fields[2])?;
    let sid = number::<libc::pid_t>(fields[3])?;
    // Linux do_task_stat initializes ppid=0, pgid=sid=-1. They remain at
    // those sentinels if lock_task_sighand fails while a task is released.
    // This is a valid disappearing-task snapshot, not corrupted procfs. The
    // state character was read earlier and need not already be X or Z.
    // https://github.com/torvalds/linux/blob/v6.6/fs/proc/array.c#L475-L560
    if ppid < 0
        || pgid < -1
        || sid < -1
        || (pgid == -1 && (ppid != 0 || sid != -1))
        || (sid == -1 && pgid != -1)
    {
        return Err(invalid("invalid proc parent or group PID"));
    }
    Ok(ProcStat {
        pid,
        ppid,
        pgid,
        sid,
        starttime: number(fields[19])?,
        state: fields[0][0],
    })
}

fn number<T: std::str::FromStr>(bytes: &[u8]) -> io::Result<T> {
    std::str::from_utf8(bytes)
        .map_err(|_| invalid("non-ASCII proc numeric field"))?
        .trim()
        .parse()
        .map_err(|_| invalid("invalid proc numeric field"))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, Write},
        os::unix::process::CommandExt,
        process::{Child, Command, Stdio},
    };

    #[test]
    fn cgroup_reaping_rejects_foreign_ownership_and_records_root_consumption() {
        const NAME: &str = "enforcement::reaper::tests::cgroup_reaping_rejects_foreign_ownership_and_records_root_consumption";
        if std::env::var_os("HYPERSHELL_CGROUP_REAP_RUNNER").is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env("HYPERSHELL_CGROUP_REAP_RUNNER", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        enable_subreaper().unwrap();
        let Some(mut group) =
            super::super::cgroup::CgroupLease::create_for_current_user(None, None).unwrap()
        else {
            eprintln!("SKIP reason=cgroup reaping requires delegation");
            return;
        };
        let mut other = super::super::cgroup::CgroupLease::create_for_current_user(None, None)
            .unwrap()
            .unwrap();
        let mut child = Command::new("/bin/sleep")
            .arg("10")
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        fs::write(group.path().join("cgroup.procs"), pid.to_string()).unwrap();
        let tree = ProcessTree::capture(pid, false).unwrap();
        group.kill_and_wait().unwrap();
        let (mut status, mut reaped) = (None, false);
        assert_eq!(
            tree.reap_cgroup(&other, &mut status, &mut reaped)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(!reaped && status.is_none());
        assert!(tree.reap_cgroup(&other, &mut Some(0), &mut true).is_err());
        assert!(tree.root.verify().unwrap().is_some());
        tree.reap_cgroup(&group, &mut status, &mut reaped).unwrap();
        assert!(reaped && libc::WIFSIGNALED(status.unwrap()));
        assert_eq!(libc::WTERMSIG(status.unwrap()), libc::SIGKILL);
        tree.reap_cgroup(&group, &mut status, &mut reaped).unwrap();
        let mut stolen = None;
        assert!(tree.reap_cgroup(&group, &mut stolen, &mut false).is_err());
        assert_eq!(child.wait().unwrap_err().raw_os_error(), Some(libc::ECHILD));
        group.cleanup().unwrap();
        other.cleanup().unwrap();
    }

    #[test]
    fn proc_view_rejects_equal_pids_in_nested_namespaces() {
        let stat = stat(b"caller");
        let pid = parse_stat(&stat).unwrap().pid;
        assert!(verify_proc_identity(&stat, format!("NStgid:\t{pid}\n").as_bytes(), pid).is_ok());
        for status in [
            format!("NStgid:\t{pid}\t{pid}\n"),
            String::new(),
            "NStgid:\t0\n".into(),
        ] {
            assert!(
                verify_proc_identity(&stat, status.as_bytes(), pid).is_err(),
                "{status}"
            );
        }
    }

    fn stat(comm: &[u8]) -> Vec<u8> {
        let mut bytes = b"123 (".to_vec();
        bytes.extend_from_slice(comm);
        bytes.extend_from_slice(b") S 42 123 42 0 -1 1 2 3 4 5 6 7 8 9 10 11 12 13 98765 0\n");
        bytes
    }

    #[test]
    fn proc_stat_parsing_handles_parentheses_spaces_and_non_utf8_comm() {
        let parsed = parse_stat(&stat(b"payload ) (name\xff")).unwrap();
        assert_eq!(
            parsed,
            ProcStat {
                pid: 123,
                ppid: 42,
                pgid: 123,
                sid: 42,
                starttime: 98765,
                state: b'S'
            }
        );
    }

    #[test]
    fn released_task_sentinel_is_not_a_usable_root_or_group_member() {
        // do_task_stat can read R before losing sighand, so state alone cannot
        // distinguish this valid release snapshot from malformed proc output.
        let bytes = b"123 (exiting) R 0 -1 -1 0 -1 1 2 3 4 5 6 7 8 9 10 11 0 0 98765 0\n";
        let released = parse_stat(bytes).unwrap();
        assert_eq!(released.pgid, -1);
        assert_eq!(released.ppid, 0);
        assert_eq!(
            require_group_identity(released).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_ne!(
            released.pgid, 123,
            "a released unrelated task cannot join this job's scan"
        );
        for invalid in [
            b"123 (bad) R -1 123 42 0 -1 1 2 3 4 5 6 7 8 9 10 11 0 0 98765 0".as_slice(),
            b"123 (bad) R 0 -2 -1 0 -1 1 2 3 4 5 6 7 8 9 10 11 0 0 98765 0",
            b"123 (bad) R 42 -1 -1 0 -1 1 2 3 4 5 6 7 8 9 10 11 0 0 98765 0",
            b"123 (bad) R 0 -1 42 0 -1 1 2 3 4 5 6 7 8 9 10 11 0 0 98765 0",
        ] {
            assert_eq!(
                parse_stat(invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn malformed_proc_stat_is_an_error_not_an_empty_group() {
        for bytes in [
            b"".as_slice(),
            b"123 no comm",
            b"123 (name) S 1 2",
            b"-1 (name) S 1 2",
        ] {
            assert_eq!(
                parse_stat(bytes).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        let mut bytes = stat(b"name");
        let last = bytes
            .windows(5)
            .position(|value| value == b"98765")
            .unwrap();
        bytes[last] = b'x';
        assert!(parse_stat(&bytes).is_err());
    }

    #[test]
    fn capture_refuses_runtime_and_unrelated_processes() {
        assert!(ProcessTree::capture(unsafe { libc::getpid() }, false).is_err());
        assert!(ProcessTree::capture(1, true).is_err());
        let parent = unsafe { libc::getppid() };
        if parent > 1 {
            assert!(ProcessTree::capture(parent, true).is_err());
        }
    }

    #[test]
    fn reads_the_real_runtime_identity() {
        let pid = unsafe { libc::getpid() };
        let current = read_stat(pid).unwrap().unwrap();
        assert_eq!(current.pid, pid);
        assert_eq!(current.ppid, unsafe { libc::getppid() });
        assert_eq!(current.pgid, unsafe { libc::getpgid(0) });
        assert_eq!(current.sid, unsafe { libc::getsid(0) });
    }

    // Each runner has an isolated subreaper and exclusive child-wait ownership;
    // the ordinary parallel test harness never changes these process contracts.
    #[test]
    fn private_session_foreground_signal_and_orphan_cleanup_preserve_unrelated_children() {
        session_case(false);
    }

    #[test]
    fn private_session_cleanup_without_pidfds_reaps_all_job_control_groups() {
        session_case(true);
    }

    fn session_case(deny_pidfds: bool) {
        const RUNNER: &str = "HYPERSHELL_REAPER_SESSION_RUNNER";
        let name = if deny_pidfds {
            "enforcement::reaper::tests::private_session_cleanup_without_pidfds_reaps_all_job_control_groups"
        } else {
            "enforcement::reaper::tests::private_session_foreground_signal_and_orphan_cleanup_preserve_unrelated_children"
        };
        if std::env::var_os(RUNNER).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(RUNNER, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "session fixture failed: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        unsafe {
            libc::alarm(10);
        }
        enable_subreaper().unwrap();
        if deny_pidfds {
            block_pidfd_operations();
        }
        let mut unrelated = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "enforcement::reaper::tests::session_payload",
                "--nocapture",
            ])
            .env("HYPERSHELL_REAPER_SESSION_PAYLOAD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut fixture = SessionFixture {
            child,
            descendants: Vec::new(),
        };
        let root = fixture.child.id() as i32;
        let mut output = io::BufReader::new(fixture.child.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(
                output.read_line(&mut line).unwrap(),
                0,
                "payload exited before readiness"
            );
            if line.starts_with("SESSION ") {
                break;
            }
        }
        let pids: Vec<i32> = line
            .split_whitespace()
            .skip(1)
            .map(|pid| pid.parse().unwrap())
            .collect();
        assert_eq!(pids.len(), 2);
        for pid in &pids {
            let stat = read_stat(*pid).unwrap().unwrap();
            assert_eq!(stat.sid, root);
            assert_eq!(stat.pgid, *pid);
            fixture
                .descendants
                .push(PinnedProcess::capture(stat).unwrap().unwrap());
        }
        let mut tree = ProcessTree::capture(root, true).unwrap();
        // A caller-supplied foreground ID from another session never authorizes
        // a signal, even when that same-UID process happens to exist.
        tree.signal(libc::SIGTERM, Some(unrelated.id() as i32))
            .unwrap();
        assert!(unrelated.try_wait().unwrap().is_none());
        if !deny_pidfds {
            tree.signal(libc::SIGTERM, Some(pids[0])).unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            while read_stat_snapshot(pids[0])
                .unwrap()
                .is_some_and(|stat| stat.state != b'Z')
            {
                assert!(
                    Instant::now() < deadline,
                    "foreground process did not receive SIGTERM"
                );
                thread::sleep(SCAN_INTERVAL);
            }
            assert_ne!(read_stat(pids[1]).unwrap().unwrap().state, b'Z');
            assert_ne!(read_stat(root).unwrap().unwrap().state, b'Z');
        } else {
            assert_eq!(
                tree.signal(libc::SIGTERM, Some(pids[0]))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::Unsupported
            );
        }
        // Also exercise a naturally exited leader: groups retain its SID and
        // still require cleanup. In the pidfd-denied case keep it alive so the
        // cleanup loop itself causes adoption before numeric signaling.
        if !deny_pidfds {
            fixture.child.stdin.take().unwrap().write_all(b"x").unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            while read_stat(root).unwrap().unwrap().state != b'Z' {
                assert!(Instant::now() < deadline, "leader did not become waitable");
                thread::sleep(SCAN_INTERVAL);
            }
        }
        tree.cleanup().unwrap();
        assert_eq!(
            read_stat(root).unwrap().unwrap().state,
            b'Z',
            "cleanup must retain the root identity"
        );
        for pid in pids {
            assert!(
                read_stat_snapshot(pid).unwrap().is_none(),
                "descendant {pid} was not reaped"
            );
        }
        assert!(unrelated.try_wait().unwrap().is_none());
        let status = fixture.child.wait().unwrap();
        if deny_pidfds {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(status.signal(), Some(libc::SIGKILL));
        } else {
            assert!(status.success());
        }
        unrelated.kill().unwrap();
        unrelated.wait().unwrap();
    }

    struct SessionFixture {
        child: Child,
        descendants: Vec<PinnedProcess>,
    }

    impl Drop for SessionFixture {
        fn drop(&mut self) {
            // This direct child is exclusively ours, so Child's numeric kill is
            // stable. Its death adopts descendants before fallback signaling.
            let _ = self.child.kill();
            let _ = self.child.wait();
            let owner = unsafe { libc::getpid() };
            for process in &self.descendants {
                let owned = process
                    .verify()
                    .ok()
                    .flatten()
                    .is_some_and(|stat| stat.ppid == owner);
                let _ = process.kill(owned);
                let _ = process.reap_adopted(owner);
            }
        }
    }

    fn block_pidfd_operations() {
        let mut filter = vec![libc::sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        }];
        for number in [libc::SYS_pidfd_open, libc::SYS_pidfd_send_signal] {
            filter.extend([
                libc::sock_filter {
                    code: 0x15,
                    jt: 0,
                    jf: 1,
                    k: number as u32,
                },
                libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: 0x0005_0000 | libc::EPERM as u32,
                },
            ]);
        }
        filter.push(libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x7fff_0000,
        });
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        assert_eq!(
            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
            0
        );
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_seccomp, 1, 0, &program) },
            0
        );
    }

    #[test]
    fn session_payload() {
        if std::env::var_os("HYPERSHELL_REAPER_SESSION_PAYLOAD").is_none() {
            return;
        }
        assert!(unsafe { libc::setsid() } > 0);
        let mut ready = [0; 2];
        assert_eq!(
            unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let mut pids = [0; 2];
        for pid in &mut pids {
            *pid = unsafe { libc::fork() };
            assert!(*pid >= 0);
            if *pid == 0 {
                // Only async-signal-safe libc calls run after this fixture's
                // fork. No Rust locks or test-harness state enter the child.
                unsafe {
                    libc::alarm(10);
                    libc::close(ready[0]);
                    if libc::setpgid(0, 0) != 0 {
                        libc::_exit(125);
                    }
                    libc::write(ready[1], b"x".as_ptr().cast(), 1);
                    loop {
                        libc::pause();
                    }
                }
            }
        }
        let mut byte = 0u8;
        for _ in pids {
            assert_eq!(
                unsafe { libc::read(ready[0], (&mut byte as *mut u8).cast(), 1) },
                1
            );
        }
        println!("SESSION {} {}", pids[0], pids[1]);
        io::stdout().flush().unwrap();
        assert_eq!(
            unsafe { libc::read(0, (&mut byte as *mut u8).cast(), 1) },
            1
        );
        unsafe {
            libc::_exit(0);
        }
    }
}
