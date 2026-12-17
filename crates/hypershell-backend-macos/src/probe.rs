use super::launcher::{close_inherited_fds, ChildGuard};
use crate::capture::{drain, nonblocking, Readiness};
use std::{
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    process::{Command, ExitStatus, Stdio},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};

pub(super) fn exit_notification(pid: u32) -> io::Result<OwnedFd> {
    let queue = unsafe { libc::kqueue() };
    if queue < 0 {
        return Err(io::Error::last_os_error());
    }
    let queue = unsafe { OwnedFd::from_raw_fd(queue) };
    let exit = libc::kevent {
        ident: pid as _,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: null_mut(),
    };
    if unsafe { libc::kevent(queue.as_raw_fd(), &exit, 1, null_mut(), 0, null()) } < 0
        && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    {
        return Err(io::Error::last_os_error());
    }
    Ok(queue)
}

fn run_probe(command: &mut Command, timeout: Duration) -> io::Result<(ExitStatus, Vec<u8>)> {
    let mut child = ChildGuard {
        child: command
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
        reaped: false,
    };
    let stderr = child.child.stderr.take().unwrap();
    nonblocking(stderr.as_raw_fd())?;
    let queue = exit_notification(child.child.id())?;
    let mut watch = Readiness::new([stderr.as_raw_fd(), queue.as_raw_fd()]);
    let (mut error, mut exceeded) = (Vec::new(), false);
    let deadline = Instant::now() + timeout;
    loop {
        let status = child.child.try_wait()?;
        child.reaped = status.is_some();
        let remaining = 4096_usize.saturating_sub(error.len());
        drain(stderr.as_raw_fd(), remaining, &mut exceeded, |bytes| {
            error.extend_from_slice(bytes)
        })?;
        if exceeded {
            return Err(io::Error::other("oversized Seatbelt probe diagnostics"));
        }
        if let Some(status) = status {
            return Ok((status, error));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Seatbelt probe timed out",
            ));
        }
        watch.wait(Some(remaining))?;
    }
}

const DENIAL: &str = "hypershell probe: hosts read denied with EPERM";
#[cfg(native_seatbelt_probe)]
const PROFILE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/probe.bin"));
#[cfg(not(native_seatbelt_probe))]
const PROFILE: &[u8] = &[];
#[cfg(native_seatbelt_probe)]
const KERNEL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/probe.kernel"));
#[cfg(not(native_seatbelt_probe))]
const KERNEL: &[u8] = &[];

fn apply_compiled(profile: &[u8], kernel: &[u8]) -> io::Result<()> {
    use super::compiled;
    #[link(name = "sandbox")]
    unsafe extern "C" {
        fn sandbox_apply(profile: *mut compiled::Profile) -> std::ffi::c_int;
    }
    if compiled::kernel_build()? != kernel {
        return Err(io::Error::other("compiled Seatbelt probe kernel build mismatch; clean hypershell-backend-macos and rebuild on this macOS"));
    }
    if profile.is_empty() || profile.len() > compiled::MAX_PROFILE {
        return Err(io::Error::other("invalid compiled Seatbelt profile size"));
    }
    let mut profile = compiled::Profile {
        builtin: null_mut(),
        data: profile.as_ptr(),
        size: profile.len(),
    };
    if unsafe { sandbox_apply(&mut profile) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// Fixed internal command, invoked in a fresh, clean-environment process.
pub fn probe_helper() -> io::Result<()> {
    close_inherited_fds(2)?;
    if !PROFILE.is_empty() && super::compiled::kernel_build()? == KERNEL {
        apply_compiled(PROFILE, KERNEL)?;
    } else {
        let source =
            std::ffi::CStr::from_bytes_with_nul(concat!(include_str!("probe.sb"), "\0").as_bytes())
                .map_err(io::Error::other)?;
        super::seatbelt::apply(source)?;
    }
    match std::fs::File::open("/etc/hosts") {
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => {}
        _ => return Err(io::Error::other("Seatbelt probe did not deny hosts read")),
    }
    eprintln!("{DENIAL}");
    Err(Command::new("/usr/bin/true").env_clear().exec())
}

/// The calling Runtime image must dispatch the fixed `probe_helper` entry point.
pub(super) fn verify() -> io::Result<()> {
    // Prove the host can open the same file before attributing EPERM to Seatbelt.
    let _ = std::fs::File::open("/etc/hosts")?;
    let (status, error) = run_probe(
        Command::new(std::env::current_exe()?)
            .arg("__seatbelt_probe")
            .env_clear(),
        Duration::from_secs(3),
    )?;
    if !status.success() || error.strip_suffix(b"\n") != Some(DENIAL.as_bytes()) {
        return Err(io::Error::other(
            "successful exec and file-read denial were not both observed",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(native_seatbelt_probe)]
    #[test]
    fn compiled_probe_rejects_wrong_kernel_and_invalid_bytes() {
        const NAME: &str = "probe::tests::compiled_probe_rejects_wrong_kernel_and_invalid_bytes";
        const CASE: &str = "HYPERSHELL_COMPILED_PROBE_TEST";
        let Some(case) = std::env::var_os(CASE) else {
            for case in ["kernel", "empty", "truncated"] {
                let (status, error) = run_probe(
                    Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", NAME, "--nocapture"])
                        .env(CASE, case),
                    Duration::from_secs(3),
                )
                .unwrap();
                assert!(status.success(), "{}", String::from_utf8_lossy(&error));
            }
            return;
        };
        // A malformed profile must never confine the parent test runner.
        let (profile, kernel) = match case.to_str().unwrap() {
            "kernel" => (PROFILE, b"wrong-kernel\0".as_slice()),
            "empty" => (b"".as_slice(), KERNEL),
            "truncated" => (&PROFILE[..8], KERNEL),
            _ => unreachable!(),
        };
        let error = apply_compiled(profile, kernel).unwrap_err();
        if case == "kernel" {
            assert!(error.to_string().contains("kernel build mismatch"));
        }
        std::fs::File::open("/etc/hosts").unwrap();
    }

    #[test]
    fn exit_notification_wakes_without_reaping_the_leader() {
        let mut child = ChildGuard {
            child: Command::new("/bin/sleep").arg("30").spawn().unwrap(),
            reaped: false,
        };
        let queue = exit_notification(child.child.id()).unwrap();
        assert_eq!(
            unsafe { libc::kill(child.child.id() as i32, libc::SIGKILL) },
            0
        );
        let mut event = libc::pollfd {
            fd: queue.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut event, 1, 1000) }, 1);
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe {
                libc::waitid(
                    libc::P_PID,
                    child.child.id(),
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            },
            0
        );
        assert_eq!(info.si_pid as u32, child.child.id());
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(child.child.wait().unwrap().signal(), Some(libc::SIGKILL));
        child.reaped = true;
    }

    #[test]
    fn probe_timeout_and_diagnostic_overflow_kill_and_reap() {
        for (index, (payload, kind)) in [
            ("exec /bin/sleep 30", io::ErrorKind::TimedOut),
            ("exec /usr/bin/yes >&2", io::ErrorKind::Other),
        ]
        .into_iter()
        .enumerate()
        {
            let marker = std::env::temp_dir()
                .join(format!("hypershell-probe-{}-{index}", std::process::id()));
            let error = run_probe(
                Command::new("/bin/sh")
                    .args(["-c", &format!("echo $$ > \"$MARKER\"; {payload}")])
                    .env("MARKER", &marker),
                Duration::from_millis(100),
            )
            .unwrap_err();
            assert_eq!(error.kind(), kind);
            let pid = std::fs::read_to_string(&marker)
                .unwrap()
                .trim()
                .parse::<i32>()
                .unwrap();
            assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
            assert_eq!(unsafe { libc::waitpid(pid, null_mut(), libc::WNOHANG) }, -1);
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
            std::fs::remove_file(marker).unwrap();
        }
    }
}
