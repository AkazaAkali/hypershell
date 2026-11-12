#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Drive a real outer terminal. The CLI must relay to its own, separate PTY
//! without changing the caller's shared descriptor flags or leaving raw mode.

use hypershell_core::capabilities::{self, ProbeReport};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let report = capabilities::probe().expect("probe PTY test kernel");
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_ENFORCEMENT").is_none()
                    || (report.namespace_ok && report.nnp_ok && report.seccomp_ok),
                "required kernel enforcement is unavailable: {report:?}"
            );
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_PTY_CGROUP").is_none()
                    || report.cgroup_writable,
                "required PTY delegated run has no writable cgroup"
            );
            if report.namespace_ok && report.nnp_ok && report.seccomp_ok {
                Some(report)
            } else {
                eprintln!("SKIP reason=namespace/NNP/seccomp unavailable; report={report:?}");
                None
            }
        })
        .as_ref()
}

fn shipped_usr_has_nested_mount() -> bool {
    fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .is_some_and(|mounts| {
            mounts.lines().any(|line| {
                line.split_whitespace()
                    .nth(4)
                    .is_some_and(|path| path.starts_with("/usr/"))
            })
        })
}

struct Fixture {
    root: PathBuf,
    profile: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-pty-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for name in ["home", "config", "automatic"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        let profile = root.join("interactive.toml");
        let fixture = Self { root, profile };
        fixture.write_profile(true, 1048576, 7000);
        fixture
    }

    fn write_profile(&self, interactive: bool, max_output: u64, timeout: u64) {
        // Exact native paths for this caller-selected test profile.
        let libraries = if cfg!(target_arch = "x86_64") {
            r#""/usr/bin", "/usr/lib64""#
        } else {
            r#""/usr/bin", "/usr/lib""#
        };
        fs::write(
            &self.profile,
            format!(
                r#"schema = 1
name = "pty-test"
abi_required = 3
supervisor_required = false
[fs]
backend = "plain"
tmp = "private"
readonly = [{libraries}, "/etc/ld.so.cache"]
writable = ["{{workspace}}", "{{job_scratch}}", "/dev/tty"]
[net]
mode = "none"
[unix]
mode = "deny"
[limits]
timeout = {timeout}
max_output_bytes = {max_output}
[process]
clean_env = true
no_new_privs = true
interactive = {interactive}
[degrade]
allow = ["no_cgroup"]
"#
            ),
        )
        .unwrap();
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("TMPDIR", self.root.join("automatic"));
        command
    }

    fn run(&self, case: &str, builtin: bool) {
        assert!(Path::new("/usr/bin/python3").is_file());
        assert!(Path::new("/bin/bash").is_file());
        let output = Command::new("/usr/bin/python3")
            .args(["-I", "-c", DRIVER])
            .arg(env!("CARGO_BIN_EXE_hypershell"))
            .arg(&self.root)
            .arg(if builtin {
                Path::new("agent-base")
            } else {
                &self.profile
            })
            .arg(case)
            .output()
            .unwrap();
        if builtin && shipped_usr_has_nested_mount() {
            assert_ne!(output.status.code(), Some(0));
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                text.contains("nested mount"),
                "shipped agent-base must fail closed before bash: {text}"
            );
            eprintln!(
                "VERIFIED REFUSAL: shipped agent-base profile rejected before bash because /usr contains a nested mount"
            );
            return;
        }
        assert_code(&output, 0);
        self.no_scratch();
    }

    fn no_scratch(&self) {
        assert_eq!(
            fs::read_dir(self.root.join("automatic")).unwrap().count(),
            0
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn assert_code(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

struct ManagedChild(std::process::Child);

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            // Even a failed assertion leaves Runtime time to reap the tree.
            unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
            let deadline = Instant::now() + Duration::from_secs(12);
            while self.0.try_wait().unwrap().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if self.0.try_wait().unwrap().is_none() {
                let _ = self.0.kill();
            }
        }
        let _ = self.0.wait();
    }
}

#[test]
fn interactive_profile_requires_a_terminal_instead_of_silently_capturing() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .arg("run")
        .arg("--profile")
        .arg(&fixture.profile)
        .args(["--", "/bin/echo", "must-not-execute"])
        .output()
        .unwrap();
    assert_code(&output, 126);
    assert!(output.stdout.is_empty());
    let diagnostic = String::from_utf8_lossy(&output.stderr).to_lowercase();
    assert!(diagnostic.contains("terminal") || diagnostic.contains("tty"));
    fixture.no_scratch();
}

#[test]
fn all_standard_descriptors_are_ttys_and_input_output_are_live() {
    let Some(_) = kernel() else { return };
    Fixture::new().run("input", false);
}

#[test]
fn write_only_terminal_stdin_is_not_upgraded_to_readable() {
    let Some(_) = kernel() else { return };
    Fixture::new().run("write-only-input", false);
}

#[test]
fn ctrl_c_interrupts_the_foreground_job_and_preserves_the_shell() {
    let Some(_) = kernel() else { return };
    Fixture::new().run("ctrl-c", false);
}

#[test]
fn sigwinch_copies_the_outer_window_size_to_the_private_terminal() {
    let Some(_) = kernel() else { return };
    Fixture::new().run("resize", false);
}

#[test]
fn external_sigint_targets_the_interactive_foreground_job() {
    let Some(_) = kernel() else { return };
    Fixture::new().run("external-int", false);
}

#[test]
fn external_sigterm_reaches_the_payload_before_reaping() {
    let Some(_) = kernel() else { return };
    Fixture::new().run("external-term", false);
}

#[test]
fn terminal_timeout_restores_the_callers_terminal() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    fixture.write_profile(true, 1048576, 250);
    fixture.run("timeout", false);
}

#[test]
fn terminal_output_budget_is_enforced_before_returning() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    fixture.write_profile(true, 4096, 7000);
    fixture.run("output-limit", false);
}

#[test]
fn shell_exit_reaps_background_jobs_in_different_process_groups() {
    let Some(_) = kernel() else { return };
    Fixture::new().run("background", false);
}

#[test]
fn outer_terminal_disconnect_reaps_the_whole_interactive_session() {
    let Some(_) = kernel() else { return };
    Fixture::new().run("disconnect", false);
}

#[test]
fn agent_base_interactive_bash_runs_with_real_cgroup_delegation() {
    let Some(probe) = kernel() else { return };
    if !probe.cgroup_writable {
        eprintln!("SKIP reason=agent-base interactive positive requires actual cgroup delegation");
        return;
    }
    Fixture::new().run("input", true);
}

fn captured_signal(signal: i32, name: &str) {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    fixture.write_profile(false, 1048576, 7000);
    let script = format!(
        "trap 'printf received > signal-marker; exit 0' {name}; printf ready > ready; while :; do /bin/sleep 0.05; done"
    );
    let mut child = ManagedChild(
        fixture
            .command()
            .arg("run")
            .arg("--profile")
            .arg(&fixture.profile)
            .args(["--", "/bin/sh", "-c", &script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !fixture.root.join("ready").exists() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "payload did not start"
        );
        assert!(Instant::now() < deadline, "payload never became ready");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(unsafe { libc::kill(child.0.id() as i32, signal) }, 0);
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            panic!("captured payload did not finish signal forwarding");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(128 + signal));
    assert_eq!(
        fs::read(fixture.root.join("signal-marker")).unwrap(),
        b"received"
    );
    fixture.no_scratch();
}

#[test]
fn non_tty_sigint_is_forwarded_to_a_real_payload_handler() {
    captured_signal(libc::SIGINT, "INT");
}

#[test]
fn non_tty_sigterm_is_forwarded_to_a_real_payload_handler() {
    captured_signal(libc::SIGTERM, "TERM");
}

const DRIVER: &str = r#"
import errno, fcntl, os, pathlib, pty, select, signal, struct, subprocess, sys, termios, time

binary, root, profile, case = sys.argv[1:]
root = pathlib.Path(root)
master, slave = pty.openpty()
initial_termios = termios.tcgetattr(slave)
initial_flags = fcntl.fcntl(slave, fcntl.F_GETFL)
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
os.set_blocking(master, False)
transcript = bytearray()
pending = bytearray()
child = None

def drain():
    while True:
        try:
            data = os.read(master, 65536)
        except BlockingIOError:
            return
        except OSError as error:
            if error.errno == errno.EIO:
                return
            raise
        if not data:
            return
        transcript.extend(data)
        pending.extend(data)

def expect(needle, timeout=5):
    deadline = time.monotonic() + timeout
    while True:
        drain()
        found = pending.find(needle)
        if found >= 0:
            del pending[:found + len(needle)]
            return
        if child.poll() is not None:
            raise AssertionError('CLI exited before ' + repr(needle))
        if time.monotonic() >= deadline:
            raise AssertionError('terminal did not produce ' + repr(needle))
        select.select([master], [], [], .025)

def send(data):
    deadline = time.monotonic() + 3
    while data:
        try:
            count = os.write(master, data)
            data = data[count:]
        except BlockingIOError:
            assert time.monotonic() < deadline, 'terminal input blocked'
            select.select([], [master], [], .025)

def finish(expected):
    deadline = time.monotonic() + 5
    while child.poll() is None:
        drain()
        assert time.monotonic() < deadline, 'CLI did not finish cleanup'
        select.select([master], [], [], .025)
    drain()
    assert child.returncode == expected, (child.returncode, expected)
    assert termios.tcgetattr(slave) == initial_termios, 'outer terminal left in raw mode'
    assert fcntl.fcntl(slave, fcntl.F_GETFL) == initial_flags, 'outer OFD flags changed'
    no_resources()

def no_resources():
    assert not list((root / 'automatic').iterdir()), 'CLI left private scratch behind'
    for line in pathlib.Path('/proc/self/cgroup').read_text().splitlines():
        if line.startswith('0::'):
            parent_group = pathlib.Path('/sys/fs/cgroup') / line[3:].lstrip('/')
            assert not any(path.name.startswith('hypershell.' + str(child.pid) + '.') for path in parent_group.iterdir()), 'CLI left an owned cgroup behind'

def shell_ready():
    expect(b'# ' if os.geteuid() == 0 else b'$ ')
    send(b"PS1='HS_PROMPT>'; stty -echo; printf 'SHELL_READY\\n'\n")
    expect(b'SHELL_READY\r\nHS_PROMPT>')

try:
    if case in ('ctrl-c', 'external-int', 'background', 'disconnect'):
        payload = ['/bin/bash', '--noprofile', '--norc', '-i']
    elif case == 'resize':
        payload = ['/bin/sh', '-c', "stty size; trap 'stty size' WINCH; printf 'RESIZE_READY\\n'; while [ ! -f resize-stop ]; do /bin/sleep .03; done"]
    elif case == 'external-term':
        payload = ['/bin/sh', '-c', "trap 'printf received > signal-marker; exit 0' TERM; printf 'TERM_READY\\n'; while :; do /bin/sleep .05; done"]
    elif case == 'timeout':
        payload = ['/bin/sh', '-c', "printf 'TIMEOUT_READY\\n'; exec /bin/sleep 30"]
    elif case == 'output-limit':
        payload = ['/bin/sh', '-c', "while :; do printf xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done"]
    else:
        payload = ['/bin/sh', '-c', "test -t 0 && test -t 1 && test -t 2 || exit 42; printf 'TTY_READY\\n'; IFS= read -r value; printf 'INPUT_RESULT:%s\\n' \"$value\""]
    env = dict(os.environ, HOME=str(root / 'home'), XDG_CONFIG_HOME=str(root / 'config'), TMPDIR=str(root / 'automatic'), TERM='xterm')
    def controlling_terminal():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    input_fd = os.open(os.ttyname(slave), os.O_WRONLY | os.O_NOCTTY) if case == 'write-only-input' else slave
    child = subprocess.Popen([binary, 'run', '--profile', profile, '--', *payload], cwd=root, env=env, stdin=input_fd, stdout=slave, stderr=slave, preexec_fn=controlling_terminal, close_fds=True)
    if input_fd != slave:
        os.close(input_fd)
    if case == 'write-only-input':
        finish(125)
        assert b'TTY_READY' not in transcript, 'write-only stdin was upgraded and payload ran'
    elif case in ('ctrl-c', 'external-int', 'background', 'disconnect'):
        shell_ready()
        if case in ('background', 'disconnect'):
            send(b"trap '' HUP; /bin/sh -c 'trap \"\" HUP TERM; exec /bin/sleep 30' & printf '%s %s\\n' \"$$\" \"$!\" > pids\n")
            expect(b'HS_PROMPT>')
            shell_pid, background_pid = map(int, (root / 'pids').read_text().split())
            assert os.getpgid(shell_pid) != os.getpgid(background_pid), 'bash background job did not get its own process group'
            if case == 'disconnect':
                os.close(master)
                master = -1
                child.wait(timeout=5)
                assert child.returncode in (129, 125), child.returncode
                assert fcntl.fcntl(slave, fcntl.F_GETFL) == initial_flags, 'outer OFD flags changed'
                no_resources()
            else:
                send(b'exit\n')
                finish(0)
            assert not pathlib.Path('/proc', str(shell_pid)).exists(), 'shell was not reaped'
            assert not pathlib.Path('/proc', str(background_pid)).exists(), 'background process group escaped cleanup'
        else:
            send(b'sleep 30\n')
            time.sleep(.15)
            if case == 'ctrl-c':
                send(b'\x03')
            else:
                os.kill(child.pid, signal.SIGINT)
            expect(b'HS_PROMPT>')
            send(b"printf 'AFTER_INT\\n'\n")
            expect(b'AFTER_INT\r\nHS_PROMPT>')
            send(b'exit\n')
            finish(0)
    elif case == 'resize':
        expect(b'24 80\r\n')
        expect(b'RESIZE_READY\r\n')
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 37, 101, 0, 0))
        os.kill(child.pid, signal.SIGWINCH)
        expect(b'37 101\r\n')
        (root / 'resize-stop').write_bytes(b'stop')
        finish(0)
    elif case == 'external-term':
        expect(b'TERM_READY\r\n')
        os.kill(child.pid, signal.SIGTERM)
        finish(143)
        assert (root / 'signal-marker').read_bytes() == b'received', 'SIGTERM was replaced by SIGKILL'
    elif case == 'timeout':
        expect(b'TIMEOUT_READY\r\n')
        finish(124)
    elif case == 'output-limit':
        finish(125)
        assert transcript.count(b'x') >= 4096, 'bounded PTY output was not relayed'
        assert transcript.count(b'x') < 8192, 'PTY output budget was not enforced'
    else:
        expect(b'TTY_READY\r\n')
        assert child.poll() is None, 'output only became visible after exit'
        send(b'hello terminal\n')
        expect(b'INPUT_RESULT:hello terminal\r\n')
        finish(0)
    print('PTY case passed:', case)
except BaseException:
    print('terminal transcript:', repr(bytes(transcript)), file=sys.stderr)
    raise
finally:
    if child is not None and child.poll() is None:
        child.send_signal(signal.SIGTERM)
        try:
            child.wait(timeout=9)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
    if master >= 0:
        os.close(master)
    os.close(slave)
"#;
