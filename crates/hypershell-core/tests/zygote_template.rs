#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! These are template-process tests, not an unconfined job execution API.
//! Environment and descriptor contamination occurs only in an exec'd helper.

use hypershell_core::execution::zygote::{ForkProbe, Template, TemplateInfo};
use std::{
    collections::BTreeSet,
    fs,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Barrier,
    },
    thread,
    time::{Duration, Instant},
};

const MODE_ENV: &str = "HYPERSHELL_ZYGOTE_TEST_MODE";
const ROOT_ENV: &str = "HYPERSHELL_ZYGOTE_TEST_ROOT";
const COMPLETE: &str = "zygote-contamination-checks-complete";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-zygote-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn process_state(pid: u32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

fn wait_until(mut condition: impl FnMut() -> bool, description: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if condition() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out: {description}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn assert_reaped(pid: u32) {
    wait_until(
        || process_state(pid).is_none(),
        &format!("process {pid} must be reaped"),
    );
}

fn actual_fds(pid: u32) -> BTreeSet<i32> {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .map(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_str()
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect()
}

fn assert_startup_fds(pid: u32, reported: &[i32]) {
    assert!(reported.len() >= 3 && reported.len() <= 8);
    assert_eq!(&reported[..3], &[0, 1, 2]);
    assert!(reported.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        actual_fds(pid),
        reported.iter().copied().collect::<BTreeSet<_>>()
    );
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    for fd in reported.iter().copied().skip(3) {
        let target = fs::read_link(format!("/proc/{pid}/fd/{fd}")).unwrap();
        let path = target.to_str().unwrap();
        assert!(target.is_absolute(), "{path}");
        assert!(
            maps.lines().any(|line| line.contains(path)),
            "fd {fd} -> {path} is not a mapped runtime file"
        );
        let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")).unwrap();
        let flags = info
            .lines()
            .find_map(|line| line.strip_prefix("flags:\t"))
            .unwrap();
        let flags = u32::from_str_radix(flags.trim(), 8).unwrap();
        assert_eq!(flags & 0o3, 0, "extra fd {fd} must be O_RDONLY");
    }
}

fn assert_clean_ready(info: &TemplateInfo, runtime_pid: u32) {
    assert_eq!(info.schema, 1);
    assert_eq!(info.kind, "ready");
    assert_ne!(info.pid, runtime_pid);
    assert_eq!(info.ppid, runtime_pid);
    assert_eq!(info.threads, 1);
    assert!(info.isolated);
    assert!(info.no_site);
    assert!(info.no_user_site);
    assert!(info.frozen_objects > 0);
    assert_eq!(info.cwd, "/");
    let keys: BTreeSet<_> = info.environment_keys.iter().map(String::as_str).collect();
    assert_eq!(keys, BTreeSet::from(["LANG", "LC_ALL", "PATH"]));
    assert_startup_fds(info.pid, &info.open_fds);
    assert!(!info.sys_path.is_empty());
    assert!(info
        .sys_path
        .iter()
        .all(|path| { !path.is_empty() && Path::new(path).is_absolute() && path != "/" }));

    assert_eq!(
        fs::read_link(format!("/proc/{}/cwd", info.pid)).unwrap(),
        Path::new("/")
    );
    assert_eq!(
        fs::read_dir(format!("/proc/{}/task", info.pid))
            .unwrap()
            .count(),
        1
    );
    let command = fs::read(format!("/proc/{}/cmdline", info.pid)).unwrap();
    let arguments: Vec<_> = command
        .split(|byte| *byte == 0)
        .filter(|argument| !argument.is_empty())
        .collect();
    assert!(arguments.len() >= 6);
    assert_eq!(
        &arguments[..5],
        [b"/usr/bin/python3".as_slice(), b"-I", b"-S", b"-u", b"-c"]
    );
    let environment = fs::read(format!("/proc/{}/environ", info.pid)).unwrap();
    let environment: BTreeSet<_> = environment
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8(entry.to_vec()).unwrap())
        .collect();
    assert_eq!(environment.len(), 3);
    assert!(environment.contains("LANG=C.UTF-8"));
    assert!(environment.contains("LC_ALL=C.UTF-8"));
    assert!(environment.iter().any(|entry| entry.starts_with("PATH=")));
}

fn assert_probe(probe: &ForkProbe, template_pid: u32) {
    assert_eq!(probe.schema, 1);
    assert_eq!(probe.kind, "forked");
    assert_ne!(probe.pid, template_pid);
    assert_ne!(probe.pid, std::process::id());
    assert_eq!(probe.parent_pid, template_pid);
    assert_eq!(probe.threads, 1);
    assert!(probe.frozen_objects > 0);
    assert!(probe.at_fork_before);
    assert!(probe.at_fork_parent);
    assert!(probe.at_fork_child);
    assert!(probe.random_reseeded);
    assert_eq!(probe.exit_code, 0);
    assert!(probe.reaped);
    assert_reaped(probe.pid);
}

#[test]
fn template_is_a_clean_single_threaded_exec_from_a_multithreaded_runtime() {
    // Keep several application threads alive while the fixed Python process
    // starts. The runtime process itself must never become the fork template.
    let barrier = Arc::new(Barrier::new(5));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                barrier.wait();
            })
        })
        .collect();
    barrier.wait();
    let result = Template::spawn();
    barrier.wait();
    for thread in threads {
        thread.join().unwrap();
    }
    let mut template = result.unwrap();
    assert_eq!(template.pid(), template.info().pid);
    assert_clean_ready(template.info(), std::process::id());
    let pid = template.pid();
    assert_probe(&template.fork_probe().unwrap(), pid);
    template.shutdown().unwrap();
    assert_reaped(pid);
}

#[test]
fn repeated_fork_probes_use_cpython_hooks_and_reap_each_child() {
    let mut template = Template::spawn().unwrap();
    let template_pid = template.pid();
    let mut children = BTreeSet::new();
    for _ in 0..4 {
        let probe = template.fork_probe().unwrap();
        assert_probe(&probe, template_pid);
        assert!(children.insert(probe.pid), "probe reused a live process");
        assert!(process_state(template_pid).is_some_and(|state| state != 'Z'));
    }
    template.shutdown().unwrap();
    assert_reaped(template_pid);
}

#[test]
fn template_survives_creator_thread_exit_and_can_move_between_threads() {
    let template = thread::spawn(Template::spawn).join().unwrap().unwrap();
    let pid = template.pid();
    // A child launched by the temporary creating thread would receive its
    // parent-death signal here. The template's dedicated worker stays alive.
    thread::sleep(Duration::from_millis(100));
    assert!(process_state(pid).is_some_and(|state| state != 'Z'));
    thread::spawn(move || {
        let mut template = template;
        assert_clean_ready(template.info(), std::process::id());
        assert_probe(&template.fork_probe().unwrap(), pid);
        template.shutdown().unwrap();
    })
    .join()
    .unwrap();
    assert_reaped(pid);
}

#[test]
fn shutdown_is_idempotent_and_drop_reaps_the_template() {
    let mut template = Template::spawn().unwrap();
    let pid = template.pid();
    template.shutdown().unwrap();
    template.shutdown().unwrap();
    assert_reaped(pid);
    drop(template);

    let template = Template::spawn().unwrap();
    let pid = template.pid();
    drop(template);
    assert_reaped(pid);
}

fn helper_command(root: &Path, mode: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "zygote_process_helper",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(MODE_ENV, mode)
        .env(ROOT_ENV, root);
    command
}

#[test]
fn template_does_not_inherit_secrets_python_injection_or_open_descriptors() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("secret"), "must stay in the runtime").unwrap();
    let startup = format!(
        "from pathlib import Path\nPath({:?}).write_text('injected')\nraise RuntimeError('workspace injection')\n",
        fixture.0.join("injected").to_str().unwrap()
    );
    for name in [
        "sitecustomize.py",
        "usercustomize.py",
        "random.py",
        "startup.py",
    ] {
        fs::write(fixture.0.join(name), &startup).unwrap();
    }
    let output = helper_command(&fixture.0, "contamination")
        .current_dir(&fixture.0)
        .env("HYPERSHELL_TEST_SECRET", "private-runtime-token")
        .env("AWS_SECRET_ACCESS_KEY", "private-aws-token")
        .env("OPENAI_API_KEY", "private-api-token")
        .env("PYTHONPATH", &fixture.0)
        .env("PYTHONHOME", &fixture.0)
        .env("PYTHONSTARTUP", fixture.0.join("startup.py"))
        .env("LD_PRELOAD", fixture.0.join("missing-preload.so"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "helper failed: {}\nstdout:{}\nstderr:{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(fixture.0.join("completed")).unwrap(),
        COMPLETE
    );
    assert!(!fixture.0.join("injected").exists());
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn killing_the_runtime_kills_its_template_without_a_live_orphan() {
    let fixture = Fixture::new();
    let mut runtime = ChildGuard(
        helper_command(&fixture.0, "parent-death")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let pid_file = fixture.0.join("template-pid");
    wait_until(
        || fs::read_to_string(&pid_file).is_ok_and(|text| text.parse::<u32>().is_ok()),
        "runtime must publish its template PID",
    );
    let template_pid: u32 = fs::read_to_string(pid_file).unwrap().parse().unwrap();
    assert!(process_state(template_pid).is_some_and(|state| state != 'Z'));
    runtime.0.kill().unwrap(); // Child::kill sends SIGKILL on Unix.
    assert!(!runtime.0.wait().unwrap().success());
    wait_until(
        || process_state(template_pid).is_none_or(|state| state == 'Z'),
        "PDEATHSIG must leave no live template after runtime SIGKILL",
    );
    // Another template in this test process may already have enabled the
    // runtime's subreaper. Reap the orphan if it was adopted here; otherwise
    // the guest init process owns its final wait.
    let mut status = 0;
    // SAFETY: this helper's now-orphaned template PID is known and status is
    // writable. WNOHANG never blocks and cannot consume another template PID.
    let reaped = unsafe { libc::waitpid(template_pid as i32, &mut status, libc::WNOHANG) };
    if reaped == template_pid as i32 {
        assert_reaped(template_pid);
    } else {
        assert_eq!(reaped, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }
}

#[test]
fn zygote_process_helper() {
    let Some(mode) = std::env::var_os(MODE_ENV) else {
        return;
    };
    let root = PathBuf::from(std::env::var_os(ROOT_ENV).unwrap());
    match mode.to_str().unwrap() {
        "contamination" => {
            let secret = fs::File::open(root.join("secret")).unwrap();
            let fd = secret.as_raw_fd();
            // SAFETY: fd belongs to the live File above. Only this exec'd
            // helper mutates its own descriptor inheritance flags.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0);
            // SAFETY: same live descriptor, clearing CLOEXEC deliberately
            // exercises the template launcher's inherited-FD protection.
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) },
                0
            );
            let mut template = Template::spawn().unwrap();
            assert_clean_ready(template.info(), std::process::id());
            assert!(!template
                .info()
                .sys_path
                .iter()
                .any(|path| Path::new(path).starts_with(&root)));
            for entry in fs::read_dir(format!("/proc/{}/fd", template.pid())).unwrap() {
                assert_ne!(
                    fs::read_link(entry.unwrap().path()).unwrap(),
                    root.join("secret")
                );
            }
            assert_probe(&template.fork_probe().unwrap(), template.pid());
            template.shutdown().unwrap();
            drop(secret);
            assert!(!root.join("injected").exists());
            fs::write(root.join("completed"), COMPLETE).unwrap();
        }
        "parent-death" => {
            let template = Template::spawn().unwrap();
            assert_clean_ready(template.info(), std::process::id());
            fs::write(root.join("template-pid"), template.pid().to_string()).unwrap();
            loop {
                thread::park();
            }
        }
        mode => panic!("unknown helper mode {mode}"),
    }
}
