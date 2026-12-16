#![cfg(target_os = "linux")]

#[path = "support/inherited.rs"]
mod support;
use hypershell_core::execution::ExecutionBackend;
use std::{fs, process::Command};

#[test]
fn inherited_procfs_is_readonly_and_matches_the_callers_pid_view() {
    if !support::available() {
        return;
    }
    let fixture = support::Fixture::new();
    let runtime = support::runtime();
    let caller_user = fs::read_link("/proc/self/ns/user").unwrap();
    let caller_mount = fs::read_link("/proc/self/ns/mnt").unwrap();
    let caller_pid = fs::read_link("/proc/self/ns/pid").unwrap();
    let payload = format!(
        r#"import os, pathlib, errno
assert pathlib.Path('/proc/self/stat').read_text().split()[0] == str(os.getpid())
assert pathlib.Path('/proc/{}/status').is_file()
assert os.readlink('/proc/self/ns/user') != {caller_user:?}
assert os.readlink('/proc/self/ns/mnt') != {caller_mount:?}
assert os.readlink('/proc/self/ns/pid') == {caller_pid:?}
stat = os.statvfs('/proc/sys/kernel')
assert stat.f_flag & os.ST_RDONLY, (stat.f_flag, 'procfs is not mounted read-only')
# Ordinary users may hit EACCES before the read-only mount check; the mount flag above is authoritative.
try:
    fd = os.open('/proc/sys/kernel/hostname', os.O_WRONLY)
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES), e
else:
    os.close(fd)
    raise AssertionError('procfs is writable')
print('INHERITED_PROC_OK')
"#,
        std::process::id()
    );
    let result = runtime.run(fixture.job(&payload));
    let result = result.unwrap();
    assert_eq!(result.exit_code, 0, "{result:?}");
    assert_eq!(result.stdout, b"INHERITED_PROC_OK\n");
    assert!(result.enforcement_installed && result.workload_executed && result.reaped);
}

fn with_devices(selected: &[&str]) -> support::Fixture {
    let mut fixture = support::Fixture::new();
    fixture.source = fixture
        .source
        .replace("devices_default = \"allow\"", "devices_default = \"deny\"")
        .replace(
            "devices_allow = []",
            &format!("devices_allow = {selected:?}"),
        );
    fixture
}

#[test]
fn deny_mode_rejects_fd_links_when_proc_self_is_denied() {
    if !support::available() {
        return;
    }
    let runtime = support::runtime();
    for denied in ["/proc/self", "/proc/self/fd"] {
        for device in [
            "/dev/fd",
            "/dev/stdin",
            "/dev/stdout",
            "/dev/stderr",
            "/dev/shm",
        ] {
            let mut fixture = with_devices(&[device]);
            fixture.source =
                fixture
                    .source
                    .replacen("deny = []", &format!("deny = [{denied:?}]"), 1);
            let result = runtime.prepare(&fixture.job("pass"));
            if device == "/dev/shm" {
                result.unwrap();
            } else {
                let err = result.expect_err("denied procfs link was accepted");
                assert!(
                    err.to_string().contains("/proc/self/fd"),
                    "{device} {denied}: {err}"
                );
            }
        }
    }
}

#[test]
fn deny_mode_installs_only_requested_shm_and_fd_entries() {
    if !support::available() {
        return;
    }
    let runtime = support::runtime();
    let entries = [
        "/dev/shm",
        "/dev/fd",
        "/dev/stdin",
        "/dev/stdout",
        "/dev/stderr",
    ];
    for selected in entries.chunks(1).chain([entries.as_slice()]) {
        let fixture = with_devices(selected);
        let payload = format!(
            r#"
import os
expected = {selected:?}
assert sorted('/dev/' + name for name in os.listdir('/dev')) == sorted(expected)
assert os.statvfs('/dev').f_flag & os.ST_RDONLY
for path in expected:
    if path == '/dev/shm':
        fs = os.statvfs(path)
        flags = os.ST_NODEV | os.ST_NOEXEC | os.ST_NOSUID
        assert fs.f_flag & flags == flags and not fs.f_flag & os.ST_RDONLY
        assert fs.f_blocks * fs.f_frsize == 64 * 1024 * 1024
        with open('/dev/shm/check', 'xb') as f:
            f.write(b'ok')
        os.unlink('/dev/shm/check')
    elif path == '/dev/fd':
        read, write = os.pipe()
        os.write(write, b'ok')
        with open('/dev/fd/' + str(read), 'rb', buffering=0) as stream:
            assert stream.read(2) == b'ok'
        os.close(read)
        os.close(write)
    elif path != '/dev/null':
        fd = ['/dev/stdin', '/dev/stdout', '/dev/stderr'].index(path)
        assert os.path.samefile(path, '/proc/self/fd/' + str(fd))
"#
        );
        let result = runtime.run(fixture.job(&payload)).unwrap();
        assert_eq!(result.exit_code, 0, "{selected:?}: {result:?}");
    }
}

#[test]
fn inherited_procfs_preserves_container_masks_and_rejects_mismatched_views() {
    if let Ok(case) = std::env::var("HYPERSHELL_PROCFS_TEST_CASE") {
        if case == "masked" || case == "empty-mask" {
            for args in [
                vec!["--make-rprivate", "/"],
                vec!["--bind", "/dev/null", "/proc/kcore"],
                vec!["--bind", "/proc/sys/kernel", "/proc/sys/kernel"],
                vec!["--bind", "/proc/sys", "/proc/sys"],
                vec!["-o", "remount,bind,ro,nosuid,nodev,noexec", "/proc/sys"],
            ] {
                assert!(Command::new("mount").args(args).status().unwrap().success());
            }
            if case == "empty-mask" {
                assert!(Command::new("mount")
                    .args([
                        "-t",
                        "tmpfs",
                        "-o",
                        "ro,nosuid,nodev,noexec",
                        "none",
                        "/proc/sys"
                    ])
                    .status()
                    .unwrap()
                    .success());
            }
            let fixture = support::Fixture::new();
            let result = support::runtime()
                .run(
                    fixture.job(
                        &r#"
import os, pathlib, errno, stat
assert stat.S_ISCHR(os.stat('/proc/kcore').st_mode)
assert os.stat('/proc/kcore').st_rdev == os.makedev(1, 3)
try: assert pathlib.Path('/proc/kcore').read_bytes() == b''
except PermissionError: pass  # Recursive nodev also prevents using the mask device.
mounts = pathlib.Path('/proc/self/mountinfo').read_text().splitlines()
sys = [line.split()[5].split(',') for line in mounts if line.split()[4] == '/proc/sys']
assert sys and all({'ro', 'nosuid', 'nodev', 'noexec'} <= set(options) for options in sys), sys
expected = EXPECTED_PROC_ERRORS
if expected != (errno.ENOENT,):
    assert os.statvfs('/proc/sys/kernel/hostname').f_flag & os.ST_RDONLY
try: fd = os.open('/proc/sys/kernel/hostname', os.O_WRONLY)
except OSError as error: assert error.errno in expected, error
else:
    os.close(fd)
    raise AssertionError('masked procfs became writable')
print('MASKS_PRESERVED')
"#
                        .replace(
                            "EXPECTED_PROC_ERRORS",
                            if case == "empty-mask" {
                                "(errno.ENOENT,)"
                            } else {
                                "(errno.EROFS, errno.EACCES)"
                            },
                        ),
                    ),
                )
                .unwrap();
            assert_eq!(
                result.exit_code,
                0,
                "{:?}: {}",
                result.reason,
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(result.stdout, b"MASKS_PRESERVED\n");
        } else {
            if case == "non-proc" {
                assert!(Command::new("mount")
                    .args(["-t", "tmpfs", "none", "/proc"])
                    .status()
                    .unwrap()
                    .success());
            }
            let fixture = support::Fixture::new();
            let result = support::runtime().prepare(&fixture.job("print('must not execute')"));
            assert!(result.is_err(), "invalid procfs source accepted");
        }
        return;
    }
    if !support::available() {
        return;
    }
    let prerequisite = Command::new("unshare")
        .args(["--mount", "--fork", "/bin/true"])
        .output()
        .unwrap();
    if !prerequisite.status.success() {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "mount fixture requires CAP_SYS_ADMIN: {}",
            String::from_utf8_lossy(&prerequisite.stderr)
        );
        eprintln!("SKIP: mount fixture requires CAP_SYS_ADMIN");
        return;
    }
    // Execute namespace changes in separate processes; the test harness and
    // concurrent tests retain their original mount/PID views.
    for case in ["masked", "empty-mask", "non-proc", "pid-mismatch"] {
        let mut command = Command::new("unshare");
        command.args(["--mount", "--fork"]);
        if case == "pid-mismatch" {
            command.arg("--pid");
        }
        let output = command
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inherited_procfs_preserves_container_masks_and_rejects_mismatched_views",
                "--nocapture",
            ])
            .env("HYPERSHELL_PROCFS_TEST_CASE", case)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{case}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(fs::read_to_string("/proc/self/stat")
        .unwrap()
        .starts_with(&std::process::id().to_string()));
}

#[test]
fn fixed_group_cleanup_requires_an_effective_proc_grant_and_noninteractive_io() {
    use hypershell_core::policy::{
        JobFilesystemRestrictions, JobRestrictions, PolicyCompiler, PolicyDeclaration,
    };

    if !support::available() {
        return;
    }
    let runtime = support::runtime();
    let fixture = support::Fixture::new();
    let mut interactive = fixture.job("print('must not execute')");
    interactive.interactive_stdio = true;
    let error = runtime
        .prepare(&interactive)
        .err()
        .expect("interactive job was accepted");
    assert!(error.to_string().contains("noninteractive"), "{error}");

    let mut no_proc = fixture.job("print('must not execute')");
    no_proc.snapshot = PolicyCompiler::new(None)
        .prepare(
            "no-proc",
            &PolicyDeclaration::parse(&fixture.source).unwrap(),
            no_proc.snapshot.context(),
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(vec!["/usr".into()]),
                    read_write: None,
                    deny: Vec::new(),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap()
        .into();
    let error = runtime
        .prepare(&no_proc)
        .err()
        .expect("job without procfs was accepted");
    assert!(
        error.to_string().contains("explicit read-only /proc grant"),
        "{error}"
    );
}
