#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! End-to-end execution uses the repository's conservative native profiles.
//! Positive runs require real cgroup delegation, never an added no_cgroup grant.

use hypershell_core::{
    capabilities::{self, NetMode, ProbeReport, Readiness, ResidualRisk},
    execution::{ExecutionBackend, JobResult, JobSpec, Runtime, TerminationReason},
    policy::{
        CompileContext, FsBackend, PolicyCompiler, PolicyError, PolicySnapshot, TmpMode, UnixMode,
    },
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};

const PYTHON_CODE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../profiles/python-code.toml"
));
const DEFAULT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../profiles/default.toml"
));

fn probe() -> &'static ProbeReport {
    static PROBE: OnceLock<ProbeReport> = OnceLock::new();
    PROBE.get_or_init(|| capabilities::probe().expect("probe default profile test kernel"))
}

fn delegated_kernel() -> Option<&'static ProbeReport> {
    let report = probe();
    let ready = report.cgroup_writable && report.namespace_ok && report.nnp_ok && report.seccomp_ok;
    assert!(
        std::env::var_os("HYPERSHELL_REQUIRE_DEFAULT_PROFILE_CGROUP").is_none() || ready,
        "required default-profile delegated run lacks namespace/NNP/seccomp/cgroup: {report:?}"
    );
    if ready {
        Some(report)
    } else {
        eprintln!("SKIP reason=default-profile execution requires namespace/NNP/seccomp and real cgroup delegation; report={report:?}");
        None
    }
}

fn shipped_usr_has_nested_mount() -> bool {
    let Ok(mounts) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    mounts.lines().any(|line| {
        line.split_whitespace()
            .nth(4)
            .is_some_and(|path| path.starts_with("/usr/"))
    })
}

/// The shipped profile grants all of `/usr`. A nested mount under that tree is
/// refused before any payload runs; that refusal is not a successful isolation
/// execution.
fn shipped_profile_refused_for_nested_mount(report: &ProbeReport, fixture: &Fixture) -> bool {
    if !shipped_usr_has_nested_mount() {
        return false;
    }
    let runtime = Runtime::new(report.clone()).unwrap();
    let error = runtime
        .prepare(&JobSpec::new(
            fixture.snapshot("python-code", "nested-usr"),
            ["/bin/true"],
        ))
        .expect_err("a /usr grant containing a nested mount must fail closed");
    assert!(
        error.to_string().contains("nested mount"),
        "unexpected refusal: {error}"
    );
    assert_eq!(
        fs::read_to_string(fixture.0.join("workspace/keep")).unwrap(),
        "original workspace"
    );
    runtime.shutdown().unwrap();
    eprintln!(
        "VERIFIED REFUSAL: shipped /usr grant was rejected before execution because a nested mount is present"
    );
    true
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-default-profile-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for directory in ["workspace", "home"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        fs::write(root.join("workspace/keep"), "original workspace").unwrap();
        Self(root)
    }

    fn scratch(&self, name: &str) -> PathBuf {
        self.0.join(format!("job-{name}"))
    }

    fn snapshot(&self, selector: &str, name: &str) -> Arc<PolicySnapshot> {
        Arc::new(self.compile(selector, name, None).unwrap())
    }

    fn compile(
        &self,
        selector: &str,
        name: &str,
        project: Option<&str>,
    ) -> Result<PolicySnapshot, PolicyError> {
        let mut compiler = PolicyCompiler::new(None);
        // Match the CLI-owned native builtin variant; explicit/user profiles
        // still retain every requested path and fail if any grant is absent.
        let python_code = if cfg!(target_arch = "aarch64") {
            PYTHON_CODE.replace(", \"/lib64\"", "")
        } else {
            PYTHON_CODE.into()
        };
        compiler
            .register_builtin("python-code", &python_code)
            .unwrap();
        compiler.register_builtin("default", DEFAULT).unwrap();
        compiler.compile(
            selector,
            &CompileContext {
                workspace: self.0.join("workspace"),
                job_scratch: self.scratch(name),
                home: self.0.join("home"),
                uid: unsafe { libc::geteuid() },
            },
            project,
        )
    }

    fn assert_removed(&self, name: &str) {
        assert!(
            !self.scratch(name).exists(),
            "default profile left its private filesystem lease behind"
        );
        assert_eq!(
            fs::read_to_string(self.0.join("workspace/keep")).unwrap(),
            "original workspace"
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn assert_enforced(result: &JobResult) {
    assert!(result.reaped);
    if result.enforcement.landlock_enabled {
        assert!(result.enforcement.observed_abi >= 3);
        assert_eq!(result.enforcement.enforced_abi, 3);
    } else {
        assert_eq!(result.enforcement.enforced_abi, 0);
        assert!(result
            .enforcement
            .assessment
            .residual_risks
            .contains(&ResidualRisk::LandlockUnavailable)
            || result
                .enforcement
                .assessment
                .residual_risks
                .contains(&ResidualRisk::LandlockDisabled));
    }
    assert!(result.cgroup_stats.is_some());
    assert!(result.enforcement.resource_limits_enforced);
    assert_eq!(result.enforcement.assessment.status, Readiness::Ready);
    assert!(result.enforcement.assessment.audit_events.is_empty());
    assert_eq!(result.max_output_bytes, 1_048_576);
    assert!(
        result.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn shipped_profiles_keep_all_default_exec_limits_without_degradation() {
    let fixture = Fixture::new();
    for selector in ["python-code", "default"] {
        let snapshot = fixture.snapshot(selector, selector);
        assert_eq!(snapshot.fs().backend(), FsBackend::Scratch);
        assert_eq!(snapshot.fs().tmp(), TmpMode::Private);
        assert_eq!(snapshot.net().mode(), NetMode::None);
        assert_eq!(snapshot.unix().mode(), UnixMode::Deny);
        assert_eq!(snapshot.requirements().abi_required, 3);
        assert!(!snapshot.requirements().supervisor_required);
        assert!(snapshot.requirements().degrade_allow.is_empty());
        assert_eq!(
            snapshot.fs().writable(),
            [PathBuf::from("/dev/null"), fixture.scratch(selector)]
        );
        for denied in [
            PathBuf::from("/run/docker.sock"),
            PathBuf::from(format!("/run/user/{}/bus", unsafe { libc::geteuid() })),
        ] {
            assert!(
                snapshot.fs().deny().contains(&denied),
                "the compiled default profile must deny {}",
                denied.display()
            );
        }
        assert_eq!(snapshot.limits().max_memory(), Some(512 * 1024 * 1024));
        assert_eq!(snapshot.limits().max_processes(), Some(32));
        assert_eq!(snapshot.limits().max_output_bytes(), Some(1_048_576));
        fixture.assert_removed(selector);
    }
}

#[test]
fn project_overlays_can_remove_devnull_but_cannot_add_other_devices() {
    let fixture = Fixture::new();
    for selector in ["python-code", "default"] {
        for path in ["/dev/zero", "/dev"] {
            let overlay = format!("schema=1\n[fs]\nwritable=['{{job_scratch}}','{path}']\n");
            assert!(
                fixture.compile(selector, selector, Some(&overlay)).is_err(),
                "project overlay granted unauthorized device path {path}"
            );
        }
        let snapshot = fixture
            .compile(
                selector,
                selector,
                Some("schema=1\n[fs]\ndeny=['/dev/null']\n"),
            )
            .unwrap();
        assert_eq!(snapshot.fs().writable(), [fixture.scratch(selector)]);
        assert!(snapshot.fs().deny().contains(&PathBuf::from("/dev/null")));
        fixture.assert_removed(selector);
    }
}

#[test]
fn unchanged_default_profile_fails_closed_without_delegation_and_cleans_scratch() {
    let report = probe();
    if report.cgroup_writable {
        eprintln!("SKIP reason=negative no-delegation case requires a process outside the delegated user service");
        return;
    }
    assert!(
        std::env::var_os("HYPERSHELL_REQUIRE_DEFAULT_PROFILE_CGROUP").is_none(),
        "required default-profile delegated run has no real delegation"
    );
    let fixture = Fixture::new();
    let runtime = Runtime::new(report.clone()).unwrap();
    for selector in ["python-code", "default"] {
        let job = JobSpec::new(
            fixture.snapshot(selector, selector),
            ["/bin/echo", "must-not-exec"],
        );
        assert!(
            runtime.prepare(&job).is_err(),
            "default profile must never silently allow no_cgroup"
        );
        fixture.assert_removed(selector);
    }
}

#[test]
fn shipped_default_profiles_run_echo_and_false_with_real_cgroup_enforcement() {
    let Some(report) = delegated_kernel() else {
        return;
    };
    let fixture = Fixture::new();
    if shipped_profile_refused_for_nested_mount(report, &fixture) {
        return;
    }
    let runtime = Runtime::new(report.clone()).unwrap();
    for selector in ["python-code", "default"] {
        for (suffix, argv, code, output) in [
            ("echo", vec!["/bin/echo", "ok"], 0, b"ok\n".as_slice()),
            ("false", vec!["/bin/false"], 1, b"".as_slice()),
        ] {
            let name = format!("{selector}-{suffix}");
            let prepared = runtime
                .prepare(&JobSpec::new(fixture.snapshot(selector, &name), argv))
                .unwrap();
            assert!(prepared.enforcement_report().resource_limits_enforced);
            assert_eq!(
                prepared.enforcement_report().assessment.status,
                Readiness::Ready
            );
            assert!(fixture.scratch(&name).join("tmp").is_dir());
            let handle = runtime.execute(prepared).unwrap();
            let result = runtime.wait(&handle, Duration::from_secs(3)).unwrap();
            assert_eq!(result.reason, TerminationReason::Exited { code });
            assert_eq!(result.exit_code, code);
            assert_eq!(result.stdout, output);
            assert_enforced(&result);
            fixture.assert_removed(&name);
        }
    }
    runtime.shutdown().unwrap();
}

#[test]
fn shipped_default_profiles_run_shell_background_tasks_and_devnull_redirections() {
    let Some(report) = delegated_kernel() else {
        return;
    };
    let fixture = Fixture::new();
    if shipped_profile_refused_for_nested_mount(report, &fixture) {
        return;
    }
    let runtime = Runtime::new(report.clone()).unwrap();
    for selector in ["python-code", "default"] {
        let result = runtime
            .run(JobSpec::new(
                fixture.snapshot(selector, selector),
                [
                    "/bin/sh",
                    "-c",
                    "set -eu; printf ignored >/dev/null; \
                     test -z \"$(/bin/cat </dev/null)\"; \
                     (/bin/sleep 0.1; printf 'background-ok\\n' >child-marker) & child=$!; \
                     wait \"$child\"; test \"$(/bin/cat child-marker)\" = background-ok; \
                     printf 'shell-ok\\n'",
                ],
            ))
            .unwrap();
        assert_eq!(
            result.reason,
            TerminationReason::Exited { code: 0 },
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, b"shell-ok\n");
        assert_enforced(&result);
        fixture.assert_removed(selector);
    }
    runtime.shutdown().unwrap();
}

#[test]
fn project_deny_devnull_is_enforced_by_the_default_runtime() {
    let Some(report) = delegated_kernel() else {
        return;
    };
    let python = Path::new("/usr/bin/python3");
    if !python.is_file() {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_DEFAULT_PROFILE_CGROUP").is_none(),
            "required default-profile execution needs /usr/bin/python3"
        );
        eprintln!("SKIP reason=optional /usr/bin/python3 is not installed");
        return;
    }
    let fixture = Fixture::new();
    if shipped_profile_refused_for_nested_mount(report, &fixture) {
        return;
    }
    let snapshot = fixture
        .compile(
            "default",
            "denied-devnull",
            Some("schema=1\n[fs]\ndeny=['/dev/null']\n"),
        )
        .unwrap();
    let runtime = Runtime::new(report.clone()).unwrap();
    let result = runtime
        .run(JobSpec::new(
            Arc::new(snapshot),
            [
                "/usr/bin/python3",
                "-I",
                "-c",
                r#"
import errno
for mode in ('rb', 'wb'):
    try:
        stream = open('/dev/null', mode)
    except OSError as error:
        assert error.errno in (errno.EACCES, errno.ENOENT), error
    else:
        stream.close()
        raise AssertionError('project deny did not remove /dev/null access')
print('devnull-denied')
"#,
            ],
        ))
        .unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(result.stdout, b"devnull-denied\n");
    assert_enforced(&result);
    fixture.assert_removed("denied-devnull");
    runtime.shutdown().unwrap();
}

#[test]
fn actual_python_uses_private_tmp_and_cannot_create_inet_or_unix_sockets() {
    let Some(report) = delegated_kernel() else {
        return;
    };
    let python = Path::new("/usr/bin/python3");
    if !python.is_file() {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_DEFAULT_PROFILE_CGROUP").is_none(),
            "required default-profile execution needs /usr/bin/python3"
        );
        eprintln!("SKIP reason=optional /usr/bin/python3 is not installed");
        return;
    }
    let fixture = Fixture::new();
    if shipped_profile_refused_for_nested_mount(report, &fixture) {
        return;
    }
    let runtime = Runtime::new(report.clone()).unwrap();
    let mut job = JobSpec::new(
        fixture.snapshot("default", "python"),
        [
            python.as_os_str().to_owned(),
            "-c".into(),
            r#"
import errno, os, pathlib, socket, subprocess, tempfile
root = pathlib.Path(os.environ['HYPERSHELL_EXPECTED_SCRATCH'])
assert pathlib.Path.cwd() == root
for key in ('TMPDIR', 'TMP', 'TEMP'):
    assert pathlib.Path(os.environ[key]) == root / 'tmp'
assert pathlib.Path(tempfile.gettempdir()) == root / 'tmp'
with tempfile.TemporaryFile() as file:
    file.write(b'private temporary data')
    file.seek(0)
    assert file.read() == b'private temporary data'
subprocess.run(
    ['/bin/sh', '-c', 'set -eu; test -z "$(/bin/cat)"; printf hidden; printf hidden >&2'],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    check=True,
)
for path, mode in (
    ('/dev/zero', 'rb'), ('/dev/zero', 'wb'),
    (os.environ['HYPERSHELL_EXPECTED_WORKSPACE'] + '/keep', 'wb'),
):
    try:
        stream = open(path, mode)
    except OSError as error:
        assert error.errno in (errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOENT), (path, error)
    else:
        stream.close()
        raise AssertionError('default policy granted forbidden file access: ' + path)
for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
    try:
        connection = socket.socket(family, socket.SOCK_STREAM)
    except OSError as error:
        assert error.errno == errno.EPERM, (family, error)
    else:
        connection.close()
        raise AssertionError('socket creation escaped default policy')
print('python-ok')
"#
            .into(),
        ],
    );
    job.env.insert(
        "HYPERSHELL_EXPECTED_SCRATCH".into(),
        fixture.scratch("python").into_os_string(),
    );
    job.env.insert(
        "HYPERSHELL_EXPECTED_WORKSPACE".into(),
        fixture.0.join("workspace").into_os_string(),
    );
    let result = runtime.run(job).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"python-ok\n");
    assert_enforced(&result);
    fixture.assert_removed("python");
    runtime.shutdown().unwrap();
}
