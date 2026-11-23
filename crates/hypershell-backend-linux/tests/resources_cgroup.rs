#![cfg(target_os = "linux")]

use hypershell_backend_linux::{
    capabilities::{self, ProbeReport},
    enforcement::{LaunchControl, LaunchPlan, LaunchReason, LaunchSpec, Launcher},
};
use hypershell_core::policy::{CompileContext, JobRestrictions, PolicyCompiler, PolicyDeclaration};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "hypershell-resource-cgroup-test-{}-{epoch}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn delegated_cgroup_limits_are_exact_and_bound_the_running_task() {
    let Some((uid, probe)) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    let code = r#"import errno, os
try:
    pid = os.fork()
except OSError as error:
    assert error.errno == errno.EAGAIN, error
else:
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)
    raise AssertionError('pids.max allowed an extra process')
"#;
    let plan = prepare_plan(
        &fixture,
        uid,
        &probe,
        &[
            ("memory_max", "\"96MiB\""),
            ("swap_max", "\"8MiB\""),
            ("cpu_max", "\"137%\""),
            // The host-side anchor, PID 1, and the workload fill this limit.
            ("pids_max", "3"),
        ],
        code,
    );
    let cgroup = plan.cgroup_path().unwrap().to_owned();
    let report = plan.enforcement_report().unwrap();
    assert!(report.resource_limits_enforced);
    assert_eq!(report.cgroup_limits.memory_max, 96 * 1024 * 1024);
    assert_eq!(report.cgroup_limits.swap_max, 8 * 1024 * 1024);
    assert_eq!(report.cgroup_limits.pids_max, 3);
    assert_eq!(report.cgroup_limits.cpu_max, 137);
    for (name, expected) in [
        ("memory.max", "100663296"),
        ("memory.swap.max", "8388608"),
        ("memory.oom.group", "1"),
        ("cpu.max", "137000 100000"),
        ("pids.max", "3"),
    ] {
        assert_eq!(
            fs::read_to_string(cgroup.join(name)).unwrap().trim(),
            expected,
            "{name}"
        );
    }
    let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(5)), None));
    let outcome = Launcher::new()
        .unwrap()
        .execute_controlled(plan, control)
        .unwrap();
    assert_eq!(
        outcome.reason,
        LaunchReason::Exited { code: 0 },
        "stderr: {}",
        String::from_utf8_lossy(&outcome.stderr)
    );
    assert!(outcome.cgroup_stats.unwrap().pids_max > 0);
    assert!(!cgroup.exists());
}

#[test]
fn delegated_memory_limit_kills_job_and_records_oom() {
    let Some((uid, probe)) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    let code = r#"data = bytearray(64 * 1024 * 1024)
for offset in range(0, len(data), 4096):
    data[offset] = 1
print('allocation unexpectedly finished')
"#;
    let plan = prepare_plan(&fixture, uid, &probe, &[("memory_max", "\"32MiB\"")], code);
    let cgroup = plan.cgroup_path().unwrap().to_owned();
    let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(10)), None));
    let outcome = Launcher::new()
        .unwrap()
        .execute_controlled(plan, control)
        .unwrap();
    assert_eq!(outcome.reason, LaunchReason::Oom, "{outcome:?}");
    assert!(outcome.stdout.is_empty());
    let events = outcome.cgroup_stats.unwrap();
    assert!(events.memory_oom > 0 && events.memory_oom_kill > 0);
    assert!(!cgroup.exists());
}

fn delegated_probe() -> Option<(u32, ProbeReport)> {
    let uid = unsafe { libc::geteuid() };
    let probe = capabilities::probe().unwrap();
    if uid == 0 || !probe.namespace_ok || !probe.cgroup_writable || !probe.namespaces.pid {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "non-root namespace/cgroup runner required: {probe:?}"
        );
        eprintln!("SKIP reason=ordinary-user namespace/cgroup runner unavailable");
        return None;
    }
    Some((uid, probe))
}

fn prepare_plan(
    fixture: &Fixture,
    uid: u32,
    probe: &ProbeReport,
    resource_fields: &[(&str, &str)],
    code: &str,
) -> LaunchPlan {
    let workspace = fixture.0.join("workspace");
    fs::create_dir(&workspace).unwrap();
    let readonly: Vec<_> = ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"]
        .into_iter()
        .filter(|path| Path::new(path).exists())
        .collect();
    let mut in_resources = false;
    let source = include_str!("../../../profiles/default.toml")
        .lines()
        .map(|line| {
            if line.starts_with('[') {
                in_resources = line == "[resources]";
            }
            if line.starts_with("read_only = ") {
                return format!("read_only = {readonly:?}");
            }
            if in_resources {
                if let Some((field, _)) = line.split_once(" = ") {
                    if let Some((_, value)) =
                        resource_fields.iter().find(|(name, _)| *name == field)
                    {
                        return format!("{field} = {value}");
                    }
                }
            }
            line.to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n");
    let declaration = PolicyDeclaration::parse(&source).unwrap();
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "cgroup-resources-test",
            &declaration,
            &CompileContext {
                workspace,
                job_scratch: fixture.0.clone(),
                home: PathBuf::new(),
                uid,
            },
            1,
            &JobRestrictions::default(),
        )
        .unwrap();
    let spec = LaunchSpec::new(["/usr/bin/python3", "-I", "-S", "-c", code]);
    LaunchPlan::prepare(Arc::new(snapshot), spec)
        .and_then(|plan| plan.compile_enforcement(probe))
        .unwrap()
}
