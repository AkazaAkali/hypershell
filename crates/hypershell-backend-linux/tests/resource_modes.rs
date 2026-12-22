#![cfg(target_os = "linux")]

use hypershell_backend_linux::{capabilities, LinuxBackend};
use hypershell_core::{
    backend::BackendRegistry,
    execution::{ExecutionBackend, JobSpec, PythonJob, Runtime, TerminationReason},
    policy::{CompileContext, PolicyCompiler},
};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

#[test]
fn external_resources_preserve_isolation_and_independent_budgets() {
    let probe = capabilities::probe().unwrap();
    if !(probe.namespace_ok && probe.nnp_ok && probe.seccomp_ok) {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "{probe:?}"
        );
        eprintln!("SKIP: namespace, no_new_privs or seccomp unavailable");
        return;
    }
    let root = std::env::temp_dir().join(format!("hs-resource-modes-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let context = CompileContext {
        workspace: root.clone(),
        job_scratch: root.clone(),
        agent_root: PathBuf::new(),
        uid: unsafe { libc::geteuid() },
    };
    let runtime =
        Runtime::new(BackendRegistry::new(vec![Arc::new(LinuxBackend::new().unwrap())]).unwrap())
            .unwrap();
    let base = include_str!("../../../profiles/agent-base.toml");
    let start = base.find("[resources]").unwrap();
    let end = start + base[start..].find("[execution]").unwrap();
    let source = format!(
        "{}[resources]\nmode=\"external\"\nwall_time=\"unlimited\"\nstdout_max=\"0B\"\nstderr_max=\"1KiB\"\nopen_files_max=256\n{}\n",
        &base[..start], &base[end..]
    );
    let snapshot = Arc::new(
        PolicyCompiler::new(None)
            .compile_source("modes", &source, &context, None)
            .unwrap(),
    );
    let payload = "import os,resource,pathlib; s=pathlib.Path('/proc/self/status').read_text(); assert 'NoNewPrivs:\\t1' in s; assert resource.getrlimit(resource.RLIMIT_NOFILE)[0]==256; print('ONCE')";
    let job = || {
        JobSpec::new(
            Arc::clone(&snapshot),
            ["/usr/bin/python3", "-I", "-S", "-c", payload],
        )
    };
    let mut restricted = job();
    restricted.resources.max_processes = Some(10);
    assert!(matches!(
        runtime.run(restricted),
        Err(hypershell_core::execution::ExecutionError::Unsupported(_))
    ));
    let result = runtime.run(job()).unwrap();
    assert_eq!(result.stdout, b"ONCE\n");
    assert_eq!(
        result.enforcement.details["resource_budget"]["wall_time_ms"],
        serde_json::Value::Null
    );
    assert!(result.enforcement_installed && result.workload_executed && result.reaped);
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        result.enforcement.details["open_files_max"].as_u64(),
        Some(256)
    );
    assert_eq!(
        result.enforcement.details["resource_setup"]["installed_limits"],
        serde_json::json!({})
    );
    assert_eq!(result.execution["resource_limits_installed"], false);
    let setup = &result.execution["resource_setup"];
    assert_eq!(setup["effective_owner"], "external");
    assert_eq!(setup["outer_limits_verified"], false);
    assert_eq!(setup["installed_limits"]["open_files_max"], 256);

    let mut timed = JobSpec::new(
        Arc::clone(&snapshot),
        ["/usr/bin/python3", "-c", "import time; time.sleep(30)"],
    );
    timed.timeout = Some(Duration::from_millis(200));
    assert_eq!(
        runtime.run(timed).unwrap().reason,
        TerminationReason::Timeout
    );
    let output = JobSpec::new(
        Arc::clone(&snapshot),
        ["/usr/bin/python3", "-c", "import os; os.write(2,b'x'*4096)"],
    );
    assert_eq!(
        runtime.run(output).unwrap().reason,
        TerminationReason::OutputLimit
    );

    // The worker cannot exhaust the shared budget until the client has read
    // its binary stdout. Reading that prefix must not restore the budget.
    let mut output = JobSpec::new(snapshot, std::iter::empty::<&str>());
    output.python = Some(PythonJob::Code {
        code: r"import os, time
os.write(1, b'a\x00\xff')
while not os.path.exists('release'):
    time.sleep(0.01)
os.write(2, b'partial')
"
        .into(),
    });
    output.stream_output = true;
    output.max_output_bytes = Some(7);
    output.timeout = Some(Duration::from_secs(10));
    let handle = runtime.execute(runtime.prepare(&output).unwrap()).unwrap();
    let first = handle
        .read_output(0, 0, 16, Duration::from_secs(5))
        .unwrap();
    assert_eq!(first.stdout, b"a\0\xff");
    assert!(first.stderr.is_empty() && !first.eof && handle.result().is_none());
    fs::write(root.join("release"), b"").unwrap();
    let result = runtime.wait(&handle, Duration::from_secs(5)).unwrap();
    fs::remove_file(root.join("release")).unwrap();
    assert_eq!(result.reason, TerminationReason::OutputLimit);
    assert_eq!(result.stdout, first.stdout);
    assert_eq!(result.stderr, b"part");
    let tail = handle
        .read_output(first.stdout_offset, first.stderr_offset, 16, Duration::ZERO)
        .unwrap();
    assert!(tail.eof && tail.stdout.is_empty());
    assert_eq!(tail.stderr, result.stderr);

    let source = source.replace("open_files_max=256\n", "");
    let snapshot = PolicyCompiler::new(None)
        .compile_source("without-fd-limit", &source, &context, None)
        .unwrap();
    let result = runtime
        .run(JobSpec::new(Arc::new(snapshot), ["/usr/bin/true"]))
        .unwrap();
    assert!(result.enforcement_installed && result.workload_executed && result.reaped);
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        result.enforcement.details.get("open_files_max"),
        Some(&serde_json::Value::Null)
    );
    let setup = &result.execution["resource_setup"];
    for field in ["cgroup_version", "fallback_reason", "fallback_stage"] {
        assert_eq!(setup.get(field), Some(&serde_json::Value::Null), "{field}");
    }
    assert!(setup["installed_limits"].get("open_files_max").is_none());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    fs::remove_dir(root).unwrap();
}
