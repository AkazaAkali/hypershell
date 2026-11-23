#![cfg(target_os = "linux")]

use hypershell_backend_linux::{
    capabilities,
    enforcement::{LaunchControl, LaunchPlan, LaunchReason, LaunchSpec, Launcher},
};
use hypershell_core::policy::{CompileContext, JobRestrictions, PolicyCompiler, PolicyDeclaration};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[test]
fn bind_alias_stays_accessible_until_its_path_is_denied() {
    let Some(root) = std::env::var_os("HYPERSHELL_DENY_BIND_FIXTURE").map(PathBuf::from) else {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_DENY_BIND_TEST").is_none(),
            "the bind alias test requires a test-owned bind fixture"
        );
        eprintln!("SKIP reason=bind alias fixture unavailable");
        return;
    };
    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0, "run the bind alias test as an ordinary user");
    let probe = capabilities::probe().unwrap();
    assert!(
        probe.namespace_ok && probe.cgroup_writable && probe.namespaces.pid,
        "{probe:?}"
    );

    let workspace = root.join("workspace");
    let original = workspace.join("nested/private");
    let alias_root = root.join("alias");
    let alias = alias_root.join("private");
    let file_name = "fixture.txt";
    let expected = b"test fixture";
    for path in [&original, &alias] {
        assert_eq!(fs::read(path.join(file_name)).unwrap(), expected);
    }
    let source_stat = fs::metadata(&original).unwrap();
    let alias_stat = fs::metadata(&alias).unwrap();
    assert_eq!(
        (source_stat.dev(), source_stat.ino()),
        (alias_stat.dev(), alias_stat.ino()),
        "the alias must bind-mount the same test-owned directory"
    );

    let readonly: Vec<_> = ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"]
        .into_iter()
        .filter(|path| Path::new(path).exists())
        .chain([alias_root.to_str().unwrap()])
        .collect();
    let context = CompileContext {
        workspace,
        job_scratch: root,
        home: PathBuf::new(),
        uid,
    };
    let launcher = Launcher::new().unwrap();
    for deny_alias in [false, true] {
        let mut deny = vec![original.to_str().unwrap()];
        if deny_alias {
            deny.push(alias.to_str().unwrap());
        }
        deny.sort_unstable();
        let source = include_str!("../../../profiles/default.toml")
            .lines()
            .map(|line| {
                if line.starts_with("read_only = ") {
                    format!("read_only = {readonly:?}")
                } else if line.starts_with("deny = ") {
                    format!("deny = {deny:?}")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let declaration = PolicyDeclaration::parse(&source).unwrap();
        let snapshot = PolicyCompiler::new(None)
            .prepare(
                "deny-bind-test",
                &declaration,
                &context,
                1,
                &JobRestrictions::default(),
            )
            .unwrap();
        let script = r#"set -eu
test -d "$1" && test ! -r "$1" || exit 3
test ! -e "$1/$3"
if [ "$4" = yes ]; then
    test -d "$2" && test ! -r "$2" || exit 4
    test ! -e "$2/$3"
else
    test "$(cat "$2/$3")" = 'test fixture'
fi"#;
        let spec = LaunchSpec::new([
            "/usr/bin/bash",
            "-c",
            script,
            "--",
            original.to_str().unwrap(),
            alias.to_str().unwrap(),
            file_name,
            if deny_alias { "yes" } else { "no" },
        ]);
        let plan = LaunchPlan::prepare(Arc::new(snapshot), spec)
            .and_then(|plan| plan.compile_enforcement(&probe))
            .unwrap();
        assert_eq!(
            plan.enforcement_report().unwrap().filesystem_deny["masked"],
            serde_json::json!(deny)
        );
        let control = Arc::new(LaunchControl::new(Some(Duration::from_secs(5)), None));
        let result = launcher.execute_controlled(plan, control).unwrap();
        assert_eq!(
            result.reason,
            LaunchReason::Exited { code: 0 },
            "deny_alias={deny_alias}; stderr={}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    for path in [&original, &alias] {
        assert_eq!(fs::read(path.join(file_name)).unwrap(), expected);
    }
}
