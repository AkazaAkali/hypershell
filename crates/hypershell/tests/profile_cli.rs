#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-profile-cli-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(root.join("config/hypershell/profiles")).unwrap();
        std::fs::create_dir(root.join("home")).unwrap();
        std::fs::create_dir(root.join("workspace")).unwrap();
        Self { root }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .args(args)
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"));
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn write(&self, path: &str, contents: &str) -> PathBuf {
        let path = self.root.join(path);
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn validate(&self, name: &str, project: Option<&Path>) -> Output {
        let mut command = self.command(&["profile", "validate", name, "--json"]);
        command
            .arg("--workspace")
            .arg(self.root.join("workspace"))
            .arg("--job-scratch")
            .arg(self.root.join("scratch"));
        if let Some(path) = project {
            command.arg("--project").arg(path);
        }
        command.output().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "expected JSON: {error}; stdout={}, stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn all_bundled_profiles_are_visible_and_validate_without_kernel_probes() {
    let fixture = Fixture::new();
    let listed = fixture.run(&["profile", "list", "--json"]);
    assert!(listed.status.success());
    let entries = json(&listed);
    for name in [
        "default",
        "python-code",
        "agent-base",
        "hermes",
        "openclaw",
        "jiuwen-swarm",
    ] {
        let entry = entries
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap();
        assert_eq!(entry["origin"], "builtin");
        let result = fixture.validate(name, None);
        assert_eq!(
            result.status.code(),
            Some(0),
            "{name}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let report = json(&result);
        assert_eq!(report["profile"], name);
        assert_eq!(report["policy_compiled"], true);
        assert_eq!(report["execution_policy_compiled"], false);
        assert!(report.get("probe").is_none());
        assert!(report["snapshot"]["generation"]
            .as_u64()
            .is_some_and(|generation| generation >= 1));
        assert_eq!(
            report["snapshot"]["profile_hash"].as_str().unwrap().len(),
            64
        );
        if matches!(name, "hermes" | "openclaw" | "jiuwen-swarm") {
            assert_eq!(report["warnings"].as_array().unwrap().len(), 1);
            assert_eq!(entry["warnings"].as_array().unwrap().len(), 1);
        }
    }
    assert!(
        !fixture.root.join("scratch").exists(),
        "validation must not create execution scratch storage"
    );
}

#[test]
fn profile_show_exposes_full_source_and_placeholder_warnings() {
    let fixture = Fixture::new();
    let result = fixture.run(&["profile", "show", "python-code"]);
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    for section in [
        "[fs]",
        "[net]",
        "[unix]",
        "[limits]",
        "[process]",
        "[degrade]",
    ] {
        assert!(text.contains(section));
    }
    let result = fixture.run(&["profile", "show", "openclaw", "--json"]);
    assert!(result.status.success());
    let report = json(&result);
    assert!(report["source"]
        .as_str()
        .unwrap()
        .contains("UNVALIDATED PLACEHOLDER"));
    assert_eq!(report["warnings"].as_array().unwrap().len(), 1);
}

#[test]
fn native_builtin_sources_and_inherited_profiles_share_the_same_system_paths() {
    let fixture = Fixture::new();
    let expected = if cfg!(target_arch = "aarch64") {
        vec!["/usr", "/lib", "/bin", "/sbin", "/etc/ld.so.cache"]
    } else {
        vec![
            "/usr",
            "/lib",
            "/lib64",
            "/bin",
            "/sbin",
            "/etc/ld.so.cache",
        ]
    };
    for name in ["python-code", "agent-base"] {
        let output = fixture.run(&["profile", "show", name, "--json"]);
        assert!(output.status.success());
        let shown = json(&output);
        assert_eq!(shown["origin"], "builtin");
        let document: toml::Value = toml::from_str(shown["source"].as_str().unwrap()).unwrap();
        let paths: Vec<_> = document["fs"]["readonly"]
            .as_array()
            .unwrap()
            .iter()
            .map(|path| path.as_str().unwrap())
            .collect();
        assert_eq!(paths, expected);
        let output = fixture.validate(name, None);
        assert!(output.status.success());
        let baseline = json(&output);
        let child = fixture.write(
            "child.toml",
            &format!("schema=1\nname='child'\nextends='{name}'\n"),
        );
        let output = fixture.validate(child.to_str().unwrap(), None);
        assert!(output.status.success());
        let inherited = json(&output);
        for field in ["fs", "net", "unix", "limits", "process", "requirements"] {
            assert_eq!(inherited["snapshot"][field], baseline["snapshot"][field]);
        }
    }
}

#[test]
fn jiuwen_startup_profile_retains_guard_permissions_and_denies_even_an_absent_ssh_directory() {
    let fixture = Fixture::new();
    assert!(!fixture.root.join("home/.ssh").exists());
    let result = fixture.validate("jiuwen-swarm", None);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report = json(&result);
    let snapshot = &report["snapshot"];
    let baseline = json(&fixture.validate("agent-base", None));
    for field in ["readonly", "writable", "backend", "tmp"] {
        assert_eq!(snapshot["fs"][field], baseline["snapshot"]["fs"][field]);
    }
    let writable = snapshot["fs"]["writable"].as_array().unwrap();
    assert_eq!(writable.len(), 4);
    for path in [
        fixture.root.join("workspace"),
        fixture.root.join("scratch"),
        PathBuf::from("/dev/tty"),
        PathBuf::from("/dev/null"),
    ] {
        assert!(writable.contains(&serde_json::json!(path)));
    }
    assert!(snapshot["fs"]["deny"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!(fixture.root.join("home/.ssh"))));
    assert_eq!(snapshot["net"]["mode"], "host");
    assert_eq!(snapshot["unix"]["mode"], "deny");
    assert_eq!(snapshot["requirements"]["abi_required"], 3);
    assert_eq!(snapshot["requirements"]["supervisor_required"], false);
    assert_eq!(
        snapshot["requirements"]["degrade_allow"],
        serde_json::json!([])
    );
    for field in ["clean_env", "no_new_privs", "interactive"] {
        assert_eq!(snapshot["process"][field], true);
    }
    assert_eq!(snapshot["limits"], baseline["snapshot"]["limits"]);
}

#[test]
fn jiuwen_refuses_workspaces_that_would_grant_access_to_home_ssh_keys() {
    let fixture = Fixture::new();
    std::fs::create_dir(fixture.root.join("home/.ssh")).unwrap();
    for workspace in [&fixture.root, &fixture.root.join("home")] {
        let result = fixture
            .command(&["profile", "validate", "jiuwen-swarm", "--json"])
            .arg("--workspace")
            .arg(workspace)
            .arg("--job-scratch")
            .arg(fixture.root.join("scratch"))
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(126));
        assert!(result.stdout.is_empty());
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains("home/.ssh"));
        assert!(error.contains("Landlock cannot express an exclusion"));
    }
}

#[test]
fn jiuwen_project_overlays_cannot_add_host_credentials_or_disable_guard_controls() {
    let fixture = Fixture::new();
    for overlay in [
        "schema=1\n[fs]\nreadonly=['{home}/.ssh']\n",
        "schema=1\n[fs]\nwritable=['{home}/.ssh']\n",
        "schema=1\n[fs]\nreadonly=['{home}']\n",
        "schema=1\n[unix]\nmode='host'\n",
        "schema=1\n[process]\nclean_env=false\n",
        "schema=1\n[degrade]\nallow=['no_cgroup']\n",
    ] {
        let project = fixture.write("project.toml", overlay);
        let result = fixture.validate("jiuwen-swarm", Some(&project));
        assert_eq!(result.status.code(), Some(126), "accepted {overlay}");
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("profile rejected"));
    }
}

#[test]
fn agent_compatibility_warnings_distinguish_measured_help_from_unmeasured_placeholders() {
    let fixture = Fixture::new();
    let measured = json(&fixture.run(&["profile", "show", "jiuwen-swarm", "--json"]));
    let warning = measured["warnings"][0].as_str().unwrap();
    assert!(warning.contains("--help only"));
    assert!(warning.contains("non-production"));
    assert!(warning.contains("remain unverified"));
    assert!(!warning.contains("placeholder"));
    let source = measured["source"].as_str().unwrap();
    for residual in ["IMDS", "169.254.169.254", "localhost", "private"] {
        assert!(source.contains(residual));
    }
    for name in ["hermes", "openclaw"] {
        let report = json(&fixture.run(&["profile", "show", name, "--json"]));
        assert!(report["warnings"][0]
            .as_str()
            .unwrap()
            .contains("Uncertified placeholder"));
        let source = report["source"].as_str().unwrap();
        assert!(source.contains("UNVALIDATED PLACEHOLDER"));
        let policy: toml::Value = toml::from_str(source).unwrap();
        let table = policy.as_table().unwrap();
        assert_eq!(table.len(), 3, "unmeasured Agent paths must stay absent");
        assert_eq!(policy["extends"].as_str(), Some("agent-base"));
    }
}

#[test]
fn builtin_names_win_over_user_and_project_files_and_unknown_names_never_read_cwd() {
    let fixture = Fixture::new();
    fixture.write("config/hypershell/profiles/python-code.toml", "not TOML [");
    fixture.write("python-code", "not TOML [");
    assert!(fixture.validate("python-code", None).status.success());
    fixture.write("unknown", "schema=1\nname='impostor'\n");
    let result = fixture.validate("unknown", None);
    assert_eq!(result.status.code(), Some(126));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unknown profile"));
    let result = fixture.validate("./unknown", None);
    assert!(result.status.success());
    assert_eq!(json(&result)["profile"], "impostor");
}

#[test]
fn trusted_user_profiles_resolve_from_xdg_and_home_config() {
    let fixture = Fixture::new();
    fixture.write(
        "config/hypershell/profiles/custom.toml",
        "schema=1\nname='custom'\nextends='python-code'\n[limits]\nmax_memory='128M'\n",
    );
    let result = fixture.validate("custom", None);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(json(&result)["profile"], "custom");
    let listed = json(&fixture.run(&["profile", "list", "--json"]));
    assert!(listed
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["name"] == "custom" && entry["origin"] == "user"));
    std::fs::create_dir_all(fixture.root.join("home/.config/hypershell/profiles")).unwrap();
    fixture.write(
        "home/.config/hypershell/profiles/fallback.toml",
        "schema=1\nname='fallback'\nextends='python-code'\n",
    );
    let result = fixture
        .command(&["profile", "validate", "fallback", "--json"])
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(json(&result)["profile"], "fallback");
}

#[test]
fn user_registry_symlinks_cannot_promote_project_files_to_trusted_profiles() {
    let fixture = Fixture::new();
    let project = fixture.write(
        "project-base.toml",
        "schema=1\nname='local'\n[net]\nmode='host'\n",
    );
    let registry = fixture.root.join("config/hypershell/profiles");
    std::os::unix::fs::symlink(&project, registry.join("local.toml")).unwrap();
    for result in [
        fixture.validate("local", None),
        fixture.run(&["profile", "show", "local", "--json"]),
        fixture.run(&["check", "--profile", "local", "--json"]),
    ] {
        assert_eq!(result.status.code(), Some(126));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("symlink escapes its registry"));
    }
    // Explicit selection retains the caller's authority to choose a file.
    let result = fixture.validate("./config/hypershell/profiles/local.toml", None);
    assert!(result.status.success());
    assert_eq!(json(&result)["profile"], "local");

    std::os::unix::fs::symlink(fixture.root.join("missing"), registry.join("dangling.toml"))
        .unwrap();
    assert_eq!(fixture.validate("dangling", None).status.code(), Some(125));
    fixture.write(
        "config/hypershell/profiles/actual.toml",
        "schema=1\nname='alias'\n",
    );
    std::os::unix::fs::symlink(registry.join("actual.toml"), registry.join("alias.toml")).unwrap();
    assert!(fixture.validate("alias", None).status.success());
}

#[test]
fn stable_context_gives_stable_hash_and_expanded_paths() {
    let fixture = Fixture::new();
    let first = json(&fixture.validate("python-code", None));
    let second = json(&fixture.validate("python-code", None));
    assert_eq!(
        first["snapshot"]["profile_hash"],
        second["snapshot"]["profile_hash"]
    );
    assert_eq!(
        first["snapshot"]["fs"]["writable"],
        serde_json::json!(["/dev/null", fixture.root.join("scratch")])
    );
    assert!(first["snapshot"]["fs"]["readonly"]
        .as_array()
        .unwrap()
        .iter()
        .any(|path| path == "/usr"));
}

#[test]
fn project_network_credentials_and_degradation_expansion_are_refused() {
    let fixture = Fixture::new();
    for overlay in [
        "schema=1\n[net]\nmode='host'\n",
        "schema=1\n[fs]\nwritable=['{home}/.ssh']\n",
        "schema=1\n[fs]\nreadonly=['{home}/.aws']\n",
        "schema=1\n[degrade]\nallow=['no_cgroup']\n",
        "schema=1\nextends='agent-base'\n",
        "schema=2\n",
        "schema=1\n[process]\nclean_env=false\n",
        "schema=1\n[limits]\nmax_memory='8G'\n",
    ] {
        let path = fixture.write("project.toml", overlay);
        let result = fixture.validate("python-code", Some(&path));
        assert_eq!(
            result.status.code(),
            Some(126),
            "accepted overlay: {overlay}"
        );
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("profile rejected"));
    }
    fixture.write("hypershell.toml", "schema=1\n[net]\nmode='host'\n");
    let result = fixture.run(&["check", "--json"]);
    assert_eq!(result.status.code(), Some(126));
    assert!(
        result.stdout.is_empty(),
        "project rejection precedes kernel probing"
    );
}

#[test]
fn project_restrictions_are_compiled_and_cannot_hide_as_base_profiles() {
    let fixture = Fixture::new();
    fixture.write(
        "hypershell.toml",
        "schema=1\n[limits]\nmax_memory='64M'\nmax_processes=2\n[fs]\nwritable=[]\n",
    );
    let result = fixture.validate("python-code", None);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report = json(&result);
    assert_eq!(report["snapshot"]["fs"]["writable"], serde_json::json!([]));
    assert_eq!(report["snapshot"]["limits"]["max_processes"], 2);
}

#[test]
fn inheritance_cycles_and_path_inheritance_are_refused() {
    let fixture = Fixture::new();
    fixture.write(
        "config/hypershell/profiles/a.toml",
        "schema=1\nname='a'\nextends='b'\n",
    );
    fixture.write(
        "config/hypershell/profiles/b.toml",
        "schema=1\nname='b'\nextends='a'\n",
    );
    let result = fixture.validate("a", None);
    assert_eq!(result.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&result.stderr).contains("cycl"));
    fixture.write(
        "bad.toml",
        "schema=1\nname='bad'\nextends='./hypershell.toml'\n",
    );
    assert_eq!(
        fixture.validate("./bad.toml", None).status.code(),
        Some(126)
    );
}

#[test]
fn compilation_io_failures_return_infrastructure_error() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture.validate("./missing.toml", None).status.code(),
        Some(125)
    );
    assert_eq!(
        fixture
            .validate(
                "python-code",
                Some(&fixture.root.join("missing-project.toml"))
            )
            .status
            .code(),
        Some(125)
    );
    std::os::unix::fs::symlink(
        fixture.root.join("absent"),
        fixture.root.join("hypershell.toml"),
    )
    .unwrap();
    assert_eq!(
        fixture.validate("python-code", None).status.code(),
        Some(125)
    );
}

#[test]
fn profile_arguments_are_strict_and_probe_rejects_policy_context() {
    let fixture = Fixture::new();
    for args in [
        vec!["profile"],
        vec!["profile", "validate"],
        vec!["profile", "show"],
        vec!["profile", "list", "extra"],
        vec!["profile", "list", "--json", "--json"],
        vec!["profile", "show", "python-code", "--workspace", "/tmp"],
        vec!["profile", "validate", "python-code", "--unknown"],
        vec!["profile", "validate", "python-code", "--json", "--json"],
        vec!["profile", "validate", "python-code", "--project"],
        vec!["profile", "validate", "python-code", "--workspace", ""],
        vec![
            "profile",
            "validate",
            "python-code",
            "--workspace",
            "/tmp",
            "--workspace",
            "/tmp",
        ],
        vec!["check", "--probe-only", "--workspace", "/tmp"],
        vec!["check", "--probe-only", "--job-scratch", "/tmp"],
        vec!["check", "--probe-only", "--project", "/tmp/project.toml"],
    ] {
        let result = fixture.run(&args);
        assert_eq!(result.status.code(), Some(2), "args: {args:?}");
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn profile_init_scaffolds_editable_profile_and_refuses_overwrite() {
    let fixture = Fixture::new();
    let created = fixture.run(&["profile", "init", "scaffold", "--json"]);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let report = json(&created);
    assert_eq!(report["profile"], "scaffold");
    assert_eq!(report["self_contained"], true);
    let path = report["path"].as_str().unwrap().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("name = \"scaffold\""), "{text}");
    assert!(!text.contains("extends"), "{text}");
    assert!(fixture.validate("scaffold", None).status.success());

    // Built-in names are reserved and existing files are never overwritten.
    assert_eq!(
        fixture
            .run(&["profile", "init", "python-code"])
            .status
            .code(),
        Some(126)
    );
    assert_eq!(
        fixture.run(&["profile", "init", "scaffold"]).status.code(),
        Some(126)
    );
}

#[test]
fn inherited_profile_cannot_widen_default_limits_via_cli() {
    let fixture = Fixture::new();
    fixture.write(
        "config/hypershell/profiles/wide.toml",
        "schema=1\nname='wide'\nextends='python-code'\n[limits]\nmax_memory='2G'\n",
    );
    let output = fixture.validate("wide", None);
    assert_eq!(output.status.code(), Some(126));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("increases limits.max_memory"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn profile_init_parses_quoted_toml_and_rejects_overlong_names() {
    let fixture = Fixture::new();
    // Quoted keys are legal TOML; init must not append a duplicate `name` key
    // and must still detect the inherited (non self-contained) profile.
    fixture.write(
        "quoted-source.toml",
        "schema=1\n\"name\"=\"original\"\n\"extends\"=\"python-code\"\n[limits]\nmax_memory='256M'\n",
    );
    let created = fixture.run(&[
        "profile",
        "init",
        "quoted-copy",
        "--from",
        "quoted-source.toml",
        "--json",
    ]);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let report = json(&created);
    assert_eq!(report["self_contained"], false);
    let text = std::fs::read_to_string(report["path"].as_str().unwrap()).unwrap();
    assert_eq!(
        text.matches("name =").count(),
        1,
        "duplicate name key: {text}"
    );
    assert!(fixture.validate("quoted-copy", None).status.success());

    // 129 bytes exceeds the compiler's 128-byte limit; init must reject it
    // exactly like compilation would, not create an unusable profile.
    let overlong = "a".repeat(129);
    assert_eq!(
        fixture.run(&["profile", "init", &overlong]).status.code(),
        Some(126)
    );
}
