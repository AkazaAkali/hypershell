#![cfg(target_os = "linux")]

use std::path::PathBuf;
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

    fn validate(&self, name: &str) -> Output {
        let mut command = self.command(&["profile", "validate", name, "--json"]);
        command.arg("--workspace").arg(self.root.join("workspace"));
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

fn source(name: &str) -> String {
    include_str!("../../../profiles/python-code.toml")
        .replace("name = \"python-code\"", &format!("name = {name:?}"))
}

fn assert_hash(value: &Value) {
    let hash = value.as_str().unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
}

#[test]
fn bundled_profiles_validate_complete_documents_without_kernel_probes() {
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
        "jiuwenswarm",
    ] {
        let entry = entries
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap();
        assert_eq!(entry["origin"], "builtin");
        let output = fixture.validate(name);
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = json(&output);
        assert_eq!(report["profile"], name);
        assert_eq!(report["schema_valid"], true);
        assert_eq!(report["enforcement_installed"], false);
        assert_eq!(report["registration"], "unregistered");
        assert_eq!(report["execution"], "not_verified");
        assert!(report["generation"].is_null());
        assert!(report["policy_hash"].is_null());
        assert_hash(&report["document_hash"]);
        assert!(report.get("probe").is_none());
        assert!(report["deferred"].get("network").is_none());
        for domain in [
            "resources.disk_max",
            "execution",
            "workspace",
            "secrets",
            "audit",
            "updates",
        ] {
            assert_eq!(report["deferred"][domain], "deferred");
        }
    }
}

#[test]
fn profile_show_exposes_complete_standalone_sources() {
    let fixture = Fixture::new();
    for name in [
        "python-code",
        "agent-base",
        "hermes",
        "openclaw",
        "jiuwenswarm",
    ] {
        let output = fixture.run(&["profile", "show", name, "--json"]);
        assert!(output.status.success());
        let report = json(&output);
        let text = report["source"].as_str().unwrap();
        let document: toml::Value = toml::from_str(text).unwrap();
        assert_eq!(document["version"].as_integer(), Some(1));
        assert_eq!(document["metadata"]["name"].as_str(), Some(name));
        for section in [
            "[runtime]",
            "[identity]",
            "[filesystem]",
            "[isolation]",
            "[capabilities.linux]",
            "[syscalls]",
        ] {
            assert!(text.contains(section), "{name} missing {section}");
        }
        assert!(document.get("extends").is_none());
    }
}

#[test]
fn agent_root_reference_remains_a_missing_cli_binding() {
    let fixture = Fixture::new();
    let policy = fixture.write(
        "agent-root.toml",
        &source("agent-root").replace("${WORKSPACE}", "${AGENT_ROOT}"),
    );
    let checked = json(&fixture.run(&[
        "policy",
        "check",
        policy.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(checked["missing_bindings"], serde_json::json!(["AGENT_ROOT"]));
    assert_eq!(checked["task_context"], "unbound");

    let workspace = fixture.root.join("workspace");
    let explained = fixture.run(&[
        "policy",
        "explain",
        policy.to_str().unwrap(),
        "--workspace",
        workspace.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(explained.status.code(), Some(126));
    let explained = json(&explained);
    assert_eq!(
        explained["missing_bindings"],
        serde_json::json!(["AGENT_ROOT"])
    );
    assert!(explained["preparation_error"]
        .as_str()
        .unwrap()
        .contains("AGENT_ROOT"));
    assert!(explained.get("probe").is_none());
}

#[test]
fn binding_state_does_not_change_document_hash_or_claim_execution() {
    let fixture = Fixture::new();
    let baseline = json(&fixture.run(&["policy", "check", "python-code", "--json"]));
    let bound = json(&fixture.validate("python-code"));
    assert_eq!(baseline["task_context"], "unbound");
    assert_eq!(
        baseline["missing_bindings"],
        serde_json::json!(["WORKSPACE"])
    );
    assert_eq!(bound["task_context"], "not_verified");
    assert_eq!(bound["missing_bindings"], serde_json::json!([]));
    assert_eq!(baseline["document_hash"], bound["document_hash"]);
    assert!(bound["policy_hash"].is_null());

    let result = fixture.run(&["policy", "explain", "python-code", "--json"]);
    assert_eq!(result.status.code(), Some(126));
    let explained = json(&result);
    assert_eq!(explained["schema_valid"], true);
    assert_eq!(explained["execution"], "unavailable");
    assert_eq!(explained["document_hash"], baseline["document_hash"]);
    assert!(explained["preparation_error"]
        .as_str()
        .unwrap()
        .contains("WORKSPACE"));
    assert!(explained["policy_hash"].is_null());
    assert!(explained.get("probe").is_none());
}

#[test]
fn policy_check_warns_about_host_device_passthrough_without_probing() {
    let fixture = Fixture::new();
    let source =
        source("all-devices").replace("devices_default = \"allow\"", "devices_default = \"all\"");
    let path = fixture.write("all-devices.toml", &source);
    let checked = fixture.run(&["policy", "check", path.to_str().unwrap(), "--json"]);
    assert!(checked.status.success(), "{checked:?}");
    let report = json(&checked);
    assert_eq!(report["schema_valid"], true);
    assert!(report.get("probe").is_none());
    assert_eq!(report["enforcement_installed"], false);
    assert!(report["warnings"][0]
        .as_str()
        .is_some_and(|warning| warning.contains("host /dev")));
}

#[test]
fn required_deferred_fields_and_removed_input_report_structured_errors() {
    let fixture = Fixture::new();
    let text = format!(
        "{}\n[network]\ningress_default = 'deny'\n",
        source("invalid")
    )
    .replace("[identity]\n", "[identity]\nno_new_privileges = true\n")
    .replace("preset = \"code-execution\"", "preset = \"custom\"");
    let path = fixture.write("invalid.toml", &text);
    let result = fixture.validate(path.to_str().unwrap());
    assert_eq!(result.status.code(), Some(126));
    let report = json(&result);
    let issues = report["issues"].as_array().unwrap();
    assert_eq!(report["schema_valid"], false);
    assert!(issues
        .iter()
        .any(|row| row["path"] == "identity.no_new_privileges"));
    assert!(issues
        .iter()
        .any(|row| row["path"] == "network.dns" && row["suggestion"].is_string()));
}

#[test]
fn policy_check_rejects_the_removed_linux_backend_table() {
    let fixture = Fixture::new();
    let text = format!("{}\n[backend.linux]\n", source("invalid"));
    let path = fixture.write("invalid.toml", &text);
    let result = fixture.run(&["policy", "check", path.to_str().unwrap(), "--json"]);
    assert_eq!(result.status.code(), Some(126));
    let report = json(&result);
    assert_eq!(report["schema_valid"], false);
    assert!(report["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["path"] == "backend.linux"));
    assert!(report.get("probe").is_none());
}

#[test]
fn user_profiles_shadow_builtins_and_unknown_names_never_read_cwd() {
    let fixture = Fixture::new();
    // A user registry copy wins over the bundled profile of the same name:
    // `profile init NAME` personalizes the template under its own name.
    fixture.write(
        "config/hypershell/profiles/python-code.toml",
        &source("python-code-personal"),
    );
    let result = fixture.validate("python-code");
    assert!(result.status.success());
    assert_eq!(json(&result)["origin"], "user");
    // Unknown names are still refused, and the working directory is never
    // consulted for profile lookup.
    fixture.write("unknown", &source("impostor"));
    let result = fixture.validate("unknown");
    assert_eq!(result.status.code(), Some(126));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unknown profile"));
    let result = fixture.validate("./unknown");
    assert!(result.status.success());
    assert_eq!(json(&result)["origin"], "explicit");
}

#[test]
fn trusted_user_profiles_resolve_from_xdg_and_home_config() {
    let fixture = Fixture::new();
    fixture.write("config/hypershell/profiles/custom.toml", &source("custom"));
    let result = fixture.validate("custom");
    assert!(result.status.success());
    assert_eq!(json(&result)["origin"], "user");
    let listed = json(&fixture.run(&["profile", "list", "--json"]));
    assert!(listed
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["name"] == "custom" && entry["origin"] == "user"));

    std::fs::create_dir_all(fixture.root.join("home/.config/hypershell/profiles")).unwrap();
    fixture.write(
        "home/.config/hypershell/profiles/fallback.toml",
        &source("fallback"),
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
    let project = fixture.write("project-base.toml", &source("local"));
    let registry = fixture.root.join("config/hypershell/profiles");
    std::os::unix::fs::symlink(&project, registry.join("local.toml")).unwrap();
    for result in [
        fixture.validate("local"),
        fixture.run(&["profile", "show", "local", "--json"]),
        fixture.run(&["policy", "check", "local", "--json"]),
    ] {
        assert_eq!(result.status.code(), Some(126));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("symlink escapes its registry"));
    }
    let result = fixture.validate("./config/hypershell/profiles/local.toml");
    assert!(result.status.success());
    assert_eq!(json(&result)["origin"], "explicit");

    std::os::unix::fs::symlink(fixture.root.join("missing"), registry.join("dangling.toml"))
        .unwrap();
    assert_eq!(fixture.validate("dangling").status.code(), Some(125));
    fixture.write("config/hypershell/profiles/actual.toml", &source("alias"));
    std::os::unix::fs::symlink(registry.join("actual.toml"), registry.join("alias.toml")).unwrap();
    assert!(fixture.validate("alias").status.success());
}

#[cfg(unix)]
#[test]
fn profile_list_includes_safe_registry_symlink_aliases() {
    let fixture = Fixture::new();
    let registry = fixture.root.join("config/hypershell/profiles");
    fixture.write("config/hypershell/profiles/actual.toml", &source("alias"));
    std::os::unix::fs::symlink(registry.join("actual.toml"), registry.join("alias.toml")).unwrap();
    let project = fixture.write("project-base.toml", &source("local"));
    std::os::unix::fs::symlink(&project, registry.join("local.toml")).unwrap();
    std::os::unix::fs::symlink(fixture.root.join("missing"), registry.join("dangling.toml"))
        .unwrap();

    let listed = json(&fixture.run(&["profile", "list", "--json"]));
    let entries = listed.as_array().unwrap();
    assert!(entries
        .iter()
        .any(|entry| entry["name"] == "alias" && entry["origin"] == "user"));
    assert!(entries
        .iter()
        .any(|entry| entry["name"] == "actual" && entry["origin"] == "user"));
    assert!(!entries.iter().any(|entry| entry["name"] == "local"));
    assert!(!entries.iter().any(|entry| entry["name"] == "dangling"));
}

#[test]
fn policy_selection_requires_one_complete_document_and_ignores_unselected_files() {
    let fixture = Fixture::new();
    fixture.write("hypershell.toml", "invalid TOML [");
    assert!(fixture.validate("python-code").status.success());
    assert_eq!(fixture.validate("./missing.toml").status.code(), Some(125));
    let path = fixture.write(
        "legacy.toml",
        "schema=1\nname='legacy'\nextends='python-code'\n",
    );
    let result = fixture.validate(path.to_str().unwrap());
    assert_eq!(result.status.code(), Some(126));
    let report = json(&result);
    for field in ["version", "metadata", "extends"] {
        assert!(report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["path"] == field));
    }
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
    assert!(fixture.validate("scaffold").status.success());

    let profile: toml::Value = toml::from_str(&text).unwrap();
    let template: toml::Value =
        toml::from_str(include_str!("../../../profiles/python-code.toml")).unwrap();
    assert_eq!(profile["exec_rules"], template["exec_rules"], "{text}");

    // A built-in name may be shadowed only by a copy of itself.
    assert!(fixture
        .run(&["profile", "init", "python-code"])
        .status
        .success());
    assert_eq!(
        fixture
            .run(&["profile", "init", "python-code", "--from", "hermes"])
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
fn profile_init_escapes_binding_paths_and_preserves_template_comments() {
    let fixture = Fixture::new();
    // One component carries every TOML-sensitive byte the binding renderer
    // must not reinterpret: space, #, quote, backslash, and a literal TAB.
    let directory = "a b#c\"d\\te\tf";
    let weird = fixture.root.join(directory);
    let weird = weird.to_str().unwrap();

    let created = fixture.run(&[
        "profile",
        "init",
        "escaped",
        "--from",
        "hermes",
        "--workspace",
        weird,
        "--agent-root",
        weird,
        "--json",
    ]);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let report = json(&created);
    assert_eq!(report["workspace"].as_str(), Some(weird));
    assert_eq!(report["agent_root"].as_str(), Some(weird));

    let path = report["path"].as_str().unwrap().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    // The personalized copy must retain the template header, including the
    // documented commented private-home variant.
    assert!(
        text.contains("# Verified launcher template for the Hermes agent CLI."),
        "{text}"
    );
    assert!(
        text.lines().any(|line| line.starts_with("# HERMES_HOME")),
        "{text}"
    );

    // Parsing the generated document must return the caller's bytes exactly:
    // no unescaping of the backslash, no quote break-out, no TAB rewrite.
    let document: toml::Value = toml::from_str(&text).unwrap();
    let read_write = document["filesystem"]["read_write"].as_array().unwrap();
    let bound = read_write
        .iter()
        .filter(|value| value.as_str() == Some(weird))
        .count();
    assert_eq!(
        bound, 2,
        "agent root and workspace must both bind literally"
    );
    assert_eq!(
        document["identity"]["working_directory"].as_str(),
        Some(weird)
    );
    assert_eq!(
        document["identity"]["environment"]["PATH"].as_str(),
        Some(format!("{weird}/hermes-agent/.hermes/bin:/usr/local/bin:/usr/bin:/bin").as_str())
    );
}

#[test]
fn profile_init_workspace_binds_placeholders_for_a_runnable_copy() {
    let fixture = Fixture::new();
    let workspace = fixture.root.join("agent-root");
    std::fs::create_dir_all(&workspace).unwrap();
    let created = fixture.run(&[
        "profile",
        "init",
        "bound",
        "--from",
        "hermes",
        "--workspace",
        workspace.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let report = json(&created);
    let path = report["path"].as_str().unwrap().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("${WORKSPACE}"), "{text}");
    assert!(text.contains(workspace.to_str().unwrap()), "{text}");
    // The hermes template opts into script interpretation and puts the
    // wrapper's bin directory on PATH, so the copy is runnable as-is.
    assert!(text.contains("script_launch = \"interpret\""), "{text}");
    assert!(text.contains("hermes-agent/.hermes/bin"), "{text}");
    assert!(fixture.validate("bound").status.success());

    // A relative path is refused instead of silently producing a broken copy.
    let refused = fixture.run(&[
        "profile",
        "init",
        "relpath",
        "--from",
        "hermes",
        "--workspace",
        "relative/path",
    ]);
    assert_eq!(refused.status.code(), Some(126));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("absolute"), "{stderr}");
}

#[test]
fn profile_init_rejects_literal_placeholder_text_inside_bindings() {
    let fixture = Fixture::new();
    // A binding value is literal text, not another template. Binding
    // ${WORKSPACE} to a path containing ${AGENT_ROOT} must not let the second
    // replacement rewrite that path. The policy path grammar cannot represent
    // a literal placeholder, so init must fail closed instead of writing a
    // silently different (or unusable) profile.
    let workspace = fixture.root.join("workspace-${AGENT_ROOT}");
    let agent_root = fixture.root.join("agent-root");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&agent_root).unwrap();
    let created = fixture.run(&[
        "profile",
        "init",
        "literal",
        "--from",
        "hermes",
        "--workspace",
        workspace.to_str().unwrap(),
        "--agent-root",
        agent_root.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(created.status.code(), Some(126));
    let stderr = String::from_utf8_lossy(&created.stderr);
    assert!(
        stderr.contains("working_directory") || stderr.contains("read_write"),
        "unexpected rejection: {stderr}"
    );
    assert!(
        !fixture
            .root
            .join("config/hypershell/profiles/literal.toml")
            .exists(),
        "init wrote a profile for an unrepresentable binding"
    );
}

#[test]
fn profile_init_hermes_shadows_the_builtin_and_runs_under_its_own_name() {
    let fixture = Fixture::new();
    // The conventional root exists in the fixture HOME: init binds it.
    std::fs::create_dir_all(fixture.root.join("home/.hermes")).unwrap();
    let created = fixture.run(&["profile", "init", "hermes", "--json"]);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let report = json(&created);
    assert_eq!(report["profile"], "hermes");
    assert_eq!(
        report["agent_root"].as_str().unwrap(),
        fixture.root.join("home/.hermes").to_str().unwrap()
    );
    // The bare name now selects the personalized user copy, not the
    // built-in template: the generated file carries the literal agent root.
    let shown = json(&fixture.validate("hermes"));
    assert_eq!(shown["origin"], "user");
    let path = report["path"].as_str().unwrap().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("${AGENT_ROOT}"), "{text}");
    assert!(
        text.contains(fixture.root.join("home/.hermes").to_str().unwrap()),
        "{text}"
    );
}

#[test]
fn jiuwen_swarm_template_personalizes_with_state_root_and_project_venv() {
    let fixture = Fixture::new();
    std::fs::create_dir_all(fixture.root.join("home/.jiuwenswarm")).unwrap();
    let created = fixture.run(&["profile", "init", "jiuwenswarm", "--json"]);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let report = json(&created);
    assert_eq!(
        report["agent_root"].as_str().unwrap(),
        fixture.root.join("home/.jiuwenswarm").to_str().unwrap()
    );
    let path = report["path"].as_str().unwrap().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    // State root bound literally; the task workspace stays runtime-bound and
    // resolves the project venv through PATH; the wrapper launches through
    // its shebang interpreter.
    assert!(!text.contains("${AGENT_ROOT}"), "{text}");
    assert!(text.contains("${WORKSPACE}/.venv/bin"), "{text}");
    assert!(text.contains("script_launch = \"interpret\""), "{text}");
    assert!(text.contains("${WORKSPACE}"), "{text}");
    assert!(fixture.validate("jiuwenswarm").status.success());
}

#[test]
fn profile_init_binds_agent_root_and_keeps_the_runtime_workspace() {
    fn has_note(report: &Value, text: &str) -> bool {
        report["binding_notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().unwrap().contains(text))
    }

    let fixture = Fixture::new();
    // The fixture HOME is root/home; the hermes convention ~/.hermes does
    // not exist yet, so init keeps ${AGENT_ROOT} unbound and says so.
    // ${WORKSPACE} stays runtime-bound either way: it is the task directory.
    let unbound = fixture.run(&["profile", "init", "unbound", "--from", "hermes", "--json"]);
    assert!(
        unbound.status.success(),
        "{}",
        String::from_utf8_lossy(&unbound.stderr)
    );
    let report = json(&unbound);
    assert!(report.get("agent_root").is_none());
    assert!(report.get("workspace").is_none());
    let path = report["path"].as_str().unwrap().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("${AGENT_ROOT}"), "{text}");
    assert!(text.contains("${WORKSPACE}"), "{text}");

    // Once the conventional root exists, init binds ${AGENT_ROOT} to the
    // literal while ${WORKSPACE} stays runtime-bound.
    let agent_root = fixture.root.join("home/.hermes");
    std::fs::create_dir_all(&agent_root).unwrap();
    let bound = fixture.run(&["profile", "init", "hinted", "--from", "hermes", "--json"]);
    assert!(
        bound.status.success(),
        "{}",
        String::from_utf8_lossy(&bound.stderr)
    );
    let report = json(&bound);
    assert_eq!(
        report["agent_root"].as_str().unwrap(),
        agent_root.to_str().unwrap()
    );
    assert!(report.get("workspace").is_none());
    assert!(has_note(&report, "${WORKSPACE} runtime-bound"), "{report}");
    let path = report["path"].as_str().unwrap().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("${AGENT_ROOT}"), "{text}");
    assert!(text.contains(agent_root.to_str().unwrap()), "{text}");
    assert!(text.contains("${WORKSPACE}"), "{text}");
    assert!(fixture.validate("hinted").status.success());

    // --agent-root overrides the template convention.
    let custom = fixture.root.join("custom-agent");
    std::fs::create_dir_all(&custom).unwrap();
    let forced = fixture.run(&[
        "profile",
        "init",
        "forced",
        "--from",
        "hermes",
        "--agent-root",
        custom.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        forced.status.success(),
        "{}",
        String::from_utf8_lossy(&forced.stderr)
    );
    let report = json(&forced);
    assert_eq!(
        report["agent_root"].as_str().unwrap(),
        custom.to_str().unwrap()
    );
    let path = report["path"].as_str().unwrap().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(custom.to_str().unwrap()), "{text}");
    assert!(!text.contains(agent_root.to_str().unwrap()), "{text}");

    // --workspace still pins the task directory when the user wants it in
    // the file instead of runtime-bound.
    let pinned = fixture.root.join("pinned-workspace");
    std::fs::create_dir_all(&pinned).unwrap();
    let pinned_run = fixture.run(&[
        "profile",
        "init",
        "pinned",
        "--from",
        "hermes",
        "--workspace",
        pinned.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        pinned_run.status.success(),
        "{}",
        String::from_utf8_lossy(&pinned_run.stderr)
    );
    let report = json(&pinned_run);
    assert!(has_note(&report, "Bound ${WORKSPACE}"), "{report}");
    assert!(has_note(&report, "Bound ${AGENT_ROOT}"), "{report}");
    assert!(!has_note(&report, "${WORKSPACE} runtime-bound"), "{report}");
    assert_eq!(
        report["workspace"].as_str().unwrap(),
        pinned.to_str().unwrap()
    );
    let path = report["path"].as_str().unwrap().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("${WORKSPACE}"), "{text}");
}

#[test]
fn profile_init_parses_quoted_toml_and_rejects_overlong_names() {
    let fixture = Fixture::new();
    // Quoted keys are legal TOML; init must not append a duplicate `name` key
    // and must still keep the complete standalone declaration.
    fixture.write(
        "quoted-source.toml",
        &source("original").replace("name = \"original\"", "\"name\" = \"original\""),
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
    assert_eq!(report["self_contained"], true);
    let text = std::fs::read_to_string(report["path"].as_str().unwrap()).unwrap();
    assert_eq!(
        text.lines()
            .filter(|line| {
                let line = line.trim_start();
                line.starts_with("name =") || line.starts_with("\"name\" =")
            })
            .count(),
        1,
        "duplicate name key: {text}"
    );
    assert!(fixture.validate("quoted-copy").status.success());

    // 129 bytes exceeds the compiler's 128-byte limit; init must reject it
    // exactly like compilation would, not create an unusable profile.
    let overlong = "a".repeat(129);
    assert_eq!(
        fixture.run(&["profile", "init", &overlong]).status.code(),
        Some(126)
    );
}
