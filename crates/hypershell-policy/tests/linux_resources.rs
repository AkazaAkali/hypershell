use hypershell_policy::v1::PolicyDocumentV1;

const BASE: &str = include_str!("../../../profiles/agent-base.toml");

fn external(extra: &str) -> String {
    let (before, rest) = BASE.split_once("[resources]").unwrap();
    let (_, after) = rest.split_once("[execution]").unwrap();
    format!(
        "{before}[resources]\nmode = \"external\"\nwall_time = \"unlimited\"\nstdout_max = \"0B\"\nstderr_max = \"1MiB\"\n{extra}\n[execution]{after}\n"
    )
}

#[test]
fn external_budgets_are_explicit_and_cgroup_quotas_are_absent() {
    let text = external("open_files_max = 256");
    let profile = PolicyDocumentV1::parse(&text).unwrap();
    let resources = serde_json::to_value(&profile.resources).unwrap();
    assert_eq!(resources["wall_time"], 0);
    assert_eq!(resources["stdout_max"], 0);
    assert_eq!(resources["stderr_max"], 1 << 20);
    assert_eq!(resources["open_files_max"], 256);
    for key in ["cpu_max", "memory_max", "swap_max", "pids_max", "disk_max"] {
        assert!(resources.get(key).is_none(), "{resources}");
    }
    for line in [
        "wall_time = \"unlimited\"",
        "stdout_max = \"0B\"",
        "stderr_max = \"1MiB\"",
    ] {
        assert!(PolicyDocumentV1::parse(&text.replace(line, "")).is_err());
    }
    for extra in [
        "cpu_max = \"100%\"",
        "memory_max = \"1MiB\"",
        "swap_max = \"0B\"",
        "pids_max = 16",
        "disk_max = \"1MiB\"",
        "open_files_max = 0",
    ] {
        assert!(
            PolicyDocumentV1::parse(&external(extra)).is_err(),
            "{extra}"
        );
    }
}

#[test]
fn linux_wall_time_requires_a_positive_duration_or_explicit_unlimited() {
    let required = BASE.replace("[resources]", "[resources]\nmode = \"required\"");
    let auto = BASE.replace("linux.process", "auto");
    for source in [BASE.to_owned(), required, external(""), auto] {
        let parse = |value: &str| PolicyDocumentV1::parse(&source.replace("\"unlimited\"", value));
        assert_eq!(parse("\"unlimited\"").unwrap().resources.wall_time, 0);
        assert_eq!(parse("\"2s\"").unwrap().resources.wall_time, 2000);
        for value in [
            "\"0s\"",
            "\"0ms\"",
            "\"0h\"",
            "\"Unlimited\"",
            "\"-1s\"",
            "0",
        ] {
            let err = parse(value).unwrap_err();
            assert!(
                err.issues
                    .iter()
                    .any(|issue| issue.path == "resources.wall_time"),
                "{value}: {err}"
            );
        }
        assert!(PolicyDocumentV1::parse(&source.replace("wall_time = \"unlimited\"", "")).is_err());
    }
}

#[test]
fn unlimited_does_not_relax_backend_specific_resource_rules() {
    for backend in ["microvm.libkrun", "microvm.libkrucible"] {
        let err = PolicyDocumentV1::parse(&BASE.replace("linux.process", backend)).unwrap_err();
        assert!(err.issues.iter().any(|issue| {
            issue.path == "resources.wall_time" && issue.message.contains(backend)
        }));
    }
    for mode in ["required", "external"] {
        let source = BASE
            .replace("linux.process", "auto")
            .replace("[resources]", &format!("[resources]\nmode = \"{mode}\""));
        let err = PolicyDocumentV1::parse(&source).unwrap_err();
        assert!(err
            .issues
            .iter()
            .any(|issue| issue.path == "resources.mode"));
    }
}

#[test]
fn bundled_linux_wall_times_distinguish_agents_from_short_tasks() {
    for (source, expected) in [
        (BASE, None),
        (include_str!("../../../profiles/hermes.toml"), None),
        (include_str!("../../../profiles/jiuwenswarm.toml"), None),
        (include_str!("../../../profiles/openclaw.toml"), None),
        (
            include_str!("../../../profiles/default.toml"),
            Some(300_000),
        ),
        (
            include_str!("../../../profiles/python-code.toml"),
            Some(300_000),
        ),
        (
            include_str!("../../../profiles/linux-network-proxy.toml"),
            Some(300_000),
        ),
    ] {
        let profile = PolicyDocumentV1::parse(source).unwrap();
        assert_eq!(profile.resources.wall_time_ms(), expected);
    }
}

#[test]
fn desktop_profiles_accept_unlimited_and_reject_zero_wall_time() {
    for source in [
        include_str!("../../../profiles/macos/tool-execution.toml"),
        include_str!("../../../profiles/windows/tool-execution.toml"),
        include_str!("../../../profiles/windows/network-host.toml"),
        include_str!("../../../profiles/windows/network-proxy.toml"),
        include_str!("../../../profiles/windows/legacy-tool-execution.toml"),
    ] {
        let mut table: toml::Table = source.parse().unwrap();
        let mut parse = |value: &str| {
            table["resources"]["wall_time"] = value.into();
            PolicyDocumentV1::parse(&toml::to_string(&table).unwrap())
        };
        assert_eq!(parse("unlimited").unwrap().resources.wall_time_ms(), None);
        assert_eq!(parse("1s").unwrap().resources.wall_time_ms(), Some(1000));
        for invalid in ["0s", "0ms", "Unlimited", "-1s"] {
            let err = parse(invalid).unwrap_err();
            assert!(err
                .issues
                .iter()
                .any(|issue| issue.path == "resources.wall_time"));
        }
    }
}

#[test]
fn removed_resource_modes_are_rejected_and_required_is_the_default() {
    let required = BASE.replace("[resources]", "[resources]\nmode = \"required\"");
    let default = PolicyDocumentV1::parse(BASE).unwrap();
    let explicit = PolicyDocumentV1::parse(&required).unwrap();
    assert_eq!(
        serde_json::to_value(default.resources).unwrap(),
        serde_json::to_value(explicit.resources).unwrap()
    );
    assert!(PolicyDocumentV1::parse(&required.replace("memory_max = \"2GiB\"", "")).is_err());
    assert!(PolicyDocumentV1::parse(
        &required.replace("mode = \"required\"", "mode = \"best-effort\"")
    )
    .is_err());
    assert!(PolicyDocumentV1::parse(&format!("{required}[backend.linux.resources.delegation]\nversion = \"v2\"\nroot = \"/sys/fs/cgroup/jobs\"\n")).is_err());
}
