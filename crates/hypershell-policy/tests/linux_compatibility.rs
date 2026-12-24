use hypershell_policy::v1::PolicyDocumentV1;

const BASE: &str = include_str!("../../../profiles/agent-base.toml");

fn parse(extra: &str) -> PolicyDocumentV1 {
    PolicyDocumentV1::parse(&BASE.replace("[syscalls]", &format!("[syscalls]\n{extra}"))).unwrap()
}

#[test]
fn syscall_exceptions_are_explicit_and_normalized() {
    let policy = parse("allow_from_default=['setuid','kcmp','setuid']");
    let json = serde_json::to_value(policy).unwrap();
    assert_eq!(
        json["syscalls"]["allow_from_default"],
        serde_json::json!(["kcmp", "setuid"])
    );
    assert!(serde_json::to_value(parse("")).unwrap()["backend"].is_null());
}

#[test]
fn unsupported_exceptions_and_unknown_fields_are_rejected() {
    for body in [
        "allow_from_default=['mount']",
        "allow_from_default=['does_not_exist']",
        "unknown_numbers='kernel'",
        "unknown_numbers='enosys'",
        "allow=['setuid']",
    ] {
        assert!(
            PolicyDocumentV1::parse(&BASE.replace("[syscalls]", &format!("[syscalls]\n{body}")))
                .is_err(),
            "{body}"
        );
    }
}

#[test]
fn explicit_deny_cannot_conflict_with_a_default_exception() {
    let text = BASE
        .replace("[syscalls]", "[syscalls]\nallow_from_default=['setuid']")
        .replace("additional_deny = []", "additional_deny = ['setuid']");
    assert!(PolicyDocumentV1::parse(&text).is_err());
}

#[test]
fn removed_linux_file_binding_is_rejected() {
    let text = format!(
        "{BASE}\n[[backend.linux.filesystem.read_only_bindings]]\nsource='/one'\ntarget='/two'"
    );
    let errors = PolicyDocumentV1::parse(&text).unwrap_err();
    assert!(errors.to_string().contains("backend.linux"), "{errors:?}");
}

#[test]
fn absent_and_empty_socket_family_lists_are_distinct() {
    let parse =
        |body| PolicyDocumentV1::parse(&format!("{BASE}\n[syscalls.sockets]\n{body}")).unwrap();
    assert!(parse("deny_inet_raw=true")
        .syscalls
        .sockets
        .unwrap()
        .allowed_families
        .is_none());
    assert_eq!(
        parse("allowed_families=[]")
            .syscalls
            .sockets
            .unwrap()
            .allowed_families,
        Some(vec![])
    );
}

#[test]
fn session_exceptions_are_independent() {
    for names in ["'setsid'", "'setpgid'", "'setsid','setpgid','setsid'"] {
        let policy = parse(&format!("allow_from_default=[{names}]"));
        let allowed = policy.syscalls.linux.allow_from_default;
        for name in ["setsid", "setpgid"] {
            assert_eq!(
                allowed.iter().filter(|s| *s == name).count(),
                usize::from(names.contains(name))
            );
        }
    }
    assert!(parse("").syscalls.linux.allow_from_default.is_empty());
}

#[test]
fn removed_session_key_is_rejected() {
    for flag in [true, false] {
        let text = BASE.replace("[syscalls]", &format!("[syscalls]\nsession_control={flag}"));
        assert!(PolicyDocumentV1::parse(&text).is_err());
    }
}
