use serde::{Deserialize, Serialize};
use std::num::NonZeroU16;

/// Required control for the declared Seatbelt operation rules.
pub const CONTROL: &str = "seatbelt.operations";

macro_rules! tables {
    ($($name:ident { $($(#[$attr:meta])* $field:ident: $ty:ty),* $(,)? })*) => {
        $(
            #[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
            #[serde(default, deny_unknown_fields)]
            pub struct $name { $( $(#[$attr])* pub $field: $ty),* }
        )*
    };
}

tables! {
    Macos {
        seatbelt: SeatbeltPolicy,
    }
    SeatbeltPolicy {
        #[serde(skip_serializing_if = "Filesystem::is_empty")]
        filesystem: Filesystem,
        mach: Mach, iokit: Iokit, desktop: Desktop,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<Network>,
        #[serde(skip_serializing_if = "Option::is_none")]
        process: Option<ProcessOperations>,
    }
    Filesystem {
        #[serde(skip_serializing_if = "Option::is_none")]
        metadata_only: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        executable_map_roots: Option<Vec<String>>,
    }
    Network { localhost_tcp_connect_ports: Vec<NonZeroU16> }
    Mach { lookup_global: Vec<String>, register_local: Vec<String> }
    Iokit { open_service_classes: Vec<String>, open_user_client_classes: Vec<String> }
    Desktop {
        preference_read_domains: Vec<String>, preference_write_domains: Vec<String>,
        darwin_notification_post: Vec<String>, apple_event_destinations: Vec<String>,
    }
}

impl Filesystem {
    fn is_empty(&self) -> bool {
        self.metadata_only.is_none() && self.executable_map_roots.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessOperations {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal_scope: Option<Scope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info_scope: Option<Scope>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Deny,
    SameSandbox,
}

#[cfg(test)]
mod tests {
    use crate::PolicyDocumentV1;

    const PROFILE: &str = include_str!("../../../../profiles/macos/tool-execution.toml");

    #[test]
    fn tool_profile_is_strict_and_backend_specific() {
        let profile = PolicyDocumentV1::parse(PROFILE).unwrap();
        assert_eq!(profile.filesystem.default, "deny");
        assert_eq!(profile.preparation_entry(), "/usr/bin/wc");
        assert_eq!(
            profile.syscalls.preset,
            crate::syscalls::Preset::AgentDefault
        );
        assert!(profile.syscalls.additional_deny.is_empty());
        assert!(profile.network.is_none());
        assert!(profile.operations.ipc.is_none());
        assert_eq!(profile.workspace.mode, "none");
        assert!(profile.secrets.grants.is_empty());
        assert!(!profile.audit.record_denied);
        assert_eq!(profile.updates.dynamic_change, "new_generation");
        assert!(!profile.resources.platform_limits);
        let normalized = serde_json::to_value(&profile).unwrap();
        for field in [
            "cpu_max",
            "memory_max",
            "swap_max",
            "pids_max",
            "open_files_max",
            "disk_max",
        ] {
            assert!(normalized["resources"].get(field).is_none());
            let explicit = PROFILE.replace("[resources]", &format!("[resources]\n{field} = 1"));
            let error = PolicyDocumentV1::parse(&explicit).unwrap_err().to_string();
            assert!(
                error.contains(&format!("resources.{field}"))
                    && error.contains("cannot be enforced"),
                "{error}"
            );
        }
        for field in [
            "metadata_only",
            "executable_map_roots",
            "device_read",
            "device_write",
        ] {
            let source = PROFILE.replace("[filesystem]", &format!("[filesystem]\n{field} = []"));
            assert!(PolicyDocumentV1::parse(&source)
                .unwrap_err()
                .to_string()
                .contains(field));
        }
        let without_native = PROFILE
            .split("[backend.macos.seatbelt.process]")
            .next()
            .unwrap();
        assert!(PolicyDocumentV1::parse(without_native)
            .unwrap_err()
            .to_string()
            .contains(super::CONTROL));
        assert_eq!(profile.isolation.process_view, "inherit");
        assert_eq!(profile.execution.allow_child_processes, Some(false));
        assert_eq!(profile.execution.exec_paths.unwrap(), ["/usr/bin/wc"]);
        let legacy = PROFILE.replace("[backend.macos.seatbelt.process]", "[process]");
        assert!(PolicyDocumentV1::parse(&legacy)
            .unwrap_err()
            .to_string()
            .contains("process"));
        for (before, after) in [
            (
                "allow_child_processes = false",
                "allow_child_proccesses = false",
            ),
            (
                "allow_child_processes = false",
                "allow_child_processes = \"false\"",
            ),
            (
                "backend = \"macos.seatbelt\"",
                "backend = \"linux.process\"",
            ),
        ] {
            assert!(PolicyDocumentV1::parse(&PROFILE.replace(before, after)).is_err());
        }
    }
}
