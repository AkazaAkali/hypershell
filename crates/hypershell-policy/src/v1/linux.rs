//! Optional Linux mechanisms. Policy intent is independent of kernel release.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxSyscallPolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_from_default: Vec<String>,
}

impl LinuxSyscallPolicy {
    /// Reviewed exceptions; namespace and process-boundary rules stay mandatory.
    pub fn validate(&mut self) -> Result<(), &'static str> {
        for name in &self.allow_from_default {
            if !matches!(
                name.as_str(),
                "setuid"
                    | "setreuid"
                    | "setresuid"
                    | "setfsuid"
                    | "setgid"
                    | "setregid"
                    | "setresgid"
                    | "setfsgid"
                    | "setgroups"
                    | "kcmp"
                    | "process_madvise"
                    | "process_mrelease"
                    | "quotactl_fd"
                    | "open_tree_attr"
                    | "setsid"
                    | "setpgid"
            ) {
                return Err("unsupported default syscall exception");
            }
        }
        self.allow_from_default.sort();
        self.allow_from_default.dedup();
        Ok(())
    }

    pub fn validate_additional_deny<'a>(
        &self,
        names: impl IntoIterator<Item = &'a String>,
    ) -> Result<(), &'static str> {
        if names
            .into_iter()
            .any(|name| self.allow_from_default.contains(name))
        {
            return Err("default syscall exception conflicts with additional_deny");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResourceMode {
    #[default]
    Required,
    External,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocketFamily {
    Unix,
    Inet,
    Inet6,
    Netlink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxSocketPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_families: Option<Vec<SocketFamily>>,
    #[serde(default)]
    pub deny_inet_raw: bool,
    #[serde(default)]
    pub deny_legacy_inet_packet: bool,
}
