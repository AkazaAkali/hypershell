//! Reviewed syscall definitions shared by the v1 Schema, compiler, and Linux backend.

use std::collections::BTreeSet;

use hypershell_policy::v1::LinuxSyscallPolicy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

mod catalog;

pub const RULES_REVISION: &str = "linux-6.18-hypershell-2";

pub(crate) use hypershell_policy::syscalls::{Action, Preset};

/// These unconditional rules protect sandbox boundaries for both presets.
pub(crate) const FIXED_DENY: &[&str] = &[
    "acct",
    "add_key",
    "bpf",
    "chroot",
    "delete_module",
    "finit_module",
    "fsconfig",
    "fsmount",
    "fsopen",
    "fspick",
    "init_module",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    "kexec_file_load",
    "kexec_load",
    "keyctl",
    "lookup_dcookie",
    "mount",
    "mount_setattr",
    "move_mount",
    "name_to_handle_at",
    "nfsservctl",
    "open_by_handle_at",
    "open_tree",
    "open_tree_attr",
    "perf_event_open",
    "personality",
    "pidfd_getfd",
    "pidfd_send_signal",
    "pivot_root",
    "process_madvise",
    "process_mrelease",
    "process_vm_readv",
    "process_vm_writev",
    "ptrace",
    "quotactl",
    "quotactl_fd",
    "reboot",
    "request_key",
    "setdomainname",
    "setfsgid",
    "setfsuid",
    "setgid",
    "setgroups",
    "sethostname",
    "setns",
    "setregid",
    "setresgid",
    "setresuid",
    "setreuid",
    "setsid",
    "setuid",
    "swapoff",
    "swapon",
    "tkill",
    "umount2",
    "unshare",
    "userfaultfd",
];

pub(crate) const X86_FIXED_DENY: &[&str] = &["ioperm", "iopl"];

// Both presets omit cross-process kernel-object comparisons. Code execution
// additionally omits APIs for anonymous file descriptors backed by memory.
const AGENT_DENY: &[&str] = &["kcmp"];
const CODE_EXTRA_DENY: &[&str] = &["memfd_create", "memfd_secret"];

const CONDITIONAL_RULES: &[(&str, &[&str])] = &[
    ("noninteractive", &["setpgid"]),
    ("device_node_type", &["mknod", "mknodat"]),
    (
        "landlock_abi_lt_3",
        &["truncate", "ftruncate", "open", "openat"],
    ),
    ("clone_namespace_flags", &["clone"]),
    (
        "signal_target",
        &["kill", "rt_sigqueueinfo", "tgkill", "rt_tgsigqueueinfo"],
    ),
    (
        "sched_self_only",
        &[
            "prlimit64",
            "sched_setparam",
            "sched_setscheduler",
            "sched_setaffinity",
            "sched_setattr",
            "setpriority",
            "ioprio_set",
        ],
    ),
    ("async_signal_owner", &["fcntl", "ioctl"]),
    ("socket_family_type", &["socket", "socketpair"]),
];

#[derive(Clone, Copy)]
enum CompatibilityCondition {
    Always,
    TruncationCompensation,
}

impl CompatibilityCondition {
    fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::TruncationCompensation => "truncation_compensation",
        }
    }

    fn active(self, needs_truncate_compensation: bool) -> bool {
        match self {
            Self::Always => true,
            Self::TruncationCompensation => needs_truncate_compensation,
        }
    }
}

const COMPATIBILITY: &[(&str, CompatibilityCondition)] = &[
    ("clone3", CompatibilityCondition::Always),
    ("openat2", CompatibilityCondition::TruncationCompensation),
];

#[derive(Debug, Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SyscallPlan {
    preset: Preset,
    action: Action,
    additional_deny: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    job_additional_deny: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linux_policy: Option<LinuxSyscallPolicy>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum Abi {
    X86_64,
    Aarch64,
}

impl Abi {
    pub(crate) fn native() -> Option<Self> {
        if !cfg!(all(
            target_os = "linux",
            target_endian = "little",
            target_pointer_width = "64"
        )) {
            return None;
        }
        if cfg!(target_arch = "x86_64") {
            Some(Self::X86_64)
        } else if cfg!(target_arch = "aarch64") {
            Some(Self::Aarch64)
        } else {
            None
        }
    }

    pub(crate) fn catalog(self) -> &'static [(u32, &'static str)] {
        match self {
            Self::X86_64 => catalog::X86_64,
            Self::Aarch64 => catalog::AARCH64,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    pub(crate) fn number(self, name: &str) -> Option<u32> {
        self.catalog()
            .iter()
            .find_map(|(number, known)| (*known == name).then_some(*number))
    }

    fn fixed_deny(self) -> impl Iterator<Item = &'static str> {
        let specific = match self {
            Self::X86_64 => X86_FIXED_DENY,
            Self::Aarch64 => &[],
        };
        FIXED_DENY.iter().chain(specific).copied()
    }
}

/// Stable rule names shared with the preparation report. Only the original
/// filter decides whether any of these syscalls is actually denied.
pub(crate) fn audited_rules() -> impl Iterator<Item = (u32, &'static str, &'static str)> {
    let abi = Abi::native();
    CONDITIONAL_RULES
        .iter()
        .filter(|(rule, _)| {
            matches!(
                *rule,
                "noninteractive" | "signal_target" | "sched_self_only" | "socket_family_type"
            )
        })
        .flat_map(|&(rule, names)| names.iter().map(move |&name| (name, rule)))
        .chain([
            ("setsid", "session_control"),
            ("tkill", "fixed_deny"),
            ("pidfd_send_signal", "fixed_deny"),
        ])
        .filter_map(move |(name, rule)| Some((abi?.number(name)?, name, rule)))
}

pub fn is_known_syscall(name: &str) -> bool {
    [Abi::X86_64, Abi::Aarch64]
        .iter()
        .any(|abi| abi.number(name).is_some())
}

pub(crate) fn for_task(
    snapshot: &hypershell_core::policy::PolicySnapshot,
) -> Result<SyscallPlan, crate::enforcement::LaunchError> {
    let document = snapshot.declaration();
    if !document.syscalls.notify.is_empty() {
        return Err(crate::enforcement::LaunchError::Unsupported(
            "syscalls.notify is deferred",
        ));
    }
    let mut plan = SyscallPlan::new(
        document.syscalls.preset,
        document.syscalls.action,
        document.syscalls.additional_deny.iter().cloned().collect(),
    );
    if document.syscalls.linux != LinuxSyscallPolicy::default() {
        plan.set_linux_policy(&document.syscalls.linux)
            .map_err(crate::enforcement::LaunchError::Unsupported)?;
    }
    plan.apply_job_additional_deny(
        &snapshot
            .job_restrictions()
            .additional_deny
            .iter()
            .cloned()
            .collect(),
    );
    plan.validate_for_linux()
        .map_err(crate::enforcement::LaunchError::Unsupported)?;
    Ok(plan)
}

impl SyscallPlan {
    pub fn new(preset: Preset, action: Action, additional_deny: BTreeSet<String>) -> Self {
        Self {
            preset,
            action,
            additional_deny,
            job_additional_deny: BTreeSet::new(),
            linux_policy: None,
        }
    }

    pub fn set_linux_policy(&mut self, policy: &LinuxSyscallPolicy) -> Result<(), &'static str> {
        let mut policy = policy.clone();
        policy.validate()?;
        policy.validate_additional_deny(&self.additional_deny)?;
        self.linux_policy = Some(policy);
        Ok(())
    }

    fn lifted(&self, name: &str) -> bool {
        self.linux_policy
            .as_ref()
            .is_some_and(|p| p.allow_from_default.iter().any(|n| n == name))
    }

    pub(crate) fn session_allowed(&self, name: &str, interactive: bool) -> bool {
        (self.lifted(name) || (interactive && name == "setpgid"))
            && !self.additional_deny.contains(name)
            && !self.job_additional_deny.contains(name)
    }

    pub fn apply_job_additional_deny(&mut self, names: &BTreeSet<String>) {
        self.job_additional_deny.extend(names.iter().cloned());
    }

    pub fn validate_for_linux(&self) -> Result<(), &'static str> {
        if let Some(options) = &self.linux_policy {
            options.clone().validate()?;
            options.validate_additional_deny(&self.additional_deny)?;
        }
        if matches!(self.preset, Preset::Strict | Preset::Custom) {
            return Err("syscalls.preset strict/custom is unsupported for execution");
        }
        if Abi::native().is_none() {
            return Err("seccomp execution requires native little-endian LP64 x86_64 or AArch64");
        }
        if self.additional_names().any(|name| !is_known_syscall(name)) {
            return Err("unknown name in syscalls.additional_deny");
        }
        Ok(())
    }

    pub(crate) fn action(&self) -> Action {
        self.action
    }

    fn preset_deny(&self) -> impl Iterator<Item = &'static str> {
        let (base, extra) = match self.preset {
            Preset::AgentDefault => (AGENT_DENY, &[][..]),
            Preset::CodeExecution => (AGENT_DENY, CODE_EXTRA_DENY),
            Preset::Strict | Preset::Custom => (&[][..], &[][..]),
        };
        base.iter().chain(extra).copied()
    }

    fn additional_names(&self) -> impl Iterator<Item = &str> {
        self.additional_deny
            .union(&self.job_additional_deny)
            .map(String::as_str)
    }

    /// Resolve all unconditional ordinary denials once before filter lowering.
    pub(crate) fn denied_numbers(&self, abi: Abi) -> BTreeSet<u32> {
        abi.fixed_deny()
            .chain(self.preset_deny())
            .filter(|name| !self.lifted(name))
            .map(|name| {
                abi.number(name)
                    .expect("fixed syscall rules must bind on their ABI")
            })
            .chain(self.additional_names().filter_map(|name| abi.number(name)))
            .collect()
    }

    pub(crate) fn compatibility_numbers(
        abi: Abi,
        needs_truncate_compensation: bool,
        ordinary_deny: &BTreeSet<u32>,
    ) -> impl Iterator<Item = u32> + '_ {
        COMPATIBILITY
            .iter()
            .filter(move |(_, condition)| condition.active(needs_truncate_compensation))
            .map(move |(name, _)| {
                abi.number(name)
                    .expect("compatibility syscall must bind on its ABI")
            })
            .filter(|number| !ordinary_deny.contains(number))
    }

    fn definition_digest(&self, abi: Abi) -> String {
        let mut hash = blake3::Hasher::new();
        hash.update(RULES_REVISION.as_bytes());
        hash.update(abi.as_str().as_bytes());
        for (number, name) in abi.catalog() {
            hash.update(&number.to_le_bytes());
            hash.update(name.as_bytes());
            hash.update(b"\0");
        }
        for name in abi
            .fixed_deny()
            .chain(self.preset_deny())
            .filter(|name| !self.lifted(name))
        {
            hash.update(name.as_bytes());
            hash.update(b"\0");
        }
        for (condition, names) in CONDITIONAL_RULES {
            hash.update(condition.as_bytes());
            hash.update(b"\0");
            for name in *names {
                hash.update(name.as_bytes());
                hash.update(b"\0");
            }
        }
        for (name, condition) in COMPATIBILITY {
            hash.update(name.as_bytes());
            hash.update(b"\0");
            hash.update(condition.as_str().as_bytes());
            hash.update(b"\0");
        }
        hash.finalize().to_hex().to_string()
    }

    pub(crate) fn effective_digest(&self, interactive: bool) -> String {
        let mut hash = blake3::Hasher::new();
        match Abi::native() {
            Some(abi) => {
                hash.update(self.definition_digest(abi).as_bytes());
                for number in self.denied_numbers(abi) {
                    hash.update(&number.to_le_bytes());
                }
            }
            None => {
                hash.update(RULES_REVISION.as_bytes());
                hash.update(b"unsupported-abi");
            }
        }
        if interactive {
            hash.update(b"interactive");
        }
        if self.session_allowed("setpgid", interactive) {
            hash.update(b"allow:setpgid");
        }
        hash.update(action_name(self.action).as_bytes());
        hash.finalize().to_hex().to_string()
    }

    /// Explain rule definitions and requested sources without implying installation.
    pub(crate) fn report_for_stdio(&self, interactive: bool) -> Value {
        let Some(abi) = Abi::native() else {
            return json!({
                "status": "unsupported_abi",
                "target_arch": std::env::consts::ARCH,
                "preset": self.preset,
                "rule_revision": RULES_REVISION,
            });
        };
        let additional = self.additional_names().map(|name| {
            let number = abi.number(name);
            let compatibility = COMPATIBILITY.iter().find(|(stub, _)| *stub == name);
            json!({
                "name": name,
                "number": number,
                "status": if number.is_some() { "planned" } else { "not_present_on_abi" },
                "policy": self.additional_deny.contains(name),
                "job": self.job_additional_deny.contains(name),
                "ordinary_action": number.map(|_| action_name(self.action)),
                "compatibility_override_condition": compatibility.map(|(_, condition)| condition.as_str()),
            })
        }).collect::<Vec<_>>();
        let ordinary = |name, source| {
            json!({"name": name, "number": abi.number(name), "source": source,
                "action": action_name(self.action)})
        };
        let mut rules = abi
            .fixed_deny()
            .filter(|name| !self.lifted(name))
            .map(|name| ordinary(name, "backend"))
            .chain(
                self.preset_deny()
                    .filter(|name| !self.lifted(name))
                    .map(|name| ordinary(name, "preset")),
            )
            .collect::<Vec<_>>();
        for name in ["setsid", "setpgid"] {
            if self.session_allowed(name, interactive) {
                rules.push(json!({"name": name, "number": abi.number(name),
                    "source": "backend", "action": "ALLOWED",
                    "condition": if self.lifted(name) { "allow_from_default" } else { "interactive" }}));
            }
        }
        for (condition, names) in CONDITIONAL_RULES {
            if *condition == "noninteractive" && (interactive || self.lifted("setpgid")) {
                continue;
            }
            rules.extend(names.iter().filter_map(|name| {
                abi.number(name).map(|number| {
                    json!({"name": name, "number": number, "source": "backend",
                    "action": action_name(self.action), "condition": condition})
                })
            }));
        }
        for (name, condition) in COMPATIBILITY {
            rules.push(
                json!({"name": name, "number": abi.number(name), "source": "compatibility",
                "action": "ENOSYS", "condition": condition.as_str(),
                "overridden_by_additional_deny": self.additional_deny.contains(*name)
                    || self.job_additional_deny.contains(*name)}),
            );
        }
        json!({
            "status": if self.validate_for_linux().is_ok() { "defined" } else { "unsupported_preset_or_rule" },
            "runtime_version": env!("CARGO_PKG_VERSION"),
            "target_abi": abi.as_str(),
            "preset": self.preset,
            "action": self.action,
            "rule_revision": RULES_REVISION,
            "definition_digest": self.definition_digest(abi),
            "effective_rules_digest": self.effective_digest(interactive),
            "abi_guard_action": "kill_process",
            "unknown_number_action": "ENOSYS",
            "allow_from_default": self.linux_policy.as_ref().map(|p| &p.allow_from_default).into_iter().flatten().collect::<Vec<_>>(),
            "known_number_default": "allow_after_all_checks",
            "additional_deny": additional,
            "unconditional_deny_numbers": self.denied_numbers(abi),
            "rules": rules,
        })
    }
}

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Errno => "EPERM",
        Action::KillProcess => "kill_process",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declaration_names_match_both_native_catalogs() {
        let names: BTreeSet<_> = Abi::X86_64
            .catalog()
            .iter()
            .chain(Abi::Aarch64.catalog())
            .map(|&(_, name)| name)
            .collect();
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            hypershell_policy::syscalls::KNOWN_SYSCALLS,
        );
    }

    #[test]
    fn frozen_catalogs_are_exact_and_all_required_rules_bind() {
        for abi in [Abi::X86_64, Abi::Aarch64] {
            let rows = abi.catalog();
            assert!(rows.windows(2).all(|rows| rows[0].0 < rows[1].0));
            assert_eq!(
                rows.iter()
                    .map(|(_, name)| name)
                    .collect::<BTreeSet<_>>()
                    .len(),
                rows.len()
            );
            for (preset, count) in [(Preset::AgentDefault, 0), (Preset::CodeExecution, 2)] {
                let plan = SyscallPlan::new(preset, Action::Errno, BTreeSet::new());
                assert_eq!(
                    plan.denied_numbers(abi).len(),
                    abi.fixed_deny().count() + AGENT_DENY.len() + count
                );
            }
            assert!(COMPATIBILITY
                .iter()
                .all(|(name, _)| abi.number(name).is_some()));
        }
        assert_eq!(Abi::X86_64.number("open"), Some(2));
        assert_eq!(Abi::Aarch64.number("open"), None);
        assert_eq!(Abi::X86_64.number("openat"), Some(257));
        assert_eq!(Abi::Aarch64.number("openat"), Some(56));
        for name in [
            "SYS_openat",
            "__NR_openat",
            "OpEnAt",
            " openat",
            "ALL",
            "257",
        ] {
            assert!(!is_known_syscall(name), "{name}");
        }
    }

    #[test]
    fn job_rule_overlap_keeps_both_sources_and_one_digest_entry() {
        if Abi::native().is_none() {
            return;
        }
        let baseline = SyscallPlan::new(
            Preset::AgentDefault,
            Action::Errno,
            ["clone3".to_owned()].into(),
        );
        let mut job = baseline.clone();
        job.apply_job_additional_deny(&["clone3".to_owned()].into());
        assert_eq!(
            baseline.effective_digest(false),
            job.effective_digest(false)
        );
        let report = job.report_for_stdio(false);
        assert_eq!(report["additional_deny"][0]["policy"], true);
        assert_eq!(report["additional_deny"][0]["job"], true);
        assert_eq!(
            report["additional_deny"][0]["compatibility_override_condition"],
            "always"
        );
        job.apply_job_additional_deny(&["getpid".to_owned()].into());
        assert_ne!(
            baseline.effective_digest(false),
            job.effective_digest(false)
        );
        assert_eq!(
            baseline.report_for_stdio(false)["additional_deny"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}
