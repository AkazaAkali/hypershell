use super::super::LaunchError;
use super::super::LaunchSpec;
use crate::{
    capabilities::{assess, ProbeReport, Readiness},
    policy::{FsBackend, PolicySnapshot, TmpMode, UnixMode},
};
use serde::Serialize;
use std::{
    ffi::{c_char, c_int, CStr},
    fs, io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) const TARGET_ENV_PREFIX: &str = "HYPERSHELL_TARGET_ENV_";

#[link(name = "sandbox")]
unsafe extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(error: *mut c_char);
}

// Only in the fresh helper image, never in the Runtime or a post-fork hook.
pub(super) fn apply(profile: &CStr) -> io::Result<()> {
    let mut error = std::ptr::null_mut();
    let result = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) };
    let message =
        (!error.is_null()).then(|| unsafe { CStr::from_ptr(error).to_string_lossy().into_owned() });
    unsafe {
        sandbox_free_error(error);
    }
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::other(
            message.unwrap_or_else(|| "Seatbelt initialization failed".into()),
        ))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct KernelEnforcementReport {
    pub backend: &'static str,
    pub assessment: crate::capabilities::CapabilityAssessment,
    pub cleanup_scope: &'static str,
    pub resource_limits_enforced: bool,
}
#[derive(Debug)]
pub struct LaunchPlan {
    pub(super) snapshot: Arc<PolicySnapshot>,
    pub(super) spec: LaunchSpec,
    pub(super) executable: PathBuf,
    pub(super) profile: String,
    pub(super) scratch: PathBuf,
    lease: Option<super::scratch::Scratch>,
    pub(super) active: bool,
    report: Option<KernelEnforcementReport>,
}
impl LaunchPlan {
    pub fn prepare(
        snapshot: Arc<PolicySnapshot>,
        mut spec: LaunchSpec,
    ) -> Result<Self, LaunchError> {
        if snapshot.process().linux_requirements()
            || spec.terminal.is_some()
            || snapshot.process().interactive()
            || !snapshot.process().clean_env()
            || snapshot.process().cleanup_scope() != Some("process_group")
            || snapshot.limits().max_memory().is_some()
            || snapshot.limits().max_processes().is_some()
            || snapshot.net().mode() != crate::capabilities::NetMode::None
            || snapshot.unix().mode() != UnixMode::Deny
            || snapshot.fs().backend() != FsBackend::Scratch
            || snapshot.fs().tmp() != TmpMode::Private
        {
            return Err(LaunchError::Unsupported("macOS requires offline scratch/private-tmp, clean environment, process_group cleanup, no PTY or memory/pids limits"));
        }
        let executable = spec.resolve_command(&snapshot)?;
        let scratch = snapshot.job_scratch_root().to_owned();
        if snapshot
            .fs()
            .writable()
            .iter()
            .any(|p| !p.starts_with(&scratch))
        {
            return Err(LaunchError::Unsupported(
                "macOS scratch writes must stay in the job scratch root",
            ));
        }
        Ok(Self {
            snapshot,
            spec,
            executable,
            profile: String::new(),
            scratch,
            lease: None,
            active: false,
            report: None,
        })
    }
    pub fn compile_enforcement(mut self, probe: &ProbeReport) -> Result<Self, LaunchError> {
        let assessment = assess(probe, self.snapshot.requirements());
        if assessment.status == Readiness::FailClosed {
            return Err(LaunchError::InvalidPlan(format!("{assessment:?}")));
        }
        fs::DirBuilder::new().mode(0o700).create(&self.scratch)?;
        self.lease = Some(super::scratch::Scratch::pin(&self.scratch)?);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(self.scratch.join("tmp"))?;
        let executable = fs::canonicalize(std::env::current_exe()?)?;
        // process-info operations need an explicit denial: deny-default plus a
        // same-sandbox allow alone does not exclude host processes on macOS.
        let mut profile = String::from("(version 1)\n(deny default)\n(deny process-info*)\n(allow process-exec process-fork)\n(allow signal (target same-sandbox))\n(allow process-info* (target same-sandbox))\n");
        // In particular, do not grant kern.procargs[2]: those sysctls can
        // expose another same-UID process's arguments and environment.
        for name in [
            "hw.activecpu",
            "hw.availcpu",
            "hw.ncpu",
            "hw.logicalcpu",
            "hw.logicalcpu_max",
            "hw.physicalcpu",
            "hw.physicalcpu_max",
            "hw.memsize",
            "hw.pagesize",
            "hw.pagesize_compat",
            "hw.cachelinesize",
            "hw.cputype",
            "hw.cpusubtype",
            "hw.cpufamily",
            "hw.machine",
            "hw.model",
            "hw.optional.arm64",
            "kern.ostype",
            "kern.osrelease",
            "kern.osversion",
            // Darwin uname(3) also reads the hostname and kernel version.
            // Python ctypes calls os.uname() while importing on macOS.
            "kern.hostname",
            "kern.version",
            "kern.osproductversion",
            "kern.argmax",
        ] {
            profile += &format!("(allow sysctl-read (sysctl-name {name:?}))\n");
        }
        profile += "(allow file-read* (literal \"/\") (literal \"/dev/fd\"))\n";
        for service in ["com.apple.cfprefsd.daemon", "com.apple.system.logger"] {
            profile += &format!("(allow mach-lookup (global-name {service:?}))\n");
        }
        for p in self
            .snapshot
            .fs()
            .readonly()
            .iter()
            .chain(self.snapshot.fs().writable())
        {
            rule(&mut profile, "file-read*", p, true)?;
        }
        rule(&mut profile, "file-read*", &executable, false)?;
        for p in self.snapshot.fs().writable() {
            rule(&mut profile, "file-write*", p, true)?;
        }
        for p in ["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"] {
            let path = Path::new(p);
            if !self
                .snapshot
                .fs()
                .deny()
                .iter()
                .any(|deny| path.starts_with(deny))
            {
                rule(&mut profile, "file-read* file-write*", path, false)?;
            }
        }
        profile += "(allow file-read-metadata (literal \"/\") (literal \"/private\") (literal \"/tmp\") (literal \"/var\") (literal \"/etc\") (literal \"/private/var\") (literal \"/private/tmp\"))\n";
        if Path::new(&self.spec.argv[0]).is_absolute() {
            let command = Path::new(&self.spec.argv[0]);
            if command
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                let parent = fs::canonicalize(command.parent().unwrap())?;
                let node = parent.join(command.file_name().unwrap());
                let name = node
                    .to_str()
                    .ok_or_else(|| LaunchError::InvalidPlan("non-UTF8 command path".into()))?;
                profile += &format!(
                    "(allow file-read-metadata (literal {}))\n",
                    serde_json::to_string(name).unwrap()
                );
            }
        }
        // Seatbelt's explicit denials also cover implicit device, helper and
        // ancestor-metadata grants. Never let backend plumbing override deny.
        for path in self.snapshot.fs().deny() {
            let text = path
                .to_str()
                .ok_or_else(|| LaunchError::InvalidPlan("non-UTF8 Seatbelt deny".into()))?;
            profile += &format!(
                "(deny file-read* file-write* (subpath {}))\n",
                serde_json::to_string(text).unwrap()
            );
        }
        let mut seen = std::collections::HashSet::new();
        self.profile = profile
            .lines()
            .filter(|line| seen.insert(*line))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        self.report = Some(KernelEnforcementReport {
            backend: crate::enforcement::BACKEND,
            assessment,
            cleanup_scope: crate::enforcement::CLEANUP_SCOPE,
            resource_limits_enforced: false,
        });
        Ok(self)
    }
    pub fn generation(&self) -> u64 {
        self.snapshot.generation()
    }
    pub fn profile_hash(&self) -> &str {
        self.snapshot.profile_hash()
    }
    pub fn enforcement_report(&self) -> Option<&KernelEnforcementReport> {
        self.report.as_ref()
    }
    pub fn discard_prepared(mut self) -> Result<(), LaunchError> {
        self.cleanup()
    }
    pub(super) fn cleanup(&mut self) -> Result<(), LaunchError> {
        if let Some(lease) = &self.lease {
            lease.cleanup()?;
            self.lease = None;
        }
        Ok(())
    }
}
impl Drop for LaunchPlan {
    fn drop(&mut self) {
        if !self.active {
            let _ = self.cleanup();
        }
    }
}
fn rule(profile: &mut String, access: &str, path: &Path, subtree: bool) -> Result<(), LaunchError> {
    let canonical = fs::canonicalize(path)?;
    let text = canonical
        .to_str()
        .ok_or_else(|| LaunchError::InvalidPlan("non-UTF8 Seatbelt path".into()))?;
    let escaped =
        serde_json::to_string(text).map_err(|e| LaunchError::InvalidPlan(e.to_string()))?;
    profile.push_str(&format!(
        "(allow {access} ({} {escaped}))\n",
        if subtree && canonical.is_dir() {
            "subpath"
        } else {
            "literal"
        }
    ));
    for node in canonical.ancestors().skip(1).chain(path.ancestors()) {
        let name = node
            .to_str()
            .ok_or_else(|| LaunchError::InvalidPlan("non-UTF8 Seatbelt ancestor".into()))?;
        if name.is_empty() {
            continue;
        }
        profile.push_str(&format!(
            "(allow file-read-metadata (literal {}))\n",
            serde_json::to_string(name).unwrap()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{CompileContext, PolicyCompiler};
    fn generated(denies: &str) -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "hypershell-mac-policy-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
        fs::create_dir(&root).unwrap();
        let context = CompileContext {
            workspace: root.clone(),
            home: root.clone(),
            job_scratch: root.join("scratch"),
            uid: unsafe { libc::geteuid() },
        };
        let source = format!("schema=1\n[fs]\nbackend='scratch'\ntmp='private'\nreadonly=['/System','/usr','/bin']\nwritable=['{{job_scratch}}']\ndeny={denies}\n[process]\ncleanup_scope='process_group'\n");
        let snapshot = PolicyCompiler::new(None)
            .compile_source("test", &source, &context, None)
            .unwrap();
        // Only exercise generation and ownership here. A synthetic observation
        // is not evidence of kernel confinement; native tests install Seatbelt.
        let probe = ProbeReport {
            abi: None,
            namespace_ok: false,
            landlock_ok: false,
            nnp_ok: false,
            seccomp_ok: false,
            listener_ok: false,
            listener_errno: None,
            cgroup_writable: false,
            cgroup_delegated_path: None,
            wsl2: false,
            ptrace_scope: None,
            issues: vec![],
        };
        let plan = LaunchPlan::prepare(Arc::new(snapshot), LaunchSpec::new(["/usr/bin/true"]))
            .unwrap()
            .compile_enforcement(&probe)
            .unwrap();
        let profile = plan.profile.clone();
        plan.discard_prepared().unwrap();
        fs::remove_dir(&root).unwrap();
        profile
    }
    fn compile_profile(profile: &str) {
        #[link(name = "sandbox")]
        unsafe extern "C" {
            fn sandbox_compile_string(
                source: *const c_char,
                params: *mut std::ffi::c_void,
                error: *mut *mut c_char,
            ) -> *mut super::super::compiled::Profile;
            fn sandbox_free_profile(profile: *mut super::super::compiled::Profile);
        }
        let source = std::ffi::CString::new(profile).unwrap();
        let mut error = std::ptr::null_mut();
        let compiled =
            unsafe { sandbox_compile_string(source.as_ptr(), std::ptr::null_mut(), &mut error) };
        let message = if error.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned()
        };
        unsafe {
            sandbox_free_error(error);
        }
        assert!(!compiled.is_null(), "generated Seatbelt profile: {message}");
        unsafe {
            sandbox_free_profile(compiled);
        }
    }
    #[test]
    fn sysctl_reads_require_exact_allowlisted_names() {
        let profile = generated("[]");
        assert!(!profile.contains("(allow sysctl-read)"));
        assert!(!profile.contains("sysctl-name-prefix"));
        assert!(!profile.contains("kern.proc"));
        assert!(profile.contains("(deny process-info*)"));
        assert!(profile.contains("(allow process-info* (target same-sandbox))"));
        assert!(profile.contains("(sysctl-name \"hw.ncpu\")"));
        assert!(profile.contains("(sysctl-name \"kern.osversion\")"));
        assert!(profile.contains("(sysctl-name \"kern.hostname\")"));
        assert!(profile.contains("(sysctl-name \"kern.version\")"));
        compile_profile(&profile);
    }
    #[test]
    fn explicit_denials_override_implicit_device_and_metadata_grants() {
        for denies in ["['/dev/null']", "['/dev']"] {
            let profile = generated(denies);
            assert!(!profile.contains("(allow file-read* file-write* (literal \"/dev/null\"))"));
            assert!(profile.contains("(deny file-read* file-write* (subpath \"/dev"));
            compile_profile(&profile);
        }
    }
}
