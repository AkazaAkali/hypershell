#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Real spare-process and one-shot clone tests. The delegated test run
//! requires cgroup positives; the ordinary run exercises missing delegation.

use hypershell_core::{
    capabilities::{self, ProbeReport, Readiness},
    enforcement::{CgroupEvents, ClonePolicy},
    execution::zygote::{ConfinedProbe, Template},
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};

const REQUIRE: &str = "HYPERSHELL_REQUIRE_CGROUP_TESTS";
const MEMORY_LIMIT: u64 = 64 * 1024 * 1024;
const PIDS_LIMIT: u64 = 4;

fn observed_kernel() -> &'static ProbeReport {
    static PROBE: OnceLock<ProbeReport> = OnceLock::new();
    let report =
        PROBE.get_or_init(|| capabilities::probe().expect("probe clone-confinement kernel"));
    assert!(
        std::env::var_os("HYPERSHELL_REQUIRE_ZYGOTE_CONFINEMENT").is_none()
            || (report.namespace_ok && report.nnp_ok && report.seccomp_ok),
        "required zygote confinement is unavailable: {report:?}"
    );
    report
}

fn delegated_kernel() -> Option<&'static ProbeReport> {
    let report = observed_kernel();
    if report.namespace_ok && report.nnp_ok && report.seccomp_ok && report.cgroup_writable {
        return Some(report);
    }
    let reason = format!(
        "clone confinement needs namespaces/NNP/seccomp and actual user delegation; report={report:?}"
    );
    assert!(
        std::env::var_os(REQUIRE).is_none()
            && std::env::var_os("HYPERSHELL_REQUIRE_ZYGOTE_CONFINEMENT").is_none(),
        "required zygote confinement: {reason}"
    );
    eprintln!("SKIP reason={reason}");
    None
}

struct Fixture {
    root: PathBuf,
    context: CompileContext,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-zygote-pool-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for directory in ["workspace", "scratch", "home"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        Self {
            context: CompileContext {
                workspace: root.join("workspace"),
                job_scratch: root.join("scratch"),
                home: root.join("home"),
                // SAFETY: geteuid has no preconditions or process side effects.
                uid: unsafe { libc::geteuid() },
            },
            root,
        }
    }

    fn snapshot(&self, allow_no_cgroup: bool) -> Arc<PolicySnapshot> {
        let source = format!(
            r#"schema = 1
name = "clone-confinement-test"
abi_required = 1
supervisor_required = false
[fs]
backend = "plain"
tmp = "host"
readonly = ["{{workspace}}"]
writable = ["{{job_scratch}}"]
[net]
mode = "none"
[unix]
mode = "deny"
[process]
clean_env = true
no_new_privs = true
interactive = false
[limits]
max_memory = {MEMORY_LIMIT}
max_processes = {PIDS_LIMIT}
[degrade]
allow = [{}]
"#,
            if allow_no_cgroup { "\"no_cgroup\"" } else { "" },
        );
        Arc::new(
            PolicyCompiler::new(None)
                .compile_source("clone-confinement-test", &source, &self.context, None)
                .unwrap(),
        )
    }

    fn prepare(&self, report: &ProbeReport, template: &Template) -> ClonePolicy {
        ClonePolicy::prepare(self.snapshot(false), report, template.pid()).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn ids(pids: &[u32]) -> BTreeSet<u32> {
    let result: BTreeSet<_> = pids.iter().copied().collect();
    assert_eq!(
        result.len(),
        pids.len(),
        "spare list contains duplicate PIDs"
    );
    result
}

fn process_state(pid: u32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

fn assert_reaped(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while process_state(pid).is_some() {
        assert!(Instant::now() < deadline, "process {pid} was not reaped");
        thread::sleep(Duration::from_millis(10));
    }
}

fn status_value(pid: u32, key: &str) -> String {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(key).map(str::trim))
        .unwrap()
        .to_owned()
}

fn assert_waiting_spare(pid: u32, template_pid: u32) {
    assert_ne!(pid, template_pid);
    assert_ne!(pid, std::process::id());
    assert!(process_state(pid).is_some_and(|state| state != 'Z'));
    assert_eq!(status_value(pid, "PPid:"), template_pid.to_string());
    assert_eq!(status_value(pid, "Threads:"), "1");
    assert_eq!(
        status_value(pid, "NoNewPrivs:"),
        status_value(template_pid, "NoNewPrivs:"),
        "an idle spare has not yet installed a per-job policy"
    );
    assert_eq!(
        fs::read_link(format!("/proc/{pid}/cwd")).unwrap(),
        Path::new("/")
    );
    assert_eq!(
        fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap(),
        fs::read_to_string(format!("/proc/{template_pid}/cgroup")).unwrap(),
        "idle spares must not share a previous job's cgroup"
    );
    let fds: Vec<_> = fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .map(|entry| fs::read_link(entry.unwrap().path()).unwrap())
        .collect();
    assert_eq!(
        fds.len(),
        1,
        "an idle spare retains only its control socket"
    );
    assert!(fds[0].to_string_lossy().starts_with("socket:["));
}

fn assert_prepared_limits(policy: &ClonePolicy) -> PathBuf {
    let leaf = policy.cgroup_path().to_owned();
    for (name, expected) in [
        ("memory.max", MEMORY_LIMIT.to_string()),
        ("memory.swap.max", "0".into()),
        ("memory.oom.group", "1".into()),
        ("pids.max", PIDS_LIMIT.to_string()),
    ] {
        assert_eq!(
            fs::read_to_string(leaf.join(name)).unwrap().trim(),
            expected
        );
    }
    assert!(fs::read_to_string(leaf.join("cgroup.procs"))
        .unwrap()
        .trim()
        .is_empty());
    assert_eq!(policy.report().assessment.status, Readiness::Ready);
    assert!(policy.report().resource_limits_enforced);
    assert!(policy.report().seccomp_instructions > 0);
    leaf
}

fn assert_confined(probe: &ConfinedProbe, expected_leaf: &Path, kernel: &ProbeReport) {
    assert!(probe.no_new_privs);
    assert!(probe.namespace);
    assert_eq!(probe.landlock, probe.enforcement_report.landlock_enabled);
    assert!(probe.seccomp);
    assert!(
        probe.filesystem_denied,
        "namespace sandbox must hide /etc/shadow"
    );
    assert!(probe.seccomp_denied, "seccomp must deny setsid");
    assert!(
        probe.template_protected,
        "the clone must not signal its template"
    );
    assert_eq!(probe.exit_code, 0);
    assert!(probe.reaped);
    assert_eq!(probe.cgroup_path, expected_leaf);
    assert_eq!(probe.cgroup_stats, CgroupEvents::default());
    assert!(probe.enforcement_report.resource_limits_enforced);
    assert_eq!(probe.enforcement_report.assessment.status, Readiness::Ready);
    assert_eq!(
        probe.enforcement_report.enforced_abi,
        probe
            .enforcement_report
            .observed_abi
            .min(kernel.abi.unwrap_or(0))
            .min(3)
    );
    assert_reaped(probe.pid);
    assert!(
        !expected_leaf.exists(),
        "one-shot cgroup must be removed after reaping"
    );
}

#[test]
fn idle_spares_are_clean_single_threaded_children_with_only_control_sockets() {
    let mut template = Template::spawn().unwrap();
    let template_pid = template.pid();
    let spares = template.ensure_spares(3).unwrap();
    assert_eq!(spares.len(), 3);
    assert_eq!(ids(&template.spare_pids().unwrap()), ids(&spares));
    for pid in &spares {
        assert_waiting_spare(*pid, template_pid);
    }
    assert_eq!(status_value(template_pid, "Threads:"), "1");
    template.shutdown().unwrap();
    for pid in spares.into_iter().chain([template_pid]) {
        assert_reaped(pid);
    }
}

#[test]
fn pool_targets_can_shrink_to_zero_and_out_of_range_requests_leave_it_intact() {
    let mut template = Template::spawn().unwrap();
    let original = ids(&template.ensure_spares(3).unwrap());
    let error = template.ensure_spares(33).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(ids(&template.spare_pids().unwrap()), original);
    let kept = ids(&template.ensure_spares(1).unwrap());
    assert_eq!(kept.len(), 1);
    assert!(kept.is_subset(&original));
    for pid in original.difference(&kept) {
        assert_reaped(*pid);
    }
    assert!(template.ensure_spares(0).unwrap().is_empty());
    assert!(template.spare_pids().unwrap().is_empty());
    for pid in kept {
        assert_reaped(pid);
    }
    template.shutdown().unwrap();
}

#[test]
fn drop_reaps_the_template_and_all_idle_spares() {
    let mut template = Template::spawn().unwrap();
    let template_pid = template.pid();
    let spares = template.ensure_spares(2).unwrap();
    drop(template);
    for pid in spares.into_iter().chain([template_pid]) {
        assert_reaped(pid);
    }
}

#[test]
fn each_confined_clone_is_consumed_reaped_and_replaced_with_a_clean_spare() {
    let Some(kernel) = delegated_kernel() else {
        return;
    };
    let fixture = Fixture::new();
    let mut template = Template::spawn().unwrap();
    let template_pid = template.pid();
    let runtime_membership = fs::read_to_string("/proc/self/cgroup").unwrap();
    let template_membership = fs::read_to_string(format!("/proc/{template_pid}/cgroup")).unwrap();
    let mut waiting = ids(&template.ensure_spares(2).unwrap());
    let mut consumed = BTreeSet::new();
    let mut leaves = BTreeSet::new();
    for _ in 0..3 {
        let policy = fixture.prepare(kernel, &template);
        let leaf = assert_prepared_limits(&policy);
        assert!(leaves.insert(leaf.clone()), "jobs reused a cgroup leaf");
        let probe = template.confine_probe(policy).unwrap();
        assert!(
            waiting.contains(&probe.pid),
            "job must consume an existing spare"
        );
        assert!(consumed.insert(probe.pid), "a consumed clone was reused");
        assert_confined(&probe, &leaf, kernel);
        waiting = ids(&template.spare_pids().unwrap());
        assert_eq!(
            waiting.len(),
            2,
            "successful jobs replenish the configured target"
        );
        assert!(waiting.is_disjoint(&consumed));
        for pid in &waiting {
            assert_waiting_spare(*pid, template_pid);
        }
        assert_eq!(
            fs::read_to_string("/proc/self/cgroup").unwrap(),
            runtime_membership
        );
        assert_eq!(
            fs::read_to_string(format!("/proc/{template_pid}/cgroup")).unwrap(),
            template_membership
        );
    }
    template.shutdown().unwrap();
    for pid in waiting.into_iter().chain(consumed).chain([template_pid]) {
        assert_reaped(pid);
    }
}

#[test]
fn an_empty_pool_creates_one_disposable_clone_without_changing_the_zero_target() {
    let Some(kernel) = delegated_kernel() else {
        return;
    };
    let fixture = Fixture::new();
    let mut template = Template::spawn().unwrap();
    assert!(template.spare_pids().unwrap().is_empty());
    let policy = fixture.prepare(kernel, &template);
    let leaf = assert_prepared_limits(&policy);
    let probe = template.confine_probe(policy).unwrap();
    assert_confined(&probe, &leaf, kernel);
    assert!(template.spare_pids().unwrap().is_empty());
    template.shutdown().unwrap();
}

#[test]
fn an_unsubmitted_policy_cleans_its_empty_leaf_without_changing_the_template() {
    let Some(kernel) = delegated_kernel() else {
        return;
    };
    let fixture = Fixture::new();
    let mut template = Template::spawn().unwrap();
    let spares = ids(&template.ensure_spares(1).unwrap());
    let policy = fixture.prepare(kernel, &template);
    let leaf = assert_prepared_limits(&policy);
    policy.cleanup().unwrap();
    assert!(!leaf.exists());
    assert_eq!(ids(&template.spare_pids().unwrap()), spares);
    for pid in &spares {
        assert_waiting_spare(*pid, template.pid());
    }
    template.shutdown().unwrap();
}

#[test]
fn no_cgroup_degradation_and_fabricated_probe_claims_cannot_launch_a_clone() {
    let kernel = observed_kernel();
    if kernel.cgroup_writable || !kernel.namespace_ok || !kernel.nnp_ok || !kernel.seccomp_ok {
        eprintln!(
            "SKIP reason=clone missing-delegation regression needs confinement without delegation"
        );
        return;
    }
    let fixture = Fixture::new();
    let mut template = Template::spawn().unwrap();
    let waiting = ids(&template.ensure_spares(1).unwrap());
    let mut claimed = kernel.clone();
    claimed.cgroup_writable = true;
    claimed.cgroup_delegated_path = Some("/invented/user@0.service".into());
    for report in [kernel, &claimed] {
        match ClonePolicy::prepare(fixture.snapshot(true), report, template.pid()) {
            Ok(policy) => {
                policy.cleanup().unwrap();
                panic!("a clone policy accepted missing real cgroup delegation");
            }
            Err(error) => assert!(error.to_string().contains("cgroup"), "{error}"),
        }
        assert_eq!(ids(&template.spare_pids().unwrap()), waiting);
    }
    template.shutdown().unwrap();
    for pid in waiting {
        assert_reaped(pid);
    }
}

#[test]
fn a_dead_spare_fails_closed_and_cleans_the_job_and_remaining_pool() {
    let Some(kernel) = delegated_kernel() else {
        return;
    };
    let fixture = Fixture::new();
    let mut template = Template::spawn().unwrap();
    let template_pid = template.pid();
    let waiting = template.ensure_spares(2).unwrap();
    let policy = fixture.prepare(kernel, &template);
    let leaf = assert_prepared_limits(&policy);
    let dead = *waiting.last().unwrap();
    // The template retains this child unreaped, pinning PID identity even
    // through a failed cgroup write. It cannot migrate an unrelated task.
    assert_eq!(unsafe { libc::kill(dead as i32, libc::SIGKILL) }, 0);
    let deadline = Instant::now() + Duration::from_secs(5);
    while process_state(dead) != Some('Z') {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(2));
    }
    assert!(template.confine_probe(policy).is_err());
    assert!(!leaf.exists());
    for pid in waiting.into_iter().chain([template_pid]) {
        assert_reaped(pid);
    }
    assert!(
        template.spare_pids().is_err(),
        "a failed owner must be poisoned"
    );
}

#[test]
fn policy_bound_to_another_template_is_discarded_before_clone_attachment() {
    let Some(kernel) = delegated_kernel() else {
        return;
    };
    let fixture = Fixture::new();
    let mut first = Template::spawn().unwrap();
    let mut second = Template::spawn().unwrap();
    let waiting = first.ensure_spares(1).unwrap();
    let policy = fixture.prepare(kernel, &first);
    let leaf = assert_prepared_limits(&policy);
    assert!(second
        .confine_probe(policy)
        .unwrap_err()
        .to_string()
        .contains("another template"));
    assert!(!leaf.exists());
    assert_eq!(first.spare_pids().unwrap(), waiting);
    for pid in waiting {
        assert_waiting_spare(pid, first.pid());
    }
    first.shutdown().unwrap();
}
