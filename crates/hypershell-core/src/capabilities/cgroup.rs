//! Probe only the calling user's systemd delegation; never move any process.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) struct CgroupProbe {
    pub writable: bool,
    pub delegated_path: Option<String>,
    pub error: Option<String>,
}

pub(super) fn probe() -> CgroupProbe {
    let membership = match fs::read_to_string("/proc/self/cgroup") {
        Ok(membership) => membership,
        Err(error) => return failed(None, format!("read /proc/self/cgroup: {error}")),
    };
    // SAFETY: geteuid has no preconditions and does not modify process state.
    let uid = unsafe { libc::geteuid() };
    probe_at(&membership, uid, Path::new("/sys/fs/cgroup"))
}

fn probe_at(membership: &str, uid: u32, mount: &Path) -> CgroupProbe {
    let relative = match delegated_relative_path(membership, uid) {
        Ok(relative) => relative,
        Err(error) => return failed(None, error),
    };
    let delegated = mount.join(relative);
    let path = Some(delegated.display().to_string());
    match verify_delegation(&delegated) {
        Ok(()) => CgroupProbe {
            writable: true,
            delegated_path: path,
            error: None,
        },
        Err(error) => failed(path, error),
    }
}

fn failed(delegated_path: Option<String>, error: String) -> CgroupProbe {
    CgroupProbe {
        writable: false,
        delegated_path,
        error: Some(error),
    }
}

fn delegated_relative_path(membership: &str, uid: u32) -> Result<PathBuf, String> {
    let mut unified = membership
        .lines()
        .filter_map(|line| line.strip_prefix("0::"));
    let path = unified
        .next()
        .ok_or_else(|| "no unified cgroup v2 (0::) membership".to_owned())?;
    if unified.next().is_some() {
        return Err("multiple unified cgroup memberships".to_owned());
    }
    let relative = path
        .strip_prefix('/')
        .ok_or_else(|| "cgroup v2 membership is not absolute".to_owned())?;
    let segments: Vec<_> = relative.split('/').collect();
    if segments.iter().any(|part| matches!(*part, "" | "." | "..")) {
        return Err("cgroup v2 membership contains invalid path components".to_owned());
    }
    if segments.contains(&"non-systemd") {
        return Err("non-systemd cgroup is not a user delegation".to_owned());
    }
    let service = format!("user@{uid}.service");
    let end = segments
        .iter()
        .position(|part| *part == service)
        .ok_or_else(|| format!("no {service} ancestor in cgroup v2 membership"))?;
    Ok(segments[..=end].iter().collect())
}

fn verify_delegation(delegated: &Path) -> Result<(), String> {
    let directory = File::open(delegated)
        .map_err(|error| format!("open delegated cgroup {}: {error}", delegated.display()))?;
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the live fd is valid and filesystem points to writable statfs storage.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(format!(
            "statfs delegated cgroup {}: {}",
            delegated.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: successful fstatfs initialized the complete statfs structure.
    let filesystem = unsafe { filesystem.assume_init() };
    if filesystem.f_type != 0x6367_7270 {
        return Err(format!(
            "delegated path {} is not on a cgroup v2 filesystem",
            delegated.display()
        ));
    }
    let leaf = create_probe_leaf(delegated)?;
    let result = exercise_leaf(&leaf);
    // A failed cleanup also fails the probe, and must not hide an earlier error.
    match (result, fs::remove_dir(&leaf)) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(format!("remove probe cgroup {}: {error}", leaf.display())),
        (Err(probe), Err(cleanup)) => Err(format!(
            "{probe}; remove probe cgroup {}: {cleanup}",
            leaf.display()
        )),
    }
}

fn create_probe_leaf(delegated: &Path) -> Result<PathBuf, String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("name cgroup probe: {error}"))?
        .as_nanos();
    for _ in 0..16 {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let leaf = delegated.join(format!(
            "hypershell.probe.{}.{epoch}.{id}",
            std::process::id()
        ));
        match fs::create_dir(&leaf) {
            Ok(()) => return Ok(leaf),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("create probe cgroup {}: {error}", leaf.display())),
        }
    }
    Err("could not allocate a unique cgroup probe leaf after 16 attempts".to_owned())
}

fn exercise_leaf(leaf: &Path) -> Result<(), String> {
    for (name, value) in [
        ("memory.max", "1048576"),
        ("memory.swap.max", "0"),
        ("memory.oom.group", "1"),
        ("pids.max", "16"),
    ] {
        let path = leaf.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|error| format!("open {} for writing: {error}", path.display()))?;
        file.write_all(format!("{value}\n").as_bytes())
            .map_err(|error| format!("write {}: {error}", path.display()))?;
        let actual = fs::read_to_string(&path)
            .map_err(|error| format!("read back {}: {error}", path.display()))?;
        if actual.trim() != value {
            return Err(format!(
                "read back {}: expected {value}, got {:?}",
                path.display(),
                actual.trim()
            ));
        }
    }
    let path = leaf.join("cgroup.procs");
    // Opening tests access without moving the caller or any unrelated process.
    OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|error| format!("open {} for writing: {error}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_exact_current_user_service_ancestor() {
        let membership =
            "3:cpu:/legacy\n0::/user.slice/user-1000.slice/user@1000.service/app.slice/job.scope\n";
        assert_eq!(
            delegated_relative_path(membership, 1000).unwrap(),
            Path::new("user.slice/user-1000.slice/user@1000.service")
        );
        assert_eq!(
            delegated_relative_path("0::/user@0.service", 0).unwrap(),
            Path::new("user@0.service")
        );
    }

    #[test]
    fn rejects_unowned_and_non_systemd_memberships() {
        for (membership, uid) in [
            ("0::/non-systemd", 0),
            ("0::/non-systemd/user@0.service", 0),
            ("0::/user.slice/user-1001.slice/user@1001.service", 1000),
            ("0::/prefix-user@1000.service", 1000),
            ("0::/user@1000.service-extra", 1000),
            ("3:memory:/user@1000.service", 1000),
        ] {
            assert!(delegated_relative_path(membership, uid).is_err());
        }
    }

    #[test]
    fn rejects_malformed_and_ambiguous_paths() {
        for membership in [
            "0::user@0.service",
            "0::/user@0.service/../other",
            "0::/./user@0.service",
            "0:://user@0.service",
            "0::/user@0.service/",
            "0::/user@0.service\n0::/user@0.service",
            "0::/",
        ] {
            assert!(delegated_relative_path(membership, 0).is_err());
        }
    }

    #[test]
    fn non_systemd_never_probes_writable_filesystem() {
        let result = probe_at("0::/non-systemd", 0, Path::new("/tmp"));
        assert!(!result.writable);
        assert!(result.delegated_path.is_none());
        assert!(result.error.unwrap().contains("non-systemd"));
    }

    #[test]
    fn missing_delegation_reports_path_and_operation() {
        let result = probe_at("0::/user@0.service", 0, Path::new("/dev/null"));
        assert!(!result.writable);
        assert_eq!(
            result.delegated_path.as_deref(),
            Some("/dev/null/user@0.service")
        );
        assert!(result.error.unwrap().contains("open delegated cgroup"));
    }

    #[test]
    fn ordinary_filesystem_cannot_impersonate_cgroup_v2() {
        let result = verify_delegation(Path::new("/tmp"));
        assert!(result
            .unwrap_err()
            .contains("not on a cgroup v2 filesystem"));
    }

    #[test]
    fn missing_control_reports_which_control_failed() {
        let error = exercise_leaf(Path::new("/dev/null")).unwrap_err();
        assert!(error.contains("memory.max"));
        assert!(error.contains("for writing"));
    }

    #[test]
    fn create_failure_is_diagnostic() {
        let error = create_probe_leaf(Path::new("/dev/null")).unwrap_err();
        assert!(error.contains("create probe cgroup"));
        assert!(error.contains("hypershell.probe."));
    }
}
