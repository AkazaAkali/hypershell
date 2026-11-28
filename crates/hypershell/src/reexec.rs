//! Automatic re-execution under the systemd user manager (Linux).
//!
//! The Linux backend runs each task inside a leaf of the user's delegated
//! cgroup v2 subtree. The kernel only lets the user manager's own offspring
//! enter that subtree: every other migration path — writing a pid into
//! `cgroup.procs`, or `CLONE_INTO_CGROUP` — requires write access to the
//! common ancestor of the source and destination cgroups, which an
//! interactive shell's `session-*.scope` (owned by root) never has.
//!
//! When this process runs outside the subtree while the subtree exists and
//! is owned by this user, re-exec through `systemd-run --user --scope` so
//! the runtime (and the payload below it) is born inside the delegation.
//! Spawn failures (no `systemd-run`, unreachable user manager) fall through
//! to the ordinary fail-closed probe error instead of masking it.

use std::ffi::OsString;
use std::fs;
use std::path::Path;

/// Guards against re-exec loops and marks the re-executed context.
const REEXEC_ENV: &str = "HYPERSHELL_USER_MANAGER_REEXEC";

/// Re-exec this CLI under the user manager when the kernel otherwise blocks
/// task-leaf placement. Returns (by falling through) whenever re-exec is
/// unnecessary or unavailable; `exec` replaces the process on success.
pub(crate) fn maybe_reexec(args: &[OsString]) {
    if std::env::var_os(REEXEC_ENV).is_some() {
        return;
    }
    // SAFETY: geteuid has no preconditions and does not modify process state.
    let uid = unsafe { libc::geteuid() };
    // Root does not depend on user-manager delegation; other users do.
    if uid == 0 || !conventional_subtree_owned(uid) {
        return;
    }
    let membership = match fs::read_to_string("/proc/self/cgroup") {
        Ok(membership) => membership,
        Err(_) => return,
    };
    if in_user_manager(&membership, uid) {
        return;
    }
    let executable = match std::env::current_exe() {
        Ok(executable) => executable,
        Err(_) => return,
    };
    use std::os::unix::process::CommandExt;
    let error = std::process::Command::new("systemd-run")
        .arg("--user")
        .arg("--scope")
        .arg("--collect")
        .arg("--same-dir")
        // Suppress the "Running as unit: ..." notice: the CLI, not systemd,
        // owns the terminal's stderr contract with the user.
        .arg("--quiet")
        .arg(format!("--setenv={REEXEC_ENV}=1"))
        .arg("--")
        .arg(&executable)
        .args(args)
        .exec();
    // exec only returns on failure; keep the ordinary fail-closed path then.
    eprintln!("hypershell: user-manager re-exec unavailable: {error}");
}

/// The `0::` membership runs through this user's `user@<uid>.service`.
fn in_user_manager(membership: &str, uid: u32) -> bool {
    let service = format!("user@{uid}.service");
    membership
        .lines()
        .filter_map(|line| line.strip_prefix("0::"))
        .any(|path| path.split('/').any(|component| component == service))
}

/// The conventional user-manager delegated subtree exists and is owned by
/// this user; systemd chowns delegated subtrees to the delegatee.
fn conventional_subtree_owned(uid: u32) -> bool {
    owned_by(
        &Path::new("/sys/fs/cgroup")
            .join(format!("user.slice/user-{uid}.slice/user@{uid}.service")),
        uid,
    )
}

fn owned_by(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path)
        .map(|metadata| metadata.uid() == uid)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_inside_the_user_manager_is_detected() {
        assert!(in_user_manager(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/job.scope",
            1000
        ));
        assert!(in_user_manager("0::/user@1000.service", 1000));
    }

    #[test]
    fn session_scopes_and_foreign_services_are_outside() {
        assert!(!in_user_manager(
            "0::/user.slice/user-1000.slice/session-2.scope",
            1000
        ));
        assert!(!in_user_manager(
            "0::/user.slice/user-1001.slice/user@1001.service",
            1000
        ));
        assert!(!in_user_manager("0::/init.scope", 1000));
        assert!(!in_user_manager("3:cpu:/legacy", 1000));
    }

    #[test]
    fn ownership_follows_the_inode_owner() {
        let owned = std::env::temp_dir().join("hypershell-reexec-owned");
        fs::write(&owned, b"").unwrap();
        // SAFETY: geteuid has no preconditions and does not modify process state.
        let uid = unsafe { libc::geteuid() };
        assert!(owned_by(&owned, uid));
        if uid != 0 {
            assert!(!owned_by(Path::new("/proc/1/root"), uid));
        }
        assert!(!owned_by(Path::new("/nonexistent-hypershell-reexec"), uid));
        let _ = fs::remove_file(&owned);
    }
}
