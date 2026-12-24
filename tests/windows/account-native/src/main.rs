//! Native Windows tests for the installed Legacy runtime.
#[cfg(all(windows, test))]
mod guard_acceptance;
#[cfg(all(windows, test))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_account_secret.rs"]
mod legacy_account_secret;
#[cfg(all(windows, test))]
mod legacy_test_account;

#[cfg(all(windows, test))]
mod acl_acceptance;
#[cfg(all(windows, test))]
mod desktop;
#[cfg(all(windows, test))]
#[path = "../../../../crates/hypershell-backend-windows/src/job.rs"]
mod job;
#[cfg(all(windows, test))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_acl.rs"]
mod legacy_acl;
#[cfg(all(test, windows))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_file_plan.rs"]
mod legacy_file_plan;
#[cfg(all(windows, test))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_identity.rs"]
mod legacy_identity;
#[cfg(all(test, windows))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_installation.rs"]
mod legacy_installation;
#[cfg(all(windows, test))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_journal.rs"]
mod legacy_journal;
#[cfg(all(windows, test))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_journal_dir.rs"]
mod legacy_journal_dir;
#[cfg(all(windows, test))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_journal_io.rs"]
mod legacy_journal_io;
#[cfg(all(windows, test))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_launch.rs"]
mod legacy_launch;
#[cfg(all(test, windows))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_local_pipe.rs"]
mod legacy_local_pipe;
#[cfg(all(windows, test))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_network.rs"]
mod legacy_network;
#[cfg(all(test, windows))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_run_guard.rs"]
mod legacy_run_guard;
#[cfg(all(test, windows))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_run_record.rs"]
mod legacy_run_record;
#[cfg(all(test, windows))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_run_request.rs"]
mod legacy_run_request;
#[cfg(all(test, windows))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_service.rs"]
mod legacy_service;
#[cfg(all(windows, test))]
#[path = "../../../../crates/hypershell-backend-windows/src/legacy_token.rs"]
mod legacy_token;
fn main() {}

#[cfg(all(windows, test))]
fn io_ok(value: i32, api: &str) -> std::io::Result<()> {
    if value == 0 {
        Err(std::io::Error::other(format!(
            "{api}: {}",
            std::io::Error::last_os_error()
        )))
    } else {
        Ok(())
    }
}

#[cfg(all(windows, test))]
fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain([0]).collect()
}
