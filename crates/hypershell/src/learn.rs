//! Fixed isolated collector; learning creates a manual-review draft only.
use std::{
    ffi::OsString,
    fs, io,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, ExitCode},
};

const SOURCE: &str = include_str!("../../../python/_learn/learn.py");
// This is the name of the opt-in Ubuntu policy shipped in packaging/apparmor.
const APPARMOR_PROFILE: &str = "hypershell";

fn has_hypershell_apparmor_profile(label: &str) -> bool {
    let label = label.trim_end_matches('\0').trim();
    let profiles = label
        .rsplit_once(" (")
        .map_or(label, |(profiles, _)| profiles);
    profiles.split("//&").any(|profile| {
        let name = profile.rsplit_once("://").map_or(profile, |(_, name)| name);
        name == APPARMOR_PROFILE
    })
}

fn apparmor_profile_active() -> io::Result<bool> {
    // The LSM-specific path avoids reading a different LSM's label on stacked
    // systems. Some kernels only expose the original current attribute.
    let label = match fs::read_to_string("/proc/self/attr/apparmor/current") {
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOENT | libc::EINVAL | libc::EOPNOTSUPP)
            ) =>
        {
            fs::read_to_string("/proc/self/attr/current")
        }
        result => result,
    };
    match label {
        Ok(label) => Ok(has_hypershell_apparmor_profile(&label)),
        // A kernel with no LSM providing the current attribute returns EINVAL.
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => Ok(false),
        Err(error) => Err(error),
    }
}

pub fn run(output: &Path, timeout: u32, argv: Vec<OsString>) -> io::Result<ExitCode> {
    match apparmor_profile_active() {
        Ok(false) => {}
        Ok(true) => {
            eprintln!("hypershell learn: unavailable under the Hypershell AppArmor userns profile");
            return Ok(ExitCode::from(126));
        }
        Err(error) => {
            eprintln!("hypershell learn: cannot verify the AppArmor label: {error}");
            return Ok(ExitCode::from(125));
        }
    }
    // Replacing the CLI preserves its PID and signal delivery. The collector
    // owns tracer descendants, limits, cleanup, and draft publication.
    let error = match std::path::absolute(output) {
        Ok(output) => {
            let (_, baseline, _) = crate::profile::source(std::ffi::OsStr::new(
                hypershell_core::policy::DEFAULT_PROFILE,
            ))
            .map_err(|error| match error {
                crate::profile::Error::Io(error) => error,
                crate::profile::Error::Rejected(message) => {
                    io::Error::new(io::ErrorKind::InvalidData, message)
                }
            })?;
            Command::new("/usr/bin/python3")
                .args([
                    "-I",
                    "-S",
                    "-u",
                    "-c",
                    SOURCE,
                    "--baseline",
                    &baseline,
                    "--output",
                ])
                .arg(output)
                .args(["--timeout", &timeout.to_string(), "--"])
                .args(argv)
                .exec()
        }
        Err(error) => error,
    };
    eprintln!("hypershell learn: cannot start isolated collector: {error}");
    Ok(ExitCode::from(125))
}

#[cfg(test)]
mod tests {
    use super::has_hypershell_apparmor_profile;

    #[test]
    fn apparmor_grant_is_detected_only_as_an_exact_label_component() {
        for label in [
            "hypershell (unconfined)\n",
            "hypershell",
            "hypershell (unconfined)\n\0",
            "container//&hypershell (mixed)\n",
            "hypershell//&container (mixed)\n",
            ":outer://hypershell (unconfined)\n",
        ] {
            assert!(has_hypershell_apparmor_profile(label), "{label}");
        }
        for label in [
            "unconfined\n",
            "hypershell-dev (enforce)\n",
            "/usr/bin/hypershell (enforce)\n",
            "container//&hypershell-dev (mixed)\n",
            "hypershell//subprofile (enforce)\n",
            "system_u:system_r:hypershell_t:s0",
        ] {
            assert!(!has_hypershell_apparmor_profile(label), "{label}");
        }
    }
}
