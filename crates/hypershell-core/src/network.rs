//! Network MVP policy gating. The launcher's classic BPF enforces the
//! socket-family restriction; no network namespace or TCP port rule is implied.
//!
//! `host` preserves access to IMDS, loopback and private networks. `restricted`
//! stays unavailable even on newer kernels because this Runtime caps its
//! enforcement contract at the production Landlock ABI 3 baseline.

use crate::{capabilities::NetMode, enforcement::LaunchError, policy::PolicySnapshot};

/// Validate the network contract before constructing per-job resources.
/// This function does not apply restrictions to its caller.
pub fn validate_policy(snapshot: &PolicySnapshot) -> Result<(), LaunchError> {
    if snapshot.unix().mode() == crate::policy::UnixMode::Host {
        return Err(LaunchError::Unsupported(
            "unix host cannot enforce dangerous socket-path exclusions under the ABI3 contract; use unix deny until on-behalf connect is available",
        ));
    }
    match snapshot.net().mode() {
        NetMode::None | NetMode::Host => Ok(()),
        NetMode::Restricted => Err(LaunchError::Unsupported(
            "network restricted enforcement requires the future network backend; host fallback is forbidden",
        )),
    }
}
