//! Hypershell mechanism library.
//!
//! Capability assessment, immutable policies, launch planning, and kernel-only
//! Landlock/seccomp enforcement and cgroup resource limits are available. Unsupported policy features
//! remain fail-closed until their work packages land.
//! No CLI argument parsing or Python bindings here.

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod audit;
pub mod capabilities;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod control;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod enforcement;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod execution;
#[cfg(target_os = "linux")]
pub mod filesystem;
#[cfg(target_os = "linux")]
pub mod network;
pub mod policy;
pub mod protocol;
