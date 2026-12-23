//! Linux process sandbox backend for Hypershell.
#![cfg(target_os = "linux")]

pub mod capabilities;
pub mod enforcement;
pub mod filesystem;
mod identity;
pub(crate) mod network_bridge;
mod syscalls;
mod worker;

use hypershell_core::policy;

mod adapter;
mod kernel_compat;
pub use adapter::LinuxBackend;
pub use enforcement::denial_audit::{DenialEvent, DenialObserver, ReplyStatus};
