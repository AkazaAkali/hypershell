//! Linux process sandbox backend for Hypershell.
#![cfg(target_os = "linux")]

pub mod capabilities;
pub mod enforcement;
pub mod filesystem;
mod identity;
mod syscalls;
mod worker;

use hypershell_core::policy;

mod adapter;
pub use adapter::LinuxBackend;
