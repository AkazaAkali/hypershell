//! Strict control-plane policy compilation and immutable snapshots.
//!
//! Paths and inheritance are resolved before launch. Snapshots deliberately do
//! not implement `Deserialize`: untrusted JSON must never bypass compilation.

use crate::capabilities::{CapabilityRequirements, Degrade, LandlockMode, NetMode};
use serde::Serialize;
use std::{collections::BTreeMap, error::Error, fmt, io, path::PathBuf};

mod compiler;
mod source;

pub const DEFAULT_PROFILE: &str = "python-code";
/// Validate a profile registry name using the exact rules the compiler applies
/// (non-empty, at most 128 bytes, ASCII alphanumeric / '-' / '_'). CLI tooling
/// such as `profile init` shares this so it cannot create a name that later
/// fails compilation.
pub fn validate_profile_name(name: &str) -> Result<(), String> {
    source::validate_name(name).map_err(|error| error.to_string())
}

/// Parent-process inputs, never read from the environment in a child.
#[derive(Debug, Clone)]
pub struct CompileContext {
    pub workspace: PathBuf,
    pub job_scratch: PathBuf,
    pub home: PathBuf,
    pub uid: u32,
}

#[derive(Debug)]
pub enum PolicyError {
    Io { path: PathBuf, source: io::Error },
    Invalid(String),
}

impl PolicyError {
    pub fn is_io(&self) -> bool {
        matches!(self, Self::Io { .. })
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl Error for PolicyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Invalid(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmpMode {
    Private,
    Host,
}

/// More filesystem backends are reserved for a future workspace backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsBackend {
    Plain,
    Scratch,
    Workspace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnixMode {
    Deny,
    Host,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FsPolicy {
    readonly: Vec<PathBuf>,
    writable: Vec<PathBuf>,
    deny: Vec<PathBuf>,
    tmp: TmpMode,
    backend: FsBackend,
}

impl FsPolicy {
    pub fn readonly(&self) -> &[PathBuf] {
        &self.readonly
    }
    pub fn writable(&self) -> &[PathBuf] {
        &self.writable
    }
    pub fn deny(&self) -> &[PathBuf] {
        &self.deny
    }
    pub fn tmp(&self) -> TmpMode {
        self.tmp
    }
    pub fn backend(&self) -> FsBackend {
        self.backend
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetPolicy {
    mode: NetMode,
    connect_tcp: Vec<u16>,
}

impl NetPolicy {
    pub fn mode(&self) -> NetMode {
        self.mode
    }
    pub fn connect_tcp(&self) -> &[u16] {
        &self.connect_tcp
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnixPolicy {
    mode: UnixMode,
}

impl UnixPolicy {
    pub fn mode(&self) -> UnixMode {
        self.mode
    }
}

/// `None` means no requested limit; the later Runtime must enforce every `Some`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Limits {
    max_memory: Option<u64>,
    max_processes: Option<u64>,
    max_output_bytes: Option<u64>,
    timeout_ms: Option<u64>,
}

impl Limits {
    pub fn max_memory(&self) -> Option<u64> {
        self.max_memory
    }
    pub fn max_processes(&self) -> Option<u64> {
        self.max_processes
    }
    pub fn max_output_bytes(&self) -> Option<u64> {
        self.max_output_bytes
    }
    pub fn timeout_ms(&self) -> Option<u64> {
        self.timeout_ms
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessPolicy {
    clean_env: bool,
    no_new_privs: bool,
    interactive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cleanup_scope: Option<String>,
    #[cfg(target_os = "macos")]
    linux_requirements: bool,
}

impl ProcessPolicy {
    pub fn clean_env(&self) -> bool {
        self.clean_env
    }
    pub fn no_new_privs(&self) -> bool {
        self.no_new_privs
    }
    #[cfg(target_os = "macos")]
    pub fn linux_requirements(&self) -> bool {
        self.linux_requirements
    }
    pub fn cleanup_scope(&self) -> Option<&str> {
        self.cleanup_scope.as_deref()
    }
    pub fn interactive(&self) -> bool {
        self.interactive
    }
}

/// Logical snapshot state. Per-launch kernel compilation is represented by
/// LaunchPlan's KernelEnforcementReport without mutating this shared policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementCompilation {
    Pending,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySnapshot {
    schema: u32,
    generation: u64,
    profile_name: String,
    profile_hash: String,
    requirements: CapabilityRequirements,
    fs: FsPolicy,
    net: NetPolicy,
    unix: UnixPolicy,
    limits: Limits,
    process: ProcessPolicy,
    workspace_root: PathBuf,
    job_scratch_root: PathBuf,
    enforcement: EnforcementCompilation,
}

impl PolicySnapshot {
    pub fn schema(&self) -> u32 {
        self.schema
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }
    pub fn profile_hash(&self) -> &str {
        &self.profile_hash
    }
    pub fn requirements(&self) -> &CapabilityRequirements {
        &self.requirements
    }
    pub fn fs(&self) -> &FsPolicy {
        &self.fs
    }
    pub fn net(&self) -> &NetPolicy {
        &self.net
    }
    pub fn unix(&self) -> &UnixPolicy {
        &self.unix
    }
    pub fn limits(&self) -> &Limits {
        &self.limits
    }
    pub fn process(&self) -> &ProcessPolicy {
        &self.process
    }
    pub fn workspace_root(&self) -> &std::path::Path {
        &self.workspace_root
    }
    pub fn job_scratch_root(&self) -> &std::path::Path {
        &self.job_scratch_root
    }
    pub fn enforcement(&self) -> EnforcementCompilation {
        self.enforcement
    }
}

/// A Runtime owns one compiler. Only successful compilations consume a
/// generation; this object is intentionally not Clone.
#[derive(Debug)]
pub struct PolicyCompiler {
    user_dir: Option<PathBuf>,
    builtins: BTreeMap<String, String>,
    next_generation: u64,
}

impl PolicyCompiler {
    pub fn new(user_dir: Option<PathBuf>) -> Self {
        Self {
            user_dir,
            builtins: BTreeMap::new(),
            next_generation: 1,
        }
    }

    pub fn register_builtin(&mut self, name: &str, source: &str) -> Result<(), PolicyError> {
        source::validate_name(name)?;
        source::parse(source)?;
        if self.builtins.contains_key(name) {
            return Err(PolicyError::Invalid(format!(
                "duplicate builtin profile {name}"
            )));
        }
        self.builtins.insert(name.into(), source.into());
        Ok(())
    }

    pub fn compile(
        &mut self,
        selector: &str,
        context: &CompileContext,
        project_source: Option<&str>,
    ) -> Result<PolicySnapshot, PolicyError> {
        self.compile_with_overrides(selector, context, project_source, None)
    }

    pub fn compile_with_overrides(
        &mut self,
        selector: &str,
        context: &CompileContext,
        project_source: Option<&str>,
        cli_source: Option<&str>,
    ) -> Result<PolicySnapshot, PolicyError> {
        let source = self.load(selector)?;
        self.compile_source_with_overrides(selector, &source, context, project_source, cli_source)
    }

    pub fn compile_source(
        &mut self,
        name: &str,
        source: &str,
        context: &CompileContext,
        project_source: Option<&str>,
    ) -> Result<PolicySnapshot, PolicyError> {
        self.compile_source_with_overrides(name, source, context, project_source, None)
    }

    pub fn compile_source_with_overrides(
        &mut self,
        name: &str,
        source: &str,
        context: &CompileContext,
        project_source: Option<&str>,
        cli_source: Option<&str>,
    ) -> Result<PolicySnapshot, PolicyError> {
        self.compile_impl(name, source, context, project_source, cli_source)
    }
}

fn invalid(message: impl Into<String>) -> PolicyError {
    PolicyError::Invalid(message.into())
}

fn degradation_order(value: &Degrade) -> u8 {
    match value {
        Degrade::NoCgroup => 0,
    }
}
