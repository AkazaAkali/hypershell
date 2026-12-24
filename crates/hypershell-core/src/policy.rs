//! Strict control-plane policy compilation and immutable snapshots.
//!
//! Paths and inheritance are resolved before launch. Snapshots deliberately do
//! not implement `Deserialize`: untrusted JSON must never bypass compilation.

use serde::Serialize;
use std::{collections::BTreeMap, error::Error, ffi::OsString, fmt, io, path::PathBuf};

mod compiler;
pub(crate) use compiler::random_id;
mod digest;
#[cfg(windows)]
pub use hypershell_policy::exec_rules::{Action as ExecAction, RuleSource as ExecRuleSource};
pub use hypershell_policy::{syscalls, v1};

#[cfg(not(any(target_os = "macos", windows)))]
pub const DEFAULT_PROFILE: &str = "python-code";
#[cfg(target_os = "macos")]
pub const DEFAULT_PROFILE: &str = "macos-tool-execution";
#[cfg(windows)]
pub const DEFAULT_PROFILE: &str = "windows-tool-execution";
/// Validate a profile registry name using the exact rules the compiler applies
/// (non-empty, at most 128 bytes, ASCII alphanumeric / '-' / '_'). CLI tooling
/// such as `profile init` shares this so it cannot create a name that later
/// fails compilation.
pub fn validate_profile_name(name: &str) -> Result<(), String> {
    if !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Ok(())
    } else {
        Err(format!("invalid policy registry name {name:?}"))
    }
}

/// Parent-process inputs, never read from the environment in a child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileContext {
    pub workspace: PathBuf,
    pub job_scratch: PathBuf,
    pub agent_root: PathBuf,
    pub uid: u32,
}

#[derive(Debug)]
pub enum PolicyError {
    Io { path: PathBuf, source: io::Error },
    Invalid(String),
    Schema(v1::SchemaErrors),
    Unsupported(String),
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
            Self::Invalid(message) | Self::Unsupported(message) => f.write_str(message),
            Self::Schema(error) => error.fmt(f),
        }
    }
}

impl Error for PolicyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Schema(error) => Some(error),
            Self::Invalid(_) | Self::Unsupported(_) => None,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FsPolicy {
    readonly: Vec<PathBuf>,
    writable: Vec<PathBuf>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    optional_writable_files: Vec<PathBuf>,
    deny: Vec<DirectoryDeny>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    deny_globs: Vec<PathBuf>,
    devices_default: v1::DevicesDefault,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    devices_allow: Vec<PathBuf>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    active_readonly_if_exists: Vec<PathBuf>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    missing_readonly_if_exists: Vec<PathBuf>,
    missing_denies: Vec<PathBuf>,
    /// Grants the Job's `add_read_only`/`add_read_write` really added after
    /// narrowing, the "already covered" skips and denies, sorted. They are
    /// already part of `readonly`/`writable`; this records where they came from.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    added: Vec<ExpansionEntry>,
    tmp: TmpMode,
    backend: FsBackend,
}

/// One explicit deny and its resolved path (also files with Linux root access). Other names for the
/// same object are outside this rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DirectoryDeny {
    pub declared: PathBuf,
    pub resolved: PathBuf,
}

impl FsPolicy {
    pub fn optional_writable_files(&self) -> &[PathBuf] {
        &self.optional_writable_files
    }

    pub fn readonly(&self) -> &[PathBuf] {
        &self.readonly
    }
    pub fn writable(&self) -> &[PathBuf] {
        &self.writable
    }
    pub fn deny(&self) -> &[DirectoryDeny] {
        &self.deny
    }
    pub fn deny_globs(&self) -> &[PathBuf] {
        &self.deny_globs
    }
    pub fn devices_default(&self) -> v1::DevicesDefault {
        self.devices_default
    }
    pub fn devices_allow(&self) -> &[PathBuf] {
        &self.devices_allow
    }
    pub fn active_readonly_if_exists(&self) -> &[PathBuf] {
        &self.active_readonly_if_exists
    }
    pub fn missing_readonly_if_exists(&self) -> &[PathBuf] {
        &self.missing_readonly_if_exists
    }
    pub fn missing_denies(&self) -> &[PathBuf] {
        &self.missing_denies
    }
    pub fn added(&self) -> &[ExpansionEntry] {
        &self.added
    }
    pub fn missing_deny_warnings(&self) -> impl Iterator<Item = String> + '_ {
        self.missing_denies
            .iter()
            .map(|path| format!("filesystem.deny: ignored missing directory {path:?}"))
    }
    pub fn tmp(&self) -> TmpMode {
        self.tmp
    }
    pub fn backend(&self) -> FsBackend {
        self.backend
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
}

impl ProcessPolicy {
    pub fn clean_env(&self) -> bool {
        self.clean_env
    }
    pub fn no_new_privs(&self) -> bool {
        self.no_new_privs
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskPolicy {
    pub cwd: PathBuf,
    pub inherited_environment: BTreeMap<OsString, OsString>,
    pub environment: BTreeMap<OsString, OsString>,
    pub umask: u32,
    pub pid_private: bool,
    pub ipc_private: bool,
    pub uts_private: bool,
    pub hostname: Option<String>,
    /// Opt-in from [execution] script_launch = "interpret": a #! script as
    /// argv[0] launches through its shebang interpreter (fd-verified) with
    /// the script as an argument — the same trust shape as a caller-written
    /// "/bin/sh SCRIPT". Default false keeps the fail-closed ScriptPath
    /// refusal for scripts under shared directory grants.
    pub interpret_scripts: bool,
}

/// Per-call changes to the registered policy. Most fields only tighten it;
/// `filesystem.add_read_only` and `filesystem.add_read_write` add grants the
/// calling Agent has already approved.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRestrictions {
    #[serde(default)]
    pub capability_drop: Vec<String>,
    #[serde(default)]
    pub additional_deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<JobFilesystemRestrictions>,
}

/// `read_only` and `read_write` narrow the profile grants to the listed
/// subset. `add_read_only` and `add_read_write` then add grants for this
/// call. HyperShell does not judge additions: the calling Agent approves
/// them (by a user or by auto-mode). Profile and Job denies still win, and a
/// profile read-only path nested in an added writable path stays read-only.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobFilesystemRestrictions {
    pub read_only: Option<Vec<String>>,
    pub read_write: Option<Vec<String>>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_read_only: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_read_write: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    ReadOnly,
    ReadWrite,
}

/// One grant a job's additions put beyond its narrowed profile grants.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ExpansionEntry {
    pub mode: AccessMode,
    pub path: PathBuf,
}

#[cfg(windows)]
#[derive(Clone, PartialEq, Eq)]
struct FrozenSource(std::sync::Arc<str>);

#[cfg(windows)]
impl fmt::Debug for FrozenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Clone)]
pub struct PolicyDeclaration {
    document: v1::PolicyDocumentV1,
    document_hash: String,
    #[cfg(windows)]
    source: Option<FrozenSource>,
}

impl fmt::Debug for PolicyDeclaration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyDeclaration")
            .field("document_hash", &self.document_hash)
            .finish_non_exhaustive()
    }
}

impl PolicyDeclaration {
    pub fn parse(source: &str) -> Result<Self, PolicyError> {
        let document = v1::PolicyDocumentV1::parse(source).map_err(PolicyError::Schema)?;
        let document_hash = hypershell_policy::document_hash(&document)
            .map_err(|error| invalid(format!("cannot encode policy document: {error}")))?;
        Ok(Self {
            #[cfg(windows)]
            source: (document.runtime.backend == v1::WINDOWS_LEGACY_BACKEND)
                .then(|| FrozenSource(source.into())),
            document,
            document_hash,
        })
    }

    pub fn document(&self) -> &v1::PolicyDocumentV1 {
        &self.document
    }

    pub fn document_hash(&self) -> &str {
        &self.document_hash
    }

    pub fn active_bindings(&self) -> Vec<&'static str> {
        compiler::active_bindings(&self.document)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySnapshot {
    schema: u32,
    generation: u64,
    profile_name: String,
    document_hash: String,
    backend: String,
    #[serde(skip)]
    task: TaskPolicy,
    #[serde(skip)]
    declaration: v1::PolicyDocumentV1,
    #[serde(skip)]
    context: CompileContext,
    #[serde(skip)]
    job: JobRestrictions,
    #[cfg(windows)]
    #[serde(skip)]
    source: Option<FrozenSource>,
    fs: FsPolicy,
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
    pub fn document_hash(&self) -> &str {
        &self.document_hash
    }
    /// Exact caller input for recompilation by the Windows Legacy broker.
    #[cfg(windows)]
    pub fn legacy_source(&self) -> Option<&str> {
        self.source.as_ref().map(|source| source.0.as_ref())
    }
    pub fn backend(&self) -> &str {
        &self.backend
    }
    pub fn task_policy(&self) -> Option<&TaskPolicy> {
        Some(&self.task)
    }
    pub fn declaration(&self) -> &v1::PolicyDocumentV1 {
        &self.declaration
    }
    pub fn context(&self) -> &CompileContext {
        &self.context
    }
    pub fn job_restrictions(&self) -> &JobRestrictions {
        &self.job
    }
    /// Grants the job's additions added (`fs().added()`); `None` without any.
    pub fn expansion(&self) -> Option<&[ExpansionEntry]> {
        let added = self.fs.added();
        (!added.is_empty()).then_some(added)
    }
    pub fn fs(&self) -> &FsPolicy {
        &self.fs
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
    environment: BTreeMap<OsString, OsString>,
}

impl PolicyCompiler {
    pub fn new(user_dir: Option<PathBuf>) -> Self {
        Self {
            user_dir,
            builtins: BTreeMap::new(),
            next_generation: 1,
            environment: std::env::vars_os().collect(),
        }
    }

    pub fn register_builtin(&mut self, name: &str, source: &str) -> Result<(), PolicyError> {
        validate_profile_name(name).map_err(invalid)?;
        PolicyDeclaration::parse(source)?;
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
        if project_source.is_some() || cli_source.is_some() {
            return Err(invalid("v1 accepts a single complete trusted policy"));
        }
        let declaration = PolicyDeclaration::parse(source)?;
        self.prepare(name, &declaration, context, 0, &JobRestrictions::default())
    }
}

fn invalid(message: impl Into<String>) -> PolicyError {
    PolicyError::Invalid(message.into())
}
