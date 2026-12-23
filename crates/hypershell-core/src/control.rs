//! Bounded process-local IPC registries backed by the shared execution Runtime.
//!
//! Transport authentication and the per-connection handshake happen before
//! dispatch. Requests provide policy source, never trusted policy snapshots.

use crate::{
    execution::{
        ExecutionBackend, ExecutionError, JobHandle, JobSpec, JobState, PythonJob, Runtime,
        TerminationReason,
    },
    policy::{
        random_id, CompileContext, ExpansionEntry, JobRestrictions, PolicyCompiler,
        PolicyDeclaration, PolicyError, DEFAULT_PROFILE,
    },
    protocol::{
        write_frame, JobRun, Message, Request, Response, MAX_JOB_OUTPUT_BYTES, MAX_JOB_STDIN_BYTES,
    },
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

pub const MAX_REGISTERED_POLICIES: usize = 128;
pub const MAX_REGISTERED_JOBS: usize = 128;
pub const MAX_WAIT_MS: u64 = 1000;

struct RegisteredJob {
    protected: bool,
    handle: JobHandle,
    generation: u64,
    document_hash: String,
    policy_hash: String,
    /// Grants the job's restrictions added beyond the profile.
    expansion: Option<Vec<ExpansionEntry>>,
}

struct RegisteredPolicy {
    name: String,
    declaration: PolicyDeclaration,
    context: CompileContext,
}

struct Registry {
    instance_id: String,
    compiler: PolicyCompiler,
    policies: BTreeMap<u64, RegisteredPolicy>,
    jobs: BTreeMap<String, RegisteredJob>,
}

struct Registration {
    profile: Option<String>,
    source: Option<String>,
    workspace: Option<PathBuf>,
    agent_root: Option<PathBuf>,
}

struct RunRequest {
    instance_id: String,
    generation: u64,
    restrictions: JobRestrictions,
    argv: Vec<String>,
    credential_ref: Option<Box<str>>,
    credential_env: Option<Box<str>>,
    python: Option<PythonJob>,
    pool: Option<String>,
    cwd: Option<PathBuf>,
    env: Option<BTreeMap<String, String>>,
    stdin: Option<Vec<u8>>,
    timeout_ms: Option<u64>,
    max_output_bytes: Option<u64>,
    resources: crate::execution::JobResourceLimits,
    stream_output: bool,
}

fn decode_stdin(raw: Option<String>) -> Result<Option<Vec<u8>>, String> {
    match raw {
        None => Ok(None),
        Some(text) => {
            let bytes = STANDARD
                .decode(text.as_bytes())
                .map_err(|_| "stdin must be valid base64".to_string())?;
            if bytes.len() > MAX_JOB_STDIN_BYTES {
                return Err(format!("stdin must not exceed {MAX_JOB_STDIN_BYTES} bytes"));
            }
            Ok(Some(bytes))
        }
    }
}

/// All connections to one service share the same compiler, Runtime and IDs.
/// Dropping a connection does not cancel jobs owned by this registry.
pub struct Controller {
    runtime: Runtime,
    context: CompileContext,
    registry: Mutex<Registry>,
    resolver: Option<crate::credential::Resolver>,
}

impl Controller {
    /// Install a trusted local transport at startup, never from a job request.
    pub fn with_credential_resolver(
        mut self,
        backend: &'static str,
        exchange: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        self.resolver = Some(crate::credential::Resolver::new(backend, exchange));
        self
    }

    pub fn credentials_enabled(&self) -> bool {
        self.resolver.is_some()
    }

    pub fn new(
        runtime: Runtime,
        compiler: PolicyCompiler,
        context: CompileContext,
    ) -> Result<Self, PolicyError> {
        Ok(Self {
            runtime,
            context,
            resolver: None,
            registry: Mutex::new(Registry {
                instance_id: random_id(),
                compiler,
                policies: BTreeMap::new(),
                jobs: BTreeMap::new(),
            }),
        })
    }

    pub fn handle(&self, request: Request) -> Response {
        let id = request.id;
        match request.message {
            Message::Hello { .. } => invalid(
                id,
                "hello is only valid as the first request on a connection",
            ),
            Message::PolicyRegister {
                profile,
                source,
                workspace,
                agent_root,
            } => lock(&self.registry).register(
                id,
                Registration {
                    profile,
                    source,
                    workspace,
                    agent_root,
                },
                &self.context,
            ),
            Message::PolicyForget {
                instance_id,
                generation,
            } => self.forget_policy(id, &instance_id, generation),
            Message::JobRun(job) => {
                let JobRun {
                    instance_id,
                    generation,
                    restrictions,
                    argv,
                    credential_ref,
                    credential_env,
                    code,
                    path,
                    call,
                    args,
                    pool,
                    cwd,
                    env,
                    stdin,
                    timeout_ms,
                    max_output_bytes,
                    max_memory_bytes,
                    max_cpu_percent,
                    max_processes,
                    stream_output,
                } = *job;
                let stdin = match decode_stdin(stdin) {
                    Ok(stdin) => stdin,
                    Err(message) => return invalid(id, &message),
                };
                match python_job(&argv, code, path, call, args, pool.as_deref()) {
                    Ok(python) => self.run(
                        id,
                        RunRequest {
                            instance_id,
                            generation,
                            restrictions,
                            argv,
                            credential_ref,
                            credential_env,
                            python,
                            pool,
                            cwd,
                            env,
                            stdin,
                            timeout_ms,
                            max_output_bytes,
                            resources: crate::execution::JobResourceLimits {
                                max_memory_bytes,
                                max_cpu_percent,
                                max_processes,
                            },
                            stream_output,
                        },
                    ),
                    Err(message) => invalid(id, message),
                }
            }
            Message::JobOutput {
                job_id,
                stdout_offset,
                stderr_offset,
                max_bytes,
                timeout_ms,
            } => self.output(
                id,
                &job_id,
                stdout_offset,
                stderr_offset,
                max_bytes,
                timeout_ms,
            ),
            Message::JobWait { job_id, timeout_ms } => self.wait(id, &job_id, timeout_ms),
            Message::JobKill { job_id } => self.kill(id, &job_id),
            Message::JobInspect { job_id } => {
                let registry = lock(&self.registry);
                match registry.jobs.get(&job_id) {
                    Some(job) => Response::new(
                        id,
                        "job.info",
                        job_info(&registry.instance_id, &job_id, job),
                    ),
                    None => unknown_job(id),
                }
            }
            Message::JobList {} => {
                let registry = lock(&self.registry);
                let jobs: Vec<_> = registry
                    .jobs
                    .iter()
                    .map(|(id, job)| job_info(&registry.instance_id, id, job))
                    .collect();
                Response::new(id, "job.list", json!({ "jobs": jobs }))
            }
            Message::JobForget { job_id } => self.forget_job(id, &job_id),
            Message::PoolEnsure { .. } | Message::PoolDrop { .. } => Response::error(
                Some(id),
                "policy_unsupported",
                "reusable worker pools are deferred",
                126,
            ),
        }
    }

    fn forget_policy(&self, id: u64, instance_id: &str, generation: u64) -> Response {
        let mut registry = lock(&self.registry);
        if registry.instance_id != instance_id {
            return unknown_policy(id);
        }
        if registry
            .jobs
            .values()
            .any(|job| job.generation == generation)
        {
            return Response::error(
                Some(id),
                "policy_in_use",
                "forget all jobs referencing this policy first",
                126,
            );
        }
        if registry.policies.remove(&generation).is_none() {
            return unknown_policy(id);
        }
        Response::new(
            id,
            "policy.forgotten",
            json!({ "instance_id": instance_id, "generation": generation }),
        )
    }

    fn run(&self, id: u64, request: RunRequest) -> Response {
        let mut registry = lock(&self.registry);
        if registry.instance_id != request.instance_id {
            return unknown_policy(id);
        }
        let Some(policy) = registry.policies.get(&request.generation) else {
            return unknown_policy(id);
        };
        if registry.jobs.len() >= MAX_REGISTERED_JOBS {
            return Response::error(
                Some(id),
                "registry_full",
                "job registry is full; forget reaped jobs before submitting more",
                126,
            );
        }
        let snapshot = match registry.compiler.prepare_with_cwd(
            &policy.name,
            &policy.declaration,
            &policy.context,
            request.generation,
            &request.restrictions,
            request.cwd.as_deref(),
        ) {
            Ok(snapshot) => Arc::new(snapshot),
            Err(error) => {
                return policy_error(id, &error, Some(policy.declaration.document_hash()))
            }
        };
        let max_output_bytes = match output_budget(
            request.max_output_bytes,
            snapshot.limits().max_output_bytes(),
        ) {
            Ok(budget) => budget,
            Err(message) => return invalid(id, message),
        };
        let protected = request.credential_ref.is_some();
        let denied = || {
            Response::error(
                Some(id),
                "credential_denied",
                "credential request refused",
                125,
            )
        };
        let mut spec = JobSpec::new(Arc::clone(&snapshot), request.argv);
        spec.python = request.python;
        spec.pool = request.pool;
        spec.stdin = request.stdin;
        spec.timeout = request.timeout_ms.map(Duration::from_millis);
        spec.resources = request.resources;
        spec.max_output_bytes = Some(max_output_bytes);
        spec.stream_output = request.stream_output;
        if let Some(reference) = request.credential_ref.as_deref() {
            if request.env.as_ref().is_some_and(|env| !env.is_empty()) {
                return invalid(id, "credential jobs require an empty job.env");
            }
            let Some(resolver) = &self.resolver else {
                return denied();
            };
            // Do not hold the registry across a platform probe or external I/O.
            drop(registry);
            let Ok(backend) = self.runtime.credential_backend(&spec) else {
                return denied();
            };
            let Some((name, value)) =
                resolver.resolve(backend, &spec, reference, request.credential_env.as_deref())
            else {
                return denied();
            };
            registry = lock(&self.registry);
            if registry.instance_id != request.instance_id
                || !registry.policies.contains_key(&request.generation)
                || registry.jobs.len() >= MAX_REGISTERED_JOBS
            {
                return denied();
            }
            spec.env.insert(name.into(), value.into());
        } else if request.credential_env.is_some() {
            return denied();
        } else {
            spec.env = request
                .env
                .unwrap_or_default()
                .into_iter()
                .map(|(key, value)| (key.into(), value.into()))
                .collect();
        }
        // Capacity is reserved under the registry lock before prepare can create
        // any resources. The same immutable snapshot reaches Runtime unchanged.
        let prepared = if protected {
            self.runtime.prepare_protected(&spec)
        } else {
            self.runtime.prepare(&spec)
        };
        drop(spec);
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(_) if protected => return denied(),
            Err(error) => {
                let mut response = execution_error(id, &error);
                response.data["document_hash"] = json!(snapshot.document_hash());
                response.data["policy_hash"] = Value::Null;
                return response;
            }
        };
        let mut enforcement = prepared.enforcement_report().clone();
        if protected {
            enforcement.details = Value::Null;
        }
        let policy_hash = prepared.policy_hash().to_owned();
        let expansion = prepared.expansion().map(<[ExpansionEntry]>::to_vec);
        let handle = match self.runtime.execute(prepared) {
            Ok(handle) => handle,
            Err(_) if protected => return denied(),
            Err(error) => return execution_error(id, &error),
        };
        let job_id = handle.id().to_string();
        registry.jobs.insert(
            job_id.clone(),
            RegisteredJob {
                protected,
                handle,
                generation: snapshot.generation(),
                document_hash: snapshot.document_hash().to_owned(),
                policy_hash: policy_hash.clone(),
                expansion: expansion.clone(),
            },
        );
        Response::new(
            id,
            "job.started",
            json!({
                "job_id": job_id,
                "instance_id": registry.instance_id,
                "generation": snapshot.generation(),
                "document_hash": snapshot.document_hash(),
                "policy_hash": policy_hash,
                "enforcement_installed": false,
                "enforcement": enforcement,
                "expansion": expansion,
            }),
        )
    }

    fn output(
        &self,
        id: u64,
        job_id: &str,
        stdout_offset: usize,
        stderr_offset: usize,
        max_bytes: usize,
        timeout_ms: u64,
    ) -> Response {
        if !(1..=MAX_JOB_OUTPUT_BYTES).contains(&max_bytes) {
            return invalid(id, "job.output max_bytes must be between 1 and 1048576");
        }
        if timeout_ms > MAX_WAIT_MS {
            return invalid(id, "job.output timeout_ms must be between 0 and 1000");
        }
        // Release the registry before waiting, copying, or encoding output.
        let handle = {
            let registry = lock(&self.registry);
            let Some(job) = registry.jobs.get(job_id) else {
                return unknown_job(id);
            };
            if job.protected {
                return Response::error(
                    Some(id),
                    "credential_denied",
                    "output unavailable for credential jobs",
                    125,
                );
            }
            job.handle.clone()
        };
        match handle.read_output(
            stdout_offset,
            stderr_offset,
            max_bytes,
            Duration::from_millis(timeout_ms),
        ) {
            Ok(page) => Response::new(
                id,
                "job.output",
                json!({
                    "job_id": job_id,
                    "stdout": STANDARD.encode(page.stdout),
                    "stderr": STANDARD.encode(page.stderr),
                    "stdout_offset": page.stdout_offset,
                    "stderr_offset": page.stderr_offset,
                    "eof": page.eof,
                }),
            ),
            Err(ExecutionError::Rejected(message)) => invalid(id, &message),
            Err(error) => execution_error(id, &error),
        }
    }

    fn wait(&self, id: u64, job_id: &str, timeout_ms: Option<u64>) -> Response {
        let timeout_ms = timeout_ms.unwrap_or(MAX_WAIT_MS);
        if timeout_ms > MAX_WAIT_MS {
            return invalid(
                id,
                "job.wait timeout_ms must be between 0 and 1000; expiry does not terminate the job",
            );
        }
        // Never hold the registry lock across a wait: another connection must
        // remain able to inspect or cancel this job while its caller waits.
        let (handle, instance_id, generation, document_hash, policy_hash, expansion, protected) = {
            let registry = lock(&self.registry);
            let Some(job) = registry.jobs.get(job_id) else {
                return unknown_job(id);
            };
            (
                job.handle.clone(),
                registry.instance_id.clone(),
                job.generation,
                job.document_hash.clone(),
                job.policy_hash.clone(),
                job.expansion.clone(),
                job.protected,
            )
        };
        match self
            .runtime
            .wait(&handle, Duration::from_millis(timeout_ms))
        {
            Ok(result) => Response::new(
                id,
                "job.done",
                json!({ "job_id": job_id, "instance_id": instance_id, "generation": generation,
                    "document_hash": document_hash, "policy_hash": policy_hash,
                    "expansion": expansion, "result": result }),
            ),
            Err(ExecutionError::WaitTimeout) => Response::new(
                id,
                "job.pending",
                json!({ "job_id": job_id, "state": handle.state() }),
            ),
            Err(_) if protected => {
                Response::error(Some(id), "job_failed", "protected job failed", 125)
            }
            Err(error) => execution_error(id, &error),
        }
    }

    fn kill(&self, id: u64, job_id: &str) -> Response {
        let handle = {
            let registry = lock(&self.registry);
            let Some(job) = registry.jobs.get(job_id) else {
                return unknown_job(id);
            };
            job.handle.clone()
        };
        match self
            .runtime
            .terminate(handle.id(), TerminationReason::Killed)
        {
            Ok(()) => Response::new(id, "job.killed", json!({ "job_id": job_id })),
            Err(error) => execution_error(id, &error),
        }
    }

    fn forget_job(&self, id: u64, job_id: &str) -> Response {
        let mut registry = lock(&self.registry);
        let Some(job) = registry.jobs.get(job_id) else {
            return unknown_job(id);
        };
        let finished = job
            .handle
            .result()
            .is_some_and(|result| result.cleanup.completed);
        if !finished {
            return Response::error(
                Some(id),
                "job_not_reaped",
                "job.forget requires confirmed cleanup; wait or kill first",
                126,
            );
        }
        registry.jobs.remove(job_id);
        Response::new(id, "job.forgotten", json!({ "job_id": job_id }))
    }

    /// Called after all connection workers have stopped; cancels and reaps the
    /// remaining jobs before the launcher and registry handles are released.
    pub fn shutdown(self) -> Result<(), ExecutionError> {
        self.runtime.shutdown()
    }
}

fn python_job(
    argv: &[String],
    code: Option<String>,
    path: Option<PathBuf>,
    call: Option<String>,
    args: Option<serde_json::Map<String, Value>>,
    pool: Option<&str>,
) -> Result<Option<PythonJob>, &'static str> {
    if usize::from(!argv.is_empty())
        + usize::from(code.is_some())
        + usize::from(path.is_some())
        + usize::from(call.is_some())
        != 1
    {
        return Err("job.run requires exactly one of argv, code, path or call");
    }
    if args.is_some() && call.is_none() {
        return Err("args is only valid with call");
    }
    let python = match (code, path, call) {
        (Some(code), None, None) => Some(PythonJob::Code { code }),
        (None, Some(path), None) => Some(PythonJob::Path { path }),
        (None, None, Some(function)) => Some(PythonJob::Call {
            function,
            args: args.unwrap_or_default(),
        }),
        _ => None,
    };
    if python.is_none() && pool.is_some() {
        return Err("pool is only valid with Python jobs");
    }
    Ok(python)
}

impl Registry {
    fn register(&mut self, id: u64, request: Registration, context: &CompileContext) -> Response {
        if self.policies.len() >= MAX_REGISTERED_POLICIES {
            return Response::error(
                Some(id),
                "registry_full",
                "policy registry is full; forget unused policies before registering more",
                126,
            );
        }
        if request.profile.is_some() && request.source.is_some() {
            return invalid(
                id,
                "policy.register accepts either profile or source, never both",
            );
        }
        let mut context = context.clone();
        if let Some(workspace) = request.workspace {
            context.workspace = workspace;
        }
        if let Some(agent_root) = request.agent_root {
            context.agent_root = agent_root;
        }
        if [&context.workspace, &context.agent_root]
            .into_iter()
            .any(|path| !path.as_os_str().is_empty() && !path.is_absolute())
        {
            return invalid(id, "workspace and agent_root must be absolute paths");
        }
        let (name, text) = match request.source {
            Some(text) => ("ipc".to_owned(), text),
            None => {
                let name = request.profile.unwrap_or_else(|| DEFAULT_PROFILE.into());
                match self.compiler.load(&name) {
                    Ok(text) => (name, text),
                    Err(error) => return policy_error(id, &error, None),
                }
            }
        };
        let declaration = match PolicyDeclaration::parse(&text) {
            Ok(declaration) => declaration,
            Err(error) => return policy_error(id, &error, None),
        };
        let generation = match self.compiler.next_registration() {
            Ok(generation) => generation,
            Err(error) => return policy_error(id, &error, None),
        };
        let response = Response::new(
            id,
            "policy_ok",
            json!({
                "instance_id": self.instance_id,
                "generation": generation,
                "document_hash": declaration.document_hash(),
                "policy_hash": null,
            }),
        );
        if let Err(error) = write_frame(&mut std::io::sink(), &response) {
            return invalid(
                id,
                &format!("policy response exceeds the IPC frame limit: {error}"),
            );
        }
        self.policies.insert(
            generation,
            RegisteredPolicy {
                name,
                declaration,
                context,
            },
        );
        response
    }
}

fn output_budget(requested: Option<u64>, policy: Option<u64>) -> Result<u64, &'static str> {
    let cap = MAX_JOB_OUTPUT_BYTES as u64;
    match requested {
        Some(0) => Err("max_output_bytes must be positive"),
        Some(requested) if requested > cap => {
            Err("IPC max_output_bytes cannot exceed 1048576 bytes")
        }
        Some(requested) if policy.is_some_and(|policy| requested > policy) => {
            Err("max_output_bytes would broaden the policy limit")
        }
        Some(requested) => Ok(requested),
        None => Ok(policy.unwrap_or(cap).min(cap)),
    }
}

fn job_info(instance_id: &str, job_id: &str, job: &RegisteredJob) -> Value {
    let history = job.handle.history();
    let state = *history
        .last()
        .expect("Runtime jobs always have accepted state");
    json!({
        "job_id": job_id,
        "pid": job.handle.pid(),
        "state": state,
        "state_history": history,
        "generation": job.generation,
        "instance_id": instance_id,
        "document_hash": job.document_hash,
        "policy_hash": job.policy_hash,
        "expansion": job.expansion,
        "reaped": state == JobState::Reaped,
    })
}

fn invalid(id: u64, message: &str) -> Response {
    Response::error(Some(id), "invalid_request", message, 126)
}

fn policy_error(id: u64, error: &PolicyError, document_hash: Option<&str>) -> Response {
    let code = match error {
        PolicyError::Unsupported(_) => "policy_unsupported",
        PolicyError::Schema(_) => "policy_invalid",
        _ => "policy_rejected",
    };
    let mut response = Response::error(
        Some(id),
        code,
        error.to_string(),
        if error.is_io() { 125 } else { 126 },
    );
    response.data["document_hash"] = json!(document_hash);
    response.data["policy_hash"] = Value::Null;
    if let PolicyError::Schema(errors) = error {
        response.data["issues"] = Value::Array(
            errors
                .issues
                .iter()
                .map(|issue| {
                    json!({
                        "path": issue.path,
                        "message": issue.message,
                        "suggestion": issue.suggestion,
                    })
                })
                .collect(),
        );
    }
    response
}

fn unknown_policy(id: u64) -> Response {
    Response::error(
        Some(id),
        "unknown_policy",
        "unknown or forgotten policy generation",
        126,
    )
}

fn unknown_job(id: u64) -> Response {
    Response::error(Some(id), "unknown_job", "unknown or forgotten job ID", 126)
}

fn execution_error(id: u64, error: &ExecutionError) -> Response {
    Response::error(
        Some(id),
        match error {
            ExecutionError::Unsupported(_) => "policy_unsupported",
            ExecutionError::CommandPermissionDenied { .. } => "command_permission_denied",
            _ => "execution_failed",
        },
        error.to_string(),
        error.exit_code(),
    )
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Registry {
        let mut compiler = PolicyCompiler::new(None);
        let profile = match DEFAULT_PROFILE {
            "windows-tool-execution" => {
                include_str!("../../../profiles/windows/tool-execution.toml")
            }
            "macos-tool-execution" => include_str!("../../../profiles/macos/tool-execution.toml"),
            _ => include_str!("../../../profiles/python-code.toml"),
        };
        compiler.register_builtin(DEFAULT_PROFILE, profile).unwrap();
        Registry {
            instance_id: "test-instance".into(),
            compiler,
            policies: BTreeMap::new(),
            jobs: BTreeMap::new(),
        }
    }

    fn context() -> CompileContext {
        CompileContext {
            workspace: std::env::temp_dir(),
            job_scratch: std::env::temp_dir(),
            agent_root: std::env::temp_dir(),
            uid: 1000,
        }
    }

    fn registration() -> Registration {
        Registration {
            profile: None,
            source: None,
            workspace: None,
            agent_root: None,
        }
    }

    #[test]
    fn registered_policy_generations_are_persistent_and_invalid_source_consumes_none() {
        let mut registry = registry();
        let first = registry.register(1, registration(), &context());
        assert_eq!(first.kind, "policy_ok");
        assert_eq!(first.data["generation"], 1);
        assert_eq!(first.data["instance_id"], "test-instance");
        assert_eq!(first.data["policy_hash"], Value::Null);
        let mut rejected = registration();
        rejected.source = Some("schema=999\n".into());
        assert_eq!(registry.register(2, rejected, &context()).kind, "error");
        let second = registry.register(3, registration(), &context());
        assert_eq!(second.data["generation"], 2);
        assert_eq!(first.data["document_hash"], second.data["document_hash"]);
    }

    #[test]
    fn registration_rejects_ambiguous_sources_and_relative_contexts() {
        let mut registry = registry();
        let mut ambiguous = registration();
        ambiguous.profile = Some("python-code".into());
        ambiguous.source = Some("schema=1\n".into());
        assert_eq!(
            registry.register(1, ambiguous, &context()).data["code"],
            "invalid_request"
        );
        let mut relative = registration();
        relative.workspace = Some("relative".into());
        assert_eq!(
            registry.register(2, relative, &context()).data["code"],
            "invalid_request"
        );
        assert!(registry.policies.is_empty());
        assert_eq!(
            registry.register(3, registration(), &context()).data["generation"],
            1
        );
    }

    #[test]
    fn registration_capacity_is_reclaimed_without_resetting_generations() {
        let mut registry = registry();
        for expected in 1..=MAX_REGISTERED_POLICIES as u64 {
            assert_eq!(
                registry.register(expected, registration(), &context()).data["generation"],
                expected
            );
        }
        assert_eq!(
            registry.register(200, registration(), &context()).data["code"],
            "registry_full"
        );
        registry.policies.remove(&1);
        assert_eq!(
            registry.register(201, registration(), &context()).data["generation"],
            MAX_REGISTERED_POLICIES as u64 + 1
        );
    }

    #[test]
    fn declaration_is_frozen_at_registration() {
        let mut registry = registry();
        let mut request = registration();
        let source = include_str!("../../../profiles/python-code.toml");
        request.source = Some(source.into());
        let accepted = registry.register(1, request, &context());
        let mut request = registration();
        request.source = Some(source.replace("name = \"python-code\"", "name = \"new\""));
        let second = registry.register(2, request, &context());
        assert_ne!(accepted.data["document_hash"], second.data["document_hash"]);
        assert_eq!(
            registry.policies[&1].declaration.document_hash(),
            accepted.data["document_hash"].as_str().unwrap(),
        );
    }

    #[test]
    fn ipc_output_budget_never_broadens_policy_or_frame_capacity() {
        assert_eq!(output_budget(None, None).unwrap(), 1024 * 1024);
        assert_eq!(output_budget(None, Some(4096)).unwrap(), 4096);
        assert_eq!(
            output_budget(None, Some(2 * 1024 * 1024)).unwrap(),
            1024 * 1024
        );
        assert_eq!(output_budget(Some(32), Some(64)).unwrap(), 32);
        assert!(output_budget(Some(0), None).is_err());
        assert!(output_budget(Some(1024 * 1024 + 1), None).is_err());
        assert!(output_budget(Some(65), Some(64)).is_err());
    }

    #[test]
    fn execution_inputs_are_exclusive_and_metadata_cannot_select_another_backend() {
        let command = vec!["/bin/true".to_owned()];
        assert!(python_job(&[], None, None, None, None, None).is_err());
        assert!(python_job(&command, Some("pass".into()), None, None, None, None).is_err());
        assert!(python_job(
            &[],
            Some("pass".into()),
            Some("/job.py".into()),
            None,
            None,
            None
        )
        .is_err());
        assert!(python_job(
            &command,
            None,
            None,
            None,
            Some(serde_json::Map::new()),
            None
        )
        .is_err());
        assert!(python_job(&command, None, None, None, None, Some("python-code")).is_err());
        assert!(python_job(&command, None, None, None, None, None)
            .unwrap()
            .is_none());
        let Some(PythonJob::Call { function, args }) = python_job(
            &[],
            None,
            None,
            Some("json:dumps".into()),
            Some(
                json!({"obj": {"unicode": "中文", "values": [1, true, null]}})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
            Some("python-code"),
        )
        .unwrap() else {
            panic!("expected JSON call");
        };
        assert_eq!(function, "json:dumps");
        assert_eq!(args["obj"]["unicode"], "中文");
        let Some(PythonJob::Call { args, .. }) =
            python_job(&[], None, None, Some("os:getpid".into()), None, None).unwrap()
        else {
            panic!("expected empty arguments");
        };
        assert!(args.is_empty());
    }
}
