//! Bounded process-local IPC registries backed by the shared execution Runtime.
//!
//! Transport authentication and the per-connection handshake happen before
//! dispatch. Requests provide policy source, never trusted policy snapshots.

use crate::{
    execution::{
        ExecutionBackend, ExecutionError, JobHandle, JobSpec, JobState, PythonJob, Runtime,
        TerminationReason,
    },
    policy::{CompileContext, PolicyCompiler, PolicySnapshot, DEFAULT_PROFILE},
    protocol::{
        write_frame, Message, Request, Response, MAX_JOB_OUTPUT_BYTES, MAX_JOB_STDIN_BYTES,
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
    handle: JobHandle,
    generation: u64,
    profile_hash: String,
}

struct Registry {
    compiler: PolicyCompiler,
    policies: BTreeMap<u64, Arc<PolicySnapshot>>,
    jobs: BTreeMap<String, RegisteredJob>,
    next_scratch: u64,
}

struct Registration {
    profile: Option<String>,
    source: Option<String>,
    workspace: Option<PathBuf>,
    job_scratch: Option<PathBuf>,
    project: Option<String>,
}

struct RunRequest {
    generation: u64,
    argv: Vec<String>,
    python: Option<PythonJob>,
    pool: Option<String>,
    cwd: Option<PathBuf>,
    env: Option<BTreeMap<String, String>>,
    stdin: Option<Vec<u8>>,
    timeout_ms: Option<u64>,
    max_output_bytes: Option<u64>,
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
    project_source: Option<String>,
    registry: Mutex<Registry>,
}

impl Controller {
    pub fn new(
        runtime: Runtime,
        compiler: PolicyCompiler,
        context: CompileContext,
        project_source: Option<String>,
    ) -> Self {
        Self {
            runtime,
            context,
            project_source,
            registry: Mutex::new(Registry {
                compiler,
                policies: BTreeMap::new(),
                jobs: BTreeMap::new(),
                next_scratch: 1,
            }),
        }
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
                job_scratch,
                project,
            } => lock(&self.registry).register(
                id,
                Registration {
                    profile,
                    source,
                    workspace,
                    job_scratch,
                    project,
                },
                &self.context,
                self.project_source.as_deref(),
            ),
            Message::PolicyForget { generation } => self.forget_policy(id, generation),
            Message::JobRun {
                generation,
                argv,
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
            } => {
                let stdin = match decode_stdin(stdin) {
                    Ok(stdin) => stdin,
                    Err(message) => return invalid(id, &message),
                };
                match python_job(&argv, code, path, call, args, pool.as_deref()) {
                    Ok(python) => self.run(
                        id,
                        RunRequest {
                            generation,
                            argv,
                            python,
                            pool,
                            cwd,
                            env,
                            stdin,
                            timeout_ms,
                            max_output_bytes,
                        },
                    ),
                    Err(message) => invalid(id, message),
                }
            }
            Message::JobWait { job_id, timeout_ms } => self.wait(id, &job_id, timeout_ms),
            Message::JobKill { job_id } => self.kill(id, &job_id),
            Message::JobInspect { job_id } => {
                let registry = lock(&self.registry);
                match registry.jobs.get(&job_id) {
                    Some(job) => Response::new(id, "job.info", job_info(&job_id, job)),
                    None => unknown_job(id),
                }
            }
            Message::JobList {} => {
                let registry = lock(&self.registry);
                let jobs: Vec<_> = registry
                    .jobs
                    .iter()
                    .map(|(id, job)| job_info(id, job))
                    .collect();
                Response::new(id, "job.list", json!({ "jobs": jobs }))
            }
            Message::JobForget { job_id } => self.forget_job(id, &job_id),
            Message::PoolEnsure { profile, workers } => {
                let profile = profile.as_deref().unwrap_or("python-code");
                let workers = workers.unwrap_or(2) as usize;
                if !(1..=32).contains(&workers) {
                    return invalid(id, "pool workers must be between 1 and 32");
                }
                if let Err(error) = lock(&self.registry).compiler.load(profile) {
                    return Response::error(
                        Some(id),
                        "policy_rejected",
                        error.to_string(),
                        if error.is_io() { 125 } else { 126 },
                    );
                }
                match self.runtime.pool_ensure(profile, workers) {
                    Ok(info) => Response::new(id, "pool.ready", json!(info)),
                    Err(error) => execution_error(id, &error),
                }
            }
            Message::PoolDrop { profile } => {
                let profile = profile.as_deref().unwrap_or("python-code");
                match self.runtime.pool_drop(profile) {
                    Ok(()) => Response::new(id, "pool.dropped", json!({"profile":profile})),
                    Err(error) => execution_error(id, &error),
                }
            }
        }
    }

    fn forget_policy(&self, id: u64, generation: u64) -> Response {
        let mut registry = lock(&self.registry);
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
        Response::new(id, "policy.forgotten", json!({ "generation": generation }))
    }

    fn run(&self, id: u64, request: RunRequest) -> Response {
        let mut registry = lock(&self.registry);
        if registry.jobs.len() >= MAX_REGISTERED_JOBS {
            return Response::error(
                Some(id),
                "registry_full",
                "job registry is full; forget reaped jobs before submitting more",
                126,
            );
        }
        let Some(snapshot) = registry.policies.get(&request.generation).cloned() else {
            return unknown_policy(id);
        };
        let max_output_bytes = match output_budget(
            request.max_output_bytes,
            snapshot.limits().max_output_bytes(),
        ) {
            Ok(budget) => budget,
            Err(message) => return invalid(id, message),
        };
        let mut spec = JobSpec::new(Arc::clone(&snapshot), request.argv);
        spec.python = request.python;
        spec.pool = request.pool;
        spec.cwd = request.cwd;
        spec.env = request
            .env
            .unwrap_or_default()
            .into_iter()
            .map(|(key, value)| (key.into(), value.into()))
            .collect();
        spec.stdin = request.stdin;
        spec.timeout = request.timeout_ms.map(Duration::from_millis);
        spec.max_output_bytes = Some(max_output_bytes);
        // Capacity is reserved under the registry lock before prepare can create
        // any resources. The same immutable snapshot reaches Runtime unchanged.
        let prepared = match self.runtime.prepare(&spec) {
            Ok(prepared) => prepared,
            Err(error) => return execution_error(id, &error),
        };
        let enforcement = prepared.enforcement_report().clone();
        let handle = match self.runtime.execute(prepared) {
            Ok(handle) => handle,
            Err(error) => return execution_error(id, &error),
        };
        let job_id = handle.id().to_string();
        registry.jobs.insert(
            job_id.clone(),
            RegisteredJob {
                handle,
                generation: snapshot.generation(),
                profile_hash: snapshot.profile_hash().to_owned(),
            },
        );
        Response::new(
            id,
            "job.started",
            json!({
                "job_id": job_id,
                "generation": snapshot.generation(),
                "profile_hash": snapshot.profile_hash(),
                "enforcement": enforcement,
            }),
        )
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
        let handle = {
            let registry = lock(&self.registry);
            let Some(job) = registry.jobs.get(job_id) else {
                return unknown_job(id);
            };
            job.handle.clone()
        };
        match self
            .runtime
            .wait(&handle, Duration::from_millis(timeout_ms))
        {
            Ok(result) => Response::new(
                id,
                "job.done",
                json!({ "job_id": job_id, "result": result }),
            ),
            Err(ExecutionError::WaitTimeout) => Response::new(
                id,
                "job.pending",
                json!({ "job_id": job_id, "state": handle.state() }),
            ),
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
    fn register(
        &mut self,
        id: u64,
        request: Registration,
        context: &CompileContext,
        project_source: Option<&str>,
    ) -> Response {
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
        if let Some(job_scratch) = request.job_scratch {
            context.job_scratch = job_scratch;
        } else {
            let Some(next) = self.next_scratch.checked_add(1) else {
                return invalid(id, "automatic scratch sequence exhausted");
            };
            let Some(mut name) = context.job_scratch.file_name().map(ToOwned::to_owned) else {
                return invalid(
                    id,
                    "automatic job_scratch requires a filename and existing parent",
                );
            };
            name.push(format!(".policy-{}", self.next_scratch));
            context.job_scratch.set_file_name(name);
            self.next_scratch = next;
        }
        if !context.workspace.is_absolute() || !context.job_scratch.is_absolute() {
            return invalid(id, "workspace and job_scratch must be absolute paths");
        }
        let compiled = match request.source {
            Some(source) => self.compiler.compile_source_with_overrides(
                "ipc",
                &source,
                &context,
                project_source,
                request.project.as_deref(),
            ),
            None => self.compiler.compile_with_overrides(
                request.profile.as_deref().unwrap_or(DEFAULT_PROFILE),
                &context,
                project_source,
                request.project.as_deref(),
            ),
        };
        let snapshot = match compiled {
            Ok(snapshot) => Arc::new(snapshot),
            Err(error) => {
                return Response::error(
                    Some(id),
                    "policy_rejected",
                    error.to_string(),
                    if error.is_io() { 125 } else { 126 },
                )
            }
        };
        let response = Response::new(
            id,
            "policy_ok",
            json!({
                "generation": snapshot.generation(),
                "profile_hash": snapshot.profile_hash(),
                "snapshot": snapshot.as_ref(),
            }),
        );
        // Expansion can make a canonical snapshot larger than its source
        // frame. Do not retain a policy whose generation cannot be returned.
        // Its successful compilation may still consume a generation.
        if let Err(error) = write_frame(&mut std::io::sink(), &response) {
            return invalid(
                id,
                &format!("policy response exceeds the IPC frame limit: {error}"),
            );
        }
        self.policies.insert(snapshot.generation(), snapshot);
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

fn job_info(job_id: &str, job: &RegisteredJob) -> Value {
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
        "profile_hash": job.profile_hash,
        "reaped": state == JobState::Reaped,
    })
}

fn invalid(id: u64, message: &str) -> Response {
    Response::error(Some(id), "invalid_request", message, 126)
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
        "execution_failed",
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
        compiler
            .register_builtin("python-code", "schema=1\n")
            .unwrap();
        Registry {
            compiler,
            policies: BTreeMap::new(),
            jobs: BTreeMap::new(),
            next_scratch: 1,
        }
    }

    fn context() -> CompileContext {
        CompileContext {
            workspace: "/tmp".into(),
            job_scratch: "/tmp/hypershell-control-test".into(),
            home: "/tmp".into(),
            uid: 1000,
        }
    }

    fn registration() -> Registration {
        Registration {
            profile: None,
            source: None,
            workspace: None,
            job_scratch: None,
            project: None,
        }
    }

    #[test]
    fn registered_policy_generations_are_persistent_and_invalid_source_consumes_none() {
        let mut registry = registry();
        let first = registry.register(1, registration(), &context(), None);
        assert_eq!(first.kind, "policy_ok");
        assert_eq!(first.data["generation"], 1);
        assert_eq!(first.data["snapshot"]["enforcement"], "pending");
        let mut rejected = registration();
        rejected.source = Some("schema=999\n".into());
        assert_eq!(
            registry.register(2, rejected, &context(), None).kind,
            "error"
        );
        let second = registry.register(3, registration(), &context(), None);
        assert_eq!(second.data["generation"], 2);
        assert_ne!(
            first.data["snapshot"]["job_scratch_root"],
            second.data["snapshot"]["job_scratch_root"]
        );
        assert!(!PathBuf::from(
            second.data["snapshot"]["job_scratch_root"]
                .as_str()
                .unwrap()
        )
        .exists());
    }

    #[test]
    fn registration_rejects_ambiguous_sources_and_relative_contexts() {
        let mut registry = registry();
        let mut ambiguous = registration();
        ambiguous.profile = Some("python-code".into());
        ambiguous.source = Some("schema=1\n".into());
        assert_eq!(
            registry.register(1, ambiguous, &context(), None).data["code"],
            "invalid_request"
        );
        let mut relative = registration();
        relative.workspace = Some("relative".into());
        assert_eq!(
            registry.register(2, relative, &context(), None).data["code"],
            "invalid_request"
        );
        assert!(registry.policies.is_empty());
        assert_eq!(
            registry.register(3, registration(), &context(), None).data["generation"],
            1
        );
    }

    #[test]
    fn registration_capacity_is_reclaimed_without_resetting_generations() {
        let mut registry = registry();
        for expected in 1..=MAX_REGISTERED_POLICIES as u64 {
            assert_eq!(
                registry
                    .register(expected, registration(), &context(), None)
                    .data["generation"],
                expected
            );
        }
        assert_eq!(
            registry
                .register(200, registration(), &context(), None)
                .data["code"],
            "registry_full"
        );
        registry.policies.remove(&1);
        assert_eq!(
            registry
                .register(201, registration(), &context(), None)
                .data["generation"],
            MAX_REGISTERED_POLICIES as u64 + 1
        );
    }

    #[test]
    fn both_project_layers_can_only_tighten_the_selected_source() {
        let mut registry = registry();
        let mut request = registration();
        request.source = Some("schema=1\n[limits]\nmax_output_bytes=4096\n".into());
        request.project = Some("schema=1\n[limits]\nmax_output_bytes=512\n".into());
        let accepted = registry.register(
            1,
            request,
            &context(),
            Some("schema=1\n[limits]\nmax_output_bytes=1024\n"),
        );
        assert_eq!(accepted.data["snapshot"]["limits"]["max_output_bytes"], 512);
        let mut request = registration();
        request.source = Some("schema=1\n[limits]\nmax_output_bytes=4096\n".into());
        request.project = Some("schema=1\n[limits]\nmax_output_bytes=2048\n".into());
        assert_eq!(
            registry
                .register(
                    2,
                    request,
                    &context(),
                    Some("schema=1\n[limits]\nmax_output_bytes=1024\n")
                )
                .data["code"],
            "policy_rejected"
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
