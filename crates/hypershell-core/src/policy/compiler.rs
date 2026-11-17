use super::{
    source::{self, Document},
    *,
};
use std::{
    fs,
    path::{Component, Path},
};

impl PolicyCompiler {
    pub(crate) fn load(&self, name: &str) -> Result<String, PolicyError> {
        source::validate_name(name)?;
        if let Some(text) = self.builtins.get(name) {
            return Ok(text.clone());
        }
        let dir = self
            .user_dir
            .as_ref()
            .ok_or_else(|| invalid(format!("unknown profile {name}")))?;
        let path = dir.join(format!("{name}.toml"));
        // Registry names cannot turn into project-file or path references, and
        // a symlink in the user registry cannot escape that trusted directory.
        let root = canonical(dir)?;
        let resolved = canonical(&path)?;
        if !resolved.starts_with(&root) {
            return Err(invalid("user profile symlink escapes its registry"));
        }
        fs::read_to_string(&resolved).map_err(|source| PolicyError::Io {
            path: resolved,
            source,
        })
    }

    pub(super) fn compile_impl(
        &mut self,
        name: &str,
        text: &str,
        context: &CompileContext,
        project: Option<&str>,
        cli: Option<&str>,
    ) -> Result<PolicySnapshot, PolicyError> {
        let context = CompileContext {
            workspace: canonical(&context.workspace)?,
            job_scratch: canonical(&context.job_scratch)?,
            home: canonical(&context.home)?,
            uid: context.uid,
        };
        let mut stack = Vec::new();
        let mut snapshot = self.resolve(name, text, &context, &mut stack)?;
        for (label, overlay) in [("project", project), ("CLI", cli)] {
            if let Some(text) = overlay {
                let doc = source::parse(text)?;
                if let Some(parent) = &doc.extends {
                    // Replacing the selected baseline via an untrusted overlay
                    // has subtle inheritance implications. Only an explicit
                    // reference to that exact selected registry name is valid.
                    if parent != name && parent != &snapshot.profile_name {
                        return Err(invalid(format!(
                            "{label} overlay cannot replace the selected base profile {name}"
                        )));
                    }
                    self.load(parent)?;
                }
                if doc
                    .name
                    .as_deref()
                    .is_some_and(|n| n != snapshot.profile_name)
                {
                    return Err(invalid(format!(
                        "{label} overlay cannot rename the selected profile"
                    )));
                }
                apply(&mut snapshot, doc, &context, true, false)?;
            }
        }
        // These defaults apply to custom and inherited policies alike. They
        // are real deny inputs before normalization/hash, never a report-only
        // promise that Landlock could enforce an exclusion inside a wide root.
        let default_denies = expand_set(
            vec![
                "/var/run/docker.sock".into(),
                "/run/docker.sock".into(),
                "/run/user/{uid}/bus".into(),
            ],
            &context,
        )?;
        snapshot.fs.deny = union(&snapshot.fs.deny, &default_denies);
        normalize_fs(&mut snapshot.fs)?;
        let mut canonical_content = toml::Value::try_from(&snapshot)
            .map_err(|e| invalid(format!("cannot canonicalize policy: {e}")))?;
        let table = canonical_content
            .as_table_mut()
            .expect("snapshot is a TOML table");
        table.remove("generation");
        table.remove("profile_hash");
        table.remove("enforcement");
        let canonical_toml = toml::to_string(&canonical_content)
            .map_err(|e| invalid(format!("cannot canonicalize policy: {e}")))?;
        snapshot.profile_hash = blake3::hash(canonical_toml.as_bytes()).to_hex().to_string();
        let next = self
            .next_generation
            .checked_add(1)
            .ok_or_else(|| invalid("policy generation exhausted"))?;
        snapshot.generation = self.next_generation;
        self.next_generation = next;
        Ok(snapshot)
    }

    fn resolve(
        &self,
        name: &str,
        text: &str,
        context: &CompileContext,
        stack: &mut Vec<String>,
    ) -> Result<PolicySnapshot, PolicyError> {
        if stack.len() >= 64 {
            return Err(invalid("profile inheritance depth exceeds 64"));
        }
        if stack.iter().any(|entry| entry == name) {
            return Err(invalid(format!(
                "cyclic profile extends: {} -> {name}",
                stack.join(" -> ")
            )));
        }
        stack.push(name.into());
        let doc = source::parse(text)?;
        let root = doc.extends.is_none();
        let mut snapshot = if let Some(parent) = &doc.extends {
            let inherited = self.load(parent)?;
            self.resolve(parent, &inherited, context, stack)?
        } else {
            PolicySnapshot {
                schema: 1,
                generation: 0,
                profile_name: name.into(),
                profile_hash: String::new(),
                requirements: CapabilityRequirements {
                    abi_required: 1,
                    landlock: LandlockMode::Auto,
                    net_mode: NetMode::None,
                    supervisor_required: false,
                    degrade_allow: vec![],
                },
                fs: FsPolicy {
                    readonly: vec![],
                    writable: vec![],
                    deny: vec![],
                    tmp: TmpMode::Private,
                    backend: FsBackend::Plain,
                },
                net: NetPolicy {
                    mode: NetMode::None,
                    connect_tcp: vec![],
                },
                unix: UnixPolicy {
                    mode: UnixMode::Deny,
                },
                limits: Limits {
                    max_memory: None,
                    max_processes: None,
                    max_output_bytes: None,
                    timeout_ms: None,
                },
                process: ProcessPolicy {
                    clean_env: true,
                    no_new_privs: true,
                    interactive: false,
                    cleanup_scope: None,
                    #[cfg(target_os = "macos")]
                    linux_requirements: false,
                },
                workspace_root: context.workspace.clone(),
                job_scratch_root: context.job_scratch.clone(),
                enforcement: EnforcementCompilation::Pending,
            }
        };
        snapshot.profile_name = doc.name.clone().unwrap_or_else(|| name.into());
        apply(&mut snapshot, doc, context, false, root)?;
        stack.pop();
        Ok(snapshot)
    }
}

fn apply(
    snapshot: &mut PolicySnapshot,
    doc: Document,
    context: &CompileContext,
    strict: bool,
    root: bool,
) -> Result<(), PolicyError> {
    // An untrusted overlay and an inherited profile must never broaden the
    // baseline; only the root profile may set values directly. Compute this and
    // the error label once instead of repeating `strict || !root` per field.
    let must_tighten = strict || !root;
    let scope = scope_label(strict);
    if let Some(fs) = doc.fs {
        let old_read = union(&snapshot.fs.readonly, &snapshot.fs.writable);
        if !root {
            snapshot.fs.readonly = old_read.clone();
        }
        if let Some(paths) = fs.readonly {
            let paths = expand_set(paths, context)?;
            if must_tighten {
                ensure_subset(&paths, &old_read, scope, "fs.readonly")?;
            }
            snapshot.fs.readonly = if root {
                paths
            } else {
                intersection(&old_read, &paths)
            };
        }
        if let Some(paths) = fs.writable {
            let paths = expand_set(paths, context)?;
            if must_tighten {
                ensure_subset(&paths, &snapshot.fs.writable, scope, "fs.writable")?;
            }
            snapshot.fs.writable = if root {
                paths
            } else {
                intersection(&snapshot.fs.writable, &paths)
            };
        }
        if let Some(paths) = fs.deny {
            snapshot.fs.deny = union(&snapshot.fs.deny, &expand_set(paths, context)?);
        }
        if let Some(tmp) = fs.tmp {
            if must_tighten && snapshot.fs.tmp == TmpMode::Private && tmp == TmpMode::Host {
                return Err(invalid(format!(
                    "{scope} broadens fs.tmp from private to host"
                )));
            }
            if root || tmp == TmpMode::Private {
                snapshot.fs.tmp = tmp;
            }
        }
        if let Some(backend) = fs.backend {
            if must_tighten && backend != snapshot.fs.backend {
                return Err(invalid(format!("{scope} cannot replace fs.backend")));
            }
            snapshot.fs.backend = backend;
        }
    }
    if let Some(net) = doc.net {
        let desired_mode = net.mode.unwrap_or(snapshot.net.mode);
        let mut desired_ports = net.connect_tcp.unwrap_or_else(|| {
            if desired_mode == NetMode::Restricted {
                snapshot.net.connect_tcp.clone()
            } else {
                vec![]
            }
        });
        desired_ports.sort_unstable();
        desired_ports.dedup();
        if desired_ports.contains(&0) {
            return Err(invalid("connect_tcp ports must be in 1..=65535"));
        }
        if desired_mode != NetMode::Restricted && !desired_ports.is_empty() {
            return Err(invalid("connect_tcp requires net.mode = restricted"));
        }
        if must_tighten
            && (net_rank(desired_mode) > net_rank(snapshot.net.mode)
                || (desired_mode == NetMode::Restricted
                    && snapshot.net.mode == NetMode::Restricted
                    && !desired_ports
                        .iter()
                        .all(|p| snapshot.net.connect_tcp.contains(p))))
        {
            // Inheritance must not silently clamp away an attempted widening:
            // reject it just like an untrusted overlay would.
            return Err(invalid("profile broadens network permissions"));
        }
        let mode = if root || net_rank(desired_mode) < net_rank(snapshot.net.mode) {
            desired_mode
        } else {
            snapshot.net.mode
        };
        let ports = if mode != NetMode::Restricted {
            vec![]
        } else if root || snapshot.net.mode == NetMode::Host {
            desired_ports
        } else if desired_mode == NetMode::Host {
            snapshot.net.connect_tcp.clone()
        } else {
            desired_ports
                .into_iter()
                .filter(|p| snapshot.net.connect_tcp.contains(p))
                .collect()
        };
        snapshot.net = NetPolicy {
            mode,
            connect_tcp: ports,
        };
    }
    snapshot.requirements.net_mode = snapshot.net.mode;
    if let Some(unix) = doc.unix {
        if let Some(mode) = unix.mode {
            if must_tighten && snapshot.unix.mode == UnixMode::Deny && mode == UnixMode::Host {
                return Err(invalid("profile broadens unix permissions"));
            }
            if root || mode == UnixMode::Deny {
                snapshot.unix.mode = mode;
            }
        }
    }
    if let Some(limits) = doc.limits {
        merge_limit(
            &mut snapshot.limits.max_memory,
            limits
                .max_memory
                .as_ref()
                .map(|n| source::quantity(n, true))
                .transpose()?,
            must_tighten,
            scope,
            "max_memory",
        )?;
        merge_limit(
            &mut snapshot.limits.max_processes,
            limits
                .max_processes
                .map(|n| source::positive(n, "max_processes"))
                .transpose()?,
            must_tighten,
            scope,
            "max_processes",
        )?;
        merge_limit(
            &mut snapshot.limits.max_output_bytes,
            limits
                .max_output_bytes
                .map(|n| source::positive(n, "max_output_bytes"))
                .transpose()?,
            must_tighten,
            scope,
            "max_output_bytes",
        )?;
        merge_limit(
            &mut snapshot.limits.timeout_ms,
            limits
                .timeout
                .as_ref()
                .map(|n| source::quantity(n, false))
                .transpose()?,
            must_tighten,
            scope,
            "timeout",
        )?;
    }
    #[cfg(target_os = "macos")]
    if doc.abi_required.is_some()
        || doc.landlock.is_some()
        || doc
            .process
            .as_ref()
            .is_some_and(|p| p.no_new_privs.is_some())
    {
        snapshot.process.linux_requirements = true;
    }
    if let Some(process) = doc.process {
        if let Some(scope) = process.cleanup_scope {
            if scope != "process_tree" && scope != "process_group" {
                return Err(invalid("invalid cleanup_scope"));
            }
            if strict
                && snapshot
                    .process
                    .cleanup_scope
                    .as_deref()
                    .unwrap_or("process_tree")
                    == "process_tree"
                && scope == "process_group"
            {
                return Err(invalid("overlay weakens cleanup scope"));
            }
            snapshot.process.cleanup_scope = Some(scope);
        }
        for (current, next, field) in [
            (
                &mut snapshot.process.clean_env,
                process.clean_env,
                "clean_env",
            ),
            (
                &mut snapshot.process.no_new_privs,
                process.no_new_privs,
                "no_new_privs",
            ),
        ] {
            if let Some(next) = next {
                if strict && *current && !next {
                    return Err(invalid(format!("overlay disables process.{field}")));
                }
                *current = if root { next } else { *current || next };
            }
        }
        if let Some(next) = process.interactive {
            if strict && !snapshot.process.interactive && next {
                return Err(invalid("overlay enables process.interactive"));
            }
            snapshot.process.interactive = if root {
                next
            } else {
                snapshot.process.interactive && next
            };
        }
    }
    // Hypershell always requires NNP. A policy claiming otherwise cannot launch
    // safely and is rejected rather than silently rewritten.
    if !snapshot.process.no_new_privs {
        return Err(invalid("process.no_new_privs must remain true"));
    }
    if let Some(abi) = doc.abi_required {
        if strict && abi < snapshot.requirements.abi_required {
            return Err(invalid("overlay lowers abi_required"));
        }
        snapshot.requirements.abi_required = snapshot.requirements.abi_required.max(abi);
    }
    if let Some(mode) = doc.landlock {
        // A selected root profile may explicitly disable the optional layer.
        // Inheritance and project/CLI overlays may only strengthen it; they
        // must never silently erase a required or automatic protection.
        if !root && landlock_rank(mode) < landlock_rank(snapshot.requirements.landlock) {
            return Err(invalid("profile weakens landlock mode"));
        }
        snapshot.requirements.landlock = mode;
    }
    if let Some(required) = doc.supervisor_required {
        if strict && snapshot.requirements.supervisor_required && !required {
            return Err(invalid("overlay disables supervisor_required"));
        }
        snapshot.requirements.supervisor_required |= required;
    }
    if let Some(degrade) = doc.degrade {
        if let Some(mut allow) = degrade.allow {
            allow.sort_by_key(degradation_order);
            allow.dedup();
            if strict
                && !allow
                    .iter()
                    .all(|d| snapshot.requirements.degrade_allow.contains(d))
            {
                return Err(invalid("overlay broadens degrade.allow"));
            }
            snapshot.requirements.degrade_allow = if root {
                allow
            } else {
                allow
                    .into_iter()
                    .filter(|d| snapshot.requirements.degrade_allow.contains(d))
                    .collect()
            };
        }
    }
    normalize_fs(&mut snapshot.fs)
}

fn net_rank(mode: NetMode) -> u8 {
    match mode {
        NetMode::None => 0,
        NetMode::Restricted => 1,
        NetMode::Host => 2,
    }
}

fn landlock_rank(mode: LandlockMode) -> u8 {
    match mode {
        LandlockMode::Off => 0,
        LandlockMode::Auto => 1,
        LandlockMode::Required => 2,
    }
}

fn merge_limit(
    old: &mut Option<u64>,
    next: Option<u64>,
    reject_widen: bool,
    scope: &str,
    field: &str,
) -> Result<(), PolicyError> {
    if let Some(next) = next {
        if reject_widen && old.is_some_and(|old| next > old) {
            return Err(invalid(format!("{scope} increases limits.{field}")));
        }
        *old = Some(old.map_or(next, |old| old.min(next)));
    }
    Ok(())
}

fn scope_label(strict: bool) -> &'static str {
    if strict {
        "overlay"
    } else {
        "profile"
    }
}

fn ensure_subset(
    paths: &[PathBuf],
    roots: &[PathBuf],
    scope: &str,
    field: &str,
) -> Result<(), PolicyError> {
    for path in paths {
        if !roots.iter().any(|root| path.starts_with(root)) {
            return Err(invalid(format!(
                "{scope} broadens {field}: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn union(left: &[PathBuf], right: &[PathBuf]) -> Vec<PathBuf> {
    let mut result = left.to_vec();
    result.extend_from_slice(right);
    minimize(result)
}

fn intersection(left: &[PathBuf], right: &[PathBuf]) -> Vec<PathBuf> {
    let mut result = vec![];
    for a in left {
        for b in right {
            if a.starts_with(b) {
                result.push(a.clone());
            } else if b.starts_with(a) {
                result.push(b.clone());
            }
        }
    }
    minimize(result)
}

fn minimize(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    paths.sort();
    paths.dedup();
    let mut result: Vec<PathBuf> = vec![];
    for path in paths {
        if !result.iter().any(|root| path.starts_with(root)) {
            result.push(path);
        }
    }
    result
}

fn normalize_fs(fs: &mut FsPolicy) -> Result<(), PolicyError> {
    fs.deny = minimize(std::mem::take(&mut fs.deny));
    for grants in [&mut fs.readonly, &mut fs.writable] {
        *grants = minimize(std::mem::take(grants));
        grants.retain(|path| !fs.deny.iter().any(|deny| path.starts_with(deny)));
        for grant in grants.iter() {
            if let Some(deny) = fs.deny.iter().find(|deny| deny.starts_with(grant)) {
                return Err(invalid(format!("fs.deny {} lies inside allowed root {}; Landlock cannot express an exclusion beneath an allow root", deny.display(), grant.display())));
            }
        }
    }
    // Read-write permissions already include read permissions.
    fs.readonly
        .retain(|path| !fs.writable.iter().any(|root| path.starts_with(root)));
    Ok(())
}

fn expand_set(paths: Vec<String>, context: &CompileContext) -> Result<Vec<PathBuf>, PolicyError> {
    paths
        .into_iter()
        .map(|path| expand(&path, context))
        .collect::<Result<Vec<_>, _>>()
        .map(minimize)
}

fn expand(text: &str, context: &CompileContext) -> Result<PathBuf, PolicyError> {
    if text.as_bytes().contains(&0) {
        return Err(invalid("policy paths cannot contain NUL"));
    }
    let mut expanded = text.to_owned();
    let anchor = if text == "~" || text.starts_with("~/") {
        Some(&context.home)
    } else if text == "{workspace}" || text.starts_with("{workspace}/") {
        Some(&context.workspace)
    } else if text == "{job_scratch}" || text.starts_with("{job_scratch}/") {
        Some(&context.job_scratch)
    } else if text == "{home}" || text.starts_with("{home}/") {
        Some(&context.home)
    } else {
        None
    };
    if let Some(tail) = text.strip_prefix('~') {
        if text != "~" && !text.starts_with("~/") {
            return Err(invalid("only ~ and ~/ home expansion are supported"));
        }
        expanded = format!("{}{tail}", context.home.display());
    }
    for (token, path) in [
        ("{workspace}", &context.workspace),
        ("{job_scratch}", &context.job_scratch),
        ("{home}", &context.home),
    ] {
        let replacement = path
            .to_str()
            .ok_or_else(|| invalid("compile context paths must be UTF-8"))?;
        expanded = expanded.replace(token, replacement);
    }
    expanded = expanded.replace("{uid}", &context.uid.to_string());
    if expanded.contains(['{', '}', '~']) {
        return Err(invalid(format!(
            "unresolved placeholder in policy path {text:?}"
        )));
    }
    let path = canonical(Path::new(&expanded))?;
    if anchor.is_some_and(|anchor| !path.starts_with(anchor)) {
        return Err(invalid(format!(
            "symlink escapes placeholder root in {text:?}"
        )));
    }
    Ok(path)
}

/// Resolve the longest existing ancestor, then append only absent normal path
/// components. Broken symlinks fail instead of being mistaken for absent tails.
fn canonical(path: &Path) -> Result<PathBuf, PolicyError> {
    if !path.is_absolute() {
        return Err(invalid(format!(
            "policy path must be absolute: {}",
            path.display()
        )));
    }
    let mut lexical = PathBuf::from("/");
    for part in path.components() {
        match part {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(p) => lexical.push(p),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(invalid(format!(
                    "parent traversal is forbidden in policy paths: {}",
                    path.display()
                )))
            }
        }
    }
    // Keep this standard-device grant bound to its literal name. Resolving a
    // replaced /dev/null here could silently turn a plain-backend device grant
    // into a grant for another object. Enforcement opens without symlinks and
    // checks the exact descriptor's character-device identity before add_rule.
    if lexical == Path::new("/dev/null") {
        return Ok(lexical);
    }
    let mut ancestor = lexical.clone();
    let mut missing = vec![];
    loop {
        match fs::symlink_metadata(&ancestor) {
            Ok(_) => {
                let mut resolved =
                    fs::canonicalize(&ancestor).map_err(|source| PolicyError::Io {
                        path: ancestor.clone(),
                        source,
                    })?;
                for part in missing.iter().rev() {
                    resolved.push(part);
                }
                if resolved.to_str().is_none() {
                    return Err(invalid("policy paths must be UTF-8"));
                }
                return Ok(resolved);
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                let part = ancestor
                    .file_name()
                    .ok_or_else(|| PolicyError::Io {
                        path: ancestor.clone(),
                        source,
                    })?
                    .to_owned();
                missing.push(part);
                ancestor.pop();
            }
            Err(source) => {
                return Err(PolicyError::Io {
                    path: ancestor,
                    source,
                })
            }
        }
    }
}
