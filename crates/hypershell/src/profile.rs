//! CLI-owned profile discovery. Project files are always untrusted overlays.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use hypershell_core::policy::{CompileContext, PolicyCompiler, PolicyError, PolicySnapshot, DEFAULT_PROFILE};
use serde::Serialize;

#[cfg(target_os = "linux")]
pub const BUILTINS: &[(&str, &str)] = &[
    ("default", include_str!("../../../profiles/default.toml")),
    (
        DEFAULT_PROFILE,
        include_str!("../../../profiles/python-code.toml"),
    ),
    (
        "agent-base",
        include_str!("../../../profiles/agent-base.toml"),
    ),
    ("hermes", include_str!("../../../profiles/hermes.toml")),
    ("openclaw", include_str!("../../../profiles/openclaw.toml")),
    (
        "jiuwen-swarm",
        include_str!("../../../profiles/jiuwen-swarm.toml"),
    ),
];

#[cfg(target_os = "macos")]
pub const BUILTINS: &[(&str, &str)] = &[
    (
        "default",
        include_str!("../../../profiles/macos/python-code.toml"),
    ),
    (
        DEFAULT_PROFILE,
        include_str!("../../../profiles/macos/python-code.toml"),
    ),
];

#[derive(Default)]
pub struct Options {
    pub workspace: Option<PathBuf>,
    pub job_scratch: Option<PathBuf>,
    pub project: Option<PathBuf>,
}

#[derive(Debug)]
pub enum Error {
    Rejected(String),
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<PolicyError> for Error {
    fn from(error: PolicyError) -> Self {
        if error.is_io() {
            Self::Io(io::Error::other(error))
        } else {
            Self::Rejected(error.to_string())
        }
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
#[derive(Serialize)]
pub struct Entry {
    pub name: String,
    pub origin: &'static str,
    pub warnings: Vec<&'static str>,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn warnings(name: &str) -> Vec<&'static str> {
    match name {
        "hermes" | "openclaw" => {
            vec!["Uncertified placeholder: Agent compatibility and private paths have not been measured."]
        }
        "jiuwen-swarm" => vec!["JiuwenSwarm --help only has been measured; non-production profile. Full sessions, model APIs and tools remain unverified."],
        _ => vec![],
    }
}

fn user_directory() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|path| Path::new(path).is_absolute())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .map(|config| config.join("hypershell/profiles"))
}

fn is_explicit_path(selector: &OsStr) -> bool {
    let path = Path::new(selector);
    path.is_absolute()
        || path.components().count() > 1
        || path.extension() == Some(OsStr::new("toml"))
}

fn safe_name(selector: &OsStr) -> Result<&str, Error> {
    selector
        .to_str()
        .filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        })
        .ok_or_else(|| Error::Rejected("profile name must use letters, digits, '-' or '_'".into()))
}

fn builtin_source(name: &str, source: &str) -> String {
    // AArch64 uses /lib for its loader. Only these trusted builtins select
    // native system paths; explicit/user profiles retain every requested path.
    if cfg!(target_arch = "aarch64") && matches!(name, "python-code" | "agent-base") {
        source.replace(", \"/lib64\"", "")
    } else {
        source.into()
    }
}

pub fn source(selector: &OsStr) -> Result<(String, String, &'static str), Error> {
    if let Some((name, source)) = BUILTINS.iter().find(|(name, _)| selector == *name) {
        return Ok(((*name).into(), builtin_source(name, source), "builtin"));
    }
    if is_explicit_path(selector) {
        let path = Path::new(selector);
        let source = std::fs::read_to_string(path)?;
        return Ok((path.display().to_string(), source, "explicit"));
    }
    let name = safe_name(selector)?;
    if let Some(directory) = user_directory() {
        let path = directory.join(format!("{name}.toml"));
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                // Names in the user registry cannot select project files via
                // symlinks. Only explicit caller-selected paths may do that.
                let root = std::fs::canonicalize(&directory)?;
                let resolved = std::fs::canonicalize(&path)?;
                if !resolved.starts_with(&root) {
                    return Err(Error::Rejected(
                        "user profile symlink escapes its registry".into(),
                    ));
                }
                return Ok((name.into(), std::fs::read_to_string(resolved)?, "user"));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::Rejected(format!(
        "unknown profile {name:?}; choose a registered profile or an explicit path"
    )))
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn list() -> Result<Vec<Entry>, Error> {
    let mut entries = BTreeMap::new();
    for (name, _) in BUILTINS {
        entries.insert(
            (*name).to_owned(),
            Entry {
                name: (*name).to_owned(),
                origin: "builtin",
                warnings: warnings(name),
            },
        );
    }
    if let Some(directory) = user_directory() {
        let files = match std::fs::read_dir(directory) {
            Ok(files) => Some(files),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(files) = files {
            for file in files {
                let file = file?;
                let path = file.path();
                if path.extension() != Some(OsStr::new("toml")) || !file.file_type()?.is_file() {
                    continue;
                }
                if let Some(name) = path.file_stem().and_then(OsStr::to_str) {
                    if safe_name(OsStr::new(name)).is_ok() {
                        entries.entry(name.to_owned()).or_insert_with(|| Entry {
                            name: name.into(),
                            origin: "user",
                            warnings: vec![],
                        });
                    }
                }
            }
        }
    }
    Ok(entries.into_values().collect())
}

fn absolute(path: PathBuf, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    }
}

pub fn setup(options: &Options) -> Result<(PolicyCompiler, CompileContext, Option<String>), Error> {
    let cwd = std::env::current_dir()?;
    let workspace = absolute(
        options.workspace.clone().unwrap_or_else(|| cwd.clone()),
        &cwd,
    );
    let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
        Error::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "HOME is required for profile expansion",
        ))
    })?;
    #[cfg(target_os = "linux")]
    let uid = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self")?.uid()
    };
    #[cfg(not(target_os = "linux"))]
    let uid = unsafe { libc::geteuid() };
    let context = CompileContext {
        workspace,
        job_scratch: absolute(
            options.job_scratch.clone().unwrap_or_else(|| {
                std::env::temp_dir().join(format!("hypershell-check-{}", std::process::id()))
            }),
            &cwd,
        ),
        home,
        uid,
    };
    let project_path = options
        .project
        .clone()
        .unwrap_or_else(|| cwd.join("hypershell.toml"));
    let project = match std::fs::read_to_string(&project_path) {
        Ok(source) => Some(source),
        Err(error) if error.kind() == io::ErrorKind::NotFound && options.project.is_none() => {
            // A dangling project symlink is an IO failure, not a missing overlay.
            match std::fs::symlink_metadata(&project_path) {
                Err(missing) if missing.kind() == io::ErrorKind::NotFound => None,
                _ => return Err(error.into()),
            }
        }
        Err(error) => return Err(error.into()),
    };
    let mut compiler = PolicyCompiler::new(user_directory());
    for (name, source) in BUILTINS {
        compiler
            .register_builtin(name, &builtin_source(name, source))
            .map_err(Error::from)?;
    }
    Ok((compiler, context, project))
}

pub fn load(selector: Option<&OsStr>, options: &Options) -> Result<PolicySnapshot, Error> {
    let (mut compiler, context, project) = setup(options)?;
    let selector = selector.unwrap_or_else(|| OsStr::new(DEFAULT_PROFILE));
    // Read chosen files here so filesystem failures retain exit code 125.
    let (name, source, _) = source(selector)?;
    compiler
        .compile_source(&name, &source, &context, project.as_deref())
        .map_err(Error::from)
}
