//! One-use Python workers executed through the native Linux launch plan.

use crate::enforcement::{sealed_bytes, LaunchError, LaunchSpec};
use hypershell_core::{execution::PythonJob, protocol::MAX_FRAME_BYTES};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    ffi::CString,
    fs::File,
    io::{self, Read},
    os::{
        fd::{AsRawFd, OwnedFd, RawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path},
};

pub(crate) const INTERPRETER: &str = "/usr/bin/python3";
const BOOTSTRAP: &str = include_str!("worker_bootstrap.py");
const REVISION: &str = "python-worker-v1";
// The public frame bounds caller data. This additional allowance covers the
// effective environment captured before launch, which is hex encoded.
const MAX_PACKET: usize = MAX_FRAME_BYTES + 4 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct WorkerPacket {
    descriptor: OwnedFd,
    interpreter: InterpreterIdentity,
    _interpreter_pin: File,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct InterpreterIdentity {
    device: u64,
    inode: u64,
}

impl InterpreterIdentity {
    pub(crate) fn matches(self, stat: &libc::stat) -> bool {
        // A private user namespace may present the trusted host owner as
        // overflow UID. The parent verifies ownership on the pinned inode.
        stat.st_dev == self.device && stat.st_ino == self.inode && stat.st_mode & 0o022 == 0
    }
}

#[derive(Serialize)]
struct Payload<'a> {
    job: &'a PythonJob,
    environment: Vec<(String, String)>,
    workspace: Option<String>,
}

impl WorkerPacket {
    pub(crate) fn new(
        job: &PythonJob,
        environment: &[CString],
        workspace: &Path,
    ) -> Result<Self, LaunchError> {
        let (interpreter, interpreter_pin) = verify_interpreter()?;
        let environment = environment
            .iter()
            .map(|value| {
                let bytes = value.as_bytes();
                let split = bytes
                    .iter()
                    .position(|byte| *byte == b'=')
                    .ok_or_else(|| invalid("invalid prepared Worker environment"))?;
                Ok((hex(&bytes[..split]), hex(&bytes[split + 1..])))
            })
            .collect::<Result<_, LaunchError>>()?;
        let payload = Payload {
            job,
            environment,
            workspace: (!workspace.as_os_str().is_empty())
                .then(|| hex(workspace.as_os_str().as_bytes())),
        };
        let packet = serde_json::to_vec(&payload).map_err(io::Error::other)?;
        if packet.len() > MAX_PACKET {
            return Err(invalid("Python Worker packet exceeds the input limit"));
        }
        Ok(Self {
            descriptor: sealed_bytes(&packet)?,
            interpreter,
            _interpreter_pin: interpreter_pin,
        })
    }

    pub(crate) fn fd(&self) -> RawFd {
        self.descriptor.as_raw_fd()
    }

    pub(crate) fn interpreter(&self) -> InterpreterIdentity {
        self.interpreter
    }
}

pub(crate) fn launch_spec(job: &PythonJob) -> Result<LaunchSpec, LaunchError> {
    validate(job)?;
    Ok(LaunchSpec::new([
        INTERPRETER,
        "-I", // Exclude user Python paths and ignore Python startup environment.
        "-S", // Never import site or execute .pth code during bootstrap.
        "-B", // Do not leave import cache files behind in the workspace.
        "-u",
        "-X",
        "utf8",
        "-c",
        BOOTSTRAP,
    ]))
}

fn verify_interpreter() -> Result<(InterpreterIdentity, File), LaunchError> {
    let mut file = match File::open(INTERPRETER) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(LaunchError::ExecutableNotFound);
        }
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(invalid(
            "the Python Worker interpreter must be a root-owned, non-writable executable",
        ));
    }
    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic)?;
    if magic != *b"\x7fELF" || metadata.mode() & 0o111 == 0 {
        return Err(invalid(
            "the Python Worker interpreter must be a native executable",
        ));
    }
    Ok((
        InterpreterIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        },
        file,
    ))
}

pub(crate) fn definition() -> Value {
    json!({
        "mode": "fresh_python_worker",
        "interpreter": INTERPRETER,
        "revision": REVISION,
        "bootstrap_digest": blake3::hash(BOOTSTRAP.as_bytes()).to_hex().to_string(),
        "packet": "sealed_memfd",
        "warm_template": false,
    })
}

fn invalid(message: &str) -> LaunchError {
    LaunchError::InvalidPlan(message.into())
}

fn validate(job: &PythonJob) -> Result<(), LaunchError> {
    match job {
        PythonJob::Code { code } if code.len() > MAX_FRAME_BYTES => {
            Err(invalid("Python Worker code exceeds the input limit"))
        }
        PythonJob::Code { code } if code.as_bytes().contains(&0) => {
            Err(invalid("Python Worker code contains a NUL byte"))
        }
        PythonJob::Path { path }
            if !path.is_absolute()
                || path.to_str().is_none()
                || path.as_os_str().as_bytes().contains(&0)
                || path.components().any(|part| part == Component::ParentDir) =>
        {
            Err(invalid(
                "Python Worker path must be absolute UTF-8 without NUL or parent traversal",
            ))
        }
        PythonJob::Call { function, .. }
            if !function
                .split_once(':')
                .is_some_and(|(module, name)| qualified(module) && qualified(name)) =>
        {
            Err(invalid(
                "Python Worker call must name module:qualified_function",
            ))
        }
        _ => Ok(()),
    }
}

fn qualified(name: &str) -> bool {
    name.split('.').all(|part| {
        let mut bytes = part.bytes();
        bytes
            .next()
            .is_some_and(|byte| byte == b'_' || byte.is_ascii_alphabetic())
            && bytes.all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
    })
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 15) as usize] as char);
    }
    encoded
}
