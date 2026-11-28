use crate::{job::Job, spawn, LaunchRequest};
use mxc_sdk::v1::WaitResult;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
    thread,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const REQUEST_MAX: u64 = 8 * 1024 * 1024;

#[derive(Serialize)]
struct RequestRef<'a> {
    launch: &'a LaunchRequest,
    stdin: &'a Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    launch: LaunchRequest,
    stdin: Option<Vec<u8>>,
}

pub(crate) fn start(
    job: &Job,
    launch: &LaunchRequest,
    stdin: &Option<Vec<u8>>,
) -> io::Result<Child> {
    let payload = serde_json::to_vec(&RequestRef { launch, stdin })?;
    if payload.len() as u64 >= REQUEST_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MXC launch request is too large",
        ));
    }
    let mut helper = Command::new(std::env::current_exe()?)
        .arg("--__hypershell-mxc")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Err(error) = job.assign(&helper) {
        let _ = helper.kill();
        let _ = helper.wait();
        return Err(error);
    }
    // The helper waits for the entire request and EOF before creating a process.
    let mut input = helper.stdin.take().expect("launcher stdin is piped");
    thread::spawn(move || {
        let _ = input.write_all(&payload);
    });
    Ok(helper)
}

pub fn run_helper() -> io::Result<()> {
    let mut data = Vec::new();
    io::stdin().take(REQUEST_MAX + 1).read_to_end(&mut data)?;
    if data.len() as u64 > REQUEST_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MXC launch request is too large",
        ));
    }
    let request: Request = serde_json::from_slice(&data)?;
    drop(data);
    let mut child = spawn(&request.launch)?;
    let mut stdout = child
        .take_stdout()
        .ok_or_else(|| io::Error::other("missing workload stdout"))?;
    let mut stderr = child
        .take_stderr()
        .ok_or_else(|| io::Error::other("missing workload stderr"))?;
    {
        let mut output = io::stdout().lock();
        output.write_all(&child.id().to_le_bytes())?;
        output.flush()?;
    }
    let stdout = thread::spawn(move || io::copy(&mut stdout, &mut io::stdout()));
    let stderr = thread::spawn(move || io::copy(&mut stderr, &mut io::stderr()));
    if let (Some(mut pipe), Some(payload)) = (child.take_stdin(), request.stdin) {
        thread::spawn(move || {
            let _ = pipe.write_all(&payload);
        });
    }
    let outcome = child.wait()?;
    drop(child);
    for stream in [stdout, stderr] {
        stream
            .join()
            .map_err(|_| io::Error::other("MXC output relay panicked"))??;
    }
    match outcome {
        WaitResult::Exited(code) => std::process::exit(code),
        WaitResult::TimedOut => std::process::exit(124),
    }
}
