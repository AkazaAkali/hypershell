use crate::{job::Job, spawn, LaunchRequest};
use mxc_sdk::v1::WaitResult;
use std::{
    io::{self, Read, Write},
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
    thread,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const REQUEST_MAX: u64 = 8 * 1024 * 1024;
// The initial word is the workload PID. Zero introduces a bounded diagnostic.
pub(crate) const LAUNCH_ERROR_PID: u32 = 0;
pub(crate) const LAUNCH_ERROR_MAX: usize = 4096;

pub(crate) fn start(
    job: &Job,
    launch: &LaunchRequest,
    stdin: &Option<Vec<u8>>,
) -> io::Result<Child> {
    let payload = serde_json::to_vec(launch)?;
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
    // The helper waits for the framed request, task input and EOF before launch.
    let mut input = helper.stdin.take().expect("launcher stdin is piped");
    let stdin = stdin.clone();
    thread::spawn(move || {
        let result = input
            .write_all(&(payload.len() as u32).to_le_bytes())
            .and_then(|()| input.write_all(&payload));
        if result.is_ok() {
            if let Some(stdin) = stdin {
                let _ = input.write_all(&stdin);
            }
        }
    });
    Ok(helper)
}

pub fn run_helper() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length);
    if u64::from(length) >= REQUEST_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MXC launch request is too large",
        ));
    }
    let mut data = vec![0; length as usize];
    input.read_exact(&mut data)?;
    let request: LaunchRequest = serde_json::from_slice(&data)?;
    let mut payload = Vec::new();
    const INPUT_MAX: u64 = 10 * 1024 * 1024;
    input.take(INPUT_MAX + 1).read_to_end(&mut payload)?;
    if payload.len() as u64 > INPUT_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MXC stdin is too large",
        ));
    }
    let mut child = match spawn(&request) {
        Ok(child) => child,
        Err(error) => {
            let message = error.to_string();
            let bytes = message.as_bytes();
            let mut output = io::stdout().lock();
            output.write_all(&LAUNCH_ERROR_PID.to_le_bytes())?;
            output.write_all(&bytes[..bytes.len().min(LAUNCH_ERROR_MAX)])?;
            return output.flush();
        }
    };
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
    if let Some(mut pipe) = child.take_stdin() {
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
