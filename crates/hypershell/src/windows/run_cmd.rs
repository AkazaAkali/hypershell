//! Windows foreground execution through the shared runtime.

use crate::{audit::Audit, platform, profile, run_diagnostics};
use hypershell_core::execution::{ExecutionBackend, ExecutionError, JobSpec, TerminationReason};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    os::windows::io::AsRawHandle,
    path::Path,
    process::ExitCode,
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::ERROR_INVALID_HANDLE,
    Globalization::{MultiByteToWideChar, CP_OEMCP},
    System::Console::{GetConsoleMode, SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT},
};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

pub(crate) struct InterruptibleWriter(Box<dyn Write>);

impl InterruptibleWriter {
    pub(crate) fn new(fd: i32) -> io::Result<Self> {
        match fd {
            1 => Ok(Self(Box::new(io::stdout()))),
            2 => Ok(Self(Box::new(io::stderr()))),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid output stream",
            )),
        }
    }
}

impl Write for InterruptibleWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

unsafe extern "system" fn console_interrupt(event: u32) -> i32 {
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        INTERRUPTED.store(true, Ordering::Release);
        1
    } else {
        0
    }
}

pub(crate) struct SignalHandlers(bool);
impl SignalHandlers {
    pub(crate) fn install() -> io::Result<Self> {
        INTERRUPTED.store(false, Ordering::Release);
        // SAFETY: the static callback only touches an atomic.
        if unsafe { SetConsoleCtrlHandler(Some(console_interrupt), 1) } != 0 {
            return Ok(Self(true));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_INVALID_HANDLE as i32) {
            return Ok(Self(false));
        }
        Err(error)
    }
    pub(crate) fn restore(&mut self) -> io::Result<()> {
        // SAFETY: remove the same callback installed above.
        if self.0 && unsafe { SetConsoleCtrlHandler(Some(console_interrupt), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        self.0 = false;
        Ok(())
    }
}
impl Drop for SignalHandlers {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}
pub(crate) fn interrupted_signal() -> i32 {
    if INTERRUPTED.load(Ordering::Acquire) {
        2
    } else {
        0
    }
}

fn decode_legacy_output(bytes: &[u8], code_page: u32) -> io::Result<String> {
    let len = i32::try_from(bytes.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "console output exceeds Win32 size limit",
        )
    })?;
    // SAFETY: the input slice is readable for len bytes. A null output queries the size.
    let needed =
        unsafe { MultiByteToWideChar(code_page, 0, bytes.as_ptr(), len, ptr::null_mut(), 0) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut wide = vec![0; needed as usize];
    // SAFETY: wide is writable for the requested number of UTF-16 code units.
    let written = unsafe {
        MultiByteToWideChar(code_page, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), needed)
    };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&wide[..written as usize]))
}

struct WorkloadOutput<W> {
    writer: W,
    console_code_page: Option<u32>,
    pending: Vec<u8>,
}

impl<W: Write> WorkloadOutput<W> {
    fn new(writer: W) -> Self
    where
        W: AsRawHandle,
    {
        let mut mode = 0;
        // SAFETY: the stream supplies the handle and mode is a writable DWORD.
        let console = unsafe { GetConsoleMode(writer.as_raw_handle(), &mut mode) } != 0;
        Self {
            writer,
            console_code_page: console.then_some(CP_OEMCP),
            pending: Vec::new(),
        }
    }

    fn write(&mut self, bytes: &[u8], eof: bool) -> io::Result<()> {
        if let Some(code_page) = self.console_code_page {
            let mut joined = std::mem::take(&mut self.pending);
            let bytes = if joined.is_empty() {
                bytes
            } else {
                joined.extend_from_slice(bytes);
                &joined
            };
            match std::str::from_utf8(bytes) {
                Ok(_) => self.writer.write_all(bytes)?,
                Err(error) if !eof && error.error_len().is_none() => {
                    // A pipe read can split a UTF-8 scalar. Defer only its last 1–3 bytes.
                    let (valid, tail) = bytes.split_at(error.valid_up_to());
                    self.pending.extend_from_slice(tail);
                    self.writer.write_all(valid)?;
                }
                Err(_) => {
                    // Tools such as cmd.exe can write OEM bytes, including at EOF.
                    let text = decode_legacy_output(bytes, code_page)?;
                    self.writer.write_all(text.as_bytes())?;
                }
            }
        } else {
            self.writer.write_all(bytes)?;
        }
        self.writer.flush()
    }
}

pub fn run(
    selector: Option<&OsStr>,
    options: &profile::Options,
    cwd: Option<&Path>,
    stdin: bool,
    workspace_defaulted: bool,
    argv: Vec<OsString>,
    audit_log: Option<&Path>,
) -> io::Result<ExitCode> {
    let snapshot = match profile::prepare(selector, options, true, cwd) {
        Ok(snapshot) => snapshot,
        Err(profile::Error::Io(error)) => return Err(error),
        Err(profile::Error::Rejected(error)) => {
            let hint = if workspace_defaulted
                && options
                    .workspace
                    .as_deref()
                    .and_then(Path::to_str)
                    .is_some_and(|workspace| error.contains(workspace))
            {
                " (--workspace defaulted to the current directory; pass --workspace to choose another)"
            } else {
                ""
            };
            eprintln!("hypershell: profile rejected: {error}{hint}");
            return Ok(ExitCode::from(126));
        }
    };
    let mut job = JobSpec::new(Arc::new(snapshot), argv);
    job.timeout = options.timeout_ms.map(Duration::from_millis);
    job.resources = options.resources;
    job.max_output_bytes = options.max_output_bytes;
    let output = if job.snapshot.backend() == "windows.legacy" {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        job.forward_output = Some(tx);
        Some(rx)
    } else {
        None
    };
    if stdin {
        const LIMIT: usize = 1024 * 1024;
        let mut bytes = Vec::new();
        io::stdin()
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "stdin exceeds 1 MiB",
            ));
        }
        job.stdin = Some(bytes);
    }
    let mut signals = SignalHandlers::install()?;
    let mut audit = Audit::for_policy(&job.snapshot, audit_log, true)?;
    let (runtime, _, probe) = platform::runtime_for(&job.snapshot)?;
    let result = (|| {
        let prepared = match runtime.prepare(&job) {
            Ok(prepared) => prepared,
            Err(error) => {
                audit.policy("run", &job.snapshot, &probe, None, Some(&error))?;
                run_diagnostics::write_execution_failure(&mut io::stderr().lock(), &error)?;
                return Ok(ExitCode::from(error.exit_code() as u8));
            }
        };
        if let Err(error) = audit.policy(
            "run",
            &job.snapshot,
            &probe,
            Some((
                prepared.enforcement_report(),
                prepared.policy_hash(),
                prepared.id(),
                prepared.expansion(),
            )),
            None,
        ) {
            prepared.discard().map_err(io::Error::other)?;
            return Err(error);
        }
        if interrupted_signal() != 0 {
            prepared.discard().map_err(io::Error::other)?;
            return Ok(ExitCode::from(130));
        }
        let details = &prepared.enforcement_report().details;
        if let Some(warnings) = details["filesystem_deny_glob_warnings"].as_array() {
            let mut stderr = io::stderr().lock();
            for warning in warnings.iter().filter_map(serde_json::Value::as_str) {
                let _ = writeln!(stderr, "hypershell: warning: {warning}");
            }
        }
        let timeout = prepared.effective_timeout();
        let handle = runtime.execute(prepared).map_err(io::Error::other)?;
        let mut stdout = WorkloadOutput::new(io::stdout());
        let mut stderr = WorkloadOutput::new(io::stderr());
        let mut drain = || -> io::Result<()> {
            use hypershell_core::backend::OutputStream;
            if let Some(rx) = &output {
                for (stream, bytes) in rx.try_iter().take(64) {
                    match stream {
                        OutputStream::Stdout => stdout.write(&bytes, false)?,
                        OutputStream::Stderr => stderr.write(&bytes, false)?,
                    }
                }
            }
            Ok(())
        };
        let mut cancellation_requested = false;
        let result = loop {
            drain()?;
            if !cancellation_requested && interrupted_signal() != 0 {
                runtime
                    .terminate(handle.id(), TerminationReason::Killed)
                    .map_err(io::Error::other)?;
                cancellation_requested = true;
            }
            match runtime.wait(&handle, Duration::from_millis(50)) {
                Err(ExecutionError::WaitTimeout) => continue,
                outcome => break outcome.map_err(io::Error::other)?,
            }
        };
        audit.exited(&job.snapshot, &result, timeout)?;
        if output.is_some() {
            drain()?;
            stdout.write(&[], true)?;
            stderr.write(&[], true)?;
        } else {
            stdout.write(&result.stdout, true)?;
            stderr.write(&result.stderr, true)?;
        }
        run_diagnostics::write_termination(&mut io::stderr().lock(), &result)?;
        let code = if cancellation_requested {
            130
        } else {
            cli_exit_status(result.exit_code)
        };
        Ok(ExitCode::from(code))
    })();
    runtime.shutdown().map_err(io::Error::other)?;
    signals.restore()?;
    result
}

#[cfg(test)]
mod tests {
    use super::{decode_legacy_output, WorkloadOutput};

    fn console(code_page: u32) -> WorkloadOutput<Vec<u8>> {
        WorkloadOutput {
            writer: Vec::new(),
            console_code_page: Some(code_page),
            pending: Vec::new(),
        }
    }

    #[test]
    fn streams_utf8_across_every_byte_boundary() {
        let mut out = console(437);
        let text = "前缀中文🙂\r\n";
        for (i, byte) in text.as_bytes().iter().enumerate() {
            out.write(&[*byte], false).unwrap();
            let end = i + 1 - out.pending.len();
            assert_eq!(out.writer, &text.as_bytes()[..end]);
            assert_eq!(out.pending.is_empty(), text.is_char_boundary(i + 1));
        }
        out.write(&[], true).unwrap();
        assert_eq!(out.writer, text.as_bytes());
    }

    #[test]
    fn interleaved_streams_keep_separate_utf8_tails() {
        let mut stdout = console(437);
        let mut stderr = console(437);
        let chinese = "中".as_bytes();
        let emoji = "🙂".as_bytes();
        stdout.write(b"out:\xe4", false).unwrap();
        stderr.write(&emoji[..3], false).unwrap();
        assert_eq!(stdout.writer, b"out:");
        assert!(stderr.writer.is_empty());
        stdout.write(&chinese[1..], false).unwrap();
        stderr.write(&emoji[3..], false).unwrap();
        assert_eq!(stdout.writer, "out:中".as_bytes());
        assert_eq!(stderr.writer, emoji);
    }

    #[test]
    fn invalid_utf8_falls_back_to_oem_including_pending_bytes() {
        let mut out = console(936);
        out.write(b"\xd6", false).unwrap();
        out.write(b"\xd0\xce\xc4", false).unwrap();
        assert_eq!(out.writer, "中文".as_bytes());
        assert!(out.pending.is_empty());
        out.write("🙂".as_bytes(), false).unwrap();
        assert_eq!(out.writer, "中文🙂".as_bytes());
    }

    #[test]
    fn eof_decodes_incomplete_tail_as_oem_once() {
        let mut out = console(437);
        out.write(b"prefix:\xe4\xb8", false).unwrap();
        assert_eq!(out.writer, b"prefix:");
        out.write(&[], true).unwrap();
        out.write(&[], true).unwrap();
        let tail = decode_legacy_output(b"\xe4\xb8", 437).unwrap();
        assert_eq!(out.writer, format!("prefix:{tail}").as_bytes());
    }

    #[test]
    fn complete_output_uses_whole_buffer_oem_fallback() {
        let mut out = console(437);
        let bytes = b"\xc3\xa9\xe4";
        out.write(bytes, true).unwrap();
        let expected = decode_legacy_output(bytes, 437).unwrap();
        assert_eq!(out.writer, expected.as_bytes());
    }

    #[test]
    fn redirected_output_passes_binary_chunks_through_immediately() {
        let mut out = WorkloadOutput {
            writer: Vec::new(),
            console_code_page: None,
            pending: Vec::new(),
        };
        out.write(b"\0\xe4\xb8", false).unwrap();
        assert_eq!(out.writer, b"\0\xe4\xb8");
        out.write(b"\xad\xff\xf0", false).unwrap();
        out.write(&[], true).unwrap();
        assert_eq!(out.writer, b"\0\xe4\xb8\xad\xff\xf0");
    }

    #[test]
    fn decodes_cp936_workload_output() {
        assert_eq!(
            decode_legacy_output(b"\xc4\xbf\xc2\xbc\r\n", 936).unwrap(),
            "目录\r\n"
        );
    }
}

// ExitCode stores only eight bits. Preserve a failure even when the Windows
// process exit status has a zero low byte (for example, 0xffff0000).
fn cli_exit_status(status: i32) -> u8 {
    let code = status as u8;
    if status != 0 && code == 0 {
        1
    } else {
        code
    }
}

#[cfg(test)]
mod exit_status_tests {
    use super::cli_exit_status;

    #[test]
    fn nonzero_windows_status_never_becomes_success() {
        assert_eq!(cli_exit_status(0), 0);
        assert_eq!(cli_exit_status(125), 125);
        assert_eq!(cli_exit_status(256), 1);
        assert_eq!(cli_exit_status(0xffff0000u32 as i32), 1);
    }
}
