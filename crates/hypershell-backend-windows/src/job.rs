//! A controller-owned lifetime boundary for Windows workload processes.

use std::{
    io,
    mem::{size_of, zeroed},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

#[derive(Debug)]
pub(crate) struct Job(OwnedHandle);

impl AsHandle for Job {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl Job {
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: null security attributes create a non-inheritable unnamed Job.
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful call returned a newly owned HANDLE.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
        // SAFETY: all-zero is a valid initial limits structure.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the Job is live and the limit structure matches its information class.
        if unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub(crate) fn assign(&self, launcher: &impl AsRawHandle) -> io::Result<()> {
        // SAFETY: both handles are live for this call.
        if unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), launcher.as_raw_handle()) }
            == 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(crate) fn terminate_and_confirm(&self, budget: Duration) -> io::Result<()> {
        if self.active_processes()? == 0 {
            return Ok(());
        }
        // SAFETY: the Job is live and contains only the dedicated launcher and its descendants.
        if unsafe { TerminateJobObject(self.0.as_raw_handle(), 125) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let start = Instant::now();
        loop {
            if self.active_processes()? == 0 {
                return Ok(());
            }
            if start.elapsed() >= budget {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MXC Job Object did not drain",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub(crate) fn active_processes(&self) -> io::Result<u32> {
        // SAFETY: all-zero is a valid initial accounting structure.
        let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
        // SAFETY: the output buffer matches the requested information class.
        let available = unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        };
        if available == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(accounting.ActiveProcesses)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn job_accounting_confirms_process_termination() {
        let job = Job::new().unwrap();
        let mut child = Command::new(std::env::var_os("ComSpec").unwrap())
            .args(["/d", "/q"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        if let Err(error) = job.assign(&child) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("cannot assign test process: {error}");
        }
        assert_eq!(job.active_processes().unwrap(), 1);
        job.terminate_and_confirm(Duration::from_secs(5)).unwrap();
        assert_eq!(job.active_processes().unwrap(), 0);
        assert!(!child.wait().unwrap().success());
    }
}
