//! A controller-owned lifetime boundary for Windows workload processes.

use hypershell_core::execution::{ExecutionError, JobResourceLimits, ResolvedResourceLimits};
use std::{
    io,
    mem::{size_of, zeroed},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr, thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

#[derive(Debug)]
pub(crate) struct Job(OwnedHandle);

impl AsHandle for Job {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

fn page_size() -> u64 {
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    // SAFETY: GetSystemInfo initializes the supplied SYSTEM_INFO structure.
    unsafe {
        let mut info: SYSTEM_INFO = zeroed();
        GetSystemInfo(&mut info);
        u64::from(info.dwPageSize)
    }
}

/// Job Objects store aggregate commit limits in whole pages. Resolve before
/// requesting credentials, starting a proxy, or reporting the effective policy.
pub(crate) fn resolve_limits(
    request: JobResourceLimits,
) -> Result<ResolvedResourceLimits, ExecutionError> {
    let mut limits = request.resolve()?;
    let page = page_size();
    if limits.max_memory_bytes < page {
        return Err(ExecutionError::Rejected(format!(
            "max_memory_bytes must be at least one Windows page ({page} bytes)"
        )));
    }
    limits.max_memory_bytes -= limits.max_memory_bytes % page;
    Ok(limits)
}

impl Job {
    pub(crate) fn new() -> io::Result<Self> {
        Self::create(None)
    }
    pub(crate) fn with_limits(
        limits: ResolvedResourceLimits,
        reserved_processes: u32,
    ) -> io::Result<Self> {
        Self::create(Some((limits, reserved_processes)))
    }
    fn create(config: Option<(ResolvedResourceLimits, u32)>) -> io::Result<Self> {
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
        if let Some((budget, reserved)) = config {
            limits.BasicLimitInformation.LimitFlags |=
                JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            limits.JobMemoryLimit =
                usize::try_from(budget.max_memory_bytes).map_err(io::Error::other)?;
            limits.BasicLimitInformation.ActiveProcessLimit = budget
                .max_processes
                .checked_add(reserved)
                .ok_or_else(|| io::Error::other("process limit overflow"))?;
        }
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
        if let Some((budget, _)) = config {
            // SAFETY: these buffers match their information classes and the job is live.
            unsafe {
                let mut cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = zeroed();
                cpu.ControlFlags =
                    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
                let rate = budget.max_cpu_percent as u32 * 100;
                cpu.Anonymous.CpuRate = rate;
                let handle = job.0.as_raw_handle();
                if SetInformationJobObject(
                    handle,
                    JobObjectCpuRateControlInformation,
                    (&cpu as *const JOBOBJECT_CPU_RATE_CONTROL_INFORMATION).cast(),
                    size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                ) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                let (observed, actual) = job.read_limits()?;
                if observed.BasicLimitInformation.LimitFlags
                    & limits.BasicLimitInformation.LimitFlags
                    != limits.BasicLimitInformation.LimitFlags
                    || observed.BasicLimitInformation.ActiveProcessLimit
                        != limits.BasicLimitInformation.ActiveProcessLimit
                    || observed.JobMemoryLimit != limits.JobMemoryLimit
                    || actual.ControlFlags != cpu.ControlFlags
                    || actual.Anonymous.CpuRate != rate
                {
                    return Err(io::Error::other("Job Object resource limits did not match"));
                }
            }
        }
        Ok(job)
    }
    fn read_limits(
        &self,
    ) -> io::Result<(
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    )> {
        // SAFETY: each writable buffer matches its information class and size.
        unsafe {
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            let mut cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = zeroed();
            let handle = self.0.as_raw_handle();
            if QueryInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ptr::null_mut(),
            ) == 0
                || QueryInformationJobObject(
                    handle,
                    JobObjectCpuRateControlInformation,
                    (&mut cpu as *mut JOBOBJECT_CPU_RATE_CONTROL_INFORMATION).cast(),
                    size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                    ptr::null_mut(),
                ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok((limits, cpu))
        }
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
    fn memory_limits_use_whole_system_pages() {
        let page = page_size();
        let resolve = |bytes| {
            resolve_limits(JobResourceLimits {
                max_memory_bytes: Some(bytes),
                ..Default::default()
            })
        };
        assert!(matches!(
            resolve(page - 1),
            Err(ExecutionError::Rejected(_))
        ));
        for bytes in [page, 1_000_000_000] {
            let limits = resolve(bytes).unwrap();
            assert_eq!(limits.max_memory_bytes, bytes / page * page);
            let job = Job::with_limits(limits, 0).unwrap();
            assert_eq!(
                job.read_limits().unwrap().0.JobMemoryLimit as u64,
                limits.max_memory_bytes
            );
        }
    }

    #[test]
    fn job_limits_are_separate_from_gateway() {
        let (plain, cpu) = Job::new().unwrap().read_limits().unwrap();
        assert_eq!(
            plain.BasicLimitInformation.LimitFlags
                & (JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS),
            0
        );
        assert_eq!(cpu.ControlFlags, 0);
        let budget = hypershell_core::execution::JobResourceLimits::default()
            .resolve()
            .unwrap();
        for reserved in [0, 1] {
            let (limits, cpu) = Job::with_limits(budget, reserved)
                .unwrap()
                .read_limits()
                .unwrap();
            assert_eq!(limits.JobMemoryLimit, 2 << 30);
            assert_eq!(
                limits.BasicLimitInformation.ActiveProcessLimit,
                128 + reserved
            );
            // SAFETY: CPU hard caps use the CpuRate union member.
            assert_eq!(unsafe { cpu.Anonymous.CpuRate }, 5000);
        }
    }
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
