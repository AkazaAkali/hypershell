//! Windows credential transport. The resolver is configured by the host.
use hypershell_core::control::Controller;
use std::{
    fs::{File, OpenOptions},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr::{null, null_mut},
    sync::Mutex,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_IO_PENDING},
    Storage::FileSystem::{ReadFile, WriteFile, FILE_FLAG_OVERLAPPED},
    System::{
        Pipes::{SetNamedPipeHandleState, PIPE_READMODE_MESSAGE},
        Threading::CreateEventW,
        IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED},
    },
};

pub(super) fn configure(control: Controller, endpoint: std::path::PathBuf) -> Controller {
    control.with_credential_resolver("windows.mxc", move |frame| exchange(&endpoint, frame))
}

// The file is opened for overlapped I/O. Each operation has one private
// manual-reset event and completes before any borrowed storage is released.
enum Transfer<'a> {
    Send(&'a [u8]),
    Receive(&'a mut [u8]),
}

fn transfer(pipe: &File, data: Transfer<'_>, deadline: Instant) -> Option<usize> {
    // SAFETY: unnamed event with default security, owned by this operation.
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event.is_null() {
        return None;
    }
    // SAFETY: CreateEventW returned a new, non-null handle.
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    let mut state = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..Default::default()
    };
    let op = &raw mut state;
    let handle = pipe.as_raw_handle();
    if Instant::now() >= deadline {
        return None;
    }
    let mut count = 0;
    // SAFETY: the live file, event, OVERLAPPED and bounded slice stay in
    // scope through completion. No early return may abandon pending I/O.
    unsafe {
        let started = match data {
            Transfer::Send(bytes) => {
                WriteFile(handle, bytes.as_ptr(), bytes.len() as u32, null_mut(), op)
            }
            Transfer::Receive(bytes) => ReadFile(
                handle,
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                null_mut(),
                op,
            ),
        };
        if started == 0 && GetLastError() != ERROR_IO_PENDING {
            return None;
        }
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u32;
        if GetOverlappedResultEx(handle, op, &mut count, wait, 0) == 0 {
            // Cancellation can race with completion. Even ERROR_NOT_FOUND
            // from CancelIoEx does not replace waiting for the final status.
            CancelIoEx(handle, op);
            GetOverlappedResult(handle, op, &mut count, 1);
            return None;
        }
    }
    (Instant::now() < deadline).then_some(count as usize)
}

fn exchange(endpoint: &std::path::Path, frame: &[u8]) -> Option<Vec<u8>> {
    // Do not queue lookups behind another request. Release the slot only
    // after timeout cancellation has completed and the pipe has closed.
    static SLOT: Mutex<()> = Mutex::new(());
    let _slot = SLOT.try_lock().ok()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(FILE_FLAG_OVERLAPPED)
        .security_qos_flags(0x0001_0000) // SECURITY_IDENTIFICATION
        .open(endpoint)
        .ok()?;
    // SAFETY: the file owns the live handle and mode is a valid DWORD.
    // Switching to message reads fails on byte-type pipes, before any write.
    let mode = PIPE_READMODE_MESSAGE;
    if unsafe { SetNamedPipeHandleState(pipe.as_raw_handle(), &mode, null(), null()) } == 0
        || transfer(&pipe, Transfer::Send(frame), deadline)? != frame.len()
    {
        return None;
    }
    // ERROR_MORE_DATA or the extra byte rejects oversized messages.
    let mut response = vec![0; 8193];
    let n = transfer(&pipe, Transfer::Receive(&mut response), deadline)?;
    if !(1..=8192).contains(&n) {
        return None;
    }
    response.truncate(n);
    Some(response)
}
