#![cfg(windows)]

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const ERROR_PIPE_CONNECTED: u32 = 535;
const SDDL_REVISION_1: u32 = 1;
const MAX_PIPE_LINE_BYTES: u64 = 128 * 1024;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        lp_name: *const u16,
        dw_open_mode: u32,
        dw_pipe_mode: u32,
        n_max_instances: u32,
        n_out_buffer_size: u32,
        n_in_buffer_size: u32,
        n_default_time_out: u32,
        lp_security_attributes: *const SECURITY_ATTRIBUTES,
    ) -> HANDLE;
    fn ConnectNamedPipe(h_named_pipe: HANDLE, lp_overlapped: *mut c_void) -> i32;
    fn DisconnectNamedPipe(h_named_pipe: HANDLE) -> i32;
    fn FlushFileBuffers(h_file: HANDLE) -> i32;
    fn GetNamedPipeClientProcessId(pipe: HANDLE, client_process_id: *mut u32) -> i32;
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Validates a Windows SID string (`S-1-...` with numeric sub-authorities) to prevent SDDL injection.
pub fn is_valid_sid_str(sid: &str) -> bool {
    let s = sid.trim();
    if !s.starts_with("S-1-") || s.len() > 128 {
        return false;
    }
    let parts: Vec<&str> = s[4..].split('-').collect();
    parts.len() >= 2 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

unsafe fn create_pipe_instance(pipe_w: &[u16], sddl_w: &[u16], first: bool) -> Option<HANDLE> {
    let mut sd: *mut c_void = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        // Fail closed: never create an unrestricted pipe if SDDL conversion fails.
        return None;
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let open_mode = if first {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_DUPLEX
    };
    let handle = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            &sa,
        )
    };
    unsafe {
        LocalFree(sd);
    }
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        None
    } else {
        Some(handle)
    }
}

/// Wakes a blocked `ConnectNamedPipe` call during graceful shutdown.
pub fn wake_pipe_server(pipe_name: &str) {
    let _ = OpenOptions::new().read(true).write(true).open(pipe_name);
}

/// Spawns the `\\.\pipe\TTunHelper` Named Pipe listener with an SDDL DACL restricting
/// access strictly to `LocalSystem` (`SY`) and the registered `--owner-sid`.
pub fn spawn_pipe_server<F>(
    pipe_name: &str,
    owner_sid: &str,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    handler: F,
) where
    F: Fn(&str, Option<u32>) -> String + Send + Sync + 'static,
{
    let pipe_w = to_wide(pipe_name);
    let trimmed = owner_sid.trim();
    let sddl = if is_valid_sid_str(trimmed) {
        // Grant LocalSystem full control, and owner SID strictly read/write client access (no WRITE_DAC / CREATE_PIPE_INSTANCE).
        format!("D:(A;;GA;;;SY)(A;;GRGW;;;{trimmed})")
    } else {
        "D:(A;;GA;;;SY)(A;;GRGW;;;BA)".to_string()
    };
    let sddl_w = to_wide(&sddl);
    let handler = Arc::new(handler);
    let active_workers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    const MAX_CONCURRENT_PIPE_WORKERS: usize = 32;

    thread::spawn(move || {
        let mut is_first = true;
        let mut next_handle: Option<HANDLE> = None;

        while !shutdown.load(Ordering::SeqCst) {
            let handle = match next_handle.take() {
                Some(h) => h,
                None => match unsafe { create_pipe_instance(&pipe_w, &sddl_w, is_first) } {
                    Some(h) => {
                        is_first = false;
                        h
                    }
                    None => {
                        // If first-instance creation failed (e.g. pipe squatting or transient error),
                        // stop retrying with a permissive fallback.
                        thread::sleep(std::time::Duration::from_millis(250));
                        continue;
                    }
                },
            };

            let connected = unsafe {
                ConnectNamedPipe(handle, std::ptr::null_mut()) != 0
                    || GetLastError() == ERROR_PIPE_CONNECTED
            };
            if !connected || shutdown.load(Ordering::SeqCst) {
                unsafe {
                    CloseHandle(handle);
                }
                continue;
            }

            // Pre-create the next listening instance immediately to minimize ERROR_PIPE_BUSY gaps.
            next_handle = unsafe { create_pipe_instance(&pipe_w, &sddl_w, false) };

            let mut peer_pid: u32 = 0;
            let client_pid = if unsafe { GetNamedPipeClientProcessId(handle, &mut peer_pid) } != 0
                && peer_pid != 0
            {
                Some(peer_pid)
            } else {
                None
            };

            if active_workers.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_PIPE_WORKERS {
                active_workers.fetch_sub(1, Ordering::AcqRel);
                unsafe {
                    DisconnectNamedPipe(handle);
                    CloseHandle(handle);
                }
                continue;
            }
            let h_fn = Arc::clone(&handler);
            let workers = Arc::clone(&active_workers);
            let raw_handle = handle as usize;
            thread::spawn(move || {
                struct WorkerGuard(Arc<std::sync::atomic::AtomicUsize>);
                impl Drop for WorkerGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = WorkerGuard(workers);
                let h = raw_handle as HANDLE;
                let mut file = unsafe { File::from_raw_handle(h as _) };
                let mut line = String::new();
                let read_ok = {
                    let mut reader = BufReader::new((&file).take(MAX_PIPE_LINE_BYTES));
                    matches!(reader.read_line(&mut line), Ok(n) if n > 0 && line.ends_with('\n'))
                };
                if read_ok && !line.trim().is_empty() {
                    let resp = h_fn(line.trim(), client_pid);
                    let _ = file.write_all(resp.as_bytes());
                    let _ = file.write_all(b"\n");
                    // Flush kernel pipe buffers before disconnecting so the client never sees truncated EOF.
                    unsafe {
                        FlushFileBuffers(h);
                    }
                }
                unsafe {
                    DisconnectNamedPipe(h);
                }
                drop(file);
            });
        }

        if let Some(h) = next_handle.take() {
            unsafe {
                CloseHandle(h);
            }
        }
    });
}
