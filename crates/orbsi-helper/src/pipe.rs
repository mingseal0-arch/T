#![cfg(windows)]

use std::ffi::c_void;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const ERROR_PIPE_CONNECTED: u32 = 535;
const SDDL_REVISION_1: u32 = 1;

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
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Spawns the `\\.\pipe\TTunHelper` Named Pipe listener with an SDDL DACL restricting
/// access strictly to `LocalSystem` (`SY`) and the registered `--owner-sid`.
pub fn spawn_pipe_server<F>(
    pipe_name: &str,
    owner_sid: &str,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    handler: F,
) where
    F: Fn(&str) -> String + Send + Sync + 'static,
{
    let pipe_w = to_wide(pipe_name);
    let sddl = if owner_sid.trim().is_empty() {
        "D:(A;;GA;;;SY)(A;;GA;;;BA)".to_string()
    } else {
        format!("D:(A;;GA;;;SY)(A;;GA;;;{})", owner_sid.trim())
    };
    let sddl_w = to_wide(&sddl);
    let handler = Arc::new(handler);

    thread::spawn(move || {
        while !shutdown.load(Ordering::SeqCst) {
            unsafe {
                let mut sd: *mut c_void = std::ptr::null_mut();
                let mut sa = SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: std::ptr::null_mut(),
                    bInheritHandle: 0,
                };
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                ) != 0
                {
                    sa.lpSecurityDescriptor = sd;
                }

                let handle = CreateNamedPipeW(
                    pipe_w.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    65536,
                    65536,
                    0,
                    if sa.lpSecurityDescriptor.is_null() {
                        std::ptr::null()
                    } else {
                        &sa
                    },
                );
                if !sd.is_null() {
                    LocalFree(sd);
                }

                if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                    thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                }

                let connected = ConnectNamedPipe(handle, std::ptr::null_mut()) != 0
                    || GetLastError() == ERROR_PIPE_CONNECTED;
                if !connected || shutdown.load(Ordering::SeqCst) {
                    CloseHandle(handle);
                    continue;
                }

                let h_fn = Arc::clone(&handler);
                let raw_handle = handle as usize;
                thread::spawn(move || {
                    let h = raw_handle as HANDLE;
                    let mut file = unsafe { File::from_raw_handle(h as _) };
                    let mut line = String::new();
                    {
                        let mut reader = BufReader::new(&file);
                        let _ = reader.read_line(&mut line);
                    }
                    if !line.trim().is_empty() {
                        let resp = h_fn(line.trim());
                        let _ = file.write_all(resp.as_bytes());
                        let _ = file.write_all(b"\n");
                        let _ = file.flush();
                    }
                    unsafe {
                        DisconnectNamedPipe(h);
                    }
                    drop(file);
                });
            }
        }
    });
}
