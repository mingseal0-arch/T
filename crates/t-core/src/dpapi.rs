use base64::Engine as _;

const DPAPI_PREFIX: &str = "dpapi:";

/// Encrypts a sensitive string (e.g., subscription URL with auth token) for the current
/// Windows user using DPAPI (`CryptProtectData`), returning a `dpapi:<base64>` token.
/// Falls back to returning the input unchanged on non-Windows or if DPAPI is unavailable.
pub fn protect_str(plain: &str) -> String {
    if plain.is_empty() || plain.starts_with(DPAPI_PREFIX) {
        return plain.to_string();
    }
    #[cfg(windows)]
    if let Some(cipher) = dpapi_protect(plain.as_bytes()) {
        let encoded = base64::engine::general_purpose::STANDARD.encode(cipher);
        return format!("{DPAPI_PREFIX}{encoded}");
    }
    plain.to_string()
}

/// Decrypts a `dpapi:<base64>` string protected by [`protect_str`]. Plaintext legacy values
/// without the `dpapi:` prefix are returned as-is for seamless backwards compatibility.
pub fn try_unprotect_str(stored: &str) -> Result<String, &'static str> {
    let Some(b64) = stored.strip_prefix(DPAPI_PREFIX) else {
        return Ok(stored.to_string());
    };
    #[cfg(windows)]
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
        if let Some(plain) = dpapi_unprotect(&bytes) {
            if let Ok(text) = String::from_utf8(plain) {
                return Ok(text);
            }
        }
    }
    Err("无法解密 DPAPI 订阅凭据（可能由其他设备或用户加密）")
}

/// Returns true when the stored value is still encrypted with a `dpapi:` prefix.
pub fn is_protected(stored: &str) -> bool {
    stored.starts_with(DPAPI_PREFIX)
}

/// Backwards-compatible wrapper around [`try_unprotect_str`].
pub fn unprotect_str(stored: &str) -> String {
    try_unprotect_str(stored).unwrap_or_else(|_| stored.to_string())
}

#[cfg(windows)]
#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn load_crypt32() -> windows_sys::Win32::Foundation::HMODULE {
    use windows_sys::Win32::Foundation::HANDLE;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: HANDLE,
            dw_flags: u32,
        ) -> windows_sys::Win32::Foundation::HMODULE;
    }
    let dll = to_wide("crypt32.dll");
    unsafe { LoadLibraryExW(dll.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) }
}

#[cfg(windows)]
fn dpapi_protect(plain: &[u8]) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::{FreeLibrary, LocalFree};
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    type CryptProtectFn = unsafe extern "system" fn(
        p_data_in: *const DataBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut core::ffi::c_void,
        p_prompt_struct: *mut core::ffi::c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    unsafe {
        let module = load_crypt32();
        if module.is_null() {
            return None;
        }
        let proc_fn = GetProcAddress(module, b"CryptProtectData\0".as_ptr());
        let out = proc_fn.and_then(|f| {
            let protect: CryptProtectFn = std::mem::transmute(f);
            let mut in_blob = DataBlob {
                cb_data: u32::try_from(plain.len()).ok()?,
                pb_data: plain.as_ptr() as *mut u8,
            };
            let mut out_blob = DataBlob {
                cb_data: 0,
                pb_data: std::ptr::null_mut(),
            };
            let ok = protect(
                &mut in_blob,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            );
            if ok != 0 && !out_blob.pb_data.is_null() {
                let len = out_blob.cb_data as usize;
                let slice = std::slice::from_raw_parts(out_blob.pb_data, len);
                let vec = slice.to_vec();
                for i in 0..len {
                    std::ptr::write_volatile(out_blob.pb_data.add(i), 0);
                }
                LocalFree(out_blob.pb_data as *mut _);
                Some(vec)
            } else {
                None
            }
        });
        FreeLibrary(module);
        out
    }
}

#[cfg(windows)]
fn dpapi_unprotect(cipher: &[u8]) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::{FreeLibrary, LocalFree};
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    type CryptUnprotectFn = unsafe extern "system" fn(
        p_data_in: *const DataBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut core::ffi::c_void,
        p_prompt_struct: *mut core::ffi::c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    unsafe {
        let module = load_crypt32();
        if module.is_null() {
            return None;
        }
        let proc_fn = GetProcAddress(module, b"CryptUnprotectData\0".as_ptr());
        let out = proc_fn.and_then(|f| {
            let unprotect: CryptUnprotectFn = std::mem::transmute(f);
            let mut in_blob = DataBlob {
                cb_data: u32::try_from(cipher.len()).ok()?,
                pb_data: cipher.as_ptr() as *mut u8,
            };
            let mut out_blob = DataBlob {
                cb_data: 0,
                pb_data: std::ptr::null_mut(),
            };
            let ok = unprotect(
                &mut in_blob,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            );
            if ok != 0 && !out_blob.pb_data.is_null() {
                let len = out_blob.cb_data as usize;
                let slice = std::slice::from_raw_parts(out_blob.pb_data, len);
                let vec = slice.to_vec();
                for i in 0..len {
                    std::ptr::write_volatile(out_blob.pb_data.add(i), 0);
                }
                LocalFree(out_blob.pb_data as *mut _);
                Some(vec)
            } else {
                None
            }
        });
        FreeLibrary(module);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_and_legacy_plaintext_compatibility() {
        let legacy = "https://example.com/sub?token=legacy123";
        assert_eq!(unprotect_str(legacy), legacy);

        let protected = protect_str(legacy);
        #[cfg(windows)]
        assert!(protected.starts_with(DPAPI_PREFIX));
        assert_eq!(unprotect_str(&protected), legacy);
    }
}
