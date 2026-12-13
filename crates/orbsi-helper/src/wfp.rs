#![cfg(windows)]

use std::ffi::c_void;
use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> HMODULE;
    fn GetProcAddress(h_module: HMODULE, lp_proc_name: *const u8) -> *const c_void;
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    Guid {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: d4,
    }
}

const FWPM_LAYER_ALE_AUTH_CONNECT_V4: Guid =
    guid(0xc38d57d1, 0x05a7, 0x4c33, [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82]);
const FWPM_LAYER_ALE_AUTH_CONNECT_V6: Guid =
    guid(0x4a72393b, 0x319f, 0x44bc, [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4]);
const FWPM_CONDITION_IP_REMOTE_ADDRESS: Guid =
    guid(0xb235ae9a, 0x1d64, 0x49b8, [0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45]);

const T_WFP_SUBLAYER_KEY: Guid =
    guid(0x8f3c9a1e, 0x6d4b, 0x4e2a, [0x9b, 0x7f, 0x3c, 0x5e, 0x8a, 0x1d, 0x4b, 0x21]);

const RPC_C_AUTHN_WINNT: u32 = 10;
const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
const FWP_ACTION_BLOCK: u32 = 0x0000_1001;
const FWP_ACTION_PERMIT: u32 = 0x0000_1002;
const FWP_EMPTY: u32 = 0;
const FWP_V4_ADDR_MASK: u32 = 14;
const FWP_MATCH_EQUAL: u32 = 0;

#[repr(C)]
struct FwpmDisplayData0 {
    name: *mut u16,
    description: *mut u16,
}

#[repr(C)]
struct FwpmSession0 {
    session_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    txn_wait_timeout_in_ms: u32,
    process_id: u32,
    sid: *mut c_void,
    username: *mut u16,
    kernel_mode: i32,
}

#[repr(C)]
struct FwpByteBlob {
    size: u32,
    data: *mut u8,
}

#[repr(C)]
struct FwpmSublayer0 {
    sub_layer_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u16,
    provider_key: *const Guid,
    provider_data: FwpByteBlob,
    weight: u16,
}

#[repr(C)]
struct FwpValue0 {
    r#type: u32,
    value: u64,
}

#[repr(C)]
struct FwpV4AddrAndMask {
    addr: u32,
    mask: u32,
}

#[repr(C)]
struct FwpmFilterCondition0 {
    field_key: Guid,
    match_type: u32,
    condition_value: FwpValue0,
}

#[repr(C)]
struct FwpmAction0 {
    r#type: u32,
    filter_type: Guid,
}

#[repr(C)]
struct FwpmFilter0 {
    filter_key: Guid,
    display_data: FwpmDisplayData0,
    flags: u32,
    provider_key: *const Guid,
    provider_data: FwpByteBlob,
    layer_key: Guid,
    sub_layer_key: Guid,
    weight: FwpValue0,
    num_filter_conditions: u32,
    filter_condition: *const FwpmFilterCondition0,
    action: FwpmAction0,
    provider_context_or_raw: Guid,
    reserved: *const Guid,
    filter_id: u64,
    effective_weight: FwpValue0,
}

type FwpmEngineOpen0Fn = unsafe extern "system" fn(
    server_name: *const u16,
    authn_service: u32,
    auth_identity: *const c_void,
    session: *const FwpmSession0,
    engine_handle: *mut HANDLE,
) -> u32;
type FwpmEngineClose0Fn = unsafe extern "system" fn(engine_handle: HANDLE) -> u32;
type FwpmSubLayerAdd0Fn = unsafe extern "system" fn(
    engine_handle: HANDLE,
    sub_layer: *const FwpmSublayer0,
    sd: *const c_void,
) -> u32;
type FwpmFilterAdd0Fn = unsafe extern "system" fn(
    engine_handle: HANDLE,
    filter: *const FwpmFilter0,
    sd: *const c_void,
    id: *mut u64,
) -> u32;

/// Native Windows Filtering Platform (WFP) dynamic-session Kill Switch.
/// Because the WFP session is created with `FWPM_SESSION_FLAG_DYNAMIC`, Windows
/// automatically removes all filters if `T-helper.exe` exits or crashes.
pub struct WfpKillSwitch {
    engine: HANDLE,
    module: windows_sys::Win32::Foundation::HMODULE,
}

unsafe impl Send for WfpKillSwitch {}

impl WfpKillSwitch {
    pub fn engage() -> Result<Self, String> {
        let dll: Vec<u16> = "fwpuclnt.dll".encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let module = LoadLibraryW(dll.as_ptr());
            if module.is_null() {
                return Err("加载 fwpuclnt.dll 失败".to_string());
            }
            let p_open = GetProcAddress(module, b"FwpmEngineOpen0\0".as_ptr());
            if p_open.is_null() {
                FreeLibrary(module);
                return Err("未找到 FwpmEngineOpen0".to_string());
            }
            let open_fn: FwpmEngineOpen0Fn = std::mem::transmute(p_open);
            let p_close = GetProcAddress(module, b"FwpmEngineClose0\0".as_ptr());
            if p_close.is_null() {
                FreeLibrary(module);
                return Err("未找到 FwpmEngineClose0".to_string());
            }
            let close_fn: FwpmEngineClose0Fn = std::mem::transmute(p_close);
            let p_sub = GetProcAddress(module, b"FwpmSubLayerAdd0\0".as_ptr());
            if p_sub.is_null() {
                FreeLibrary(module);
                return Err("未找到 FwpmSubLayerAdd0".to_string());
            }
            let sublayer_fn: FwpmSubLayerAdd0Fn = std::mem::transmute(p_sub);
            let p_add = GetProcAddress(module, b"FwpmFilterAdd0\0".as_ptr());
            if p_add.is_null() {
                FreeLibrary(module);
                return Err("未找到 FwpmFilterAdd0".to_string());
            }
            let filter_add_fn: FwpmFilterAdd0Fn = std::mem::transmute(p_add);

            let mut name_w: Vec<u16> = "T WFP KillSwitch".encode_utf16().chain(std::iter::once(0)).collect();
            let mut session: FwpmSession0 = std::mem::zeroed();
            session.display_data.name = name_w.as_mut_ptr();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;

            let mut engine: HANDLE = std::ptr::null_mut();
            let rc = open_fn(std::ptr::null(), RPC_C_AUTHN_WINNT, std::ptr::null(), &session, &mut engine);
            if rc != 0 || engine.is_null() {
                FreeLibrary(module);
                return Err(format!("打开 WFP 动态会话失败 (0x{rc:08x})"));
            }

            let mut sublayer: FwpmSublayer0 = std::mem::zeroed();
            sublayer.sub_layer_key = T_WFP_SUBLAYER_KEY;
            sublayer.display_data.name = name_w.as_mut_ptr();
            sublayer.weight = 0x7FFF;
            let _ = sublayer_fn(engine, &sublayer, std::ptr::null());

            // 1. Permit loopback (127.0.0.0/8) and RFC1918 LAN ranges at high weight
            let permit_ranges: &[(u32, u32)] = &[
                (0x7F00_0000, 0xFF00_0000), // 127.0.0.0/8
                (0x0A00_0000, 0xFF00_0000), // 10.0.0.0/8
                (0xAC10_0000, 0xFFF0_0000), // 172.16.0.0/12
                (0xC0A8_0000, 0xFFFF_0000), // 192.168.0.0/16
            ];
            for &(addr, mask) in permit_ranges {
                let mut v4 = FwpV4AddrAndMask { addr, mask };
                let cond = FwpmFilterCondition0 {
                    field_key: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    match_type: FWP_MATCH_EQUAL,
                    condition_value: FwpValue0 {
                        r#type: FWP_V4_ADDR_MASK,
                        value: (&mut v4 as *mut FwpV4AddrAndMask) as usize as u64,
                    },
                };
                let mut f: FwpmFilter0 = std::mem::zeroed();
                f.display_data.name = name_w.as_mut_ptr();
                f.layer_key = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
                f.sub_layer_key = T_WFP_SUBLAYER_KEY;
                f.weight.r#type = FWP_EMPTY;
                f.num_filter_conditions = 1;
                f.filter_condition = &cond;
                f.action.r#type = FWP_ACTION_PERMIT;
                let mut id: u64 = 0;
                let _ = filter_add_fn(engine, &f, std::ptr::null(), &mut id);
            }

            // 2. Block all other IPv4 & IPv6 outbound connections
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                let mut f: FwpmFilter0 = std::mem::zeroed();
                f.display_data.name = name_w.as_mut_ptr();
                f.layer_key = layer;
                f.sub_layer_key = T_WFP_SUBLAYER_KEY;
                f.weight.r#type = FWP_EMPTY;
                f.action.r#type = FWP_ACTION_BLOCK;
                let mut id: u64 = 0;
                let brc = filter_add_fn(engine, &f, std::ptr::null(), &mut id);
                if brc != 0 {
                    close_fn(engine);
                    FreeLibrary(module);
                    return Err(format!("添加 WFP 阻断规则失败 (0x{brc:08x})"));
                }
            }

            Ok(Self { engine, module })
        }
    }
}

impl Drop for WfpKillSwitch {
    fn drop(&mut self) {
        unsafe {
            let p_close = GetProcAddress(self.module, b"FwpmEngineClose0\0".as_ptr());
            if !p_close.is_null() {
                let close_fn: FwpmEngineClose0Fn = std::mem::transmute(p_close);
                let _ = close_fn(self.engine);
            }
            FreeLibrary(self.module);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wfp_x64_struct_sizes_match_windows_sdk() {
        assert_eq!(std::mem::size_of::<Guid>(), 16);
        assert_eq!(std::mem::size_of::<FwpValue0>(), 16);
        assert_eq!(std::mem::size_of::<FwpmFilterCondition0>(), 40);
        assert_eq!(std::mem::size_of::<FwpmAction0>(), 20);
    }
}
