#![cfg(windows)]

use std::ffi::c_void;
use std::path::Path;
use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: HANDLE, dw_flags: u32) -> HMODULE;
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
const FWPM_CONDITION_ALE_APP_ID: Guid =
    guid(0xd78e1e87, 0x8644, 0x4ea5, [0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71]);

const T_WFP_SUBLAYER_KEY: Guid =
    guid(0x8f3c9a1e, 0x6d4b, 0x4e2a, [0x9b, 0x7f, 0x3c, 0x5e, 0x8a, 0x1d, 0x4b, 0x21]);

const RPC_C_AUTHN_WINNT: u32 = 10;
const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
const FWP_ACTION_BLOCK: u32 = 0x0000_1001;
const FWP_ACTION_PERMIT: u32 = 0x0000_1002;
const FWP_UINT8: u32 = 1;
const FWP_BYTE_BLOB_TYPE: u32 = 13;
const FWP_V4_ADDR_MASK: u32 = 0x0000_0100; // 256
const FWP_V6_ADDR_MASK: u32 = 0x0000_0101; // 257
const FWP_MATCH_EQUAL: u32 = 0;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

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
struct FwpV6AddrAndMask {
    addr: [u8; 16],
    prefix_length: u8,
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
#[derive(Clone, Copy)]
union FwpmFilterContext {
    raw_context: u64,
    provider_context_key: Guid,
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
    provider_context_or_raw: FwpmFilterContext,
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
type FwpmTransactionBegin0Fn = unsafe extern "system" fn(engine_handle: HANDLE, flags: u32) -> u32;
type FwpmTransactionCommit0Fn = unsafe extern "system" fn(engine_handle: HANDLE) -> u32;
type FwpmTransactionAbort0Fn = unsafe extern "system" fn(engine_handle: HANDLE) -> u32;
type FwpmGetAppIdFromFileName0Fn =
    unsafe extern "system" fn(file_name: *const u16, app_id: *mut *mut FwpByteBlob) -> u32;
type FwpmFreeMemory0Fn = unsafe extern "system" fn(p: *mut *mut c_void);

/// Native Windows Filtering Platform (WFP) dynamic-session Kill Switch.
/// Because the WFP session is created with `FWPM_SESSION_FLAG_DYNAMIC`, Windows
/// automatically removes all filters if `T-helper.exe` exits or crashes.
pub struct WfpKillSwitch {
    engine: HANDLE,
    module: HMODULE,
}

unsafe impl Send for WfpKillSwitch {}

impl WfpKillSwitch {
    pub fn engage(allowed_app_path: Option<&Path>) -> Result<Self, String> {
        let dll: Vec<u16> = "fwpuclnt.dll".encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let module = LoadLibraryExW(dll.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if module.is_null() {
                return Err("加载 fwpuclnt.dll 失败".to_string());
            }

            macro_rules! load_sym {
                ($name:literal, $ty:ty) => {{
                    let p = GetProcAddress(module, concat!($name, "\0").as_ptr());
                    if p.is_null() {
                        FreeLibrary(module);
                        return Err(concat!("未找到 ", $name).to_string());
                    }
                    std::mem::transmute::<*const c_void, $ty>(p)
                }};
            }

            let open_fn = load_sym!("FwpmEngineOpen0", FwpmEngineOpen0Fn);
            let close_fn = load_sym!("FwpmEngineClose0", FwpmEngineClose0Fn);
            let sublayer_fn = load_sym!("FwpmSubLayerAdd0", FwpmSubLayerAdd0Fn);
            let filter_add_fn = load_sym!("FwpmFilterAdd0", FwpmFilterAdd0Fn);
            let txn_begin_fn = load_sym!("FwpmTransactionBegin0", FwpmTransactionBegin0Fn);
            let txn_commit_fn = load_sym!("FwpmTransactionCommit0", FwpmTransactionCommit0Fn);
            let txn_abort_fn = load_sym!("FwpmTransactionAbort0", FwpmTransactionAbort0Fn);
            let get_app_id_fn = load_sym!("FwpmGetAppIdFromFileName0", FwpmGetAppIdFromFileName0Fn);
            let free_mem_fn = load_sym!("FwpmFreeMemory0", FwpmFreeMemory0Fn);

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

            let fail = |msg: String, in_txn: bool| -> Result<Self, String> {
                if in_txn {
                    let _ = txn_abort_fn(engine);
                }
                let _ = close_fn(engine);
                FreeLibrary(module);
                Err(msg)
            };

            let trc = txn_begin_fn(engine, 0);
            if trc != 0 {
                return fail(format!("开启 WFP 事务失败 (0x{trc:08x})"), false);
            }

            let mut sublayer: FwpmSublayer0 = std::mem::zeroed();
            sublayer.sub_layer_key = T_WFP_SUBLAYER_KEY;
            sublayer.display_data.name = name_w.as_mut_ptr();
            sublayer.weight = 0x7FFF;
            let src = sublayer_fn(engine, &sublayer, std::ptr::null());
            if src != 0 && src != FWP_E_ALREADY_EXISTS {
                return fail(format!("注册 WFP 子层失败 (0x{src:08x})"), true);
            }

            // 1. Permit loopback (127.0.0.0/8), link-local (169.254.0.0/16), CGNAT (100.64.0.0/10),
            //    RFC1918 LAN, and DHCP broadcast (255.255.255.255/32) at explicit high weight
            let permit_v4_ranges: &[(u32, u32)] = &[
                (0x7F00_0000, 0xFF00_0000), // 127.0.0.0/8
                (0xA9FE_0000, 0xFFFF_0000), // 169.254.0.0/16
                (0x6440_0000, 0xFFC0_0000), // 100.64.0.0/10
                (0x0A00_0000, 0xFF00_0000), // 10.0.0.0/8
                (0xAC10_0000, 0xFFF0_0000), // 172.16.0.0/12
                (0xC0A8_0000, 0xFFFF_0000), // 192.168.0.0/16
                (0xFFFF_FFFF, 0xFFFF_FFFF), // 255.255.255.255/32 (DHCPv4)
            ];
            for &(addr, mask) in permit_v4_ranges {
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
                f.weight.r#type = FWP_UINT8;
                f.weight.value = 15;
                f.num_filter_conditions = 1;
                f.filter_condition = &cond;
                f.action.r#type = FWP_ACTION_PERMIT;
                let mut id: u64 = 0;
                let prc = filter_add_fn(engine, &f, std::ptr::null(), &mut id);
                if prc != 0 {
                    return fail(format!("添加 WFP IPv4 放行规则失败 (0x{prc:08x})"), true);
                }
            }

            // 2. Permit IPv6 loopback (::1/128), link-local (fe80::/10), ULA (fc00::/7), and DHCPv6 (ff02::1:2/128)
            let permit_v6_ranges: &[([u8; 16], u8)] = &[
                ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128), // ::1/128
                ([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10), // fe80::/10
                ([0xfc, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7), // fc00::/7
                ([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2], 128), // ff02::1:2/128 (DHCPv6)
            ];
            for &(addr, prefix_length) in permit_v6_ranges {
                let mut v6 = FwpV6AddrAndMask { addr, prefix_length };
                let cond = FwpmFilterCondition0 {
                    field_key: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    match_type: FWP_MATCH_EQUAL,
                    condition_value: FwpValue0 {
                        r#type: FWP_V6_ADDR_MASK,
                        value: (&mut v6 as *mut FwpV6AddrAndMask) as usize as u64,
                    },
                };
                let mut f: FwpmFilter0 = std::mem::zeroed();
                f.display_data.name = name_w.as_mut_ptr();
                f.layer_key = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
                f.sub_layer_key = T_WFP_SUBLAYER_KEY;
                f.weight.r#type = FWP_UINT8;
                f.weight.value = 15;
                f.num_filter_conditions = 1;
                f.filter_condition = &cond;
                f.action.r#type = FWP_ACTION_PERMIT;
                let mut id: u64 = 0;
                let prc = filter_add_fn(engine, &f, std::ptr::null(), &mut id);
                if prc != 0 {
                    return fail(format!("添加 WFP IPv6 放行规则失败 (0x{prc:08x})"), true);
                }
            }

            // 3. Permit sing-box.exe itself so the core can re-establish tunnel connections (mandatory)
            let path = match allowed_app_path {
                Some(p) => p,
                None => {
                    return fail("缺少 sing-box.exe 路径，拒绝启用会阻断内核重连的 WFP 断流保护".into(), true);
                }
            };
            let path_str = path.to_string_lossy();
            let clean = path_str.strip_prefix(r"\\?\").unwrap_or(&path_str);
            let app_w: Vec<u16> = clean.encode_utf16().chain(std::iter::once(0)).collect();
            let mut app_id: *mut FwpByteBlob = std::ptr::null_mut();
            let app_rc = get_app_id_fn(app_w.as_ptr(), &mut app_id);
            if app_rc != 0 || app_id.is_null() {
                return fail(
                    format!("解析 sing-box.exe WFP AppID 失败 (0x{app_rc:08x})，已中止启用断流保护"),
                    true,
                );
            }
            let cond = FwpmFilterCondition0 {
                field_key: FWPM_CONDITION_ALE_APP_ID,
                match_type: FWP_MATCH_EQUAL,
                condition_value: FwpValue0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    value: app_id as usize as u64,
                },
            };
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                let mut f: FwpmFilter0 = std::mem::zeroed();
                f.display_data.name = name_w.as_mut_ptr();
                f.layer_key = layer;
                f.sub_layer_key = T_WFP_SUBLAYER_KEY;
                f.weight.r#type = FWP_UINT8;
                f.weight.value = 15;
                f.num_filter_conditions = 1;
                f.filter_condition = &cond;
                f.action.r#type = FWP_ACTION_PERMIT;
                let mut id: u64 = 0;
                let prc = filter_add_fn(engine, &f, std::ptr::null(), &mut id);
                if prc != 0 {
                    let mut p = app_id as *mut c_void;
                    free_mem_fn(&mut p);
                    return fail(format!("添加 WFP 核心程序放行规则失败 (0x{prc:08x})"), true);
                }
            }
            let mut p = app_id as *mut c_void;
            free_mem_fn(&mut p);

            // 4. Block all other IPv4 & IPv6 outbound connections at lower weight
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                let mut f: FwpmFilter0 = std::mem::zeroed();
                f.display_data.name = name_w.as_mut_ptr();
                f.layer_key = layer;
                f.sub_layer_key = T_WFP_SUBLAYER_KEY;
                f.weight.r#type = FWP_UINT8;
                f.weight.value = 1;
                f.action.r#type = FWP_ACTION_BLOCK;
                let mut id: u64 = 0;
                let brc = filter_add_fn(engine, &f, std::ptr::null(), &mut id);
                if brc != 0 {
                    return fail(format!("添加 WFP 阻断规则失败 (0x{brc:08x})"), true);
                }
            }

            let crc = txn_commit_fn(engine);
            if crc != 0 {
                return fail(format!("提交 WFP 事务失败 (0x{crc:08x})"), true);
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
        assert_eq!(std::mem::size_of::<FwpmFilterContext>(), 16);
        assert_eq!(std::mem::align_of::<FwpmFilterContext>(), 8);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<FwpmFilter0>(), 200);
            assert_eq!(std::mem::offset_of!(FwpmFilter0, provider_context_or_raw), 152);
        }
        assert_eq!(FWP_V4_ADDR_MASK, 256);
        assert_eq!(FWP_V6_ADDR_MASK, 257);
    }
}
