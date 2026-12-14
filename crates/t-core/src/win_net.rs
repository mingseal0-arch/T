#[cfg(windows)]
use std::path::Path;

#[cfg(windows)]
use crate::helper_proto::{
    HELPER_PORT_REG_VALUE, HELPER_RUNTIME_REG_SUBKEY, HELPER_SERVICE_NAME,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperServiceState {
    Running { port: u16 },
    InstalledStopped,
    NotInstalled,
}

#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size,
            &mut size,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_process_elevated() -> bool {
    false
}

/// Reads the current user's Windows SID string (e.g. `S-1-5-21-...`).
#[cfg(windows)]
pub fn current_user_sid() -> Result<String, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err("无法打开当前进程令牌".to_string());
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return Err("无法读取当前用户 SID 长度".to_string());
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let buf_bytes = (buf.len() * 8) as u32;
        if GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            buf_bytes,
            &mut needed,
        ) == 0
            || (needed as usize) < std::mem::size_of::<TOKEN_USER>()
        {
            CloseHandle(token);
            return Err("读取当前用户令牌信息失败".to_string());
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_ptr: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) == 0 || sid_ptr.is_null() {
            CloseHandle(token);
            return Err("转换当前用户 SID 失败".to_string());
        }
        let mut len = 0usize;
        while *sid_ptr.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
        LocalFree(sid_ptr as *mut _);
        CloseHandle(token);
        Ok(sid)
    }
}

#[cfg(not(windows))]
pub fn current_user_sid() -> Result<String, String> {
    Err("仅支持 Windows".to_string())
}

/// Reads the volatile registry port published by `TTunHelper` and verifies SCM `SERVICE_RUNNING`.
/// Handles legacy installations where `SERVICE_QUERY_STATUS` returns `ERROR_ACCESS_DENIED` by
/// falling back to the volatile runtime port so in-place upgrades work cleanly.
#[cfg(windows)]
pub fn query_helper_state() -> HelperServiceState {
    match query_helper_scm_status() {
        ScmQueryResult::Running => {
            if let Some(port) = read_helper_runtime_port() {
                HelperServiceState::Running { port }
            } else {
                HelperServiceState::InstalledStopped
            }
        }
        ScmQueryResult::Stopped => HelperServiceState::InstalledStopped,
        ScmQueryResult::AccessDenied => {
            if let Some(port) = read_helper_runtime_port() {
                HelperServiceState::Running { port }
            } else {
                HelperServiceState::InstalledStopped
            }
        }
        ScmQueryResult::NotInstalled => HelperServiceState::NotInstalled,
    }
}

#[cfg(windows)]
enum ScmQueryResult {
    Running,
    Stopped,
    AccessDenied,
    NotInstalled,
}

#[cfg(windows)]
fn query_helper_scm_status() -> ScmQueryResult {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    };

    let svc_name = to_wide(HELPER_SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return ScmQueryResult::NotInstalled;
        }
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            return if err == ERROR_ACCESS_DENIED {
                ScmQueryResult::AccessDenied
            } else {
                ScmQueryResult::NotInstalled
            };
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let state = if QueryServiceStatus(svc, &mut status) != 0 {
            status.dwCurrentState
        } else {
            0
        };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if state == SERVICE_RUNNING || state == SERVICE_START_PENDING {
            ScmQueryResult::Running
        } else {
            ScmQueryResult::Stopped
        }
    }
}

#[cfg(not(windows))]
pub fn query_helper_state() -> HelperServiceState {
    HelperServiceState::NotInstalled
}

#[cfg(windows)]
pub fn read_helper_runtime_port() -> Option<u16> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_DWORD,
    };

    let subkey = to_wide(HELPER_RUNTIME_REG_SUBKEY);
    let valname = to_wide(HELPER_PORT_REG_VALUE);
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut dtype: u32 = 0;
        let mut data: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            valname.as_ptr(),
            std::ptr::null_mut(),
            &mut dtype,
            &mut data as *mut u32 as *mut u8,
            &mut size,
        );
        RegCloseKey(hkey);
        if rc == 0 && dtype == REG_DWORD && data > 0 && data <= u16::MAX as u32 {
            Some(data as u16)
        } else {
            None
        }
    }
}

/// Runs `orbsi-helper.exe --install --owner-sid <SID> --core <mihomo_path>` via Windows UAC once.
#[cfg(windows)]
pub fn install_helper_via_uac(helper_exe: &Path, core_exe: &Path) -> Result<(), String> {
    let sid = current_user_sid()?;
    let args = format!(
        "--install --owner-sid \"{}\" --core \"{}\"",
        sid,
        core_exe.display()
    );
    run_elevated_and_wait(helper_exe, &args)
}

/// Runs `orbsi-helper.exe --uninstall` via Windows UAC.
#[cfg(windows)]
pub fn uninstall_helper_via_uac(helper_exe: &Path) -> Result<(), String> {
    run_elevated_and_wait(helper_exe, "--uninstall")
}

#[cfg(windows)]
fn run_elevated_and_wait(exe: &Path, args: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = to_wide(args);

    unsafe {
        let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb.as_ptr();
        sei.lpFile = file.as_ptr();
        sei.lpParameters = params.as_ptr();
        sei.nShow = SW_HIDE;

        if ShellExecuteExW(&mut sei) == 0 {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                return Err("已取消管理员授权，无法安装 T TUN 虚拟网卡服务".to_string());
            }
            return Err(format!("请求管理员授权失败 (Win32 error {err})"));
        }

        if sei.hProcess.is_null() {
            return Err("无法跟踪提权安装进程".to_string());
        }
        WaitForSingleObject(sei.hProcess, INFINITE);
        let mut exit_code: u32 = 1;
        GetExitCodeProcess(sei.hProcess, &mut exit_code);
        CloseHandle(sei.hProcess);
        if exit_code != 0 {
            let detail = std::fs::read_to_string(std::env::temp_dir().join("t-helper-install.err"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(msg) = detail {
                return Err(format!("TUN 权限服务安装失败：{msg}"));
            }
            return Err(format!("TUN 权限服务安装进程返回错误码 {exit_code}"));
        }
    }
    Ok(())
}

/// READ-ONLY check of Windows Internet Settings to warn if another app left a system proxy enabled.
/// Orbsi NEVER writes to or modifies system proxy settings!
#[cfg(windows)]
pub fn detect_system_proxy_warning() -> Option<String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_DWORD, REG_SZ,
    };

    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable_name = to_wide("ProxyEnable");
    let server_name = to_wide("ProxyServer");

    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut dtype: u32 = 0;
        let mut enabled: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            enable_name.as_ptr(),
            std::ptr::null_mut(),
            &mut dtype,
            &mut enabled as *mut u32 as *mut u8,
            &mut size,
        );
        if rc != 0 || dtype != REG_DWORD || enabled == 0 {
            RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; 256];
        let mut bsize = (buf.len() * 2) as u32;
        let mut stype: u32 = 0;
        let srv_rc = RegQueryValueExW(
            hkey,
            server_name.as_ptr(),
            std::ptr::null_mut(),
            &mut stype,
            buf.as_mut_ptr() as *mut u8,
            &mut bsize,
        );
        RegCloseKey(hkey);
        if srv_rc == 0 && stype == REG_SZ && bsize >= 2 {
            let len = (bsize as usize / 2).saturating_sub(1);
            let server = String::from_utf16_lossy(&buf[..len])
                .trim_end_matches('\0')
                .to_string();
            if !server.is_empty() {
                return Some(format!("检测到其他程序开启了系统代理 ({server})，可能绕过 TUN"));
            }
        }
        Some("检测到系统代理已开启，建议关闭其他代理软件以避免冲突".to_string())
    }
}

#[cfg(not(windows))]
pub fn detect_system_proxy_warning() -> Option<String> {
    None
}

/// Clears Windows per-user IE/WinINET system proxy (`ProxyEnable = 0`, deletes `AutoConfigURL`)
/// and broadcasts `INTERNET_OPTION_SETTINGS_CHANGED` / `INTERNET_OPTION_REFRESH`.
#[cfg(windows)]
pub fn clear_system_proxy() -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_WRITE, REG_DWORD,
    };

    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable_name = to_wide("ProxyEnable");
    let pac_name = to_wide("AutoConfigURL");
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        let open_rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey);
        if open_rc != 0 {
            return Err(format!("打开系统代理注册表项失败 (code {open_rc})"));
        }
        let disabled: u32 = 0;
        let rc = RegSetValueExW(
            hkey,
            enable_name.as_ptr(),
            0,
            REG_DWORD,
            &disabled as *const u32 as *const u8,
            std::mem::size_of::<u32>() as u32,
        );
        let _ = RegDeleteValueW(hkey, pac_name.as_ptr());
        RegCloseKey(hkey);
        if rc != 0 {
            return Err(format!("清除系统代理开关失败 (code {rc})"));
        }
        notify_wininet_proxy_change();
    }
    Ok(())
}

#[cfg(windows)]
unsafe fn notify_wininet_proxy_change() {
    use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: HANDLE, dw_flags: u32) -> HMODULE;
    }
    type InternetSetOptionFn =
        unsafe extern "system" fn(*mut core::ffi::c_void, u32, *mut core::ffi::c_void, u32) -> i32;
    let dll = to_wide("wininet.dll");
    let module = unsafe { LoadLibraryExW(dll.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return;
    }
    if let Some(proc_fn) = unsafe { GetProcAddress(module, b"InternetSetOptionW\0".as_ptr()) } {
        let set_opt: InternetSetOptionFn = unsafe { std::mem::transmute(proc_fn) };
        unsafe {
            let _ = set_opt(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
            let _ = set_opt(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
        }
    }
    unsafe {
        FreeLibrary(module);
    }
}

#[cfg(not(windows))]
pub fn clear_system_proxy() -> Result<(), String> {
    Ok(())
}

/// Flushes Windows' OS-level DNS client resolver cache (`DnsFlushResolverCache` in `dnsapi.dll`)
/// in <1ms with zero subprocess spawn, preventing stale pre-TUN or post-TUN DNS records.
#[cfg(windows)]
pub fn flush_windows_dns_cache() {
    use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: HANDLE, dw_flags: u32) -> HMODULE;
    }
    type DnsFlushFn = unsafe extern "system" fn() -> i32;
    let dll = to_wide("dnsapi.dll");
    unsafe {
        let module = LoadLibraryExW(dll.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() {
            return;
        }
        if let Some(proc_fn) = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr() as *const u8) {
            let flush: DnsFlushFn = std::mem::transmute(proc_fn);
            let _ = flush();
        }
        FreeLibrary(module);
    }
}

#[cfg(not(windows))]
pub fn flush_windows_dns_cache() {}

/// Checks whether the named Windows TUN network interface (e.g. `"Orbsi"`) is currently
/// registered and operationally UP (`IfOperStatusUp`), so `start_tun` can wait until Windows
/// has actually brought up the Wintun adapter before flushing DNS and declaring Ready.
#[cfg(windows)]
pub fn is_tun_adapter_up(alias: &str) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr) != 0 || table_ptr.is_null() {
            return false;
        }
        let num = (*table_ptr).NumEntries as usize;
        let rows = std::slice::from_raw_parts(
            (*table_ptr).Table.as_ptr() as *const MIB_IF_ROW2,
            num,
        );
        let found = rows.iter().any(|row| {
            if row.OperStatus != IfOperStatusUp {
                return false;
            }
            let len = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            let name = String::from_utf16_lossy(&row.Alias[..len]);
            name.eq_ignore_ascii_case(alias)
        });
        FreeMibTable(table_ptr as *const _);
        found
    }
}

#[cfg(not(windows))]
pub fn is_tun_adapter_up(_alias: &str) -> bool {
    true
}

/// Checks whether at least one hardware Ethernet or Wi-Fi adapter is operationally UP
/// (`IfOperStatusUp`), so `--autostart` boot reconnection can wait cleanly for Windows DHCP/Wi-Fi
/// before bringing up TUN.
#[cfg(windows)]
pub fn has_operational_physical_nic() -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr) != 0 || table_ptr.is_null() {
            return true;
        }
        let num = (*table_ptr).NumEntries as usize;
        let rows = std::slice::from_raw_parts(
            (*table_ptr).Table.as_ptr() as *const MIB_IF_ROW2,
            num,
        );
        let found = rows.iter().any(|row| {
            if row.OperStatus != IfOperStatusUp {
                return false;
            }
            // MIB_IF_TYPE_ETHERNET_CSMACD = 6, IF_TYPE_IEEE80211 = 71
            if row.Type != 6 && row.Type != 71 {
                return false;
            }
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let is_hardware = (flags & 0x01) != 0;
            let is_filter = (flags & 0x02) != 0;
            if !is_hardware || is_filter {
                return false;
            }
            let len = row
                .Alias
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(row.Alias.len());
            let name = String::from_utf16_lossy(&row.Alias[..len]);
            !name.eq_ignore_ascii_case("T")
        });
        FreeMibTable(table_ptr as *const _);
        found
    }
}

#[cfg(not(windows))]
pub fn has_operational_physical_nic() -> bool {
    true
}

/// Returns the active DNS server IP(s) configured on the primary operational physical
/// Ethernet/Wi-Fi adapter (IPv4 preferred), so the DNS management UI can display the
/// real local DHCP DNS address instead of generic placeholder examples.
#[cfg(windows)]
pub fn detect_local_dhcp_dns() -> Vec<String> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while len < 512 && *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }

    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_INCLUDE_GATEWAYS;

    unsafe {
        let mut buf_len: u32 = 0;
        let rc = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut buf_len,
        );
        if rc != ERROR_BUFFER_OVERFLOW || buf_len == 0 || buf_len > 16 * 1024 * 1024 {
            return Vec::new();
        }
        let mut buf = vec![0u64; (buf_len as usize).div_ceil(8)];
        let rc = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        );
        if rc != ERROR_SUCCESS {
            return Vec::new();
        }

        let mut candidates: Vec<(bool, u32, Vec<String>, Vec<String>)> = Vec::new();
        let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !ptr.is_null() {
            let adapter = &*ptr;
            ptr = adapter.Next;

            if adapter.OperStatus != IfOperStatusUp {
                continue;
            }
            // Ethernet (6), PPPoE (23), Wi-Fi (71), or Cellular WWAN (243/244)
            if !matches!(adapter.IfType, 6 | 23 | 71 | 243 | 244) {
                continue;
            }
            let friendly = wide_ptr_to_string(adapter.FriendlyName);
            let desc = wide_ptr_to_string(adapter.Description);
            let lower = format!("{friendly} {desc}").to_ascii_lowercase();
            if friendly.eq_ignore_ascii_case("T")
                || friendly.eq_ignore_ascii_case("Orbsi")
                || lower.contains("wintun")
                || lower.contains("wireguard")
                || lower.contains("tailscale")
                || lower.contains("zerotier")
                || lower.contains("tap-windows")
                || lower.contains("openvpn")
                || lower.contains("hyper-v")
                || lower.contains("vmware")
                || lower.contains("virtualbox")
                || lower.contains("loopback")
            {
                continue;
            }

            let mut v4s = Vec::new();
            let mut v6s = Vec::new();
            let mut dns_ptr = adapter.FirstDnsServerAddress;
            while !dns_ptr.is_null() {
                let dns = &*dns_ptr;
                dns_ptr = dns.Next;
                let sa = dns.Address.lpSockaddr;
                let sa_len = dns.Address.iSockaddrLength;
                if sa.is_null() || sa_len <= 0 {
                    continue;
                }
                let family = (*sa).sa_family;
                if family == AF_INET && (sa_len as usize) >= std::mem::size_of::<SOCKADDR_IN>() {
                    let sin = &*(sa as *const SOCKADDR_IN);
                    let b = sin.sin_addr.S_un.S_un_b;
                    let ip = Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
                    if !ip.is_unspecified()
                        && !ip.is_loopback()
                        && !(b.s_b1 == 172 && b.s_b2 == 19 && b.s_b3 == 0)
                    {
                        let s = ip.to_string();
                        if !v4s.contains(&s) {
                            v4s.push(s);
                        }
                    }
                } else if family == AF_INET6
                    && (sa_len as usize) >= std::mem::size_of::<SOCKADDR_IN6>()
                {
                    let sin6 = &*(sa as *const SOCKADDR_IN6);
                    let ip6 = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
                    let seg0 = ip6.segments()[0];
                    // Skip unspecified, loopback, legacy Windows fec0:: DNS placeholders, and our TUN ULA.
                    if !ip6.is_unspecified()
                        && !ip6.is_loopback()
                        && seg0 != 0xfec0
                        && seg0 != 0xfdfe
                    {
                        let s = ip6.to_string();
                        if !v6s.contains(&s) {
                            v6s.push(s);
                        }
                    }
                }
            }

            if !v4s.is_empty() || !v6s.is_empty() {
                let has_gateway = !adapter.FirstGatewayAddress.is_null();
                candidates.push((!has_gateway, adapter.Ipv4Metric, v4s, v6s));
            }
        }

        candidates.sort_by_key(|(no_gw, metric, _, _)| (*no_gw, *metric));
        let mut out = Vec::new();
        for (_, _, v4s, v6s) in candidates {
            for ip in v4s.into_iter().chain(v6s) {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        out
    }
}

#[cfg(not(windows))]
pub fn detect_local_dhcp_dns() -> Vec<String> {
    Vec::new()
}

/// Enables or disables the Windows Firewall Kill Switch rule (`T-KillSwitch-Block`)
/// blocking non-LAN outbound traffic when the TUN tunnel drops unexpectedly.
/// Requires administrator privileges (or returns a descriptive error if not elevated).
#[cfg(windows)]
pub fn set_kill_switch_firewall(enable: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const RULE_NAME_V4: &str = "T-KillSwitch-Block";
    const RULE_NAME_V6: &str = "T-KillSwitch-Block-V6";

    let netsh_exe = std::env::var_os("SystemRoot")
        .map(|r| std::path::PathBuf::from(r).join(r"System32\netsh.exe"))
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\netsh.exe"));

    // Always clean up any previous rules first so state stays idempotent.
    let mut delete_denied = false;
    for rule in [RULE_NAME_V4, RULE_NAME_V6] {
        if let Ok(out) = std::process::Command::new(&netsh_exe)
            .args(["advfirewall", "firewall", "delete", "rule", &format!("name={rule}")])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if !out.status.success() && !is_process_elevated() {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
                .to_ascii_lowercase();
                if text.contains("elevat") || text.contains("管理员") || text.contains("denied") {
                    delete_denied = true;
                }
            }
        }
    }

    if !enable {
        if delete_denied {
            return Err("移除防火墙断流规则需要管理员权限".to_string());
        }
        return Ok(());
    }
    if !is_process_elevated() {
        return Err("系统级防火墙断流保护需要管理员权限运行（已启用应用内断线告警与自动重连兜底）".to_string());
    }

    // Block outbound IPv4 traffic to non-LAN/non-loopback public ranges while keeping LAN & local helper reachable.
    let out = std::process::Command::new(&netsh_exe)
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={RULE_NAME_V4}"),
            "dir=out",
            "action=block",
            "remoteip=1.0.0.0-9.255.255.255,11.0.0.0-100.63.255.255,100.128.0.0-126.255.255.255,128.0.0.0-169.253.255.255,169.255.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255",
            "enable=yes",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行 netsh 失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!("添加防火墙断流规则失败: {}{}", stdout.trim(), stderr.trim()));
    }
    // Also block public IPv6 unicast (`2000::/3`) so IPv6 does not leak past the fallback Kill Switch.
    let out_v6 = std::process::Command::new(&netsh_exe)
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={RULE_NAME_V6}"),
            "dir=out",
            "action=block",
            "remoteip=2000::/3",
            "enable=yes",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行 netsh (IPv6) 失败: {e}"))?;
    if !out_v6.status.success() {
        let stderr = String::from_utf8_lossy(&out_v6.stderr);
        let stdout = String::from_utf8_lossy(&out_v6.stdout);
        return Err(format!(
            "添加 IPv6 防火墙断流规则失败: {}{}",
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn set_kill_switch_firewall(_enable: bool) -> Result<(), String> {
    Ok(())
}

/// Performs an emergency network recovery: clears residual system proxy, disables both WFP
/// (`TTunHelper`) and Windows Firewall Kill Switch rules, and flushes OS DNS cache.
pub fn emergency_network_reset() -> Vec<String> {
    let mut actions = Vec::new();
    match clear_system_proxy() {
        Ok(()) => actions.push("已清理系统代理与 PAC 设置".to_string()),
        Err(e) => actions.push(format!("清理系统代理失败: {e}")),
    }
    let wfp_res = call_helper_pipe(&crate::helper_proto::HelperPipeRequest::KillSwitch(
        crate::helper_proto::HelperKillSwitchRequest { enable: false },
    ));
    if wfp_res.is_ok() {
        actions.push("已解除 TTunHelper 原生 WFP 断流保护".to_string());
    }
    match set_kill_switch_firewall(false) {
        Ok(()) => actions.push("已移除断流防火墙规则".to_string()),
        Err(e) => actions.push(format!("移除断流防火墙规则失败: {e}")),
    }
    flush_windows_dns_cache();
    actions.push("已刷新系统 DNS 缓存".to_string());
    actions
}

/// Computes a lightweight fingerprint of currently UP physical network interfaces and their
/// unicast IP addresses so the app detects Wi-Fi SSID switches, DHCP renewals, or wake-from-sleep.
#[cfg(windows)]
pub fn current_network_fingerprint() -> u64 {
    use std::hash::{Hash, Hasher};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, GetUnicastIpAddressTable, MIB_IF_ROW2, MIB_IF_TABLE2,
        MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr) == 0 && !table_ptr.is_null() {
            let num = (*table_ptr).NumEntries as usize;
            let rows = std::slice::from_raw_parts(
                (*table_ptr).Table.as_ptr() as *const MIB_IF_ROW2,
                num,
            );
            for row in rows {
                let flags = row.InterfaceAndOperStatusFlags._bitfield;
                let is_filter = (flags & 0x02) != 0;
                if row.OperStatus != IfOperStatusUp || row.PhysicalAddressLength == 0 || is_filter {
                    continue;
                }
                let len = row
                    .Alias
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(row.Alias.len());
                let alias = String::from_utf16_lossy(&row.Alias[..len]);
                if alias.eq_ignore_ascii_case("T") || alias.eq_ignore_ascii_case("Orbsi") {
                    continue;
                }
                alias.hash(&mut hasher);
                row.Mtu.hash(&mut hasher);
            }
            FreeMibTable(table_ptr as *const _);
        }

        let mut ip_table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_UNSPEC, &mut ip_table) == 0 && !ip_table.is_null() {
            let num = (*ip_table).NumEntries as usize;
            let rows = std::slice::from_raw_parts(
                (*ip_table).Table.as_ptr() as *const MIB_UNICASTIPADDRESS_ROW,
                num,
            );
            for row in rows {
                let family = row.Address.si_family;
                if family == AF_INET {
                    let addr = row.Address.Ipv4.sin_addr.S_un.S_addr;
                    // Ignore loopback 127.x.x.x and TUN 172.19.x.x / 198.18.x.x
                    let octets = addr.to_ne_bytes();
                    if octets[0] == 127
                        || (octets[0] == 172 && octets[1] == 19)
                        || (octets[0] == 198 && octets[1] == 18)
                    {
                        continue;
                    }
                    octets.hash(&mut hasher);
                } else if family == AF_INET6 {
                    let bytes = row.Address.Ipv6.sin6_addr.u.Byte;
                    // Ignore ::1, link-local fe80::/10, and sing-box TUN fdfe:dcba::/32
                    if bytes == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                        || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80)
                        || (bytes[0] == 0xfd && bytes[1] == 0xfe && bytes[2] == 0xdc && bytes[3] == 0xba)
                    {
                        continue;
                    }
                    bytes.hash(&mut hasher);
                }
            }
            FreeMibTable(ip_table as *const _);
        }
    }
    hasher.finish()
}

#[cfg(not(windows))]
pub fn current_network_fingerprint() -> u64 {
    0
}

/// Returns `true` for global unicast IPv6 addresses (`2000::/3`), excluding unspecified (`::`),
/// loopback (`::1`), link-local (`fe80::/10`), and ULA (`fc00::/7`, such as disconnected VPN
/// adapters or our own Wintun `fdfe:dcba::/32`).
fn is_global_unicast_ipv6(b: [u8; 16]) -> bool {
    (b[0] & 0xe0) == 0x20
}

/// Returns `true` if the host currently has at least one preferred global unicast IPv6 (`2000::/3`)
/// address. Used to decide whether to attach an IPv6 address to Wintun when IPv6 proxying is
/// disabled (captures dual-stack IPv6 bypasses without false positives from disconnected virtual
/// adapters holding static ULAs such as `fd00::/8`, and without failing on IPv6-disabled hosts).
#[cfg(windows)]
pub fn has_operational_ipv6() -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_ROW,
        MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, IpDadStatePreferred};

    unsafe {
        let mut ip_table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_INET6, &mut ip_table) != 0 || ip_table.is_null() {
            return false;
        }
        let num = (*ip_table).NumEntries as usize;
        let rows = std::slice::from_raw_parts(
            (*ip_table).Table.as_ptr() as *const MIB_UNICASTIPADDRESS_ROW,
            num,
        );
        let found = rows.iter().any(|row| {
            row.Address.si_family == AF_INET6
                && row.DadState == IpDadStatePreferred
                && is_global_unicast_ipv6(row.Address.Ipv6.sin6_addr.u.Byte)
        });
        FreeMibTable(ip_table as *const _);
        found
    }
}

#[cfg(not(windows))]
pub fn has_operational_ipv6() -> bool {
    false
}

/// Probes whether a third-party Windows WFP loopback redirector (e.g. another VPN / AdGuard VPN /
/// transparent proxy) breaks outbound TCP sockets pinned to the physical NIC via `IP_UNICAST_IF`
/// (`WSAEADDRNOTAVAIL` / error 10049: "The requested address is not valid in its context").
///
/// Only touches the local physical IPv4 default gateway (`<gw>:80`, 250ms non-blocking timeout),
/// never sends traffic to the internet, and only returns `Some(...)` on exact `WSAEADDRNOTAVAIL`.
#[cfg(windows)]
pub fn probe_unicast_if_wfp_conflict() -> Option<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{
        closesocket, connect, getsockopt, ioctlsocket, select, setsockopt, socket, AF_INET,
        FD_SET, FIONBIO, INVALID_SOCKET, IPPROTO_IP, IPPROTO_TCP, IP_UNICAST_IF, SOCKADDR,
        SOCKADDR_IN, SOCKET_ERROR, SOCK_STREAM, SOL_SOCKET, SO_ERROR, TIMEVAL, WSAEADDRNOTAVAIL,
        WSAEWOULDBLOCK, WSAGetLastError,
    };

    // Ensure Winsock is initialized via Rust stdlib without leaking WSAStartup/WSACleanup pairs.
    let _ = std::net::UdpSocket::bind("127.0.0.1:0");

    let (if_index, gw_s_addr) = unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let num = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts(
            (*table).Table.as_ptr() as *const MIB_IPFORWARD_ROW2,
            num,
        );
        let mut best: Option<(u32, u32, u32)> = None;
        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0
                || row.NextHop.si_family != AF_INET
                || row.InterfaceIndex == 0
            {
                continue;
            }
            let addr = row.NextHop.Ipv4.sin_addr.S_un.S_addr;
            let octets = addr.to_ne_bytes();
            // Skip on-link (0.0.0.0), loopback (127.x), and our own Wintun subnet (172.19.0.x).
            if addr == 0
                || octets[0] == 127
                || (octets[0] == 172 && octets[1] == 19 && octets[2] == 0)
            {
                continue;
            }
            let metric = row.Metric;
            if best.is_none_or(|(m, _, _)| metric < m) {
                best = Some((metric, row.InterfaceIndex, addr));
            }
        }
        FreeMibTable(table as *const _);
        let (_, idx, gw) = best?;
        (idx, gw)
    };

    unsafe {
        let sock = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
        if sock == INVALID_SOCKET {
            return None;
        }

        let mut nonblocking: u32 = 1;
        let _ = ioctlsocket(sock, FIONBIO, &mut nonblocking);

        // Windows IP_UNICAST_IF expects the interface index in network byte order (big-endian).
        let if_be: u32 = if_index.to_be();
        if setsockopt(
            sock,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&if_be as *const u32) as *const u8,
            std::mem::size_of::<u32>() as i32,
        ) != 0
        {
            closesocket(sock);
            return None;
        }

        let mut dst: SOCKADDR_IN = std::mem::zeroed();
        dst.sin_family = AF_INET;
        dst.sin_port = 80u16.to_be();
        dst.sin_addr.S_un.S_addr = gw_s_addr;

        let mut err_code: i32 = 0;
        let rc = connect(
            sock,
            (&dst as *const SOCKADDR_IN) as *const SOCKADDR,
            std::mem::size_of::<SOCKADDR_IN>() as i32,
        );
        if rc == SOCKET_ERROR {
            let last = WSAGetLastError();
            if last == WSAEADDRNOTAVAIL {
                err_code = last;
            } else if last == WSAEWOULDBLOCK {
                let mut write_set: FD_SET = std::mem::zeroed();
                write_set.fd_count = 1;
                write_set.fd_array[0] = sock;
                let mut except_set: FD_SET = std::mem::zeroed();
                except_set.fd_count = 1;
                except_set.fd_array[0] = sock;
                let tv = TIMEVAL {
                    tv_sec: 0,
                    tv_usec: 250_000,
                };
                if select(0, std::ptr::null_mut(), &mut write_set, &mut except_set, &tv) > 0 {
                    let mut so_err: i32 = 0;
                    let mut len = std::mem::size_of::<i32>() as i32;
                    if getsockopt(
                        sock,
                        SOL_SOCKET,
                        SO_ERROR,
                        (&mut so_err as *mut i32) as *mut u8,
                        &mut len,
                    ) == 0
                    {
                        err_code = so_err;
                    }
                }
            }
        }
        closesocket(sock);

        if err_code == WSAEADDRNOTAVAIL {
            Some(
                "检测到第三方 WFP 网络代理/VPN 驱动（如 AdGuard VPN 等）拦截了物理网卡出站绑定（错误 10049），会导致内核无法连接任何节点与直连地址；请退出/暂停该软件，或将 sing-box.exe 加入其排除列表"
                    .to_string(),
            )
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
pub fn probe_unicast_if_wfp_conflict() -> Option<String> {
    None
}

/// Starts the installed `TTunHelper` service on demand without UAC (requires SDDL `SERVICE_START`
/// granted during initial installation).
#[cfg(windows)]
pub fn start_helper_service_if_installed() -> Result<(), String> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, StartServiceW, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_START,
    };

    const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
    let svc_name = to_wide(HELPER_SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err("无法连接 Windows 服务管理器".to_string());
        }
        let svc = OpenServiceW(
            scm,
            svc_name.as_ptr(),
            SERVICE_START | SERVICE_QUERY_STATUS,
        );
        if svc.is_null() {
            CloseServiceHandle(scm);
            return Err("无法打开 TTunHelper 服务（可能未授予按需启动权限）".to_string());
        }
        let ok = StartServiceW(svc, 0, std::ptr::null());
        let err = GetLastError();
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 && err != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!("按需启动 TTunHelper 失败 (Win32 error {err})"));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn start_helper_service_if_installed() -> Result<(), String> {
    Err("仅支持 Windows".to_string())
}

/// Sends a single JSON-line request over the DACL-protected `\\.\pipe\TTunHelper` Named Pipe,
/// retrying briefly via `WaitNamedPipeW` on `ERROR_PIPE_BUSY`.
#[cfg(windows)]
pub fn call_helper_pipe(req: &crate::helper_proto::HelperPipeRequest) -> Result<String, String> {
    use std::io::{BufRead, BufReader, Write};
    const ERROR_PIPE_BUSY: i32 = 231;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
    }

    let payload = serde_json::to_string(req).map_err(|e| format!("序列化管道请求失败: {e}"))?;
    let pipe_w = to_wide(crate::helper_proto::HELPER_PIPE_NAME);
    let mut file = None;
    let mut last_err = None;
    for _ in 0..4 {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(crate::helper_proto::HELPER_PIPE_NAME)
        {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                unsafe {
                    let _ = WaitNamedPipeW(pipe_w.as_ptr(), 500);
                }
                last_err = Some(e);
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    let mut file = file.ok_or_else(|| {
        format!(
            "打开命名管道失败: {}",
            last_err.map(|e| e.to_string()).unwrap_or_default()
        )
    })?;
    file.write_all(payload.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.flush())
        .map_err(|e| format!("写入命名管道失败: {e}"))?;
    let mut reader = BufReader::new(file);
    let mut resp = String::new();
    reader
        .read_line(&mut resp)
        .map_err(|e| format!("读取命名管道响应失败: {e}"))?;
    let trimmed = resp.trim().to_string();
    if trimmed.is_empty() {
        return Err("命名管道返回空响应".to_string());
    }
    Ok(trimmed)
}

#[cfg(not(windows))]
pub fn call_helper_pipe(_req: &crate::helper_proto::HelperPipeRequest) -> Result<String, String> {
    Err("仅支持 Windows".to_string())
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn global_unicast_ipv6_excludes_ula_link_local_loopback_and_tun() {
        // Disconnected virtual NIC ULA (e.g. aTrustVNIC)
        assert!(!is_global_unicast_ipv6(
            "fd53:414e:4746:4f52:2f87:7730:a0de:c924"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets()
        ));
        // Own Wintun ULA
        assert!(!is_global_unicast_ipv6(
            "fdfe:dcba:9876::1".parse::<Ipv6Addr>().unwrap().octets()
        ));
        // Link-local, loopback, unspecified, multicast
        assert!(!is_global_unicast_ipv6(
            "fe80::1".parse::<Ipv6Addr>().unwrap().octets()
        ));
        assert!(!is_global_unicast_ipv6(Ipv6Addr::LOCALHOST.octets()));
        assert!(!is_global_unicast_ipv6(Ipv6Addr::UNSPECIFIED.octets()));
        assert!(!is_global_unicast_ipv6(
            "ff02::1".parse::<Ipv6Addr>().unwrap().octets()
        ));

        // Real global unicast IPv6 (`2000::/3`)
        assert!(is_global_unicast_ipv6(
            "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap().octets()
        ));
        assert!(is_global_unicast_ipv6(
            "2408:8207:1234::1".parse::<Ipv6Addr>().unwrap().octets()
        ));
        assert!(is_global_unicast_ipv6(
            "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap().octets()
        ));
    }

    #[test]
    fn unicast_if_wfp_probe_and_ipv6_detection_run_safely() {
        let _ = has_operational_ipv6();
        let _ = probe_unicast_if_wfp_conflict();
    }
}
