use windows::Win32::Foundation::{HWND, LPARAM, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    GetMonitorInfoW, HMONITOR, MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTOPRIMARY, MONITORINFO,
    MonitorFromPoint, MonitorFromWindow,
};

use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForMonitor, MDT_EFFECTIVE_DPI,
    SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::WindowsAndMessaging::{
    ASFW_ANY, AllowSetForegroundWindow, FindWindowW, GetWindowRect, IsIconic, IsWindowVisible,
    SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindow,
};

use crate::window_plan::MonitorMetrics;

pub fn enable_per_monitor_dpi_awareness() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

pub fn read_windows_text_scale_percent() -> u32 {
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    let subkey: Vec<u16> = "Software\\Microsoft\\Accessibility\0"
        .encode_utf16()
        .collect();
    let value_name: Vec<u16> = "TextScaleFactor\0".encode_utf16().collect();

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return 100;
        }

        let mut val_type = REG_VALUE_TYPE(0);
        let mut data: u32 = 100;
        let mut data_len = std::mem::size_of::<u32>() as u32;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(value_name.as_ptr()),
            None,
            Some(&mut val_type),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut data_len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);

        if ok && val_type == REG_DWORD && (100..=225).contains(&data) {
            data
        } else {
            100
        }
    }
}

fn metrics_from_hmonitor(hmon: HMONITOR) -> Option<MonitorMetrics> {
    if hmon.is_invalid() {
        return None;
    }
    unsafe {
        let mut info = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if !GetMonitorInfoW(hmon, &mut info).as_bool() {
            return None;
        }
        let mut dpi_x: u32 = 96;
        let mut dpi_y: u32 = 96;
        if GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y).is_err() {
            dpi_x = 96;
        }
        let m = info.rcMonitor;
        let w = info.rcWork;
        Some(MonitorMetrics {
            phys_w: (m.right - m.left).max(640),
            phys_h: (m.bottom - m.top).max(480),
            work_left: w.left,
            work_top: w.top,
            work_w: (w.right - w.left).max(640),
            work_h: (w.bottom - w.top).max(480),
            dpi: dpi_x.clamp(96, 288),
        })
    }
}

pub fn query_primary_monitor_metrics() -> MonitorMetrics {
    unsafe {
        let hmon = MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY);
        metrics_from_hmonitor(hmon).unwrap_or_else(MonitorMetrics::fallback_1080p)
    }
}

pub fn query_window_monitor_metrics(hwnd_raw: isize) -> Option<MonitorMetrics> {
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        metrics_from_hmonitor(hmon)
    }
}

pub fn t_hwnd() -> Option<isize> {
    named_hwnd(crate::app::MAIN_WINDOW_TITLE)
}
pub fn named_hwnd(title: &str) -> Option<isize> {
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextW, GetWindowThreadProcessId,
    };
    use windows::core::BOOL;

    struct SearchCtx {
        target_pid: u32,
        target_title: String,
        found: Option<isize>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = unsafe { &mut *(lparam.0 as *mut SearchCtx) };
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
        }
        if pid != ctx.target_pid {
            return BOOL(1);
        }
        let mut buf = [0u16; 256];
        let len = unsafe { GetWindowTextW(hwnd, &mut buf) };
        if len > 0 {
            let text = String::from_utf16_lossy(&buf[..len as usize]);
            if text == ctx.target_title {
                ctx.found = Some(hwnd.0 as isize);
                return BOOL(0);
            }
        }
        BOOL(1)
    }

    let mut ctx = SearchCtx {
        target_pid: unsafe { GetCurrentProcessId() },
        target_title: title.to_string(),
        found: None,
    };
    unsafe {
        let _ = EnumWindows(Some(enum_cb), LPARAM(&mut ctx as *mut SearchCtx as isize));
    }
    ctx.found
}
pub fn t_monitor() -> MonitorMetrics {
    named_hwnd(crate::app::MINI_WINDOW_TITLE)
        .or_else(t_hwnd)
        .and_then(query_window_monitor_metrics)
        .unwrap_or_else(query_primary_monitor_metrics)
}

pub fn get_window_rect(hwnd_raw: isize) -> Option<(i32, i32, i32, i32)> {
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        if IsIconic(hwnd).as_bool() {
            return None;
        }
        let mut rc = RECT::default();
        if GetWindowRect(hwnd, &mut rc).is_err() {
            return None;
        }
        // Reject Windows minimized sentinel coords (~ -32000, -32000)
        if rc.left < -10_000 && rc.top < -10_000 {
            return None;
        }
        let w = rc.right - rc.left;
        let h = rc.bottom - rc.top;
        if w <= 0 || h <= 0 {
            return None;
        }
        Some((rc.left, rc.top, w, h))
    }
}

pub fn open_external_url(url: &str) {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::core::PCWSTR;

    let verb: Vec<u16> = "open\0".encode_utf16().collect();
    let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let _ = ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOW,
        );
    }
}

/// Returns unused working-set pages to Windows when main window hides to mini bar or tray.
pub fn trim_working_set() {
    use windows::Win32::System::ProcessStatus::K32EmptyWorkingSet;
    use windows::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let _ = K32EmptyWorkingSet(GetCurrentProcess());
    }
}

/// Reads cumulative (in_bytes, out_bytes) across operational physical Ethernet/Wi-Fi adapters
/// via `GetIfTable2`, excluding loopback, tunnel, and filter drivers to avoid double counting.
pub fn read_system_nic_totals() -> Option<(u64, u64)> {
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr).is_err() || table_ptr.is_null() {
            return None;
        }
        let num = (*table_ptr).NumEntries as usize;
        let rows =
            std::slice::from_raw_parts((*table_ptr).Table.as_ptr() as *const MIB_IF_ROW2, num);
        let mut rx_total: u64 = 0;
        let mut tx_total: u64 = 0;
        for row in rows {
            if row.OperStatus != IfOperStatusUp {
                continue;
            }
            // MIB_IF_TYPE_ETHERNET_CSMACD = 6, IF_TYPE_IEEE80211 = 71
            if row.Type != 6 && row.Type != 71 {
                continue;
            }
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let is_hardware = (flags & 0x01) != 0;
            let is_filter = (flags & 0x02) != 0;
            if !is_hardware || is_filter {
                continue;
            }
            rx_total = rx_total.saturating_add(row.InOctets);
            tx_total = tx_total.saturating_add(row.OutOctets);
        }
        FreeMibTable(table_ptr as *const _);
        Some((rx_total, tx_total))
    }
}

pub struct SingleInstanceGuard {
    handle: windows::Win32::Foundation::HANDLE,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

pub const SINGLE_INSTANCE_MUTEX_NAME: &str = "Local\\TSingleInstanceMutex";
pub const QUIT_EVENT_NAME: &str = "Local\\TQuitEvent";
pub const SHOW_EVENT_NAME: &str = "Local\\TShowEvent";

/// Signals any running `orbsi.exe` instance to stop TUN cleanly and exit (`--quit`),
/// then waits up to 12 s for its single-instance mutex to release. Used by Inno Setup
/// upgrades and in-app updates so `orbsi.exe` and `mihomo.exe` never hold files locked.
pub fn request_running_instance_quit() -> bool {
    use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError};
    use windows::Win32::System::Threading::{
        CreateEventW, OpenMutexW, SYNCHRONIZATION_ACCESS_RIGHTS, SetEvent,
    };
    use windows::core::PCWSTR;

    let mutex_w: Vec<u16> = SINGLE_INSTANCE_MUTEX_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let is_running = || unsafe {
        match OpenMutexW(
            SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000),
            false,
            PCWSTR(mutex_w.as_ptr()),
        ) {
            Ok(h) => {
                let _ = CloseHandle(h);
                true
            }
            Err(_) => GetLastError() == ERROR_ACCESS_DENIED,
        }
    };

    if !is_running() {
        return true;
    }

    let ev_w: Vec<u16> = QUIT_EVENT_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // Keep the signalled event alive while the first instance is still mounting
    // its NSH root. The listener can open the same event after this request.
    let Ok(event) = (unsafe { CreateEventW(None, false, false, PCWSTR(ev_w.as_ptr())) }) else {
        return false;
    };
    let notified = unsafe { SetEvent(event).is_ok() };
    if notified {
        for _ in 0..120 {
            if !is_running() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    unsafe {
        let _ = CloseHandle(event);
    }
    !is_running()
}

/// Blocks on `Local\OrbsiQuitEvent` with 0% CPU until another process runs `orbsi.exe --quit`.
pub fn wait_for_quit_event_blocking() -> bool {
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};
    use windows::core::PCWSTR;

    let ev_w: Vec<u16> = QUIT_EVENT_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let Ok(ev) = CreateEventW(None, false, false, PCWSTR(ev_w.as_ptr())) else {
            return false;
        };
        let signaled = WaitForSingleObject(ev, INFINITE) == WAIT_OBJECT_0;
        let _ = CloseHandle(ev);
        signaled
    }
}

/// Listens on `Local\TShowEvent` so second-instance launches reliably dispatch `Message::ShowMain`
/// even if Windows denies `SetForegroundWindow`.
pub fn listen_for_show_events_blocking(mut on_show: impl FnMut()) {
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};
    use windows::core::PCWSTR;

    let ev_w: Vec<u16> = SHOW_EVENT_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let Ok(ev) = CreateEventW(None, false, false, PCWSTR(ev_w.as_ptr())) else {
            return;
        };
        while WaitForSingleObject(ev, INFINITE) == WAIT_OBJECT_0 {
            on_show();
        }
        let _ = CloseHandle(ev);
    }
}

pub fn acquire_single_instance(
    _main_title: &str,
    _mini_title: &str,
    silent: bool,
) -> Option<SingleInstanceGuard> {
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    use windows::Win32::System::Threading::{CreateEventW, CreateMutexW, SetEvent};
    use windows::core::PCWSTR;

    let name: Vec<u16> = SINGLE_INSTANCE_MUTEX_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let Ok(handle) = CreateMutexW(None, false, PCWSTR(name.as_ptr())) else {
            return None;
        };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            if !silent {
                let _ = AllowSetForegroundWindow(ASFW_ANY);
                let ev_w: Vec<u16> = SHOW_EVENT_NAME
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                if let Ok(ev) = CreateEventW(None, false, false, PCWSTR(ev_w.as_ptr())) {
                    let _ = SetEvent(ev);
                    let _ = windows::Win32::Foundation::CloseHandle(ev);
                }
            }
            let _ = windows::Win32::Foundation::CloseHandle(handle);
            return None;
        }
        Some(SingleInstanceGuard { handle })
    }
}

const AUTOSTART_RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const AUTOSTART_VALUE_NAME: &str = "T";
const LEGACY_AUTOSTART_VALUE_NAME: &str = "Orbsi";

/// Returns whether `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Orbsi` is registered.
pub fn is_autostart_enabled() -> bool {
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    let subkey: Vec<u16> = AUTOSTART_RUN_SUBKEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val_name: Vec<u16> = AUTOSTART_VALUE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let legacy_name: Vec<u16> = LEGACY_AUTOSTART_VALUE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return false;
        }
        let mut val_type = REG_VALUE_TYPE(0);
        let mut byte_len: u32 = 0;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut byte_len),
        )
        .is_ok()
            || RegQueryValueExW(
                hkey,
                PCWSTR(legacy_name.as_ptr()),
                None,
                Some(&mut val_type),
                None,
                Some(&mut byte_len),
            )
            .is_ok();
        let _ = RegCloseKey(hkey);
        ok && val_type == REG_SZ && byte_len > 2
    }
}

/// Registers or removes silent background autostart (`"<exe>" --autostart`) under HKCU Run.
pub fn set_autostart_enabled(enable: bool) -> Result<(), String> {
    use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegDeleteValueW,
        RegOpenKeyExW, RegSetValueExW,
    };
    use windows::core::PCWSTR;

    let subkey: Vec<u16> = AUTOSTART_RUN_SUBKEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val_name: Vec<u16> = AUTOSTART_VALUE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut hkey = HKEY::default();
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_SET_VALUE,
            &mut hkey,
        )
        .ok()
        .map_err(|e| format!("打开开机自启注册表项失败: {e}"))?;

        let legacy_name: Vec<u16> = LEGACY_AUTOSTART_VALUE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let _ = RegDeleteValueW(hkey, PCWSTR(legacy_name.as_ptr()));
        let result = if enable {
            let exe = std::env::current_exe().map_err(|e| format!("定位当前程序路径失败: {e}"))?;
            let cmd = format!("\"{}\" --autostart", exe.display());
            let data_w: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
            let bytes = std::slice::from_raw_parts(
                data_w.as_ptr() as *const u8,
                data_w.len() * std::mem::size_of::<u16>(),
            );
            RegSetValueExW(
                hkey,
                PCWSTR(val_name.as_ptr()),
                Some(0),
                REG_SZ,
                Some(bytes),
            )
            .ok()
            .map_err(|e| format!("写入开机自启项失败: {e}"))
        } else {
            let err = RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr()));
            if err.is_ok() || err == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(format!("移除开机自启项失败: {err:?}"))
            }
        };

        let _ = RegCloseKey(hkey);
        result
    }
}
pub fn move_window_to(hwnd_raw: isize, x: i32, y: i32) {
    use windows::Win32::UI::WindowsAndMessaging::{
        SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER, SetWindowPos,
    };
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            None,
            x,
            y,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

/// Apply Orbsi's theme to the frameless system window as well as its content.
pub fn theme_frame(title: &str, palette: crate::theme::TPalette, mini: bool) {
    use windows::Win32::Graphics::Dwm::{
        DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
        DWMWCP_ROUND, DWMWCP_ROUNDSMALL, DwmSetWindowAttribute,
    };
    let Some(value) = named_hwnd(title) else {
        return;
    };
    let h = HWND(value as *mut _);
    let corner = if mini {
        DWMWCP_ROUNDSMALL
    } else {
        DWMWCP_ROUND
    };
    let dark = i32::from(palette.is_dark);
    let c = palette.dwm_border_rgb;
    let bgr = (c >> 16 & 255) | (c & 0xff00) | ((c & 255) << 16);
    unsafe {
        let _ = DwmSetWindowAttribute(
            h,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            std::ptr::from_ref(&corner).cast(),
            std::mem::size_of_val(&corner) as u32,
        );
        let _ = DwmSetWindowAttribute(
            h,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark as *const i32).cast(),
            4,
        );
        let _ = DwmSetWindowAttribute(h, DWMWA_BORDER_COLOR, (&bgr as *const u32).cast(), 4);
    }
}

/// NSH reserves F11 in its standalone host. Orbsi has always used that key
/// for its view menu. Translate it only in the main window's own message loop.
pub fn install_view_menu_shortcut(
    hwnd: isize,
    tx: tokio::sync::mpsc::UnboundedSender<crate::app::Message>,
) {
    use std::cell::RefCell;
    use windows::Win32::Foundation::LRESULT;
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetKeyState, VK_BROWSER_BACK, VK_CONTROL, VK_F11, VK_MENU, VK_SHIFT,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, HHOOK, MSG, PM_REMOVE, SetWindowsHookExW, WH_GETMESSAGE, WM_KEYDOWN,
        WM_NULL,
    };
    struct Binding {
        hwnd: isize,
        sender: tokio::sync::mpsc::UnboundedSender<crate::app::Message>,
        hook: HHOOK,
    }
    impl Drop for Binding {
        fn drop(&mut self) {
            unsafe {
                let _ = windows::Win32::UI::WindowsAndMessaging::UnhookWindowsHookEx(self.hook);
            }
        }
    }
    thread_local! {static BINDING:RefCell<Option<Binding>>=const{RefCell::new(None)};}
    unsafe extern "system" fn shortcut(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
        if code >= 0 && w.0 == PM_REMOVE.0 as usize && l.0 != 0 {
            // WH_GETMESSAGE supplies a writable MSG on this UI thread.
            let m = unsafe { &mut *(l.0 as *mut MSG) };
            if m.message == WM_KEYDOWN
                && (m.wParam.0 == VK_F11.0 as usize || m.wParam.0 == VK_BROWSER_BACK.0 as usize)
            {
                BINDING.with_borrow(|binding| {
                    if let Some(b) = binding
                        && m.hwnd.0 as isize == b.hwnd
                        && [VK_CONTROL, VK_SHIFT, VK_MENU]
                            .iter()
                            .all(|vk| unsafe { GetKeyState(vk.0 as i32) } >= 0)
                    {
                        if m.lParam.0 & (1 << 30) == 0 {
                            let cmd = if m.wParam.0 == VK_F11.0 as usize {
                                crate::app::Message::ViewMenuRequested
                            } else {
                                crate::app::Message::Back
                            };
                            let _ = b.sender.send(cmd);
                        }
                        m.message = WM_NULL;
                    }
                });
            }
        }
        unsafe { CallNextHookEx(None, code, w, l) }
    }
    BINDING.with_borrow_mut(|slot| {
        if slot.as_ref().is_some_and(|b| b.hwnd == hwnd) {
            return;
        }
        if let Ok(hook) =
            unsafe { SetWindowsHookExW(WH_GETMESSAGE, Some(shortcut), None, GetCurrentThreadId()) }
        {
            *slot = Some(Binding {
                hwnd,
                sender: tx,
                hook,
            });
        }
    });
}

pub fn read_clipboard_text() -> Result<String, String> {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    };
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT).is_err() {
            return Err("剪贴板中没有文本内容".to_string());
        }
        OpenClipboard(None).map_err(|_| "无法打开剪贴板".to_string())?;
        let result = (|| {
            let handle = GetClipboardData(CF_UNICODETEXT)
                .map_err(|_| "读取剪贴板数据失败".to_string())?;
            let hglobal = HGLOBAL(handle.0);
            let max_units = GlobalSize(hglobal) / 2;
            let ptr = GlobalLock(hglobal) as *const u16;
            if ptr.is_null() {
                return Err("剪贴板文本锁定失败".to_string());
            }
            let mut len = 0usize;
            while len < max_units && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16_lossy(slice);
            let _ = GlobalUnlock(hglobal);
            Ok(text)
        })();
        let _ = CloseClipboard();
        result
    }
}

/// Enumerates unique `.exe` basenames of running local Windows processes, sorted alphabetically.
pub fn list_running_processes() -> Vec<String> {
    use std::collections::BTreeMap;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::EnumProcesses;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::core::PWSTR;

    let mut pids = vec![0u32; 2048];
    let mut bytes_returned = 0u32;
    let ok = unsafe {
        EnumProcesses(
            pids.as_mut_ptr(),
            (pids.len() * std::mem::size_of::<u32>()) as u32,
            &mut bytes_returned,
        )
    };
    if ok.is_err() {
        return Vec::new();
    }
    let count = (bytes_returned as usize) / std::mem::size_of::<u32>();
    let mut unique: BTreeMap<String, String> = BTreeMap::new();
    let mut buf = [0u16; 512];

    for &pid in &pids[..count.min(pids.len())] {
        if pid == 0 {
            continue;
        }
        unsafe {
            let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                continue;
            };
            let mut len = buf.len() as u32;
            let got = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            );
            let _ = CloseHandle(handle);
            if got.is_ok() && len > 0 {
                let path = String::from_utf16_lossy(&buf[..len as usize]);
                if let Some(name) = path.rsplit(['\\', '/']).next() {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        unique
                            .entry(trimmed.to_ascii_lowercase())
                            .or_insert_with(|| trimmed.to_string());
                    }
                }
            }
        }
    }
    unique.into_values().collect()
}
