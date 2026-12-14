#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod wfp;

#[cfg(windows)]
mod win_service {
    use t_core::helper_proto::{
        HelperKillSwitchRequest, HelperPingResponse, HelperPipeRequest, HelperStartRequest,
        HelperStartResponse, HelperStopResponse, HELPER_DISPLAY_NAME, HELPER_INSTALL_DIR_REL,
        HELPER_PIPE_NAME, HELPER_PORT_REG_VALUE, HELPER_PROTOCOL_VERSION,
        HELPER_RUNTIME_REG_SUBKEY, HELPER_SERVICE_NAME,
    };
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD,
        REG_EXPAND_SZ, REG_OPTION_VOLATILE, REG_SZ,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
        OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceStatus,
        StartServiceCtrlDispatcherW, StartServiceW, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const MIB_TCP_STATE_ESTAB: u32 = 5;
    const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
    const MAX_HTTP_HEADERS: usize = 32;
    const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

    struct JobGuard(HANDLE);
    unsafe impl Send for JobGuard {}
    impl Drop for JobGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct ManagedCore {
        child: Child,
        _job: Option<JobGuard>,
        generation: u64,
    }

    struct ServiceState {
        owner_sid: String,
        owner_profile_root: Option<PathBuf>,
        core_exe: PathBuf,
        listen_port: u16,
        lifecycle: Mutex<()>,
        managed: Mutex<Option<ManagedCore>>,
        wfp_ks: Mutex<Option<crate::wfp::WfpKillSwitch>>,
        generation: Mutex<u64>,
        shutdown: AtomicBool,
    }

    impl ServiceState {
        fn stop_core(&self) {
            let _life = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
            self.stop_core_locked();
        }

        fn stop_core_locked(&self) {
            let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut mc) = guard.take() {
                let _ = mc.child.kill();
                let _ = mc.child.wait();
            }
        }

        fn set_kill_switch(&self, enable: bool) -> Result<(), String> {
            let mut ks = self.wfp_ks.lock().unwrap_or_else(|e| e.into_inner());
            if enable {
                if ks.is_none() {
                    let sb = install_root_dir().join("sing-box.exe");
                    let allowed_app = if sb.is_file() {
                        Some(sb.as_path())
                    } else if self.core_exe.is_file() {
                        Some(self.core_exe.as_path())
                    } else {
                        None
                    };
                    *ks = Some(crate::wfp::WfpKillSwitch::engage(allowed_app)?);
                }
            } else {
                *ks = None;
            }
            Ok(())
        }

        fn ping_response(&self) -> HelperPingResponse {
            let (running, pid) = {
                let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(mc) = guard.as_mut() {
                    if mc.child.try_wait().ok().flatten().is_none() {
                        (true, Some(mc.child.id()))
                    } else {
                        *guard = None;
                        (false, None)
                    }
                } else {
                    (false, None)
                }
            };
            HelperPingResponse {
                version: HELPER_PROTOCOL_VERSION,
                service: HELPER_SERVICE_NAME.to_string(),
                core_running: running,
                core_pid: pid,
            }
        }

        fn stop_core_if_generation(&self, gen_id: u64) {
            {
                let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
                if guard.as_ref().is_some_and(|mc| mc.generation == gen_id)
                    && let Some(mut mc) = guard.take()
                {
                    let _ = mc.child.kill();
                    let _ = mc.child.wait();
                }
            }
            // If T.exe crashed or exited while WFP Kill Switch was engaged (even after `helper_stop`
            // already cleared `self.managed`), release WFP filters so the user is never left offline.
            let current_gen = *self.generation.lock().unwrap_or_else(|e| e.into_inner());
            if current_gen == gen_id {
                let mut ks = self.wfp_ks.lock().unwrap_or_else(|e| e.into_inner());
                ks.take();
            }
        }

        fn start_core(
            self: &Arc<Self>,
            req: &HelperStartRequest,
            authenticated_pid: Option<u32>,
        ) -> Result<u32, String> {
            let _life = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
            let home_path = PathBuf::from(&req.home_dir);
            let cfg_path = PathBuf::from(&req.config_path);

            // Fail-closed: always require a resolved owner profile root and canonical path containment.
            let profile_root = self
                .owner_profile_root
                .as_ref()
                .ok_or_else(|| "无法验证用户数据目录权限，拒绝启动".to_string())?;
            let allowed = profile_root.join("AppData").join("Local").join("T");
            let allowed_canon = fs::canonicalize(&allowed)
                .map_err(|_| "允许的 T 用户数据目录不存在或不可访问".to_string())?;
            let home_canon = fs::canonicalize(&home_path)
                .map_err(|_| "运行目录不存在或不可访问".to_string())?;
            let cfg_canon = fs::canonicalize(&cfg_path)
                .map_err(|_| format!("运行配置文件不存在: {}", cfg_path.display()))?;
            if !home_canon.starts_with(&allowed_canon) || !cfg_canon.starts_with(&allowed_canon) {
                return Err("配置路径不在允许的 T 用户数据目录内".to_string());
            }
            if fs::symlink_metadata(&cfg_path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
            {
                return Err("拒绝使用符号链接作为运行配置文件".to_string());
            }
            let valid_ext = cfg_canon
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"));
            if !valid_ext {
                return Err("配置文件扩展名不受支持（仅允许 sing-box .json 配置）".to_string());
            }
            let sb = install_root_dir().join("sing-box.exe");
            let launch_exe = if sb.is_file() {
                sb
            } else if self.core_exe.is_file() {
                self.core_exe.clone()
            } else {
                return Err("未找到 sing-box 内核 (sing-box.exe)，请重新安装服务".to_string());
            };
            if !cfg_canon.is_file() {
                return Err(format!("运行配置文件不存在: {}", cfg_canon.display()));
            }

            let validated_json = validate_singbox_config_safety(&cfg_canon)?;

            self.stop_core_locked();

            // Stage the validated JSON into a SYSTEM-owned file inside the helper install directory
            // to eliminate TOCTOU races between validation and sing-box.exe reading the config.
            let staged_cfg = install_root_dir().join("runtime-config.json");
            fs::write(&staged_cfg, validated_json.as_bytes())
                .map_err(|e| format!("写入提权运行配置失败: {e}"))?;

            let log_path = home_canon.join("sing-box.log");
            if let Ok(meta) = fs::symlink_metadata(&log_path)
                && meta.file_type().is_symlink()
            {
                return Err("拒绝写入符号链接日志文件".to_string());
            }
            let log_file = OpenOptions::new()
                .create(true)
                .append(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&log_path)
                .map_err(|e| format!("无法打开日志文件: {e}"))?;
            let log_canon = fs::canonicalize(&log_path)
                .map_err(|_| "无法验证日志文件路径安全性".to_string())?;
            if !log_canon.starts_with(&home_canon) {
                return Err("日志文件路径越界".to_string());
            }
            let log_err = log_file
                .try_clone()
                .map_err(|e| format!("复制日志句柄失败: {e}"))?;

            let mut cmd = Command::new(&launch_exe);
            cmd.arg("run").arg("-c").arg(&staged_cfg).arg("-D").arg(&home_canon);
            let child = cmd
                .env("GOMEMLIMIT", "256MiB")
                .env("GOGC", "100")
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err))
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| format!("启动代理内核失败: {e}"))?;

            let pid = child.id();
            let job = create_kill_on_close_job(&child);

            let gen_id = {
                let mut g = self.generation.lock().unwrap_or_else(|e| e.into_inner());
                *g += 1;
                *g
            };

            {
                let mut guard = self.managed.lock().unwrap_or_else(|e| e.into_inner());
                *guard = Some(ManagedCore {
                    child,
                    _job: job,
                    generation: gen_id,
                });
            }

            // Watch authenticated caller PID: if T crashes or exits, immediately stop core so TUN vanishes.
            let watch_pid = authenticated_pid.unwrap_or(req.client_pid);
            if watch_pid > 0 {
                let st = Arc::clone(self);
                thread::spawn(move || {
                    unsafe {
                        let h = OpenProcess(SYNCHRONIZE, 0, watch_pid);
                        if !h.is_null() {
                            WaitForSingleObject(h, INFINITE);
                            CloseHandle(h);
                            st.stop_core_if_generation(gen_id);
                        }
                    }
                });
            }

            Ok(pid)
        }
    }

    static GLOBAL_OWNER_SID: OnceLock<String> = OnceLock::new();
    static GLOBAL_STATE: OnceLock<Arc<ServiceState>> = OnceLock::new();
    static SERVICE_STATUS_HANDLE_CELL: Mutex<isize> = Mutex::new(0);

    pub fn entry() -> i32 {
        let args: Vec<String> = std::env::args().collect();
        if args.iter().any(|a| a == "--install") {
            let sid = flag_value(&args, "--owner-sid").unwrap_or_default();
            let core = flag_value(&args, "--core").unwrap_or_default();
            if sid.is_empty() || core.is_empty() {
                eprintln!("Usage: T-helper --install --owner-sid <SID> --core <sing-box.exe>");
                return 2;
            }
            let err_log = std::env::temp_dir().join("t-helper-install.err");
            let _ = fs::remove_file(&err_log);
            match install_service(&sid, Path::new(&core)) {
                Ok(()) => 0,
                Err(e) => {
                    let _ = fs::write(&err_log, &e);
                    eprintln!("Install failed: {e}");
                    1
                }
            }
        } else if args.iter().any(|a| a == "--uninstall") {
            match uninstall_service() {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("Uninstall failed: {e}");
                    1
                }
            }
        } else if args.iter().any(|a| a == "--console") {
            let sid = flag_value(&args, "--owner-sid").unwrap_or_default();
            let core = flag_value(&args, "--core")
                .map(PathBuf::from)
                .unwrap_or_else(default_installed_core_path);
            let _ = run_server_loop(sid, core, None);
            0
        } else if args.iter().any(|a| a == "--service") {
            let sid = flag_value(&args, "--owner-sid").unwrap_or_default();
            let _ = GLOBAL_OWNER_SID.set(sid);
            let svc_name = to_wide(HELPER_SERVICE_NAME);
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: svc_name.as_ptr() as *mut u16,
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: std::ptr::null_mut(),
                    lpServiceProc: None,
                },
            ];
            unsafe {
                if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
                    return 1;
                }
            }
            0
        } else {
            eprintln!("T TUN Helper Service");
            0
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let svc_name = to_wide(HELPER_SERVICE_NAME);
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                svc_name.as_ptr(),
                Some(service_ctrl_handler),
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() {
            return;
        }
        {
            let mut guard = SERVICE_STATUS_HANDLE_CELL.lock().unwrap();
            *guard = handle as isize;
        }
        report_status(handle, SERVICE_START_PENDING, 0, 2000);

        let owner_sid = GLOBAL_OWNER_SID.get().cloned().unwrap_or_default();
        let core_exe = default_installed_core_path();

        let exit_code = run_server_loop(owner_sid, core_exe, Some(handle));
        report_status(handle, SERVICE_STOPPED, exit_code, 0);
    }

    unsafe extern "system" fn service_ctrl_handler(
        ctrl: u32,
        _event_type: u32,
        _event_data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        let handle = {
            let guard = SERVICE_STATUS_HANDLE_CELL.lock().unwrap_or_else(|e| e.into_inner());
            *guard as SERVICE_STATUS_HANDLE
        };
        match ctrl {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                report_status(handle, SERVICE_STOP_PENDING, 0, 5000);
                if let Some(st) = GLOBAL_STATE.get() {
                    st.shutdown.store(true, Ordering::SeqCst);
                    // Wake blocking TcpListener::accept() and ConnectNamedPipe immediately;
                    // run_server_loop performs blocking stop_core() + WFP release + registry cleanup.
                    let _ = TcpStream::connect_timeout(
                        &SocketAddr::from(([127, 0, 0, 1], st.listen_port)),
                        Duration::from_millis(250),
                    );
                    crate::pipe::wake_pipe_server(HELPER_PIPE_NAME);
                }
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => NO_ERROR,
        }
    }

    fn report_status(handle: SERVICE_STATUS_HANDLE, state: u32, exit_code: u32, wait_hint: u32) {
        if handle.is_null() {
            return;
        }
        let controls = if state == SERVICE_RUNNING {
            windows_sys::Win32::System::Services::SERVICE_ACCEPT_STOP
                | windows_sys::Win32::System::Services::SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        unsafe {
            SetServiceStatus(handle, &status);
        }
    }

    fn run_server_loop(
        owner_sid: String,
        core_exe: PathBuf,
        svc_handle: Option<SERVICE_STATUS_HANDLE>,
    ) -> u32 {
        if !crate::pipe::is_valid_sid_str(&owner_sid) {
            return 1;
        }
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(_) => return 1,
        };
        let port = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(_) => return 1,
        };
        let _ = publish_runtime_port_reg(port);

        let owner_profile_root = lookup_profile_root_for_sid(&owner_sid);
        let state = Arc::new(ServiceState {
            owner_sid,
            owner_profile_root,
            core_exe,
            listen_port: port,
            lifecycle: Mutex::new(()),
            managed: Mutex::new(None),
            wfp_ks: Mutex::new(None),
            generation: Mutex::new(0),
            shutdown: AtomicBool::new(false),
        });
        let _ = GLOBAL_STATE.set(Arc::clone(&state));

        let pipe_state = Arc::clone(&state);
        let pipe_shutdown = Arc::new(AtomicBool::new(false));
        let pipe_shutdown_ref = Arc::clone(&pipe_shutdown);
        crate::pipe::spawn_pipe_server(
            HELPER_PIPE_NAME,
            &state.owner_sid,
            pipe_shutdown_ref,
            move |line, peer_pid| handle_pipe_json(&pipe_state, line, peer_pid),
        );

        // Only report SERVICE_RUNNING once listener, registry, GLOBAL_STATE, and pipe server are ready.
        if let Some(h) = svc_handle {
            report_status(h, SERVICE_RUNNING, 0, 0);
        }

        // Blocking kernel accept: 0 wakeups/sec at idle, woken instantly via loopback poke on stop.
        let active_http_workers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        const MAX_CONCURRENT_HTTP_WORKERS: usize = 32;
        while !state.shutdown.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, peer_addr)) => {
                    if state.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    if active_http_workers.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_HTTP_WORKERS {
                        active_http_workers.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    let st = Arc::clone(&state);
                    let workers = Arc::clone(&active_http_workers);
                    thread::spawn(move || {
                        struct HttpWorkerGuard(Arc<std::sync::atomic::AtomicUsize>);
                        impl Drop for HttpWorkerGuard {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        let _guard = HttpWorkerGuard(workers);
                        handle_client(st, stream, peer_addr);
                    });
                }
                Err(_) => {
                    if state.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(120));
                }
            }
        }

        pipe_shutdown.store(true, Ordering::SeqCst);
        crate::pipe::wake_pipe_server(HELPER_PIPE_NAME);
        state.stop_core();
        let _ = state.set_kill_switch(false);
        clear_runtime_port_reg();
        0
    }

    fn handle_pipe_json(
        state: &Arc<ServiceState>,
        line: &str,
        peer_pid: Option<u32>,
    ) -> String {
        match serde_json::from_str::<HelperPipeRequest>(line) {
            Ok(HelperPipeRequest::Ping) => {
                serde_json::to_string(&state.ping_response()).unwrap_or_else(|_| "{}".into())
            }
            Ok(HelperPipeRequest::Start(req)) => match state.start_core(&req, peer_pid) {
                Ok(pid) => serde_json::to_string(&HelperStartResponse {
                    ok: true,
                    core_pid: Some(pid),
                    error: None,
                })
                .unwrap_or_default(),
                Err(err) => serde_json::to_string(&HelperStartResponse {
                    ok: false,
                    core_pid: None,
                    error: Some(err),
                })
                .unwrap_or_default(),
            },
            Ok(HelperPipeRequest::Stop) => {
                state.stop_core();
                serde_json::to_string(&HelperStopResponse {
                    ok: true,
                    error: None,
                })
                .unwrap_or_default()
            }
            Ok(HelperPipeRequest::KillSwitch(ks)) => match state.set_kill_switch(ks.enable) {
                Ok(()) => serde_json::to_string(&HelperStopResponse {
                    ok: true,
                    error: None,
                })
                .unwrap_or_default(),
                Err(err) => serde_json::to_string(&HelperStopResponse {
                    ok: false,
                    error: Some(err),
                })
                .unwrap_or_default(),
            },
            Err(e) => serde_json::to_string(&HelperStopResponse {
                ok: false,
                error: Some(format!("无效管道请求: {e}")),
            })
            .unwrap_or_default(),
        }
    }

    fn handle_client(state: Arc<ServiceState>, mut stream: TcpStream, peer_addr: SocketAddr) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        // Fail-closed strict SID verification against local TCP table (matching remote port & ESTAB state)
        if state.owner_sid.is_empty() {
            write_json_response(
                &mut stream,
                "403 Forbidden",
                r#"{"ok":false,"error":"forbidden: helper owner SID unconfigured"}"#,
            );
            return;
        }
        let authenticated_pid = match peer_sid_and_pid_for_loopback_port(peer_addr.port(), state.listen_port) {
            Some((ref sid, pid)) if sid.eq_ignore_ascii_case(&state.owner_sid) => pid,
            _ => {
                write_json_response(
                    &mut stream,
                    "403 Forbidden",
                    r#"{"ok":false,"error":"forbidden: peer SID mismatch"}"#,
                );
                return;
            }
        };

        let mut reader = BufReader::new(match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        });

        let mut req_line = String::new();
        if (&mut reader).take(MAX_HTTP_HEADER_BYTES as u64).read_line(&mut req_line).is_err()
            || req_line.len() >= MAX_HTTP_HEADER_BYTES
        {
            write_json_response(&mut stream, "400 Bad Request", r#"{"ok":false}"#);
            return;
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");

        let mut content_len: usize = 0;
        let mut has_csrf_hdr = false;
        let mut header_count = 0usize;
        let mut total_hdr_bytes = req_line.len();
        loop {
            if header_count >= MAX_HTTP_HEADERS || total_hdr_bytes >= MAX_HTTP_HEADER_BYTES {
                write_json_response(&mut stream, "431 Request Header Fields Too Large", r#"{"ok":false}"#);
                return;
            }
            let mut h = String::new();
            match (&mut reader).take(4096).read_line(&mut h) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total_hdr_bytes += n;
                    header_count += 1;
                    if h == "\r\n" || h == "\n" {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0).min(128 * 1024);
                        } else if k.trim().eq_ignore_ascii_case("x-t-helper-req")
                            && v.trim() == "1"
                        {
                            has_csrf_hdr = true;
                        }
                    }
                }
            }
        }
        if !has_csrf_hdr {
            write_json_response(
                &mut stream,
                "403 Forbidden",
                r#"{"ok":false,"error":"forbidden: missing X-T-Helper-Req"}"#,
            );
            return;
        }

        let mut body = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).is_err() {
            write_json_response(&mut stream, "400 Bad Request", r#"{"ok":false}"#);
            return;
        }

        match (method, path) {
            ("GET", "/ping") => {
                let (running, pid) = {
                    let mut guard = state.managed.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(mc) = guard.as_mut() {
                        if mc.child.try_wait().ok().flatten().is_none() {
                            (true, Some(mc.child.id()))
                        } else {
                            *guard = None;
                            (false, None)
                        }
                    } else {
                        (false, None)
                    }
                };
                let resp = HelperPingResponse {
                    version: HELPER_PROTOCOL_VERSION,
                    service: HELPER_SERVICE_NAME.to_string(),
                    core_running: running,
                    core_pid: pid,
                };
                let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
                write_json_response(&mut stream, "200 OK", &json);
            }
            ("POST", "/start") => {
                let parsed: Result<HelperStartRequest, _> = serde_json::from_slice(&body);
                match parsed {
                    Ok(req) => match state.start_core(&req, Some(authenticated_pid)) {
                        Ok(pid) => {
                            let resp = HelperStartResponse {
                                ok: true,
                                core_pid: Some(pid),
                                error: None,
                            };
                            let json = serde_json::to_string(&resp).unwrap_or_default();
                            write_json_response(&mut stream, "200 OK", &json);
                        }
                        Err(err) => {
                            let resp = HelperStartResponse {
                                ok: false,
                                core_pid: None,
                                error: Some(err),
                            };
                            let json = serde_json::to_string(&resp).unwrap_or_default();
                            write_json_response(&mut stream, "200 OK", &json);
                        }
                    },
                    Err(e) => {
                        let resp = HelperStartResponse {
                            ok: false,
                            core_pid: None,
                            error: Some(format!("无效请求体: {e}")),
                        };
                        let json = serde_json::to_string(&resp).unwrap_or_default();
                        write_json_response(&mut stream, "400 Bad Request", &json);
                    }
                }
            }
            ("POST", "/stop") => {
                state.stop_core();
                let resp = HelperStopResponse {
                    ok: true,
                    error: None,
                };
                let json = serde_json::to_string(&resp).unwrap_or_default();
                write_json_response(&mut stream, "200 OK", &json);
            }
            ("POST", "/killswitch") => {
                let parsed: Result<HelperKillSwitchRequest, _> = serde_json::from_slice(&body);
                match parsed {
                    Ok(req) => match state.set_kill_switch(req.enable) {
                        Ok(()) => {
                            let json = serde_json::to_string(&HelperStopResponse {
                                ok: true,
                                error: None,
                            })
                            .unwrap_or_default();
                            write_json_response(&mut stream, "200 OK", &json);
                        }
                        Err(err) => {
                            let json = serde_json::to_string(&HelperStopResponse {
                                ok: false,
                                error: Some(err),
                            })
                            .unwrap_or_default();
                            write_json_response(&mut stream, "200 OK", &json);
                        }
                    },
                    Err(e) => {
                        let json = serde_json::to_string(&HelperStopResponse {
                            ok: false,
                            error: Some(format!("无效请求体: {e}")),
                        })
                        .unwrap_or_default();
                        write_json_response(&mut stream, "400 Bad Request", &json);
                    }
                }
            }
            _ => {
                write_json_response(&mut stream, "404 Not Found", r#"{"ok":false}"#);
            }
        }
    }

    fn write_json_response(stream: &mut TcpStream, status: &str, json: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }

    fn install_service(owner_sid: &str, core_src: &Path) -> Result<(), String> {
        let owner_sid = owner_sid.trim();
        if !crate::pipe::is_valid_sid_str(owner_sid) {
            return Err("无效的 Windows SID 格式".to_string());
        }
        let install_dir = install_root_dir();
        fs::create_dir_all(&install_dir)
            .map_err(|e| format!("创建安装目录 {} 失败: {e}", install_dir.display()))?;

        // Stop & remove existing service before replacing binaries
        let _ = stop_and_delete_service();
        thread::sleep(Duration::from_millis(500));

        let self_exe = std::env::current_exe().map_err(|e| format!("定位当前程序失败: {e}"))?;
        let dst_helper = install_dir.join("T-helper.exe");
        let dst_core = install_dir.join("sing-box.exe");

        if normalize_path(&self_exe) != normalize_path(&dst_helper) && !files_identical(&self_exe, &dst_helper) {
            copy_with_retry(&self_exe, &dst_helper)
                .map_err(|e| format!("复制服务程序失败: {e}"))?;
        }
        if normalize_path(core_src) != normalize_path(&dst_core) && !files_identical(core_src, &dst_core) {
            copy_with_retry(core_src, &dst_core)
                .map_err(|e| format!("复制 sing-box 内核失败: {e}"))?;
        }
        let legacy_mihomo = install_dir.join("mihomo.exe");
        if legacy_mihomo.is_file() {
            let _ = fs::remove_file(&legacy_mihomo);
        }

        let bin_cmd = format!(
            "\"{}\" --service --owner-sid \"{}\"",
            dst_helper.display(),
            owner_sid
        );
        let svc_name = to_wide(HELPER_SERVICE_NAME);
        let disp_name = to_wide(HELPER_DISPLAY_NAME);
        let bin_w = to_wide(&bin_cmd);

        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err(format!(
                    "打开 Windows 服务管理器失败（需要管理员权限，错误码 {}）",
                    GetLastError()
                ));
            }
            let mut svc = std::ptr::null_mut();
            let mut last_err = 0u32;
            for _ in 0..15 {
                svc = CreateServiceW(
                    scm,
                    svc_name.as_ptr(),
                    disp_name.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_DEMAND_START,
                    SERVICE_ERROR_NORMAL,
                    bin_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                );
                if !svc.is_null() {
                    break;
                }
                last_err = GetLastError();
                if last_err == ERROR_SERVICE_MARKED_FOR_DELETE {
                    thread::sleep(Duration::from_millis(200));
                    continue;
                }
                break;
            }
            if svc.is_null() {
                CloseServiceHandle(scm);
                return Err(format!("注册 TTunHelper 系统服务失败（错误码 {last_err}）"));
            }
            // Grant the non-admin owner SID permission to query/start/stop TTunHelper on demand (zero UAC),
            // including `CC` (QUERY_CONFIG) and `LC` (QUERY_STATUS) so `query_helper_state()` never gets Access Denied.
            let sddl = format!(
                "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPLORC;;;{owner_sid})(A;;CCLCSWLOCRRC;;;AU)"
            );
            let sc_exe = PathBuf::from(
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()),
            )
            .join("System32")
            .join("sc.exe");
            let sdset_out = Command::new(&sc_exe)
                .args(["sdset", HELPER_SERVICE_NAME, &sddl])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            if !sdset_out.as_ref().is_ok_and(|o| o.status.success()) {
                let detail = sdset_out
                    .as_ref()
                    .map(|o| {
                        format!(
                            "{} {}",
                            String::from_utf8_lossy(&o.stdout).trim(),
                            String::from_utf8_lossy(&o.stderr).trim()
                        )
                    })
                    .unwrap_or_default();
                let _ = DeleteService(svc);
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Err(format!("配置 TTunHelper 服务权限 (sdset) 失败: {detail}"));
            }
            let started = StartServiceW(svc, 0, std::ptr::null());
            let start_err = if started == 0 { GetLastError() } else { 0 };
            if started == 0 {
                let _ = DeleteService(svc);
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if started == 0 {
                return Err(format!("启动 TTunHelper 系统服务失败（错误码 {start_err}）"));
            }
            // Best-effort cleanup of legacy OrbsiTunHelper service on upgrade.
            let _ = stop_and_delete_service_by_name("OrbsiTunHelper");
        }
        Ok(())
    }

    fn copy_with_retry(src: &Path, dst: &Path) -> std::io::Result<u64> {
        let mut last_err = None;
        for _ in 0..15 {
            match fs::copy(src, dst) {
                Ok(n) => return Ok(n),
                Err(e) => {
                    last_err = Some(e);
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| std::io::Error::other("copy failed")))
    }

    fn files_identical(src: &Path, dst: &Path) -> bool {
        let Ok(src_meta) = fs::metadata(src) else {
            return false;
        };
        let Ok(dst_meta) = fs::metadata(dst) else {
            return false;
        };
        if src_meta.len() != dst_meta.len() {
            return false;
        }
        match (fs::read(src), fs::read(dst)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }

    fn uninstall_service() -> Result<(), String> {
        let _ = stop_and_delete_service();
        let _ = stop_and_delete_service_by_name("OrbsiTunHelper");
        clear_runtime_port_reg();
        thread::sleep(Duration::from_millis(350));
        let dir = install_root_dir();
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        Ok(())
    }

    fn stop_and_delete_service() -> Result<(), String> {
        stop_and_delete_service_by_name(HELPER_SERVICE_NAME)
    }

    fn stop_and_delete_service_by_name(name: &str) -> Result<(), String> {
        let svc_name = to_wide(name);
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err("无法打开服务管理器".to_string());
            }
            let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_ALL_ACCESS);
            if !svc.is_null() {
                let mut status: SERVICE_STATUS = std::mem::zeroed();
                let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
                for _ in 0..30 {
                    if status.dwCurrentState == SERVICE_STOPPED {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                    if QueryServiceStatus(svc, &mut status) == 0 {
                        break;
                    }
                }
                DeleteService(svc);
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
        }
        Ok(())
    }

    fn publish_runtime_port_reg(port: u16) -> Result<(), String> {
        let subkey = to_wide(HELPER_RUNTIME_REG_SUBKEY);
        let valname = to_wide(HELPER_PORT_REG_VALUE);
        let val: u32 = u32::from(port);
        unsafe {
            let mut hkey: HKEY = std::ptr::null_mut();
            let rc = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            );
            if rc != 0 {
                return Err(format!("写入运行端口注册表失败 ({rc})"));
            }
            RegSetValueExW(
                hkey,
                valname.as_ptr(),
                0,
                REG_DWORD,
                &val as *const u32 as *const u8,
                std::mem::size_of::<u32>() as u32,
            );
            RegCloseKey(hkey);
        }
        Ok(())
    }

    fn clear_runtime_port_reg() {
        let subkey = to_wide(HELPER_RUNTIME_REG_SUBKEY);
        unsafe {
            RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey.as_ptr());
        }
    }

    fn peer_sid_and_pid_for_loopback_port(client_port: u16, listen_port: u16) -> Option<(String, u32)> {
        let pid = find_loopback_peer_pid(client_port, listen_port)?;
        unsafe {
            let proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if proc_h.is_null() {
                return None;
            }
            let mut token: HANDLE = std::ptr::null_mut();
            let ok = OpenProcessToken(proc_h, TOKEN_QUERY, &mut token);
            CloseHandle(proc_h);
            if ok == 0 {
                return None;
            }
            let mut needed: u32 = 0;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                CloseHandle(token);
                return None;
            }
            // 8-byte aligned buffer for TOKEN_USER (avoids misaligned reference UB on x64).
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
                return None;
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut sid_ptr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) == 0 || sid_ptr.is_null() {
                CloseHandle(token);
                return None;
            }
            let mut len = 0usize;
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
            windows_sys::Win32::Foundation::LocalFree(sid_ptr as *mut _);
            CloseHandle(token);
            Some((sid, pid))
        }
    }

    fn find_loopback_peer_pid(client_port: u16, listen_port: u16) -> Option<u32> {
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
        let loopback_net = u32::from_ne_bytes([127, 0, 0, 1]);
        let client_port_net = u32::from(client_port.to_be());
        let listen_port_net = u32::from(listen_port.to_be());
        unsafe {
            let mut size: u32 = 0;
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 {
                return None;
            }
            // 8-byte aligned buffer for MIB_TCPTABLE_OWNER_PID (avoids misaligned reference UB).
            let mut buf: Vec<u64> = Vec::new();
            let mut ok = false;
            for _ in 0..3 {
                buf.resize((size as usize + 4096).div_ceil(8), 0);
                let buf_bytes = buf.len() * 8;
                size = buf_bytes as u32;
                let rc = GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if rc == 0 {
                    ok = true;
                    break;
                }
                if rc != ERROR_INSUFFICIENT_BUFFER {
                    return None;
                }
            }
            let buf_bytes = buf.len() * 8;
            if !ok || buf_bytes < std::mem::size_of::<u32>() {
                return None;
            }
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let count = table.dwNumEntries as usize;
            let max_rows = (buf_bytes - std::mem::size_of::<u32>()) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            let safe_count = count.min(max_rows);
            let rows = std::slice::from_raw_parts(table.table.as_ptr(), safe_count);
            for row in rows {
                // Allow ESTAB (5) as well as half-closed FIN_WAIT1 (6), FIN_WAIT2 (7), CLOSE_WAIT (8).
                if matches!(row.dwState, MIB_TCP_STATE_ESTAB | 6 | 7 | 8)
                    && row.dwLocalAddr == loopback_net
                    && row.dwRemoteAddr == loopback_net
                    && (row.dwLocalPort & 0xFFFF) == client_port_net
                    && (row.dwRemotePort & 0xFFFF) == listen_port_net
                {
                    return Some(row.dwOwningPid);
                }
            }
        }
        None
    }

    fn lookup_profile_root_for_sid(sid: &str) -> Option<PathBuf> {
        if sid.is_empty() {
            return None;
        }
        let subkey = to_wide(&format!(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
        ));
        let val = to_wide("ProfileImagePath");
        unsafe {
            let mut hkey: HKEY = std::ptr::null_mut();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                return None;
            }
            let mut buf = vec![0u16; 512];
            let mut size = (buf.len() * 2) as u32;
            let mut dtype: u32 = 0;
            let rc = RegQueryValueExW(
                hkey,
                val.as_ptr(),
                std::ptr::null_mut(),
                &mut dtype,
                buf.as_mut_ptr() as *mut u8,
                &mut size,
            );
            RegCloseKey(hkey);
            if rc == 0 && (dtype == REG_SZ || dtype == REG_EXPAND_SZ) && size >= 2 {
                let len = (size as usize / 2).min(buf.len());
                let raw_s = String::from_utf16_lossy(&buf[..len])
                    .trim_end_matches('\0')
                    .to_string();
                let expanded = if dtype == REG_EXPAND_SZ && raw_s.contains('%') {
                    expand_env_vars(&raw_s).unwrap_or(raw_s)
                } else {
                    raw_s
                };
                return Some(PathBuf::from(expanded));
            }
        }
        None
    }

    fn expand_env_vars(input: &str) -> Option<String> {
        let wide = to_wide(input);
        unsafe {
            let needed = ExpandEnvironmentStringsW(wide.as_ptr(), std::ptr::null_mut(), 0);
            if needed == 0 {
                return None;
            }
            let mut out = vec![0u16; needed as usize];
            let written = ExpandEnvironmentStringsW(wide.as_ptr(), out.as_mut_ptr(), needed);
            if written == 0 {
                return None;
            }
            let end = out.iter().position(|&c| c == 0).unwrap_or(out.len());
            Some(String::from_utf16_lossy(&out[..end]))
        }
    }

    fn create_kill_on_close_job(child: &Child) -> Option<JobGuard> {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                CloseHandle(job);
                return None;
            }
            if AssignProcessToJobObject(job, child.as_raw_handle() as _) == 0 {
                CloseHandle(job);
                return None;
            }
            Some(JobGuard(job))
        }
    }

    /// Rejects sing-box JSON configs that attempt arbitrary filesystem access as SYSTEM
    /// (e.g. `log.output`, `external_ui`, `external_ui_download_url`, `tls.*_path`, `data_directory`,
    /// local rule_set/geo paths, or non-loopback `external_controller`), using case-insensitive key
    /// matching (matching Go's `encoding/json` behavior) and returns re-serialized canonical JSON.
    fn validate_singbox_config_safety(cfg_path: &Path) -> Result<String, String> {
        let raw = fs::read_to_string(cfg_path)
            .map_err(|e| format!("读取 sing-box 配置失败: {e}"))?;
        validate_singbox_json_str(&raw)
    }

    fn validate_singbox_json_str(raw: &str) -> Result<String, String> {
        let val: serde_json::Value = serde_json::from_str(raw)
            .map_err(|e| format!("sing-box 配置 JSON 格式无效: {e}"))?;
        let Some(root) = val.as_object() else {
            return Err("sing-box 配置根节点必须是 JSON 对象".to_string());
        };

        fn get_ci<'a>(
            map: &'a serde_json::Map<String, serde_json::Value>,
            key: &str,
        ) -> Option<&'a serde_json::Value> {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v)
        }

        if let Some(log_obj) = get_ci(root, "log").and_then(|v| v.as_object()) {
            if get_ci(log_obj, "output").is_some() {
                return Err("安全策略拒绝在提权配置中指定 log.output".to_string());
            }
        }
        if let Some(exp_obj) = get_ci(root, "experimental").and_then(|v| v.as_object()) {
            if let Some(clash_obj) = get_ci(exp_obj, "clash_api").and_then(|v| v.as_object()) {
                if get_ci(clash_obj, "external_ui").is_some()
                    || get_ci(clash_obj, "external_ui_download_url").is_some()
                {
                    return Err("安全策略拒绝在提权配置中指定 external_ui".to_string());
                }
                if let Some(ctrl) = get_ci(clash_obj, "external_controller").and_then(|v| v.as_str()) {
                    let trimmed = ctrl.trim();
                    if !trimmed.is_empty() && !trimmed.starts_with("127.0.0.1:") {
                        return Err("安全策略仅允许 external_controller 绑定 127.0.0.1".to_string());
                    }
                }
            }
            if let Some(cache_obj) = get_ci(exp_obj, "cache_file").and_then(|v| v.as_object()) {
                if let Some(cache_p) = get_ci(cache_obj, "path").and_then(|v| v.as_str()) {
                    let mut comps = Path::new(cache_p).components();
                    let single_normal = matches!(comps.next(), Some(std::path::Component::Normal(_)))
                        && comps.next().is_none()
                        && !cache_p.contains(['\\', '/', ':']);
                    if !single_normal {
                        return Err("安全策略仅允许 cache_file.path 使用当前目录下的简单文件名".to_string());
                    }
                }
            }
        }
        if let Some(route_obj) = get_ci(root, "route").and_then(|v| v.as_object()) {
            if get_ci(route_obj, "geoip")
                .and_then(|v| v.as_object())
                .is_some_and(|m| get_ci(m, "path").is_some())
                || get_ci(route_obj, "geosite")
                    .and_then(|v| v.as_object())
                    .is_some_and(|m| get_ci(m, "path").is_some())
            {
                return Err("安全策略拒绝在提权配置中指定自定义 geoip/geosite 路径".to_string());
            }
            if let Some(rule_sets) = get_ci(route_obj, "rule_set").and_then(|v| v.as_array()) {
                for rs in rule_sets {
                    if rs.as_object().is_some_and(|m| get_ci(m, "path").is_some()) {
                        return Err("安全策略拒绝在提权配置中使用本地 rule_set path".to_string());
                    }
                }
            }
        }
        fn check_no_arbitrary_file_keys(v: &serde_json::Value) -> Result<(), String> {
            match v {
                serde_json::Value::Object(map) => {
                    let mut seen_lower = std::collections::HashSet::with_capacity(map.len());
                    for (k, child) in map {
                        let lower = k.to_ascii_lowercase();
                        if !seen_lower.insert(lower.clone()) {
                            return Err(format!("安全策略拒绝提权配置中存在重复键 {k}"));
                        }
                        if matches!(
                            lower.as_str(),
                            "certificate_path"
                                | "key_path"
                                | "certificate_private_key_path"
                                | "private_key_path"
                                | "client_certificate_path"
                                | "client_key_path"
                                | "data_directory"
                                | "external_ui"
                                | "external_ui_download_url"
                        ) {
                            return Err(format!("安全策略拒绝在提权配置中使用字段 {k}"));
                        }
                        check_no_arbitrary_file_keys(child)?;
                    }
                }
                serde_json::Value::Array(arr) => {
                    for item in arr {
                        check_no_arbitrary_file_keys(item)?;
                    }
                }
                _ => {}
            }
            Ok(())
        }
        check_no_arbitrary_file_keys(&val)?;
        // Re-serialize the validated AST so duplicate keys or parser differentials cannot slip past.
        serde_json::to_string(&val).map_err(|e| format!("序列化已校验配置失败: {e}"))
    }

    #[cfg(test)]
    mod safety_tests {
        use super::validate_singbox_json_str;

        #[test]
        fn rejects_case_insensitive_dangerous_keys_and_canonicalizes_output() {
            assert!(validate_singbox_json_str(r#"{"Log":{"Output":"C:\\Windows\\evil.log"}}"#).is_err());
            assert!(validate_singbox_json_str(r#"{"Experimental":{"Clash_API":{"External_UI":"C:\\ui"}}}"#).is_err());
            assert!(validate_singbox_json_str(r#"{"experimental":{"clash_api":{"External_Controller":"0.0.0.0:9090"}}}"#).is_err());
            assert!(validate_singbox_json_str(r#"{"Route":{"Rule_Set":[{"Type":"local","Path":"C:\\a.srs"}]}}"#).is_err());
            assert!(validate_singbox_json_str(r#"{"outbounds":[{"tls":{"Certificate_Path":"C:\\cert.pem"}}]}"#).is_err());
            assert!(validate_singbox_json_str(r#"{"log":{"level":"warn"},"Log":{"output":"C:\\evil.log"}}"#).is_err());
            let ok = validate_singbox_json_str(
                r#"{"log":{"level":"warn"},"experimental":{"clash_api":{"external_controller":"127.0.0.1:19090"}}}"#,
            )
            .expect("valid loopback config must pass");
            assert!(ok.contains("127.0.0.1:19090"));
        }
    }

    fn install_root_dir() -> PathBuf {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        PathBuf::from(pf).join(HELPER_INSTALL_DIR_REL)
    }

    fn default_installed_core_path() -> PathBuf {
        install_root_dir().join("sing-box.exe")
    }

    fn normalize_path(p: &Path) -> String {
        fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .to_lowercase()
            .trim_start_matches(r"\\?\")
            .to_string()
    }

    fn flag_value(args: &[String], flag: &str) -> Option<String> {
        args.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

fn main() {
    #[cfg(windows)]
    std::process::exit(win_service::entry());
}
