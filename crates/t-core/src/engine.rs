use futures_util::{stream, StreamExt};
use serde::Deserialize;
use std::fs::{self, OpenOptions};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use tokio::task::AbortHandle;

use crate::config::{AppPaths, AppSettings, DelayError, DelayResult, NodeItem, ProxyMode, SubscriptionInfo};
use crate::core_binary::locate_and_verify_core;
#[cfg(windows)]
use crate::core_binary::locate_helper_exe_in;
use crate::helper_proto::{
    HelperPingResponse, HelperStartRequest, HelperStartResponse, HelperStopResponse,
    HELPER_PROTOCOL_VERSION,
};
use crate::parser::{
    decode_base64_utf8, decode_percent_utf8, pick_default_node, RuntimeConfigOptions,
};
use crate::win_net::{
    flush_windows_dns_cache, has_operational_physical_nic,
    is_process_elevated, is_tun_adapter_up, query_helper_state, HelperServiceState,
};

#[derive(Debug, Clone)]
pub struct FetchedSubscription {
    pub content: String,
    pub suggested_name: Option<String>,
    pub info: SubscriptionInfo,
}

#[derive(Debug, Clone, Default)]
pub struct TrafficSample {
    pub up_bytes_per_sec: u64,
    pub down_bytes_per_sec: u64,
}

#[derive(Debug, Clone)]
pub struct ActiveSession {
    pub controller_addr: String,
    pub controller_secret: String,
    pub primary_group: String,
    pub core_version: String,
    pub using_helper: bool,
    pub helper_port: Option<u16>,
}

#[derive(Debug, Deserialize)]
struct CoreVersionResp {
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CoreDelayResp {
    delay: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct CoreTrafficResp {
    up: u64,
    down: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveConnection {
    pub id: String,
    pub target: String,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    pub process: String,
    pub rule: String,
    pub chain: String,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Deserialize)]
struct CoreConnectionsResp {
    connections: Option<Vec<CoreConnItem>>,
}

#[derive(Debug, Default, Deserialize)]
struct CoreConnMetadata {
    #[serde(default)]
    host: String,
    #[serde(default, rename = "destinationIP")]
    destination_ip: String,
    #[serde(default, rename = "destinationPort")]
    destination_port: String,
    #[serde(default)]
    network: String,
    #[serde(default)]
    process: String,
    #[serde(default, rename = "processPath")]
    process_path: String,
}

#[derive(Debug, Default, Deserialize)]
struct CoreConnItem {
    id: String,
    chains: Option<Vec<String>>,
    #[serde(default)]
    metadata: CoreConnMetadata,
    #[serde(default)]
    rule: String,
    #[serde(default, rename = "rulePayload")]
    rule_payload: String,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
}

#[derive(Clone)]
pub struct ProxyEngine {
    paths: AppPaths,
    http: reqwest::Client,
    inner: Arc<Mutex<EngineInner>>,
    lifecycle: Arc<Mutex<()>>,
    latest_operation: Arc<AtomicU64>,
    #[cfg(target_os = "android")]
    revoked_operation: Arc<AtomicU64>,
}

struct TrafficStreamShared {
    up_bps: AtomicU64,
    down_bps: AtomicU64,
    /// Epoch milliseconds of the last valid traffic tick (or stream start).
    last_seen_ms: AtomicU64,
    /// Set to `false` if the persistent `/traffic` stream disconnects and cannot reconnect.
    alive: AtomicBool,
}

impl TrafficStreamShared {
    fn new() -> Self {
        Self {
            up_bps: AtomicU64::new(0),
            down_bps: AtomicU64::new(0),
            last_seen_ms: AtomicU64::new(now_epoch_ms()),
            alive: AtomicBool::new(true),
        }
    }
}

struct EngineInner {
    session: Option<ActiveSession>,
    direct_child: Option<Child>,
    #[cfg(target_os = "macos")]
    mac_session: Option<crate::macos::Session>,
    #[cfg(target_os = "android")]
    vpn: Option<crate::android::Lease>,
    #[cfg(windows)]
    direct_job: Option<WinJobHandle>,
    traffic_shared: Option<Arc<TrafficStreamShared>>,
    traffic_abort: Option<AbortHandle>,
    settle_abort: Option<AbortHandle>,
}

// Dropping the batch (including cancellation while checking readiness) must reap its
// private child before the temporary directory and Windows job go out of scope.
struct ProbeChild(Child);
impl Drop for ProbeChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const MAX_DELAY_PROBES: usize = 16;

#[cfg(not(windows))]
type ProcessJob = ();
#[cfg(windows)]
type ProcessJob = WinJobHandle;
#[cfg(windows)]
struct WinJobHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for WinJobHandle {}

#[cfg(windows)]
impl Drop for WinJobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

impl ProxyEngine {
    pub fn new(paths: AppPaths) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(8))
            .build()
            .expect("build loopback http client");
        Self {
            paths,
            http,
            lifecycle: Arc::new(Mutex::new(())),
            latest_operation: Arc::new(AtomicU64::new(0)),
            #[cfg(target_os = "android")]
            revoked_operation: Arc::new(AtomicU64::new(0)),
            inner: Arc::new(Mutex::new(EngineInner {
                session: None,
                direct_child: None,
                #[cfg(target_os = "macos")]
                mac_session: None,
                #[cfg(target_os = "android")]
                vpn: None,
                #[cfg(windows)]
                direct_job: None,
                traffic_shared: None,
                traffic_abort: None,
                settle_abort: None,
            })),
        }
    }

    #[cfg(target_os = "android")]
    pub fn for_android_service(paths: AppPaths) -> Self {
        static SERVICE: std::sync::OnceLock<ProxyEngine> = std::sync::OnceLock::new();
        SERVICE.get_or_init(|| Self::new(paths)).clone()
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub async fn active_session(&self) -> Option<ActiveSession> {
        self.inner.lock().await.session.clone()
    }

    /// Downloads a remote subscription URL and extracts any server-provided profile title
    /// (`profile-title` or `Content-Disposition` filename).
    pub async fn fetch_subscription_url(&self, raw_url: &str) -> Result<FetchedSubscription, String> {
        let trimmed = raw_url.trim();
        if trimmed.starts_with("dpapi:") {
            return Err(
                "该订阅链接受 Windows DPAPI 绑定保护，无法在当前用户或设备上解密，请删除后重新导入订阅链接"
                    .to_string(),
            );
        }
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            return Err("订阅链接必须以 http:// 或 https:// 开头".to_string());
        }
        let client = reqwest::Client::builder()
            .user_agent(concat!("T/", env!("CARGO_PKG_VERSION"), " sing-box/1.12"))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;

        let resp = client
            .get(trimmed)
            .send()
            .await
            .map_err(|e| format!("拉取订阅失败: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("订阅服务器返回状态码 HTTP {}", resp.status()));
        }
        let suggested_name = extract_subscription_title(resp.headers());
        let info = subscription_info(resp.headers());
        const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
        let mut resp = resp;
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("读取订阅响应内容失败: {}", e.without_url()))?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
                return Err("订阅内容过大（超过 16MB 安全限制），已拒绝覆盖原配置".to_string());
            }
            buf.extend_from_slice(&chunk);
        }
        let text = String::from_utf8(buf)
            .map_err(|_| "订阅响应不是有效的 UTF-8 文本".to_string())?;
        if text.trim().is_empty() {
            return Err("订阅链接返回内容为空".to_string());
        }
        // Validate mapping before returning so a broken/HTML response never overwrites a working profile,
        // while still allowing valid `proxy-providers`-only YAML subscriptions to proceed to resolution.
        let map = crate::parser::subscription_mapping(&text)
            .map_err(|e| format!("订阅内容校验失败（已保留原配置）：{e}"))?;
        let has_providers = map
            .get("proxy-providers")
            .and_then(|v| v.as_mapping())
            .is_some_and(|m| !m.is_empty());
        if !has_providers {
            if let Err(e) = crate::parser::subscription_nodes(&text) {
                return Err(format!("订阅内容校验失败（已保留原配置）：{e}"));
            }
        }
        Ok(FetchedSubscription {
            content: text,
            suggested_name,
            info,
        })
    }

    /// Starts Mihomo in pure TUN mode (zero system proxy).
    /// Prefers the installed LocalSystem `OrbsiTunHelper` service (no UAC after first install);
    /// falls back to direct elevated launch if already admin, or installs the helper once via UAC.
    pub async fn start_tun(
        &self,
        raw_profile_yaml: &str,
        settings: &AppSettings,
    ) -> Result<ActiveSession, String> {
        self.start_tun_with_uac(raw_profile_yaml, settings, true).await
    }

    /// Starts Mihomo in pure TUN mode with explicit control over whether one-time UAC helper
    /// installation is allowed (`allow_uac == false` is used for silent `--autostart` boot
    /// reconnection so Windows login is never interrupted by a UAC prompt).
    pub async fn start_tun_with_uac(
        &self,
        raw_profile_yaml: &str,
        settings: &AppSettings,
        allow_uac: bool,
    ) -> Result<ActiveSession, String> {
        let operation = self.reserve_tun_operation();
        self.start_reserved_tun(operation, raw_profile_yaml, settings, allow_uac).await
    }

    /// Reserve on the caller's thread so worker scheduling cannot reorder user clicks.
    pub fn reserve_tun_operation(&self) -> u64 {
        self.latest_operation.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }

    pub fn current_operation(&self) -> u64 {
        self.latest_operation.load(Ordering::Acquire)
    }

    fn operation_is_current(&self, operation: u64) -> bool {
        self.latest_operation.load(Ordering::Acquire) == operation
    }

    #[cfg(target_os = "android")]
    pub fn vpn_revoked_by_system(&self) -> bool {
        let revoked = self.revoked_operation.load(Ordering::Acquire);
        revoked != 0 && self.operation_is_current(revoked)
    }

    pub async fn start_reserved_tun(
        &self,
        operation: u64,
        raw_profile_yaml: &str,
        settings: &AppSettings,
        allow_uac: bool,
    ) -> Result<ActiveSession, String> {
        let _operation = self.lifecycle.lock().await;
        if !self.operation_is_current(operation) {
            return Err("连接请求已取消".into());
        }
        self.stop_locked().await;

        let core = locate_and_verify_core(&self.paths)?;
        let port = pick_ephemeral_port()?;
        let controller_addr = format!("127.0.0.1:{port}");
        let controller_secret = generate_secret();

        let global_rules_yaml = if settings.use_global_rules {
            Some(self.paths.load_global_rules_yaml()?)
        } else {
            None
        };
        let rt_opts = RuntimeConfigOptions {
            controller_addr: controller_addr.clone(),
            controller_secret: controller_secret.clone(),
            mode: settings.mode,
            override_dns: settings.override_dns,
            ipv6: settings.ipv6,
            tun_enable: true,
            selected_node: settings.selected_node.clone(),
            global_rules_yaml,
            direct_dns: settings.direct_dns.clone(),
            proxy_dns: if !settings.proxy_dns.is_empty() {
                settings.proxy_dns.clone()
            } else if !settings.overseas_dns.is_empty() {
                settings.overseas_dns.clone()
            } else {
                settings.custom_dns.clone()
            },
            bootstrap_dns: settings.bootstrap_dns.clone(),
            subscription_domains: collect_subscription_domains(&self.paths),
            local_dns_servers: crate::win_net::detect_local_dhcp_dns(),
            host_has_ipv6: crate::win_net::has_operational_ipv6(),
            direct_rules: merge_process_and_net_rules(&settings.process_direct_rules, &settings.direct_rules),
            proxy_rules: merge_process_and_net_rules(&settings.process_proxy_rules, &settings.proxy_rules),
            anti_webrtc: settings.anti_webrtc,
            anti_dns_leak: settings.anti_dns_leak,
            anti_ip_leak: settings.anti_ip_leak,
            tun_stack: settings.tun_stack,
            dns_strategy: settings.dns_strategy,
            tcp_concurrent: settings.tcp_concurrent,
            enable_local_proxy: settings.enable_local_proxy,
            enable_mux: settings.enable_mux,
            enable_tls_fragment: settings.enable_tls_fragment,
            use_global_rules: settings.use_global_rules,
        };
        let sb = crate::singbox::build_singbox_runtime_config(raw_profile_yaml, &rt_opts)?;
        let (config_payload, primary_group, nodes) = (sb.json, sb.primary_group, sb.nodes);

        // Decide launch strategy: Helper Service (preferred) -> Direct if already Admin -> One-time UAC helper install
        #[cfg(not(windows))]
        let helper_port = { let _ = allow_uac; None::<u16> };
        #[cfg(windows)]
        let helper_port = self.ensure_helper_if_needed(&core.path, allow_uac).await?;

        // When using the LocalSystem helper service from Portable mode OR a custom T_DATA_DIR
        // outside `%LOCALAPPDATA%\T`, stage ONLY the ephemeral runtime dir inside
        // `%LOCALAPPDATA%\T\runtime` so the helper's strict allowlist stays airtight while
        // user profiles/settings stay portable.
        let needs_local_stage = helper_port.is_some()
            && dirs::data_local_dir().is_some_and(|local_base| {
                let allowed = local_base.join("T");
                !path_starts_with_ci(&self.paths.runtime_dir, &allowed)
            });
        let cfg_filename = "config.json";
        let (launch_home_dir, launch_cfg_path, launch_log_path) = if needs_local_stage {
            if let Some(local_base) = dirs::data_local_dir() {
                let staged_rt = local_base.join("T").join("runtime");
                fs::create_dir_all(&staged_rt)
                    .map_err(|e| format!("创建运行暂存目录失败: {e}"))?;
                let staged_cfg = staged_rt.join(cfg_filename);
                let staged_log = staged_rt.join("sing-box.log");
                (staged_rt, staged_cfg, staged_log)
            } else {
                (
                    self.paths.runtime_dir.clone(),
                    self.paths.runtime_dir.join(cfg_filename),
                    self.paths.runtime_log_path(),
                )
            }
        } else {
            (
                self.paths.runtime_dir.clone(),
                self.paths.runtime_dir.join(cfg_filename),
                self.paths.runtime_log_path(),
            )
        };

        // Remove any 0-byte / truncated GeoDB files left behind by previous interrupted runs.
        cleanup_empty_geodb_files(&launch_home_dir);

        fs::write(&launch_cfg_path, config_payload.as_bytes())
            .map_err(|e| format!("写入运行配置失败: {e}"))?;

        if !self.operation_is_current(operation) {
            return Err("连接请求已取消".into());
        }
        // Hold a handle to this session's file. Never follow a replaced path during
        // maintenance. Child writers use append mode so a trim cannot create a sparse hole.
        let log_guard = create_session_log(&launch_log_path)?;
        let using_helper = if let Some(hport) = helper_port {
            self.helper_start(hport, &launch_home_dir, &launch_cfg_path)
                .await?;
            true
        } else {
            // Current process is elevated (or helper unavailable while elevated) -> direct child in Job Object
            #[cfg(target_os = "macos")]
            {
                let session = crate::macos::start(&core.path, &launch_home_dir, &launch_cfg_path, &launch_log_path, settings.ipv6)?;
                self.inner.lock().await.mac_session = Some(session);
            }
            #[cfg(not(target_os = "macos"))]
            {
                #[cfg(target_os = "android")]
                let vpn = crate::android::Lease::acquire(settings.ipv6)?;
                let (child, job) = spawn_mihomo_direct(&core.path, &launch_home_dir, &launch_cfg_path, &launch_log_path,
                    #[cfg(target_os = "android")] Some(&vpn.fd))?;
                let mut guard = self.inner.lock().await;
                guard.direct_child = Some(child);
                #[cfg(windows)]
                { guard.direct_job = job; }
                #[cfg(not(windows))]
                let _ = job;
                #[cfg(target_os = "android")]
                {
                    let id = vpn.id;
                    let revoked = self.revoked_operation.clone();
                    guard.vpn = Some(vpn);
                    let inner = self.inner.clone();
                    tokio::spawn(async move {
                        let _ = tokio::task::spawn_blocking(move || crate::android::Lease::await_revocation(id)).await;
                        let mut state = inner.lock().await;
                        if state.vpn.as_ref().map(|v| v.id) == Some(id) {
                            revoked.store(operation, Ordering::Release);
                            if let Some(mut child) = state.direct_child.take() {
                                let _ = child.kill();
                                let _ = child.wait();
                            }
                            state.vpn.take();
                        }
                    });
                }
            }
            false
        };

        // Wait until REST controller answers `/version` (20s ceiling covers cold remote
        // rule-provider downloads; warm starts still return in ~200-600ms via 160ms polling).
        let core_version = match self
            .wait_controller_ready(&controller_addr, &controller_secret, Duration::from_secs(20), Some(operation))
            .await
        {
            Ok(ver) => ver,
            Err(err) => {
                if using_helper {
                    if let Some(hport) = helper_port {
                        let _ = self.helper_stop(hport).await;
                    }
                }
                self.stop_locked().await;
                let summary = format_mihomo_log_summary(&launch_log_path);
                return Err(if summary.is_empty() {
                    err
                } else {
                    format!("{err}\n内核日志: {summary}")
                });
            }
        };

        // Wait until core confirms TUN is active AND Windows brings the `T` Wintun adapter UP,
        // so the very first browser request / DNS lookup never races ahead of Wintun route binding.
        let ready = self
            .wait_tun_ready(&controller_addr, &controller_secret, Duration::from_secs(3), Some(operation))
            .await;
        if !self.operation_is_current(operation) {
            if using_helper {
                if let Some(hport) = helper_port {
                    let _ = self.helper_stop(hport).await;
                }
            }
            self.stop_locked().await;
            return Err("连接请求已取消".into());
        }
        if cfg!(any(target_os = "android", target_os = "macos")) && !ready {
            self.stop_locked().await;
            return Err(format!("系统隧道未就绪。{}", format_mihomo_log_summary(&launch_log_path)));
        }

        let session = ActiveSession {
            controller_addr: controller_addr.clone(),
            controller_secret: controller_secret.clone(),
            primary_group: primary_group.clone(),
            core_version,
            using_helper,
            helper_port,
        };

        // Start a single persistent `/traffic` stream for this session (zero per-second TCP
        // handshakes or TIME_WAIT socket buildup!).
        let traffic_shared = Arc::new(TrafficStreamShared::new());
        let traffic_task = spawn_persistent_traffic_reader(
            controller_addr.clone(),
            controller_secret.clone(),
            Arc::clone(&traffic_shared),
        );

        // Background post-connect settle guard (cancelled cleanly on disconnect):
        // Re-flush Windows DNS cache after NLA finishes rebinding the new Wintun interface.
        let settle_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(900)).await;
            flush_windows_dns_cache();
            maintain_log(&log_guard).await;
        })
        .abort_handle();

        {
            let mut guard = self.inner.lock().await;
            if let Some(prev_abort) = guard.traffic_abort.take() {
                prev_abort.abort();
            }
            if let Some(prev_settle) = guard.settle_abort.take() {
                prev_settle.abort();
            }
            guard.traffic_shared = Some(traffic_shared);
            guard.traffic_abort = Some(traffic_task);
            guard.settle_abort = Some(settle_task);
            guard.session = Some(session.clone());
        }

        // Align BOTH `primary_group` and built-in `GLOBAL` onto the active node WITHOUT killing
        // brand-new in-flight connections or cold `.mrs` rule-provider downloads.
        let fallback_node = pick_default_node(&nodes);
        let effective_node = settings
            .selected_node
            .as_deref()
            .or(fallback_node.as_deref());
        if let Some(node) = effective_node {
            let _ = self.sync_initial_node(&session, node).await;
        }
        // Flush Windows resolver cache immediately after Wintun is UP so pre-TUN DNS entries don't linger
        flush_windows_dns_cache();

        if !self.operation_is_current(operation) {
            self.stop_locked().await;
            return Err("连接请求已取消".into());
        }
        Ok(session)
    }

    /// Gracefully disables TUN via controller first (so Windows releases the Wintun adapter instantly),
    /// then stops the Mihomo core process cleanly.
    pub async fn stop_tun(&self) {
        let operation = self.reserve_tun_operation();
        self.stop_reserved_tun(operation).await;
    }

    pub async fn stop_reserved_tun(&self, operation: u64) {
        let _operation = self.lifecycle.lock().await;
        if self.operation_is_current(operation) {
            self.stop_locked().await;
        }
    }

    async fn stop_locked(&self) {
        let session = {
            let mut guard = self.inner.lock().await;
            if let Some(abort) = guard.traffic_abort.take() {
                abort.abort();
            }
            if let Some(abort) = guard.settle_abort.take() {
                abort.abort();
            }
            guard.traffic_shared = None;
            guard.session.take()
        };

        if let Some(sess) = &session {
            if sess.using_helper {
                if let Some(hport) = sess.helper_port {
                    let _ = self.helper_stop(hport).await;
                }
            }
        }

        let mut guard = self.inner.lock().await;
        if let Some(mut child) = guard.direct_child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        #[cfg(windows)]
        {
            guard.direct_job = None;
        }
        #[cfg(target_os = "android")]
        guard.vpn.take();
        #[cfg(target_os = "macos")]
        let mac_session = guard.mac_session.take();
        drop(guard);
        #[cfg(target_os = "macos")]
        if let Some(session) = mac_session {
            let _ = tokio::task::spawn_blocking(move || session.shutdown()).await;
        }

        if session.is_some() {
            // Flush Windows DNS cache after TUN teardown so browsers immediately resume direct DNS
            flush_windows_dns_cache();
        }
        // Scrub ephemeral runtime config files so node UUIDs/keys don't linger on disk.
        let _ = fs::remove_file(self.paths.runtime_config_path());
        #[cfg(windows)]
        if let Some(local_base) = dirs::data_local_dir() {
            let _ = fs::remove_file(local_base.join("T").join("runtime").join("config.json"));
        }
    }

    /// Stops any orphaned core process still held by `OrbsiTunHelper` on fresh app startup
    /// (defense-in-depth alongside helper's own `client_pid` watcher).
    pub async fn cleanup_orphan_helper_core(&self) {
        if self.active_session().await.is_some() {
            return;
        }
        if let HelperServiceState::Running { port } = query_helper_state() {
            if let Ok(ping) = self.helper_ping(port).await {
                if ping.core_running {
                    let _ = self.helper_stop(port).await;
                    flush_windows_dns_cache();
                }
            }
        }
    }

    /// Prepares silent `--autostart` boot reconnection sequentially:
    /// 1) Cleans up any orphaned helper core first (zero race with `start_tun`).
    /// 2) Waits cleanly for `OrbsiTunHelper` (auto-start service) or an elevated token AND a
    ///    physical network adapter to come UP after Windows login, never popping UAC.
    pub async fn wait_boot_reconnect_ready(&self) -> bool {
        self.cleanup_orphan_helper_core().await;

        let started = tokio::time::Instant::now();
        let helper_deadline = started + Duration::from_secs(15);
        let nic_wait_limit = Duration::from_secs(10);

        loop {
            let elevated = is_process_elevated();
            let helper_ready = if elevated {
                true
            } else {
                match query_helper_state() {
                    HelperServiceState::Running { port } => self.helper_ping(port).await.is_ok(),
                    HelperServiceState::InstalledStopped => false,
                    // Helper is not installed at all -> do not stall or trigger UAC at login
                    HelperServiceState::NotInstalled => return false,
                }
            };

            if helper_ready {
                let nic_up = has_operational_physical_nic();
                if nic_up || started.elapsed() >= nic_wait_limit {
                    // Brief settle beat for Windows DHCP/NLA routes right after logon
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    return true;
                }
            }

            if tokio::time::Instant::now() >= helper_deadline {
                return helper_ready;
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }

    /// Apply a changed provider snapshot to this session only. Mihomo parses the
    /// payload before swapping it. An unchanged TUN configuration keeps the same
    /// descriptor, and force=false leaves the other inbound listeners alone.
    /// sing-box does not support hot-reloading proxy outbounds via Clash API `PUT /configs`.
    pub async fn reload_providers(
        &self, operation: u64, _raw: &str, _settings: &AppSettings,
    ) -> Result<(), String> {
        let _guard = self.lifecycle.lock().await;
        let _session = self.active_session().await.ok_or("连接已结束")?;
        if !self.operation_is_current(operation) { return Err("连接已更换".into()); }
        Err("sing-box 内核不支持热重载订阅，请重新连接以应用更新".into())
    }

    /// Live-switches sing-box Clash mode (`rule` / `global` / `direct`) without dropping TUN.
    pub async fn set_mode(&self, mode: ProxyMode) -> Result<(), String> {
        let Some(sess) = self.active_session().await else {
            return Ok(());
        };
        let prior = if mode == ProxyMode::Direct {
            connection_snapshot(&self.http, &sess, None).await
        } else { Vec::new() };
        let url = format!("http://{}/configs", sess.controller_addr);
        let resp = self
            .http
            .patch(&url)
            .bearer_auth(&sess.controller_secret)
            .json(&serde_json::json!({ "mode": mode.as_clash_mode() }))
            .send()
            .await
            .map_err(|e| format!("切换代理模式失败: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("内核拒绝切换模式 (HTTP {})", resp.status()));
        }
        flush_windows_dns_cache();
        if mode == ProxyMode::Direct {
            let http = self.http.clone();
            let addr = sess.controller_addr.clone();
            let secret = sess.controller_secret.clone();
            tokio::spawn(async move {
                close_connections(&http, &addr, &secret, prior).await;
            });
        }
        Ok(())
    }

    /// Aligns `primary_group` right after fresh TUN startup without closing
    /// in-flight connections (unlike mid-session `select_node`).
    async fn sync_initial_node(&self, sess: &ActiveSession, node_name: &str) -> Result<(), String> {
        let encoded_group = urlencoding_path_segment(&sess.primary_group);
        let url = format!("http://{}/proxies/{encoded_group}", sess.controller_addr);
        let _ = self
            .http
            .put(&url)
            .bearer_auth(&sess.controller_secret)
            .json(&serde_json::json!({ "name": node_name }))
            .timeout(Duration::from_millis(1200))
            .send()
            .await;
        Ok(())
    }

    /// Lists active connections from Mihomo controller on demand (capped at 120 newest entries).
    pub async fn list_connections(&self) -> Result<Vec<ActiveConnection>, String> {
        let sess = self.active_session().await.ok_or("未连接")?;
        let url = format!("http://{}/connections", sess.controller_addr);
        let resp = self
            .http
            .get(url)
            .bearer_auth(&sess.controller_secret)
            .timeout(Duration::from_millis(800))
            .send()
            .await
            .map_err(|e| format!("读取连接列表失败: {e}"))?;
        let body: CoreConnectionsResp = resp
            .json()
            .await
            .map_err(|e| format!("解析连接列表失败: {e}"))?;
        let mut items: Vec<ActiveConnection> = body
            .connections
            .unwrap_or_default()
            .into_iter()
            .map(|c| {
                let host = c.metadata.host.trim().to_string();
                let ip = c.metadata.destination_ip.trim().to_string();
                let target = if !host.is_empty() { host.clone() } else { ip.clone() };
                let chain = c
                    .chains
                    .unwrap_or_default()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" → ");
                let rule = if c.rule_payload.is_empty() {
                    c.rule
                } else {
                    format!("{}({})", c.rule, c.rule_payload)
                };
                let proc_name = if !c.metadata.process.trim().is_empty() {
                    c.metadata.process.trim().to_string()
                } else {
                    c.metadata
                        .process_path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string()
                };
                ActiveConnection {
                    id: c.id,
                    target,
                    host,
                    destination_ip: ip,
                    destination_port: c.metadata.destination_port,
                    network: c.metadata.network.to_ascii_uppercase(),
                    process: proc_name,
                    rule,
                    chain,
                    upload: c.upload,
                    download: c.download,
                }
            })
            .collect();
        items.sort_by(|a, b| (b.download + b.upload).cmp(&(a.download + a.upload)));
        items.truncate(120);
        Ok(items)
    }

    pub async fn close_connection(&self, id: &str) -> Result<(), String> {
        let sess = self.active_session().await.ok_or("未连接")?;
        close_connections(&self.http, &sess.controller_addr, &sess.controller_secret, vec![id.to_string()]).await;
        Ok(())
    }

    pub async fn close_all_connections(&self) -> Result<(), String> {
        let sess = self.active_session().await.ok_or("未连接")?;
        let url = format!("http://{}/connections", sess.controller_addr);
        let _ = self
            .http
            .delete(url)
            .bearer_auth(&sess.controller_secret)
            .timeout(Duration::from_millis(800))
            .send()
            .await;
        Ok(())
    }

    /// Queries the active DNS resolver for diagnostics (sing-box Clash API does not expose `/dns/query`).
    pub async fn query_dns(&self, domain: &str) -> Result<Vec<String>, String> {
        let domain = domain.trim();
        if domain.is_empty() {
            return Err("请输入要查询的域名".to_string());
        }
        let _sess = self.active_session().await.ok_or("未连接，请先开启 TUN 后再测试 DNS 解析")?;
        Err("当前 sing-box 内核的 Clash API 不支持 /dns/query 接口，请查看下方内核日志或使用系统 nslookup 排查".to_string())
    }

    /// Apply both selectors to the same session. Capture old IDs before either PUT so a
    /// delayed cleanup can never terminate a connection just established on the new node.
    pub async fn select_node(
        &self, operation: u64, previous: &str, node_name: &str,
    ) -> Result<(), String> {
        if previous == node_name { return Ok(()); }
        let sess = self.active_session().await.ok_or("连接已结束")?;
        if !self.operation_is_current(operation) { return Err("连接已更换".into()); }
        let prior = connection_snapshot(&self.http, &sess, Some(previous)).await;
        if !self.operation_is_current(operation) { return Err("连接已更换".into()); }
        let put = |group: &str, name: &str| {
            let url = format!("http://{}/proxies/{}", sess.controller_addr, urlencoding_path_segment(group));
            self.http.put(url).bearer_auth(&sess.controller_secret)
                .json(&serde_json::json!({ "name": name }))
                .timeout(Duration::from_millis(1200)).send()
        };
        let primary = &sess.primary_group;
        match put(primary, node_name).await {
            Ok(response) if response.status().is_success() => {}
            Ok(_) => return Err("内核拒绝切换节点，请重试".into()),
            Err(_) => {
                // An HTTP timeout can still leave a committed selection in the controller.
                if !put(primary, previous).await.is_ok_and(|r| r.status().is_success()) {
                    return Err("节点状态未能同步，请重新连接".into());
                }
                return Err("切换节点失败，已恢复原节点".into());
            }
        }
        let http = self.http.clone();
        tokio::spawn(async move {
            let addr = &sess.controller_addr;
            let secret = &sess.controller_secret;
            close_connections(&http, addr, secret, prior).await;
        });
        Ok(())
    }

    /// Tests latency for all nodes.
    /// If TUN is already running, uses the live controller; otherwise spins up a short-lived,
    /// non-TUN localhost Mihomo instance (no admin needed!) so users can test latency before connecting.
    pub async fn test_nodes_delay(
        &self,
        raw_profile_yaml: &str,
        settings: &AppSettings,
        nodes: &[NodeItem],
        use_live_session: bool,
        progress: impl FnMut(Vec<(usize, DelayResult)>) + Send,
    ) -> Result<(), String> {
        if nodes.is_empty() {
            return Ok(());
        }

        // Start with the user's selection even if it is the last item in a large list.
        let first = settings.selected_node.as_deref()
            .and_then(|selected| nodes.iter().position(|node| node.name == selected))
            .unwrap_or(0);
        if use_live_session && let Some(sess) = self.active_session().await {
            return Ok(self
                .measure_delays_against(&sess.controller_addr, &sess.controller_secret, nodes, first, progress)
                .await);
        }

        // Give overlapping generations separate files while the cancelled child exits.
        let core = locate_and_verify_core(&self.paths)?;
        let port = pick_ephemeral_port()?;
        let addr = format!("127.0.0.1:{port}");
        let secret = generate_secret();
        let home = tempfile::Builder::new().prefix("probe-").tempdir_in(&self.paths.runtime_dir)
            .map_err(|e| format!("创建测速目录失败: {e}"))?;
        let probe_dir = home.path();
        let cfg_path = probe_dir.join("config.json");
        let log_path = probe_dir.join("probe.log");

        let probe_opts = RuntimeConfigOptions {
            controller_addr: addr.clone(),
            controller_secret: secret.clone(),
            mode: ProxyMode::Rule,
            override_dns: settings.override_dns,
            ipv6: settings.ipv6,
            tun_enable: false,
            dns_strategy: crate::config::DnsStrategy::RedirHost,
            selected_node: None,
            global_rules_yaml: None,
            direct_dns: settings.direct_dns.clone(),
            proxy_dns: settings.proxy_dns.clone(),
            bootstrap_dns: settings.bootstrap_dns.clone(),
            local_dns_servers: crate::win_net::detect_local_dhcp_dns(),
            ..Default::default()
        };
        let built = crate::singbox::build_singbox_runtime_config(raw_profile_yaml, &probe_opts)?;
        fs::write(&cfg_path, built.json.as_bytes()).map_err(|e| format!("写入测速配置失败: {e}"))?;

        let log_guard = create_session_log(&log_path)?;
        let (child, _job) = spawn_mihomo_direct(&core.path, probe_dir, &cfg_path, &log_path, #[cfg(target_os = "android")] None)?;
        let _child = ProbeChild(child);
        self.wait_controller_ready(&addr, &secret, Duration::from_secs(6), None).await
            .map_err(|_| "启动临时测速内核失败".to_owned())?;
        tokio::select! {
            _ = self.measure_delays_against(&addr, &secret, nodes, first, progress) => Ok(()),
            _ = maintain_log(&log_guard) => unreachable!(),
        }
    }

    /// Runs 3 rapid delay probes against the currently active node to measure packet loss & jitter.
    pub async fn probe_active_node_health(&self, node_name: &str) -> Result<String, String> {
        let sess = self.active_session().await.ok_or("未连接到代理")?;
        let mut rtts: Vec<u32> = Vec::new();
        let rounds = 3usize;
        for _ in 0..rounds {
            match probe_delay(
                &self.http,
                &sess.controller_addr,
                &sess.controller_secret,
                node_name,
                3500,
                4000,
            )
            .await
            {
                DelayResult::Ok(ms) => rtts.push(ms),
                DelayResult::Err(_) => {}
            }
        }
        let ok = rtts.len();
        let loss_pct = ((rounds - ok) * 100) / rounds;
        if rtts.is_empty() {
            return Ok(format!("{node_name}：丢包率 100%（3 次探测均超时）"));
        }
        let min_ms = *rtts.iter().min().unwrap_or(&0);
        let max_ms = *rtts.iter().max().unwrap_or(&0);
        let avg_ms = rtts.iter().map(|&v| v as u64).sum::<u64>() / ok as u64;
        Ok(format!(
            "{node_name}：丢包 {loss_pct}% | 延迟 min={min_ms}ms avg={avg_ms}ms max={max_ms}ms"
        ))
    }

    async fn measure_delays_against(
        &self, addr: &str, secret: &str, nodes: &[NodeItem],
        first: usize, mut progress: impl FnMut(Vec<(usize, DelayResult)>),
    ) {
        // A large offline subscription must not cost a second full pass. Reserve a
        // single wave or 5% of the batch, whichever is larger, for transient timeouts.
        let budget = std::sync::atomic::AtomicUsize::new(nodes.len().div_ceil(20).max(MAX_DELAY_PROBES));
        let order = (0..nodes.len()).map(|i| match i {
            0 => first,
            i if i <= first => i - 1,
            _ => i,
        });
        let mut pending = stream::iter(order).map(|index| {
            let node = &nodes[index];
            let budget = &budget;
            async move {
                let probe = || probe_delay(&self.http, addr, secret, &node.name, 3000, 3800);
                let mut delay = probe().await;
                if delay == Err(DelayError::TimedOut) &&
                    budget.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)).is_ok() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    delay = probe().await;
                }
                (index, delay)
            }
        }).buffer_unordered(MAX_DELAY_PROBES);
        let mut chunk = Vec::new();
        let mut next = tokio::time::Instant::now();
        loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(next), if !chunk.is_empty() => {
                    progress(std::mem::take(&mut chunk));
                    next = tokio::time::Instant::now() + Duration::from_millis(400);
                }
                result = pending.next() => match result {
                    Some(item) => chunk.push(item),
                    None => break,
                }
            }
        }
        if !chunk.is_empty() { progress(chunk); }
    }

    /// Only retry timeouts, and never retarget the retry to a replacement session.
    pub async fn test_single_node_delay(&self, operation: u64, node_name: &str) -> DelayResult {
        let sess = self.active_session().await.ok_or(DelayError::Failed)?;
        if !self.operation_is_current(operation) { return Err(DelayError::Failed); }
        let probe = || probe_delay(&self.http, &sess.controller_addr, &sess.controller_secret, node_name, 3500, 4200);
        let delay = probe().await;
        if delay != Err(DelayError::TimedOut) { return delay; }
        tokio::time::sleep(Duration::from_millis(500)).await;
        if !self.operation_is_current(operation) { return delay; }
        probe().await
    }

    /// Reads the latest live traffic sample (`up`, `down` bytes/s) from the session's single
    /// persistent `/traffic` stream (zero per-second TCP handshakes or `TIME_WAIT` sockets).
    pub async fn read_one_traffic_sample(&self) -> Option<TrafficSample> {
        let shared = { self.inner.lock().await.traffic_shared.clone() }?;
        if !shared.alive.load(Ordering::Acquire) {
            return None;
        }
        let last = shared.last_seen_ms.load(Ordering::Acquire);
        let now = now_epoch_ms();
        if now.saturating_sub(last) > 4500 {
            return None;
        }
        Some(TrafficSample {
            up_bytes_per_sec: shared.up_bps.load(Ordering::Relaxed),
            down_bytes_per_sec: shared.down_bps.load(Ordering::Relaxed),
        })
    }

    /// Checks whether the active Mihomo controller is still alive.
    pub async fn is_core_alive(&self) -> bool {
        let Some(sess) = self.active_session().await else {
            return false;
        };
        let url = format!("http://{}/version", sess.controller_addr);
        self.http
            .get(&url)
            .bearer_auth(&sess.controller_secret)
            .timeout(Duration::from_millis(1200))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }

    async fn wait_controller_ready(
        &self,
        addr: &str,
        secret: &str,
        timeout: Duration,
        operation: Option<u64>,
    ) -> Result<String, String> {
        let deadline = tokio::time::Instant::now() + timeout;
        let url = format!("http://{addr}/version");
        loop {
            if let Some(op) = operation {
                if !self.operation_is_current(op) {
                    return Err("连接请求已取消".to_string());
                }
            }
            if let Ok(resp) = self
                .http
                .get(&url)
                .bearer_auth(secret)
                .timeout(Duration::from_millis(600))
                .send()
                .await
            {
                if resp.status().is_success() {
                    let ver = resp
                        .json::<CoreVersionResp>()
                        .await
                        .ok()
                        .and_then(|v| v.version)
                        .unwrap_or_else(|| "sing-box".to_string());
                    return Ok(ver);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("sing-box 内核启动超时，未能打开控制接口".to_string());
            }
            tokio::time::sleep(Duration::from_millis(160)).await;
        }
    }

    async fn wait_tun_ready(
        &self,
        addr: &str,
        secret: &str,
        timeout: Duration,
        operation: Option<u64>,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        let url = format!("http://{addr}/version");
        loop {
            if let Some(op) = operation {
                if !self.operation_is_current(op) {
                    return false;
                }
            }
            let api_ready = match self
                .http
                .get(&url)
                .bearer_auth(secret)
                .timeout(Duration::from_millis(600))
                .send()
                .await
            {
                Ok(resp) => resp.status().is_success(),
                _ => false,
            };
            if api_ready && is_tun_adapter_up("T") {
                // Brief settle beat for Windows NLA to finish activating interface DNS & routes
                tokio::time::sleep(Duration::from_millis(150)).await;
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    #[cfg(windows)]
    fn installed_helper_needs_upgrade(&self, core_exe: &Path) -> bool {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let install_dir = PathBuf::from(pf).join(crate::helper_proto::HELPER_INSTALL_DIR_REL);
        let installed_core = install_dir.join("sing-box.exe");
        let installed_helper = install_dir.join("T-helper.exe");
        if !installed_core.is_file() || !installed_helper.is_file() {
            return true;
        }
        if let Some(bundled_helper) = locate_helper_exe_in(&self.paths) {
            if let (Ok(a), Ok(b)) = (
                crate::core_binary::sha256_file(&bundled_helper),
                crate::core_binary::sha256_file(&installed_helper),
            ) {
                if !a.eq_ignore_ascii_case(&b) {
                    return true;
                }
            }
        }
        if let (Ok(a), Ok(b)) = (
            crate::core_binary::sha256_file(core_exe),
            crate::core_binary::sha256_file(&installed_core),
        ) {
            if !a.eq_ignore_ascii_case(&b) {
                return true;
            }
        }
        false
    }

    #[cfg(windows)]
    async fn ensure_helper_if_needed(
        &self,
        core_exe: &Path,
        allow_uac: bool,
    ) -> Result<Option<u16>, String> {
        let needs_upgrade = self.installed_helper_needs_upgrade(core_exe);
        // 1. If TTunHelper service is already running & up to date -> use it immediately (0 UAC!)
        if !needs_upgrade {
            if let HelperServiceState::Running { port } = query_helper_state() {
                if self.helper_ping(port).await.is_ok() {
                    return Ok(Some(port));
                }
            }

            // 1b. If installed (even if a stale volatile port remained after crash) -> start on demand with 0 UAC!
            if !matches!(query_helper_state(), HelperServiceState::NotInstalled) {
                if crate::win_net::start_helper_service_if_installed().is_ok() {
                    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
                    while tokio::time::Instant::now() < wait_deadline {
                        if let HelperServiceState::Running { port } = query_helper_state() {
                            if self.helper_ping(port).await.is_ok() {
                                return Ok(Some(port));
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                }
            }
        }

        // 2. If user already ran orbsi.exe as Administrator -> direct TUN launch works without UAC
        if is_process_elevated() {
            return Ok(None);
        }

        if !allow_uac {
            return Err("TUN 权限服务未就绪，请打开 T 手动连接".to_string());
        }

        // 3. Standard non-admin user: trigger one-time UAC install of TTunHelper
        let helper_exe = locate_helper_exe_in(&self.paths).ok_or_else(|| {
            "开启 TUN 虚拟网卡需要管理员权限，未找到同目录或内核目录的 T-helper.exe 服务程序".to_string()
        })?;

        let core_owned = core_exe.to_path_buf();
        tokio::task::spawn_blocking(move || crate::win_net::install_helper_via_uac(&helper_exe, &core_owned))
            .await
            .map_err(|e| format!("等待权限服务安装失败: {e}"))??;

        // Wait up to 6 seconds for the newly installed service to publish its volatile port
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        loop {
            if let HelperServiceState::Running { port } = query_helper_state() {
                if self.helper_ping(port).await.is_ok() {
                    return Ok(Some(port));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("T TUN 服务安装完成但未能就绪，请重试".to_string());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn call_helper_pipe_async(
        req: crate::helper_proto::HelperPipeRequest,
        timeout: Duration,
    ) -> Result<String, String> {
        tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || crate::win_net::call_helper_pipe(&req)),
        )
        .await
        .map_err(|_| "命名管道通信超时".to_string())?
        .map_err(|e| format!("命名管道任务异常: {e}"))?
    }

    async fn helper_ping(&self, port: u16) -> Result<HelperPingResponse, String> {
        if let Ok(raw) = Self::call_helper_pipe_async(
            crate::helper_proto::HelperPipeRequest::Ping,
            Duration::from_secs(2),
        )
        .await
        {
            if let Ok(body) = serde_json::from_str::<HelperPingResponse>(&raw) {
                if body.version == HELPER_PROTOCOL_VERSION {
                    return Ok(body);
                }
            }
        }
        let resp = self
            .http
            .get(format!("http://127.0.0.1:{port}/ping"))
            .header("X-T-Helper-Req", "1")
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .map_err(|e| format!("连接 TUN 服务失败: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("TUN 服务拒绝访问 (HTTP {})", resp.status()));
        }
        let body: HelperPingResponse = resp
            .json()
            .await
            .map_err(|e| format!("解析 TUN 服务状态失败: {e}"))?;
        if body.version != HELPER_PROTOCOL_VERSION {
            return Err("TUN 服务协议版本不匹配，需要重新安装".to_string());
        }
        Ok(body)
    }

    async fn helper_start(
        &self,
        port: u16,
        home_dir: &Path,
        config_path: &Path,
    ) -> Result<u32, String> {
        let req = HelperStartRequest {
            home_dir: home_dir.to_string_lossy().into_owned(),
            config_path: config_path.to_string_lossy().into_owned(),
            client_pid: std::process::id(),
        };
        if let Ok(raw) = Self::call_helper_pipe_async(
            crate::helper_proto::HelperPipeRequest::Start(req.clone()),
            Duration::from_secs(6),
        )
        .await
        {
            if let Ok(body) = serde_json::from_str::<HelperStartResponse>(&raw) {
                return if body.ok {
                    Ok(body.core_pid.unwrap_or(0))
                } else {
                    Err(body
                        .error
                        .unwrap_or_else(|| "TUN 服务启动内核失败".to_string()))
                };
            }
        }
        let resp = self
            .http
            .post(format!("http://127.0.0.1:{port}/start"))
            .header("X-T-Helper-Req", "1")
            .json(&req)
            .timeout(Duration::from_secs(6))
            .send()
            .await
            .map_err(|e| format!("请求 TUN 服务启动内核失败: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("TUN 服务拒绝启动请求 (HTTP {})", resp.status()));
        }
        let body: HelperStartResponse = resp
            .json()
            .await
            .map_err(|e| format!("解析 TUN 服务响应失败: {e}"))?;
        if body.ok {
            Ok(body.core_pid.unwrap_or(0))
        } else {
            Err(body
                .error
                .unwrap_or_else(|| "TUN 服务启动内核失败".to_string()))
        }
    }

    async fn helper_stop(&self, port: u16) -> Result<(), String> {
        if let Ok(raw) = Self::call_helper_pipe_async(
            crate::helper_proto::HelperPipeRequest::Stop,
            Duration::from_secs(3),
        )
        .await
        {
            if let Ok(body) = serde_json::from_str::<HelperStopResponse>(&raw) {
                return if body.ok {
                    Ok(())
                } else {
                    Err(body.error.unwrap_or_else(|| "TUN 服务停止内核失败".to_string()))
                };
            }
        }
        let resp = self
            .http
            .post(format!("http://127.0.0.1:{port}/stop"))
            .header("X-T-Helper-Req", "1")
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .map_err(|e| format!("停止 TUN 内核失败: {e}"))?;
        let body = resp
            .json::<HelperStopResponse>()
            .await
            .map_err(|e| format!("解析停止响应失败: {e}"))?;
        if body.ok {
            Ok(())
        } else {
            Err(body.error.unwrap_or_else(|| "停止 TUN 内核失败".to_string()))
        }
    }

    /// Toggles the native WFP dynamic-session Kill Switch via `TTunHelper` (or falls back to
    /// `netsh advfirewall` when running elevated without the helper service).
    pub async fn set_helper_killswitch(&self, enable: bool) -> Result<(), String> {
        let active = self.active_session().await;
        let skip_helper = is_process_elevated()
            && active.as_ref().is_some_and(|s| !s.using_helper);
        if !skip_helper {
            let req = crate::helper_proto::HelperPipeRequest::KillSwitch(
                crate::helper_proto::HelperKillSwitchRequest { enable },
            );
            if let Ok(raw) = Self::call_helper_pipe_async(req, Duration::from_secs(3)).await {
                if let Ok(body) = serde_json::from_str::<HelperStopResponse>(&raw) {
                    return if body.ok {
                        Ok(())
                    } else {
                        Err(body.error.unwrap_or_else(|| "WFP 断流规则操作失败".to_string()))
                    };
                }
            }
            let fallback_port = active
                .as_ref()
                .and_then(|s| s.helper_port)
                .or_else(|| match query_helper_state() {
                    HelperServiceState::Running { port } => Some(port),
                    _ => None,
                });
            if let Some(port) = fallback_port {
                if let Ok(resp) = self
                    .http
                    .post(format!("http://127.0.0.1:{port}/killswitch"))
                    .header("X-T-Helper-Req", "1")
                    .json(&crate::helper_proto::HelperKillSwitchRequest { enable })
                    .timeout(Duration::from_secs(3))
                    .send()
                    .await
                {
                    if let Ok(body) = resp.json::<HelperStopResponse>().await {
                        return if body.ok {
                            Ok(())
                        } else {
                            Err(body.error.unwrap_or_else(|| "WFP 断流保护失败".to_string()))
                        };
                    }
                }
            }
        }
        tokio::task::spawn_blocking(move || crate::win_net::set_kill_switch_firewall(enable))
            .await
            .map_err(|e| format!("防火墙断流保护任务异常: {e}"))?
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn path_starts_with_ci(path: &Path, base: &Path) -> bool {
    let p_parts: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let b_parts: Vec<String> = base
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    p_parts.len() >= b_parts.len() && p_parts[..b_parts.len()] == b_parts[..]
}

/// Keeps a single persistent HTTP stream open to Mihomo's `/traffic` endpoint for the whole
/// TUN session, updating atomic speed counters once per second without per-second TCP socket churn.
fn spawn_persistent_traffic_reader(
    addr: String,
    secret: String,
    shared: Arc<TrafficStreamShared>,
) -> AbortHandle {
    let handle = tokio::spawn(async move {
        let mut consecutive_failures = 0u32;
        loop {
            let connected = tokio::time::timeout(
                Duration::from_millis(1500),
                tokio::net::TcpStream::connect(&addr),
            )
            .await;

            let Ok(Ok(mut stream)) = connected else {
                consecutive_failures += 1;
                if consecutive_failures >= 2 {
                    shared.alive.store(false, Ordering::Release);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
                continue;
            };

            let req = format!(
                "GET /traffic HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {secret}\r\nConnection: keep-alive\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).await.is_err() {
                consecutive_failures += 1;
                if consecutive_failures >= 2 {
                    shared.alive.store(false, Ordering::Release);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
                continue;
            }

            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            // Verify HTTP 200 status line and drain response headers
            let mut status_ok = false;
            let mut headers_ok = false;
            for i in 0..32 {
                line.clear();
                match tokio::time::timeout(Duration::from_millis(2000), reader.read_line(&mut line))
                    .await
                {
                    Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                    Ok(Ok(_)) => {
                        if i == 0 {
                            status_ok = line.starts_with("HTTP/1.1 200")
                                || line.starts_with("HTTP/1.0 200");
                            if !status_ok {
                                break;
                            }
                        } else if line == "\r\n" || line == "\n" {
                            headers_ok = status_ok;
                            break;
                        }
                    }
                }
            }
            if !headers_ok {
                consecutive_failures += 1;
                if consecutive_failures >= 2 {
                    shared.alive.store(false, Ordering::Release);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
                continue;
            }

            consecutive_failures = 0;
            shared.alive.store(true, Ordering::Release);
            shared.last_seen_ms.store(now_epoch_ms(), Ordering::Release);

            // Continuously read newline-delimited (or chunked) `{ "up": ..., "down": ... }` JSON frames
            loop {
                line.clear();
                match tokio::time::timeout(Duration::from_millis(3500), reader.read_line(&mut line))
                    .await
                {
                    Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                    Ok(Ok(_)) => {
                        let t = line.trim();
                        if t.starts_with('{') {
                            if let Ok(parsed) = serde_json::from_str::<CoreTrafficResp>(t) {
                                shared.up_bps.store(parsed.up, Ordering::Relaxed);
                                shared.down_bps.store(parsed.down, Ordering::Relaxed);
                                shared.last_seen_ms.store(now_epoch_ms(), Ordering::Release);
                            }
                        }
                    }
                }
            }
            // Stream ended unexpectedly; retry once after short pause before marking dead
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    });
    handle.abort_handle()
}

fn stale_ids(conns: Vec<CoreConnItem>, previous: Option<&str>) -> Vec<String> {
    conns.into_iter().filter_map(|conn| {
        let chain = conn.chains?;
        if chain.is_empty() || chain.iter().any(|n| n.eq_ignore_ascii_case("DIRECT")) {
            return None;
        }
        if previous.is_some_and(|old| !chain.iter().any(|n| n == old)) { return None; }
        Some(conn.id)
    }).collect()
}

async fn connection_snapshot(http: &reqwest::Client, sess: &ActiveSession, previous: Option<&str>) -> Vec<String> {
    let url = format!("http://{}/connections", sess.controller_addr);
    let Ok(resp) = http.get(url).bearer_auth(&sess.controller_secret)
        .timeout(Duration::from_millis(450)).send().await else { return Vec::new() };
    let Ok(body) = resp.json::<CoreConnectionsResp>().await else { return Vec::new() };
    stale_ids(body.connections.unwrap_or_default(), previous)
}

async fn close_connections(http: &reqwest::Client, addr: &str, secret: &str, prior: Vec<String>) {
    for id in prior {
        let enc_id = urlencoding_path_segment(&id);
        let del_url = format!("http://{addr}/connections/{enc_id}");
        let _ = http
            .delete(&del_url)
            .bearer_auth(secret)
            .timeout(Duration::from_millis(800))
            .send()
            .await;
    }
}

const LOG_WATERMARK: u64 = 2 * 1024 * 1024;

fn create_session_log(path: &Path) -> Result<fs::File, String> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path).map_err(|e| format!("创建内核日志失败: {e}"))
}

fn trim_log(file: &fs::File) -> std::io::Result<()> {
    if file.metadata()?.len() >= LOG_WATERMARK { file.set_len(0)?; }
    Ok(())
}

async fn maintain_log(file: &fs::File) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let _ = trim_log(file);
    }
}

fn spawn_mihomo_direct(
    core_exe: &Path,
    home_dir: &Path,
    config_path: &Path,
    log_path: &Path,
    #[cfg(target_os = "android")] tunnel: Option<&std::os::fd::OwnedFd>,
) -> Result<(Child, Option<ProcessJob>), String> {
    let log_file = OpenOptions::new()
        .append(true)
        .open(log_path)
        .map_err(|e| format!("创建内核日志文件失败: {e}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("复制内核日志句柄失败: {e}"))?;

    let mut cmd = Command::new(core_exe);
    cmd.arg("run").arg("-c").arg(config_path).arg("-D").arg(home_dir)
        // Allow generous Go heap headroom so sing-box avoids GC thrashing on long sessions
        .env("GOMEMLIMIT", "512MiB")
        .env("GOGC", "100")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    #[cfg(target_os = "android")]
    {
        use std::os::{fd::AsRawFd, unix::process::CommandExt};
        let tun = tunnel.map(|fd| fd.as_raw_fd());
        let parent = std::process::id();
        unsafe { cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 || libc::getppid() as u32 != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            if tun.is_some_and(|fd| libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0) {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }); }
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("启动 sing-box 内核进程失败: {e}"))?;

    #[cfg(windows)]
    let job = attach_kill_on_close_job(&child);
    #[cfg(not(windows))]
    let job = None;

    Ok((child, job))
}

#[cfg(windows)]
fn attach_kill_on_close_job(child: &Child) -> Option<WinJobHandle> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        AssignProcessToJobObject(job, child.as_raw_handle() as _);
        Some(WinJobHandle(job))
    }
}

/// Check new proxy credentials/protocols before committing a provider snapshot.
/// Only node and group definitions reach the parser. No TUN, listeners, remote
/// rules, or subscription-supplied paths are activated by this validation.
pub fn validate_provider_nodes(paths: &AppPaths, raw: &str) -> Result<(), String> {
    let core = locate_and_verify_core(paths)?;
    let dir = tempfile::Builder::new().prefix("nodes-").tempdir_in(&paths.runtime_dir)
        .map_err(|_| "创建节点校验目录失败")?;
    let opts = RuntimeConfigOptions {
        controller_addr: "127.0.0.1:0".into(), controller_secret: String::new(),
        mode: ProxyMode::Rule, override_dns: false, ipv6: false, tun_enable: false,
        selected_node: None, global_rules_yaml: None, ..Default::default()
    };
    let config = dir.path().join("config.json");
    let built = crate::singbox::build_singbox_runtime_config(raw, &opts)?;
    fs::write(&config, built.json.as_bytes()).map_err(|_| "无法写入校验配置")?;
    let mut cmd = Command::new(core.path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd.arg("check").arg("-c").arg(&config).arg("-D").arg(dir.path());
    let status = cmd
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map_err(|_| "无法启动节点校验")?;
    if !status.success() { return Err("节点或策略组配置无效，未覆盖原配置".into()); }
    Ok(())
}

fn pick_ephemeral_port() -> Result<u16, String> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("分配本地控制端口失败: {e}"))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("读取本地控制端口失败: {e}"))
}

fn generate_secret() -> String {
    let mut bytes = [0u8; 24];
    let filled = fill_os_random(&mut bytes);
    if !filled {
        use sha2::{Digest, Sha256};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut h = Sha256::new();
        h.update(std::process::id().to_le_bytes());
        h.update(nanos.to_le_bytes());
        h.update(((&bytes as *const _ as usize)).to_le_bytes());
        let digest = h.finalize();
        bytes.copy_from_slice(&digest[..24]);
    }
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("t-");
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(windows)]
fn fill_os_random(buf: &mut [u8]) -> bool {
    use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: HANDLE, dw_flags: u32) -> HMODULE;
    }
    type BCryptGenRandomFn =
        unsafe extern "system" fn(*mut std::ffi::c_void, *mut u8, u32, u32) -> i32;
    let dll: Vec<u16> = "bcrypt.dll\0".encode_utf16().collect();
    unsafe {
        let module = LoadLibraryExW(dll.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() {
            return false;
        }
        let ok = if let Some(raw) = GetProcAddress(module, c"BCryptGenRandom".as_ptr() as *const u8) {
            let f: BCryptGenRandomFn = std::mem::transmute(raw);
            f(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            ) == 0
        } else {
            false
        };
        FreeLibrary(module);
        ok
    }
}

#[cfg(not(windows))]
fn fill_os_random(buf: &mut [u8]) -> bool {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .is_ok()
}

fn cleanup_empty_geodb_files(home_dir: &Path) {
    for name in ["country.mmdb", "Country.mmdb", "geoip.dat", "geosite.dat", "ASN.mmdb"] {
        let p = home_dir.join(name);
        if let Ok(meta) = fs::metadata(&p) {
            if meta.is_file() && meta.len() == 0 {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

/// Condenses raw Mihomo stdout/stderr log lines into a short, legible error summary:
/// strips verbose nanosecond `time="..."` prefixes, prioritizes `fatal`/`error`/`warning` lines,
/// and caps total length so UI error banners never overflow the window.
fn format_mihomo_log_summary(path: &Path) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut log) = fs::File::open(path) else { return String::new() };
    let start = log.metadata().map_or(0, |m| m.len().saturating_sub(16384));
    if log.seek(SeekFrom::Start(start)).is_err() { return String::new(); }
    let mut tail = Vec::new();
    if log.take(16384).read_to_end(&mut tail).is_err() { return String::new(); }
    let text = String::from_utf8_lossy(&tail);
    // A partial first line could omit a credential's key.
    let raw = if start == 0 { &*text } else { text.split_once('\n').map_or("", |(_, rest)| rest) };
    summarize_mihomo_log_text(raw)
}

fn summarize_mihomo_log_text(raw: &str) -> String {
    let mut urgent: Vec<String> = Vec::new();
    let mut info: Vec<String> = Vec::new();

    for raw_line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let cleaned = strip_mihomo_time_prefix(raw_line);
        let lower = cleaned.to_ascii_lowercase();
        // A controller error may quote a complete subscription URL or an entire node.
        // Suppress the whole line rather than attempting to redact arbitrary URL paths.
        let formatted = if [
            "://",
            "password",
            "uuid",
            "token",
            "secret",
            "authorization",
            "short-id",
            "short_id",
            "private-key",
            "private_key",
            "public-key",
            "public_key",
            "bearer ",
            "subscription-userinfo",
            "api-key",
            "api_key",
        ]
        .iter()
        .any(|key| lower.contains(key))
        {
            "内核配置或连接异常（敏感信息已隐藏）".to_string()
        } else {
            format_compact_log_line(cleaned)
        };
        if lower.contains("level=fatal")
            || lower.contains("level=error")
            || lower.contains("level=warning")
            || lower.contains("fatal")
            || lower.contains("error")
        {
            urgent.push(formatted);
        } else {
            info.push(formatted);
        }
    }

    let picked: Vec<String> = if !urgent.is_empty() {
        let start = urgent.len().saturating_sub(3);
        urgent[start..].to_vec()
    } else {
        let start = info.len().saturating_sub(2);
        info[start..].to_vec()
    };

    let joined = picked.join(" | ");
    let mut out = String::new();
    for (i, ch) in joined.chars().enumerate() {
        if i >= 220 {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn strip_mihomo_time_prefix(line: &str) -> &str {
    if let Some(rest) = line.strip_prefix("time=\"") {
        if let Some(end_quote) = rest.find('"') {
            return rest[end_quote + 1..].trim_start();
        }
    }
    line
}

fn format_compact_log_line(line: &str) -> String {
    if let Some(msg_idx) = line.find("msg=") {
        let level = line[..msg_idx]
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("level="))
            .unwrap_or("");
        let msg = line[msg_idx + 4..].trim().trim_matches('"');
        if !level.is_empty() && !msg.is_empty() {
            return format!("[{level}] {msg}");
        }
        if !msg.is_empty() {
            return msg.to_string();
        }
    }
    line.to_string()
}

fn merge_process_and_net_rules(processes: &[String], net_rules: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(processes.len() + net_rules.len());
    for p in processes {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            out.push(format!("PROCESS-NAME,{trimmed}"));
        }
    }
    out.extend(net_rules.iter().cloned());
    out
}

fn resolve_active_log_path(paths: &AppPaths) -> PathBuf {
    let primary = paths.runtime_log_path();
    #[cfg(windows)]
    if let Some(local_base) = dirs::data_local_dir() {
        let staged = local_base.join("T").join("runtime").join("sing-box.log");
        if staged.is_file() {
            let p_mtime = fs::metadata(&primary).and_then(|m| m.modified()).ok();
            let s_mtime = fs::metadata(&staged).and_then(|m| m.modified()).ok();
            if p_mtime.is_none() || s_mtime > p_mtime {
                return staged;
            }
        }
    }
    primary
}

fn collect_subscription_domains(paths: &AppPaths) -> Vec<String> {
    let mut domains = Vec::new();
    for p in paths.load_profiles() {
        if let crate::config::ProfileSource::Url { url } = p.source {
            if let Ok(parsed) = url::Url::parse(url.trim()) {
                if let Some(host) = parsed.host_str() {
                    let h = host
                        .trim()
                        .trim_matches(|c| c == '[' || c == ']')
                        .to_ascii_lowercase();
                    if !h.is_empty()
                        && h.parse::<std::net::IpAddr>().is_err()
                        && !domains.contains(&h)
                    {
                        domains.push(h);
                    }
                }
            }
        }
    }
    domains
}

fn log_text_has_unicast_if_conflict(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    low.contains("the requested address is not valid in its context")
        || low.contains("wsaeaddrnotavail")
}

/// Returns `true` if the active `sing-box` runtime log shows Windows `WSAEADDRNOTAVAIL` (10049)
/// on outbound dials, which happens when a third-party WFP loopback redirector (e.g. AdGuard VPN)
/// collides with `sing-box`'s `auto_detect_interface` (`IP_UNICAST_IF`).
pub fn detect_unicast_if_conflict_in_log(paths: &AppPaths) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let log_path = resolve_active_log_path(paths);
    let Ok(mut f) = fs::File::open(&log_path) else {
        return false;
    };
    let start = f.metadata().map_or(0, |m| m.len().saturating_sub(16384));
    if f.seek(SeekFrom::Start(start)).is_err() {
        return false;
    }
    let mut buf = Vec::new();
    if f.take(16384).read_to_end(&mut buf).is_err() {
        return false;
    }
    log_text_has_unicast_if_conflict(&String::from_utf8_lossy(&buf))
}

/// Reads recent sanitized kernel warning/error/diagnostic log lines from the active runtime log file.
pub fn read_recent_dns_logs(paths: &AppPaths) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};
    let log_path = resolve_active_log_path(paths);
    let Ok(mut f) = fs::File::open(&log_path) else {
        return Vec::new();
    };
    let start = f.metadata().map_or(0, |m| m.len().saturating_sub(32768));
    if f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if f.take(32768).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let raw = if start == 0 {
        &*text
    } else {
        text.split_once('\n').map_or("", |(_, rest)| rest)
    };
    let mut lines: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let cleaned = strip_mihomo_time_prefix(l);
            let low = cleaned.to_ascii_lowercase();
            let has_url_userinfo = low
                .split_once("://")
                .is_some_and(|(_, rest)| {
                    let authority = rest.split(['/', '?', ' ', '"', '\'']).next().unwrap_or("");
                    authority.contains('@')
                });
            if has_url_userinfo
                || [
                    "password",
                    "uuid",
                    "token",
                    "secret",
                    "authorization",
                    "short-id",
                    "short_id",
                    "private-key",
                    "private_key",
                    "public-key",
                    "public_key",
                    "bearer ",
                    "subscription-userinfo",
                    "api-key",
                    "api_key",
                ]
                .iter()
                .any(|k| low.contains(k))
            {
                "内核日志条目（敏感信息已隐藏）".to_string()
            } else {
                format_compact_log_line(cleaned)
            }
        })
        .collect();
    if lines.len() > 40 {
        lines.drain(0..lines.len() - 40);
    }
    lines.reverse();
    lines
}

/// Exports a sanitized diagnostics report to `data/diagnostics-<ts>.txt`.
pub fn export_diagnostics_report(
    paths: &AppPaths,
    settings: &AppSettings,
    conn_status: &str,
) -> Result<std::path::PathBuf, String> {
    let ts = crate::config::now_epoch_secs();
    let out_path = paths.root.join(format!("diagnostics-{ts}.txt"));
    let mut report = String::new();
    report.push_str("=== T 诊断报告 (已脱敏) ===\n");
    report.push_str(&format!("时间(Unix): {ts}\n"));
    report.push_str(&format!("连接状态: {conn_status}\n"));
    report.push_str(&format!("代理模式: {:?}\n", settings.mode));
    report.push_str(&format!("内置分流: {}\n", settings.use_global_rules));
    report.push_str(&format!("自定义 DNS 覆盖: {}\n", settings.override_dns));
    report.push_str(&format!("直连 DNS: {:?}\n", settings.direct_dns));
    report.push_str(&format!("代理 DNS: {:?}\n", settings.proxy_dns));
    report.push_str(&format!("直连规则数: {} | 代理规则数: {}\n", settings.direct_rules.len(), settings.proxy_rules.len()));
    report.push_str(&format!("进程直连数: {} | 进程代理数: {}\n", settings.process_direct_rules.len(), settings.process_proxy_rules.len()));
    report.push_str(&format!(
        "防泄露: WebRTC={} DNS={} IP/IPv6={} KillSwitch={}\n",
        settings.anti_webrtc, settings.anti_dns_leak, settings.anti_ip_leak, settings.kill_switch
    ));
    #[cfg(windows)]
    {
        report.push_str(&format!("Helper 状态: {:?}\n", crate::win_net::query_helper_state()));
        report.push_str(&format!("系统代理警告: {:?}\n", crate::win_net::detect_system_proxy_warning()));
        report.push_str(&format!("管理员权限: {}\n", crate::win_net::is_process_elevated()));
    }
    report.push('\n');
    report.push_str(&crate::env_check::run_environment_conflict_check().format_summary());
    report.push_str("\n=== 最近内核日志 (已脱敏) ===\n");
    let log_summary = format_mihomo_log_summary(&resolve_active_log_path(paths));
    if log_summary.is_empty() {
        report.push_str("(无日志或内核未运行)\n");
    } else {
        report.push_str(&log_summary);
        report.push('\n');
    }
    fs::write(&out_path, report).map_err(|e| format!("写入诊断报告失败: {e}"))?;
    Ok(out_path)
}

fn subscription_info(headers: &reqwest::header::HeaderMap) -> SubscriptionInfo {
    // Profile-Update-Interval uses hours, unlike the seconds in a YAML provider.
    let interval_hours = headers.get("profile-update-interval")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&h| h <= 365 * 24);
    let mut info = SubscriptionInfo { interval_hours, ..Default::default() };
    for value in headers.get_all("subscription-userinfo") {
        let Ok(raw) = value.to_str() else { continue };
        for field in raw.split([';', ',']) {
            let Some((key, number)) = field.split_once('=') else { continue };
            let Ok(n) = number.trim().parse::<u64>() else { continue };
            match key.trim().to_ascii_lowercase().as_str() {
                "upload" => info.upload = Some(n),
                "download" => info.download = Some(n),
                "total" if n > 0 => info.total = Some(n),
                "expire" if (1..=253_402_300_799).contains(&n) => info.expire = Some(n),
                _ => {}
            }
        }
    }
    info
}

fn extract_subscription_title(headers: &reqwest::header::HeaderMap) -> Option<String> {
    if let Some(raw) = headers.get("profile-title").and_then(|v| v.to_str().ok()) {
        let t = raw.trim();
        let decoded = if let Some(b64) = t.strip_prefix("base64:") {
            decode_base64_utf8(b64).unwrap_or_else(|| t.to_string())
        } else {
            decode_percent_utf8(t)
        };
        let clean = clean_profile_title(&decoded);
        if !clean.is_empty() {
            return Some(clean);
        }
    }

    if let Some(cd) = headers
        .get(reqwest::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
    {
        for part in cd.split(';').map(str::trim) {
            if let Some(rest) = part
                .strip_prefix("filename*=")
                .or_else(|| part.strip_prefix("FILENAME*="))
            {
                let val = rest
                    .split("''")
                    .nth(1)
                    .unwrap_or(rest)
                    .trim_matches('"');
                let clean = clean_profile_title(&decode_percent_utf8(val));
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
        for part in cd.split(';').map(str::trim) {
            if let Some(rest) = part
                .strip_prefix("filename=")
                .or_else(|| part.strip_prefix("FILENAME="))
            {
                let val = rest.trim_matches('"');
                let clean = clean_profile_title(&decode_percent_utf8(val));
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
    }
    None
}

fn clean_profile_title(s: &str) -> String {
    let trimmed = s.trim();
    let stripped = trimmed
        .strip_suffix(".yaml")
        .or_else(|| trimmed.strip_suffix(".yml"))
        .or_else(|| trimmed.strip_suffix(".YAML"))
        .or_else(|| trimmed.strip_suffix(".YML"))
        .unwrap_or(trimmed);
    stripped.trim().to_string()
}

async fn probe_delay(
    http: &reqwest::Client,
    addr: &str,
    secret: &str,
    node: &str,
    core_timeout_ms: u64,
    request_timeout_ms: u64,
) -> DelayResult {
    let node = urlencoding_path_segment(node);
    let url = format!(
        "http://{addr}/proxies/{node}/delay?url=http://www.gstatic.com/generate_204&timeout={core_timeout_ms}"
    );
    let classify = |err: reqwest::Error| {
        if err.is_timeout() || err.status() == Some(reqwest::StatusCode::GATEWAY_TIMEOUT) {
            DelayError::TimedOut
        } else {
            DelayError::Failed
        }
    };
    let response = http
        .get(url)
        .bearer_auth(secret)
        .timeout(Duration::from_millis(request_timeout_ms))
        .send()
        .await
        .map_err(classify)?
        .error_for_status()
        .map_err(classify)?;
    response
        .json::<CoreDelayResp>()
        .await
        .map_err(classify)?
        .delay
        .filter(|&ms| ms > 0)
        .ok_or(DelayError::Failed)
}

fn urlencoding_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            other => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{other:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue, CONTENT_DISPOSITION};

    #[test]
    fn cleanup_only_touches_confirmed_unambiguous_old_connections() {
        let names = |names: &[&str]| Some(names.iter().map(|s| s.to_string()).collect());
        let list = || vec![
            CoreConnItem { id: "one".into(), chains: names(&["old", "PROXY"]), ..Default::default() },
            CoreConnItem { id: "two".into(), chains: names(&["new", "GLOBAL"]), ..Default::default() },
            CoreConnItem { id: "three".into(), chains: names(&["DIRECT", "old"]), ..Default::default() },
            CoreConnItem { id: "four".into(), chains: None, ..Default::default() },
            CoreConnItem { id: "five".into(), chains: Some(vec![]), ..Default::default() },
        ];
        assert_eq!(stale_ids(list(), Some("old")), vec!["one"]);
        assert_eq!(stale_ids(list(), None), vec!["one", "two"]);
    }

    #[test]
    fn session_log_trims_without_sparse_growth_and_hides_sensitive_details() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.log");
        let guard = create_session_log(&path).unwrap();
        let mut writer = OpenOptions::new().append(true).open(&path).unwrap();
        guard.set_len(LOG_WATERMARK).unwrap();
        trim_log(&guard).unwrap();
        writer.write_all(b"level=error msg=GET https://example.invalid/private/fixture-key\n").unwrap();
        assert!(guard.metadata().unwrap().len() < 100);
        let summary = format_mihomo_log_summary(&path);
        assert!(summary.contains("敏感信息"));
        assert!(!summary.contains("fixture-key"));
        assert!(!summarize_mihomo_log_text("level=error msg=password: sample").contains("sample"));
    }

    async fn mock_engine() -> (ProxyEngine, tempfile::TempDir, tokio::net::TcpListener) {
        let dir = tempfile::tempdir().unwrap();
        let engine = ProxyEngine::new(AppPaths::from_root(dir.path().into()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        engine.inner.lock().await.session = Some(ActiveSession {
            controller_addr: listener.local_addr().unwrap().to_string(),
            controller_secret: "test".into(), primary_group: "PROXY".into(),
            core_version: "test".into(), using_helper: false, helper_port: None,
        });
        (engine, dir, listener)
    }

    async fn answer(listener: &tokio::net::TcpListener, status: u16, body: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await.unwrap().unwrap();
        let mut io = BufReader::new(socket);
        let mut request = String::new();
        let mut len = 0;
        loop {
            let mut line = String::new();
            assert!(io.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" { break; }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap();
            }
            request.push_str(&line);
        }
        let mut data = vec![0; len];
        io.read_exact(&mut data).await.unwrap();
        request.push_str(std::str::from_utf8(&data).unwrap());
        let reply = format!("HTTP/1.1 {status} test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        io.get_mut().write_all(reply.as_bytes()).await.unwrap();
        request
    }

    #[tokio::test]
    async fn switching_snapshots_first_and_updates_primary_selector() {
        let (engine, _dir, listener) = mock_engine().await;
        engine.select_node(0, "a", "a").await.unwrap();
        let mock = async {
            assert!(answer(&listener, 200, r#"{"connections":[]}"#).await.starts_with("GET /connections "));
            let first = answer(&listener, 204, "").await;
            assert!(first.starts_with("PUT /proxies/PROXY ") && first.ends_with(r#"{"name":"b"}"#));
        };
        let (_, result) = tokio::join!(mock, engine.select_node(0, "a", "b"));
        result.unwrap();
        engine.reserve_tun_operation();
        assert!(engine.select_node(0, "a", "c").await.is_err());
    }

    #[tokio::test]
    async fn both_probe_paths_confirm_timeout_once_but_skip_other_errors() {
        let (engine, _dir, listener) = mock_engine().await;
        let session = engine.active_session().await.unwrap();
        for batch in [false, true] {
            for status in [504, 503] {
                let mock = async {
                    let _ = answer(&listener, status, "{}").await;
                    if status == 504 { let _ = answer(&listener, 200, r#"{"delay":17}"#).await; }
                };
                let probe = async {
                    if !batch { return engine.test_single_node_delay(0, "a").await; }
                    let node = NodeItem { name: "a".into(), protocol: "test".into(), region_code: "QA".into(),
                        delay_ms: None, delay_error: None };
                    let mut events = Vec::new();
                    engine.measure_delays_against(&session.controller_addr, "test", &[node], 0, |chunk| events.extend(chunk)).await;
                    assert_eq!(events.len(), 1);
                    events[0].1
                };
                let (_, got) = tokio::join!(mock, probe);
                assert_eq!(got, if status == 504 { Ok(17) } else { Err(DelayError::Failed) });
            }
        }
    }

    #[tokio::test]
    async fn large_batch_bounds_waiting_tasks_and_measures_each_node() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        async fn respond(socket: TcpStream) {
            let mut io = BufReader::new(socket);
            let mut line = String::new();
            io.read_line(&mut line).await.unwrap();
            let index: usize = line.strip_prefix("GET /proxies/n").unwrap()
                .split('/').next().unwrap().parse().unwrap();
            // Drain the complete request before closing the connection.
            loop {
                line.clear();
                let size = io.read_line(&mut line).await.unwrap();
                if size == 0 || line == "\r\n" { break }
            }
            let body = format!(r#"{{"delay":{}}}"#, index + 1);
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            io.get_mut().write_all(reply.as_bytes()).await.unwrap();
        }
        const N: usize = 2500;
        let root = tempfile::tempdir().unwrap();
        let engine = ProxyEngine::new(AppPaths::from_root(root.path().into()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let metrics = tokio::runtime::Handle::current().metrics();
        let before = metrics.num_alive_tasks();
        let nodes: Vec<_> = (0..N).map(|i| NodeItem {
            name: format!("n{i}"), protocol: "test".into(), region_code: "QA".into(),
            delay_ms: None, delay_error: None,
        }).collect();
        let run = tokio::spawn(async move {
            let mut out = Vec::new();
            engine.measure_delays_against(&addr, "test", &nodes, N - 1, |chunk| out.extend(chunk)).await;
            out
        });
        let mut held = Vec::new();
        for _ in 0..16 {
            held.push(tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap().0);
        }
        assert!(tokio::time::timeout(Duration::from_millis(80), listener.accept()).await.is_err());
        let waiting = metrics.num_alive_tasks().saturating_sub(before);
        eprintln!("2500 nodes / 16 held requests: {waiting} additional live runtime tasks");
        assert!(waiting < 128, "unexpected tasks queued for unstarted probes");
        for socket in held { respond(socket).await; }
        for _ in 16..N {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
            respond(socket).await;
        }
        let mut results = run.await.unwrap();
        assert_eq!(results.len(), N);
        results.sort_unstable_by_key(|&(index, _)| index);
        for (i, (name, value)) in results.into_iter().enumerate() {
            assert_eq!(name, i);
            assert_eq!(value, Ok(i as u32 + 1));
        }
    }

    #[tokio::test]
    async fn delay_probe_preserves_controller_and_client_timeouts() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        for (status, body, expected) in [
            ("200 OK", r#"{"delay":42}"#, Ok(42)),
            ("200 OK", r#"{"delay":0}"#, Err(DelayError::Failed)),
            ("503 Service Unavailable", "{}", Err(DelayError::Failed)),
            ("504 Gateway Timeout", "{}", Err(DelayError::TimedOut)),
        ] {
            let reply = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                assert!(socket.read(&mut [0; 2048]).await.unwrap() > 0);
                let response = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                socket.write_all(response.as_bytes()).await.unwrap();
            };
            let (_, actual) = tokio::join!(reply, probe_delay(&client, &addr, "test", "node", 3000, 3800));
            assert_eq!(actual, expected);
        }
        // The listener remains open without replying, so the HTTP client's own deadline expires.
        assert_eq!(probe_delay(&client, &addr, "test", "node", 3000, 100).await, Err(DelayError::TimedOut));
    }

    #[tokio::test]
    async fn superseded_tunnel_requests_leave_the_newer_session_alone() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().to_owned()).unwrap();
        let engine = ProxyEngine::new(paths);
        let obsolete = engine.reserve_tun_operation();
        let current = engine.reserve_tun_operation();
        engine.inner.lock().await.session = Some(ActiveSession {
            controller_addr: "127.0.0.1:9".into(),
            controller_secret: "test".into(),
            primary_group: "test".into(),
            core_version: "test".into(),
            using_helper: false,
            helper_port: None,
        });

        engine.stop_reserved_tun(obsolete).await;
        assert!(engine.active_session().await.is_some());
        let result = engine.start_reserved_tun(obsolete, "", &AppSettings::default(), false).await;
        assert!(result.is_err());
        assert!(engine.operation_is_current(current));
        assert!(engine.active_session().await.is_some());
    }

    #[test]
    fn incomplete_subscription_headers_never_imply_zero_usage_or_expiry() {
        let mut h = HeaderMap::new();
        assert_eq!(subscription_info(&h), SubscriptionInfo::default());
        h.insert("profile-update-interval", HeaderValue::from_static("0"));
        h.insert("subscription-userinfo", HeaderValue::from_static(
            "upload=-1; download=invalid; total=0; expire=0; token=1234"));
        assert_eq!(subscription_info(&h), SubscriptionInfo {
            interval_hours: Some(0), ..Default::default()
        });
        h.insert("profile-update-interval", HeaderValue::from_static("9999999"));
        h.insert("subscription-userinfo", HeaderValue::from_static(
            "download=42; expire=1700000000000; upload=18446744073709551616"));
        assert_eq!(subscription_info(&h), SubscriptionInfo {
            download: Some(42), ..Default::default()
        });
    }

    #[test]
    fn extracts_profile_title_base64_and_content_disposition() {
        use base64::Engine as _;
        let encoded = format!(
            "base64:{}",
            base64::engine::general_purpose::STANDARD.encode("极速订阅")
        );
        let mut h = HeaderMap::new();
        h.insert("profile-title", HeaderValue::from_str(&encoded).unwrap());
        assert_eq!(extract_subscription_title(&h).as_deref(), Some("极速订阅"));

        let mut h2 = HeaderMap::new();
        h2.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename*=UTF-8''Orbsi%20Pro.yaml"),
        );
        assert_eq!(extract_subscription_title(&h2).as_deref(), Some("Orbsi Pro"));
    }

    #[test]
    #[cfg(windows)]
    fn path_starts_with_ci_handles_windows_casing_and_boundary() {
        assert!(path_starts_with_ci(
            Path::new(r"C:\Users\Demo\AppData\Local\Orbsi\runtime"),
            Path::new(r"c:\users\demo\appdata\local\orbsi")
        ));
        assert!(!path_starts_with_ci(
            Path::new(r"C:\Users\Demo\AppData\Local\OrbsiBackup\runtime"),
            Path::new(r"C:\Users\Demo\AppData\Local\Orbsi")
        ));
        assert!(!path_starts_with_ci(
            Path::new(r"D:\Portable\Orbsi\data\runtime"),
            Path::new(r"C:\Users\Demo\AppData\Local\Orbsi")
        ));
    }

    #[test]
    fn summarizes_mihomo_log_stripping_timestamps_and_prioritizing_warnings() {
        let sample = concat!(
            "time=\"2026-12-05T11:25:46.092829300+08:00\" level=info msg=\"Start initial configuration in progress\"\n",
            "time=\"2026-12-05T11:25:46.101463600+08:00\" level=info msg=\"Geodata Loader mode: memconservative\"\n",
            "time=\"2026-12-05T11:25:46.103986600+08:00\" level=warning msg=\"MMDB invalid, remove and download\"\n"
        );
        let summary = summarize_mihomo_log_text(sample);
        assert_eq!(summary, "[warning] MMDB invalid, remove and download");
    }

    #[test]
    fn detects_wfp_unicast_if_conflict_in_singbox_log_text() {
        let conflict = "+0800 2026-12-14 16:10:57 ERROR [1810440102 41ms] connection: open connection to 2.21.64.145:80 using outbound/direct[direct]: dial tcp 2.21.64.145:80: connectex: The requested address is not valid in its context.";
        assert!(log_text_has_unicast_if_conflict(conflict));
        assert!(log_text_has_unicast_if_conflict("dial tcp failed: WSAEADDRNOTAVAIL"));
        assert!(!log_text_has_unicast_if_conflict("INFO[0000] sing-box started (0.10s)"));
        assert!(!log_text_has_unicast_if_conflict("dial tcp 1.2.3.4:443: i/o timeout"));
    }
}
