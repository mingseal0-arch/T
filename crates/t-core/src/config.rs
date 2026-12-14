use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl ProxyMode {
    pub fn as_clash_mode(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Rule => "规则",
            Self::Global => "全局",
            Self::Direct => "直连",
        }
    }

    pub fn hint_zh(self) -> &'static str {
        match self {
            Self::Rule => "国内直连 · 海外走节点",
            Self::Global => "全部流量走节点",
            Self::Direct => "全部流量直连",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum MiniStyle {
    /// Tokline-inspired ultra-slim 31px single-line speed strip.
    #[default]
    Compact,
    /// Tokline-inspired narrow 42px stacked speed card with live background wave.
    Meter,
}

impl MiniStyle {
    pub fn toggled(self) -> Self {
        match self {
            Self::Compact => Self::Meter,
            Self::Meter => Self::Compact,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TunStackMode {
    #[default]
    GVisor,
    Mixed,
    System,
}

impl TunStackMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GVisor => "gvisor",
            Self::Mixed => "mixed",
            Self::System => "system",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::GVisor => "gVisor (高兼容)",
            Self::Mixed => "Mixed (混合)",
            Self::System => "System (系统栈)",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::GVisor => Self::Mixed,
            Self::Mixed => Self::System,
            Self::System => Self::GVisor,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsStrategy {
    RedirHost,
    #[default]
    FakeIp,
}

impl DnsStrategy {
    pub fn label(self) -> &'static str {
        match self {
            Self::RedirHost => "RedirHost (兼容)",
            Self::FakeIp => "Fake-IP (极速)",
        }
    }

    pub fn toggled(self) -> Self {
        match self {
            Self::RedirHost => Self::FakeIp,
            Self::FakeIp => Self::RedirHost,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub mode: ProxyMode,
    /// Whether Orbsi applies its built-in global routing rules (`global-rules.yaml`) instead of
    /// relying on each subscription's bundled rules. Enabled by default so users only need to
    /// import proxy nodes; advanced users can edit `global-rules.yaml` externally.
    #[serde(default = "default_true")]
    pub use_global_rules: bool,
    /// Override DNS is strictly OFF by default.
    #[serde(default)]
    pub override_dns: bool,
    /// Legacy custom DNS / overseas DNS servers (kept for backwards compatibility).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overseas_dns: Vec<String>,
    /// Direct DNS servers (`direct-nameserver` / CN & direct-rule policy).
    /// When empty, defaults to physical-NIC local UDP DNS (fallback `223.5.5.5`).
    #[serde(default)]
    pub direct_dns: Vec<String>,
    /// Proxy DNS servers (`nameserver` for overseas/proxied domains).
    #[serde(default)]
    pub proxy_dns: Vec<String>,
    /// Dedicated DNS servers used ONLY for proxy node server hostnames (`route.default_domain_resolver`)
    /// and subscription URL resolution, completely isolated from `direct_dns` / `proxy_dns`.
    #[serde(default)]
    pub bootstrap_dns: Vec<String>,
    /// User-configured direct-connect domains, IPs, or CIDRs prepended to runtime `rules`.
    #[serde(default)]
    pub direct_rules: Vec<String>,
    /// User-configured proxy-forced domains, IPs, or CIDRs prepended to runtime `rules`.
    #[serde(default)]
    pub proxy_rules: Vec<String>,
    /// Optional fallback auto-refresh interval in hours for URL subscriptions.
    #[serde(default)]
    pub auto_refresh_hours: Option<u64>,
    /// Block STUN/TURN UDP traffic to prevent WebRTC IP leaks.
    #[serde(default)]
    pub anti_webrtc: bool,
    /// Block external DoT(853) and force public DoH resolvers through proxy to prevent DNS leaks.
    #[serde(default)]
    pub anti_dns_leak: bool,
    /// Enable strict TUN routing, block global IPv6 when IPv6 is off, and block QUIC(UDP 443) fallback.
    #[serde(default)]
    pub anti_ip_leak: bool,
    /// IPv6 is strictly OFF by default.
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub theme: ThemeMode,
    /// Preferred floating mini speed strip layout (`compact` 31px or `meter` 42px).
    #[serde(default)]
    pub mini_style: MiniStyle,
    /// Optional manual UI scale percentage (e.g. Some(100), Some(115), Some(130));
    /// None means Auto (follows Windows DPI × Windows TextScaleFactor, clamped to monitor work area).
    #[serde(default)]
    pub ui_scale_percent: Option<u16>,
    /// Whether the user has explicitly accepted the non-commercial disclaimer on first launch.
    #[serde(default)]
    pub disclaimer_accepted: bool,
    /// Whether the 2-step onboarding tutorial has been completed or skipped.
    #[serde(default)]
    pub onboarding_done: bool,
    /// Whether Orbsi launches silently to the system tray on Windows sign-in (`--autostart`).
    #[serde(default)]
    pub launch_on_startup: bool,
    /// Whether TUN was actively connected before T exited / Windows shut down;
    /// automatically restored on `--autostart` once the helper service and NIC are ready.
    #[serde(default)]
    pub last_connected: bool,
    /// User-configured process names (e.g. `chrome.exe`) forced to `DIRECT`.
    #[serde(default)]
    pub process_direct_rules: Vec<String>,
    /// User-configured process names (e.g. `telegram.exe`) forced to `PROXY`.
    #[serde(default)]
    pub process_proxy_rules: Vec<String>,
    /// Block non-LAN outbound traffic via Windows Firewall if TUN drops unexpectedly.
    #[serde(default)]
    pub kill_switch: bool,
    /// Render node rows in compact single-line density.
    #[serde(default)]
    pub compact_nodes: bool,
    #[serde(default)]
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub selected_node: Option<String>,
    /// Optional custom display names for nodes (`original_node_name -> custom_display_name`).
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub node_aliases: std::collections::HashMap<String, String>,
    /// TUN network stack (`gvisor` default for AV/AdGuard compatibility, `mixed`, or `system`).
    #[serde(default)]
    pub tun_stack: TunStackMode,
    /// DNS resolution mode (`redir_host` default, or `fake_ip` for zero-RTT proxy DNS).
    #[serde(default)]
    pub dns_strategy: DnsStrategy,
    /// Concurrent TCP dialing (off by default to avoid triggering AV port-scan heuristics).
    #[serde(default)]
    pub tcp_concurrent: bool,
    /// Optional local mixed (HTTP/SOCKS5) inbound on `127.0.0.1:7897` for WSL2/Docker/CLI tools.
    #[serde(default)]
    pub enable_local_proxy: bool,
    /// Enable sing-mux (`h2mux`) multiplexing on compatible outbounds.
    #[serde(default)]
    pub enable_mux: bool,
    /// Enable TLS fragmentation (`tls.fragment`) for anti-DPI resilience.
    #[serde(default)]
    pub enable_tls_fragment: bool,
}

impl AppSettings {
    pub fn display_node_name<'a>(&'a self, raw: &'a str) -> &'a str {
        self.node_aliases
            .get(raw)
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(raw)
    }
}

fn default_true() -> bool {
    true
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            mode: ProxyMode::Rule,
            use_global_rules: true,
            override_dns: false,
            custom_dns: Vec::new(),
            overseas_dns: Vec::new(),
            direct_dns: Vec::new(),
            proxy_dns: Vec::new(),
            bootstrap_dns: Vec::new(),
            direct_rules: Vec::new(),
            proxy_rules: Vec::new(),
            auto_refresh_hours: None,
            anti_webrtc: false,
            anti_dns_leak: false,
            anti_ip_leak: false,
            ipv6: false,
            theme: ThemeMode::Light,
            mini_style: MiniStyle::Compact,
            ui_scale_percent: None,
            disclaimer_accepted: false,
            onboarding_done: false,
            launch_on_startup: false,
            last_connected: false,
            process_direct_rules: Vec::new(),
            process_proxy_rules: Vec::new(),
            kill_switch: false,
            compact_nodes: false,
            active_profile_id: None,
            selected_node: None,
            node_aliases: std::collections::HashMap::new(),
            tun_stack: TunStackMode::GVisor,
            dns_strategy: DnsStrategy::FakeIp,
            tcp_concurrent: false,
            enable_local_proxy: false,
            enable_mux: false,
            enable_tls_fragment: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProfileSource {
    Url { url: String },
    LocalFile { original_path: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub custom_name: bool,
    pub source: ProfileSource,
    pub node_count: usize,
    pub primary_group: String,
    pub updated_at_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription: Option<SubscriptionInfo>,
}

/// Optional server metadata. Only numeric values are persisted, never raw response headers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionInfo {
    pub interval_hours: Option<u64>,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
}

impl ProfileMeta {
    pub fn subscription_due(&self) -> Option<u64> {
        if !matches!(self.source, ProfileSource::Url { .. }) {
            return None;
        }
        let hours = self.subscription.as_ref().and_then(|s| s.interval_hours)
            .filter(|&hours| hours <= 365 * 24).unwrap_or(24);
        (hours > 0).then(|| self.updated_at_secs.saturating_add(hours * 3600))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DelayError {
    TimedOut,
    Failed,
}

impl DelayError {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::TimedOut => "超时",
            Self::Failed => "失败",
        }
    }
}

pub type DelayResult = Result<u32, DelayError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeItem {
    pub name: String,
    pub protocol: String,
    pub region_code: String,
    pub delay_ms: Option<u32>,
    #[serde(default)]
    pub delay_error: Option<DelayError>,
}

impl NodeItem {
    pub fn set_delay(&mut self, result: DelayResult) {
        self.delay_ms = result.ok();
        self.delay_error = result.err();
    }
}

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub root: PathBuf,
    pub is_portable: bool,
    pub profiles_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub core_dir: PathBuf,
    pub updates_dir: PathBuf,
    pub settings_file: PathBuf,
    pub global_rules_file: PathBuf,
    pub profiles_index_file: PathBuf,
    pub update_state_file: PathBuf,
}

/// Portable mode follows Win顺's exact convention: when a `data` directory exists next to
/// `orbsi.exe`, all settings, profiles, runtime configs and update downloads stay inside
/// `<exe_dir>\data` instead of `%LOCALAPPDATA%\Orbsi`.
pub fn detect_portable_data_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join("data");
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        Some(candidate)
    } else {
        None
    }
}

/// Written on the worker. Publishing is a same-directory rename, so deleted or
/// superseded refreshes can be discarded without touching the saved profile.
#[derive(Debug)]
pub struct StagedProfileYaml {
    pending: tempfile::TempPath,
    destination: PathBuf,
}
impl StagedProfileYaml {
    pub fn publish(&self) -> Result<(), String> {
        fs::rename(&self.pending, &self.destination).map_err(|e| format!("保存配置失败: {e}"))
    }
}

impl AppPaths {
    pub fn stage_profile_yaml(&self, id: &str, yaml: &str) -> Result<StagedProfileYaml, String> {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new_in(&self.profiles_dir).map_err(|e| format!("创建配置临时文件失败: {e}"))?;
        file.write_all(yaml.as_bytes()).map_err(|e| format!("写入配置失败: {e}"))?;
        let _ = file.as_file().sync_all();
        Ok(StagedProfileYaml { pending: file.into_temp_path(), destination: self.profile_yaml_path(id) })
    }

    pub fn default_app() -> Result<Self, String> {
        if let Some(custom) = std::env::var_os("T_DATA_DIR")
            .filter(|s| !s.is_empty())
        {
            return Self::from_root_with_mode(PathBuf::from(custom), false);
        }
        #[cfg(windows)]
        if let Some(portable_dir) = detect_portable_data_dir() {
            return Self::from_root_with_mode(portable_dir, true);
        }
        #[cfg(target_os = "android")]
        let base = crate::android::data_dir()?;
        #[cfg(not(target_os = "android"))]
        let base = dirs::data_local_dir()
            .ok_or_else(|| "无法定位应用数据目录".to_string())?;
        Self::from_root_with_mode(base.join("T"), false)
    }

    pub fn from_root(root: PathBuf) -> Result<Self, String> {
        Self::from_root_with_mode(root, false)
    }

    pub fn from_root_with_mode(root: PathBuf, is_portable: bool) -> Result<Self, String> {
        let profiles_dir = root.join("profiles");
        let runtime_dir = root.join("runtime");
        let core_dir = root.join("core");
        let updates_dir = root.join("Updates");
        fs::create_dir_all(&profiles_dir).map_err(|e| format!("创建配置目录失败: {e}"))?;
        fs::create_dir_all(&runtime_dir).map_err(|e| format!("创建运行目录失败: {e}"))?;
        fs::create_dir_all(&core_dir).map_err(|e| format!("创建内核目录失败: {e}"))?;
        fs::create_dir_all(&updates_dir).map_err(|e| format!("创建更新目录失败: {e}"))?;
        Ok(Self {
            settings_file: root.join("settings.json"),
            global_rules_file: root.join("global-rules.yaml"),
            profiles_index_file: profiles_dir.join("index.json"),
            update_state_file: root.join("update-state.json"),
            root,
            is_portable,
            profiles_dir,
            runtime_dir,
            core_dir,
            updates_dir,
        })
    }

    pub fn profile_yaml_path(&self, id: &str) -> PathBuf {
        self.profiles_dir.join(format!("{id}.yaml"))
    }

    pub fn runtime_config_path(&self) -> PathBuf {
        self.runtime_dir.join("config.json")
    }

    pub fn runtime_log_path(&self) -> PathBuf {
        self.runtime_dir.join("sing-box.log")
    }

    pub fn load_settings(&self) -> AppSettings {
        let Ok(raw) = fs::read_to_string(&self.settings_file) else {
            return AppSettings::default();
        };
        match serde_json::from_str::<AppSettings>(&raw) {
            Ok(mut s) => {
                // Migrate legacy invisible `overseas_dns` / `custom_dns` into `proxy_dns`
                // so users can view and manage them in the DNS modal.
                if s.proxy_dns.is_empty() {
                    if !s.overseas_dns.is_empty() {
                        s.proxy_dns = std::mem::take(&mut s.overseas_dns);
                    } else if !s.custom_dns.is_empty() {
                        s.proxy_dns = std::mem::take(&mut s.custom_dns);
                    }
                }
                s.overseas_dns.clear();
                s.custom_dns.clear();
                s
            }
            Err(_) => {
                backup_corrupt_file(&self.settings_file);
                AppSettings::default()
            }
        }
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), String> {
        let json = serde_json::to_string_pretty(settings)
            .map_err(|e| format!("序列化设置失败: {e}"))?;
        atomic_write(&self.settings_file, json.as_bytes())
    }

    /// Materializes `global-rules.yaml` with Orbsi's built-in template if it does not exist yet,
    /// and seamlessly upgrades unmodified previous built-in templates while preserving any user edits.
    pub fn ensure_global_rules_file(&self) -> Result<PathBuf, String> {
        let should_write = if !self.global_rules_file.exists() {
            true
        } else if let Ok(existing) = fs::read_to_string(&self.global_rules_file) {
            crate::global_rules::is_previous_unmodified_default(&existing)
        } else {
            false
        };
        if should_write {
            atomic_write(
                &self.global_rules_file,
                crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.as_bytes(),
            )?;
        }
        Ok(self.global_rules_file.clone())
    }

    /// Ensures `global-rules.yaml` exists and reads its current contents (including any user edits).
    pub fn load_global_rules_yaml(&self) -> Result<String, String> {
        let path = self.ensure_global_rules_file()?;
        fs::read_to_string(&path).map_err(|e| format!("读取全局规则文件失败: {e}"))
    }

    /// Validate the chosen document before replacing the app-private template.
    #[cfg(target_os = "android")]
    pub fn import_global_rules(&self, yaml: &str) -> Result<(), String> {
        use std::io::Write;
        crate::global_rules::apply_global_rules_to_mapping(
            &mut serde_yaml_ng::Mapping::new(), yaml, "PROXY",
        )?;
        let mut file = tempfile::NamedTempFile::new_in(&self.root).map_err(|e| e.to_string())?;
        file.write_all(yaml.as_bytes()).map_err(|e| e.to_string())?;
        file.as_file().sync_all().map_err(|e| e.to_string())?;
        file.persist(&self.global_rules_file).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Restores Orbsi's built-in routing template.
    pub fn reset_global_rules_file(&self) -> Result<(), String> {
        atomic_write(
            &self.global_rules_file,
            crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.as_bytes(),
        )
    }

    pub fn load_profiles(&self) -> Vec<ProfileMeta> {
        let Ok(raw) = fs::read_to_string(&self.profiles_index_file) else {
            return Vec::new();
        };
        let mut list: Vec<ProfileMeta> = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => {
                backup_corrupt_file(&self.profiles_index_file);
                return Vec::new();
            }
        };
        for p in &mut list {
            if let ProfileSource::Url { url } = &mut p.source {
                if let Ok(plain) = crate::dpapi::try_unprotect_str(url) {
                    *url = plain;
                }
            }
        }
        list
    }

    pub fn save_profiles_index(&self, profiles: &[ProfileMeta]) -> Result<(), String> {
        let mut protected: Vec<ProfileMeta> = profiles.to_vec();
        // Skip machine/user-bound DPAPI encryption in portable mode so the `data/` folder remains
        // usable across PCs and Windows user accounts.
        if !self.is_portable {
            for p in &mut protected {
                if let ProfileSource::Url { url } = &mut p.source {
                    *url = crate::dpapi::protect_str(url);
                }
            }
        }
        let json = serde_json::to_string_pretty(&protected)
            .map_err(|e| format!("序列化订阅列表失败: {e}"))?;
        atomic_write(&self.profiles_index_file, json.as_bytes())
    }

    pub fn save_profile_yaml(&self, id: &str, raw_yaml: &str) -> Result<(), String> {
        atomic_write(&self.profile_yaml_path(id), raw_yaml.as_bytes())
    }

    pub fn load_profile_yaml(&self, id: &str) -> Result<String, String> {
        fs::read_to_string(self.profile_yaml_path(id))
            .map_err(|e| format!("读取配置文件失败: {e}"))
    }

    pub fn remove_profile(&self, id: &str) -> Result<Vec<ProfileMeta>, String> {
        let mut profiles = self.load_profiles();
        profiles.retain(|p| p.id != id);
        self.save_profiles_index(&profiles)?;
        let _ = fs::remove_file(self.profile_yaml_path(id));
        Ok(profiles)
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn new_profile_id() -> String {
    // The clock can return the same timestamp to concurrent imports.
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("p-{nanos:x}-{:x}", SEQUENCE.fetch_add(1, Ordering::Relaxed))
}

fn backup_corrupt_file(path: &Path) {
    let ts = now_epoch_secs();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let bak = path.with_file_name(format!("{name}.corrupt.{ts}.bak"));
    let _ = fs::rename(path, bak);
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
    let mut tmp =
        tempfile::NamedTempFile::new_in(parent).map_err(|e| format!("创建临时文件失败: {e}"))?;
    tmp.write_all(bytes)
        .map_err(|e| format!("写入临时文件失败: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("刷新临时文件失败: {e}"))?;
    tmp.persist(path)
        .map_err(|e| format!("替换目标文件失败: {}", e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_last_connected_defaults_false_and_persists_cleanly() {
        // Legacy v0.1.1 settings.json without `last_connected` must deserialize cleanly as false
        let legacy: AppSettings = serde_json::from_str(r#"{"launch_on_startup":true}"#).unwrap();
        assert!(legacy.launch_on_startup);
        assert!(!legacy.last_connected);

        let dir = std::env::temp_dir().join(format!("orbsi-cfg-test-{}", std::process::id()));
        let paths = AppPaths::from_root(dir.clone()).unwrap();
        let mut s = AppSettings::default();
        s.launch_on_startup = true;
        s.last_connected = true;
        paths.save_settings(&s).unwrap();
        let loaded = paths.load_settings();
        assert!(loaded.launch_on_startup);
        assert!(loaded.last_connected);
        let _ = fs::remove_dir_all(&dir);
    }
}
