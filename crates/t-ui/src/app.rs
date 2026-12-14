use crate::profile_work::{self, ImportInput, LoadedProfile, PreparedImport, Refresh, RefreshKind};
use t_core::config::{
    AppPaths, AppSettings, DelayError, DelayResult, NodeItem, ProfileMeta, ProfileSource, ProxyMode, ThemeMode,
    now_epoch_secs,
};
use t_core::core_binary::{
    CoreUpdateInfo, check_latest_singbox, current_core_version, download_and_install_singbox,
    locate_and_verify_core, locate_helper_exe_in,
};
use t_core::engine::{FetchedSubscription, ProxyEngine, TrafficSample};
use t_core::parser::{
    is_info_placeholder_node, looks_like_proxy_uri_list,
};
use t_core::win_net::{
    HelperServiceState, detect_system_proxy_warning, query_helper_state,
};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
use crate::file_dialog::pick_local_yaml_file;
use crate::format::infer_name_from_url;
#[cfg(windows)]
use crate::window_win;
use nsh_core::prelude::{background, spawn};
use std::time::Instant;
use tokio::sync::mpsc::UnboundedSender;
pub const MAIN_WINDOW_TITLE: &str = "T";
pub const MINI_WINDOW_TITLE: &str = "T · 网速";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SITE_URL: &str = "https://github.com/mingseal0-arch/T";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsModal {
    Rules,
    Dns,
    Process,
    ConnHistory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionHistoryItem {
    pub id: String,
    pub target: String,
    pub process: String,
    pub network: String,
    pub port: String,
    pub rule: String,
    pub chain: String,
    pub download: u64,
    pub upload: u64,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnSort {
    Traffic,
    Upload,
    Download,
    Target,
    Process,
}

impl ConnSort {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Traffic => "总流量",
            Self::Upload => "上传",
            Self::Download => "下载",
            Self::Target => "目标",
            Self::Process => "进程",
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::Traffic => Self::Download,
            Self::Download => Self::Upload,
            Self::Upload => Self::Target,
            Self::Target => Self::Process,
            Self::Process => Self::Traffic,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsKind {
    Direct,
    Proxy,
    Bootstrap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivePane {
    Nodes,
    Connections,
    Import,
    Settings,
    About,
}

impl ActivePane {
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Nodes => "节点",
            Self::Connections => "连接",
            Self::Import => "订阅",
            Self::Settings => "设置",
            Self::About => "关于",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ConnState {
    Disconnected,
    Connecting,
    Connected { core_version: String },
    Error(String),
}

#[cfg(target_os = "android")]
type PickedYaml = Option<(String, Result<String, String>)>;

#[derive(Debug, Clone)]
pub enum Message {
    Navigate(ActivePane),
    CoreLabelReady(String),
    OpenPane(ActivePane),
    ViewMenuRequested,
    Back,
    ToggleMini,
    ToggleMiniStyle,
    ShowMain,
    ToggleVisible,
    CloseWindow,
    ForceQuit,
    GracefulExitDone,
    Refit,
    #[cfg(target_os = "macos")]
    MacDisplay(nsh_core::desktop::DisplayId),
    MiniSpeedPollTick,
    OpenTutorial,
    TutorialNext,
    TutorialPrev,
    TutorialSkip,
    ToggleConnect,
    #[cfg(target_os = "android")]
    ExistingVpn(Option<String>),
    BootProfile(String, bool, Result<LoadedProfile, String>),
    BootAutoReconnectReady(bool),
    ConnectDone {
        gen_id: u64,
        result: Result<String, String>,
        reengaged_ks: bool,
    },
    ActiveNodeProbeDone {
        gen_id: u64,
        probe_id: u64,
        node_name: String,
        delay: DelayResult,
    },
    DisconnectDone,
    SelectMode(ProxyMode),
    ModeApplied { generation: u64, mode: ProxyMode, result: Result<(), String> },
    CycleMode,
    SelectNode(String),
    StepNode(i32),
    ModeSyncErr(String),
    NodeApplied(u64, String, Result<(), String>),
    StartDelayTest,
    CancelDelayTest(u64),
    DelayProgress(u64, Vec<(usize, DelayResult)>),
    DelaysDone(u64, Result<(), String>),
    NodeSearchChanged(String),
    ClearNodeSearch,
    ToggleSortByDelay,
    DismissBanner,
    UrlInputChanged(String),
    SubmitUrlImport,
    UrlImportDone {
        url: String,
        result: Result<FetchedSubscription, String>,
    },
    PickLocalYaml,
    LocalFilePicked(Option<PathBuf>),
    #[cfg(target_os = "android")]
    PickedDocuments(Result<Vec<(String, String)>, String>),
    #[cfg(target_os = "android")]
    PickedGlobalRules(PickedYaml),
    ActivateProfile(String),
    ToggleProfileSwitcher,
    StartRenameProfile(String),
    RenameProfileInputChanged(String),
    CommitRenameProfile,
    CancelRenameProfile,
    StartRenameNode(String),
    RenameNodeInputChanged(String),
    CommitRenameNode,
    CancelRenameNode,
    OpenProfileFile(String),
    RefreshUrlProfile(String, String),
    UrlRefreshDone {
        profile_id: String,
        result: Result<FetchedSubscription, String>,
    },
    ProfilePrepared(u64, Result<PreparedImport, String>),
    RefreshDue(Refresh),
    RefreshPrepared(u64, Refresh, Result<PreparedImport, String>),
    RefreshApplied(u64, Refresh, PreparedImport, Result<(), String>),
    Activated(u64, String, Result<LoadedProfile, String>),
    DeleteProfile(String),
    ToggleGlobalRules,
    OpenGlobalRulesFile,
    ResetGlobalRulesFile,
    DirectRuleInputChanged(String),
    AddDirectRule,
    AddDirectRuleValue(String),
    RemoveDirectRule(String),
    AddProxyRuleValue(String),
    RemoveProxyRule(String),
    ConnSearchChanged(String),
    ClearConnSearch,
    ConnHistoryQueryChanged(String),
    ClearConnHistory,
    CycleConnSort,
    ProcessInputChanged(String),
    AddProcessRule { direct: bool, name: Option<String> },
    RemoveProcessRule { direct: bool, name: String },
    ToggleKillSwitch,
    ReleaseKillSwitch,
    KillSwitchReleased(Result<(), String>),
    ToggleCompactNodes,
    ToggleLocalProxy,
    ToggleMux,
    ToggleTlsFragment,
    CycleTunStack,
    ToggleDnsStrategy,
    ToggleTcpConcurrent,
    RunEnvCheck,
    EnvCheckDone(t_core::env_check::EnvironmentCheckReport),
    LiveProbeDone(t_core::env_check::LiveProbeReport),
    ProbeActiveHealth,
    ActiveHealthDone(Result<String, String>),
    EmergencyNetworkReset,
    EmergencyResetDone(Vec<String>),
    ExportDiagnostics,
    DiagnosticsExported(Result<PathBuf, String>),
    DnsLogsLoaded(Vec<String>),
    WfpConflictChecked(u64, bool),
    HelperStateRefreshed(HelperServiceState, Option<String>),
    NetworkFingerprintChecked(u64),
    NetworkDnsChanged(Vec<String>),
    OpenSettingsModal(SettingsModal),
    CloseSettingsModal,
    RefreshLocalProcesses,
    LocalProcessesLoaded(Vec<String>),
    LocalProcessQueryChanged(String),
    RefreshConnections,
    ConnectionsLoaded(u64, Result<Vec<t_core::engine::ActiveConnection>, String>),
    CloseConnection(String),
    CloseAllConnections,
    SetAutoRefreshHours(Option<u64>),
    RefreshAllUrlProfiles,
    ImportFromClipboard,
    ToggleOverrideDns,
    DirectDnsInputChanged(String),
    ProxyDnsInputChanged(String),
    BootstrapDnsInputChanged(String),
    AddDnsEntry(DnsKind),
    PromoteDnsEntry(DnsKind, String),
    RemoveDnsEntry(DnsKind, String),
    ToggleAntiWebrtc,
    ToggleAntiDnsLeak,
    ToggleAntiIpLeak,
    ClearSystemProxy,
    RuleTestInputChanged(String),
    RunRuleTest,
    ToggleIpv6,
    AcceptDisclaimer,
    DeclineDisclaimer,
    OpenDisclaimerPreview,
    CloseDisclaimerPreview,
    ToggleLaunchOnStartup,
    OpenExternalUrl(&'static str),
    ToggleThemeQuick,
    CycleUiScale,
    SetScale(Option<u16>),
    SetTheme(ThemeMode),
    InstallHelper,
    UninstallHelper,
    HelperOpDone(Result<String, String>),
    CheckCoreUpdate,
    CoreUpdateChecked(Result<CoreUpdateInfo, String>),
    InstallCoreUpdate,
    CoreUpdateInstalled(Result<String, String>),
    TrafficPollTick,
    TrafficSampleReady(u64, Option<TrafficSample>, bool),
    Noop,
}

#[derive(Default)]
struct BatchProbe {
    completed: usize,
    generation: u64,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

impl BatchProbe {
    fn start(&mut self) -> Option<(u64, tokio::sync::oneshot::Receiver<()>)> {
        if self.cancel.is_some() {
            return None;
        }
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        self.generation = self.generation.wrapping_add(1);
        self.completed = 0;
        self.cancel = Some(cancel);
        Some((self.generation, cancelled))
    }

    fn invalidate(&mut self) {
        self.cancel.take();
    }

    fn accept(&mut self, generation: u64, count: usize) -> bool {
        if self.generation != generation || self.cancel.is_none() { return false; }
        self.completed += count;
        true
    }

    fn finish(&mut self, generation: u64) -> bool {
        self.generation == generation && self.cancel.take().is_some()
    }
}

// Only one selector write may be in flight. Intermediate clicks are replaceable,
// including a click back to the previously confirmed node.
#[derive(Default)]
struct NodeSwitch {
    writing: Option<String>,
    queued: Option<String>,
}

impl NodeSwitch {
    fn desired(&self) -> Option<&str> {
        self.queued.as_deref().or(self.writing.as_deref())
    }

    fn request(&mut self, name: &str, current: &str, connecting: bool) -> bool {
        if self.writing.is_some() || connecting {
            let target = self.writing.as_deref().unwrap_or(current);
            self.queued = (target != name).then(|| name.to_owned());
            return false;
        }
        if name == current { return false; }
        self.writing = Some(name.to_owned());
        true
    }
}

fn missed_health_check(misses: &mut u32, healthy: bool) -> bool {
    *misses = if healthy { 0 } else { misses.saturating_add(1) };
    *misses >= 3
}

pub struct TApp {
    tx: UnboundedSender<Message>,
    pub view_menu_request: u64,
    pub mini: bool,
    #[cfg(windows)]
    pub mini_origin: Option<(i32, i32)>,
    pub visible: bool,
    pub display_plan: crate::window_plan::DisplayPlan,
    quitting: bool,
    traffic_pending: bool,
    paths: AppPaths,
    engine: ProxyEngine,
    pub(super) settings: AppSettings,
    pub(super) profiles: Vec<ProfileMeta>,
    pub(super) nodes: Arc<Vec<NodeItem>>,
    active_raw_yaml: Option<Arc<String>>,
    providers_due: Option<u64>,
    refresh_in_flight: bool,
    subscription_retry: std::collections::HashMap<String, u64>,
    applying_providers: bool,
    pub(super) core_version_label: Option<String>,
    pub(super) helper_state: HelperServiceState,
    pub(super) system_proxy_warning: Option<String>,
    pub(super) pane: ActivePane,
    pane_history: Vec<ActivePane>,
    pub(super) conn: ConnState,
    connect_gen: u64,
    mode_request: Option<ProxyMode>,
    queued_mode: Option<ProxyMode>,
    node_switch: NodeSwitch,
    probe_id: u64,
    pub(super) loading_initial: bool,
    batch_probe: BatchProbe,
    profile_epoch: Arc<AtomicU64>,
    activation_queue: Arc<tokio::sync::Mutex<()>>,
    pending_profile: Option<String>,
    import_epoch: u64,
    pub(super) importing_busy: bool,
    pub(super) helper_busy: bool,
    pub(super) core_ver_display: String,
    pub(super) core_update_busy: bool,
    pub(super) core_update_info: Option<CoreUpdateInfo>,
    pub(super) banner_msg: Option<(bool, String)>,
    pending_env_summary: Option<(bool, String)>,
    net_fp_pending: bool,
    net_fp_tick: u32,
    pub(super) url_draft: String,
    pub(super) direct_rule_draft: String,
    pub(super) rule_test_draft: String,
    pub(super) rule_test_result: Option<String>,
    pub(super) direct_dns_draft: String,
    pub(super) proxy_dns_draft: String,
    pub(super) bootstrap_dns_draft: String,
    pub(super) system_dhcp_dns: Vec<String>,
    pub(super) node_query: String,
    pub(super) connections: Vec<t_core::engine::ActiveConnection>,
    pub(super) conn_query: String,
    pub(super) connection_history: Vec<ConnectionHistoryItem>,
    pub(super) conn_history_query: String,
    pub(super) conn_sort: ConnSort,
    pub(super) dns_logs: Vec<String>,
    pub(super) process_rule_draft: String,
    pub(super) kill_switch_engaged: bool,
    pub(super) profile_switcher_open: bool,
    pub(super) rename_profile_id: Option<String>,
    pub(super) rename_profile_draft: String,
    pub(super) rename_node_target: Option<String>,
    pub(super) rename_node_draft: String,
    pub(super) settings_modal: Option<SettingsModal>,
    pub(super) local_processes: Vec<String>,
    pub(super) local_process_query: String,
    connections_in_flight: bool,
    pub(super) sort_by_delay: bool,
    pub(super) speed_down_bps: u64,
    pub(super) speed_up_bps: u64,
    pub(super) total_down_bytes: u64,
    pub(super) total_up_bytes: u64,
    pub(super) speed_history: VecDeque<u64>,
    nic_last_sample: Option<(u64, u64, Instant)>,
    pub(super) mini_down_bps: u64,
    pub(super) mini_history: VecDeque<u64>,
    pub(super) mini_up_bps: u64,
    pub(super) disclaimer_preview_open: bool,
    pub(super) tutorial_step: Option<u8>,
    traffic_miss_count: u32,
    last_net_fingerprint: u64,
    refresh_queue: VecDeque<(String, String)>,
}

impl TApp {
    pub fn boot(tx: UnboundedSender<Message>) -> Result<Self, String> {
        let paths = AppPaths::default_app()?;
        let core_ver_display = current_core_version(&paths);
        #[cfg(target_os = "android")]
        let engine = ProxyEngine::for_android_service(paths.clone());
        #[cfg(not(target_os = "android"))]
        let engine = ProxyEngine::new(paths.clone());
        let mut settings = paths.load_settings();
        settings.disclaimer_accepted = true;
        settings.onboarding_done = true;
        #[cfg(windows)]
        {
            settings.launch_on_startup = window_win::is_autostart_enabled();
        }
        let silent_autostart = std::env::args().any(|a| a.eq_ignore_ascii_case("--autostart"))
            && settings.disclaimer_accepted;
        let profiles = paths.load_profiles();
        let initial = settings.active_profile_id.clone()
            .filter(|id| profiles.iter().any(|p| &p.id == id))
            .or_else(|| profiles.first().map(|p| p.id.clone()));
        settings.active_profile_id = initial.clone();
        if initial.is_none() { settings.selected_node = None; }
        let _ = paths.save_settings(&settings);

        let helper_state = query_helper_state();
        let system_proxy_warning = detect_system_proxy_warning();

        let display_plan = display_plan(settings.ui_scale_percent);
        let tutorial_step = None;
        let startup_banner: Option<(bool, String)> = None;
        let _ = paths.ensure_global_rules_file();
        let app = Self {
            tx,
            view_menu_request: 0,
            mini: false,
            #[cfg(windows)]
            mini_origin: None,
            visible: !silent_autostart,
            display_plan,
            quitting: false,
            traffic_pending: false,
            conn: ConnState::Disconnected,
            connect_gen: 0,
            mode_request: None,
            queued_mode: None,
            node_switch: NodeSwitch::default(),
            probe_id: 0,
            loading_initial: initial.is_some(),
            batch_probe: BatchProbe::default(),
            profile_epoch: Default::default(),
            activation_queue: Default::default(),
            pending_profile: None,
            import_epoch: 0,
            importing_busy: false,
            helper_busy: false,
            core_ver_display,
            core_update_busy: false,
            core_update_info: None,
            banner_msg: startup_banner,
            pending_env_summary: None,
            net_fp_pending: false,
            net_fp_tick: 0,
            url_draft: String::new(),
            direct_rule_draft: String::new(),
            rule_test_draft: String::new(),
            rule_test_result: None,
            direct_dns_draft: String::new(),
            proxy_dns_draft: String::new(),
            bootstrap_dns_draft: String::new(),
            system_dhcp_dns: t_core::win_net::detect_local_dhcp_dns(),
            node_query: String::new(),
            connections: Vec::new(),
            conn_query: String::new(),
            connection_history: Vec::new(),
            conn_history_query: String::new(),
            conn_sort: ConnSort::Traffic,
            dns_logs: Vec::new(),
            process_rule_draft: String::new(),
            kill_switch_engaged: false,
            profile_switcher_open: false,
            rename_profile_id: None,
            rename_profile_draft: String::new(),
            rename_node_target: None,
            rename_node_draft: String::new(),
            settings_modal: None,
            local_processes: Vec::new(),
            local_process_query: String::new(),
            connections_in_flight: false,
            sort_by_delay: false,
            speed_down_bps: 0,
            speed_up_bps: 0,
            total_down_bytes: 0,
            total_up_bytes: 0,
            speed_history: VecDeque::from(vec![0; 24]),
            nic_last_sample: None,
            mini_down_bps: 0,
            mini_history: VecDeque::from(vec![0; 24]),
            mini_up_bps: 0,
            disclaimer_preview_open: false,
            tutorial_step,
            traffic_miss_count: 0,
            last_net_fingerprint: 0,
            refresh_queue: VecDeque::new(),

            paths,
            engine: engine.clone(),
            settings,
            profiles,
            nodes: Arc::default(),
            active_raw_yaml: None,
            providers_due: None,
            refresh_in_flight: false,
            subscription_retry: Default::default(),
            applying_providers: false,
            core_version_label: None,
            helper_state,
            system_proxy_warning,
            pane: ActivePane::Nodes,
            pane_history: Vec::new(),
        };
        #[cfg(target_os = "android")]
        {
            let service = engine.clone();
            app.perform(async move {
                let session = service.active_session().await?;
                service.is_core_alive().await.then_some(session.core_version)
            }, Message::ExistingVpn);
        }
        let reconnect = silent_autostart && app.settings.last_connected && initial.is_some();
        if let Some(id) = initial {
            let paths = app.paths.clone();
            let saved = app.settings.selected_node.clone();
            let target = id.clone();
            app.perform(async move {
                tokio::task::spawn_blocking(move || LoadedProfile::restore(&paths, &target, saved))
                    .await.unwrap_or_else(|_| Err("配置加载任务未完成".into()))
            }, move |result| Message::BootProfile(id, reconnect, result));
        }
        if !reconnect {
            let ks_engine = engine.clone();
            app.perform(
                async move {
                    let _ = ks_engine.set_helper_killswitch(false).await;
                    engine.cleanup_orphan_helper_core().await;
                },
                |_| Message::Noop,
            );
        } else {
            let ks_engine = engine.clone();
            app.perform(
                async move {
                    let _ = ks_engine.set_helper_killswitch(false).await;
                },
                |_| Message::Noop,
            );
        }
        Ok(app)
    }
    fn perform<F, T>(&self, job: F, finish: impl FnOnce(T) -> Message + 'static)
    where
        F: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let tx = self.tx.clone();
        spawn(async move {
            match background(job).await {
                Ok(out) => {
                    let _ = tx.send(finish(out));
                }
                Err(e) => {
                    let _ = tx.send(Message::ModeSyncErr(format!("后台任务失败: {e}")));
                }
            }
        });
    }
    pub fn has_unskipped_update(&self) -> bool {
        false
    }

    pub(super) fn delay_progress(&self) -> Option<(u64, usize)> {
        self.testing_delays().then_some((self.batch_probe.generation, self.batch_probe.completed))
    }

    pub(super) fn testing_delays(&self) -> bool {
        self.batch_probe.cancel.is_some()
    }

    pub fn is_connected(&self) -> bool {
        matches!(self.conn, ConnState::Connected { .. })
    }

    pub fn is_connecting(&self) -> bool {
        matches!(self.conn, ConnState::Connecting)
    }

    pub fn active_node(&self) -> Option<&NodeItem> {
        let sel = self.settings.selected_node.as_deref();
        sel.and_then(|name| self.nodes.iter().find(|n| n.name == name))
            .or_else(|| {
                self.nodes
                    .iter()
                    .find(|n| !is_info_placeholder_node(&n.name))
            })
            .or_else(|| self.nodes.first())
    }

    pub fn can_go_back(&self) -> bool {
        !self.pane_history.is_empty()
    }
    pub fn active_profile(&self) -> Option<&ProfileMeta> {
        let id = self.settings.active_profile_id.as_deref()?;
        self.profiles.iter().find(|p| p.id == id)
    }

    #[cfg(target_os = "android")]
    fn pick_yaml(&self, finish: fn(PickedYaml) -> Message) {
        let tx = self.tx.clone();
        spawn(async move {
            use nsh_core::picker::{FilePickRequest, PickedStatus};
            let files = nsh_core::element::pick_files(FilePickRequest::default()).await;
            let picked = if let Some(file) = files.into_iter().next() {
                let content = if file.status == PickedStatus::Read {
                    let data = file.data;
                    background(async move {
                        std::str::from_utf8(data.as_ref()).map(str::to_owned)
                            .map_err(|_| "文件需要使用 UTF-8 编码".to_owned())
                    }).await.unwrap_or_else(|_| Err("文件读取任务未完成".into()))
                } else {
                    Err("文件过大或读取失败".to_owned())
                };
                Some((file.name, content))
            } else { None };
            let _ = tx.send(finish(picked));
        });
    }

    fn save_settings_quiet(&self) {
        let _ = self.paths.save_settings(&self.settings);
    }

    fn switch_window(&mut self, mini: bool) {
        #[cfg(windows)]
        if self.mini != mini {
            let plan = self.display_plan;
            let from = if mini {
                MAIN_WINDOW_TITLE
            } else {
                MINI_WINDOW_TITLE
            };
            if let Some(hwnd) = window_win::named_hwnd(from)
                && let Some((x, y, _, _)) = window_win::get_window_rect(hwnd)
            {
                let monitor =
                    window_win::query_window_monitor_metrics(hwnd).unwrap_or(plan.monitor);
                let next = crate::window_plan::plan_for_monitor(
                    monitor,
                    window_win::read_windows_text_scale_percent(),
                    self.settings.ui_scale_percent,
                );
                let style = self.settings.mini_style;
                if mini {
                    let (x, y, _, _) = crate::window_plan::place_mini_on_shrink_button(
                        (x, y),
                        style,
                        next.effective_scale(),
                        monitor,
                    );
                    self.mini_origin = Some((x, y));
                } else if let Some(main) = window_win::t_hwnd() {
                    let (x, y) = crate::window_plan::place_main_on_expand_button(
                        (x, y),
                        style,
                        plan.effective_scale(),
                        next.effective_scale(),
                        monitor,
                    );
                    window_win::move_window_to(main, x, y);
                }
                self.display_plan = next;
            }
        }
        self.mini = mini;
        self.visible = true;
        self.nic_last_sample = None;
    }

    pub fn update(&mut self, msg: Message) {
        match msg {
            Message::ViewMenuRequested => {
                if !self.mini
                    && self.settings.disclaimer_accepted
                    && !self.disclaimer_preview_open
                    && self.tutorial_step.is_none()
                {
                    self.view_menu_request = self.view_menu_request.wrapping_add(1);
                }
            }
            Message::OpenPane(pane) => self.update(Message::Navigate(if self.pane == pane {
                ActivePane::Nodes
            } else {
                pane
            })),
            Message::Navigate(pane) => {
                self.banner_msg = None;
                if self.pane != pane {
                    if self.pane_history.last() != Some(&self.pane) {
                        self.pane_history.push(self.pane);
                    }
                    if self.pane_history.len() > 16 {
                        self.pane_history.remove(0);
                    }
                    self.pane = pane;
                }
                if pane == ActivePane::About && self.core_version_label.is_none() {
                    self.core_version_label = Some("正在校验内核…".into());
                    let paths = self.paths.clone();
                    self.perform(async move {
                        tokio::task::spawn_blocking(move || locate_and_verify_core(&paths))
                            .await.ok().and_then(Result::ok)
                            .map(|core| format!("sing-box {}", core.version))
                            .unwrap_or_else(|| "内核未就绪".into())
                    }, Message::CoreLabelReady);
                }
                if pane == ActivePane::Connections {
                    if self.is_connected() {
                        self.refresh_connections();
                        self.refresh_dns_logs_async();
                    } else {
                        self.connections.clear();
                        self.dns_logs.clear();
                    }
                }
                if pane == ActivePane::Settings {
                    self.refresh_helper_state_async();
                }
            }
            Message::CoreLabelReady(label) => {
                // A successful connection may have supplied the live version in the meantime.
                if !self.is_connected() {
                    self.core_version_label = Some(label);
                }
            }
            Message::Back => {
                if self.settings.disclaimer_accepted
                    && self.tutorial_step.is_none()
                    && !self.disclaimer_preview_open
                    && let Some(previous) = self.pane_history.pop()
                {
                    self.pane = previous;
                    self.banner_msg = None;
                }
            }
            Message::ToggleMini => self.switch_window(!self.mini),
            Message::ToggleMiniStyle => {
                self.settings.mini_style = self.settings.mini_style.toggled();
                self.save_settings_quiet();
            }
            Message::ShowMain => self.switch_window(false),
            Message::ToggleVisible if self.mini => self.update(Message::ShowMain),
            Message::ToggleVisible => {
                self.visible = !self.visible;
            }
            Message::CloseWindow if self.mini => self.update(Message::ShowMain),
            Message::CloseWindow
                if cfg!(target_os = "macos") || self.is_connected() || self.is_connecting() =>
            {
                self.visible = false;
            }
            Message::CloseWindow | Message::ForceQuit => {
                if self.quitting {
                    return;
                }
                let release_ks = self.kill_switch_engaged;
                self.kill_switch_engaged = false;
                self.quitting = true;
                self.batch_probe.invalidate();
                let engine = self.engine.clone();
                let operation = engine.reserve_tun_operation();
                self.perform(
                    async move {
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                            if release_ks {
                                let _ = engine.set_helper_killswitch(false).await;
                            }
                            engine.stop_reserved_tun(operation).await;
                        })
                        .await;
                    },
                    |_| Message::GracefulExitDone,
                );
            }
            Message::GracefulExitDone => {
                #[cfg(target_os = "android")]
                if let Err(error) = t_core::finish_activity() { self.banner_msg = Some((true, error)); }
                #[cfg(not(target_os = "android"))]
                nsh_core::element::desktop::quit();
            }
            Message::Refit => {
                #[cfg(target_os = "macos")]
                { self.display_plan = crate::window_plan::plan_for_monitor(self.display_plan.monitor, 100, self.settings.ui_scale_percent); }
                #[cfg(not(target_os = "macos"))]
                { self.display_plan = display_plan(self.settings.ui_scale_percent); }
            }
            #[cfg(target_os = "macos")]
            Message::MacDisplay(id) => {
                if let Some(display) = nsh_core::element::desktop::display(id) {
                    self.display_plan = crate::window_plan::plan_for_monitor(mac_monitor(&display), 100, self.settings.ui_scale_percent);
                }
            }
            Message::MiniSpeedPollTick => {
                if !self.mini || self.is_connected() {
                    return;
                }
                #[cfg(windows)]
                if let Some((rx, tx)) = window_win::read_system_nic_totals() {
                    let now = Instant::now();
                    if let Some((prev_rx, prev_tx, prev_at)) = self.nic_last_sample {
                        let dt = now.saturating_duration_since(prev_at).as_secs_f64();
                        if dt >= 0.2 {
                            self.mini_down_bps =
                                ((rx.saturating_sub(prev_rx)) as f64 / dt).round() as u64;
                            self.mini_up_bps =
                                ((tx.saturating_sub(prev_tx)) as f64 / dt).round() as u64;
                        }
                    }
                    self.mini_history.pop_front();
                    self.mini_history.push_back(self.mini_down_bps);
                    self.nic_last_sample = Some((rx, tx, now));
                }
            }
            Message::OpenTutorial => {
                self.pane = ActivePane::Nodes;
                self.disclaimer_preview_open = false;
                self.tutorial_step = Some(0);
                self.banner_msg = None;
            }
            Message::TutorialNext => match self.tutorial_step {
                Some(0) => {
                    self.pane = ActivePane::Nodes;
                    self.tutorial_step = Some(1);
                }
                _ => {
                    self.tutorial_step = None;
                    if !self.settings.onboarding_done {
                        self.settings.onboarding_done = true;
                        self.save_settings_quiet();
                    }
                }
            },
            Message::TutorialPrev => {
                if self.tutorial_step == Some(1) {
                    self.tutorial_step = Some(0);
                }
            }
            Message::TutorialSkip => {
                self.tutorial_step = None;
                if !self.settings.onboarding_done {
                    self.settings.onboarding_done = true;
                    self.save_settings_quiet();
                }
            }
            #[cfg(target_os = "android")]
            Message::ExistingVpn(version) => {
                if self.connect_gen == 0 && let Some(core_version) = version {
                    self.core_version_label = Some(format!("sing-box {core_version}"));
                    self.conn = ConnState::Connected { core_version };
                }
            }
            Message::ToggleConnect => {
                // Clicking Earth while connecting cancels cleanly instead of stranding the user!
                if self.is_connecting() || self.is_connected() {
                    if self.kill_switch_engaged {
                        self.kill_switch_engaged = false;
                        let engine = self.engine.clone();
                        self.perform(
                            async move {
                                let _ = engine.set_helper_killswitch(false).await;
                            },
                            |_| Message::Noop,
                        );
                    }
                    return self.start_disconnect();
                }
                if self.loading_initial { return; }
                let Some(raw_yaml) = self.active_raw_yaml.clone() else {
                    self.pane = ActivePane::Import;
                    self.banner_msg = Some((
                        true,
                        "请先导入订阅链接或本地 YAML 配置文件，再点击地球连接".to_string(),
                    ));
                    return;
                };
                self.start_connect(raw_yaml)
            }
            Message::BootProfile(id, reconnect, result) => {
                if !self.loading_initial || self.settings.active_profile_id.as_ref() != Some(&id) || self.quitting {
                    return;
                }
                self.loading_initial = false;
                match result {
                    Ok(profile) => {
                        // Restoring the view must not restart an existing Android VPN,
                        // navigate away from the user's current pane, or change their selection.
                        self.settings.selected_node = profile.selected;
                        self.nodes = profile.nodes;
                        self.active_raw_yaml = Some(profile.raw);
                        self.providers_due = profile.next_refresh;
                        self.save_settings_quiet();
                        if reconnect && self.profile_epoch.load(Ordering::Relaxed) == 0 {
                            let engine = self.engine.clone();
                            self.perform(async move { engine.wait_boot_reconnect_ready().await }, Message::BootAutoReconnectReady);
                        }
                    }
                    Err(err) => {
                        self.banner_msg = Some((true, err));
                        if reconnect {
                            let engine = self.engine.clone();
                            self.perform(async move { engine.cleanup_orphan_helper_core().await }, |_| Message::Noop);
                        }
                    }
                }
            }
            Message::BootAutoReconnectReady(ready) => {
                if !ready || self.quitting || self.connect_gen != 0 || self.profile_epoch.load(Ordering::Relaxed) != 0
                    || !self.settings.last_connected
                    || !matches!(self.conn, ConnState::Disconnected)
                {
                    return;
                }
                let Some(raw_yaml) = self.active_raw_yaml.clone() else {
                    return;
                };
                self.start_connect_internal(raw_yaml, false)
            }

            Message::ConnectDone {
                gen_id,
                result,
                reengaged_ks,
            } => {
                // Discard stale async connect results (e.g. user clicked cancel or switched profile mid-connect)
                if gen_id != self.connect_gen {
                    return;
                }
                match result {
                    Ok(ver) => {
                        self.core_version_label = Some(format!("sing-box {ver}"));
                        self.helper_state = query_helper_state();
                        self.conn = ConnState::Connected { core_version: ver };
                        if !self.settings.last_connected {
                            self.settings.last_connected = true;
                            self.save_settings_quiet();
                        }
                        self.banner_msg = None;
                        self.traffic_miss_count = 0;
                        if let Some(mode) = self.queued_mode.take() {
                            self.update(Message::SelectMode(mode));
                        }

                        if let Some(name) = self.node_switch.queued.take() {
                            self.update(Message::SelectNode(name));
                        } else {
                            self.probe_active_node();
                        }
                    }
                    Err(err) => {
                        self.helper_state = query_helper_state();
                        if reengaged_ks && self.settings.kill_switch {
                            self.kill_switch_engaged = true;
                        }
                        self.banner_msg = Some((true, err.clone()));
                        self.conn = ConnState::Error(err);
                        if let Some(name) = self.node_switch.queued.take() {
                            self.update(Message::SelectNode(name));
                        }
                        if let Some(mode) = self.queued_mode.take() {
                            self.update(Message::SelectMode(mode));
                        }
                    }
                }
            }
            Message::ActiveNodeProbeDone {
                gen_id, probe_id,
                node_name,
                delay,
            } => {
                if gen_id != self.connect_gen || probe_id != self.probe_id || !self.is_connected() {
                    return;
                }
                if let Some(node) = Arc::make_mut(&mut self.nodes).iter_mut().find(|n| n.name == node_name) {
                    node.set_delay(delay);
                }
                if matches!(delay, DelayResult::Err(_)) {
                    self.banner_msg = Some((
                        true,
                        format!("当前节点「{node_name}」连通性探测失败，请检查节点是否有效或切换其他节点"),
                    ));
                    let paths = self.paths.clone();
                    self.perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                t_core::engine::detect_unicast_if_conflict_in_log(&paths)
                                    || t_core::win_net::probe_unicast_if_wfp_conflict().is_some()
                            })
                            .await
                            .unwrap_or(false)
                        },
                        move |conflict| Message::WfpConflictChecked(gen_id, conflict),
                    );
                }
            }
            Message::WfpConflictChecked(gen_id, conflict) => {
                if conflict && gen_id == self.connect_gen && self.is_connected() {
                    self.banner_msg = Some((
                        true,
                        "检测到第三方 VPN/WFP 代理（如 AdGuard VPN 等）劫持了内核出站连接（错误 10049），导致所有节点和直连均无法连通。请暂停/退出该软件，或将 sing-box.exe 加入其排除列表后重连。"
                            .to_string(),
                    ));
                }
            }
            Message::DisconnectDone => {
                self.helper_state = query_helper_state();
            }

            Message::SelectMode(mode) => {
                if self.is_connecting() || self.applying_providers || self.mode_request.is_some() {
                    self.queued_mode = Some(mode);
                    return;
                }
                if self.settings.mode == mode {
                    return;
                }
                if self.is_connected() {
                    self.mode_request = Some(mode);
                    let generation = self.connect_gen;
                    let engine = self.engine.clone();
                    self.perform(
                        async move { engine.set_mode(mode).await },
                        move |result| Message::ModeApplied { generation, mode, result },
                    );
                } else {
                    self.settings.mode = mode;
                    self.save_settings_quiet();
                }
            }
            Message::ModeApplied { generation, mode, result } => {
                if generation != self.connect_gen || self.mode_request != Some(mode) {
                    return;
                }
                self.mode_request = None;
                match result {
                    Ok(()) => {
                        self.settings.mode = mode;
                        self.save_settings_quiet();
                    }
                    Err(error) => self.banner_msg = Some((true, error)),
                }
                if let Some(latest) = self.queued_mode.take() && latest != mode {
                    self.update(Message::SelectMode(latest));
                }
            }
            Message::CycleMode => {
                let next = match self.queued_mode.or(self.mode_request).unwrap_or(self.settings.mode) {
                    ProxyMode::Rule => ProxyMode::Global,
                    ProxyMode::Global => ProxyMode::Direct,
                    ProxyMode::Direct => ProxyMode::Rule,
                };
                self.update(Message::SelectMode(next))
            }
            Message::StepNode(delta) => {
                if self.pane != ActivePane::Nodes || self.nodes.is_empty() {
                    return;
                }
                let cur = self.node_switch.desired().or(self.settings.selected_node.as_deref())
                    .and_then(|name| self.nodes.iter().position(|n| n.name == name))
                    .unwrap_or(0);
                let len = self.nodes.len() as i32;
                let next_idx = ((cur as i32 + delta).rem_euclid(len)) as usize;
                let next_name = self.nodes[next_idx].name.clone();
                self.update(Message::SelectNode(next_name))
            }
            Message::SelectNode(name) => {
                if !self.nodes.iter().any(|n| n.name == name) { return; }
                let previous = self.active_node().map(|n| n.name.clone()).unwrap_or_default();
                if !self.is_connected() && !self.is_connecting() {
                    if previous != name {
                        self.settings.selected_node = Some(name);
                        self.save_settings_quiet();
                    }
                    return;
                }
                let connecting = self.is_connecting() || self.applying_providers;
                if !self.node_switch.request(&name, &previous, connecting) { return; }
                self.probe_id = self.probe_id.wrapping_add(1);
                let engine = self.engine.clone();
                let operation = engine.current_operation();
                let gen_id = self.connect_gen;
                self.perform(async move {
                    let result = engine.select_node(operation, &previous, &name).await;
                    (name, result)
                }, move |(name, result)| Message::NodeApplied(gen_id, name, result));
            }
            Message::NodeApplied(gen_id, name, result) => {
                if gen_id != self.connect_gen || !self.is_connected() ||
                    self.node_switch.writing.as_ref() != Some(&name) { return; }
                self.node_switch.writing = None;
                if result.is_ok() {
                    self.settings.selected_node = Some(name);
                    self.save_settings_quiet();
                }
                if let Some(next) = self.node_switch.queued.take() &&
                    self.settings.selected_node.as_ref() != Some(&next) {
                    return self.update(Message::SelectNode(next));
                }
                if let Err(err) = result {
                    self.banner_msg = Some((true, err));
                } else {
                    self.probe_active_node();
                }
            }
            Message::ModeSyncErr(e) => self.banner_msg = Some((true, e)),

            Message::StartDelayTest => {
                if self.testing_delays() || self.nodes.is_empty() {
                    return;
                }
                let Some(raw_yaml) = self.active_raw_yaml.clone() else { return };
                let Some((generation, cancelled)) = self.batch_probe.start() else { return };
                let engine = self.engine.clone();
                let settings = self.settings.clone();
                let nodes = self.nodes.clone();
                let live = self.is_connected();
                self.probe_id = self.probe_id.wrapping_add(1);
                let tx = self.tx.clone();
                self.perform(
                    async move {
                        tokio::select! {
                            biased;
                            _ = cancelled => None,
                            res = engine.test_nodes_delay(&raw_yaml, &settings, &nodes, live, move |chunk| {
                                let _ = tx.send(Message::DelayProgress(generation, chunk));
                            }) => Some(res),
                        }
                    },
                    move |result| result.map_or(Message::Noop, |res| Message::DelaysDone(generation, res)),
                )
            }
            Message::CancelDelayTest(generation) => {
                self.batch_probe.finish(generation);
            }
            Message::DelayProgress(generation, chunk) => {
                if !self.batch_probe.accept(generation, chunk.len()) { return; }
                let nodes = Arc::make_mut(&mut self.nodes);
                for (index, delay) in chunk {
                    if let Some(node) = nodes.get_mut(index) { node.set_delay(delay); }
                }
            }
            Message::DelaysDone(generation, result) => {
                if self.batch_probe.finish(generation) && let Err(err) = result {
                    self.banner_msg = Some((true, err));
                }
            }
            Message::NodeSearchChanged(q) => {
                self.node_query = q;
            }
            Message::ClearNodeSearch => {
                self.node_query.clear();
            }
            Message::ToggleSortByDelay => {
                self.sort_by_delay = !self.sort_by_delay;
            }
            Message::DismissBanner => {
                self.banner_msg = None;
            }

            Message::UrlInputChanged(val) => {
                self.url_draft = val;
            }
            Message::SubmitUrlImport => {
                if self.importing_busy {
                    return;
                }
                let raw_input = self.url_draft.trim().to_string();
                if raw_input.is_empty() {
                    self.banner_msg = Some((true, "请先粘贴订阅链接或节点 URI".to_string()));
                    return;
                }
                // Direct URI / YAML paste, including AnyTLS shares.
                if looks_like_proxy_uri_list(&raw_input) || raw_input.contains("proxy-providers:") && !raw_input.starts_with("http") {
                    self.begin_import();
                    return self.prepare_import(None, None, ProfileSource::LocalFile {
                        original_path: "剪贴板粘贴".to_owned(),
                    }, ImportInput::Text(raw_input));
                }
                self.begin_import();
                self.banner_msg = Some((false, "正在拉取并解析订阅配置…".to_string()));
                let engine = self.engine.clone();
                self.perform(
                    async move {
                        let result = engine.fetch_subscription_url(&raw_input).await;
                        (raw_input, result)
                    },
                    |(url, result)| Message::UrlImportDone { url, result },
                )
            }
            Message::UrlImportDone { url, result } => {
                match result {
                    Ok(fetched) => {
                        let is_plaintext_http =
                            url.trim_start().to_ascii_lowercase().starts_with("http://");
                        let name = fetched
                            .suggested_name.clone()
                            .unwrap_or_else(|| infer_name_from_url(&url));
                        if is_plaintext_http {
                            self.banner_msg = Some((
                                true,
                                "安全提醒：该订阅使用明文 HTTP，建议改用 HTTPS 订阅链接".into(),
                            ));
                        }
                        return self.prepare_import(
                            None,
                            Some(name),
                            ProfileSource::Url { url },
                            ImportInput::Remote(fetched),
                        );
                    }
                    Err(e) => self.import_error(e),
                }
            }
            Message::PickLocalYaml => {
                if self.importing_busy {
                    return;
                }
                self.begin_import();
                #[cfg(target_os = "macos")]
                {
                    let tx = self.tx.clone();
                    let self_epoch = self.import_epoch;
                    spawn(async move {
                        use nsh_core::file_dialog::{FileFilter, OpenDialog};
                        let dialog = OpenDialog::files().filter(FileFilter::new("YAML", ["yaml","yml"]));
                        let picked = nsh_core::element::pick_paths(dialog).await;
                        let _ = tx.send(match picked {
                            Ok(paths) => Message::LocalFilePicked(paths.and_then(|p| p.into_iter().next())),
                            Err(_) => Message::ProfilePrepared(self_epoch, Err("无法打开文件选择器".into())),
                        });
                    });
                }
                #[cfg(target_os = "android")]
                {
                    let tx = self.tx.clone();
                    spawn(async move {
                        use nsh_core::picker::{FilePickRequest, PickedStatus};
                        let files = nsh_core::element::pick_files(FilePickRequest::new(true, 0)).await;
                        let docs = background(async move {
                            files.into_iter().map(|f| {
                                if f.status != PickedStatus::Read { return Err("文件过大或读取失败".to_owned()); }
                                let content = std::str::from_utf8(f.data.as_ref()).map_err(|_| "文件需要使用 UTF-8 编码")?;
                                Ok((f.name,content.to_owned()))
                            }).collect::<Result<Vec<_>,String>>()
                        }).await.unwrap_or_else(|_| Err("文件读取任务未完成".into()));
                        let _ = tx.send(Message::PickedDocuments(docs));
                    });
                }
                #[cfg(windows)]
                self.perform(
                    async move {
                        tokio::task::spawn_blocking(pick_local_yaml_file)
                            .await
                            .ok()
                            .flatten()
                    },
                    Message::LocalFilePicked,
                )
            }
            #[cfg(target_os = "android")]
            Message::PickedDocuments(result) => match result {
                Ok(mut docs) if !docs.is_empty() => {
                    let main = docs.iter().position(|(_,raw)| raw.contains("proxy-providers:")).unwrap_or(0);
                    let (name, raw) = docs.remove(main);
                    let title = std::path::Path::new(&name).file_stem().and_then(|s| s.to_str()).unwrap_or("本地配置").to_owned();
                    self.prepare_import(None, Some(title), ProfileSource::LocalFile { original_path: name }, ImportInput::Picked(raw,docs));
                }
                Ok(_) => self.importing_busy = false,
                Err(e) => self.import_error(e),
            },
            Message::LocalFilePicked(maybe_path) => {
                if let Some(path) = maybe_path {
                    let name = path.file_stem().and_then(|s| s.to_str())
                        .filter(|s| !s.trim().is_empty()).unwrap_or("本地配置").to_owned();
                    self.prepare_import(None, Some(name), ProfileSource::LocalFile {
                        original_path: path.to_string_lossy().into_owned(),
                    }, ImportInput::File(path));
                } else { self.importing_busy = false; }
            }
            Message::ActivateProfile(id) => {
                self.profile_switcher_open = false;
                self.activate_profile(id);
            }
            Message::ToggleProfileSwitcher => {
                self.profile_switcher_open = !self.profile_switcher_open;
            }
            Message::StartRenameProfile(id) => {
                if let Some(prof) = self.profiles.iter().find(|p| p.id == id) {
                    self.rename_profile_draft = prof.name.clone();
                    self.rename_profile_id = Some(id);
                }
            }
            Message::RenameProfileInputChanged(v) => {
                self.rename_profile_draft = v;
            }
            Message::CancelRenameProfile => {
                self.rename_profile_id = None;
                self.rename_profile_draft.clear();
            }
            Message::CommitRenameProfile => {
                let Some(target_id) = self.rename_profile_id.clone() else {
                    return;
                };
                let new_name = self.rename_profile_draft.trim().to_string();
                if new_name.is_empty() {
                    self.banner_msg = Some((true, "订阅名称不能为空".to_string()));
                    return;
                }
                if let Some(prof) = self.profiles.iter_mut().find(|p| p.id == target_id) {
                    prof.name = new_name.clone();
                    prof.custom_name = true;
                }
                if let Err(e) = self.paths.save_profiles_index(&self.profiles) {
                    self.banner_msg = Some((true, format!("保存订阅名称失败: {e}")));
                    return;
                }
                self.rename_profile_id = None;
                self.rename_profile_draft.clear();
                self.banner_msg = Some((false, format!("订阅已重命名为「{new_name}」")));
            }
            Message::StartRenameNode(raw) => {
                self.rename_node_draft = self.settings.display_node_name(&raw).to_string();
                self.rename_node_target = Some(raw);
            }
            Message::RenameNodeInputChanged(v) => {
                self.rename_node_draft = v;
            }
            Message::CancelRenameNode => {
                self.rename_node_target = None;
                self.rename_node_draft.clear();
            }
            Message::CommitRenameNode => {
                let Some(raw) = self.rename_node_target.take() else {
                    return;
                };
                let new_name = self.rename_node_draft.trim().to_string();
                self.rename_node_draft.clear();
                if new_name.is_empty() || new_name == raw {
                    self.settings.node_aliases.remove(&raw);
                } else {
                    self.settings.node_aliases.insert(raw, new_name);
                }
                self.save_settings_quiet();
            }
            Message::Activated(epoch, id, result) => {
                if epoch != self.profile_epoch.load(Ordering::Relaxed) || self.pending_profile.as_ref() != Some(&id) { return; }
                self.pending_profile = None;
                match result {
                    Ok(profile) => self.apply_profile(id, profile),
                    Err(err) => {
                        if self.active_raw_yaml.is_none() && (self.is_connected() || self.is_connecting()) {
                            self.start_disconnect();
                        }
                        self.banner_msg = Some((true, err));
                    }
                }
            }
            Message::ProfilePrepared(epoch, result) => {
                self.importing_busy = false;
                match result {
                    Ok(import) => self.publish_import(epoch, import),
                    Err(e) => self.import_error(e),
                }
            }
            Message::RefreshDue(task) => self.start_scheduled_refresh(task),
            Message::RefreshPrepared(epoch, task, result) => {
                self.refresh_in_flight = false;
                if self.quitting || self.profile_epoch.load(Ordering::Relaxed) != epoch
                    || !self.profiles.iter().any(|p| p.id == task.id) { return; }
                let active = self.settings.active_profile_id.as_ref() == Some(&task.id);
                if active && self.refresh_busy() { return; }
                let Ok(mut import) = result else { return self.defer_refresh(&task) };
                let raw_before = self.active_raw_yaml.clone();
                if active {
                    // Preserve a selection made while the download was running.
                    if let Some(name) = self.settings.selected_node.as_ref()
                        && import.profile.nodes.iter().any(|node| &node.name == name) {
                        import.profile.selected = Some(name.clone());
                    }
                }
                self.publish_scheduled(task, import);
                // sing-box does not support hot-reloading outbounds via Clash API; when the active
                // profile changed while connected, reconnect silently (no UAC) so nodes stay in sync.
                if active && self.is_connected() && self.active_raw_yaml != raw_before {
                    if let Some(raw) = self.active_raw_yaml.clone() {
                        self.start_connect_internal(raw, false);
                    }
                }
            }
            Message::RefreshApplied(generation, task, import, result) => {
                if generation != self.connect_gen || self.quitting { return; }
                self.applying_providers = false;
                if self.settings.active_profile_id.as_ref() == Some(&task.id) {
                    if result.is_ok() { self.publish_scheduled(task, import); }
                    else { self.defer_refresh(&task); }
                }
                if let Some(mode) = self.queued_mode.take() { self.update(Message::SelectMode(mode)); }
                if let Some(node) = self.node_switch.queued.take() { self.update(Message::SelectNode(node)); }
            }
            Message::RefreshUrlProfile(profile_id, url) => {
                if self.importing_busy {
                    return;
                }
                self.begin_import();
                self.banner_msg = Some((false, "正在更新远程订阅…".to_string()));
                let engine = self.engine.clone();
                self.perform(
                    async move {
                        let result = engine.fetch_subscription_url(&url).await;
                        (profile_id, result)
                    },
                    |(profile_id, result)| Message::UrlRefreshDone { profile_id, result },
                )
            }
            Message::UrlRefreshDone { profile_id, result } => {
                match result {
                    Ok(fetched) => {
                        if let Some(existing) =
                            self.profiles.iter().find(|p| p.id == profile_id).cloned()
                        {
                            let name = if existing.custom_name {
                                existing.name
                            } else {
                                fetched.suggested_name.clone().unwrap_or(existing.name)
                            };
                            return self.prepare_import(
                                Some(existing.id),
                                Some(name),
                                existing.source,
                                ImportInput::Remote(fetched),
                            );
                        }
                        self.importing_busy = false;
                        self.kick_next_queued_refresh();
                    }
                    Err(e) => {
                        self.import_error(format!("订阅更新失败: {e}"));
                    }
                }
            }
            Message::DeleteProfile(id) => match self.paths.remove_profile(&id) {
                Ok(remaining) => {
                    self.subscription_retry.remove(&id);
                    self.profiles = remaining;
                    if self.pending_profile.as_ref() == Some(&id) {
                        self.next_selection();
                    }
                    if self.settings.active_profile_id.as_ref() == Some(&id) {
                        self.batch_probe.invalidate();
                        self.loading_initial = false;
                        self.active_raw_yaml = None;
                        self.providers_due = None;
                        self.nodes = Arc::default();
                        self.settings.active_profile_id = None;
                        self.settings.selected_node = None;
                        self.save_settings_quiet();
                        if self.pending_profile.is_none() {
                            if let Some(next) = self.profiles.first() { self.activate_profile(next.id.clone()); }
                            else if self.is_connected() || self.is_connecting() { self.start_disconnect(); }
                        }
                    }
                }
                Err(e) => {
                    self.banner_msg = Some((true, e));
                }
            },

            Message::ToggleGlobalRules => self.toggle_and_reconnect(|s| s.use_global_rules = !s.use_global_rules),
            #[cfg(target_os = "android")]
            Message::OpenGlobalRulesFile => {
                if !self.importing_busy {
                    self.importing_busy = true;
                    self.pick_yaml(Message::PickedGlobalRules);
                }
            }
            #[cfg(target_os = "android")]
            Message::PickedGlobalRules(picked) => {
                self.importing_busy = false;
                let Some((_, content)) = picked else { return };
                match content.and_then(|yaml| self.paths.import_global_rules(&yaml)) {
                    Ok(()) => {
                        self.banner_msg = Some((false, "已导入分流规则".into()));
                        if self.is_connected() && let Some(raw) = self.active_raw_yaml.clone() {
                            self.start_connect(raw);
                        }
                    }
                    Err(error) => self.banner_msg = Some((true, error)),
                }
            }
            #[cfg(not(target_os = "android"))]
            Message::OpenGlobalRulesFile => match self.paths.ensure_global_rules_file() {
                Ok(path) => {
                    #[cfg(windows)]
                    window_win::open_external_url(&path.to_string_lossy());
                    #[cfg(target_os = "macos")]
                    if let Err(e) = std::process::Command::new("/usr/bin/open").arg("-t").arg(path).spawn() {
                        self.banner_msg = Some((true, e.to_string()));
                    }
                }
                Err(e) => {
                    self.banner_msg = Some((true, e));
                }
            },
            Message::OpenProfileFile(id) => {
                let path = self.paths.profile_yaml_path(&id);
                if path.is_file() {
                    #[cfg(windows)]
                    window_win::open_external_url(&path.to_string_lossy());
                    #[cfg(target_os = "macos")]
                    if let Err(e) = std::process::Command::new("/usr/bin/open").arg("-t").arg(&path).spawn() {
                        self.banner_msg = Some((true, e.to_string()));
                    }
                } else {
                    self.banner_msg = Some((true, "未找到该配置文件".into()));
                }
            }
            Message::ResetGlobalRulesFile => match self.paths.reset_global_rules_file() {
                Ok(()) => {
                    self.banner_msg = Some((
                        false,
                        if self.is_connected() && self.settings.use_global_rules {
                            "已恢复默认全局规则，正在重新应用…".to_string()
                        } else {
                            "已恢复默认全局规则".to_string()
                        },
                    ));
                    if self.is_connected() && self.settings.use_global_rules {
                        if let Some(raw) = self.active_raw_yaml.clone() {
                            return self.start_connect(raw);
                        }
                    }
                }
                Err(e) => {
                    self.banner_msg = Some((true, e));
                }
            },
            Message::ToggleOverrideDns => self.toggle_and_reconnect(|s| s.override_dns = !s.override_dns),
            Message::DirectRuleInputChanged(v) => {
                self.direct_rule_draft = v;
            }
            Message::AddDirectRule => {
                let raw = self.direct_rule_draft.clone();
                if self.add_user_rule(&raw, false) {
                    self.direct_rule_draft.clear();
                    if self.is_connected() {
                        if let Some(raw_yaml) = self.active_raw_yaml.clone() {
                            return self.start_connect(raw_yaml);
                        }
                    }
                }
            }
            Message::AddDirectRuleValue(raw) => {
                if self.add_user_rule(&raw, false) && self.is_connected() {
                    if let Some(raw_yaml) = self.active_raw_yaml.clone() {
                        return self.start_connect(raw_yaml);
                    }
                }
            }
            Message::RemoveDirectRule(entry) => {
                self.settings.direct_rules.retain(|x| x != &entry);
                self.save_settings_quiet();
                if self.is_connected() {
                    if let Some(raw) = self.active_raw_yaml.clone() {
                        return self.start_connect(raw);
                    }
                }
            }
            Message::AddProxyRuleValue(raw) => {
                if self.add_user_rule(&raw, true) {
                    if self.direct_rule_draft == raw {
                        self.direct_rule_draft.clear();
                    }
                    if self.is_connected() {
                        if let Some(raw_yaml) = self.active_raw_yaml.clone() {
                            return self.start_connect(raw_yaml);
                        }
                    }
                }
            }
            Message::RemoveProxyRule(entry) => {
                self.settings.proxy_rules.retain(|x| x != &entry);
                self.save_settings_quiet();
                if self.is_connected() {
                    if let Some(raw) = self.active_raw_yaml.clone() {
                        return self.start_connect(raw);
                    }
                }
            }
            Message::ConnSearchChanged(q) => {
                self.conn_query = q;
            }
            Message::ClearConnSearch => {
                self.conn_query.clear();
            }
            Message::ConnHistoryQueryChanged(q) => {
                self.conn_history_query = q;
            }
            Message::ClearConnHistory => {
                self.connection_history.clear();
            }
            Message::CycleConnSort => {
                self.conn_sort = self.conn_sort.next();
            }
            Message::ProcessInputChanged(v) => {
                self.process_rule_draft = v;
            }
            Message::AddProcessRule { direct, name } => {
                let raw = name.unwrap_or_else(|| self.process_rule_draft.clone());
                match t_core::global_rules::normalize_process_name(&raw) {
                    Ok(proc_name) => {
                        if direct {
                            self.settings.process_proxy_rules.retain(|x| !x.eq_ignore_ascii_case(&proc_name));
                            if !self.settings.process_direct_rules.iter().any(|x| x.eq_ignore_ascii_case(&proc_name)) {
                                self.settings.process_direct_rules.push(proc_name.clone());
                            }
                        } else {
                            self.settings.process_direct_rules.retain(|x| !x.eq_ignore_ascii_case(&proc_name));
                            if !self.settings.process_proxy_rules.iter().any(|x| x.eq_ignore_ascii_case(&proc_name)) {
                                self.settings.process_proxy_rules.push(proc_name.clone());
                            }
                        }
                        self.process_rule_draft.clear();
                        self.save_settings_quiet();
                        self.banner_msg = Some((
                            false,
                            format!("已添加进程{}规则：{}", if direct { "直连" } else { "代理" }, proc_name),
                        ));
                        self.toggle_and_reconnect(|_| {});
                    }
                    Err(e) => self.banner_msg = Some((true, e)),
                }
            }
            Message::RemoveProcessRule { direct, name } => {
                if direct {
                    self.settings.process_direct_rules.retain(|x| !x.eq_ignore_ascii_case(&name));
                } else {
                    self.settings.process_proxy_rules.retain(|x| !x.eq_ignore_ascii_case(&name));
                }
                self.save_settings_quiet();
                self.toggle_and_reconnect(|_| {});
            }
            Message::ToggleKillSwitch => {
                self.settings.kill_switch = !self.settings.kill_switch;
                if !self.settings.kill_switch && self.kill_switch_engaged {
                    self.kill_switch_engaged = false;
                    let engine = self.engine.clone();
                    self.perform(
                        async move { engine.set_helper_killswitch(false).await },
                        Message::KillSwitchReleased,
                    );
                }
                self.save_settings_quiet();
            }
            Message::ReleaseKillSwitch => {
                let engine = self.engine.clone();
                self.banner_msg = Some((false, "正在解除断流保护…".to_string()));
                self.perform(
                    async move {
                        let helper_res = engine.set_helper_killswitch(false).await;
                        let fw_res = tokio::task::spawn_blocking(|| {
                            t_core::win_net::set_kill_switch_firewall(false)
                        })
                        .await
                        .unwrap_or(Ok(()));
                        helper_res.or(fw_res)
                    },
                    Message::KillSwitchReleased,
                );
            }
            Message::KillSwitchReleased(res) => match res {
                Ok(()) => {
                    self.kill_switch_engaged = false;
                    self.banner_msg = Some((false, "已解除断流保护".to_string()));
                }
                Err(e) => {
                    self.kill_switch_engaged = true;
                    self.banner_msg = Some((true, format!("解除断流保护失败：{e}")));
                }
            },
            Message::ToggleCompactNodes => {
                self.settings.compact_nodes = !self.settings.compact_nodes;
                self.save_settings_quiet();
            }
            Message::ToggleLocalProxy => {
                self.settings.enable_local_proxy = !self.settings.enable_local_proxy;
                self.save_settings_quiet();
                self.banner_msg = Some((
                    false,
                    if self.settings.enable_local_proxy {
                        "已开启本地混合代理端口 127.0.0.1:7897".to_string()
                    } else {
                        "已关闭本地混合代理端口".to_string()
                    },
                ));
                self.toggle_and_reconnect(|_| {});
            }
            Message::ToggleMux => {
                self.settings.enable_mux = !self.settings.enable_mux;
                self.save_settings_quiet();
                self.toggle_and_reconnect(|_| {});
            }
            Message::ToggleTlsFragment => {
                self.settings.enable_tls_fragment = !self.settings.enable_tls_fragment;
                self.save_settings_quiet();
                self.toggle_and_reconnect(|_| {});
            }
            Message::CycleTunStack => {
                self.settings.tun_stack = self.settings.tun_stack.next();
                self.save_settings_quiet();
                self.banner_msg = Some((
                    false,
                    format!("TUN 协议栈已切换为 {}", self.settings.tun_stack.label()),
                ));
                self.toggle_and_reconnect(|_| {});
            }
            Message::ToggleDnsStrategy => {
                self.settings.dns_strategy = self.settings.dns_strategy.toggled();
                self.save_settings_quiet();
                let custom_proxy_overrides_fakeip = self.settings.dns_strategy
                    == t_core::config::DnsStrategy::FakeIp
                    && self.settings.override_dns
                    && !self.settings.proxy_dns.is_empty();
                self.banner_msg = Some((
                    false,
                    if custom_proxy_overrides_fakeip {
                        "已切换为 Fake-IP（当前已配置自定义代理 DNS，海外解析将由该 DNS 直接完成）"
                            .to_string()
                    } else {
                        format!("DNS 模式已切换为 {}", self.settings.dns_strategy.label())
                    },
                ));
                self.toggle_and_reconnect(|_| {});
            }
            Message::ToggleTcpConcurrent => {
                self.settings.tcp_concurrent = !self.settings.tcp_concurrent;
                self.save_settings_quiet();
                self.toggle_and_reconnect(|_| {});
            }
            Message::RunEnvCheck => {
                self.banner_msg = Some((false, "正在执行本地环境体检…".to_string()));
                self.perform(
                    async move {
                        tokio::task::spawn_blocking(
                            t_core::env_check::run_environment_conflict_check,
                        )
                        .await
                        .unwrap_or_default()
                    },
                    Message::EnvCheckDone,
                );
            }
            Message::EnvCheckDone(rep) => {
                if rep.warnings.is_empty() {
                    self.pending_env_summary = Some((false, "本地环境体检通过".to_string()));
                    self.banner_msg = Some((false, "本地环境体检通过，正在探测实时连通性与出口 IP…".to_string()));
                } else {
                    let summary = format!("环境体检发现 {} 项提示：{}", rep.warnings.len(), rep.warnings.join("；"));
                    self.pending_env_summary = Some((true, summary.clone()));
                    self.banner_msg = Some((true, format!("{summary}（正在探测实时连通性…）")));
                }
                self.perform(
                    async move {
                        let live = t_core::env_check::run_live_connectivity_probe().await;
                        Message::LiveProbeDone(live)
                    },
                    |m| m,
                );
            }
            Message::LiveProbeDone(live) => {
                let is_err = live.tls_error.is_some();
                let line = live.format_line();
                if let Some((prev_err, prev_msg)) = self.pending_env_summary.take() {
                    let combined_err = prev_err || is_err;
                    self.banner_msg = Some((combined_err, format!("{prev_msg} | {line}")));
                } else {
                    self.banner_msg = Some((is_err, line));
                }
            }
            Message::ProbeActiveHealth => {
                let Some(node) = self.settings.selected_node.clone() else {
                    self.banner_msg = Some((true, "请先选择一个节点".to_string()));
                    return;
                };
                let engine = self.engine.clone();
                self.banner_msg = Some((false, format!("正在对 {node} 进行 3 次丢包与抖动抽检…")));
                self.perform(
                    async move { engine.probe_active_node_health(&node).await },
                    Message::ActiveHealthDone,
                );
            }
            Message::ActiveHealthDone(res) => match res {
                Ok(summary) => {
                    let is_err = summary.contains("100%");
                    self.banner_msg = Some((is_err, summary));
                }
                Err(e) => self.banner_msg = Some((true, e)),
            },
            Message::EmergencyNetworkReset => {
                self.kill_switch_engaged = false;
                let engine = self.engine.clone();
                self.banner_msg = Some((false, "正在执行网络一键急救…".to_string()));
                self.perform(
                    async move {
                        let _ = engine.set_helper_killswitch(false).await;
                        tokio::task::spawn_blocking(t_core::win_net::emergency_network_reset)
                            .await
                            .unwrap_or_default()
                    },
                    Message::EmergencyResetDone,
                );
            }
            Message::EmergencyResetDone(summary) => {
                self.banner_msg = Some((false, format!("网络急救完成：{}", summary.join("，"))));
            }
            Message::ExportDiagnostics => {
                let status = match &self.conn {
                    ConnState::Connected { core_version } => format!("已连接 ({core_version})"),
                    ConnState::Connecting => "连接中".to_string(),
                    ConnState::Disconnected => "未连接".to_string(),
                    ConnState::Error(e) => format!("异常 ({e})"),
                };
                let paths = self.paths.clone();
                let settings = self.settings.clone();
                self.banner_msg = Some((false, "正在生成诊断报告…".to_string()));
                self.perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            t_core::engine::export_diagnostics_report(&paths, &settings, &status)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("导出诊断报告任务异常: {e}")))
                    },
                    Message::DiagnosticsExported,
                );
            }
            Message::DiagnosticsExported(res) => match res {
                Ok(path) => {
                    self.banner_msg = Some((false, format!("已导出诊断报告：{}", path.display())));
                    #[cfg(windows)]
                    window_win::open_external_url(&path.to_string_lossy());
                }
                Err(e) => self.banner_msg = Some((true, e)),
            },
            Message::DnsLogsLoaded(logs) => {
                self.dns_logs = logs;
            }
            Message::HelperStateRefreshed(state, warn) => {
                self.helper_state = state;
                self.system_proxy_warning = warn;
            }
            Message::NetworkFingerprintChecked(net_fp) => {
                self.net_fp_pending = false;
                if net_fp != 0 && self.last_net_fingerprint != 0 && net_fp != self.last_net_fingerprint {
                    self.last_net_fingerprint = net_fp;
                    let engine = self.engine.clone();
                    self.perform(
                        async move {
                            // Clear half-open/stale sockets and flush Windows DNS cache, then
                            // re-detect the new network's physical NIC DNS IP.
                            let _ = engine.close_all_connections().await;
                            tokio::task::spawn_blocking(|| {
                                t_core::win_net::flush_windows_dns_cache();
                                t_core::win_net::detect_local_dhcp_dns()
                            })
                            .await
                            .unwrap_or_default()
                        },
                        Message::NetworkDnsChanged,
                    );
                } else if self.last_net_fingerprint == 0 {
                    self.last_net_fingerprint = net_fp;
                }
            }
            Message::NetworkDnsChanged(new_dns) => {
                let dns_changed = new_dns != self.system_dhcp_dns;
                self.system_dhcp_dns = new_dns;
                // If the user switched Wi-Fi / hotspot and the physical NIC's local gateway DNS IP
                // changed (e.g. 192.168.1.1 -> 172.20.10.1), silently rebuild the sing-box config
                // so `dns-local` / `dns-node` / `dns-direct` never stall querying a dead gateway IP.
                if dns_changed && self.is_connected() {
                    if let Some(raw_yaml) = self.active_raw_yaml.clone() {
                        return self.start_connect_internal(raw_yaml, false);
                    }
                }
            }
            Message::OpenSettingsModal(modal) => {
                self.settings_modal = Some(modal);
                if modal == SettingsModal::Process {
                    self.update(Message::RefreshLocalProcesses);
                } else if modal == SettingsModal::Dns {
                    self.system_dhcp_dns = t_core::win_net::detect_local_dhcp_dns();
                }
            }
            Message::CloseSettingsModal => {
                self.settings_modal = None;
            }
            Message::RefreshLocalProcesses => {
                #[cfg(windows)]
                self.perform(
                    async move {
                        tokio::task::spawn_blocking(window_win::list_running_processes)
                            .await
                            .unwrap_or_default()
                    },
                    Message::LocalProcessesLoaded,
                );
            }
            Message::LocalProcessesLoaded(list) => {
                self.local_processes = list;
            }
            Message::LocalProcessQueryChanged(q) => {
                self.local_process_query = q;
            }
            Message::RefreshConnections => {
                if self.is_connected() {
                    self.refresh_connections();
                    self.refresh_dns_logs_async();
                } else {
                    self.connections.clear();
                    self.dns_logs.clear();
                }
            }
            Message::ConnectionsLoaded(generation, result) => {
                self.connections_in_flight = false;
                if generation != self.connect_gen || !self.is_connected() {
                    self.connections.clear();
                    for item in &mut self.connection_history {
                        item.active = false;
                    }
                    return;
                }
                if let Ok(items) = result {
                    for h in &mut self.connection_history {
                        h.active = false;
                    }
                    for c in &items {
                        if let Some(existing) = self.connection_history.iter_mut().find(|h| h.id == c.id) {
                            existing.download = c.download;
                            existing.upload = c.upload;
                            existing.chain = c.chain.clone();
                            existing.rule = c.rule.clone();
                            existing.active = true;
                        } else {
                            self.connection_history.insert(
                                0,
                                ConnectionHistoryItem {
                                    id: c.id.clone(),
                                    target: c.target.clone(),
                                    process: c.process.clone(),
                                    network: c.network.clone(),
                                    port: c.destination_port.clone(),
                                    rule: c.rule.clone(),
                                    chain: c.chain.clone(),
                                    download: c.download,
                                    upload: c.upload,
                                    active: true,
                                },
                            );
                        }
                    }
                    if self.connection_history.len() > 500 {
                        self.connection_history.truncate(500);
                    }
                    self.connections = items;
                }
            }
            Message::CloseConnection(id) => {
                let engine = self.engine.clone();
                self.connections.retain(|c| c.id != id);
                self.perform(async move {
                    let _ = engine.close_connection(&id).await;
                }, |()| Message::RefreshConnections);
            }
            Message::CloseAllConnections => {
                let engine = self.engine.clone();
                self.connections.clear();
                self.perform(async move {
                    let _ = engine.close_all_connections().await;
                }, |()| Message::RefreshConnections);
            }
            Message::SetAutoRefreshHours(hours) => {
                self.settings.auto_refresh_hours = hours;
                self.save_settings_quiet();
            }
            Message::RefreshAllUrlProfiles => {
                if self.importing_busy {
                    return;
                }
                let url_profiles: Vec<(String, String)> = self
                    .profiles
                    .iter()
                    .filter_map(|p| match &p.source {
                        ProfileSource::Url { url } => Some((p.id.clone(), url.clone())),
                        _ => None,
                    })
                    .collect();
                if url_profiles.is_empty() {
                    self.banner_msg = Some((false, "暂无可刷新的订阅链接".into()));
                } else {
                    self.refresh_queue.clear();
                    let mut iter = url_profiles.into_iter();
                    if let Some((first_id, first_url)) = iter.next() {
                        for item in iter {
                            self.refresh_queue.push_back(item);
                        }
                        self.update(Message::RefreshUrlProfile(first_id, first_url));
                    }
                }
            }
            Message::ImportFromClipboard => {
                #[cfg(windows)]
                match window_win::read_clipboard_text() {
                    Ok(text) => {
                        let trimmed = text.trim().to_string();
                        if trimmed.is_empty() {
                            self.banner_msg = Some((true, "剪贴板为空".into()));
                        } else {
                            self.url_draft = trimmed;
                            return self.update(Message::SubmitUrlImport);
                        }
                    }
                    Err(e) => self.banner_msg = Some((true, e)),
                }
                #[cfg(not(windows))]
                {
                    self.banner_msg = Some((true, "当前平台暂不支持一键读取剪贴板，请直接粘贴".into()));
                }
            }
            Message::DirectDnsInputChanged(v) => {
                self.direct_dns_draft = v;
            }
            Message::ProxyDnsInputChanged(v) => {
                self.proxy_dns_draft = v;
            }
            Message::BootstrapDnsInputChanged(v) => {
                self.bootstrap_dns_draft = v;
            }
            Message::AddDnsEntry(kind) => {
                let raw = match kind {
                    DnsKind::Direct => &self.direct_dns_draft,
                    DnsKind::Proxy => &self.proxy_dns_draft,
                    DnsKind::Bootstrap => &self.bootstrap_dns_draft,
                };
                match t_core::global_rules::normalize_dns_entry(raw) {
                    Ok(entry) => {
                        let (list, label) = match kind {
                            DnsKind::Direct => (&mut self.settings.direct_dns, "直连 DNS"),
                            DnsKind::Proxy => (&mut self.settings.proxy_dns, "代理 DNS"),
                            DnsKind::Bootstrap => (&mut self.settings.bootstrap_dns, "节点/订阅 DNS"),
                        };
                        let already_primary = list.first().is_some_and(|x| x == &entry);
                        if !already_primary {
                            // Promote newly added (or re-entered) DNS to index 0 so it immediately takes effect.
                            list.retain(|x| x != &entry);
                            list.insert(0, entry);
                            self.save_settings_quiet();
                        }
                        match kind {
                            DnsKind::Direct => self.direct_dns_draft.clear(),
                            DnsKind::Proxy => self.proxy_dns_draft.clear(),
                            DnsKind::Bootstrap => self.bootstrap_dns_draft.clear(),
                        }
                        if already_primary {
                            self.banner_msg = Some((false, format!("该{label}已是当前主用 DNS")));
                        } else {
                            self.banner_msg = Some((
                                false,
                                if self.is_connected() && self.settings.override_dns {
                                    format!("已设为当前{label}，正在重新应用…")
                                } else {
                                    format!("已设为当前{label}")
                                },
                            ));
                            if self.is_connected() && self.settings.override_dns {
                                if let Some(raw_yaml) = self.active_raw_yaml.clone() {
                                    return self.start_connect(raw_yaml);
                                }
                            }
                        }
                    }
                    Err(e) => self.banner_msg = Some((true, e)),
                }
            }
            Message::PromoteDnsEntry(kind, entry) => {
                let (list, label) = match kind {
                    DnsKind::Direct => (&mut self.settings.direct_dns, "直连 DNS"),
                    DnsKind::Proxy => (&mut self.settings.proxy_dns, "代理 DNS"),
                    DnsKind::Bootstrap => (&mut self.settings.bootstrap_dns, "节点/订阅 DNS"),
                };
                if list.first().is_some_and(|x| x == &entry) {
                    return;
                }
                if list.contains(&entry) {
                    list.retain(|x| x != &entry);
                    list.insert(0, entry);
                    self.save_settings_quiet();
                    self.banner_msg = Some((
                        false,
                        if self.is_connected() && self.settings.override_dns {
                            format!("已切换主用{label}，正在重新应用…")
                        } else {
                            format!("已切换主用{label}")
                        },
                    ));
                    if self.is_connected() && self.settings.override_dns {
                        if let Some(raw) = self.active_raw_yaml.clone() {
                            return self.start_connect(raw);
                        }
                    }
                }
            }
            Message::RemoveDnsEntry(kind, entry) => {
                let list = match kind {
                    DnsKind::Direct => &mut self.settings.direct_dns,
                    DnsKind::Proxy => &mut self.settings.proxy_dns,
                    DnsKind::Bootstrap => &mut self.settings.bootstrap_dns,
                };
                list.retain(|x| x != &entry);
                self.save_settings_quiet();
                if self.is_connected() && self.settings.override_dns {
                    if let Some(raw) = self.active_raw_yaml.clone() {
                        return self.start_connect(raw);
                    }
                }
            }
            Message::ToggleIpv6 => self.toggle_and_reconnect(|s| s.ipv6 = !s.ipv6),
            Message::ToggleAntiWebrtc => self.toggle_and_reconnect(|s| s.anti_webrtc = !s.anti_webrtc),
            Message::ToggleAntiDnsLeak => self.toggle_and_reconnect(|s| s.anti_dns_leak = !s.anti_dns_leak),
            Message::ToggleAntiIpLeak => self.toggle_and_reconnect(|s| s.anti_ip_leak = !s.anti_ip_leak),
            Message::ClearSystemProxy => {
                match t_core::win_net::clear_system_proxy() {
                    Ok(()) => {
                        self.system_proxy_warning = detect_system_proxy_warning();
                        self.banner_msg = Some((false, "已清除 Windows 系统代理残留".into()));
                    }
                    Err(e) => self.banner_msg = Some((true, e)),
                }
            }
            Message::RuleTestInputChanged(v) => {
                if v.trim().is_empty() {
                    self.rule_test_result = None;
                }
                self.rule_test_draft = v;
            }
            Message::RunRuleTest => {
                let res = t_core::global_rules::preview_rule_match(
                    &self.rule_test_draft,
                    &self.settings,
                );
                self.rule_test_result = Some(res);
            }
            Message::AcceptDisclaimer => {
                self.settings.disclaimer_accepted = true;
                self.disclaimer_preview_open = false;
                if !self.settings.onboarding_done && self.tutorial_step.is_none() {
                    self.tutorial_step = Some(0);
                }
                self.save_settings_quiet();
            }
            Message::DeclineDisclaimer => self.update(Message::ForceQuit),
            Message::OpenDisclaimerPreview => {
                self.disclaimer_preview_open = true;
            }
            Message::CloseDisclaimerPreview => {
                self.disclaimer_preview_open = false;
            }
            Message::ToggleLaunchOnStartup => {
                let next = !self.settings.launch_on_startup;
                #[cfg(windows)]
                {
                    match window_win::set_autostart_enabled(next) {
                        Ok(()) => {
                            self.settings.launch_on_startup = next;
                            self.save_settings_quiet();
                        }
                        Err(e) => {
                            self.banner_msg = Some((true, e));
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    self.settings.launch_on_startup = next;
                    self.save_settings_quiet();
                }
            }
            Message::OpenExternalUrl(url) => {
                #[cfg(windows)]
                window_win::open_external_url(url);
                #[cfg(not(windows))]
                spawn(async move { let _ = nsh_core::element::open_url(url).await; });
            }
            Message::SetTheme(theme) => {
                self.settings.theme = theme;
                self.save_settings_quiet();
            }
            Message::SetScale(value) => {
                self.settings.ui_scale_percent = value;
                self.save_settings_quiet();
                self.update(Message::Refit);
            }
            Message::ToggleThemeQuick => {
                let next = match self.settings.theme {
                    ThemeMode::Light => ThemeMode::Dark,
                    ThemeMode::Dark => ThemeMode::Light,
                };
                self.settings.theme = next;
                self.save_settings_quiet();
            }
            Message::CycleUiScale => {
                let next = match self.settings.ui_scale_percent {
                    None => Some(90),
                    Some(90) => Some(100),
                    Some(100) => Some(125),
                    _ => None,
                };
                self.settings.ui_scale_percent = next;
                self.save_settings_quiet();
                self.update(Message::Refit)
            }

            #[cfg(not(windows))]
            Message::InstallHelper | Message::UninstallHelper => {}
            #[cfg(windows)]
            Message::InstallHelper => {
                if self.helper_busy {
                    return;
                }
                let Ok(core) = locate_and_verify_core(&self.paths) else {
                    self.banner_msg = Some((true, "未找到已校验的 sing-box 内核".to_string()));
                    return;
                };
                let Some(helper_exe) = locate_helper_exe_in(&self.paths) else {
                    self.banner_msg = Some((true, "未找到同目录或内核目录的 T-helper.exe".to_string()));
                    return;
                };
                self.helper_busy = true;
                self.perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            t_core::win_net::install_helper_via_uac(&helper_exe, &core.path)
                                .map(|()| "T TUN 服务已安装并启动，后续开关免弹窗".to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("安装线程失败: {e}")))
                    },
                    Message::HelperOpDone,
                )
            }
            #[cfg(windows)]
            Message::UninstallHelper => {
                if self.helper_busy {
                    return;
                }
                let Some(helper_exe) = locate_helper_exe_in(&self.paths) else {
                    self.banner_msg = Some((true, "未找到同目录或内核目录的 T-helper.exe".to_string()));
                    return;
                };
                let need_stop = self.is_connected() || self.is_connecting();
                let engine = self.engine.clone();
                let operation = if need_stop {
                    self.new_connection_generation();
                    self.conn = ConnState::Disconnected;
                    Some(engine.reserve_tun_operation())
                } else {
                    None
                };
                self.helper_busy = true;
                self.perform(
                    async move {
                        if let Some(op) = operation {
                            engine.stop_reserved_tun(op).await;
                        }
                        tokio::task::spawn_blocking(move || {
                            t_core::win_net::uninstall_helper_via_uac(&helper_exe)
                                .map(|()| "已卸载 T TUN 权限服务".to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("卸载线程失败: {e}")))
                    },
                    Message::HelperOpDone,
                );
            }
            Message::HelperOpDone(res) => {
                self.helper_busy = false;
                self.refresh_helper_state_async();
                match res {
                    Ok(msg) => self.banner_msg = Some((false, msg)),
                    Err(e) => self.banner_msg = Some((true, e)),
                }
            }
            Message::CheckCoreUpdate => {
                if self.core_update_busy {
                    return;
                }
                self.core_update_busy = true;
                let paths = self.paths.clone();
                self.perform(
                    async move { check_latest_singbox(&paths).await },
                    Message::CoreUpdateChecked,
                );
            }
            Message::CoreUpdateChecked(res) => {
                self.core_update_busy = false;
                match res {
                    Ok(info) => {
                        if info.has_update {
                            self.banner_msg = Some((
                                false,
                                format!("发现 sing-box 新版本 {}（当前 {}）", info.latest_version, info.current_version),
                            ));
                            self.core_update_info = Some(info);
                        } else {
                            self.core_update_info = None;
                            self.banner_msg = Some((
                                false,
                                format!("sing-box 内核已是最新版（{}）", info.current_version),
                            ));
                        }
                    }
                    Err(e) => self.banner_msg = Some((true, e)),
                }
            }
            Message::InstallCoreUpdate => {
                if self.core_update_busy {
                    return;
                }
                let Some(info) = self.core_update_info.clone() else {
                    return;
                };
                let need_stop = self.is_connected() || self.is_connecting();
                let engine = self.engine.clone();
                let operation = if need_stop {
                    self.new_connection_generation();
                    self.conn = ConnState::Disconnected;
                    Some(engine.reserve_tun_operation())
                } else {
                    None
                };
                self.core_update_busy = true;
                let paths = self.paths.clone();
                self.perform(
                    async move {
                        if let Some(op) = operation {
                            engine.stop_reserved_tun(op).await;
                        }
                        download_and_install_singbox(&paths, &info).await
                    },
                    Message::CoreUpdateInstalled,
                );
            }
            Message::CoreUpdateInstalled(res) => {
                self.core_update_busy = false;
                match res {
                    Ok(ver) => {
                        self.core_ver_display = ver.clone();
                        self.core_update_info = None;
                        self.banner_msg = Some((false, format!("sing-box 内核已更新至 {ver}")));
                        #[cfg(windows)]
                        if !matches!(self.helper_state, HelperServiceState::NotInstalled) {
                            let paths = self.paths.clone();
                            self.perform(
                                async move {
                                    tokio::task::spawn_blocking(move || {
                                        if let (Ok(core), Some(helper_exe)) = (
                                            locate_and_verify_core(&paths),
                                            locate_helper_exe_in(&paths),
                                        ) {
                                            let _ = t_core::win_net::install_helper_via_uac(
                                                &helper_exe,
                                                &core.path,
                                            );
                                        }
                                        (query_helper_state(), detect_system_proxy_warning())
                                    })
                                    .await
                                    .unwrap_or((HelperServiceState::NotInstalled, None))
                                },
                                |(s, w)| Message::HelperStateRefreshed(s, w),
                            );
                        }
                    }
                    Err(e) => self.banner_msg = Some((true, e)),
                }
            }

            Message::TrafficPollTick => {
                #[cfg(target_os = "android")]
                if self.is_connected() && self.engine.vpn_revoked_by_system() {
                    self.start_disconnect();
                    self.banner_msg = Some((false, "系统已断开 VPN 连接".into()));
                    return;
                }
                if !self.is_connected() || self.traffic_pending {
                    return;
                }
                // Only poll active connections when Connections pane or ConnHistory modal is visible.
                if self.visible
                    && (self.pane == ActivePane::Connections
                        || self.settings_modal == Some(SettingsModal::ConnHistory))
                {
                    self.refresh_connections();
                }
                self.traffic_pending = true;
                let generation = self.connect_gen;
                let engine = self.engine.clone();
                self.perform(
                    async move {
                        let sample = engine.read_one_traffic_sample().await;
                        let alive = if sample.is_some() {
                            true
                        } else {
                            engine.is_core_alive().await
                        };
                        (sample, alive)
                    },
                    move |(sample, alive)| Message::TrafficSampleReady(generation, sample, alive),
                )
            }
            Message::TrafficSampleReady(generation, maybe_sample, alive) => {
                if generation != self.connect_gen {
                    return;
                }
                self.traffic_pending = false;
                if !self.is_connected() {
                    return;
                }
                let lost = missed_health_check(&mut self.traffic_miss_count, alive || maybe_sample.is_some());
                if let Some(sample) = maybe_sample {
                    self.net_fp_tick = self.net_fp_tick.wrapping_add(1);
                    if !self.net_fp_pending && self.net_fp_tick % 5 == 0 {
                        self.net_fp_pending = true;
                        self.perform(
                            async move {
                                tokio::task::spawn_blocking(
                                    t_core::win_net::current_network_fingerprint,
                                )
                                .await
                                .unwrap_or(0)
                            },
                            Message::NetworkFingerprintChecked,
                        );
                    }
                    self.speed_down_bps = sample.down_bytes_per_sec;
                    self.speed_up_bps = sample.up_bytes_per_sec;
                    self.total_down_bytes = self
                        .total_down_bytes
                        .saturating_add(sample.down_bytes_per_sec);
                    self.total_up_bytes =
                        self.total_up_bytes.saturating_add(sample.up_bytes_per_sec);
                    if self.speed_history.len() >= 24 {
                        self.speed_history.pop_front();
                    }
                    self.speed_history.push_back(sample.down_bytes_per_sec);
                } else if lost {
                    self.traffic_pending = false;
                    self.settle_mode_preference();
                    self.new_connection_generation();
                    if self.settings.kill_switch {
                        self.kill_switch_engaged = true;
                        self.banner_msg = Some((true, "已触发断流保护（已阻断非局域网出站流量）".to_string()));
                    }
                    self.conn = ConnState::Error(
                        "sing-box 内核意外退出，已清理并释放 TUN 网卡".to_string(),
                    );
                    self.speed_down_bps = 0;
                    self.speed_up_bps = 0;
                    self.connections.clear();
                    self.dns_logs.clear();
                    for item in &mut self.connection_history {
                        item.active = false;
                    }
                    for v in self.speed_history.iter_mut() {
                        *v = 0;
                    }

                    // Actively tear down any hung core/Wintun & flush Windows DNS cache!
                    let engine = self.engine.clone();
                    let operation = engine.reserve_tun_operation();
                    let engage_ks = self.settings.kill_switch;
                    return self.perform(
                        async move {
                            engine.stop_reserved_tun(operation).await;
                            if engage_ks {
                                let _ = engine.set_helper_killswitch(true).await;
                            }
                        },
                        |_| Message::DisconnectDone,
                    );
                }
            }
            Message::Noop => {}
        }
    }
    fn new_connection_generation(&mut self) {
        self.applying_providers = false;
        self.batch_probe.invalidate();
        self.node_switch = NodeSwitch::default();
        self.connect_gen = self.connect_gen.wrapping_add(1);
    }

    fn probe_active_node(&mut self) {
        if self.settings.mode == ProxyMode::Direct || self.testing_delays() { return; }
        let Some(node_name) = self.active_node().map(|n| n.name.clone()) else { return };
        self.probe_id = self.probe_id.wrapping_add(1);
        let probe_id = self.probe_id;
        let gen_id = self.connect_gen;
        let engine = self.engine.clone();
        let operation = engine.current_operation();
        self.perform(async move {
            let delay = engine.test_single_node_delay(operation, &node_name).await;
            (node_name, delay)
        }, move |(node_name, delay)| Message::ActiveNodeProbeDone { gen_id, probe_id, node_name, delay });
    }

    fn start_connect(&mut self, raw_yaml: Arc<String>) {
        self.start_connect_internal(raw_yaml, true)
    }

    fn settle_mode_preference(&mut self) {
        let requested = self.mode_request.take();
        if let Some(mode) = self.queued_mode.take().or(requested) {
            self.settings.mode = mode;
            self.save_settings_quiet();
        }
    }

    fn start_connect_internal(&mut self, raw_yaml: Arc<String>, allow_uac: bool) {
        self.settle_mode_preference();
        self.traffic_pending = false;
        self.new_connection_generation();
        let gen_id = self.connect_gen;
        self.system_proxy_warning = detect_system_proxy_warning();
        self.conn = ConnState::Connecting;
        if self.banner_msg.as_ref().is_some_and(|(is_err, _)| *is_err) {
            self.banner_msg = None;
        }
        self.speed_down_bps = 0;
        self.speed_up_bps = 0;
        self.total_down_bytes = 0;
        self.total_up_bytes = 0;

        let disengage_ks = std::mem::take(&mut self.kill_switch_engaged);
        let keep_ks_on_fail = disengage_ks && self.settings.kill_switch;
        let engine = self.engine.clone();
        let settings = self.settings.clone();
        let operation = engine.reserve_tun_operation();
        self.perform(
            async move {
                if disengage_ks {
                    let _ = engine.set_helper_killswitch(false).await;
                }
                let res = engine
                    .start_reserved_tun(operation, &raw_yaml, &settings, allow_uac)
                    .await
                    .map(|s| s.core_version);
                let reengaged_ks = if res.is_err()
                    && keep_ks_on_fail
                    && engine.current_operation() == operation
                {
                    engine.set_helper_killswitch(true).await.is_ok()
                } else {
                    false
                };
                (res, reengaged_ks)
            },
            move |(result, reengaged_ks)| Message::ConnectDone {
                gen_id,
                result,
                reengaged_ks,
            },
        )
    }

    fn start_disconnect(&mut self) {
        self.settle_mode_preference();
        self.traffic_pending = false;
        self.new_connection_generation();
        self.conn = ConnState::Disconnected;
        if self.settings.last_connected {
            self.settings.last_connected = false;
            self.save_settings_quiet();
        }
        self.speed_down_bps = 0;
        self.speed_up_bps = 0;
        self.connections.clear();
        self.dns_logs.clear();
        for item in &mut self.connection_history {
            item.active = false;
        }
        for v in self.speed_history.iter_mut() {
            *v = 0;
        }

        let engine = self.engine.clone();
        let operation = engine.reserve_tun_operation();
        self.perform(
            async move {
                engine.stop_reserved_tun(operation).await;
            },
            |_| Message::DisconnectDone,
        )
    }

    fn next_selection(&mut self) -> u64 {
        self.pending_profile = None;
        self.profile_epoch.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    fn begin_import(&mut self) {
        self.importing_busy = true;
        self.import_epoch = self.next_selection();
    }

    fn import_error(&mut self, err: String) {
        self.importing_busy = false;
        if self.import_epoch == self.profile_epoch.load(Ordering::Relaxed) {
            self.banner_msg = Some((true, err));
        }
        self.kick_next_queued_refresh();
    }

    fn kick_next_queued_refresh(&mut self) {
        if !self.importing_busy {
            if let Some((next_id, next_url)) = self.refresh_queue.pop_front() {
                self.update(Message::RefreshUrlProfile(next_id, next_url));
            }
        }
    }

    fn refresh_dns_logs_async(&self) {
        let paths = self.paths.clone();
        self.perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    t_core::engine::read_recent_dns_logs(&paths)
                })
                .await
                .unwrap_or_default()
            },
            Message::DnsLogsLoaded,
        );
    }

    fn refresh_helper_state_async(&self) {
        self.perform(
            async move {
                tokio::task::spawn_blocking(|| (query_helper_state(), detect_system_proxy_warning()))
                    .await
                    .unwrap_or((HelperServiceState::NotInstalled, None))
            },
            |(state, warn)| Message::HelperStateRefreshed(state, warn),
        );
    }

    fn refresh_busy(&self) -> bool {
        self.quitting || self.loading_initial || self.importing_busy || self.pending_profile.is_some()
            || self.is_connecting() || self.testing_delays() || self.applying_providers
            || self.node_switch.writing.is_some() || self.mode_request.is_some()
    }

    pub(super) fn next_refresh(&self) -> Option<Refresh> {
        if self.refresh_in_flight || self.refresh_busy() { return None; }
        profile_work::earliest_refresh(&self.profiles, self.settings.active_profile_id.as_deref(),
            self.providers_due, &self.subscription_retry, self.settings.auto_refresh_hours)
    }

    fn toggle_and_reconnect(&mut self, mutate: impl FnOnce(&mut t_core::config::AppSettings)) {
        mutate(&mut self.settings);
        self.save_settings_quiet();
        if self.is_connected() || self.is_connecting() {
            if let Some(raw) = self.active_raw_yaml.clone() {
                self.start_connect(raw);
            }
        }
    }

    fn refresh_connections(&mut self) {
        if self.connections_in_flight || !self.is_connected() {
            return;
        }
        self.connections_in_flight = true;
        let generation = self.connect_gen;
        let engine = self.engine.clone();
        self.perform(
            async move { engine.list_connections().await },
            move |res| Message::ConnectionsLoaded(generation, res),
        );
    }

    fn add_user_rule(&mut self, raw: &str, to_proxy: bool) -> bool {
        match t_core::global_rules::normalize_direct_entry(raw) {
            Ok(entry) => {
                let (target_list, other_list, label) = if to_proxy {
                    (&mut self.settings.proxy_rules, &mut self.settings.direct_rules, "代理")
                } else {
                    (&mut self.settings.direct_rules, &mut self.settings.proxy_rules, "直连")
                };
                other_list.retain(|x| x != &entry);
                if target_list.contains(&entry) {
                    self.banner_msg = Some((false, format!("该{label}地址已存在")));
                    return false;
                }
                target_list.push(entry);
                self.save_settings_quiet();
                self.banner_msg = Some((
                    false,
                    if self.is_connected() {
                        format!("已加入{label}规则，正在重新应用…")
                    } else {
                        format!("已加入{label}规则")
                    },
                ));
                true
            }
            Err(e) => {
                self.banner_msg = Some((true, e));
                false
            }
        }
    }

    fn start_scheduled_refresh(&mut self, task: Refresh) {
        if self.next_refresh().as_ref() != Some(&task) { return; }
        let Some(meta) = self.profiles.iter().find(|p| p.id == task.id).cloned() else { return };
        let epoch = self.profile_epoch.load(Ordering::Relaxed);
        let engine = self.engine.clone();
        let selected = self.settings.selected_node.clone();
        self.refresh_in_flight = true;
        self.perform(profile_work::refresh(engine, meta, task.kind, selected),
            move |r| Message::RefreshPrepared(epoch, task, r));
    }

    fn defer_refresh(&mut self, task: &Refresh) {
        let now = now_epoch_secs();
        match task.kind {
            RefreshKind::Subscription => { self.subscription_retry.insert(task.id.clone(), now + 15 * 60); }
            RefreshKind::Providers => self.providers_due = Some(now + 60),
        }
    }

    fn publish_scheduled(&mut self, task: Refresh, import: PreparedImport) {
        let active = self.settings.active_profile_id.as_ref() == Some(&task.id);
        let changed = active && self.active_raw_yaml.as_ref() != Some(&import.profile.raw);
        if import.staged.publish().is_err() {
            self.defer_refresh(&task);
            self.banner_msg = Some((true, "订阅更新未能保存，稍后重试".into()));
            return;
        } else {
            if active { self.providers_due = import.profile.next_refresh; }
            if task.kind == RefreshKind::Subscription { self.subscription_retry.remove(&task.id); }
            // The quota can change independently of the actual node list.
            if let Some(slot) = self.profiles.iter_mut().find(|p| p.id == task.id) {
                let mut next_meta = import.meta;
                if slot.custom_name {
                    next_meta.name = slot.name.clone();
                    next_meta.custom_name = true;
                }
                if *slot != next_meta {
                    *slot = next_meta;
                    if self.paths.save_profiles_index(&self.profiles).is_err() {
                        self.banner_msg = Some((true, "订阅信息保存失败".into()));
                    }
                }
            }
        }
        if !changed { return; }
        // Do not navigate, clear search or restart TUN on a scheduled update.
        self.batch_probe.invalidate();
        self.probe_id = self.probe_id.wrapping_add(1);
        self.nodes = import.profile.nodes;
        self.settings.selected_node = import.profile.selected;
        self.active_raw_yaml = Some(import.profile.raw);
        self.save_settings_quiet();
    }

    fn prepare_import(&self, id: Option<String>, title: Option<String>, source: ProfileSource, input: ImportInput) {
        let paths = self.paths.clone();
        let selected = self.settings.selected_node.clone();
        let epoch = self.import_epoch;
        self.perform(async move {
            tokio::task::spawn_blocking(move || profile_work::prepare(paths, input, selected, id, title, source))
                .await.map_err(|_| "订阅解析任务未完成".to_owned())?
        }, move |r| Message::ProfilePrepared(epoch, r));
    }

    fn activate_profile(&mut self, id: String) {
        let epoch = self.next_selection();
        self.pending_profile = Some(id.clone());
        let paths = self.paths.clone();
        let queue = self.activation_queue.clone();
        let latest = self.profile_epoch.clone();
        let target = id.clone();
        self.perform(async move {
            let _turn = queue.lock().await;
            if latest.load(Ordering::Relaxed) != epoch { return None; }
            Some(tokio::task::spawn_blocking(move || LoadedProfile::read(&paths, &target))
                .await.unwrap_or_else(|_| Err("配置加载任务未完成".into())))
        }, move |r| r.map_or(Message::Noop, |result| Message::Activated(epoch, id, result)));
    }

    fn apply_profile(&mut self, id: String, profile: LoadedProfile) {
        let reload = self.is_connected() || self.is_connecting();
        self.batch_probe.invalidate();
        self.loading_initial = false;
        self.settings.active_profile_id = Some(id);
        self.settings.selected_node = profile.selected;
        self.nodes = profile.nodes;
        self.active_raw_yaml = Some(profile.raw.clone());
        self.providers_due = profile.next_refresh;
        self.node_query.clear();
        self.sort_by_delay = false;
        self.save_settings_quiet();
        if self.pane == ActivePane::Import { self.pane = ActivePane::Nodes; }
        self.banner_msg = None;
        if reload { self.start_connect(profile.raw); }
    }

    fn publish_import(&mut self, epoch: u64, import: PreparedImport) {
        let id = import.meta.id.clone();
        if import.refresh && !self.profiles.iter().any(|p| p.id == id) {
            self.kick_next_queued_refresh();
            return;
        }
        if let Err(e) = import.staged.publish() { return self.import_error(e); }
        self.subscription_retry.remove(&id);
        let mut next_meta = import.meta;
        if let Some(slot) = self.profiles.iter_mut().find(|p| p.id == id) {
            if slot.custom_name {
                next_meta.name = slot.name.clone();
                next_meta.custom_name = true;
            }
            *slot = next_meta.clone();
        } else {
            self.profiles.insert(0, next_meta.clone());
        }
        let title = next_meta.name.clone();
        let count = next_meta.node_count;
        if let Err(e) = self.paths.save_profiles_index(&self.profiles) { return self.import_error(e); }
        let current = self.profile_epoch.load(Ordering::Relaxed) == epoch;
        let activating_same = self.pending_profile.as_ref() == Some(&id);
        if !current && !activating_same &&
            !(self.pending_profile.is_none() && self.settings.active_profile_id.as_ref() == Some(&id))
        {
            self.kick_next_queued_refresh();
            return;
        }
        if activating_same { self.next_selection(); }
        let is_plaintext_http = self.profiles.iter().any(|p| {
            p.id == id
                && matches!(&p.source, ProfileSource::Url { url } if url.trim_start().to_ascii_lowercase().starts_with("http://"))
        });
        let http_warn = if is_plaintext_http {
            "（注意：明文 HTTP 订阅建议改用 HTTPS）"
        } else {
            ""
        };
        if import.refresh && !activating_same {
            let active = self.settings.active_profile_id.as_ref() == Some(&id);
            if !active || self.active_raw_yaml.as_ref() == Some(&import.profile.raw) {
                if active { self.providers_due = import.profile.next_refresh; }
                self.banner_msg = Some((is_plaintext_http, if import.unavailable > 0 {
                    format!("已保留可用缓存，{} 个来源暂不可用{http_warn}", import.unavailable)
                } else { format!("已更新「{title}」，共 {count} 个节点{http_warn}") }));
                self.kick_next_queued_refresh();
                return;
            }
        }
        let reload = self.is_connected() || self.is_connecting();
        self.apply_profile(id, import.profile);
        self.url_draft.clear();
        self.banner_msg = Some((is_plaintext_http, if import.unavailable > 0 {
            format!("已载入 {count} 个节点，{} 个来源暂不可用，已保留可用缓存{http_warn}", import.unavailable)
        } else if reload { format!("已更新「{title}」（{count} 个节点），正在重载连接…{http_warn}") }
            else { format!("已导入「{title}」，共 {count} 个节点{http_warn}") }));
        self.kick_next_queued_refresh();
    }

    pub fn active_node_probe_banner(&self) -> Option<String> {
        if self.settings.mode == ProxyMode::Direct || self.testing_delays() {
            return None;
        }
        let active = self.active_node()?;
        let error = active.delay_error?;
        let total = self.nodes.len();
        let alive = self.nodes.iter().filter(|n| n.delay_ms.is_some()).count();
        let status = error.label_zh();
        if alive > 0 {
            Some(format!("{alive}/{total} 测速通过 · 当前节点测速{status}，可切换节点"))
        } else if self.nodes.iter().all(|n| n.delay_error.is_some()) {
            let all_timed_out = self.nodes.iter().all(|n| n.delay_error == Some(DelayError::TimedOut));
            let status = if all_timed_out { "超时" } else { "失败" };
            Some(format!("所有节点测速{status}，请检查网络或更新订阅"))
        } else {
            Some(format!("当前节点测速{status}，可切换其他节点或重新测速"))
        }
    }
}
fn display_plan(pref: Option<u16>) -> crate::window_plan::DisplayPlan {
    #[cfg(windows)]
    let (monitor, scale) = (
        window_win::t_monitor(),
        window_win::read_windows_text_scale_percent(),
    );
    #[cfg(target_os = "macos")]
    let (monitor, scale) = (nsh_core::element::desktop::displays().iter().find(|d| d.primary)
        .map(mac_monitor).unwrap_or_else(crate::window_plan::MonitorMetrics::fallback_1080p), 100);
    #[cfg(not(any(windows, target_os = "macos")))]
    let (monitor, scale) = (crate::window_plan::MonitorMetrics::fallback_1080p(), 100);
    crate::window_plan::plan_for_monitor(monitor, scale, pref)
}

#[cfg(target_os = "macos")]
fn mac_monitor(display: &nsh_core::desktop::Display) -> crate::window_plan::MonitorMetrics {
    let scale = display.scale_factor;
    let pixels = |points: nsh_core::Points| (points.0 * scale).round() as i32;
    let work = display.visible_bounds;
    crate::window_plan::MonitorMetrics {
        phys_w: pixels(display.bounds.size.width),
        phys_h: pixels(display.bounds.size.height),
        work_left: pixels(work.origin.x),
        work_top: pixels(work.origin.y),
        work_w: pixels(work.size.width),
        work_h: pixels(work.size.height),
        dpi: (scale * 96.0).round() as u32,
    }
}


#[cfg(test)]
mod batch_tests {
    use super::{BatchProbe, NodeSwitch, missed_health_check};

    #[test]
    fn switching_keeps_only_latest_click_including_return_to_original() {
        let mut state = NodeSwitch::default();
        assert!(!state.request("a", "a", false));
        assert!(state.request("b", "a", false));
        assert!(!state.request("c", "a", false));
        assert!(!state.request("d", "a", false));
        assert_eq!(state.desired(), Some("d"));
        assert!(!state.request("b", "a", false));
        assert!(state.queued.is_none());
        assert!(!state.request("a", "a", false));
        assert_eq!(state.queued.as_deref(), Some("a"));
        assert_eq!(state.writing.as_deref(), Some("b"));
    }

    #[test]
    fn clicks_during_connect_wait_for_controller() {
        let mut state = NodeSwitch::default();
        assert!(!state.request("b", "a", true));
        assert!(!state.request("c", "a", true));
        assert!(state.writing.is_none());
        assert_eq!(state.queued.take().as_deref(), Some("c"));
        assert!(state.request("c", "a", false));
    }

    #[test]
    fn health_requires_consecutive_misses_even_without_traffic() {
        let mut n = 0;
        for healthy in [false, false, true, false, true, false, false] {
            assert!(!missed_health_check(&mut n, healthy));
        }
        assert!(missed_health_check(&mut n, false));
        assert!(!missed_health_check(&mut n, true));
        assert_eq!(n, 0);
    }


    #[tokio::test]
    async fn stale_completion_cannot_finish_a_replacement_batch() {
        let mut batch = BatchProbe::default();
        let (old, cancelled) = batch.start().unwrap();
        assert!(batch.start().is_none());
        assert!(batch.accept(old, 4));
        assert_eq!(batch.completed, 4);
        batch.invalidate();
        assert!(cancelled.await.is_err());
        assert!(!batch.accept(old, 2));
        assert!(!batch.finish(old));
        let (new, mut live) = batch.start().unwrap();
        assert!(!batch.finish(old));
        assert!(!batch.accept(old, 5));
        assert_eq!(batch.completed, 0);
        assert!(matches!(live.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)));
        assert!(batch.finish(new));
        assert!(!batch.finish(new));
    }
}
