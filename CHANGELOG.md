# T v0.3.7

Windows x64 轻量级纯 TUN 网络代理客户端（修复直连/内网域名本地 DNS 路由、WFP 冲突自动诊断与超长 DNS 标签截断布局）。

## v0.3.7 核心更新

- **修复直连规则与内网域名走非本地 DNS 的问题**：
  - 检测到物理网卡本地 DNS 时，用户配置的「直连地址 / 域名（`direct_rules`）」及常见内网后缀（`local`、`lan`、`home.arpa`、`internal`、`intranet`、`corp`、`localdomain`）强制走物理网卡本地 UDP DNS（`dns-local`），即便配置了自定义公网直连 DoH/QUIC DNS 也不影响企业内网/分域解析；
  - 将 `direct_rules` 与内网后缀 DNS 规则优先级提升至 `clash_mode: "direct"` 与 `clash_mode: "global"` 之前，与路由规则优先级保持一致。
- **Windows IPv6 探测加固与第三方 WFP 代理冲突自动检测**：
  - `has_operational_ipv6()` 收紧为仅识别优选全局单播 IPv6（`2000::/3` + `IpDadStatePreferred`），避免未连接虚拟网卡的静态 ULA 地址（如 `fd00::/8`）在纯 IPv4 环境下误触发 Wintun 双栈绑定；
  - 新增本地 `IP_UNICAST_IF`（`WSAEADDRNOTAVAIL` / 错误 `10049`）与内核日志冲突检测，集成至「环境冲突体检」及连接后节点探测失败提示，精准定位 AdGuard VPN 等第三方 WFP 重定向冲突。
- **修复超长 DNS / 规则标签遮挡删除按钮**：
  - 为主用/非主用 DNS 标签与可删除规则标签增加最大宽度约束、视觉截断（`…`）及悬停完整地址 Tooltip，固定右侧 `×` 删除按钮永不溢出裁切。

---

# T v0.3.6

Windows x64 轻量级纯 TUN 网络代理客户端（全面根治代理与自定义 DoH/QUIC DNS 绕过，新增独立节点/订阅 DNS 与切网自动恢复）。

## v0.3.6 核心更新

- **彻底根治双栈 IPv6 与 Windows SMHNR 导致的代理/DNS 绕过**：
  - 自动探测宿主机有效 IPv6 状态（`has_operational_ipv6`）：双栈 Windows 下 Wintun 绑定双栈地址并在未开 IPv6 代理时拒绝 `2000::/3`，彻底阻断 IPv6 流量与 IPv6 DNS 绕过代理；纯 IPv4 宿主机仅绑定 IPv4 避免启动报错；
  - Windows TUN 始终启用 `strict_route: true` 并补充 `port: [53] -> hijack-dns` 兜底，封堵 Windows 多宿主 DNS 绕过 53 端口；
  - 内置 `use-application-dns.net` 等浏览器 DoH 探针 `NXDOMAIN` 拦截；启用「覆写 DNS」且配置自定义 DNS 后，拦截应用层 853 与常见公共 DoH 域名 443 绕过，确保浏览器真正走内核配置的 DoH/QUIC/H3 DNS。
- **自定义 DoH / QUIC / H3 DNS 全面生效与独立「节点 / 订阅 DNS」**：
  - 开启「覆写 DNS」并配置自定义代理 DNS 时，自动由该代理 DNS 直接接管海外 `A`/`AAAA` 解析（不再被 `Fake-IP` 截胡）；
  - 新增独立的第 3 组 **「节点 / 订阅 DNS」**（`dns-node`，用于 `route.default_domain_resolver` 与可选订阅域名解析），与直连/代理 DNS 完全解耦；
  - 解除 `geosite-cn` / `geoip-cn` 对「全局分流规则」开关的硬绑定，内置 `.cn` 直连 DNS 规则；本地 UDP 引导自动过滤易被污染的海外公网 DNS 并支持 PPPoE / 5G WWAN 网卡探测。
- **切网自动恢复与交互完善**：
  - 连接中切换 Wi-Fi / 手机热点导致网关 DNS IP 变更时，自动无 UAC 静默重连并刷新新网卡 DNS 与 IPv6 状态；
  - 「管理 DNS 服务器」弹窗支持点击非主用标签一键切换为主用，自动迁移旧版 `overseas_dns` / `custom_dns` 配置，优化诊断日志脱敏保留真实 DoH/QUIC 报错。

---

# T v0.3.5

Windows x64 轻量级纯 TUN 网络代理客户端（长连接稳定性全面加固，解决运行一段时间后变慢或无响应问题）。

## v0.3.5 核心更新

- **解决 Windows 长连接变慢/无响应问题**：
  - 默认 TUN 协议栈恢复为纯用户态 **`gVisor`**，规避 Windows `system` 栈长时间运行后的内核 TCP 重定向死锁与 Socket 耗尽（设置页仍支持手动切换 `gVisor` / `Mixed` / `System`）；
  - 关闭 `cache_file.store_fakeip` 磁盘落盘（保留 `.srs` 规则集缓存），消除 Windows 下 Fake-IP 频繁 `bbolt fsync` 与 Defender 实时扫描导致的全局写锁卡顿；
  - 为所有代理出站及 `direct` 增加 `connect_timeout: "5s"`，`udp_timeout` 收紧至 `45s`，`anytls` 显式配置 30 秒空闲会话清理，防止半开死链与僵死会话阻塞连接池；
  - `sing-box` 进程 `GOMEMLIMIT` 由 `256MiB` 提升至 `512MiB`，消除长会话下的 Go GC 抖动；
  - 检测到网卡切换或系统休眠唤醒时自动清理旧的半开代理连接并刷新系统 DNS 缓存，避免恢复后页面假死。

---

# T v0.3.4

Windows x64 轻量级纯 TUN 网络代理客户端（修复 Windows DHCP 卡顿及 QUIC / DoH / H3 自定义 DNS 生效问题）。

## v0.3.4 核心更新

- **彻底消除 Windows `type: "dhcp"` 延迟与卡顿**：
  - 连接与测速时通过 Windows `GetAdaptersAddresses` 直接读取主用物理网卡真实 DNS IP（未检测到时回退 `223.5.5.5`），改用直连 IP UDP 传输替代 `sing-box 1.12` 的 `type: "dhcp"`（避免 UDP/68 `DHCPINFORM` 广播超时与双 `dhcp` 实例冲突）；
  - 将 `Fake-IP` 模式下的 `HTTPS`/`SVCB` 0ms 拦截规则后移至 `geosite-cn` 与直连规则之后，保持国内站点完整 HTTP/3 支持。
- **全面修复 QUIC（DoQ）/ DoH / H3 自定义 DNS**：
  - 域名型直连 DoH/DoQ/H3 通过直连 IP UDP `dns-local` 快速引导，消除 `dhcp` 引导失败；
  - 域名型代理 DoH/DoQ/H3 自动通过经 `PROXY` 隧道的 `dns-proxy-bootstrap`（`tcp://1.1.1.1`）解析自身域名，彻底避免国内本地 DNS 污染导致握手失败；
  - 新增 `h3://`（HTTP/3 DoH）协议支持，保留 DoH URL 查询参数，并新增真实 `sing-box.exe check` 校验覆盖 `quic://` / `https://` / `h3://` 配置。
- **DNS 管理交互优化**：
  - 新添加或重新输入的 DNS 自动置顶为主用项（索引 0）并高亮显示 `主用 · ...`，立即生效；
  - `Fake-IP` 模式下配置自定义代理 DNS 时，占位符明确提示 `Fake-IP 优先 / 备用: <地址>`。

---

# T v0.3.3

Windows x64 轻量级纯 TUN 网络代理客户端（防 DNS 泄露低延迟优化 + 实时显示当前生效 DNS）。

## v0.3.3 核心更新

- **防 DNS 泄露低延迟优化（方案 B）**：
  - `Fake-IP` 模式下新增 `query_type: ["HTTPS", "SVCB"]` 本地 0ms `predefined NOERROR` 拦截，既杜绝浏览器 ECH / HTTP3 DNS 记录泄露，又消除穿透上游 `dns-proxy` 带来的额外连接延迟；
  - `Fake-IP` 模式下开启「防 DNS 泄露」不再强制将 `dns-proxy` 改写为慢速 `tcp://1.1.1.1`（`A`/`AAAA` 已由本地 `dns-fakeip` 0ms 接管，同时保留 DoT 853 拦截、DoH QUIC 443 拦截及公网 DoH 域名/IP 走代理），解决开启防 DNS 泄露后节点延迟变高的问题；
  - `RedirHost` 模式下开启「防 DNS 泄露」且未自定义代理 DNS 时，仍自动走 `tcp://1.1.1.1` 经代理隧道解析，兼顾防泄露与纯 TCP 节点兼容性。
- **管理 DNS 弹窗直观展示当前生效 DNS**：
  - 新增 Windows 物理网卡 DHCP DNS 探测（`GetAdaptersAddresses`，自动过滤虚拟/TUN 网卡）；
  - 将「管理直连 / 代理 DNS」输入框占位符从静态示例调整为实时显示当前实际生效的直连与代理 DNS（如 `当前: DHCP (192.168.1.1)`、`当前: Fake-IP + 192.168.1.1`、`当前: tcp://1.1.1.1 (防泄露)` 或已生效的自定义 DNS），随设置开关与条目增删自动更新。

---

# T v0.3.2

Windows x64 轻量级纯 TUN 网络代理客户端（System 协议栈 + DHCP 本地 DNS + 全面核验修复与安全加固版）。

## v0.3.2 核心更新

- **TUN 与 DNS 体验优化**：
  - Windows 默认切换为 **`System` 系统协议栈 + 统一 1500 标准 MTU**，移除 `route_exclude_address` 中冲突的私网段，局域网流量由 `ip_is_private` 规则直连；
  - 默认 DNS 全面切换为物理网卡 **`dhcp`**（零回环、支持内网域名），修复「覆写 DNS」开关未生效问题；开启「防 DNS 泄露」时自动经代理隧道解析海外 DNS；
  - 延迟探测改用轻量 HTTP 204、协议嗅探超时优化至 `100ms`，未连接测速强制使用 RedirHost 避免生成冗余 Fake-IP 状态。
- **规则、防泄露与安全加固**：
  - 调整用户置顶直连/代理规则优先级至 `ip_is_private` 与全局模式之前，支持强制代理私网段；补全 `anti_webrtc`（`stun`/`turn`）与 `anti_dns_leak`（公网 DNS IP 与 DoH QUIC 阻断）；
  - 分别跟踪 `geosite-cn` / `geoip-cn` 规则集状态，补充 `icloud`、`apple_cn` 及 `anthropic` QUIC 规则映射；
  - 加固 `T-helper` 提权 JSON 校验：升级为全树大小写不敏感键名检查、拒绝同级重复键并重新序列化规范 JSON 落盘，同时为回环 HTTP 监听增加 32 并发连接上限。
- **客户端与发布包修复**：
  - 修复已连接状态下订阅定时自动刷新触发 `reload_providers` 失败死循环的问题，更新落盘后按需无 UAC 静默重连；
  - 修复 Kill Switch 触发后重连失败未自动恢复 WFP 断流保护的问题；
  - 连接页移除 sing-box 不支持的 `/dns/query` 查询框，改为实时展示脱敏后的内核警告与诊断日志；修复被异常加密的便携版 `data/README.txt` 及本地 `.json` 导入文案。

---

# T v0.3.1

Windows x64 轻量级纯 TUN 网络代理客户端（速率优化、全量逻辑审计修复与安全加固版）。

## v0.3.1 核心更新

- **吞吐与延迟全面提速**：
  - Windows 默认采用 **`System` 系统协议栈 + `Fake-IP`** 与统一 **1500 标准 MTU**（支持 `System` / `Mixed` / `gVisor` 切换，`udp_timeout: 2m` 加速空闲 UDP NAT 回收），千兆宽带下跑满带宽且网页首包零等待；
  - 默认直连与兜底 DNS 采用本地物理网卡 **`dhcp`**（零回环、兼容内网域名，支持在设置页按需覆写自定义直连/代理 DNS，开启「防 DNS 泄露」时自动经代理隧道解析海外 DNS）；
  - `sing-box` Go GC 调优至 `GOMEMLIMIT=256MiB` / `GOGC=100`，消除高速下载抖动；
  - 自动合并路由表中相邻同类规则（`coalesce_route_rules`），开启 `dns.independent_cache`、全代理出站 `udp_fragment` 及按需 `tcp_fast_open`。
- **sing-box 1.12+ 规则与订阅解析修复**：
  - 修复直连模式实时切换至规则模式失效的问题；修复 IPv6 + Fake-IP 被 `fc00::/7` 排除导致直连的问题；
  - 补全 `AND` 逻辑规则（22 条 QUIC 防泄漏规则）、`DOMAIN-REGEX`、`RULE-SET`（`ads` / `cn_domain` / `cn_ip`）、`GEOIP` / `GEOSITE` 翻译与顺序修正；
  - 修复 Hysteria2/Trojan 含冒号密码截断、传统 `ss://` 带 `?plugin=` 解析失败、空 `reality-opts` / `obfs: none` / `client-fingerprint: none` 非法 JSON 边缘情况，新增 SOCKS5/HTTP 出站支持。
- **提权服务、WFP 断流与安全加固**：
  - 消除 `TTunHelper` 提权配置 TOCTOU 与路径校验绕过（校验后落盘至 `SYSTEM` 专属配置）；收紧 Named Pipe SDDL 为 `GRGW` 并限制并发线程数；
  - WFP 断流保护放行 DHCP / CGNAT / IPv6 ULA、强制校验 `sing-box.exe` AppID，并在 `T.exe` 异常退出时自动释放 WFP 规则防止永久断网；
  - 修复 `win_net` `TOKEN_USER` 对齐 UB 与 `dnsapi.dll` 加载路径安全；Clash API Secret 升级为 `BCryptGenRandom` CSPRNG；DPAPI 释放前清零明文缓冲。
- **UI、安装器与 CI 完善**：
  - 移除冗余的一键场景预设模块，精简设置页；修复重连时 WFP 解除竞态、批量刷新队列卡死、环境体检提示拼接与 1Hz 网络指纹轮询问题；
  - 便携版 ZIP 自动包含 `data/README.txt`；安装器升级轮询等待 `TTunHelper` 退出，非管理员卸载亦可完整清理服务；CI 仅在 `v*` 标签或手动触发时发布 Release。

---

# T v0.3.0

Windows x64 轻量级纯 TUN 网络代理客户端（全面切换至 `sing-box` 内核）。

## v0.3.0 核心更新

- **全面切换至 `sing-box` 内核**：移除 Mihomo 内核，CI 自动拉取最新稳定版 `sing-box.exe` 并校验 SHA-256；支持规则模式自动加载 `.srs` 二进制分流规则集（`geosite-cn` / `geoip-cn` / `ads`）。
- **高兼容稳定 TUN 与抗干扰**：支持 `gVisor` / `Mixed` / `System` 切换，规避卡巴斯基与 AdGuard WFP 驱动的 `NETIO` 冲突；新增 **Fake-IP / RedirHost** 切换、`AAAA` 快速空响应、**sing-mux** 多路复用、**TLS Fragment** 分片抗干扰及可选本地混合端口（`127.0.0.1:7897`）。
- **Win32 底层安全重构**：
  - `TTunHelper` 升级为 **原生 Windows WFP 动态会话 Kill Switch**（`FwpmEngineOpen0` + `FWPM_SESSION_FLAG_DYNAMIC`），异常退出自动销毁全部规则；
  - 提权通信升级为 **Windows 命名管道（`\\.\pipe\TTunHelper`）+ SDDL DACL**，并启用 `SERVICE_DEMAND_START` 按需无 UAC 启停；
  - 新增 **Windows DPAPI** 本地加密存储订阅 URL 凭据。
- **环境体检与自愈**：新增通用环境冲突体检（第三方 NDIS/WFP 驱动、虚拟网卡/MTU、PAC、环境变量、53 端口、SMHNR、实时出口 IP/TLS 探测）、节点丢包抖动抽检、网卡切换 DNS 自愈与「网络一键急救」。
- **标准安装器与 CI 自动签名**：新增 `T-0.3.0-x64-setup.exe` 安装包与 GitHub Actions `SIGNING_PFX_B64` 自动签名支持。

---

# T v0.2.2

- 初始便携包版本（`T-Windows-x64.zip`）。
