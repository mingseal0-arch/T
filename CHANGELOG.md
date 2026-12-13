# T v0.3.1

Windows x64 轻量级纯 TUN 网络代理客户端（速率优化、全量逻辑审计修复与安全加固版）。

## v0.3.1 核心更新

- **吞吐与延迟全面提速**：
  - 默认切换为 **`Mixed` 混合协议栈 + `Fake-IP`**，千兆宽带下 TCP 走 Windows 内核栈跑满带宽、网页首包零等待；
  - 平衡 **`gVisor`** 模式速率与资源占用（9000 MTU 巨型帧 + `udp_timeout: 2m` 加速空闲 UDP NAT 回收）；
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
