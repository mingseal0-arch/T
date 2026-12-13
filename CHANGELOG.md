# T v0.3.0

Windows x64 轻量级纯 TUN 网络代理客户端（全面切换至 `sing-box` 内核）。

## v0.3.0 核心更新

- **全面切换至 `sing-box` 内核**：移除 Mihomo 内核，CI 自动拉取最新稳定版 `sing-box.exe` 并校验 SHA-256；支持规则模式自动加载 `.srs` 二进制分流规则集（`geosite-cn` / `geoip-cn` / `ads`）。
- **高兼容稳定 TUN 与抗干扰**：Windows 默认采用 **`gVisor`** 用户态协议栈（支持 `gVisor` / `Mixed` / `System` 切换），规避卡巴斯基与 AdGuard WFP 驱动的 `NETIO` 冲突；新增 **Fake-IP / RedirHost** 切换、`AAAA` 快速空响应、**sing-mux** 多路复用、**TLS Fragment** 分片抗干扰及可选本地混合端口（`127.0.0.1:7897`）。
- **Win32 底层安全重构**：
  - `TTunHelper` 升级为 **原生 Windows WFP 动态会话 Kill Switch**（`FwpmEngineOpen0` + `FWPM_SESSION_FLAG_DYNAMIC`），异常退出自动销毁全部规则；
  - 提权通信升级为 **Windows 命名管道（`\\.\pipe\TTunHelper`）+ SDDL DACL**，并启用 `SERVICE_DEMAND_START` 按需无 UAC 启停；
  - 新增 **Windows DPAPI** 本地加密存储订阅 URL 凭据。
- **环境体检与自愈**：新增通用环境冲突体检（第三方 NDIS/WFP 驱动、虚拟网卡/MTU、PAC、环境变量、53 端口、SMHNR、实时出口 IP/TLS 探测）、节点丢包抖动抽检、网卡切换 DNS 自愈与「网络一键急救」。
- **标准安装器与 CI 自动签名**：新增 `T-0.3.0-x64-setup.exe` 安装包与 GitHub Actions `SIGNING_PFX_B64` 自动签名支持。

---

# T v0.2.2

- 初始便携包版本（`T-Windows-x64.zip`）。
