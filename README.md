# T

<p align="center">
  <img src="assets/t.svg" width="112" alt="T Logo" />
</p>

> **T** — 轻量级 Windows 纯 TUN 网络代理客户端。  
> 基于 **Rust + Native Shell 0.8.1** 与 **sing-box 1.12+** 构建，解压即用或通过安装包部署。

## 核心特性

- **便携包与标准安装器双形态**：提供 `T-Windows-x64.zip` 便携包（内置 `data/` 目录自动启用便携模式）与 `T-0.3.1-x64-setup.exe` 安装包（内含 `T.exe`、`T-helper.exe` 与最新稳定版 `core/sing-box.exe`）。
- **纯 `sing-box` 内核与高速 TUN 栈**：Windows 默认采用 **`Mixed`** 混合协议栈（TCP 走系统内核栈跑满千兆带宽，UDP 走 gVisor 保兼容），同时支持切换 **`gVisor`**（9000 MTU + 2m UDP 回收平衡吞吐与内存，避开杀软 `NETIO` 冲突）与 **`System`**；支持按需开启本地混合代理端口（`127.0.0.1:7897`）。
- **低延迟与吞吐优化**：默认 **Fake-IP**（可选 RedirHost）实现零等待首包解析；启用 DNS 独立缓存（`independent_cache`）、路由规则自动合并、出站 `udp_fragment` 与可选 TCP Fast Open（TFO），放宽 Go GC 内存余量以消除高速下载抖动。
- **隐私加密与 Win32 安全加固**：支持防 WebRTC / DNS / IPv6 泄露、原生 **Windows WFP 动态会话 Kill Switch**、**Named Pipe + SDDL DACL** 最小权限提权通信、**Windows DPAPI** 本地加密存储订阅凭据、CSPRNG 随机控制端密钥与网络切换自愈。
- **传输层抗干扰与 `.srs` 分流**：支持 **sing-mux** 多路复用与 **TLS Fragment** 分片抗干扰；规则模式自动接入 `sing-box` 二进制 `.srs` 规则集（`geosite-cn` / `geoip-cn` / `ads`）、QUIC 逻辑阻断与进程级（`PROCESS-NAME`）分流。
- **通用环境体检与网络急救**：内置环境冲突体检（第三方 NDIS/WFP 驱动、虚拟网卡/MTU、代理环境变量、PAC、53 端口占用、SMHNR 与实时出口 IP/TLS 探测）、节点丢包抽检与网络一键急救。
- **多格式订阅与节点支持**：支持远程 URL 订阅（含损坏/HTML 拦截防覆盖校验）、本地 `.yaml` / `.yml` / `.json`、剪贴板导入与 VLESS REALITY/WS/HTTPUpgrade/gRPC/H2、VMess、Trojan、Hysteria2、TUIC v5、AnyTLS、Shadowsocks（含插件）、SOCKS5、HTTP。

## 下载使用

前往 [Releases](https://github.com/mingseal0-arch/T/releases) 页面下载最新的 **`T-Windows-x64.zip`** 或 **`T-0.3.1-x64-setup.exe`**。

## GitHub Actions 自动构建与发布

工作流 [build-windows.yml](.github/workflows/build-windows.yml) 会在每次推送时自动执行构建与校验，并在推送 `v*` 标签或手动触发时发布 Release：
1. 生成最新 `T` 图标资源；
2. 运行工作区全部单元测试与集成测试；
3. 编译 `T.exe` 与 `T-helper.exe` Release 二进制，拉取最新稳定版 `sing-box.exe` 并校验生成的运行时配置；
4. 若仓库配置了 `SIGNING_PFX_B64` 与 `SIGNING_PFX_PASSWORD` Secrets，自动执行 Authenticode SHA-256 代码签名；
5. 打包便携版 `T-Windows-x64.zip` 与标准安装器 `T-0.3.1-x64-setup.exe`，上传至 Actions 产物并在 tag / 手动触发时发布 **GitHub Release**。

## 开源协议与致谢

- **源代码**：采用 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 协议开源。
- **代理内核 [sing-box](https://github.com/SagerNet/sing-box)**：GPL-3.0-or-later。
- **GUI 框架 [Native Shell](https://github.com/longbridge/nsh)**：Apache-2.0。
- **矢量图标 [Phosphor Icons](https://phosphoricons.com/)**：[MIT License](assets/icons/phosphor/LICENSE)。
