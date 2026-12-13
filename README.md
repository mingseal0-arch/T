# T

<p align="center">
  <img src="assets/orbsi.svg" width="112" alt="T Logo" />
</p>

> **T** — 轻量级 Windows 纯 TUN 网络代理客户端。  
> 基于 **Rust + Native Shell 0.8.1** 与 **sing-box** 构建，解压即用或通过安装包部署。

## 核心特性

- **便携包与标准安装器双形态**：提供 `T-Windows-x64.zip` 便携包与 `T-x64-setup.exe` 安装包（内含 `T.exe`、`T-helper.exe` 与最新稳定版 `core/sing-box.exe`）；同目录新建空 `data` 文件夹即可切换为便携配置模式。
- **纯 `sing-box` 内核与稳定 TUN 栈**：Windows 默认使用 **`gVisor`** 用户态协议栈（可选 `Mixed` / `System`），有效规避第三方杀软/防火墙（如卡巴斯基、AdGuard WFP）的底层 `NETIO` 冲突；支持按需开启本地混合代理端口（`127.0.0.1:7897`）。
- **隐私加密与防泄露**：支持 **Fake-IP** 与 **RedirHost** 模式切换，未启用 IPv6 时快速空响应 `AAAA` 查询；支持防 WebRTC / DNS / IPv6 泄露、断流保护（Kill Switch）、网络切换自愈以及 **Windows DPAPI** 本地加密存储订阅凭据。
- **传输层抗干扰与 `.srs` 分流**：支持 **sing-mux** 多路复用与 **TLS Fragment** 分片抗干扰；规则模式自动接入 `sing-box` 二进制 `.srs` 规则集（`geosite-cn` / `geoip-cn` / `ads`）与进程级（`PROCESS-NAME`）分流。
- **一键场景预设与通用环境体检**：提供「极速日常 / 强隐私 / 兼容避坑」一键预设；内置通用环境冲突体检（第三方 NDIS/WFP 驱动、虚拟网卡/MTU、代理环境变量、PAC、53 端口占用、SMHNR 与实时出口 IP/TLS 探测）、节点丢包抽检与网络一键急救。
- **多格式订阅与节点支持**：支持远程 URL 订阅（含损坏/HTML 拦截防覆盖校验）、本地 `.yaml` / `.yml`、sing-box JSON、剪贴板导入与 VLESS REALITY/WS/gRPC、VMess、Trojan、Hysteria2、TUIC v5、AnyTLS、Shadowsocks。

## 下载使用

前往 [Releases](https://github.com/mingseal0-arch/T/releases) 页面下载最新的 **`T-Windows-x64.zip`** 或 **`T-0.3.0-x64-setup.exe`**。

## GitHub Actions 自动构建与签名

工作流 [build-windows.yml](.github/workflows/build-windows.yml) 会在每次推送到仓库时自动执行：
1. 生成最新 `T` 图标资源；
2. 运行核心与 Helper 单元测试；
3. 编译 `T.exe` 与 `T-helper.exe` 并拉取最新稳定版 `sing-box` 内核；
4. 若仓库配置了 `SIGNING_PFX_B64` 与 `SIGNING_PFX_PASSWORD` Secrets，自动执行 Authenticode SHA-256 代码签名；
5. 打包为 `T-Windows-x64.zip` 与 `T-0.3.0-x64-setup.exe`，上传至 Actions 产物并发布 **GitHub Release**。

## 开源协议与致谢

- **源代码**：采用 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 协议开源。
- **代理内核 [sing-box](https://github.com/SagerNet/sing-box)**：GPL-3.0-or-later。
- **GUI 框架 [Native Shell](https://github.com/longbridge/nsh)**：Apache-2.0。
- **矢量图标 [Phosphor Icons](https://phosphoricons.com/)**：[MIT License](assets/icons/phosphor/LICENSE)。
