use std::time::{SystemTime, UNIX_EPOCH};

/// Result of a vendor-agnostic Windows network environment conflict audit.
#[derive(Debug, Clone, Default)]
pub struct EnvironmentCheckReport {
    pub warnings: Vec<String>,
    pub third_party_filters: Vec<String>,
    pub virtual_adapters: Vec<String>,
    pub proxy_env_vars: Vec<String>,
    pub pac_url: Option<String>,
    pub min_physical_mtu: Option<u32>,
    pub clock_warning: Option<String>,
}

impl EnvironmentCheckReport {
    pub fn format_summary(&self) -> String {
        let mut out = String::new();
        out.push_str("=== 环境冲突体检 (通用检测) ===\n");
        if let Some(ref cw) = self.clock_warning {
            out.push_str(&format!("[警告] 系统时间异常: {cw}\n"));
        }
        if let Some(mtu) = self.min_physical_mtu {
            out.push_str(&format!("物理网卡最小 MTU: {mtu}\n"));
        }
        if let Some(ref pac) = self.pac_url {
            out.push_str(&format!("[警告] 检测到系统 PAC 自动代理脚本: {pac}\n"));
        }
        if !self.proxy_env_vars.is_empty() {
            out.push_str(&format!(
                "[警告] 检测到代理环境变量: {}\n",
                self.proxy_env_vars.join(", ")
            ));
        }
        if !self.virtual_adapters.is_empty() {
            out.push_str(&format!(
                "活跃虚拟网卡: {}\n",
                self.virtual_adapters.join(" | ")
            ));
        }
        if !self.third_party_filters.is_empty() {
            out.push_str(&format!(
                "第三方网络过滤驱动 (NDIS/WFP): {}\n",
                self.third_party_filters.join(" | ")
            ));
        }
        if self.warnings.is_empty() {
            out.push_str("未发现明显环境冲突\n");
        } else {
            for w in &self.warnings {
                out.push_str(&format!("- {w}\n"));
            }
        }
        out
    }
}

/// Runs a vendor-agnostic environment conflict check across proxy env vars, PAC scripts,
/// active virtual adapters, third-party NDIS/WFP network filter drivers, MTU, and system clock.
pub fn run_environment_conflict_check() -> EnvironmentCheckReport {
    let mut report = EnvironmentCheckReport::default();

    // 1. Check proxy environment variables (cross-platform)
    for var in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                report.proxy_env_vars.push(format!("{var}={trimmed}"));
            }
        }
    }
    if !report.proxy_env_vars.is_empty() {
        report.warnings.push(
            "检测到代理环境变量，部分终端/开发工具可能绕过 TUN 或连向已失效端口".to_string(),
        );
    }

    // 2. Check system clock sanity (TLS / REALITY / VMess fail when clock skew > ~60s)
    if let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) {
        // 2024-01-01T00:00:00Z = 1704067200
        if dur.as_secs() < 1_704_067_200 {
            let msg = "系统时间早于 2024 年，可能导致 TLS / REALITY / VMess 握手失败".to_string();
            report.clock_warning = Some(msg.clone());
            report.warnings.push(msg);
        }
    } else {
        let msg = "系统时间早于 Unix 纪元，可能导致 TLS 握手失败".to_string();
        report.clock_warning = Some(msg.clone());
        report.warnings.push(msg);
    }

    // 3. Probe local UDP port 53 for conflicting local DNS services (e.g. SmartDNS, ICS, AdGuard Home)
    if let Err(err) = std::net::UdpSocket::bind("127.0.0.1:53") {
        if matches!(
            err.kind(),
            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
        ) {
            report.warnings.push(
                "检测到本地 127.0.0.1:53 端口已被其他服务占用，可能干扰隧道 DNS 劫持".to_string(),
            );
        }
    }

    #[cfg(windows)]
    windows_checks(&mut report);

    report
}

#[derive(Debug, Clone, Default)]
pub struct LiveProbeReport {
    pub rtt_ms: Option<u64>,
    pub exit_ip: Option<String>,
    pub exit_loc: Option<String>,
    pub exit_colo: Option<String>,
    pub tls_error: Option<String>,
}

impl LiveProbeReport {
    pub fn format_line(&self) -> String {
        if let Some(ref err) = self.tls_error {
            return format!("实时连通性探测异常：{err}");
        }
        let rtt = self
            .rtt_ms
            .map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| "未知".to_string());
        match (&self.exit_ip, &self.exit_loc, &self.exit_colo) {
            (Some(ip), Some(loc), Some(colo)) => {
                format!("连通正常 (RTT={rtt}, 出口IP={ip}, 地区={loc}, PoP={colo})")
            }
            (Some(ip), _, _) => format!("连通正常 (RTT={rtt}, 出口IP={ip})"),
            _ => format!("连通正常 (RTT={rtt})"),
        }
    }
}

/// Runs an active HTTPS connectivity, TLS certificate, and exit-IP trace probe.
pub async fn run_live_connectivity_probe() -> LiveProbeReport {
    let mut rep = LiveProbeReport::default();
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    else {
        rep.tls_error = Some("初始化探测客户端失败".to_string());
        return rep;
    };

    let t0 = std::time::Instant::now();
    match client.get("https://www.gstatic.com/generate_204").send().await {
        Ok(resp) if resp.status().is_success() || resp.status().as_u16() == 204 => {
            rep.rtt_ms = Some(t0.elapsed().as_millis() as u64);
        }
        Ok(resp) => {
            rep.tls_error = Some(format!("HTTP 状态异常 ({})", resp.status()));
            return rep;
        }
        Err(e) => {
            let debug_lower = format!("{e:?}").to_ascii_lowercase();
            if debug_lower.contains("certificate")
                || debug_lower.contains("tls")
                || debug_lower.contains("ssl")
                || debug_lower.contains("handshake")
            {
                rep.tls_error = Some("TLS 握手或证书校验失败（可能存在中间人/杀软加密扫描拦截）".to_string());
            } else {
                rep.tls_error = Some(format!("网络不可达 ({})", e.without_url()));
            }
            return rep;
        }
    }

    if let Ok(resp) = client.get("https://1.1.1.1/cdn-cgi/trace").send().await {
        if let Ok(body) = resp.text().await {
            for line in body.lines() {
                if let Some(ip) = line.strip_prefix("ip=") {
                    rep.exit_ip = Some(ip.trim().to_string());
                } else if let Some(loc) = line.strip_prefix("loc=") {
                    rep.exit_loc = Some(loc.trim().to_string());
                } else if let Some(colo) = line.strip_prefix("colo=") {
                    rep.exit_colo = Some(colo.trim().to_string());
                }
            }
        }
    }
    rep
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn utf16_slice_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len]).trim().to_string()
}

#[cfg(windows)]
fn windows_checks(report: &mut EnvironmentCheckReport) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };

    // A. Check AutoConfigURL (PAC) in Internet Settings
    unsafe {
        let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let val_name = to_wide("AutoConfigURL");
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) == 0 {
            let mut buf = vec![0u16; 512];
            let mut bsize = (buf.len() * 2) as u32;
            let mut dtype: u32 = 0;
            if RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                std::ptr::null_mut(),
                &mut dtype,
                buf.as_mut_ptr() as *mut u8,
                &mut bsize,
            ) == 0
                && dtype == REG_SZ
                && bsize >= 2
            {
                let pac = utf16_slice_to_string(&buf);
                if !pac.is_empty() {
                    report.pac_url = Some(pac);
                    report
                        .warnings
                        .push("检测到系统 PAC 自动代理脚本，可能干扰纯 TUN 分流".to_string());
                }
            }
            RegCloseKey(hkey);
        }
    }

    // B. Inspect active virtual adapters & physical NIC MTU via GetIfTable2
    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr) == 0 && !table_ptr.is_null() {
            let num = (*table_ptr).NumEntries as usize;
            let rows = std::slice::from_raw_parts(
                (*table_ptr).Table.as_ptr() as *const MIB_IF_ROW2,
                num,
            );
            let mut other_tuns = 0usize;
            for row in rows {
                if row.OperStatus != IfOperStatusUp {
                    continue;
                }
                let alias = utf16_slice_to_string(&row.Alias);
                let desc = utf16_slice_to_string(&row.Description);
                let lower = format!("{alias} {desc}").to_ascii_lowercase();
                let is_virtual = lower.contains("wintun")
                    || lower.contains("wireguard")
                    || lower.contains("tap-windows")
                    || lower.contains("openvpn")
                    || lower.contains("tailscale")
                    || lower.contains("zerotier")
                    || lower.contains("clash")
                    || lower.contains("mihomo")
                    || lower.contains("sing-box")
                    || lower.contains("hiddify")
                    || lower.contains("v2ray");
                if is_virtual {
                    report
                        .virtual_adapters
                        .push(format!("{alias} ({desc}, MTU={})", row.Mtu));
                    let is_own_tun = alias.eq_ignore_ascii_case("T")
                        || alias.eq_ignore_ascii_case("Orbsi")
                        || alias
                            .strip_prefix("T ")
                            .or_else(|| alias.strip_prefix("t "))
                            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()));
                    if !is_own_tun {
                        other_tuns += 1;
                    }
                } else if {
                    let flags = row.InterfaceAndOperStatusFlags._bitfield;
                    let is_hardware = (flags & 0x01) != 0;
                    let is_filter = (flags & 0x02) != 0;
                    is_hardware
                        && !is_filter
                        && (row.Type == 6 || row.Type == 71)
                        && row.PhysicalAddressLength > 0
                        && !lower.contains("loopback")
                        && !lower.contains("hyper-v")
                        && !lower.contains("virtualbox")
                        && !lower.contains("vmware")
                        && row.Mtu > 0
                } {
                    report.min_physical_mtu = Some(match report.min_physical_mtu {
                        Some(cur) => cur.min(row.Mtu),
                        None => row.Mtu,
                    });
                }
            }
            FreeMibTable(table_ptr as *const _);

            if other_tuns > 0 {
                report.warnings.push(format!(
                    "检测到 {other_tuns} 个其他活跃虚拟网卡，可能与当前 TUN 发生路由表冲突"
                ));
            }
            if let Some(mtu) = report.min_physical_mtu {
                if mtu < 1460 {
                    report.warnings.push(format!(
                        "物理网卡 MTU 较小 ({mtu})，PPPoE/热点环境下若 TUN MTU 过大可能导致丢包卡死"
                    ));
                }
            }
        }
    }

    // C. Enumerate third-party NDIS/NetService filter drivers in Windows Registry
    unsafe {
        let net_svc_root =
            to_wide(r"SYSTEM\CurrentControlSet\Control\Network\{4d36e974-e325-11ce-bfc1-08002be10318}");
        let mut root_key: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            net_svc_root.as_ptr(),
            0,
            KEY_READ,
            &mut root_key,
        ) == 0
        {
            let mut idx: u32 = 0;
            let desc_val = to_wide("Description");
            let comp_val = to_wide("ComponentId");
            loop {
                const ERROR_MORE_DATA: u32 = 234;
                let mut name_buf = [0u16; 256];
                let mut name_len = name_buf.len() as u32;
                let rc = RegEnumKeyExW(
                    root_key,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                if rc == ERROR_MORE_DATA {
                    idx += 1;
                    continue;
                }
                if rc != 0 {
                    break;
                }
                idx += 1;
                let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let mut sub_key: HKEY = std::ptr::null_mut();
                let sub_wide = to_wide(&sub_name);
                if RegOpenKeyExW(root_key, sub_wide.as_ptr(), 0, KEY_READ, &mut sub_key) == 0 {
                    let mut cbuf = vec![0u16; 128];
                    let mut csize = (cbuf.len() * 2) as u32;
                    let mut ctype: u32 = 0;
                    let comp_id = if RegQueryValueExW(
                        sub_key,
                        comp_val.as_ptr(),
                        std::ptr::null_mut(),
                        &mut ctype,
                        cbuf.as_mut_ptr() as *mut u8,
                        &mut csize,
                    ) == 0
                        && ctype == REG_SZ
                        && csize >= 2
                    {
                        utf16_slice_to_string(&cbuf).to_ascii_lowercase()
                    } else {
                        String::new()
                    };

                    let mut dbuf = vec![0u16; 256];
                    let mut dsize = (dbuf.len() * 2) as u32;
                    let mut dtype: u32 = 0;
                    if RegQueryValueExW(
                        sub_key,
                        desc_val.as_ptr(),
                        std::ptr::null_mut(),
                        &mut dtype,
                        dbuf.as_mut_ptr() as *mut u8,
                        &mut dsize,
                    ) == 0
                        && dtype == REG_SZ
                        && dsize >= 2
                    {
                        let desc = utf16_slice_to_string(&dbuf);
                        let lower = desc.to_ascii_lowercase();
                        // Locale-independent inbox check via ComponentId (`ms_*`), avoiding false positives
                        // on Chinese Windows ("QoS 数据包计划程序") and catching third-party WFP/NDIS drivers.
                        let is_inbox_ms = desc.is_empty()
                            || comp_id.starts_with("ms_")
                            || lower.contains("microsoft");
                        if !is_inbox_ms && !report.third_party_filters.contains(&desc) {
                            report.third_party_filters.push(desc);
                        }
                    }
                    RegCloseKey(sub_key);
                }
            }
            RegCloseKey(root_key);
        }
    }
    if !report.third_party_filters.is_empty() {
        report.warnings.push(
            "检测到第三方网络过滤驱动（杀软/防火墙/加速器等），若出现断流建议切换至兼容模式或将本程序加入排除项".to_string(),
        );
    }

    // D. Check Windows Smart Multi-Homed Name Resolution (SMHNR) policy
    unsafe {
        let dns_policy_key =
            to_wide(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient");
        let val_name = to_wide("DisableSmartNameResolution");
        let mut hkey: HKEY = std::ptr::null_mut();
        let mut smhnr_disabled = false;
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            dns_policy_key.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        ) == 0
        {
            let mut dtype: u32 = 0;
            let mut data: u32 = 0;
            let mut size: u32 = std::mem::size_of::<u32>() as u32;
            if RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                std::ptr::null_mut(),
                &mut dtype,
                &mut data as *mut u32 as *mut u8,
                &mut size,
            ) == 0
                && data == 1
            {
                smhnr_disabled = true;
            }
            RegCloseKey(hkey);
        }
        if !smhnr_disabled {
            report.warnings.push(
                "Windows 智能多宿主名称解析 (SMHNR) 未禁用，多网卡环境下建议开启防 DNS 泄露或 Kill Switch".to_string(),
            );
        }
    }

    // E. Probe whether a third-party WFP loopback redirector breaks IP_UNICAST_IF (WSAEADDRNOTAVAIL)
    if let Some(wfp_warn) = crate::win_net::probe_unicast_if_wfp_conflict() {
        report.warnings.insert(0, wfp_warn);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_check_runs_and_formats_without_panicking() {
        let rep = run_environment_conflict_check();
        let text = rep.format_summary();
        assert!(text.contains("环境冲突体检"));
    }
}
