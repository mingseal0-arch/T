use base64::Engine as _;
use serde_yaml_ng::{Mapping, Value};
use std::collections::HashSet;
use url::Url;

use crate::config::{DnsStrategy, NodeItem, ProxyMode, TunStackMode};

#[derive(Debug, Clone)]
pub struct ParsedProfile {
    pub normalized_yaml: String,
    pub nodes: Vec<NodeItem>,
    pub primary_group: String,
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeConfigOptions {
    pub controller_addr: String,
    pub controller_secret: String,
    pub mode: ProxyMode,
    pub override_dns: bool,
    pub ipv6: bool,
    pub tun_enable: bool,
    pub selected_node: Option<String>,
    /// Optional global rules YAML (`rule-providers` + `rules`) that overrides the subscription's
    /// bundled rules when `tun_enable == true`. Target `PROXY` is rewritten to `primary_group`.
    pub global_rules_yaml: Option<String>,
    /// Direct DNS servers (`direct-nameserver` / CN & direct-rule policy).
    /// When empty, defaults to local physical-NIC DNS (or `223.5.5.5` fallback).
    pub direct_dns: Vec<String>,
    /// Proxy DNS servers (`nameserver`).
    pub proxy_dns: Vec<String>,
    /// Dedicated DNS servers used ONLY for proxy node server hostnames (`route.default_domain_resolver`)
    /// and subscription URL host resolution.
    pub bootstrap_dns: Vec<String>,
    /// Subscription profile hostnames whose DNS queries should route via the dedicated node/subscription DNS.
    pub subscription_domains: Vec<String>,
    /// Detected local physical-NIC DHCP DNS IP(s) used for direct UDP resolution and DoH/DoQ bootstrap,
    /// avoiding Windows `sing-box` `type: "dhcp"` `DHCPINFORM` broadcast stalls.
    pub local_dns_servers: Vec<String>,
    /// Whether the host currently has an operational non-link-local IPv6 address (so Wintun binds
    /// dual-stack to prevent IPv6 bypasses on dual-stack hosts without failing on IPv6-disabled hosts).
    pub host_has_ipv6: bool,
    /// User-configured direct-connect domains, IPs, or CIDRs prepended to `rules`.
    pub direct_rules: Vec<String>,
    /// User-configured proxy-forced domains, IPs, or CIDRs prepended to `rules`.
    pub proxy_rules: Vec<String>,
    /// Block STUN/TURN UDP to prevent WebRTC IP leaks.
    pub anti_webrtc: bool,
    /// Block external DoT(853) and force public DoH resolvers through proxy.
    pub anti_dns_leak: bool,
    /// Block strict TUN route, block global IPv6 when IPv6 is off, and block QUIC(UDP 443).
    pub anti_ip_leak: bool,
    /// TUN stack (`gvisor`, `mixed`, or `system`).
    pub tun_stack: TunStackMode,
    /// DNS resolution strategy (`RedirHost` or `FakeIp`).
    pub dns_strategy: DnsStrategy,
    /// Concurrent TCP dialing (off by default).
    pub tcp_concurrent: bool,
    /// Optional local mixed (HTTP/SOCKS5) inbound on `127.0.0.1:7897`.
    pub enable_local_proxy: bool,
    /// Enable sing-mux (`h2mux`) multiplexing on compatible outbounds.
    pub enable_mux: bool,
    /// Enable TLS fragmentation (`tls.fragment`) on TLS outbounds.
    pub enable_tls_fragment: bool,
    /// Apply built-in global CN/overseas `.srs` split-tunneling rules.
    pub use_global_rules: bool,
}

#[derive(Debug, Clone)]
pub struct RuntimeConfigResult {
    pub yaml: String,
    pub primary_group: String,
    pub nodes: Vec<NodeItem>,
}

impl RuntimeConfigResult {
    pub fn prepare_home(&self, _home: &std::path::Path) -> Result<(), String> {
        Ok(())
    }
}

/// Parses a Clash/Mihomo YAML config, a plain URI list, or a Base64-encoded subscription
/// into a normalized Clash/Mihomo YAML and extracts all real proxy nodes.
pub fn parse_subscription_content(raw: &str) -> Result<ParsedProfile, String> {
    parse_mapping(subscription_mapping(raw)?)
}

pub(crate) fn parse_mapping(map: Mapping) -> Result<ParsedProfile, String> {
    let (map, nodes, primary_group) = normalize(map)?;
    let normalized_yaml = serde_yaml_ng::to_string(&map)
        .map_err(|e| format!("生成规范 YAML 失败: {e}"))?;
    Ok(ParsedProfile { normalized_yaml, nodes, primary_group })
}

/// Loading an existing profile into the list only needs its nodes.
pub fn subscription_nodes(raw: &str) -> Result<Vec<NodeItem>, String> {
    let mut map = subscription_mapping(raw)?;
    crate::providers::expand(&mut map)?;
    checked_nodes(&map)
}

pub(crate) fn subscription_mapping(raw: &str) -> Result<Mapping, String> {
    const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        return Err("订阅内容过大（超过 16MB 安全限制），已拒绝解析".to_string());
    }
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("订阅内容为空，请检查链接或 YAML 文件".to_string());
    }
    let head_lower: String = trimmed.chars().take(64).collect::<String>().to_ascii_lowercase();
    if head_lower.starts_with("<!doctype html") || head_lower.starts_with("<html") {
        return Err("订阅返回了 HTML 网页而非节点配置，可能被验证页或网关拦截".to_string());
    }

    // 1. Try parsing directly as Clash/Mihomo YAML
    if let Ok(Value::Mapping(mut map)) = serde_yaml_ng::from_str::<Value>(trimmed) {
        if map.contains_key(Value::String("proxies".into()))
            || map.contains_key(Value::String("proxy-providers".into()))
        {
            apply_provider_merges(&mut map)?;
            return Ok(map);
        }
    }

    // 1b. Try parsing sing-box / Hiddify / Karing JSON (`outbounds` or single outbound object)
    if let Some(map) = try_parse_singbox_json(trimmed) {
        return Ok(map);
    }

    // 2. Try plain URI lines or Base64-decoded URI lines
    let decoded_text = if looks_like_proxy_uri_list(trimmed) {
        trimmed.to_string()
    } else if let Some(decoded) = try_decode_base64_text(trimmed) {
        // Sometimes subscriptions base64-encode a full YAML or sing-box JSON!
        if let Ok(Value::Mapping(mut map)) = serde_yaml_ng::from_str::<Value>(&decoded) {
            if map.contains_key("proxies") || map.contains_key("proxy-providers") {
                apply_provider_merges(&mut map)?;
                return Ok(map);
            }
        }
        if let Some(map) = try_parse_singbox_json(&decoded) {
            return Ok(map);
        }
        decoded
    } else {
        return Err("无法识别该配置格式：请提供标准 Clash / Mihomo YAML 或通用订阅链接".to_string());
    };

    let proxies = parse_uri_lines(&decoded_text);
    if proxies.is_empty() {
        return Err("未在订阅内容中解析出可用节点（支持 YAML、VLESS/VMess/Trojan/SS/Hysteria2/TUIC/AnyTLS）".to_string());
    }

    let mut root = Mapping::new();
    root.insert(
        Value::String("proxies".into()),
        Value::Sequence(proxies),
    );
    Ok(root)
}

fn apply_provider_merges(map: &mut Mapping) -> Result<(), String> {
    if map.contains_key("proxy-providers") {
        let mut doc = Value::Mapping(std::mem::take(map));
        doc.apply_merge().map_err(|_| "无法展开节点来源的 YAML 引用".to_string())?;
        if let Value::Mapping(merged) = doc { *map = merged; }
    }
    Ok(())
}

fn try_parse_singbox_json(trimmed: &str) -> Option<Mapping> {
    let json: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let outbounds: Vec<&serde_json::Value> = if let Some(arr) = json.get("outbounds").and_then(|v| v.as_array()) {
        arr.iter().collect()
    } else if json.get("type").is_some() && json.get("server").is_some() {
        vec![&json]
    } else {
        return None;
    };
    let mut proxies = Vec::new();
    for (idx, ob) in outbounds.into_iter().enumerate() {
        if let Some(p) = singbox_outbound_to_mihomo(ob, idx + 1) {
            proxies.push(Value::Mapping(p));
        }
    }
    if proxies.is_empty() {
        return None;
    }
    let mut root = Mapping::new();
    root.insert(Value::String("proxies".into()), Value::Sequence(proxies));
    Some(root)
}

fn singbox_outbound_to_mihomo(ob: &serde_json::Value, idx: usize) -> Option<Mapping> {
    let kind = ob.get("type")?.as_str()?.to_ascii_lowercase();
    let server = ob.get("server")?.as_str()?.trim();
    let port = ob.get("server_port").and_then(|v| v.as_u64()).unwrap_or(443);
    if server.is_empty() {
        return None;
    }
    let name = ob
        .get("tag")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("Node {idx:02}"));

    let mut m = Mapping::new();
    m.insert("name".into(), name.into());
    m.insert("server".into(), server.into());
    m.insert("port".into(), Value::Number(port.into()));
    m.insert("udp".into(), Value::Bool(true));

    match kind.as_str() {
        "vless" => {
            m.insert("type".into(), "vless".into());
            m.insert("uuid".into(), ob.get("uuid")?.as_str()?.into());
            if let Some(flow) = ob.get("flow").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                m.insert("flow".into(), flow.into());
            }
            if let Some(enc) = ob.get("packet_encoding").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                m.insert("packet-encoding".into(), enc.into());
            }
        }
        "vmess" => {
            m.insert("type".into(), "vmess".into());
            m.insert("uuid".into(), ob.get("uuid")?.as_str()?.into());
            m.insert(
                "alterId".into(),
                Value::Number(ob.get("alter_id").and_then(|v| v.as_u64()).unwrap_or(0).into()),
            );
            m.insert(
                "cipher".into(),
                ob.get("security").and_then(|v| v.as_str()).unwrap_or("auto").into(),
            );
        }
        "trojan" => {
            m.insert("type".into(), "trojan".into());
            m.insert("password".into(), ob.get("password")?.as_str()?.into());
        }
        "hysteria2" => {
            m.insert("type".into(), "hysteria2".into());
            m.insert("password".into(), ob.get("password")?.as_str()?.into());
            if let Some(obfs) = ob.get("obfs").and_then(|v| v.as_object()) {
                if let Some(t) = obfs.get("type").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    m.insert("obfs".into(), t.into());
                }
                if let Some(pw) = obfs.get("password").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    m.insert("obfs-password".into(), pw.into());
                }
            }
            if let Some(ports) = ob.get("server_ports").and_then(|v| v.as_array()) {
                let joined: Vec<String> = ports
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.replace(':', "-")))
                    .collect();
                if !joined.is_empty() {
                    m.insert("ports".into(), joined.join(",").into());
                }
            }
        }
        "tuic" => {
            m.insert("type".into(), "tuic".into());
            m.insert("uuid".into(), ob.get("uuid")?.as_str()?.into());
            if let Some(pw) = ob.get("password").and_then(|v| v.as_str()) {
                m.insert("password".into(), pw.into());
            }
            if let Some(cc) = ob.get("congestion_control").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                m.insert("congestion-controller".into(), cc.into());
            }
            if let Some(urm) = ob.get("udp_relay_mode").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                m.insert("udp-relay-mode".into(), urm.into());
            }
        }
        "anytls" => {
            m.insert("type".into(), "anytls".into());
            m.insert("password".into(), ob.get("password")?.as_str()?.into());
        }
        "shadowsocks" => {
            m.insert("type".into(), "ss".into());
            m.insert("cipher".into(), ob.get("method")?.as_str()?.into());
            m.insert("password".into(), ob.get("password")?.as_str()?.into());
            if let Some(plugin) = ob.get("plugin").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                m.insert("plugin".into(), plugin.into());
            }
            if let Some(po) = ob.get("plugin_opts").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                m.insert("plugin-opts".into(), po.into());
            }
        }
        _ => return None,
    }

    if let Some(tls) = ob.get("tls").and_then(|v| v.as_object()) {
        if tls.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
            m.insert("tls".into(), Value::Bool(false));
        } else if tls.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
            m.insert("tls".into(), Value::Bool(true));
            if let Some(sni) = tls.get("server_name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                if kind == "trojan" {
                    m.insert("sni".into(), sni.into());
                } else {
                    m.insert("servername".into(), sni.into());
                }
            }
            if tls.get("insecure").and_then(|v| v.as_bool()) == Some(true) {
                m.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            if let Some(alpn) = tls.get("alpn").and_then(|v| v.as_array()) {
                let list: Vec<Value> = alpn
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| Value::String(s.to_string())))
                    .collect();
                if !list.is_empty() {
                    m.insert("alpn".into(), Value::Sequence(list));
                }
            }
            if let Some(utls) = tls.get("utls").and_then(|u| u.as_object())
                && utls.get("enabled").and_then(|v| v.as_bool()) != Some(false)
                && let Some(fp) = utls
                    .get("fingerprint")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            {
                m.insert("client-fingerprint".into(), fp.into());
            }
            if let Some(reality) = tls.get("reality").and_then(|v| v.as_object()) {
                if reality.get("enabled").and_then(|v| v.as_bool()) != Some(false) {
                    if let Some(pbk) = reality.get("public_key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        let mut ropts = Mapping::new();
                        ropts.insert("public-key".into(), pbk.into());
                        if let Some(sid) = reality.get("short_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                            ropts.insert("short-id".into(), sid.into());
                        }
                        m.insert("reality-opts".into(), Value::Mapping(ropts));
                    }
                }
            }
        }
    }

    if let Some(tr) = ob.get("transport").and_then(|v| v.as_object()) {
        if let Some(t) = tr.get("type").and_then(|v| v.as_str()) {
            match t {
                "ws" | "httpupgrade" => {
                    m.insert("network".into(), "ws".into());
                    let mut ws = Mapping::new();
                    if let Some(path) = tr.get("path").and_then(|v| v.as_str()) {
                        ws.insert("path".into(), path.into());
                    }
                    if t == "httpupgrade" {
                        ws.insert("v2ray-http-upgrade".into(), Value::Bool(true));
                    }
                    let mut hmap = Mapping::new();
                    if let Some(hdrs) = tr.get("headers").and_then(|v| v.as_object()) {
                        for (k, v) in hdrs {
                            if let Some(vs) = v.as_str() {
                                hmap.insert(k.clone().into(), vs.into());
                            }
                        }
                    }
                    if let Some(host) = tr.get("host").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        if !hmap.contains_key(Value::String("Host".into())) {
                            hmap.insert("Host".into(), host.into());
                        }
                    }
                    if !hmap.is_empty() {
                        ws.insert("headers".into(), Value::Mapping(hmap));
                    }
                    if let Some(ed) = tr.get("max_early_data").and_then(|v| v.as_u64()) {
                        ws.insert("max-early-data".into(), Value::Number(ed.into()));
                    }
                    if let Some(edh) = tr.get("early_data_header_name").and_then(|v| v.as_str()) {
                        ws.insert("early-data-header-name".into(), edh.into());
                    }
                    if !ws.is_empty() {
                        m.insert("ws-opts".into(), Value::Mapping(ws));
                    }
                }
                "http" => {
                    m.insert("network".into(), "http".into());
                    let mut ho = Mapping::new();
                    if let Some(path) = tr.get("path").and_then(|v| v.as_str()) {
                        ho.insert("path".into(), path.into());
                    }
                    if let Some(hosts) = tr.get("host").and_then(|v| v.as_array()) {
                        let list: Vec<Value> = hosts
                            .iter()
                            .filter_map(|v| v.as_str().map(|s| Value::String(s.to_string())))
                            .collect();
                        if !list.is_empty() {
                            ho.insert("host".into(), Value::Sequence(list));
                        }
                    }
                    if let Some(method) = tr.get("method").and_then(|v| v.as_str()) {
                        ho.insert("method".into(), method.into());
                    }
                    if let Some(hdrs) = tr.get("headers").and_then(|v| v.as_object()) {
                        let mut hmap = Mapping::new();
                        for (k, v) in hdrs {
                            if let Some(vs) = v.as_str() {
                                hmap.insert(k.clone().into(), vs.into());
                            }
                        }
                        if !hmap.is_empty() {
                            ho.insert("headers".into(), Value::Mapping(hmap));
                        }
                    }
                    if !ho.is_empty() {
                        m.insert("http-opts".into(), Value::Mapping(ho));
                    }
                }
                "grpc" => {
                    m.insert("network".into(), "grpc".into());
                    if let Some(sn) = tr.get("service_name").and_then(|v| v.as_str()) {
                        let mut g = Mapping::new();
                        g.insert("grpc-service-name".into(), sn.into());
                        m.insert("grpc-opts".into(), Value::Mapping(g));
                    }
                }
                _ => {}
            }
        }
    }

    Some(m)
}

fn checked_nodes(map: &Mapping) -> Result<Vec<NodeItem>, String> {
    let nodes = extract_nodes_from_mapping(map);
    if nodes.is_empty() {
        return Err("配置文件中没有找到任何可用节点（proxies 为空）".to_string());
    }
    Ok(nodes)
}

fn normalized_mapping(raw: &str) -> Result<(Mapping, Vec<NodeItem>, String), String> {
    normalize(subscription_mapping(raw)?)
}

fn normalize(mut map: Mapping) -> Result<(Mapping, Vec<NodeItem>, String), String> {
    crate::providers::expand(&mut map)?;
    let nodes = checked_nodes(&map)?;
    let primary_group = detect_or_inject_primary_group(&mut map, &nodes);
    ensure_rules_exist(&mut map, &primary_group);
    Ok((map, nodes, primary_group))
}

/// Builds the exact runtime YAML passed to Mihomo v1.19.34.
/// Strictly enforces:
/// - Pure TUN mode (mixed-port/port/socks-port disabled, zero system proxy)
/// - Zero background auto-switch (`url-test` / `fallback` / `load-balance` neutralized into passive
///   `select` delegates to `primary_group` so active connections never drop mid-session)
/// - Anti-freeze Windows TUN defaults (`stack: system`, `mtu: 1500`, `find-process-mode: off` unless
///   rules reference `PROCESS-*`, TCP keep-alive 15s, `geodata-loader: memconservative`)
/// - Zero Fake-IP `NXDOMAIN` flakes (`enhanced-mode: redir-host` + `respect-rules: true` + `sniffer`
///   + `profile.store-selected/store-fake-ip: false`, while preserving imported YAML `dns:` when
///   `override_dns == false` and explicitly supplied)
/// - Fast disconnected speed-test probe (`!tun_enable` strips `rule-providers` so probing starts in <1s)
/// - IPv6 OFF by default (enforces `ipv6: false` unless enabled)
pub fn build_runtime_config(
    raw_yaml: &str,
    opts: &RuntimeConfigOptions,
) -> Result<RuntimeConfigResult, String> {
    let (mut map, nodes, primary_group) = normalized_mapping(raw_yaml)?;

    // Remote updates can arrive unattended. A subscription must never start
    // listeners, expose a second controller, or install a dashboard.
    for key in [
        "listeners", "tunnels", "external-controller-tls", "external-controller-unix",
        "external-controller-pipe", "external-ui", "external-ui-url", "external-ui-name",
        "external-controller-cors", "ss-config", "vmess-config", "tuic-server",
    ] {
        map.remove(key);
    }
    sanitize_untrusted_providers(&mut map);
    if let Some(dns) = map.get_mut("dns").and_then(Value::as_mapping_mut) {
        dns.remove("listen");
    }
    // Core controller & pure-TUN inbound hygiene (no system proxy ports needed)
    map.insert(
        Value::String("external-controller".into()),
        Value::String(opts.controller_addr.clone()),
    );
    map.insert(
        Value::String("secret".into()),
        Value::String(opts.controller_secret.clone()),
    );
    map.insert(Value::String("port".into()), Value::Number(0.into()));
    map.insert(Value::String("socks-port".into()), Value::Number(0.into()));
    map.insert(Value::String("mixed-port".into()), Value::Number(0.into()));
    map.insert(Value::String("redir-port".into()), Value::Number(0.into()));
    map.insert(Value::String("tproxy-port".into()), Value::Number(0.into()));
    map.insert(Value::String("allow-lan".into()), Value::Bool(false));
    map.insert(
        Value::String("mode".into()),
        Value::String(opts.mode.as_clash_mode().into()),
    );
    map.insert(Value::String("ipv6".into()), Value::Bool(opts.ipv6));
    map.insert(Value::String("log-level".into()), Value::String("warning".into()));
    map.insert(Value::String("unified-delay".into()), Value::Bool(true));
    map.insert(
        Value::String("tcp-concurrent".into()),
        Value::Bool(opts.tcp_concurrent),
    );
    map.insert(Value::String("keep-alive-idle".into()), Value::Number(15.into()));
    map.insert(
        Value::String("keep-alive-interval".into()),
        Value::Number(15.into()),
    );
    map.insert(Value::String("disable-keep-alive".into()), Value::Bool(false));
    map.insert(
        Value::String("geodata-loader".into()),
        Value::String("memconservative".into()),
    );
    map.insert(Value::String("geodata-mode".into()), Value::Bool(false));
    map.insert(Value::String("geo-auto-update".into()), Value::Bool(false));
    map.remove(Value::String("geox-url".into()));

    // Disable persistent cache.db node/fake-ip state so Orbsi is always the single source of truth
    // and stale Fake-IP entries can never survive across reconnects.
    let mut profile_map = Mapping::new();
    profile_map.insert(Value::String("store-selected".into()), Value::Bool(false));
    profile_map.insert(Value::String("store-fake-ip".into()), Value::Bool(false));
    map.insert(Value::String("profile".into()), Value::Mapping(profile_map));

    // Neutralize background url-test / fallback / load-balance groups so Mihomo never wastes CPU/RAM
    // probing dozens of nodes in the background or silently switches nodes mid-connection.
    neutralize_auto_switch_groups(&mut map, &primary_group);

    // Put selected node first inside primary select group so Mihomo boots straight onto it
    let initial_node = opts.selected_node.as_ref()
        .filter(|selected| nodes.iter().any(|node| node.name == **selected))
        .cloned().or_else(|| pick_default_node(&nodes));
    if let Some(target_node) = initial_node.as_deref() {
        promote_selected_node(&mut map, &primary_group, target_node);
        pin_global_selector(&mut map, &nodes, target_node);
    }

    if !opts.tun_enable {
        // Temporary disconnected speed-test probe: strip remote rule-providers, sub-rules, and
        // imported `dns:` (which may trigger synchronous MMDB/GeoSite downloads via `fallback`)
        // so probing starts in <100ms using the OS resolver.
        map.remove(Value::String("rule-providers".into()));
        map.remove(Value::String("sub-rules".into()));
        map.remove(Value::String("dns".into()));
        map.insert(
            Value::String("rules".into()),
            Value::Sequence(vec![Value::String("MATCH,DIRECT".into())]),
        );
        map.insert(
            Value::String("find-process-mode".into()),
            Value::String("off".into()),
        );
    } else {
        // When global rules are enabled, replace the subscription's rules & rule-providers with
        // Orbsi's global rules YAML (rewriting target `PROXY` -> `primary_group`) before converting
        // any remaining unbundled GeoDB rules, hardening rule-providers, and checking PROCESS-*.
        if let Some(ref global_yaml) = opts.global_rules_yaml {
            crate::global_rules::apply_global_rules_to_mapping(
                &mut map,
                global_yaml,
                &primary_group,
            )?;
        }

        // Convert any unbundled `GEOIP`/`GEOSITE` rules (e.g. when `use_global_rules == false` or
        // inside a customized `global-rules.yaml`) into proxied MetaCubeX `.mrs` rule-providers and
        // drop unbundled `IP-ASN` rules so Mihomo NEVER blocks startup downloading MMDB/GeoSite
        // directly from GitHub before the proxy tunnel is even up.
        rewrite_unbundled_geo_rules(&mut map);

        // Route remote HTTP rule-providers through primary_group with local disk cache paths so
        // GitHub-hosted .mrs/.yaml rulesets download reliably in China and cache across restarts.
        harden_rule_providers(&mut map, &primary_group);

        // Prepend leak-prevention rules, then user-configured direct/proxy domains and IPs at the very top.
        crate::global_rules::prepend_security_rules_to_mapping(
            &mut map,
            opts.anti_webrtc,
            opts.anti_dns_leak,
            opts.anti_ip_leak,
            opts.ipv6,
            &primary_group,
        );
        crate::global_rules::prepend_user_rules_to_mapping(
            &mut map,
            &opts.direct_rules,
            &opts.proxy_rules,
            &primary_group,
        );

        // Only enable Windows socket-table process inspection if rules actually match PROCESS-*.
        let has_proc_rules = rules_use_process_matching(&map);
        map.insert(
            Value::String("find-process-mode".into()),
            Value::String(if has_proc_rules { "strict" } else { "off" }.into()),
        );

        // Always load TLS/HTTP/QUIC sniffer for TUN so domain rules match cleanly with redir-host.
        ensure_sniffer(&mut map);
    }

    // DNS policy:
    // - tun_enable == false: `dns:` was stripped above for instant non-TUN latency probing.
    // - override_dns == true: inject Orbsi's encrypted DoH redir-host DNS (zero Fake-IP NXDOMAIN,
    //   domestic `#DIRECT` DoH + proxied `#<primary_group>` TCP DNS for overseas).
    // - override_dns == false (DEFAULT): preserve valid imported YAML `dns:` verbatim (aligning
    //   `dns.ipv6` and ensuring `default-nameserver` / `proxy-server-nameserver` exist so proxy
    //   hostnames never deadlock on first connect). Whenever the imported `dns:` is missing,
    //   disabled, lacks `nameserver`, relies on Mihomo's unbundled MMDB/GeoIP/GeoSite (including
    //   `dns.fallback` where Mihomo defaults `fallback-filter.geoip` to `true`!), or references a
    //   `rule-set:` missing from the active `rule-providers`, inject Orbsi's stable redir-host DNS
    //   so Mihomo boots in <10ms instead of stalling on `MMDB invalid, remove and download`.
    if opts.tun_enable {
        if opts.override_dns {
            map.insert(
                Value::String("dns".into()),
                build_stable_redir_dns(
                    opts.ipv6,
                    &primary_group,
                    &opts.direct_dns,
                    &opts.proxy_dns,
                    &opts.direct_rules,
                    opts.dns_strategy,
                ),
            );
        } else {
            harden_imported_dns(
                &mut map,
                opts.ipv6,
                &primary_group,
                &opts.direct_dns,
                &opts.direct_rules,
            );
        }
        inject_ruleset_direct_dns_policy(&mut map, &opts.direct_dns);
    }

    // Pure TUN Virtual NIC block (Mihomo v1.19.34 Windows defaults with full LAN/broadcast bypass)
    map.insert(
        Value::String("tun".into()),
        build_tun_value(opts.tun_enable, opts.ipv6, opts.anti_ip_leak, opts.tun_stack),
    );

    let yaml = serde_yaml_ng::to_string(&Value::Mapping(map))
        .map_err(|e| format!("序列化运行配置失败: {e}"))?;

    Ok(RuntimeConfigResult {
        yaml,
        primary_group,
        nodes,
    })
}

fn build_tun_value(enable: bool, _ipv6: bool, strict_route: bool, tun_stack: TunStackMode) -> Value {
    let mut tun = Mapping::new();
    tun.insert(Value::String("enable".into()), Value::Bool(enable));
    #[cfg(not(any(target_os = "macos", target_os = "android")))]
    tun.insert(Value::String("device".into()), Value::String("T".into()));
    #[cfg(any(target_os = "macos", target_os = "android"))]
    {
        tun.insert("file-descriptor".into(), Value::Number(3.into()));
        tun.insert("inet4-address".into(), Value::Sequence(vec!["198.18.0.1/30".into()]));
        if _ipv6 { tun.insert("inet6-address".into(), Value::Sequence(vec!["fdfe:dcba:9876::1/126".into()])); }
    }
    // User-space `gvisor` stack is default so Wintun never collides with third-party
    // AV/firewall WFP or NDIS callout drivers (e.g. Kaspersky, AdGuard WFP) in Windows `NETIO`.
    let stack_str = if cfg!(target_os = "android") {
        "gvisor"
    } else {
        tun_stack.as_str()
    };
    tun.insert(Value::String("stack".into()), Value::String(stack_str.into()));
    // Standard 1500 MTU prevents jumbo-frame PMTU blackholes on Wi-Fi, PPPoE, and Hyper-V NICs.
    tun.insert(Value::String("mtu".into()), Value::Number(1500.into()));
    tun.insert(Value::String("auto-route".into()), Value::Bool(!cfg!(any(target_os = "macos", target_os = "android"))));
    tun.insert(
        Value::String("auto-detect-interface".into()),
        Value::Bool(!cfg!(target_os = "android")),
    );
    tun.insert(Value::String("strict-route".into()), Value::Bool(strict_route));
    tun.insert(
        Value::String("endpoint-independent-nat".into()),
        Value::Bool(true),
    );
    tun.insert(
        Value::String("dns-hijack".into()),
        Value::Sequence(vec![
            Value::String("any:53".into()),
            Value::String("tcp://any:53".into()),
        ]),
    );
    // Complete RFC local / LAN / CGNAT / multicast / broadcast exclusion set so LAN discovery
    // protocols (KDE Connect UDP 1716 -> 255.255.255.255, LocalSend, mDNS, SSDP, SMB, Tailscale)
    // bypass TUN cleanly instead of being swallowed by a `240.0.0.0/4` complement route.
    let excludes = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ];
    tun.insert(
        Value::String("route-exclude-address".into()),
        Value::Sequence(excludes.into_iter().map(|s| Value::String(s.into())).collect()),
    );
    Value::Mapping(tun)
}

/// Encodes characters that have special syntactic meaning inside Mihomo DNS URL fragments
/// (`#proxy&param=val`), keeping ASCII, spaces, CJK, and emoji readable.
fn encode_dns_proxy_tag(primary_group: &str) -> String {
    let mut out = String::with_capacity(primary_group.len());
    for ch in primary_group.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '#' => out.push_str("%23"),
            '&' => out.push_str("%26"),
            '?' => out.push_str("%3F"),
            '=' => out.push_str("%3D"),
            _ => out.push(ch),
        }
    }
    out
}

fn value_contains_geo_dat_ref(val: &Value) -> bool {
    match val {
        Value::String(s) => {
            let lower = s.trim().to_ascii_lowercase();
            lower.starts_with("geosite:") || lower.starts_with("geoip:")
        }
        Value::Sequence(seq) => seq.iter().any(value_contains_geo_dat_ref),
        Value::Mapping(map) => map
            .iter()
            .any(|(k, v)| value_contains_geo_dat_ref(k) || value_contains_geo_dat_ref(v)),
        _ => false,
    }
}

fn value_contains_missing_rule_set(val: &Value, active_providers: &HashSet<String>) -> bool {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            // Mihomo `nameserver-policy` / `fake-ip-filter` supports `rule-set:a,b`
            if let Some(rest) = trimmed
                .strip_prefix("rule-set:")
                .or_else(|| trimmed.strip_prefix("RULE-SET:"))
            {
                rest.split(',')
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                    .any(|name| !active_providers.contains(name))
            } else {
                false
            }
        }
        Value::Sequence(seq) => seq
            .iter()
            .any(|item| value_contains_missing_rule_set(item, active_providers)),
        Value::Mapping(map) => map.iter().any(|(k, v)| {
            value_contains_missing_rule_set(k, active_providers)
                || value_contains_missing_rule_set(v, active_providers)
        }),
        _ => false,
    }
}

/// Sanitizes an imported subscription's `dns:` block when `override_dns == false` and TUN is active:
/// - Missing `dns:`, `dns.enable: false`, empty `nameserver`, unbundled `geosite:`/`geoip:` refs,
///   `fallback-filter.geosite`, `fallback-filter.geoip: true` (including Mihomo's implicit default
///   `geoip: true` whenever `dns.fallback` is non-empty!), or `rule-set:` refs missing from active
///   `rule-providers` all fall back cleanly to Orbsi's stable redir-host DNS so Mihomo boots in
///   milliseconds without stalling on `MMDB invalid, remove and download`.
/// - Valid self-contained custom `dns:` blocks are preserved with `ipv6` aligned and
///   `default-nameserver` / `proxy-server-nameserver` (`#DIRECT`) ensured.
fn harden_imported_dns(
    map: &mut Mapping,
    ipv6: bool,
    primary_group: &str,
    direct_dns: &[String],
    direct_rules: &[String],
) {
    let active_providers: HashSet<String> = map
        .get(Value::String("rule-providers".into()))
        .and_then(|v| v.as_mapping())
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let key = Value::String("dns".into());
    let needs_replacement = match map.get(&key) {
        Some(Value::Mapping(dns_map)) => {
            let disabled = dns_map
                .get(Value::String("enable".into()))
                .and_then(|v| v.as_bool())
                == Some(false);
            let missing_nameserver = dns_map
                .get(Value::String("nameserver".into()))
                .and_then(|v| v.as_sequence())
                .is_none_or(|s| s.is_empty());
            let has_fallback = dns_map
                .get(Value::String("fallback".into()))
                .and_then(|v| v.as_sequence())
                .is_some_and(|s| !s.is_empty());
            let fallback_filter = dns_map
                .get(Value::String("fallback-filter".into()))
                .and_then(|v| v.as_mapping());
            // In Mihomo, ANY non-empty `dns.fallback` defaults `fallback-filter.geoip` to `true`,
            // synchronously downloading `country.mmdb` from GitHub before opening the controller!
            let fallback_uses_mmdb = match fallback_filter
                .and_then(|ff| ff.get(Value::String("geoip".into())))
                .and_then(|v| v.as_bool())
            {
                Some(true) => true,
                Some(false) => false,
                None => has_fallback,
            };
            let fallback_uses_geosite = fallback_filter
                .and_then(|ff| ff.get(Value::String("geosite".into())))
                .and_then(|v| v.as_sequence())
                .is_some_and(|s| !s.is_empty());
            let uses_unbundled_geo = fallback_uses_mmdb
                || fallback_uses_geosite
                || dns_map
                    .get(Value::String("nameserver-policy".into()))
                    .is_some_and(value_contains_geo_dat_ref)
                || dns_map
                    .get(Value::String("fake-ip-filter".into()))
                    .is_some_and(value_contains_geo_dat_ref);
            let uses_missing_ruleset = dns_map
                .get(Value::String("nameserver-policy".into()))
                .is_some_and(|v| value_contains_missing_rule_set(v, &active_providers))
                || dns_map
                    .get(Value::String("fake-ip-filter".into()))
                    .is_some_and(|v| value_contains_missing_rule_set(v, &active_providers));
            disabled || missing_nameserver || uses_unbundled_geo || uses_missing_ruleset
        }
        _ => true,
    };

    if needs_replacement {
        map.insert(
            key,
            build_stable_redir_dns(
                ipv6,
                primary_group,
                direct_dns,
                &[],
                direct_rules,
                DnsStrategy::RedirHost,
            ),
        );
        return;
    }

    if let Some(Value::Mapping(dns_map)) = map.get_mut(&key) {
        dns_map.insert(Value::String("enable".into()), Value::Bool(true));
        dns_map.insert(Value::String("ipv6".into()), Value::Bool(ipv6));
        let default_ns_key = Value::String("default-nameserver".into());
        let missing_default_ns = dns_map
            .get(&default_ns_key)
            .and_then(|v| v.as_sequence())
            .is_none_or(|s| s.is_empty());
        if missing_default_ns {
            dns_map.insert(
                default_ns_key,
                Value::Sequence(vec![
                    Value::String("223.5.5.5".into()),
                    Value::String("119.29.29.29".into()),
                ]),
            );
        }
        let proxy_ns_key = Value::String("proxy-server-nameserver".into());
        let missing_proxy_ns = dns_map
            .get(&proxy_ns_key)
            .and_then(|v| v.as_sequence())
            .is_none_or(|s| s.is_empty());
        if missing_proxy_ns {
            dns_map.insert(
                proxy_ns_key,
                Value::Sequence(resolve_direct_dns_values(direct_dns)),
            );
        }
        let direct_ns_key = Value::String("direct-nameserver".into());
        let missing_direct_ns = dns_map
            .get(&direct_ns_key)
            .and_then(|v| v.as_sequence())
            .is_none_or(|s| s.is_empty());
        if missing_direct_ns {
            dns_map.insert(
                direct_ns_key,
                Value::Sequence(resolve_direct_dns_values(direct_dns)),
            );
        }
        let respect_rules_key = Value::String("respect-rules".into());
        dns_map
            .entry(respect_rules_key)
            .or_insert_with(|| Value::Bool(true));
        apply_direct_rule_dns_policy(dns_map, direct_rules, &resolve_direct_dns_values(direct_dns));
    }
}

fn resolve_direct_dns_values(direct_dns: &[String]) -> Vec<Value> {
    if direct_dns.is_empty() {
        // Use pure OS system DNS without racing public DoH/DoT servers, which otherwise
        // win the race against `system` and silently override the user's system resolver.
        return vec![Value::String("system".into())];
    }
    direct_dns
        .iter()
        .map(|s| {
            if s.contains('#') || s.eq_ignore_ascii_case("system") || s.starts_with("dhcp://") {
                Value::String(s.clone())
            } else {
                Value::String(format!("{s}#DIRECT"))
            }
        })
        .collect()
}

fn apply_direct_rule_dns_policy(
    dns_map: &mut Mapping,
    direct_rules: &[String],
    direct_dns_vals: &[Value],
) {
    if direct_rules.is_empty() {
        return;
    }
    let policy_key = Value::String("nameserver-policy".into());
    let policy_val = dns_map
        .entry(policy_key)
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    if let Some(policy_map) = policy_val.as_mapping_mut() {
        for entry in direct_rules {
            let trimmed = entry.trim();
            if trimmed.is_empty()
                || trimmed.to_ascii_uppercase().starts_with("PROCESS-NAME,")
                || trimmed.contains('/')
                || trimmed.parse::<std::net::IpAddr>().is_ok()
            {
                continue;
            }
            policy_map.insert(
                Value::String(format!("+.{trimmed}")),
                Value::Sequence(direct_dns_vals.to_vec()),
            );
        }
    }
}

/// Builds a rock-solid `redir-host` DNS block with `respect-rules: true` and domestic resilience:
/// - Direct DNS (`direct-nameserver`, `proxy-server-nameserver`, CN & user direct domains) defaults to `system`.
/// - Proxy DNS (`nameserver`) resolves overseas domains over `tcp://8.8.8.8#<primary_group>` & `tcp://1.1.1.1#<primary_group>` (or user-configured proxy DNS).
fn build_stable_redir_dns(
    ipv6: bool,
    primary_group: &str,
    direct_dns: &[String],
    proxy_dns: &[String],
    direct_rules: &[String],
    dns_strategy: DnsStrategy,
) -> Value {
    let domestic_dns = resolve_direct_dns_values(direct_dns);

    let mut policy = Mapping::new();
    for domain in [
        "+.lan",
        "+.local",
        "+.home.arpa",
        "+.cn",
        "+.baidu.com",
        "+.qq.com",
        "+.weixin.qq.com",
        "+.taobao.com",
        "+.tmall.com",
        "+.jd.com",
        "+.bilibili.com",
        "+.zhihu.com",
        "+.douyin.com",
        "+.aliyun.com",
        "+.163.com",
        "+.weibo.com",
        "+.alipay.com",
        "+.msftconnecttest.com",
        "+.msftncsi.com",
    ] {
        policy.insert(
            Value::String(domain.into()),
            Value::Sequence(domestic_dns.clone()),
        );
    }

    let proxy_tag = encode_dns_proxy_tag(primary_group);

    let mut dns = Mapping::new();
    dns.insert(Value::String("enable".into()), Value::Bool(true));
    dns.insert(
        Value::String("cache-algorithm".into()),
        Value::String("arc".into()),
    );
    dns.insert(Value::String("prefer-h3".into()), Value::Bool(false));
    dns.insert(Value::String("ipv6".into()), Value::Bool(ipv6));
    let enhanced_mode = match dns_strategy {
        DnsStrategy::RedirHost => "redir-host",
        DnsStrategy::FakeIp => "fake-ip",
    };
    dns.insert(
        Value::String("enhanced-mode".into()),
        Value::String(enhanced_mode.into()),
    );
    if dns_strategy == DnsStrategy::FakeIp {
        dns.insert(
            Value::String("fake-ip-range".into()),
            Value::String("198.18.0.1/16".into()),
        );
        dns.insert(
            Value::String("fake-ip-filter".into()),
            Value::Sequence(
                [
                    "*.lan",
                    "+.local",
                    "+.home.arpa",
                    "+.msftconnecttest.com",
                    "+.msftncsi.com",
                    "time.*",
                    "ntp.*",
                    "localhost.ptlogin2.qq.com",
                ]
                .into_iter()
                .map(|s| Value::String(s.into()))
                .collect(),
            ),
        );
    }
    dns.insert(Value::String("respect-rules".into()), Value::Bool(true));
    dns.insert(
        Value::String("direct-nameserver-follow-policy".into()),
        Value::Bool(false),
    );
    let default_ns: Vec<Value> = {
        let plain_ips: Vec<Value> = direct_dns
            .iter()
            .filter_map(|entry| {
                let addr = entry.split('#').next()?.trim();
                addr.parse::<std::net::IpAddr>()
                    .ok()
                    .map(|ip| Value::String(ip.to_string()))
            })
            .collect();
        if plain_ips.is_empty() {
            vec![
                Value::String("223.5.5.5".into()),
                Value::String("119.29.29.29".into()),
            ]
        } else {
            plain_ips
        }
    };
    dns.insert(
        Value::String("default-nameserver".into()),
        Value::Sequence(default_ns),
    );
    dns.insert(
        Value::String("proxy-server-nameserver".into()),
        Value::Sequence(domestic_dns.clone()),
    );
    dns.insert(
        Value::String("direct-nameserver".into()),
        Value::Sequence(domestic_dns.clone()),
    );
    dns.insert(
        Value::String("nameserver-policy".into()),
        Value::Mapping(policy),
    );
    apply_direct_rule_dns_policy(&mut dns, direct_rules, &domestic_dns);
    let nameservers: Vec<Value> = if proxy_dns.is_empty() {
        vec![
            Value::String(format!("https://dns.google/dns-query#{proxy_tag}")),
            Value::String(format!("https://cloudflare-dns.com/dns-query#{proxy_tag}")),
            Value::String(format!("tls://8.8.8.8#{proxy_tag}")),
            Value::String(format!("tls://1.1.1.1#{proxy_tag}")),
        ]
    } else {
        proxy_dns
            .iter()
            .map(|s| {
                if s.contains('#') || s.eq_ignore_ascii_case("system") || s.starts_with("dhcp://") {
                    Value::String(s.clone())
                } else {
                    Value::String(format!("{s}#{proxy_tag}"))
                }
            })
            .collect()
    };
    dns.insert(
        Value::String("nameserver".into()),
        Value::Sequence(nameservers),
    );
    Value::Mapping(dns)
}

/// Ensures `dns.nameserver-policy` maps bundled CN/private rule-sets to `direct_dns` when
/// those providers are present in `rule-providers`, so domestic domains resolve locally in <15ms
/// without round-tripping through overseas proxy DNS.
fn inject_ruleset_direct_dns_policy(map: &mut Mapping, direct_dns: &[String]) {
    let active_providers: HashSet<String> = map
        .get(Value::String("rule-providers".into()))
        .and_then(|v| v.as_mapping())
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if active_providers.is_empty() {
        return;
    }
    let domestic_dns = resolve_direct_dns_values(direct_dns);
    let Some(Value::Mapping(dns_map)) = map.get_mut(Value::String("dns".into())) else {
        return;
    };
    let policy_val = dns_map
        .entry(Value::String("nameserver-policy".into()))
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    if let Some(policy_map) = policy_val.as_mapping_mut() {
        for name in ["private_domain", "cn_domain", "apple_cn", "icloud"] {
            if active_providers.contains(name) {
                policy_map
                    .entry(Value::String(format!("rule-set:{name}")))
                    .or_insert_with(|| Value::Sequence(domestic_dns.clone()));
            }
        }
    }
}

fn ensure_sniffer(map: &mut Mapping) {
    let key = Value::String("sniffer".into());
    if map.contains_key(&key) {
        return;
    }
    let mut http_cfg = Mapping::new();
    http_cfg.insert(
        Value::String("ports".into()),
        Value::Sequence(vec![
            Value::Number(80.into()),
            Value::String("8080-8880".into()),
        ]),
    );
    http_cfg.insert(Value::String("override-destination".into()), Value::Bool(true));

    let mut tls_cfg = Mapping::new();
    tls_cfg.insert(
        Value::String("ports".into()),
        Value::Sequence(vec![Value::Number(443.into()), Value::Number(8443.into())]),
    );

    let mut quic_cfg = Mapping::new();
    quic_cfg.insert(
        Value::String("ports".into()),
        Value::Sequence(vec![Value::Number(443.into()), Value::Number(8443.into())]),
    );

    let mut sniff_map = Mapping::new();
    sniff_map.insert(Value::String("HTTP".into()), Value::Mapping(http_cfg));
    sniff_map.insert(Value::String("TLS".into()), Value::Mapping(tls_cfg));
    sniff_map.insert(Value::String("QUIC".into()), Value::Mapping(quic_cfg));

    let mut sniffer = Mapping::new();
    sniffer.insert(Value::String("enable".into()), Value::Bool(true));
    sniffer.insert(Value::String("force-dns-mapping".into()), Value::Bool(true));
    sniffer.insert(Value::String("parse-pure-ip".into()), Value::Bool(true));
    sniffer.insert(Value::String("override-destination".into()), Value::Bool(true));
    sniffer.insert(Value::String("sniff".into()), Value::Mapping(sniff_map));
    sniffer.insert(
        Value::String("skip-domain".into()),
        Value::Sequence(vec![
            Value::String("Mijia Cloud".into()),
            Value::String("+.push.apple.com".into()),
            Value::String("+.lan".into()),
            Value::String("+.local".into()),
        ]),
    );
    map.insert(key, Value::Mapping(sniffer));
}

fn neutralize_auto_switch_groups(map: &mut Mapping, primary_group: &str) {
    let Some(Value::Sequence(groups)) = map.get_mut(Value::String("proxy-groups".into())) else {
        return;
    };

    let mut neutralized: HashSet<String> = HashSet::new();
    for g in groups.iter_mut() {
        let Some(gm) = g.as_mapping_mut() else { continue };
        let gname = gm
            .get(Value::String("name".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if gname.is_empty() || gname == primary_group {
            continue;
        }
        let gtype = gm
            .get(Value::String("type".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if matches!(
            gtype.to_ascii_lowercase().as_str(),
            "url-test" | "fallback" | "load-balance"
        ) {
            neutralized.insert(gname);
            gm.insert(Value::String("type".into()), Value::String("select".into()));
            for probe_key in [
                "url",
                "interval",
                "tolerance",
                "timeout",
                "lazy",
                "expected-status",
                "max-failed-times",
                "strategy",
            ] {
                gm.remove(Value::String(probe_key.into()));
            }
            gm.insert(
                Value::String("proxies".into()),
                Value::Sequence(vec![Value::String(primary_group.to_string())]),
            );
        }
    }

    if neutralized.is_empty() {
        return;
    }

    // Remove neutralized group names from remaining select groups so `auto_group -> primary_group`
    // can never form a dependency cycle in Mihomo.
    for g in groups.iter_mut() {
        let Some(gm) = g.as_mapping_mut() else { continue };
        let gname = gm
            .get(Value::String("name".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if neutralized.contains(gname) {
            continue;
        }
        if let Some(Value::Sequence(proxies)) = gm.get_mut(Value::String("proxies".into())) {
            let had_any = !proxies.is_empty();
            proxies.retain(|v| v.as_str().is_none_or(|s| !neutralized.contains(s)));
            if had_any && proxies.is_empty() {
                proxies.push(Value::String("DIRECT".into()));
            }
        }
    }
}

/// Converts unbundled `GEOIP` / `GEOSITE` rules in `rules` and `sub-rules` into proxied MetaCubeX
/// `.mrs` `rule-providers`, and removes unbundled `IP-ASN` rules so Mihomo never stalls startup
/// attempting to download `country.mmdb`, `geosite.dat`, or `ASN.mmdb` directly from GitHub.
fn rewrite_unbundled_geo_rules(map: &mut Mapping) {
    let mut injected_providers: Vec<(String, &'static str, String)> = Vec::new();

    if let Some(Value::Sequence(rules)) = map.get_mut(Value::String("rules".into())) {
        rewrite_rule_sequence(rules, &mut injected_providers);
    }
    if let Some(Value::Mapping(sub_rules)) = map.get_mut(Value::String("sub-rules".into())) {
        for (_, v) in sub_rules.iter_mut() {
            if let Value::Sequence(seq) = v {
                rewrite_rule_sequence(seq, &mut injected_providers);
            }
        }
    }

    if injected_providers.is_empty() {
        return;
    }

    let rp_key = Value::String("rule-providers".into());
    let entry = map
        .entry(rp_key)
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    if !entry.is_mapping() {
        *entry = Value::Mapping(Mapping::new());
    }
    if let Some(providers) = entry.as_mapping_mut() {
        for (name, behavior, url) in injected_providers {
            let pkey = Value::String(name);
            if providers.contains_key(&pkey) {
                continue;
            }
            let mut pm = Mapping::new();
            pm.insert(Value::String("type".into()), Value::String("http".into()));
            pm.insert(
                Value::String("behavior".into()),
                Value::String(behavior.into()),
            );
            pm.insert(Value::String("format".into()), Value::String("mrs".into()));
            pm.insert(Value::String("url".into()), Value::String(url));
            pm.insert(Value::String("interval".into()), Value::Number(86400.into()));
            providers.insert(pkey, Value::Mapping(pm));
        }
    }
}

fn rewrite_rule_sequence(
    rules: &mut Vec<Value>,
    injected: &mut Vec<(String, &'static str, String)>,
) {
    let mut out = Vec::with_capacity(rules.len());
    for item in rules.drain(..) {
        let Some(s) = item.as_str() else {
            out.push(item);
            continue;
        };
        if let Some(rewritten) = rewrite_single_geo_rule(s, injected) {
            out.push(Value::String(rewritten));
        }
    }
    *rules = out;
}

fn safe_provider_slug(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else if c == '!' {
                'n'
            } else {
                '_'
            }
        })
        .collect()
}

fn register_geoip_provider(
    raw_code: &str,
    injected: &mut Vec<(String, &'static str, String)>,
) -> Option<String> {
    let lower = raw_code.trim().to_ascii_lowercase();
    if lower.is_empty()
        || !lower
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return None;
    }
    let mrs_name = if lower == "lan" { "private" } else { lower.as_str() };
    let provider_name = format!("orbsi_geoip_{}", safe_provider_slug(mrs_name));
    let url = format!(
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/{mrs_name}.mrs"
    );
    injected.push((provider_name.clone(), "ipcidr", url));
    Some(provider_name)
}

fn register_geosite_provider(
    raw_cat: &str,
    injected: &mut Vec<(String, &'static str, String)>,
) -> Option<String> {
    let lower = raw_cat.trim().to_ascii_lowercase();
    if lower.is_empty()
        || !lower
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '!' | '@'))
    {
        return None;
    }
    let provider_name = format!("orbsi_geosite_{}", safe_provider_slug(&lower));
    let url = format!(
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{lower}.mrs"
    );
    injected.push((provider_name.clone(), "domain", url));
    Some(provider_name)
}

/// Returns `Some(rewritten_rule)` or `None` if the rule must be dropped (e.g. unbundled `IP-ASN`).
fn rewrite_single_geo_rule(
    rule: &str,
    injected: &mut Vec<(String, &'static str, String)>,
) -> Option<String> {
    let trimmed = rule.trim();
    let upper = trimmed.to_ascii_uppercase();

    // Unbundled `ASN.mmdb` rules (top-level or inside compound AND/OR/NOT) would stall startup.
    if upper.starts_with("IP-ASN,") || upper.contains("(IP-ASN,") {
        return None;
    }

    if let Some((head, rest)) = trimmed.split_once(',') {
        let head_upper = head.trim().to_ascii_uppercase();
        if head_upper == "GEOIP" {
            let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
            if parts.len() >= 2 {
                let provider = register_geoip_provider(parts[0], injected)?;
                let mut rebuilt = format!("RULE-SET,{provider},{}", parts[1]);
                for extra in &parts[2..] {
                    if !extra.is_empty() {
                        rebuilt.push(',');
                        rebuilt.push_str(extra);
                    }
                }
                return Some(rebuilt);
            }
            return None;
        }
        if head_upper == "GEOSITE" {
            let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
            if parts.len() >= 2 {
                let provider = register_geosite_provider(parts[0], injected)?;
                let mut rebuilt = format!("RULE-SET,{provider},{}", parts[1]);
                for extra in &parts[2..] {
                    if !extra.is_empty() {
                        rebuilt.push(',');
                        rebuilt.push_str(extra);
                    }
                }
                return Some(rebuilt);
            }
            return None;
        }
    }

    // Compound logic rules like `AND,((NETWORK,TCP),(GEOIP,CN)),DIRECT` or `NOT,((GEOSITE,cn)),Proxy`
    if upper.contains("(GEOIP,") || upper.contains("(GEOSITE,") {
        return rewrite_compound_geo_atoms(trimmed, injected);
    }

    Some(trimmed.to_string())
}

fn rewrite_compound_geo_atoms(
    rule: &str,
    injected: &mut Vec<(String, &'static str, String)>,
) -> Option<String> {
    let mut out = String::with_capacity(rule.len() + 32);
    let bytes = rule.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            let rest = &rule[i + 1..];
            let rest_upper = rest.to_ascii_uppercase();
            let atom_kind = if rest_upper.starts_with("GEOIP,") {
                Some(("GEOIP", 6usize))
            } else if rest_upper.starts_with("GEOSITE,") {
                Some(("GEOSITE", 8usize))
            } else {
                None
            };
            if let Some((kind, prefix_len)) = atom_kind {
                if let Some(close_rel) = rest.find(')') {
                    let arg_raw = &rest[prefix_len..close_rel];
                    let (code, suffix) = match arg_raw.split_once(',') {
                        Some((c, s)) => (c.trim(), Some(s.trim())),
                        None => (arg_raw.trim(), None),
                    };
                    let provider = if kind == "GEOIP" {
                        register_geoip_provider(code, injected)?
                    } else {
                        register_geosite_provider(code, injected)?
                    };
                    out.push_str("(RULE-SET,");
                    out.push_str(&provider);
                    if let Some(s) = suffix.filter(|s| !s.is_empty()) {
                        out.push(',');
                        out.push_str(s);
                    }
                    out.push(')');
                    i += 1 + close_rel + 1;
                    continue;
                }
            }
        }
        let ch = rule[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

fn sanitize_untrusted_providers(map: &mut Mapping) {
    for section in ["rule-providers", "proxy-providers"] {
        let Some(Value::Mapping(providers)) = map.get_mut(Value::String(section.into())) else {
            continue;
        };
        providers.retain(|_, v| {
            let Some(pm) = v.as_mapping() else {
                return false;
            };
            let kind = pm
                .get(Value::String("type".into()))
                .and_then(|t| t.as_str())
                .unwrap_or("");
            // Block `type: file` so remote subscriptions cannot probe arbitrary local files
            // under the LocalSystem helper service.
            !kind.eq_ignore_ascii_case("file")
        });
        for v in providers.values_mut() {
            let Some(pm) = v.as_mapping_mut() else {
                continue;
            };
            if let Some(p) = pm.get(Value::String("path".into())).and_then(|s| s.as_str()) {
                let p_trim = p.trim();
                if p_trim.contains("..") || p_trim.starts_with('/') || p_trim.starts_with('\\') || p_trim.contains(':') {
                    pm.remove(Value::String("path".into()));
                }
            }
        }
    }
}

fn harden_rule_providers(map: &mut Mapping, primary_group: &str) {
    let valid_groups: HashSet<String> = map
        .get(Value::String("proxy-groups".into()))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|g| {
                    g.as_mapping()?
                        .get(Value::String("name".into()))?
                        .as_str()
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();

    let Some(Value::Mapping(providers)) = map.get_mut(Value::String("rule-providers".into())) else {
        return;
    };
    for (k, v) in providers.iter_mut() {
        let Some(pm) = v.as_mapping_mut() else { continue };
        let is_http = pm
            .get(Value::String("type".into()))
            .and_then(|t| t.as_str())
            .is_some_and(|t| t.eq_ignore_ascii_case("http"));
        if !is_http {
            continue;
        }
        let url_str = pm
            .get(Value::String("url".into()))
            .and_then(|u| u.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_github_hosted = url_str.contains("githubusercontent.com")
            || url_str.contains("github.com")
            || url_str.contains("jsdelivr.net");
        let proxy_key = Value::String("proxy".into());
        let needs_proxy_override = match pm.get(&proxy_key).and_then(|p| p.as_str()) {
            None => true,
            Some(p) if p.trim().is_empty() => true,
            Some(p) if p.eq_ignore_ascii_case("DIRECT") && is_github_hosted => true,
            Some(p) if !p.eq_ignore_ascii_case("DIRECT") && !valid_groups.contains(p) => true,
            _ => false,
        };
        if needs_proxy_override {
            pm.insert(proxy_key, Value::String(primary_group.to_string()));
        }
        let path_key = Value::String("path".into());
        if !pm.contains_key(&path_key) {
            let name = k.as_str().unwrap_or("ruleset");
            let safe: String = name
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' })
                .collect();
            let ext = pm
                .get(Value::String("format".into()))
                .and_then(|f| f.as_str())
                .filter(|f| f.eq_ignore_ascii_case("mrs"))
                .map(|_| "mrs")
                .unwrap_or("yaml");
            pm.insert(path_key, Value::String(format!("./ruleset/{safe}.{ext}")));
        }
    }
}

fn rules_use_process_matching(map: &Mapping) -> bool {
    let Some(Value::Sequence(rules)) = map.get(Value::String("rules".into())) else {
        return false;
    };
    rules.iter().any(|r| {
        r.as_str()
            .is_some_and(|s| s.to_ascii_uppercase().contains("PROCESS-"))
    })
}

fn extract_nodes_from_mapping(map: &Mapping) -> Vec<NodeItem> {
    let Some(Value::Sequence(proxies)) = map.get(Value::String("proxies".into())) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut nodes = Vec::new();
    for item in proxies {
        let Value::Mapping(pm) = item else { continue };
        let Some(name) = pm
            .get(Value::String("name".into()))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if !seen.insert(name.to_string()) {
            continue;
        }
        let raw_type = pm
            .get(Value::String("type".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("proxy");
        // A subscription can define direct/pass adapters for its own rules.
        // They must never become the automatic fallback when a node disappears.
        if matches!(raw_type.trim().to_ascii_lowercase().as_str(), "direct" | "pass") {
            continue;
        }
        nodes.push(NodeItem {
            name: name.to_string(),
            protocol: short_protocol_badge(raw_type),
            region_code: infer_region_code(name),
            delay_ms: None,
            delay_error: None,
        });
    }
    nodes
}

// Group names are interpolated into comma-delimited rule strings. Keep unsafe groups
// intact for references from the subscription, but never use them as rule targets.
fn valid_rule_target(name: &str) -> bool {
    !name.is_empty() && name.trim() == name && !name.contains([',', '\r', '\n'])
}

fn detect_or_inject_primary_group(map: &mut Mapping, nodes: &[NodeItem]) -> String {
    let node_names: HashSet<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
    let preferred_hints = [
        "orbsi",
        "节点选择",
        "手动选择",
        "代理",
        "proxy",
        "select",
        "main",
        "si",
        "ai",
    ];

    if let Some(Value::Sequence(groups)) = map.get(Value::String("proxy-groups".into())) {
        let mut best: Option<(usize, String)> = None;
        for g in groups {
            let Value::Mapping(gm) = g else { continue };
            let gtype = gm
                .get(Value::String("type".into()))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !gtype.eq_ignore_ascii_case("select") {
                continue;
            }
            let Some(gname) = gm.get(Value::String("name".into())).and_then(|v| v.as_str()) else {
                continue;
            };
            if !valid_rule_target(gname) {
                continue;
            }
            let gproxies = gm
                .get(Value::String("proxies".into()))
                .and_then(|v| v.as_sequence());
            let direct_node_hits = gproxies
                .map(|seq| {
                    seq.iter()
                        .filter_map(|v| v.as_str())
                        .filter(|p| node_names.contains(*p))
                        .count()
                })
                .unwrap_or(0);
            if direct_node_hits == 0 {
                continue;
            }
            let lower = gname.to_lowercase();
            let hint_bonus = if preferred_hints.iter().any(|h| lower.contains(h)) {
                10_000
            } else {
                0
            };
            let score = hint_bonus + direct_node_hits;
            if best.as_ref().is_none_or(|(b, _)| score > *b) {
                best = Some((score, gname.to_string()));
            }
        }
        if let Some((_, chosen)) = best {
            return chosen;
        }
    }

    // Fallback for real-world airport YAMLs where the top `select` group (e.g. `节点选择`
    // referenced by `MATCH,节点选择`) only lists sub-groups like `[自动选择, 香港节点]` rather
    // than direct nodes: attach all direct nodes into that existing `select` group so clicking
    // any node in Orbsi actually routes traffic through it instead of creating an orphan group.
    let match_target: Option<String> = map
        .get(Value::String("rules".into()))
        .and_then(|v| v.as_sequence())
        .and_then(|rules| {
            rules.iter().rev().find_map(|r| {
                let s = r.as_str()?.trim();
                let rest = s
                    .strip_prefix("MATCH,")
                    .or_else(|| s.strip_prefix("match,"))?;
                let target = rest.split(',').next()?.trim();
                if target.is_empty()
                    || target.eq_ignore_ascii_case("DIRECT")
                    || target.eq_ignore_ascii_case("REJECT")
                {
                    None
                } else {
                    Some(target.to_string())
                }
            })
        });

    if let Some(Value::Sequence(groups)) = map.get_mut(Value::String("proxy-groups".into())) {
        let mut target_idx: Option<usize> = None;
        if let Some(ref mt) = match_target && valid_rule_target(mt) {
            target_idx = groups.iter().position(|g| {
                g.as_mapping().is_some_and(|gm| {
                    gm.get(Value::String("type".into()))
                        .and_then(|v| v.as_str())
                        .is_some_and(|t| t.eq_ignore_ascii_case("select"))
                        && gm
                            .get(Value::String("name".into()))
                            .and_then(|v| v.as_str())
                            == Some(mt.as_str())
                })
            });
        }
        if target_idx.is_none() {
            target_idx = groups.iter().position(|g| {
                g.as_mapping().is_some_and(|gm| {
                    gm.get(Value::String("type".into()))
                        .and_then(|v| v.as_str())
                        .is_some_and(|t| t.eq_ignore_ascii_case("select"))
                        && gm
                            .get(Value::String("name".into()))
                            .and_then(|v| v.as_str())
                            .is_some_and(valid_rule_target)
                })
            });
        }
        if let Some(idx) = target_idx {
            if let Some(gm) = groups[idx].as_mapping_mut() {
                let gname = gm
                    .get(Value::String("name".into()))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Orbsi")
                    .to_string();
                let key = Value::String("proxies".into());
                let entry = gm
                    .entry(key)
                    .or_insert_with(|| Value::Sequence(Vec::new()));
                if let Some(seq) = entry.as_sequence_mut() {
                    let existing: HashSet<String> = seq
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                    for n in nodes {
                        if !existing.contains(&n.name) {
                            seq.push(Value::String(n.name.clone()));
                        }
                    }
                }
                return gname;
            }
        }
    }

    // A node or an existing non-select group may already own the default name.
    let mut taken = node_names;
    if let Some(groups) = map.get("proxy-groups").and_then(Value::as_sequence) {
        taken.extend(groups.iter().filter_map(|g| g.get("name")?.as_str()));
    }
    let mut name = "Orbsi".to_owned();
    for n in 2.. {
        if !taken.contains(name.as_str()) {
            break;
        }
        name = format!("Orbsi-{n}");
    }
    let mut group = Mapping::new();
    group.insert(Value::String("name".into()), Value::String(name.clone()));
    group.insert(Value::String("type".into()), Value::String("select".into()));
    group.insert(
        Value::String("proxies".into()),
        Value::Sequence(
            nodes
                .iter()
                .map(|n| Value::String(n.name.clone()))
                .collect(),
        ),
    );
    let key = Value::String("proxy-groups".into());
    if let Some(Value::Sequence(seq)) = map.get_mut(&key) {
        seq.insert(0, Value::Mapping(group));
    } else {
        map.insert(key, Value::Sequence(vec![Value::Mapping(group)]));
    }
    name
}

fn ensure_rules_exist(map: &mut Mapping, primary_group: &str) {
    let key = Value::String("rules".into());
    let has_rules = map
        .get(&key)
        .and_then(|v| v.as_sequence())
        .is_some_and(|s| !s.is_empty());
    if has_rules {
        return;
    }
    let rules = vec![
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string(),
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string(),
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve".to_string(),
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string(),
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string(),
        "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve".to_string(),
        "IP-CIDR,240.0.0.0/4,DIRECT,no-resolve".to_string(),
        "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve".to_string(),
        "IP-CIDR6,::1/128,DIRECT,no-resolve".to_string(),
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve".to_string(),
        "IP-CIDR6,fe80::/10,DIRECT,no-resolve".to_string(),
        "IP-CIDR6,ff00::/8,DIRECT,no-resolve".to_string(),
        "DOMAIN-SUFFIX,local,DIRECT".to_string(),
        "DOMAIN-SUFFIX,lan,DIRECT".to_string(),
        format!("DOMAIN-SUFFIX,openai.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,chatgpt.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,oaistatic.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,oaiusercontent.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,anthropic.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,claude.ai,{primary_group}"),
        format!("DOMAIN-SUFFIX,gemini.google.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,googleapis.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,google.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,github.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,githubusercontent.com,{primary_group}"),
        format!("DOMAIN-SUFFIX,huggingface.co,{primary_group}"),
        format!("DOMAIN-SUFFIX,x.ai,{primary_group}"),
        format!("DOMAIN-SUFFIX,cursor.sh,{primary_group}"),
        "DOMAIN-SUFFIX,cn,DIRECT".to_string(),
        "DOMAIN-SUFFIX,baidu.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,qq.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,weixin.qq.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,taobao.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,jd.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,bilibili.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,zhihu.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,douyin.com,DIRECT".to_string(),
        "DOMAIN-SUFFIX,aliyun.com,DIRECT".to_string(),
        format!("MATCH,{primary_group}"),
        // The minimal built-in policy for node-only subscriptions must also fail closed.
        "MATCH,REJECT".to_string(),
    ];
    map.insert(
        key,
        Value::Sequence(rules.into_iter().map(Value::String).collect()),
    );
}

/// With store-selected disabled, Mihomo otherwise selects DIRECT between loading
/// a configuration and receiving the first selector PUT. Bind the chosen node in
/// the payload itself, including for ordinary URL refreshes and cold starts.
fn pin_global_selector(map: &mut Mapping, nodes: &[NodeItem], selected: &str) {
    let Some(groups) = map.get_mut("proxy-groups").and_then(Value::as_sequence_mut) else {
        return;
    };
    // Do not delegate to a group that might itself refer to GLOBAL.
    let mut choices = vec![Value::String(selected.into())];
    choices.extend(nodes.iter().filter(|n| n.name != selected).map(|n| Value::String(n.name.clone())));
    let mut global = Mapping::new();
    global.insert("name".into(), "GLOBAL".into());
    global.insert("type".into(), "select".into());
    global.insert("proxies".into(), Value::Sequence(choices));
    groups.retain(|g| g.get("name").and_then(Value::as_str) != Some("GLOBAL"));
    groups.push(Value::Mapping(global));
}

fn promote_selected_node(map: &mut Mapping, group_name: &str, selected_node: &str) {
    let Some(Value::Sequence(groups)) = map.get_mut(Value::String("proxy-groups".into())) else {
        return;
    };
    for g in groups {
        let Value::Mapping(gm) = g else { continue };
        let is_target = gm
            .get(Value::String("name".into()))
            .and_then(|v| v.as_str())
            .is_some_and(|n| n == group_name);
        if !is_target {
            continue;
        }
        if let Some(Value::Sequence(proxies)) = gm.get_mut(Value::String("proxies".into())) {
            if let Some(pos) = proxies
                .iter()
                .position(|v| v.as_str() == Some(selected_node))
            {
                let item = proxies.remove(pos);
                proxies.insert(0, item);
            } else {
                proxies.insert(0, Value::String(selected_node.to_string()));
            }
        }
    }
}

pub fn short_protocol_badge(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "hysteria2" | "hy2" => "HY2".into(),
        "hysteria" => "HY1".into(),
        "vless" => "VLESS".into(),
        "vmess" => "VMess".into(),
        "ss" | "shadowsocks" => "SS".into(),
        "ssr" => "SSR".into(),
        "trojan" => "Trojan".into(),
        "tuic" => "TUIC".into(),
        "wireguard" | "wg" => "WG".into(),
        "anytls" => "AnyTLS".into(),
        "socks5" => "SOCKS".into(),
        "http" => "HTTP".into(),
        other => other.to_ascii_uppercase(),
    }
}

/// Strong subscription status/banner markers that never appear in real regional proxy nodes.
const STRONG_INFO_NODE_MARKERS: &[&str] = &[
    "剩余流量",
    "已用流量",
    "流量剩余",
    "本月流量",
    "套餐到期",
    "过期时间",
    "到期时间",
    "到期日期",
    "有效期至",
    "账号到期",
    "距离下次重置",
    "下次重置",
    "重置剩余",
    "流量重置",
    "最新官网",
    "永久官网",
    "官方网址",
    "官方网站",
    "官网:",
    "官网：",
    "防失联",
    "发布页",
    "备用地址",
    "最新地址",
    "电报群",
    "tg群",
    "交流群",
    "通知群",
    "订阅更新",
    "更新订阅",
    "重置流量",
    "到期提醒",
];

/// Infers an ISO-like region code from a node name so the compact World Map can place a live beacon.
pub fn infer_region_code(name: &str) -> String {
    let lower = name.to_lowercase();
    if STRONG_INFO_NODE_MARKERS.iter().any(|m| lower.contains(m)) {
        return "GLOBAL".to_string();
    }
    let checks: &[(&str, &[&str])] = &[
        ("JP", &["日本", "东京", "大阪", "tokyo", "osaka", "japan", "🇯🇵"]),
        ("SG", &["新加坡", "狮城", "singapore", "🇸🇬"]),
        ("HK", &["香港", "hong kong", "hongkong", "🇭🇰"]),
        ("TW", &["台湾", "台北", "高雄", "taiwan", "taipei", "🇹🇼"]),
        ("KR", &["韩国", "首尔", "korea", "seoul", "🇰🇷"]),
        ("US", &["美国", "硅谷", "洛杉矶", "西雅图", "纽约", "圣何塞", "芝加哥", "达拉斯", "united states", "usa", "silicon", "los angeles", "seattle", "new york", "san jose", "🇺🇸"]),
        ("UK", &["英国", "伦敦", "london", "united kingdom", "britain", "🇬🇧"]),
        ("DE", &["德国", "法兰克福", "germany", "frankfurt", "🇩🇪"]),
        ("FR", &["法国", "巴黎", "france", "paris", "🇫🇷"]),
        ("NL", &["荷兰", "阿姆斯特丹", "netherlands", "amsterdam", "🇳🇱"]),
        ("CA", &["加拿大", "多伦多", "温哥华", "canada", "toronto", "🇨🇦"]),
        ("AU", &["澳大利亚", "澳洲", "悉尼", "墨尔本", "australia", "sydney", "🇦🇺"]),
        ("IN", &["印度", "孟买", "india", "mumbai", "🇮🇳"]),
    ];
    for &(code, kws) in checks {
        if kws.iter().any(|k| lower.contains(k)) {
            return code.to_string();
        }
    }
    // Fallback token checks for isolated 2-letter codes like "US 01", "[JP]", "SG-2".
    // Guard `"gb"` against Gigabyte traffic quantities like "998.78 GB" or "500 GB".
    let mut prev_ends_with_digit = false;
    for token in lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
    {
        match token {
            "jp" => return "JP".into(),
            "sg" => return "SG".into(),
            "hk" => return "HK".into(),
            "tw" => return "TW".into(),
            "kr" => return "KR".into(),
            "us" => return "US".into(),
            "uk" => return "UK".into(),
            "gb" if !prev_ends_with_digit => return "UK".into(),
            "de" => return "DE".into(),
            "fr" => return "FR".into(),
            "nl" => return "NL".into(),
            "ca" => return "CA".into(),
            "au" => return "AU".into(),
            "in" => return "IN".into(),
            _ => {}
        }
        prev_ends_with_digit = token.chars().last().is_some_and(|c| c.is_ascii_digit());
    }
    "GLOBAL".to_string()
}

/// Detects airport subscription status/banner placeholder entries (e.g. `剩余流量：998.78 GB`,
/// `套餐到期：2026-12-31`, `最新官网：...`) that should remain visible for user reference but
/// must NOT be auto-selected as the active proxy node.
pub fn is_info_placeholder_node(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if STRONG_INFO_NODE_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    // For generic English/short info words, require no country/region hint so real regional nodes
    // (e.g. "HK Traffic 01") are never misclassified.
    if infer_region_code(trimmed) == "GLOBAL" {
        const WEAK_INFO_MARKERS: &[&str] = &[
            "expire",
            "expired",
            "remaining",
            "data left",
            "bandwidth",
            "traffic",
            "reset in",
            "website",
            "客服",
            "公告",
            "使用说明",
        ];
        if WEAK_INFO_MARKERS.iter().any(|m| lower.contains(m)) {
            return true;
        }
    }
    false
}

/// Picks the best default active node from `nodes`, skipping airport status/traffic placeholder
/// entries whenever at least one real proxy node exists.
pub fn pick_default_node(nodes: &[NodeItem]) -> Option<String> {
    nodes
        .iter()
        .find(|n| !is_info_placeholder_node(&n.name))
        .or_else(|| nodes.first())
        .map(|n| n.name.clone())
}

pub fn looks_like_proxy_uri_list(s: &str) -> bool {
    let schemes = [
        "ss://",
        "vmess://",
        "vless://",
        "trojan://",
        "hysteria2://",
        "hy2://",
        "tuic://",
        "anytls://",
    ];
    s.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .take(5)
        .any(|line| schemes.iter().any(|p| line.get(..p.len()).is_some_and(|s| s.eq_ignore_ascii_case(p))))
}

pub fn decode_percent_utf8(s: &str) -> String {
    percent_decode_simple(s)
}

pub fn decode_base64_utf8(input: &str) -> Option<String> {
    try_decode_base64_text(input)
}

fn try_decode_base64_text(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 4 {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&compact))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&compact))
        .ok()?;
    String::from_utf8(decoded).ok()
}

fn parse_uri_lines(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut used_names = HashSet::new();
    let mut idx = 1usize;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(mut node) = parse_single_uri(line, idx) {
            if let Some(base_name) = node
                .get(Value::String("name".into()))
                .and_then(|v| v.as_str())
                .map(str::to_string)
            {
                let unique = deduplicate_name(&base_name, &mut used_names);
                if unique != base_name {
                    node.insert("name".into(), unique.into());
                }
            }
            out.push(Value::Mapping(node));
            idx += 1;
        }
    }
    out
}

pub(crate) fn deduplicate_name(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut n = 2usize;
    loop {
        let cand = format!("{base} ({n})");
        if used.insert(cand.clone()) {
            return cand;
        }
        n += 1;
    }
}

fn is_truthy_flag(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

fn split_alpn_list(v: &str) -> Vec<Value> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .collect()
}

fn insert_transport_opts(
    m: &mut Mapping,
    network: &str,
    path: Option<&str>,
    host: Option<&str>,
    service_name: Option<&str>,
) {
    match network.to_ascii_lowercase().as_str() {
        "ws" | "httpupgrade" => {
            m.insert("network".into(), "ws".into());
            let mut ws = Mapping::new();
            ws.insert(
                "path".into(),
                path.filter(|s| !s.is_empty()).unwrap_or("/").into(),
            );
            if let Some(h) = host.filter(|s| !s.is_empty()) {
                let mut headers = Mapping::new();
                headers.insert("Host".into(), h.into());
                ws.insert("headers".into(), Value::Mapping(headers));
            }
            if network.eq_ignore_ascii_case("httpupgrade") {
                ws.insert("v2ray-http-upgrade".into(), Value::Bool(true));
            }
            m.insert("ws-opts".into(), Value::Mapping(ws));
        }
        "grpc" => {
            m.insert("network".into(), "grpc".into());
            if let Some(sn) = service_name
                .or(path)
                .filter(|s| !s.is_empty())
                .map(|s| s.trim_start_matches('/'))
            {
                let mut grpc = Mapping::new();
                grpc.insert("grpc-service-name".into(), sn.into());
                m.insert("grpc-opts".into(), Value::Mapping(grpc));
            }
        }
        "h2" | "http" => {
            let net_lower = network.to_ascii_lowercase();
            m.insert("network".into(), net_lower.as_str().into());
            let mut ho = Mapping::new();
            if let Some(p) = path.filter(|s| !s.is_empty()) {
                ho.insert("path".into(), p.into());
            }
            if let Some(h) = host.filter(|s| !s.is_empty()) {
                let hosts: Vec<Value> = h
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| Value::String(s.to_string()))
                    .collect();
                if !hosts.is_empty() {
                    ho.insert("host".into(), Value::Sequence(hosts));
                }
            }
            if !ho.is_empty() {
                let key = if net_lower == "h2" { "h2-opts" } else { "http-opts" };
                m.insert(key.into(), Value::Mapping(ho));
            }
        }
        _ => {}
    }
}

fn parse_single_uri(line: &str, idx: usize) -> Option<Mapping> {
    if line.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("vmess://")) {
        let rest = &line[8..];
        let json_str = try_decode_base64_text(rest)?;
        let v: serde_json::Value = serde_json::from_str(&json_str).ok()?;
        let server = v.get("add")?.as_str()?.trim().to_string();
        let port = v
            .get("port")
            .and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok())))?;
        let uuid = v.get("id")?.as_str()?.trim().to_string();
        if server.is_empty() || port == 0 || uuid.is_empty() {
            return None;
        }
        let aid = v
            .get("aid")
            .and_then(|a| a.as_u64().or_else(|| a.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(0);
        let cipher = v
            .get("scy")
            .and_then(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("auto");
        let name = v
            .get("ps")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("VMess {idx:02}"));
        let mut m = Mapping::new();
        m.insert("name".into(), name.into());
        m.insert("type".into(), "vmess".into());
        m.insert("server".into(), server.into());
        m.insert("port".into(), Value::Number(port.into()));
        m.insert("uuid".into(), uuid.into());
        m.insert("alterId".into(), Value::Number(aid.into()));
        m.insert("cipher".into(), cipher.into());
        m.insert("udp".into(), Value::Bool(true));

        let tls_on = v.get("tls").is_some_and(|t| {
            t.as_bool() == Some(true)
                || t.as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("tls") || is_truthy_flag(s))
        });
        let host = v.get("host").and_then(|s| s.as_str()).map(str::trim);
        let sni = v
            .get("sni")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let path = v.get("path").and_then(|s| s.as_str()).map(str::trim);
        if tls_on {
            m.insert("tls".into(), Value::Bool(true));
            if let Some(sn) = sni.or(host.filter(|s| !s.is_empty())) {
                m.insert("servername".into(), sn.into());
            }
        }
        if let Some(fp) = v.get("fp").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) {
            m.insert("client-fingerprint".into(), fp.into());
        }
        if let Some(alpn) = v.get("alpn").and_then(|s| s.as_str()) {
            let list = split_alpn_list(alpn);
            if !list.is_empty() {
                m.insert("alpn".into(), Value::Sequence(list));
            }
        }
        if let Some(net) = v.get("net").and_then(|s| s.as_str()) {
            insert_transport_opts(&mut m, net, path, host, path);
        }
        return Some(m);
    }

    // Support legacy full-base64 Shadowsocks URIs: ss://<base64(method:pass@host:port)>[?plugin=...]#name
    if line.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("ss://")) {
        let rest = &line[5..];
        let (main_with_query, frag_part) = rest.split_once('#').unwrap_or((rest, ""));
        let (main_part, query_part) = main_with_query
            .split_once('?')
            .unwrap_or((main_with_query, ""));
        if !main_part.contains('@') {
            if let Some(decoded) = try_decode_base64_text(main_part) {
                if let Some((creds, host_port)) = decoded.rsplit_once('@') {
                    if let Some((cipher, password)) = creds.split_once(':') {
                        if let Some((host, port_str)) = host_port.rsplit_once(':') {
                            if let Ok(port) = port_str.parse::<u16>()
                                && port > 0
                            {
                                let name = if frag_part.is_empty() {
                                    format!("SS {idx:02}")
                                } else {
                                    percent_decode_simple(frag_part)
                                };
                                let mut m = Mapping::new();
                                m.insert("name".into(), name.into());
                                m.insert("type".into(), "ss".into());
                                m.insert("server".into(), host.trim_matches(['[', ']']).into());
                                m.insert("port".into(), Value::Number(port.into()));
                                m.insert("cipher".into(), cipher.into());
                                m.insert("password".into(), password.into());
                                m.insert("udp".into(), Value::Bool(true));
                                if !query_part.is_empty() {
                                    for pair in query_part.split('&') {
                                        if let Some((k, v)) = pair.split_once('=')
                                            && k.eq_ignore_ascii_case("plugin")
                                        {
                                            let decoded_plugin = percent_decode_simple(v);
                                            apply_ss_plugin_param(&mut m, &decoded_plugin);
                                        }
                                    }
                                }
                                return Some(m);
                            }
                        }
                    }
                }
            }
        }
    }

    let url = Url::parse(line).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str()?.trim_matches(['[', ']']).to_string();
    let port = url.port().unwrap_or(443);
    let fragment = url
        .fragment()
        .map(percent_decode_simple)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{} {idx:02}", short_protocol_badge(&scheme)));

    let query_get = |name: &str| -> Option<String> {
        url.query_pairs()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.into_owned())
            .filter(|v| !v.is_empty())
    };

    match scheme.as_str() {
        "vless" => {
            let mut m = Mapping::new();
            m.insert("name".into(), fragment.into());
            m.insert("type".into(), "vless".into());
            m.insert("server".into(), host.into());
            m.insert("port".into(), Value::Number(port.into()));
            m.insert("uuid".into(), percent_decode_simple(url.username()).into());
            m.insert("udp".into(), Value::Bool(true));

            let security = query_get("security").unwrap_or_default();
            if security.eq_ignore_ascii_case("tls") || security.eq_ignore_ascii_case("reality") {
                m.insert("tls".into(), Value::Bool(true));
            }
            if security.eq_ignore_ascii_case("reality") {
                if let Some(pbk) = query_get("pbk") {
                    let mut ropts = Mapping::new();
                    ropts.insert("public-key".into(), pbk.into());
                    if let Some(sid) = query_get("sid") {
                        ropts.insert("short-id".into(), sid.into());
                    }
                    m.insert("reality-opts".into(), Value::Mapping(ropts));
                }
            }
            if let Some(sni) = query_get("sni") {
                m.insert("servername".into(), sni.into());
            }
            if let Some(flow) = query_get("flow") {
                m.insert("flow".into(), flow.into());
            }
            if let Some(fp) = query_get("fp") {
                m.insert("client-fingerprint".into(), fp.into());
            }
            if let Some(alpn) = query_get("alpn") {
                let list = split_alpn_list(&alpn);
                if !list.is_empty() {
                    m.insert("alpn".into(), Value::Sequence(list));
                }
            }
            if query_get("allowInsecure")
                .or_else(|| query_get("insecure"))
                .is_some_and(|v| is_truthy_flag(&v))
            {
                m.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            if let Some(net) = query_get("type") {
                let path = query_get("path");
                let ws_host = query_get("host");
                let service_name = query_get("serviceName");
                insert_transport_opts(
                    &mut m,
                    &net,
                    path.as_deref(),
                    ws_host.as_deref(),
                    service_name.as_deref(),
                );
            }
            Some(m)
        }
        "trojan" | "anytls" => {
            let mut m = Mapping::new();
            let (name, password) = if scheme == "anytls" {
                // URI userinfo and fragment are not form data: a literal + stays a +.
                let decode = |s: &str| percent_encoding::percent_decode_str(s)
                    .decode_utf8().ok().map(|s| s.into_owned());
                if host.is_empty() || port == 0 || url.password().is_some()
                    || query_get("security").is_some_and(|s| s.eq_ignore_ascii_case("reality")) {
                    return None;
                }
                let name = url.fragment().and_then(decode)
                    .filter(|s| !s.trim().is_empty()).unwrap_or(fragment);
                (name, decode(url.username())?)
            } else {
                let pw = if let Some(pass) = url.password() {
                    format!(
                        "{}:{}",
                        percent_decode_simple(url.username()),
                        percent_decode_simple(pass)
                    )
                } else {
                    percent_decode_simple(url.username())
                };
                if pw.is_empty() || port == 0 {
                    return None;
                }
                (fragment, pw)
            };
            m.insert("name".into(), name.into());
            m.insert("type".into(), scheme.as_str().into());
            m.insert("server".into(), host.into());
            m.insert("port".into(), Value::Number(port.into()));
            m.insert("password".into(), password.into());
            m.insert("tls".into(), Value::Bool(true));
            m.insert("udp".into(), Value::Bool(true));
            if let Some(sni) = query_get("sni").or_else(|| query_get("peer")) {
                m.insert("sni".into(), sni.into());
            }
            if let Some(fp) = query_get("fp") {
                m.insert("client-fingerprint".into(), fp.into());
            }
            if let Some(alpn) = query_get("alpn") {
                let list = split_alpn_list(&alpn);
                if !list.is_empty() {
                    m.insert("alpn".into(), Value::Sequence(list));
                }
            }
            if query_get("allowInsecure")
                .or_else(|| query_get("insecure"))
                .is_some_and(|v| is_truthy_flag(&v))
            {
                m.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            if scheme == "trojan" && let Some(net) = query_get("type") {
                let path = query_get("path");
                let ws_host = query_get("host");
                let service_name = query_get("serviceName");
                insert_transport_opts(
                    &mut m,
                    &net,
                    path.as_deref(),
                    ws_host.as_deref(),
                    service_name.as_deref(),
                );
            }
            Some(m)
        }
        "hysteria2" | "hy2" => {
            let pw = if let Some(pass) = url.password() {
                format!(
                    "{}:{}",
                    percent_decode_simple(url.username()),
                    percent_decode_simple(pass)
                )
            } else {
                percent_decode_simple(url.username())
            };
            if pw.is_empty() || port == 0 {
                return None;
            }
            let mut m = Mapping::new();
            m.insert("name".into(), fragment.into());
            m.insert("type".into(), "hysteria2".into());
            m.insert("server".into(), host.into());
            m.insert("port".into(), Value::Number(port.into()));
            m.insert("password".into(), pw.into());
            if let Some(sni) = query_get("sni") {
                m.insert("sni".into(), sni.into());
            }
            if let Some(mport) = query_get("mport") {
                m.insert("ports".into(), mport.into());
            }
            if let Some(obfs) = query_get("obfs")
                && !obfs.eq_ignore_ascii_case("none")
            {
                m.insert("obfs".into(), obfs.into());
                if let Some(obfs_pw) = query_get("obfs-password") {
                    m.insert("obfs-password".into(), obfs_pw.into());
                }
            }
            if let Some(alpn) = query_get("alpn") {
                let list = split_alpn_list(&alpn);
                if !list.is_empty() {
                    m.insert("alpn".into(), Value::Sequence(list));
                }
            }
            if query_get("insecure")
                .or_else(|| query_get("allowInsecure"))
                .is_some_and(|v| is_truthy_flag(&v))
            {
                m.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            Some(m)
        }
        "tuic" => {
            let uuid = percent_decode_simple(url.username());
            if uuid.is_empty() || port == 0 {
                return None;
            }
            let mut m = Mapping::new();
            m.insert("name".into(), fragment.into());
            m.insert("type".into(), "tuic".into());
            m.insert("server".into(), host.into());
            m.insert("port".into(), Value::Number(port.into()));
            m.insert("uuid".into(), uuid.into());
            if let Some(pw) = url.password() {
                m.insert("password".into(), percent_decode_simple(pw).into());
            }
            m.insert("udp".into(), Value::Bool(true));
            if let Some(sni) = query_get("sni") {
                m.insert("sni".into(), sni.into());
            }
            if let Some(cc) = query_get("congestion_control") {
                m.insert("congestion-controller".into(), cc.into());
            }
            if let Some(urm) = query_get("udp_relay_mode") {
                m.insert("udp-relay-mode".into(), urm.into());
            }
            if let Some(alpn) = query_get("alpn") {
                let list = split_alpn_list(&alpn);
                if !list.is_empty() {
                    m.insert("alpn".into(), Value::Sequence(list));
                }
            }
            if query_get("allow_insecure")
                .or_else(|| query_get("insecure"))
                .is_some_and(|v| is_truthy_flag(&v))
            {
                m.insert("skip-cert-verify".into(), Value::Bool(true));
            }
            Some(m)
        }
        "ss" => {
            let (cipher, password) = if let Some(pw) = url.password() {
                (
                    percent_decode_simple(url.username()),
                    percent_decode_simple(pw),
                )
            } else if let Some(dec) =
                try_decode_base64_text(&percent_decode_simple(url.username()))
            {
                let (c, p) = dec.split_once(':')?;
                (c.to_string(), p.to_string())
            } else {
                return None;
            };
            let mut m = Mapping::new();
            m.insert("name".into(), fragment.into());
            m.insert("type".into(), "ss".into());
            m.insert("server".into(), host.into());
            m.insert("port".into(), Value::Number(port.into()));
            m.insert("cipher".into(), cipher.into());
            m.insert("password".into(), password.into());
            m.insert("udp".into(), Value::Bool(true));
            if let Some(plugin) = query_get("plugin") {
                apply_ss_plugin_param(&mut m, &plugin);
            }
            Some(m)
        }
        _ => None,
    }
}

fn apply_ss_plugin_param(m: &mut Mapping, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let (plugin_name, opts_str) = match trimmed.split_once(';') {
        Some((name, rest)) => (name.trim(), Some(rest.trim())),
        None => (trimmed, None),
    };
    if plugin_name.is_empty() {
        return;
    }
    m.insert("plugin".into(), plugin_name.into());
    if let Some(opts) = opts_str
        && !opts.is_empty()
    {
        m.insert("plugin-opts".into(), opts.into());
    }
}

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_YAML: &str = r#"
dns:
  enable: true
  nameserver:
    - 8.8.8.8
proxies:
  - name: "日本 · 东京 01"
    type: hysteria2
    server: jp.example.com
    port: 443
    password: secret
  - name: "美国 · 硅谷 02"
    type: vless
    server: us.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
proxy-groups:
  - name: "节点选择"
    type: select
    proxies:
      - "日本 · 东京 01"
      - "美国 · 硅谷 02"
rules:
  - MATCH,节点选择
"#;

    #[test]
    fn reading_saved_nodes_and_building_runtime_preserve_imported_profiles() {
        let opts = RuntimeConfigOptions {
            controller_addr: "127.0.0.1:12345".into(),
            controller_secret: "test".into(),
            mode: ProxyMode::Rule,
            override_dns: false,
            ipv6: false,
            tun_enable: false,
            selected_node: None,
            global_rules_yaml: None,
            ..Default::default()
        };
        for source in [
            "trojan://example@127.0.0.1:443#Local",
            "proxies: [{name: Local, type: trojan, server: 127.0.0.1, port: 443, password: test}]",
        ] {
            let imported = parse_subscription_content(source).unwrap();
            assert_eq!(subscription_nodes(source).unwrap(), imported.nodes);
            assert_eq!(
                subscription_nodes(&imported.normalized_yaml).unwrap(),
                imported.nodes
            );
            let direct = build_runtime_config(source, &opts).unwrap();
            let reopened = build_runtime_config(&imported.normalized_yaml, &opts).unwrap();
            assert_eq!(direct.yaml, reopened.yaml);
            assert_eq!(direct.primary_group, imported.primary_group);
            assert_eq!(direct.nodes, imported.nodes);
        }
        assert!(subscription_nodes("proxies: []").is_err());
    }

    #[test]
    fn unsafe_group_name_survives_import_without_becoming_a_rule_target() {
        let raw = r#"
proxies: [{name: Orbsi, type: http, server: 127.0.0.1, port: 1}]
proxy-groups:
  - {name: 'DIRECT,custom', type: select, proxies: [Orbsi]}
  - {name: Orbsi-2, type: url-test, proxies: [Orbsi]}
"#;
        let parsed = parse_subscription_content(raw).unwrap();
        let reopened = parse_subscription_content(&parsed.normalized_yaml).unwrap();
        assert_eq!(parsed.primary_group, "Orbsi-3");
        assert_eq!(parsed.primary_group, reopened.primary_group);
        let map: Value = serde_yaml_ng::from_str(&reopened.normalized_yaml).unwrap();
        assert_eq!(map["proxy-groups"][1]["name"], "DIRECT,custom");
        let rules = map["rules"].as_sequence().unwrap();
        assert_eq!(rules[rules.len() - 2], "MATCH,Orbsi-3");
        assert_eq!(rules[rules.len() - 1], "MATCH,REJECT");
    }

    #[test]
    fn unattended_refresh_cannot_enable_extra_listeners_or_default_to_direct() {
        let source = r#"
proxies:
  - {name: bypass, type: direct}
  - {name: safe, type: http, server: 127.0.0.1, port: 1}
proxy-groups:
  - {name: GLOBAL, type: select, proxies: [DIRECT, safe]}
external-controller-tls: 0.0.0.0:9091
external-controller-unix: /tmp/example.sock
external-ui-url: https://example.org/unused
listeners: [{name: local, type: http, port: 1080}]
tunnels: ["tcp,127.0.0.1:1080,127.0.0.1:1,DIRECT"]
dns: {enable: true, listen: 0.0.0.0:5053, nameserver: [127.0.0.1]}
"#;
        let options = RuntimeConfigOptions {
            controller_addr: "127.0.0.1:12345".into(),
            controller_secret: "test".into(),
            mode: ProxyMode::Global,
            override_dns: false,
            ipv6: false,
            tun_enable: true,
            selected_node: Some("removed".into()),
            global_rules_yaml: None,
            ..Default::default()
        };
        let built = build_runtime_config(source, &options).unwrap();
        let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        assert_eq!(built.nodes.len(), 1);
        assert_eq!(built.nodes[0].name, "safe");
        assert_eq!(doc["proxy-groups"][0]["proxies"][0], "safe");
        for key in ["external-controller-tls", "external-controller-unix", "external-ui-url", "listeners", "tunnels"] {
            assert!(doc.get(key).is_none());
        }
        assert!(doc["dns"].get("listen").is_none());
        assert_eq!(doc["dns"]["nameserver"][0], "127.0.0.1");
    }

    #[test]
    fn default_preserves_yaml_dns_and_disables_ipv6_and_uses_pure_tun() {
        let res = build_runtime_config(
            SAMPLE_YAML,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:19090".into(),
                controller_secret: "tok".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: true,
                selected_node: Some("美国 · 硅谷 02".into()),
                global_rules_yaml: None,
                ..Default::default()
            },
        )
        .expect("build runtime");

        assert_eq!(res.primary_group, "节点选择");
        assert_eq!(res.nodes.len(), 2);
        assert_eq!(res.nodes[0].protocol, "HY2");
        assert_eq!(res.nodes[0].region_code, "JP");
        assert_eq!(res.nodes[1].region_code, "US");

        let parsed: Value = serde_yaml_ng::from_str(&res.yaml).unwrap();
        assert_eq!(parsed["ipv6"].as_bool(), Some(false));
        assert_eq!(parsed["mixed-port"].as_u64(), Some(0));
        assert_eq!(parsed["tun"]["enable"].as_bool(), Some(true));
        #[cfg(not(any(target_os = "macos", target_os = "android")))]
        assert_eq!(parsed["tun"]["device"].as_str(), Some("T"));
        #[cfg(any(target_os = "macos", target_os = "android"))]
        assert_eq!(parsed["tun"]["file-descriptor"].as_i64(), Some(3));
        // DNS preserved from user YAML (8.8.8.8 still present, NOT overwritten with alidns)
        let ns = parsed["dns"]["nameserver"][0].as_str();
        assert_eq!(ns, Some("8.8.8.8"));
        // Selected node promoted to index 0
        assert_eq!(
            parsed["proxy-groups"][0]["proxies"][0].as_str(),
            Some("美国 · 硅谷 02")
        );
    }

    #[test]
    fn override_dns_true_injects_orbsi_redir_host_doh_and_sniffer() {
        let res = build_runtime_config(
            SAMPLE_YAML,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:19090".into(),
                controller_secret: "tok".into(),
                mode: ProxyMode::Global,
                override_dns: true,
                ipv6: true,
                tun_enable: true,
                selected_node: None,
                global_rules_yaml: None,
                ..Default::default()
            },
        )
        .expect("build runtime");

        let parsed: Value = serde_yaml_ng::from_str(&res.yaml).unwrap();
        assert_eq!(parsed["mode"].as_str(), Some("global"));
        assert_eq!(parsed["ipv6"].as_bool(), Some(true));
        assert_eq!(parsed["dns"]["ipv6"].as_bool(), Some(true));
        assert_eq!(parsed["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
        assert_eq!(parsed["dns"]["respect-rules"].as_bool(), Some(true));
        assert_eq!(
            parsed["dns"]["direct-nameserver"][0].as_str(),
            Some("system")
        );
        assert_eq!(
            parsed["dns"]["proxy-server-nameserver"][0].as_str(),
            Some("system")
        );
        assert_eq!(
            parsed["dns"]["direct-nameserver-follow-policy"].as_bool(),
            Some(false)
        );
        assert_eq!(
            parsed["dns"]["nameserver"][0].as_str(),
            Some("https://dns.google/dns-query#节点选择")
        );
        assert_eq!(
            parsed["dns"]["direct-nameserver"]
                .as_sequence()
                .map(|s| s.len()),
            Some(1)
        );
        assert_eq!(
            parsed["dns"]["direct-nameserver"][0].as_str(),
            Some("system")
        );
        assert_eq!(parsed["tcp-concurrent"].as_bool(), Some(false));
        assert_eq!(parsed["sniffer"]["enable"].as_bool(), Some(true));
        assert_eq!(parsed["tun"]["stack"].as_str(), Some("gvisor"));
        assert_eq!(parsed["tun"]["mtu"].as_u64(), Some(1500));
        let excludes: Vec<&str> = parsed["tun"]["route-exclude-address"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(excludes.contains(&"255.255.255.255/32"));
        assert!(excludes.contains(&"240.0.0.0/4"));
        assert!(excludes.contains(&"224.0.0.0/4"));
        assert!(excludes.contains(&"100.64.0.0/10"));
        assert!(excludes.contains(&"ff00::/8"));
        assert_eq!(parsed["find-process-mode"].as_str(), Some("off"));
        assert_eq!(parsed["geodata-loader"].as_str(), Some("memconservative"));
        assert_eq!(parsed["profile"]["store-selected"].as_bool(), Some(false));
        assert_eq!(parsed["profile"]["store-fake-ip"].as_bool(), Some(false));
    }

    #[test]
    fn imported_dns_with_disabled_or_geosite_falls_back_cleanly_and_compound_process_detected() {
        let yaml_broken_dns = r#"
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://doh.pub/dns-query
  fake-ip-filter:
    - "geosite:cn"
proxies:
  - name: "Node A"
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: pw
proxy-groups:
  - name: "Proxy"
    type: select
    proxies: ["Node A"]
rules:
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude.exe)),REJECT
  - MATCH,Proxy
"#;
        let built = build_runtime_config(
            yaml_broken_dns,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "s".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: true,
                selected_node: Some("Node A".into()),
                global_rules_yaml: None,
                ..Default::default()
            },
        )
        .expect("build with geosite dns fallback");
        let parsed: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        // Unbundled `geosite:cn` in imported dns: must be replaced with Orbsi's stable redir-host DNS
        assert_eq!(parsed["dns"]["enhanced-mode"].as_str(), Some("redir-host"));
        assert_eq!(
            parsed["dns"]["proxy-server-nameserver"][0].as_str(),
            Some("system")
        );
        assert_eq!(
            parsed["dns"]["nameserver"][0].as_str(),
            Some("https://dns.google/dns-query#Proxy")
        );
        // Compound AND(...(PROCESS-NAME,...)) rule must activate find-process-mode: strict
        assert_eq!(parsed["find-process-mode"].as_str(), Some("strict"));
    }

    #[test]
    fn airport_fallback_dns_and_geo_rules_never_trigger_mmdb_and_skip_info_nodes() {
        let airport_nightmare = r#"
geodata-mode: true
geox-url:
  mmdb: https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/country.mmdb
dns:
  enable: true
  nameserver:
    - 223.5.5.5
  fallback:
    - tls://8.8.4.4
  fallback-filter:
    geoip: true
    geoip-code: CN
    geosite:
      - gfw
proxies:
  - name: "剩余流量：998.78 GB"
    type: vless
    server: 127.0.0.1
    port: 80
    uuid: 11111111-1111-1111-1111-111111111111
  - name: "套餐到期：2026-12-31"
    type: vless
    server: 127.0.0.1
    port: 80
    uuid: 11111111-1111-1111-1111-111111111111
  - name: "香港 01"
    type: ss
    server: hk.example.com
    port: 443
    cipher: aes-128-gcm
    password: pw
  - name: "US Traffic 01"
    type: trojan
    server: us.example.com
    port: 443
    password: pw
proxy-groups:
  - name: "Proxy"
    type: select
    proxies: ["剩余流量：998.78 GB", "套餐到期：2026-12-31", "香港 01", "US Traffic 01"]
rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - GEOSITE,geolocation-!cn,Proxy
  - AND,((NETWORK,TCP),(GEOIP,CN)),DIRECT
  - IP-ASN,13335,DIRECT
  - MATCH,Proxy
"#;
        // 1. Smart default node skips traffic/expiry banners without misclassifying regional nodes
        let parsed_profile = parse_subscription_content(airport_nightmare).unwrap();
        assert_eq!(
            pick_default_node(&parsed_profile.nodes).as_deref(),
            Some("香港 01")
        );
        assert!(is_info_placeholder_node("剩余流量：998.78 GB"));
        assert!(is_info_placeholder_node("套餐到期：2026-12-31"));
        assert!(is_info_placeholder_node("最新官网：example.com"));
        assert!(!is_info_placeholder_node("香港 01"));
        assert!(!is_info_placeholder_node("US Traffic 01"));
        // "998.78 GB" must NOT be misclassified as UK ("gb" = Great Britain)
        assert_eq!(infer_region_code("剩余流量：998.78 GB"), "GLOBAL");
        assert_eq!(infer_region_code("500 GB 专线"), "GLOBAL");
        assert_eq!(infer_region_code("GB 01"), "UK");

        // 2. TUN with use_global_rules = false rewrites GEOIP/GEOSITE to proxied .mrs providers,
        //    drops IP-ASN, strips geox-url, and replaces MMDB-triggering fallback DNS.
        let built = build_runtime_config(
            airport_nightmare,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "s".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: true,
                selected_node: Some("香港 01".into()),
                global_rules_yaml: None,
                ..Default::default()
            },
        )
        .expect("build airport nightmare tun config");
        let v: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        assert!(v["geox-url"].is_null());
        assert_eq!(v["geodata-mode"].as_bool(), Some(false));
        assert_eq!(v["dns"]["enhanced-mode"].as_str(), Some("redir-host"));
        assert!(v["dns"]["fallback"].is_null());
        let rules: Vec<&str> = v["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|r| r.as_str())
            .collect();
        assert!(rules.contains(&"RULE-SET,orbsi_geoip_private,DIRECT,no-resolve"));
        assert!(rules.contains(&"RULE-SET,orbsi_geoip_cn,DIRECT"));
        assert!(rules.contains(&"RULE-SET,orbsi_geosite_geolocation_ncn,Proxy"));
        assert!(rules.contains(&"AND,((NETWORK,TCP),(RULE-SET,orbsi_geoip_cn)),DIRECT"));
        assert!(!rules.iter().any(|r| r.contains("IP-ASN") || r.contains("GEOIP") || r.contains("GEOSITE")));
        assert_eq!(
            v["rule-providers"]["orbsi_geoip_cn"]["proxy"].as_str(),
            Some("Proxy")
        );
        assert_eq!(
            v["rule-providers"]["orbsi_geosite_geolocation_ncn"]["url"].as_str(),
            Some("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/geolocation-!cn.mrs")
        );

        // 3. Implicit Mihomo default: `dns.fallback` WITHOUT `fallback-filter` ALSO triggers MMDB
        //    in Mihomo and must be replaced cleanly.
        let implicit_fallback_yaml = r#"
dns:
  enable: true
  nameserver: [223.5.5.5]
  fallback: [8.8.8.8]
proxies:
  - { name: "HK 1", type: ss, server: hk.example.com, port: 443, cipher: aes-128-gcm, password: pw }
proxy-groups:
  - { name: "Proxy", type: select, proxies: ["HK 1"] }
rules: [MATCH,Proxy]
"#;
        let built_imp = build_runtime_config(
            implicit_fallback_yaml,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "s".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: true,
                selected_node: Some("HK 1".into()),
                global_rules_yaml: None,
                ..Default::default()
            },
        )
        .unwrap();
        let v_imp: Value = serde_yaml_ng::from_str(&built_imp.yaml).unwrap();
        assert!(v_imp["dns"]["fallback"].is_null());
        assert_eq!(v_imp["dns"]["enhanced-mode"].as_str(), Some("redir-host"));

        // 4. Disconnected speed-test probe (`tun_enable: false`) strips `dns:` completely so
        //    probing never triggers MMDB download.
        let probe = build_runtime_config(
            airport_nightmare,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "s".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: false,
                selected_node: None,
                global_rules_yaml: None,
                ..Default::default()
            },
        )
        .unwrap();
        let v_probe: Value = serde_yaml_ng::from_str(&probe.yaml).unwrap();
        assert!(v_probe["dns"].is_null());
        assert!(v_probe["rule-providers"].is_null());
    }

    #[test]
    fn base64_uri_subscription_parses_cleanly() {
        let uris = "hysteria2://pass@jp.example.com:443?sni=jp.example.com#%E6%97%A5%E6%9C%AC%E4%B8%9C%E4%BA%AC\ntrojan://pw@sg.example.com:443#Singapore%2001\n";
        let b64 = base64::engine::general_purpose::STANDARD.encode(uris);
        let parsed = parse_subscription_content(&b64).expect("parse b64");
        assert_eq!(parsed.primary_group, "Orbsi");
        assert_eq!(parsed.nodes.len(), 2);
        assert_eq!(parsed.nodes[0].name, "日本东京");
        assert_eq!(parsed.nodes[0].protocol, "HY2");
        assert_eq!(parsed.nodes[0].region_code, "JP");
        assert_eq!(parsed.nodes[1].name, "Singapore 01");
        assert_eq!(parsed.nodes[1].protocol, "Trojan");
        assert_eq!(parsed.nodes[1].region_code, "SG");
    }

    #[test]
    fn parses_vless_reality_ws_vmess_trojan_grpc_hy2_obfs_tuic_and_legacy_ss() {
        let vmess_json = r#"{"v":"2","ps":"新加坡 WS","add":"sg.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"sg.example.com","fp":"chrome"}"#;
        let vmess_b64 = base64::engine::general_purpose::STANDARD.encode(vmess_json);
        let ss_legacy_b64 = base64::engine::general_purpose::STANDARD
            .encode("aes-256-gcm:mysecret@hk.example.com:8388");

        let uris = format!(
            concat!(
                "vless://11111111-2222-3333-4444-555555555555@jp.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1a2b&flow=xtls-rprx-vision&type=tcp#%E6%97%A5%E6%9C%AC%20REALITY\n",
                "vmess://{vmess}\n",
                "trojan://trpass@us.example.com:443?sni=us.example.com&type=grpc&serviceName=tun&allowInsecure=1#US%20gRPC\n",
                "hy2://hypass@de.example.com:443?sni=de.example.com&obfs=salamander&obfs-password=obfspw&insecure=1&mport=20000-30000#DE%20HY2\n",
                "tuic://11111111-2222-3333-4444-555555555555:tuicpw@uk.example.com:443?sni=uk.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3#UK%20TUIC\n",
                "ss://{ss_legacy}#HK%20SS\n",
                "ss://{ss_legacy}#HK%20SS\n"
            ),
            vmess = vmess_b64,
            ss_legacy = ss_legacy_b64,
        );

        let parsed = parse_subscription_content(&uris).expect("parse multi-protocol uris");
        assert_eq!(parsed.nodes.len(), 7);
        assert_eq!(parsed.nodes[0].name, "日本 REALITY");
        assert_eq!(parsed.nodes[4].protocol, "TUIC");
        assert_eq!(parsed.nodes[5].name, "HK SS");
        assert_eq!(parsed.nodes[6].name, "HK SS (2)");

        let yaml: Value = serde_yaml_ng::from_str(&parsed.normalized_yaml).unwrap();
        let proxies = yaml["proxies"].as_sequence().unwrap();
        assert_eq!(
            proxies[0]["reality-opts"]["public-key"].as_str(),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        );
        assert_eq!(proxies[0]["reality-opts"]["short-id"].as_str(), Some("1a2b"));
        assert_eq!(proxies[0]["client-fingerprint"].as_str(), Some("chrome"));
        assert_eq!(proxies[1]["ws-opts"]["path"].as_str(), Some("/ws"));
        assert_eq!(proxies[1]["ws-opts"]["headers"]["Host"].as_str(), Some("cdn.example.com"));
        assert_eq!(proxies[2]["grpc-opts"]["grpc-service-name"].as_str(), Some("tun"));
        assert_eq!(proxies[2]["skip-cert-verify"].as_bool(), Some(true));
        assert_eq!(proxies[3]["obfs"].as_str(), Some("salamander"));
        assert_eq!(proxies[3]["obfs-password"].as_str(), Some("obfspw"));
        assert_eq!(proxies[3]["ports"].as_str(), Some("20000-30000"));
        assert_eq!(proxies[4]["congestion-controller"].as_str(), Some("bbr"));
        assert_eq!(proxies[5]["cipher"].as_str(), Some("aes-256-gcm"));
    }

    #[test]
    fn nested_airport_select_group_attaches_direct_nodes_without_orphan_group() {
        let airport_yaml = r#"
proxies:
  - name: "香港 01"
    type: ss
    server: hk.example.com
    port: 443
    cipher: aes-128-gcm
    password: pass
  - name: "日本 01"
    type: trojan
    server: jp.example.com
    port: 443
    password: pass
proxy-groups:
  - name: "节点选择"
    type: select
    proxies:
      - "自动选择"
  - name: "自动选择"
    type: url-test
    proxies:
      - "香港 01"
      - "日本 01"
    url: http://www.gstatic.com/generate_204
    interval: 300
rules:
  - MATCH,节点选择
"#;
        let built = build_runtime_config(
            airport_yaml,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:19091".into(),
                controller_secret: "sec".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: true,
                selected_node: Some("日本 01".into()),
                global_rules_yaml: None,
                ..Default::default()
            },
        )
        .expect("build airport runtime");

        assert_eq!(built.primary_group, "节点选择");
        let parsed: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        let top_proxies = parsed["proxy-groups"][0]["proxies"].as_sequence().unwrap();
        assert_eq!(top_proxies[0].as_str(), Some("日本 01"));
        assert!(top_proxies.iter().any(|v| v.as_str() == Some("香港 01")));
        // Auto-switch url-test group neutralized to passive select pointing to primary_group,
        // and removed from primary_group to prevent cycles!
        assert!(!top_proxies.iter().any(|v| v.as_str() == Some("自动选择")));
        assert_eq!(parsed["proxy-groups"][1]["type"].as_str(), Some("select"));
        assert!(parsed["proxy-groups"][1]["interval"].is_null());
        assert_eq!(
            parsed["proxy-groups"][1]["proxies"][0].as_str(),
            Some("节点选择")
        );
        // Airport YAML with no dns block receives Orbsi's redir-host DNS + sniffer
        assert_eq!(parsed["dns"]["enhanced-mode"].as_str(), Some("redir-host"));
        assert_eq!(parsed["sniffer"]["enable"].as_bool(), Some(true));
    }

    #[test]
    fn probe_strips_rule_providers_and_tun_routes_them_via_primary_group() {
        let yaml_with_rp = r#"
proxies:
  - { name: "US 01", type: vless, server: us.example.com, port: 443, uuid: 11111111-1111-1111-1111-111111111111 }
proxy-groups:
  - { name: "节点选择", type: select, proxies: ["US 01"] }
rule-providers:
  cn:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs
rules:
  - RULE-SET,cn,DIRECT
  - MATCH,节点选择
"#;
        let tun_cfg = build_runtime_config(
            yaml_with_rp,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "s".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: true,
                selected_node: Some("US 01".into()),
                global_rules_yaml: None,
                ..Default::default()
            },
        )
        .unwrap();
        let tun_v: Value = serde_yaml_ng::from_str(&tun_cfg.yaml).unwrap();
        assert_eq!(tun_v["rule-providers"]["cn"]["proxy"].as_str(), Some("节点选择"));
        assert_eq!(
            tun_v["rule-providers"]["cn"]["path"].as_str(),
            Some("./ruleset/cn.mrs")
        );

        let probe_cfg = build_runtime_config(
            yaml_with_rp,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "s".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: false,
                selected_node: None,
                global_rules_yaml: None,
                ..Default::default()
            },
        )
        .unwrap();
        let probe_v: Value = serde_yaml_ng::from_str(&probe_cfg.yaml).unwrap();
        assert!(probe_v["rule-providers"].is_null());
        assert_eq!(probe_v["rules"][0].as_str(), Some("MATCH,DIRECT"));
    }

    #[test]
    fn real_mihomo_binary_validates_generated_runtime_configs() {
        let mihomo = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(if cfg!(target_os = "macos") { "target/apps/Orbsi.app/Contents/Resources/core/mihomo" } else { "core/mihomo.exe" });
        if !mihomo.is_file() {
            return;
        }
        let tmp_dir = std::env::temp_dir().join(format!("orbsi-mihomo-check-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);

        for (override_dns, ipv6, use_global) in [
            (false, false, false),
            (false, false, true),
            (true, false, true),
            (true, true, true),
        ] {
            let built = build_runtime_config(
                SAMPLE_YAML,
                &RuntimeConfigOptions {
                    controller_addr: "127.0.0.1:0".into(),
                    controller_secret: "test-sec".into(),
                    mode: ProxyMode::Rule,
                    override_dns,
                    ipv6,
                    tun_enable: true,
                    selected_node: Some("日本 · 东京 01".into()),
                    global_rules_yaml: use_global
                        .then(|| crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.to_string()),
                    ..Default::default()
                },
            )
            .expect("build runtime yaml");

            let cfg_path = tmp_dir.join(format!("cfg_{override_dns}_{ipv6}_{use_global}.yaml"));
            std::fs::write(&cfg_path, built.yaml.as_bytes()).expect("write tmp cfg");
            let out = std::process::Command::new(&mihomo)
                .arg("-t")
                .arg("-d")
                .arg(&tmp_dir)
                .arg("-f")
                .arg(&cfg_path)
                .output()
                .expect("run mihomo -t");
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                out.status.success(),
                "mihomo -t rejected config (override_dns={override_dns}, ipv6={ipv6}):\n{combined}\nYAML:\n{}",
                built.yaml
            );
            assert!(
                !combined.contains("MMDB") && !combined.contains("Can't find GeoSite"),
                "mihomo -t attempted unbundled GeoDB download:\n{combined}"
            );
        }

        // Also validate an airport YAML packed with MMDB/GeoSite/IP-ASN traps across
        // global-rules ON, global-rules OFF, and disconnected speed-test probe modes.
        let mmdb_trap_yaml = r#"
dns:
  enable: true
  nameserver: [223.5.5.5]
  fallback: [tls://8.8.4.4]
  fallback-filter:
    geoip: true
    geoip-code: CN
    geosite: [gfw]
proxies:
  - { name: "剩余流量：998.78 GB", type: vless, server: 127.0.0.1, port: 80, uuid: 11111111-1111-1111-1111-111111111111 }
  - { name: "日本 · 东京 01", type: ss, server: jp.example.com, port: 443, cipher: aes-128-gcm, password: secret }
proxy-groups:
  - { name: "节点选择", type: select, proxies: ["剩余流量：998.78 GB", "日本 · 东京 01"] }
rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - GEOSITE,cn,DIRECT
  - IP-ASN,13335,DIRECT
  - MATCH,节点选择
"#;
        for (tun_enable, use_global) in [(true, true), (true, false), (false, false)] {
            let built = build_runtime_config(
                mmdb_trap_yaml,
                &RuntimeConfigOptions {
                    controller_addr: "127.0.0.1:0".into(),
                    controller_secret: "test-sec".into(),
                    mode: ProxyMode::Rule,
                    override_dns: false,
                    ipv6: false,
                    tun_enable,
                    selected_node: Some("日本 · 东京 01".into()),
                    global_rules_yaml: use_global
                        .then(|| crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.to_string()),
                    ..Default::default()
                },
            )
            .expect("build mmdb trap yaml");

            let cfg_path = tmp_dir.join(format!("trap_{tun_enable}_{use_global}.yaml"));
            std::fs::write(&cfg_path, built.yaml.as_bytes()).expect("write trap cfg");
            let started = std::time::Instant::now();
            let out = std::process::Command::new(&mihomo)
                .arg("-t")
                .arg("-d")
                .arg(&tmp_dir)
                .arg("-f")
                .arg(&cfg_path)
                .output()
                .expect("run mihomo -t on trap yaml");
            let elapsed = started.elapsed();
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                out.status.success(),
                "mihomo -t rejected trap config (tun={tun_enable}, global={use_global}):\n{combined}\nYAML:\n{}",
                built.yaml
            );
            assert!(
                !combined.contains("MMDB") && !combined.contains("GeoSite"),
                "mihomo -t attempted unbundled GeoDB download (tun={tun_enable}, global={use_global}):\n{combined}"
            );
            assert!(
                elapsed < std::time::Duration::from_secs(3),
                "mihomo -t took too long ({elapsed:?}), likely stalled on network:\n{combined}"
            );
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn singbox_json_vless_reality_parses_cleanly() {
        let json = r#"{
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "RealVPN",
                    "server": "64.176.53.238",
                    "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "flow": "xtls-rprx-vision",
                    "packet_encoding": "xudp",
                    "tls": {
                        "enabled": true,
                        "server_name": "softbank.jp",
                        "utls": { "enabled": true, "fingerprint": "chrome" },
                        "reality": {
                            "enabled": true,
                            "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "short_id": "2fc9aabbccdd1122"
                        }
                    }
                }
            ]
        }"#;
        let parsed = parse_subscription_content(json).expect("parse sing-box json");
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.nodes[0].name, "RealVPN");
        let doc: Value = serde_yaml_ng::from_str(&parsed.normalized_yaml).unwrap();
        let p = &doc["proxies"][0];
        assert_eq!(p["reality-opts"]["short-id"].as_str(), Some("2fc9aabbccdd1122"));
        assert_eq!(p["client-fingerprint"].as_str(), Some("chrome"));
        assert_eq!(p["packet-encoding"].as_str(), Some("xudp"));
    }
}
