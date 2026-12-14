use std::collections::HashSet;
use std::net::IpAddr;

use serde_json::{json, Map, Value as JsonValue};
use serde_yaml_ng::Value as YamlValue;

use crate::config::{DnsStrategy, NodeItem};
use crate::parser::{subscription_mapping, RuntimeConfigOptions};

#[derive(Debug, Clone)]
pub struct SingBoxConfigResult {
    pub json: String,
    pub primary_group: String,
    pub nodes: Vec<NodeItem>,
}

/// Converts any supported subscription (Clash YAML, sing-box JSON, or proxy URI list) into a
/// hardened sing-box 1.12+ JSON configuration with `experimental.clash_api` enabled so the
/// controller client can manage nodes, modes, delay tests, traffic streams, and active connections.
pub fn build_singbox_runtime_config(
    raw_profile: &str,
    opts: &RuntimeConfigOptions,
) -> Result<SingBoxConfigResult, String> {
    let mut map = subscription_mapping(raw_profile)?;
    crate::providers::expand(&mut map)?;

    let primary_group = "PROXY".to_string();
    let mut outbounds: Vec<JsonValue> = Vec::new();
    let mut node_tags: Vec<String> = Vec::new();
    let mut nodes: Vec<NodeItem> = Vec::new();
    let mut used_tags: HashSet<String> = HashSet::from([primary_group.clone(), "direct".to_string()]);

    if let Some(proxies) = map.get("proxies").and_then(YamlValue::as_sequence) {
        for (idx, item) in proxies.iter().enumerate() {
            let Some(pm) = item.as_mapping() else {
                continue;
            };
            if let Some((mut ob, mut node)) = mihomo_proxy_to_singbox(pm, idx + 1, opts) {
                let unique = deduplicate_tag(&node.name, &mut used_tags);
                if unique != node.name {
                    node.name = unique.clone();
                    if let Some(obj) = ob.as_object_mut() {
                        obj.insert("tag".into(), JsonValue::String(unique));
                    }
                }
                node_tags.push(node.name.clone());
                nodes.push(node);
                outbounds.push(ob);
            }
        }
    }

    if node_tags.is_empty() {
        return Err("未在配置中解析出可用于 sing-box 的代理节点".to_string());
    }

    let mut ordered_tags = node_tags.clone();
    if let Some(ref selected) = opts.selected_node {
        if let Some(pos) = ordered_tags.iter().position(|t| t == selected) {
            let tag = ordered_tags.remove(pos);
            ordered_tags.insert(0, tag);
        }
    }

    let mut full_outbounds = vec![
        json!({
            "type": "selector",
            "tag": primary_group,
            "outbounds": ordered_tags,
            "default": ordered_tags[0],
        }),
        json!({
            "type": "direct",
            "tag": "direct",
            "connect_timeout": "5s"
        }),
    ];
    full_outbounds.extend(outbounds);

    let tun_mtu = 1500;
    let bind_tun_ipv6 = opts.ipv6 || opts.host_has_ipv6;
    let mut inbounds = if opts.tun_enable {
        vec![json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "T",
            // Bind dual-stack addresses whenever IPv6 proxying is on OR the host has operational IPv6,
            // so Windows dual-stack networks cannot bypass TUN/proxy over IPv6 while pure IPv4 /
            // IPv6-disabled Windows hosts never fail Wintun IPv6 address assignment.
            "address": if bind_tun_ipv6 {
                json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
            } else {
                json!(["172.19.0.1/30"])
            },
            "mtu": tun_mtu,
            "auto_route": true,
            // Always enable strict_route on Windows TUN so Windows SMHNR cannot send port-53 DNS
            // directly out the physical NIC bypassing `hijack-dns` and custom DoH/QUIC DNS.
            "strict_route": true,
            "stack": opts.tun_stack.as_str(),
            "udp_timeout": "45s",
            // Only exclude loopback/link-local/multicast/broadcast so 172.19.0.1/30 (TUN + DNS)
            // and router DNS (192.168.x.x / 10.x.x.x) are never bypassed; private LAN traffic is
            // routed direct via `ip_is_private: true` in `route.rules`.
            "route_exclude_address": [
                "127.0.0.0/8",
                "169.254.0.0/16",
                "224.0.0.0/4",
                "240.0.0.0/4",
                "255.255.255.255/32",
                "::1/128",
                "fe80::/10",
                "ff00::/8"
            ]
        })]
    } else {
        vec![]
    };
    if opts.enable_local_proxy {
        inbounds.push(json!({
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": 7897
        }));
    }

    let (custom_direct, custom_proxy, proxy_from_leak) = effective_custom_dns(
        opts.override_dns,
        &opts.direct_dns,
        &opts.proxy_dns,
        opts.anti_dns_leak,
        opts.dns_strategy,
    );
    let custom_bootstrap = effective_bootstrap_dns(opts.override_dns, &opts.bootstrap_dns);
    // When the user explicitly enables `override_dns` and configures a custom proxy DNS
    // (e.g. DoH/QUIC/H3/DoT), let `dns-proxy` actually resolve overseas A/AAAA queries instead
    // of letting Fake-IP swallow 100% of queries and leaving custom proxy DNS unused.
    let user_configured_proxy_dns = custom_proxy.is_some() && !proxy_from_leak;
    let use_fakeip = opts.dns_strategy == DnsStrategy::FakeIp && !user_configured_proxy_dns;
    // Avoid sing-box 1.12's Windows `type: "dhcp"` (UDP/68 DHCPINFORM broadcast stalls) and
    // avoid GFW-polluted plaintext public UDP DNS by picking a safe local physical-NIC IPv4
    // (falling back to 223.5.5.5).
    let local_udp_ip = pick_safe_local_udp_ip(&opts.local_dns_servers, opts.ipv6);
    let has_detected_local_dns = opts
        .local_dns_servers
        .iter()
        .any(|s| s.trim() == local_udp_ip);
    let direct_domains: Vec<String> = opts
        .direct_rules
        .iter()
        .filter_map(|raw| extract_domain_rule(raw))
        .collect();
    // When the user configures a custom (typically public/encrypted) `direct_dns` while a local
    // physical-NIC DNS was detected (e.g. corporate/router DNS 192.168.1.205), resolve user
    // `direct_rules` domains and local intranet suffixes via `dns-local` so internal/split-horizon
    // domains never query non-local public DNS servers.
    let use_local_for_direct_rules = custom_direct.is_some() && has_detected_local_dns;
    let direct_rules_dns_tag = if use_local_for_direct_rules {
        "dns-local"
    } else {
        "dns-direct"
    };

    let (direct_dns_server, direct_needs_bootstrap) = build_singbox_dns_server(
        "dns-direct",
        custom_direct,
        None,
        Some("dns-local"),
        local_udp_ip,
    );
    let (proxy_dns_server, proxy_needs_bootstrap) = build_singbox_dns_server(
        "dns-proxy",
        custom_proxy,
        Some(&primary_group),
        Some("dns-proxy-bootstrap"),
        local_udp_ip,
    );
    // Dedicated DNS used ONLY for proxy node server hostnames (`route.default_domain_resolver`)
    // and subscription URL resolution — completely isolated from `dns-direct` QUIC/DoH.
    let (node_dns_server, node_needs_bootstrap) = build_singbox_dns_server(
        "dns-node",
        custom_bootstrap,
        None,
        Some("dns-local"),
        local_udp_ip,
    );

    let mut dns_servers = vec![proxy_dns_server, direct_dns_server, node_dns_server];
    if direct_needs_bootstrap || node_needs_bootstrap || use_local_for_direct_rules {
        dns_servers.push(json!({
            "tag": "dns-local",
            "type": "udp",
            "server": local_udp_ip
        }));
    }
    if proxy_needs_bootstrap {
        // Bootstrap overseas DoH/DoQ/H3/DoT domain names (e.g. dns.google, cloudflare-dns.com,
        // dns.adguard-dns.com) via the proxy tunnel so local ISP DNS poisoning cannot break them.
        dns_servers.push(json!({
            "tag": "dns-proxy-bootstrap",
            "type": "tcp",
            "server": "1.1.1.1",
            "detour": primary_group
        }));
    }
    if use_fakeip {
        let mut fakeip = Map::new();
        fakeip.insert("tag".into(), JsonValue::String("dns-fakeip".into()));
        fakeip.insert("type".into(), JsonValue::String("fakeip".into()));
        fakeip.insert("inet4_range".into(), JsonValue::String("198.18.0.0/15".into()));
        if opts.ipv6 {
            fakeip.insert("inet6_range".into(), JsonValue::String("fc00::/18".into()));
        }
        dns_servers.push(JsonValue::Object(fakeip));
    }

    let use_srs = opts.tun_enable || opts.enable_local_proxy;
    let mut dns_rules: Vec<JsonValue> = Vec::new();
    if !opts.ipv6 {
        dns_rules.push(json!({
            "query_type": ["AAAA"],
            "action": "predefined",
            "rcode": "NOERROR"
        }));
    }
    // Official Firefox DoH & Apple Private Relay canary domains: returning NXDOMAIN tells
    // browsers to use system DNS (captured by sing-box) instead of bypassing via built-in DoH.
    dns_rules.push(json!({
        "domain": [
            "use-application-dns.net",
            "mask.icloud.com",
            "mask-h2.icloud.com"
        ],
        "action": "predefined",
        "rcode": "NXDOMAIN"
    }));
    // Route subscription hostnames exclusively through `dns-node` when the user configured a
    // dedicated node/subscription DNS; when unconfigured, let subscription URLs follow normal
    // split-tunneling so GFW-blocked overseas subscription hosts (e.g. raw.githubusercontent.com)
    // are not poisoned by direct local UDP DNS during in-tunnel refreshes.
    if custom_bootstrap.is_some() && !opts.subscription_domains.is_empty() {
        dns_rules.push(json!({
            "domain": opts.subscription_domains,
            "server": "dns-node"
        }));
    }
    // User-pinned `direct_rules` domains (e.g. corporate intranet/split-horizon domains) and
    // standard local intranet suffixes take precedence over `clash_mode: direct/global` and
    // resolve via the physical NIC's local DNS (`dns-local` when custom `direct_dns` is active).
    if !direct_domains.is_empty() {
        dns_rules.push(json!({
            "domain_suffix": direct_domains,
            "server": direct_rules_dns_tag
        }));
    }
    if has_detected_local_dns {
        dns_rules.push(json!({
            "domain_suffix": [
                "local",
                "lan",
                "home.arpa",
                "internal",
                "intranet",
                "corp",
                "localdomain"
            ],
            "server": direct_rules_dns_tag
        }));
    }
    dns_rules.push(json!({
        "clash_mode": "direct",
        "server": "dns-direct"
    }));
    if use_fakeip {
        dns_rules.push(json!({
            "clash_mode": "global",
            "query_type": ["HTTPS", "SVCB"],
            "action": "predefined",
            "rcode": "NOERROR"
        }));
        dns_rules.push(json!({
            "clash_mode": "global",
            "query_type": ["A", "AAAA"],
            "server": "dns-fakeip"
        }));
    }
    dns_rules.push(json!({
        "clash_mode": "global",
        "server": "dns-proxy"
    }));

    // Ensure user proxy_rules domains resolve via FakeIP / dns-proxy even if present in geosite-cn.
    let proxy_domains: Vec<String> = opts
        .proxy_rules
        .iter()
        .filter_map(|raw| extract_domain_rule(raw))
        .collect();
    if !proxy_domains.is_empty() {
        if use_fakeip {
            dns_rules.push(json!({
                "domain_suffix": proxy_domains,
                "query_type": ["HTTPS", "SVCB"],
                "action": "predefined",
                "rcode": "NOERROR"
            }));
            dns_rules.push(json!({
                "domain_suffix": proxy_domains,
                "query_type": ["A", "AAAA"],
                "server": "dns-fakeip"
            }));
        }
        dns_rules.push(json!({
            "domain_suffix": proxy_domains,
            "server": "dns-proxy"
        }));
    }
    // Always route `.cn` domains to `dns-direct` even while remote `geosite-cn.srs` is cold
    // or when global rules are disabled, so custom direct DoH/QUIC DNS takes effect immediately.
    dns_rules.push(json!({
        "domain_suffix": ["cn"],
        "server": "dns-direct"
    }));
    if use_srs {
        dns_rules.push(json!({
            "rule_set": ["geosite-cn"],
            "server": "dns-direct"
        }));
    }
    if use_fakeip {
        // Answer overseas browser HTTPS (type 65) and SVCB (type 64) probes locally in 0ms
        // while letting domestic/direct domains resolve normally via dns-direct above.
        dns_rules.push(json!({
            "query_type": ["HTTPS", "SVCB"],
            "action": "predefined",
            "rcode": "NOERROR"
        }));
        dns_rules.push(json!({
            "query_type": ["A", "AAAA"],
            "server": "dns-fakeip"
        }));
    }

    let mut route_rules: Vec<JsonValue> = vec![
        json!({ "action": "sniff", "timeout": "100ms" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "port": [53], "action": "hijack-dns" }),
    ];

    // Because TUN always binds an IPv6 address to prevent dual-stack IPv6 proxy bypasses,
    // reject public IPv6 traffic whenever IPv6 proxying is disabled so apps fall back to IPv4
    // through the proxy in <1ms instead of leaking or stalling.
    if !opts.ipv6 {
        route_rules.push(json!({
            "ip_cidr": ["2000::/3"],
            "action": "reject"
        }));
    }

    if opts.anti_webrtc {
        route_rules.push(json!({
            "network": "udp",
            "port": [3478, 5349, 19302, 19303, 19304, 19305],
            "action": "reject"
        }));
        route_rules.push(json!({
            "network": "udp",
            "domain_keyword": ["stun", "turn"],
            "action": "reject"
        }));
    }
    let doh_domains = [
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "doh.opendns.com",
    ];
    let has_any_custom_dns =
        custom_direct.is_some() || user_configured_proxy_dns || custom_bootstrap.is_some();
    if opts.override_dns && has_any_custom_dns {
        // When user explicitly overrides DNS with at least one custom entry, reject inbound
        // app/browser DoT/DoQ (853) and browser built-in DoH endpoints so Chrome/Edge/Firefox
        // fall back to system DNS -> sing-box's configured DoH/QUIC DNS.
        // (sing-box's own dns-direct/dns-proxy/dns-node bypass route.rules.)
        route_rules.push(json!({
            "port": [853],
            "action": "reject"
        }));
        route_rules.push(json!({
            "port": [443],
            "domain": [
                "dns.google",
                "dns.google.com",
                "cloudflare-dns.com",
                "mozilla.cloudflare-dns.com",
                "dns.quad9.net",
                "doh.opendns.com",
                "dns.alidns.com",
                "doh.pub",
                "dns.adguard-dns.com",
                "dns.nextdns.io"
            ],
            "action": "reject"
        }));
    }
    if opts.anti_dns_leak {
        if !(opts.override_dns && has_any_custom_dns) {
            route_rules.push(json!({
                "port": [853],
                "action": "reject"
            }));
            route_rules.push(json!({
                "network": "udp",
                "port": [443],
                "domain": doh_domains,
                "action": "reject"
            }));
            route_rules.push(json!({
                "domain": doh_domains,
                "outbound": primary_group
            }));
        }
        route_rules.push(json!({
            "ip_cidr": [
                "8.8.8.8/32",
                "8.8.4.4/32",
                "1.1.1.1/32",
                "1.0.0.1/32",
                "9.9.9.9/32"
            ],
            "outbound": primary_group
        }));
    }
    if opts.anti_ip_leak {
        route_rules.push(json!({
            "network": "udp",
            "port": [443],
            "action": "reject"
        }));
    }

    // Live mode switching via Clash API (`PATCH /configs {"mode": ...}`)
    route_rules.push(json!({
        "clash_mode": "direct",
        "outbound": "direct"
    }));

    // User-pinned direct/proxy rules take precedence over ip_is_private and global mode.
    append_user_route_rules(&mut route_rules, &opts.direct_rules, "direct");
    append_user_route_rules(&mut route_rules, &opts.proxy_rules, &primary_group);

    // Keep private/LAN traffic direct even in Global mode (unless overridden by user proxy_rules above).
    route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    route_rules.push(json!({
        "clash_mode": "global",
        "outbound": primary_group
    }));

    let skip_fc00_for_fakeip = opts.ipv6 && use_fakeip;
    let mut emitted_ads_srs = false;
    let mut emitted_cn_domain_srs = false;
    let mut emitted_cn_ip_srs = false;
    // Translate user global-rules.yaml (when use_global_rules) or subscription rules (when disabled)
    if opts.use_global_rules {
        if let Some(ref global_yaml) = opts.global_rules_yaml {
            let (ads, cn_dom, cn_ip) = append_clash_rules_yaml(
                &mut route_rules,
                global_yaml,
                &primary_group,
                skip_fc00_for_fakeip,
                use_srs,
            );
            emitted_ads_srs = ads;
            emitted_cn_domain_srs = cn_dom;
            emitted_cn_ip_srs = cn_ip;
        }
    } else if let Some(sub_rules) = map.get("rules").and_then(YamlValue::as_sequence) {
        let lines: Vec<String> = sub_rules
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        let (ads, cn_dom, cn_ip) = append_clash_rule_lines(
            &mut route_rules,
            &lines,
            &primary_group,
            skip_fc00_for_fakeip,
            use_srs,
        );
        emitted_ads_srs = ads;
        emitted_cn_domain_srs = cn_dom;
        emitted_cn_ip_srs = cn_ip;
    }

    if use_srs && opts.use_global_rules {
        if !emitted_ads_srs {
            route_rules.push(json!({
                "rule_set": ["geosite-ads"],
                "action": "reject"
            }));
            emitted_ads_srs = true;
        }
        let mut missing_cn: Vec<&str> = Vec::new();
        if !emitted_cn_domain_srs {
            missing_cn.push("geosite-cn");
        }
        if !emitted_cn_ip_srs {
            missing_cn.push("geoip-cn");
        }
        if !missing_cn.is_empty() {
            route_rules.push(json!({
                "rule_set": missing_cn,
                "outbound": "direct"
            }));
        }
    }

    let mut rule_sets: Vec<JsonValue> = Vec::new();
    if use_srs {
        if emitted_ads_srs {
            rule_sets.push(json!({
                "tag": "geosite-ads",
                "type": "remote",
                "format": "binary",
                "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
                "download_detour": primary_group,
                "update_interval": "7d"
            }));
        }
        rule_sets.push(json!({
            "tag": "geosite-cn",
            "type": "remote",
            "format": "binary",
            "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
            "download_detour": primary_group,
            "update_interval": "7d"
        }));
        if opts.use_global_rules || emitted_cn_ip_srs {
            rule_sets.push(json!({
                "tag": "geoip-cn",
                "type": "remote",
                "format": "binary",
                "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
                "download_detour": primary_group,
                "update_interval": "7d"
            }));
        }
    }

    // Always keep route.final = primary_group and dns.final = dns-proxy so live Clash API
    // mode switching (Direct <-> Rule <-> Global) works cleanly; Direct mode is handled by
    // the explicit `clash_mode: "direct"` rules above plus `clash_api.default_mode`.
    let default_final = primary_group.as_str();

    let mut dns_obj = Map::new();
    dns_obj.insert("servers".into(), JsonValue::Array(dns_servers));
    dns_obj.insert("rules".into(), JsonValue::Array(dns_rules));
    dns_obj.insert("final".into(), JsonValue::String("dns-proxy".into()));
    dns_obj.insert("independent_cache".into(), JsonValue::Bool(true));
    dns_obj.insert(
        "strategy".into(),
        JsonValue::String(if opts.ipv6 { "prefer_ipv4" } else { "ipv4_only" }.into()),
    );

    let route_rules = coalesce_route_rules(route_rules);
    let mut route_obj = Map::new();
    route_obj.insert("auto_detect_interface".into(), JsonValue::Bool(true));
    route_obj.insert(
        "default_domain_resolver".into(),
        JsonValue::String("dns-node".into()),
    );
    route_obj.insert("rules".into(), JsonValue::Array(route_rules));
    route_obj.insert("final".into(), JsonValue::String(default_final.to_string()));
    if !rule_sets.is_empty() {
        route_obj.insert("rule_set".into(), JsonValue::Array(rule_sets));
    }

    let config = json!({
        "log": {
            "level": "warn",
            "timestamp": true
        },
        "dns": JsonValue::Object(dns_obj),
        "inbounds": inbounds,
        "outbounds": full_outbounds,
        "route": JsonValue::Object(route_obj),
        "experimental": {
            "cache_file": {
                "enabled": true,
                // Keep Fake-IP mappings in memory only; persisting them via bbolt fsync on Windows
                // triggers Defender/write-lock stalls on long browsing sessions, and T already flushes
                // Windows DNS cache on every connect/disconnect.
                "store_fakeip": false
            },
            "clash_api": {
                "external_controller": opts.controller_addr,
                "secret": opts.controller_secret,
                "default_mode": opts.mode.as_clash_mode()
            }
        }
    });

    let json = serde_json::to_string_pretty(&config)
        .map_err(|e| format!("序列化 sing-box 配置失败: {e}"))?;

    Ok(SingBoxConfigResult {
        json,
        primary_group,
        nodes,
    })
}

fn coalesce_route_rules(rules: Vec<JsonValue>) -> Vec<JsonValue> {
    const MERGE_KEYS: &[&str] = &[
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "ip_cidr",
        "process_name",
    ];
    let mut out: Vec<JsonValue> = Vec::with_capacity(rules.len());
    for rule in rules {
        let merged = (|| -> Option<()> {
            let new_obj = rule.as_object()?;
            if new_obj.len() != 2 {
                return None;
            }
            let matcher_key = MERGE_KEYS.iter().copied().find(|k| new_obj.contains_key(*k))?;
            let target_key = if new_obj.contains_key("outbound") {
                "outbound"
            } else if new_obj.contains_key("action") {
                "action"
            } else {
                return None;
            };
            let new_arr = new_obj.get(matcher_key)?.as_array()?;
            let new_target = new_obj.get(target_key)?;

            let prev_obj = out.last_mut()?.as_object_mut()?;
            if prev_obj.len() != 2 || prev_obj.get(target_key) != Some(new_target) {
                return None;
            }
            let prev_arr = prev_obj.get_mut(matcher_key)?.as_array_mut()?;
            for item in new_arr {
                if !prev_arr.contains(item) {
                    prev_arr.push(item.clone());
                }
            }
            Some(())
        })()
        .is_some();
        if !merged {
            out.push(rule);
        }
    }
    out
}

fn deduplicate_tag(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base} ({n})");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn split_host_and_port(raw: &str) -> (String, Option<u16>) {
    let cleaned = raw.split('#').next().unwrap_or(raw).trim();
    if let Some(rest) = cleaned.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host.to_string(), port);
        }
    }
    // Plain IPv6 literal without brackets
    if cleaned.parse::<std::net::Ipv6Addr>().is_ok() {
        return (cleaned.to_string(), None);
    }
    if let Some((host, p)) = cleaned.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            if port > 0 && !host.is_empty() {
                return (host.to_string(), Some(port));
            }
        }
    }
    (cleaned.to_string(), None)
}

fn is_dhcp_dns_token(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("system")
        || trimmed.eq_ignore_ascii_case("local")
        || trimmed.to_ascii_lowercase().starts_with("dhcp://")
}

/// Single source of truth for the direct/proxy DNS servers that `build_singbox_runtime_config`
/// activates. Returns `(custom_direct, custom_proxy, proxy_from_anti_dns_leak)`.
///
/// Under `FakeIp`, overseas `A`/`AAAA` queries are answered locally in 0ms by `dns-fakeip` and
/// `HTTPS`/`SVCB` queries are answered locally with `NOERROR`, so `anti_dns_leak` does not force
/// slow TCP-over-proxy DNS unless the user is in `RedirHost` mode (or explicitly overrides DNS).
fn effective_custom_dns<'a>(
    override_dns: bool,
    direct_dns: &'a [String],
    proxy_dns: &'a [String],
    anti_dns_leak: bool,
    dns_strategy: DnsStrategy,
) -> (Option<&'a str>, Option<&'a str>, bool) {
    let custom_direct = override_dns
        .then(|| direct_dns.first().map(String::as_str))
        .flatten()
        .filter(|s| !is_dhcp_dns_token(s));
    let user_proxy = override_dns
        .then(|| proxy_dns.first().map(String::as_str))
        .flatten()
        .filter(|s| !is_dhcp_dns_token(s));
    match user_proxy {
        Some(p) => (custom_direct, Some(p), false),
        None if anti_dns_leak && dns_strategy == DnsStrategy::RedirHost => {
            (custom_direct, Some("tcp://1.1.1.1"), true)
        }
        None => (custom_direct, None, false),
    }
}

fn pick_safe_local_udp_ip(local_dns_servers: &[String], allow_ipv6: bool) -> &str {
    const POLLUTED_PUBLIC_UDP: &[&str] = &[
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
    ];
    local_dns_servers
        .iter()
        .map(|s| s.trim())
        .find(|s| {
            if POLLUTED_PUBLIC_UDP.contains(s) {
                return false;
            }
            match s.parse::<IpAddr>() {
                Ok(IpAddr::V4(_)) => true,
                Ok(IpAddr::V6(_)) => allow_ipv6,
                Err(_) => false,
            }
        })
        .unwrap_or("223.5.5.5")
}

fn effective_bootstrap_dns<'a>(
    override_dns: bool,
    bootstrap_dns: &'a [String],
) -> Option<&'a str> {
    override_dns
        .then(|| bootstrap_dns.first().map(String::as_str))
        .flatten()
        .filter(|s| !is_dhcp_dns_token(s))
}

/// Formats human-readable `(direct_dns_label, proxy_dns_label, bootstrap_dns_label)` placeholders
/// showing the exact DNS servers currently in use by `sing-box`.
pub fn effective_dns_labels_all(
    settings: &crate::config::AppSettings,
    local_dhcp_dns: &[String],
) -> (String, String, String) {
    let effective_proxy_list = if !settings.proxy_dns.is_empty() {
        &settings.proxy_dns
    } else if !settings.overseas_dns.is_empty() {
        &settings.overseas_dns
    } else {
        &settings.custom_dns
    };
    let (custom_direct, custom_proxy, proxy_from_leak) = effective_custom_dns(
        settings.override_dns,
        &settings.direct_dns,
        effective_proxy_list,
        settings.anti_dns_leak,
        settings.dns_strategy,
    );
    let custom_bootstrap = effective_bootstrap_dns(settings.override_dns, &settings.bootstrap_dns);
    let safe_local_ip = pick_safe_local_udp_ip(local_dhcp_dns, settings.ipv6);
    let has_detected_safe = local_dhcp_dns
        .iter()
        .any(|s| s.trim() == safe_local_ip);
    let default_local_label = if has_detected_safe {
        format!("当前: 本地 UDP ({safe_local_ip})")
    } else {
        format!("当前: 默认 {safe_local_ip}")
    };

    let direct_label = match custom_direct {
        Some(s) => format!("当前: {}", s.trim()),
        None => default_local_label.clone(),
    };

    let proxy_label = match custom_proxy {
        Some(s) if proxy_from_leak => format!("当前: {} (防泄露)", s.trim()),
        Some(s) => format!("当前: {}", s.trim()),
        None => match settings.dns_strategy {
            DnsStrategy::FakeIp => format!("当前: Fake-IP + {safe_local_ip}"),
            DnsStrategy::RedirHost => default_local_label.clone(),
        },
    };

    let bootstrap_label = match custom_bootstrap {
        Some(s) => format!("当前: {}", s.trim()),
        None => default_local_label,
    };

    (direct_label, proxy_label, bootstrap_label)
}

/// Formats human-readable `(direct_dns_label, proxy_dns_label)` placeholders showing the exact
/// DNS server currently in use by `sing-box` for the given settings and detected local DHCP DNS.
pub fn effective_dns_labels(
    settings: &crate::config::AppSettings,
    local_dhcp_dns: &[String],
) -> (String, String) {
    let (d, p, _) = effective_dns_labels_all(settings, local_dhcp_dns);
    (d, p)
}

/// Returns `(dns_server_json, used_domain_resolver)` so callers know whether `domain_resolver` is referenced.
/// By default (when no custom DNS is configured), uses direct IP UDP (`local_udp_ip`, detected from
/// the physical NIC via `GetAdaptersAddresses` or `223.5.5.5` fallback) to avoid Windows `type: "dhcp"`
/// `DHCPINFORM` broadcast stalls.
fn build_singbox_dns_server(
    tag: &str,
    raw: Option<&str>,
    detour: Option<&str>,
    domain_resolver: Option<&str>,
    local_udp_ip: &str,
) -> (JsonValue, bool) {
    let trimmed = raw
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && !s.eq_ignore_ascii_case("system")
                && !s.eq_ignore_ascii_case("local")
        });
    let mut obj = Map::new();
    obj.insert("tag".into(), JsonValue::String(tag.into()));

    let mut fallback_local = false;
    match trimmed {
        None => {
            obj.insert("type".into(), JsonValue::String("udp".into()));
            obj.insert("server".into(), JsonValue::String(local_udp_ip.into()));
            fallback_local = true;
        }
        Some(s) if s.to_ascii_lowercase().starts_with("dhcp://") => {
            obj.insert("type".into(), JsonValue::String("udp".into()));
            obj.insert("server".into(), JsonValue::String(local_udp_ip.into()));
            fallback_local = true;
        }
        Some(s)
            if s.to_ascii_lowercase().starts_with("https://")
                || s.to_ascii_lowercase().starts_with("http://")
                || s.to_ascii_lowercase().starts_with("h3://") =>
        {
            let no_frag = s.split('#').next().unwrap_or(s).trim();
            let is_h3 = no_frag.to_ascii_lowercase().starts_with("h3://");
            obj.insert("type".into(), JsonValue::String(if is_h3 { "h3" } else { "https" }.into()));
            if let Ok(u) = url::Url::parse(no_frag) {
                if let Some(host) = u.host_str() {
                    obj.insert(
                        "server".into(),
                        JsonValue::String(strip_ipv6_brackets(host).to_string()),
                    );
                } else {
                    obj.insert("server".into(), JsonValue::String("dns.google".into()));
                }
                if let Some(port) = u.port() {
                    obj.insert("server_port".into(), JsonValue::Number(port.into()));
                }
                let path = match u.query() {
                    Some(q) if !q.is_empty() => format!("{}?{q}", u.path()),
                    _ => u.path().to_string(),
                };
                if !path.is_empty() && path != "/" && path != "/dns-query" {
                    obj.insert("path".into(), JsonValue::String(path));
                }
            } else {
                obj.insert("server".into(), JsonValue::String("dns.google".into()));
            }
        }
        Some(s) if s.to_ascii_lowercase().starts_with("tls://") => {
            obj.insert("type".into(), JsonValue::String("tls".into()));
            let rest = &s[6..];
            let authority = rest.split('/').next().unwrap_or("8.8.8.8");
            let (host, port) = split_host_and_port(authority);
            obj.insert(
                "server".into(),
                JsonValue::String(if host.is_empty() { "8.8.8.8".into() } else { host }),
            );
            if let Some(p) = port {
                obj.insert("server_port".into(), JsonValue::Number(p.into()));
            }
        }
        Some(s) if s.to_ascii_lowercase().starts_with("quic://") => {
            obj.insert("type".into(), JsonValue::String("quic".into()));
            let rest = &s[7..];
            let authority = rest.split('/').next().unwrap_or("dns.alidns.com");
            let (host, port) = split_host_and_port(authority);
            obj.insert(
                "server".into(),
                JsonValue::String(if host.is_empty() { "dns.alidns.com".into() } else { host }),
            );
            if let Some(p) = port {
                obj.insert("server_port".into(), JsonValue::Number(p.into()));
            }
        }
        Some(s) if s.to_ascii_lowercase().starts_with("tcp://") => {
            obj.insert("type".into(), JsonValue::String("tcp".into()));
            let rest = &s[6..];
            let authority = rest.split('/').next().unwrap_or("223.5.5.5");
            let (host, port) = split_host_and_port(authority);
            obj.insert(
                "server".into(),
                JsonValue::String(if host.is_empty() { "223.5.5.5".into() } else { host }),
            );
            if let Some(p) = port {
                obj.insert("server_port".into(), JsonValue::Number(p.into()));
            }
        }
        Some(s) => {
            let rest = if s.to_ascii_lowercase().starts_with("udp://") {
                &s[6..]
            } else {
                s
            };
            let authority = rest.split('/').next().unwrap_or(rest);
            let (host, port) = split_host_and_port(authority);
            if host.is_empty() {
                obj.insert("type".into(), JsonValue::String("udp".into()));
                obj.insert("server".into(), JsonValue::String(local_udp_ip.into()));
                fallback_local = true;
            } else {
                obj.insert("type".into(), JsonValue::String("udp".into()));
                obj.insert("server".into(), JsonValue::String(host));
                if let Some(p) = port {
                    obj.insert("server_port".into(), JsonValue::Number(p.into()));
                }
            }
        }
    }

    if let Some(d) = detour {
        if !fallback_local {
            obj.insert("detour".into(), JsonValue::String(d.into()));
        }
    }
    let mut used_dr = false;
    if let Some(dr) = domain_resolver {
        if !fallback_local
            && obj
                .get("server")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.parse::<IpAddr>().is_err())
        {
            obj.insert("domain_resolver".into(), JsonValue::String(dr.into()));
            used_dr = true;
        }
    }
    (JsonValue::Object(obj), used_dr)
}

fn validate_cidr(raw: &str) -> Option<String> {
    let (ip_s, prefix_s) = raw.split_once('/')?;
    let ip: IpAddr = ip_s.trim().parse().ok()?;
    let prefix: u8 = prefix_s.trim().parse().ok()?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix <= max_prefix {
        Some(format!("{ip}/{prefix}"))
    } else {
        None
    }
}

fn strip_process_name_prefix(trimmed: &str) -> Option<&str> {
    let upper = trimmed.get(..13)?;
    if upper.eq_ignore_ascii_case("PROCESS-NAME:") || upper.eq_ignore_ascii_case("PROCESS-NAME,") {
        let name = trimmed[13..].trim();
        if !name.is_empty() {
            return Some(name);
        }
    }
    None
}

fn extract_domain_rule(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || strip_process_name_prefix(trimmed).is_some()
        || trimmed.contains('/')
        || trimmed.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    let domain = trimmed
        .trim_start_matches("*.")
        .trim_start_matches("+.")
        .trim_start_matches('.');
    if domain.is_empty() || domain.contains('/') || domain.contains(',') {
        None
    } else {
        Some(domain.to_string())
    }
}

fn append_user_route_rules(out: &mut Vec<JsonValue>, entries: &[String], target: &str) {
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(proc_name) = strip_process_name_prefix(trimmed) {
            out.push(json!({
                "process_name": [proc_name],
                "outbound": target
            }));
            continue;
        }
        if let Some(cidr) = validate_cidr(trimmed) {
            out.push(json!({
                "ip_cidr": [cidr],
                "outbound": target
            }));
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            let cidr = match ip {
                IpAddr::V4(v4) => format!("{v4}/32"),
                IpAddr::V6(v6) => format!("{v6}/128"),
            };
            out.push(json!({
                "ip_cidr": [cidr],
                "outbound": target
            }));
        } else if let Some(domain) = extract_domain_rule(trimmed) {
            out.push(json!({
                "domain_suffix": [domain],
                "outbound": target
            }));
        }
    }
}

fn append_clash_rules_yaml(
    out: &mut Vec<JsonValue>,
    yaml: &str,
    proxy_tag: &str,
    skip_fc00_for_fakeip: bool,
    use_srs: bool,
) -> (bool, bool, bool) {
    let Ok(val) = serde_yaml_ng::from_str::<YamlValue>(yaml) else {
        return (false, false, false);
    };
    let Some(rules) = val.get("rules").and_then(YamlValue::as_sequence) else {
        return (false, false, false);
    };
    let lines: Vec<String> = rules
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    append_clash_rule_lines(out, &lines, proxy_tag, skip_fc00_for_fakeip, use_srs)
}

fn append_clash_rule_lines(
    out: &mut Vec<JsonValue>,
    lines: &[String],
    proxy_tag: &str,
    skip_fc00_for_fakeip: bool,
    use_srs: bool,
) -> (bool, bool, bool) {
    let mut emitted_ads = false;
    let mut emitted_cn_domain = false;
    let mut emitted_cn_ip = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Handle Clash compound `AND,((cond1),(cond2),...),ACTION` (used for QUIC leak blocking).
        if trimmed.len() > 4 && trimmed[..4].eq_ignore_ascii_case("AND,") {
            if let Some(logical) = parse_clash_and_rule(&trimmed[4..], proxy_tag) {
                out.push(logical);
            }
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let kind = parts[0].to_ascii_uppercase();
        let pattern = parts[1];
        let action_raw = parts[2].to_ascii_uppercase();
        if pattern.is_empty() {
            continue;
        }
        let mut rule = Map::new();
        match kind.as_str() {
            "DOMAIN" => {
                rule.insert("domain".into(), json!([pattern]));
            }
            "DOMAIN-SUFFIX" => {
                rule.insert("domain_suffix".into(), json!([pattern]));
            }
            "DOMAIN-KEYWORD" => {
                rule.insert("domain_keyword".into(), json!([pattern]));
            }
            "DOMAIN-REGEX" => {
                rule.insert("domain_regex".into(), json!([pattern]));
            }
            "IP-CIDR" | "IP-CIDR6" => {
                let Some(cidr) = validate_cidr(pattern) else {
                    continue;
                };
                if skip_fc00_for_fakeip && cidr.eq_ignore_ascii_case("fc00::/7") {
                    continue;
                }
                rule.insert("ip_cidr".into(), json!([cidr]));
            }
            "RULE-SET" => {
                if pattern.eq_ignore_ascii_case("icloud") {
                    rule.insert(
                        "domain_suffix".into(),
                        json!(["icloud.com", "icloud-content.com", "apple-cloudkit.com"]),
                    );
                } else if pattern.eq_ignore_ascii_case("apple_cn") {
                    rule.insert(
                        "domain_suffix".into(),
                        json!(["apple.com.cn", "aaplimg.com", "cdn-apple.com", "mzstatic.com"]),
                    );
                } else if !use_srs {
                    continue;
                } else if pattern.eq_ignore_ascii_case("ads") {
                    rule.insert("rule_set".into(), json!(["geosite-ads"]));
                    emitted_ads = true;
                } else if pattern.eq_ignore_ascii_case("cn_domain") {
                    rule.insert("rule_set".into(), json!(["geosite-cn"]));
                    emitted_cn_domain = true;
                } else if pattern.eq_ignore_ascii_case("cn_ip") {
                    rule.insert("rule_set".into(), json!(["geoip-cn"]));
                    emitted_cn_ip = true;
                } else {
                    continue;
                }
            }
            "GEOIP" => {
                if use_srs && pattern.eq_ignore_ascii_case("CN") {
                    rule.insert("rule_set".into(), json!(["geoip-cn"]));
                    emitted_cn_ip = true;
                } else {
                    continue;
                }
            }
            "GEOSITE" => {
                if use_srs && pattern.eq_ignore_ascii_case("CN") {
                    rule.insert("rule_set".into(), json!(["geosite-cn"]));
                    emitted_cn_domain = true;
                } else if use_srs && pattern.eq_ignore_ascii_case("CATEGORY-ADS-ALL") {
                    rule.insert("rule_set".into(), json!(["geosite-ads"]));
                    emitted_ads = true;
                } else {
                    continue;
                }
            }
            "PROCESS-NAME" => {
                rule.insert("process_name".into(), json!([pattern]));
            }
            "DST-PORT" => {
                let Ok(port) = pattern.parse::<u16>() else {
                    continue;
                };
                rule.insert("port".into(), json!([port]));
            }
            _ => continue,
        }
        if action_raw == "DIRECT" {
            rule.insert("outbound".into(), JsonValue::String("direct".into()));
        } else if action_raw == "REJECT" || action_raw == "REJECT-DROP" {
            rule.insert("action".into(), JsonValue::String("reject".into()));
        } else {
            rule.insert("outbound".into(), JsonValue::String(proxy_tag.to_string()));
        }
        out.push(JsonValue::Object(rule));
    }
    (emitted_ads, emitted_cn_domain, emitted_cn_ip)
}

/// Translates Clash `AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT`
/// into a sing-box 1.12+ logical rule.
fn parse_clash_and_rule(rest: &str, proxy_tag: &str) -> Option<JsonValue> {
    let close_idx = rest.rfind(')')?;
    let conds_outer = rest[..=close_idx].trim();
    let after = rest[close_idx + 1..].trim().trim_start_matches(',').trim();
    let action_raw = after.split(',').next()?.trim().to_ascii_uppercase();
    let inner = conds_outer.strip_prefix('(')?.strip_suffix(')')?;

    let mut sub_rules: Vec<JsonValue> = Vec::new();
    let mut depth = 0usize;
    let mut start: Option<usize> = None;
    for (i, ch) in inner.char_indices() {
        match ch {
            '(' => {
                if depth == 0 {
                    start = Some(i + 1);
                }
                depth += 1;
            }
            ')' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    let s = start.take()?;
                    let atom = inner[s..i].trim();
                    let (k, v) = atom.split_once(',')?;
                    let k = k.trim().to_ascii_uppercase();
                    let v = v.trim();
                    if v.is_empty() {
                        return None;
                    }
                    let mut m = Map::new();
                    match k.as_str() {
                        "NETWORK" => {
                            m.insert("network".into(), JsonValue::String(v.to_ascii_lowercase()));
                        }
                        "DST-PORT" => {
                            let port: u16 = v.parse().ok()?;
                            m.insert("port".into(), json!([port]));
                        }
                        "DOMAIN" => {
                            m.insert("domain".into(), json!([v]));
                        }
                        "DOMAIN-SUFFIX" => {
                            m.insert("domain_suffix".into(), json!([v]));
                        }
                        "DOMAIN-KEYWORD" => {
                            m.insert("domain_keyword".into(), json!([v]));
                        }
                        "IP-CIDR" | "IP-CIDR6" => {
                            let cidr_raw = v.split(',').next().unwrap_or(v).trim();
                            let cidr = validate_cidr(cidr_raw)?;
                            m.insert("ip_cidr".into(), json!([cidr]));
                        }
                        "PROCESS-NAME" => {
                            m.insert("process_name".into(), json!([v]));
                        }
                        "RULE-SET" if v.eq_ignore_ascii_case("anthropic") => {
                            m.insert(
                                "domain_suffix".into(),
                                json!(["anthropic.com", "claude.ai", "claude.com"]),
                            );
                        }
                        _ => return None,
                    }
                    sub_rules.push(JsonValue::Object(m));
                }
            }
            _ => {}
        }
    }
    if sub_rules.is_empty() {
        return None;
    }
    let mut logical = Map::new();
    logical.insert("type".into(), JsonValue::String("logical".into()));
    logical.insert("mode".into(), JsonValue::String("and".into()));
    logical.insert("rules".into(), JsonValue::Array(sub_rules));
    if action_raw == "DIRECT" {
        logical.insert("outbound".into(), JsonValue::String("direct".into()));
    } else if action_raw == "REJECT" || action_raw == "REJECT-DROP" {
        logical.insert("action".into(), JsonValue::String("reject".into()));
    } else {
        logical.insert("outbound".into(), JsonValue::String(proxy_tag.to_string()));
    }
    Some(JsonValue::Object(logical))
}

fn y_str(m: &serde_yaml_ng::Mapping, key: &str) -> Option<String> {
    m.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn y_u64(m: &serde_yaml_ng::Mapping, key: &str) -> Option<u64> {
    m.get(key).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    })
}

fn y_port(m: &serde_yaml_ng::Mapping, key: &str) -> Option<u16> {
    let p = y_u64(m, key)?;
    if (1..=65535).contains(&p) {
        Some(p as u16)
    } else {
        None
    }
}

fn y_bool(m: &serde_yaml_ng::Mapping, key: &str) -> Option<bool> {
    m.get(key).and_then(|v| {
        v.as_bool().or_else(|| {
            v.as_str().and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(true),
                "false" | "0" | "no" => Some(false),
                _ => None,
            })
        })
    })
}

fn y_str_list(m: &serde_yaml_ng::Mapping, key: &str) -> Option<Vec<String>> {
    let val = m.get(key)?;
    if let Some(seq) = val.as_sequence() {
        let items: Vec<String> = seq
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
            .collect();
        if !items.is_empty() {
            return Some(items);
        }
    } else if let Some(s) = val.as_str() {
        let items: Vec<String> = s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect();
        if !items.is_empty() {
            return Some(items);
        }
    }
    None
}

fn parse_mbps(m: &serde_yaml_ng::Mapping, key: &str) -> Option<u64> {
    if let Some(n) = y_u64(m, key) {
        return (n > 0).then_some(n);
    }
    let s = y_str(m, key)?;
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok().filter(|&n| n > 0)
}

fn mihomo_proxy_to_singbox(
    m: &serde_yaml_ng::Mapping,
    idx: usize,
    opts: &RuntimeConfigOptions,
) -> Option<(JsonValue, NodeItem)> {
    let kind = y_str(m, "type")?.to_ascii_lowercase();
    let server = y_str(m, "server")?;
    let port = y_port(m, "port")?;
    let name = y_str(m, "name").unwrap_or_else(|| format!("Node-{idx}"));

    let mut ob = Map::new();
    ob.insert("tag".into(), JsonValue::String(name.clone()));
    ob.insert("server".into(), JsonValue::String(server.clone()));
    ob.insert("server_port".into(), JsonValue::Number(port.into()));

    let proto_label = match kind.as_str() {
        "vless" => {
            ob.insert("type".into(), "vless".into());
            ob.insert("uuid".into(), y_str(m, "uuid")?.into());
            let flow = y_str(m, "flow").map(|f| {
                if f.eq_ignore_ascii_case("xtls-rprx-vision-udp443") {
                    "xtls-rprx-vision".to_string()
                } else {
                    f
                }
            });
            let has_vision = flow.as_deref().is_some_and(|f| f.contains("vision"));
            if let Some(f) = flow {
                ob.insert("flow".into(), f.into());
            }
            if let Some(pe) = y_str(m, "packet-encoding") {
                ob.insert("packet_encoding".into(), pe.into());
            }
            apply_tls_and_transport(m, &mut ob, opts.enable_tls_fragment, false);
            if opts.enable_mux && !has_vision {
                ob.insert(
                    "multiplex".into(),
                    json!({ "enabled": true, "protocol": "h2mux", "max_connections": 4, "min_streams": 4 }),
                );
            }
            "VLESS"
        }
        "vmess" => {
            ob.insert("type".into(), "vmess".into());
            ob.insert("uuid".into(), y_str(m, "uuid")?.into());
            ob.insert("alter_id".into(), y_u64(m, "alterId").unwrap_or(0).into());
            ob.insert(
                "security".into(),
                y_str(m, "cipher").unwrap_or_else(|| "auto".into()).into(),
            );
            apply_tls_and_transport(m, &mut ob, opts.enable_tls_fragment, false);
            if opts.enable_mux {
                ob.insert(
                    "multiplex".into(),
                    json!({ "enabled": true, "protocol": "h2mux", "max_connections": 4, "min_streams": 4 }),
                );
            }
            "VMess"
        }
        "trojan" => {
            ob.insert("type".into(), "trojan".into());
            ob.insert("password".into(), y_str(m, "password")?.into());
            // Trojan implicitly uses TLS unless explicitly set to `tls: false`.
            apply_tls_and_transport(m, &mut ob, opts.enable_tls_fragment, true);
            if opts.enable_mux {
                ob.insert(
                    "multiplex".into(),
                    json!({ "enabled": true, "protocol": "h2mux", "max_connections": 4, "min_streams": 4 }),
                );
            }
            "Trojan"
        }
        "hysteria2" => {
            ob.insert("type".into(), "hysteria2".into());
            ob.insert("password".into(), y_str(m, "password")?.into());
            if let Some(up) = parse_mbps(m, "up") {
                ob.insert("up_mbps".into(), up.into());
            }
            if let Some(down) = parse_mbps(m, "down") {
                ob.insert("down_mbps".into(), down.into());
            }
            if let Some(obfs_type) = y_str(m, "obfs")
                && !obfs_type.eq_ignore_ascii_case("none")
            {
                let mut obfs_obj = Map::new();
                obfs_obj.insert("type".into(), obfs_type.into());
                if let Some(pw) = y_str(m, "obfs-password") {
                    obfs_obj.insert("password".into(), pw.into());
                }
                ob.insert("obfs".into(), JsonValue::Object(obfs_obj));
            }
            if let Some(ports) = y_str(m, "ports") {
                let ranges: Vec<String> = ports
                    .split(',')
                    .map(|p| p.trim().replace('-', ":"))
                    .filter(|p| !p.is_empty())
                    .collect();
                if !ranges.is_empty() {
                    ob.insert("server_ports".into(), json!(ranges));
                }
            }
            let mut tls = Map::new();
            tls.insert("enabled".into(), JsonValue::Bool(true));
            if let Some(sni) = y_str(m, "sni").or_else(|| y_str(m, "servername")) {
                tls.insert("server_name".into(), sni.into());
            }
            if y_bool(m, "skip-cert-verify") == Some(true) {
                tls.insert("insecure".into(), JsonValue::Bool(true));
            }
            if let Some(alpn) = y_str_list(m, "alpn") {
                tls.insert("alpn".into(), json!(alpn));
            }
            ob.insert("tls".into(), JsonValue::Object(tls));
            "HY2"
        }
        "tuic" => {
            ob.insert("type".into(), "tuic".into());
            ob.insert("uuid".into(), y_str(m, "uuid")?.into());
            if let Some(pw) = y_str(m, "password") {
                ob.insert("password".into(), pw.into());
            }
            if let Some(cc) = y_str(m, "congestion-controller") {
                ob.insert("congestion_control".into(), cc.into());
            }
            if let Some(mode) = y_str(m, "udp-relay-mode") {
                ob.insert("udp_relay_mode".into(), mode.into());
            }
            if y_bool(m, "reduce-rtt") == Some(true) {
                ob.insert("zero_rtt_handshake".into(), JsonValue::Bool(true));
            }
            let mut tls = Map::new();
            tls.insert("enabled".into(), JsonValue::Bool(true));
            if let Some(sni) = y_str(m, "sni").or_else(|| y_str(m, "servername")) {
                tls.insert("server_name".into(), sni.into());
            }
            if y_bool(m, "skip-cert-verify") == Some(true) {
                tls.insert("insecure".into(), JsonValue::Bool(true));
            }
            if let Some(alpn) = y_str_list(m, "alpn") {
                tls.insert("alpn".into(), json!(alpn));
            }
            ob.insert("tls".into(), JsonValue::Object(tls));
            "TUIC"
        }
        "anytls" => {
            ob.insert("type".into(), "anytls".into());
            ob.insert("password".into(), y_str(m, "password")?.into());
            ob.insert("idle_session_check_interval".into(), "30s".into());
            ob.insert("idle_session_timeout".into(), "30s".into());
            ob.insert("min_idle_session".into(), JsonValue::Number(0.into()));
            // AnyTLS always requires TLS.
            apply_tls_and_transport(m, &mut ob, opts.enable_tls_fragment, true);
            "AnyTLS"
        }
        "ss" | "shadowsocks" => {
            ob.insert("type".into(), "shadowsocks".into());
            ob.insert("method".into(), y_str(m, "cipher")?.into());
            ob.insert("password".into(), y_str(m, "password")?.into());
            if let Some(plugin) = y_str(m, "plugin") {
                let mapped_plugin = if plugin.eq_ignore_ascii_case("obfs") {
                    "obfs-local".to_string()
                } else {
                    plugin
                };
                ob.insert("plugin".into(), mapped_plugin.into());
                if let Some(po) = y_str(m, "plugin-opts") {
                    ob.insert("plugin_opts".into(), po.into());
                } else if let Some(po_map) = m.get("plugin-opts").and_then(|v| v.as_mapping()) {
                    let mut pairs = Vec::new();
                    for (k, v) in po_map {
                        if let Some(ks) = k.as_str() {
                            if let Some(vs) = v.as_str() {
                                pairs.push(format!("{ks}={vs}"));
                            } else if let Some(vb) = v.as_bool() {
                                if vb {
                                    pairs.push(ks.to_string());
                                }
                            } else if let Some(vu) = v.as_u64() {
                                pairs.push(format!("{ks}={vu}"));
                            }
                        }
                    }
                    if !pairs.is_empty() {
                        ob.insert("plugin_opts".into(), pairs.join(";").into());
                    }
                }
            }
            if opts.enable_mux {
                ob.insert(
                    "multiplex".into(),
                    json!({ "enabled": true, "protocol": "h2mux", "max_connections": 4, "min_streams": 4 }),
                );
            }
            "SS"
        }
        "socks5" | "socks" => {
            ob.insert("type".into(), "socks".into());
            ob.insert("version".into(), "5".into());
            if let Some(u) = y_str(m, "username") {
                ob.insert("username".into(), u.into());
            }
            if let Some(p) = y_str(m, "password") {
                ob.insert("password".into(), p.into());
            }
            "SOCKS5"
        }
        "http" => {
            ob.insert("type".into(), "http".into());
            if let Some(u) = y_str(m, "username") {
                ob.insert("username".into(), u.into());
            }
            if let Some(p) = y_str(m, "password") {
                ob.insert("password".into(), p.into());
            }
            if y_bool(m, "tls") == Some(true) {
                let mut tls = Map::new();
                tls.insert("enabled".into(), JsonValue::Bool(true));
                if let Some(sni) = y_str(m, "sni").or_else(|| y_str(m, "servername")) {
                    tls.insert("server_name".into(), sni.into());
                }
                if y_bool(m, "skip-cert-verify") == Some(true) {
                    tls.insert("insecure".into(), JsonValue::Bool(true));
                }
                ob.insert("tls".into(), JsonValue::Object(tls));
            }
            "HTTP"
        }
        _ => return None,
    };

    // Bound outbound connect stalls to 5s (instead of OS 21-75s TCP SYN timeouts) so
    // half-open or dead routes never block the connection pool over long sessions.
    ob.insert("connect_timeout".into(), "5s".into());
    // Enable UDP fragmentation on all proxy outbounds to prevent QUIC/UDP packet drops on large datagrams.
    ob.insert("udp_fragment".into(), JsonValue::Bool(true));
    // Enable TCP Fast Open on TCP-based outbounds when user enables TCP concurrency / fast dialing.
    if opts.tcp_concurrent && !matches!(proto_label, "HY2" | "TUIC") {
        ob.insert("tcp_fast_open".into(), JsonValue::Bool(true));
    }

    let node = NodeItem {
        region_code: crate::parser::infer_region_code(&name),
        name,
        protocol: proto_label.to_string(),
        delay_ms: None,
        delay_error: None,
    };
    Some((JsonValue::Object(ob), node))
}

fn apply_tls_and_transport(
    m: &serde_yaml_ng::Mapping,
    ob: &mut Map<String, JsonValue>,
    enable_tls_fragment: bool,
    default_tls: bool,
) {
    let reality_map = m
        .get("reality-opts")
        .and_then(|v| v.as_mapping())
        .filter(|rm| y_str(rm, "public-key").is_some());
    let has_reality = reality_map.is_some();
    let tls_enabled = match y_bool(m, "tls") {
        Some(b) => b || has_reality,
        None => default_tls || has_reality,
    };
    if tls_enabled {
        let mut tls = Map::new();
        tls.insert("enabled".into(), JsonValue::Bool(true));
        if enable_tls_fragment {
            tls.insert("fragment".into(), JsonValue::Bool(true));
        }
        if let Some(sni) = y_str(m, "servername").or_else(|| y_str(m, "sni")) {
            tls.insert("server_name".into(), sni.into());
        }
        if y_bool(m, "skip-cert-verify") == Some(true) {
            tls.insert("insecure".into(), JsonValue::Bool(true));
        }
        if let Some(alpn) = y_str_list(m, "alpn") {
            tls.insert("alpn".into(), json!(alpn));
        }
        if let Some(fp) = y_str(m, "client-fingerprint")
            .filter(|fp| !fp.eq_ignore_ascii_case("none"))
        {
            tls.insert(
                "utls".into(),
                json!({
                    "enabled": true,
                    "fingerprint": fp
                }),
            );
        } else if has_reality {
            // sing-box requires uTLS when REALITY is enabled.
            tls.insert(
                "utls".into(),
                json!({
                    "enabled": true,
                    "fingerprint": "chrome"
                }),
            );
        }
        if let Some(reality) = reality_map {
            let mut r = Map::new();
            r.insert("enabled".into(), JsonValue::Bool(true));
            if let Some(pk) = y_str(reality, "public-key") {
                r.insert("public_key".into(), pk.into());
            }
            if let Some(sid) = y_str(reality, "short-id") {
                r.insert("short_id".into(), sid.into());
            }
            tls.insert("reality".into(), JsonValue::Object(r));
        }
        ob.insert("tls".into(), JsonValue::Object(tls));
    }

    if let Some(net) = y_str(m, "network") {
        match net.to_ascii_lowercase().as_str() {
            "ws" => {
                let ws_opts = m.get("ws-opts").and_then(|v| v.as_mapping());
                let is_httpupgrade = ws_opts
                    .and_then(|w| y_bool(w, "v2ray-http-upgrade"))
                    .unwrap_or(false);
                let mut tr = Map::new();
                tr.insert(
                    "type".into(),
                    if is_httpupgrade { "httpupgrade" } else { "ws" }.into(),
                );
                if let Some(ws_opts) = ws_opts {
                    if let Some(path) = y_str(ws_opts, "path") {
                        tr.insert("path".into(), path.into());
                    }
                    if let Some(headers) = ws_opts.get("headers").and_then(|v| v.as_mapping()) {
                        let mut hdrs = Map::new();
                        let mut host_val: Option<String> = None;
                        for (k, v) in headers {
                            if let (Some(ks), Some(vs)) = (k.as_str(), v.as_str()) {
                                if ks.eq_ignore_ascii_case("host") {
                                    host_val = Some(vs.trim().to_string());
                                }
                                hdrs.insert(ks.to_string(), JsonValue::String(vs.trim().to_string()));
                            }
                        }
                        if is_httpupgrade {
                            if let Some(h) = host_val {
                                tr.insert("host".into(), JsonValue::String(h));
                            }
                        }
                        if !hdrs.is_empty() {
                            tr.insert("headers".into(), JsonValue::Object(hdrs));
                        }
                    }
                    if !is_httpupgrade {
                        if let Some(ed) = y_u64(ws_opts, "max-early-data") {
                            tr.insert("max_early_data".into(), ed.into());
                        }
                        if let Some(edh) = y_str(ws_opts, "early-data-header-name") {
                            tr.insert("early_data_header_name".into(), edh.into());
                        }
                    }
                }
                ob.insert("transport".into(), JsonValue::Object(tr));
            }
            "httpupgrade" => {
                let mut tr = Map::new();
                tr.insert("type".into(), "httpupgrade".into());
                if let Some(opts_m) = m
                    .get("ws-opts")
                    .or_else(|| m.get("httpupgrade-opts"))
                    .and_then(|v| v.as_mapping())
                {
                    if let Some(path) = y_str(opts_m, "path") {
                        tr.insert("path".into(), path.into());
                    }
                    let mut host_val = y_str(opts_m, "host");
                    if let Some(headers) = opts_m.get("headers").and_then(|v| v.as_mapping()) {
                        let mut hdrs = Map::new();
                        for (k, v) in headers {
                            if let (Some(ks), Some(vs)) = (k.as_str(), v.as_str()) {
                                if ks.eq_ignore_ascii_case("host") && host_val.is_none() {
                                    host_val = Some(vs.trim().to_string());
                                }
                                hdrs.insert(ks.to_string(), JsonValue::String(vs.trim().to_string()));
                            }
                        }
                        if !hdrs.is_empty() {
                            tr.insert("headers".into(), JsonValue::Object(hdrs));
                        }
                    }
                    if let Some(host) = host_val {
                        tr.insert("host".into(), host.into());
                    }
                }
                ob.insert("transport".into(), JsonValue::Object(tr));
            }
            "h2" | "http" => {
                let mut tr = Map::new();
                tr.insert("type".into(), "http".into());
                if let Some(h2_opts) = m
                    .get("h2-opts")
                    .or_else(|| m.get("http-opts"))
                    .and_then(|v| v.as_mapping())
                {
                    if let Some(hosts) = y_str_list(h2_opts, "host") {
                        tr.insert("host".into(), json!(hosts));
                    }
                    if let Some(path) = y_str(h2_opts, "path") {
                        tr.insert("path".into(), path.into());
                    } else if let Some(paths) = y_str_list(h2_opts, "path") {
                        if let Some(first) = paths.first() {
                            tr.insert("path".into(), first.clone().into());
                        }
                    }
                    if let Some(method) = y_str(h2_opts, "method") {
                        tr.insert("method".into(), method.into());
                    }
                    if let Some(headers) = h2_opts.get("headers").and_then(|v| v.as_mapping()) {
                        let mut hdrs = Map::new();
                        for (k, v) in headers {
                            if let Some(ks) = k.as_str() {
                                if let Some(vs) = v.as_str() {
                                    hdrs.insert(ks.to_string(), JsonValue::String(vs.trim().to_string()));
                                } else if let Some(arr) = v.as_sequence() {
                                    let first = arr.iter().filter_map(|x| x.as_str()).next();
                                    if let Some(vs) = first {
                                        hdrs.insert(ks.to_string(), JsonValue::String(vs.trim().to_string()));
                                    }
                                }
                            }
                        }
                        if !hdrs.is_empty() {
                            tr.insert("headers".into(), JsonValue::Object(hdrs));
                        }
                    }
                }
                ob.insert("transport".into(), JsonValue::Object(tr));
            }
            "grpc" => {
                let mut tr = Map::new();
                tr.insert("type".into(), "grpc".into());
                if let Some(grpc_opts) = m.get("grpc-opts").and_then(|v| v.as_mapping()) {
                    if let Some(svc) = y_str(grpc_opts, "grpc-service-name") {
                        tr.insert("service_name".into(), svc.into());
                    }
                }
                ob.insert("transport".into(), JsonValue::Object(tr));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ProxyMode, TunStackMode};

    #[test]
    fn builds_valid_singbox_json_with_gvisor_fakeip_and_clash_api() {
        let yaml = r#"
proxies:
  - name: JP-VLESS
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: example.com
    reality-opts:
      public-key: pubkey123
      short-id: abcd
  - name: US-HY2
    type: hysteria2
    server: 5.6.7.8
    port: 443
    password: secret
    sni: hy.example.com
"#;
        let opts = RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19090".into(),
            controller_secret: "tok".into(),
            mode: ProxyMode::Rule,
            tun_enable: true,
            tun_stack: TunStackMode::GVisor,
            dns_strategy: DnsStrategy::FakeIp,
            host_has_ipv6: true,
            direct_rules: vec!["example.cn".into(), "PROCESS-NAME,chrome.exe".into()],
            anti_webrtc: true,
            ..Default::default()
        };
        let res = build_singbox_runtime_config(yaml, &opts).unwrap();
        assert_eq!(res.nodes.len(), 2);
        let parsed: JsonValue = serde_json::from_str(&res.json).unwrap();
        assert_eq!(parsed["inbounds"][0]["stack"].as_str(), Some("gvisor"));
        assert_eq!(parsed["inbounds"][0]["mtu"].as_u64(), Some(1500));
        assert_eq!(parsed["inbounds"][0]["udp_timeout"].as_str(), Some("45s"));
        assert_eq!(parsed["inbounds"][0]["address"][0].as_str(), Some("172.19.0.1/30"));
        assert_eq!(parsed["inbounds"][0]["address"][1].as_str(), Some("fdfe:dcba:9876::1/126"));
        assert_eq!(parsed["inbounds"][0]["strict_route"].as_bool(), Some(true));
        assert!(parsed["inbounds"][0].get("sniff").is_none());
        assert_eq!(parsed["dns"]["servers"][2]["tag"].as_str(), Some("dns-node"));
        assert_eq!(parsed["dns"]["servers"][3]["type"].as_str(), Some("fakeip"));
        assert_eq!(parsed["route"]["default_domain_resolver"].as_str(), Some("dns-node"));
        assert_eq!(parsed["dns"]["final"].as_str(), Some("dns-proxy"));
        assert_eq!(
            parsed["experimental"]["clash_api"]["external_controller"].as_str(),
            Some("127.0.0.1:19090")
        );
        assert_eq!(parsed["experimental"]["cache_file"]["enabled"].as_bool(), Some(true));
        assert_eq!(parsed["experimental"]["cache_file"]["store_fakeip"].as_bool(), Some(false));
        assert_eq!(parsed["outbounds"][0]["type"].as_str(), Some("selector"));
        assert_eq!(parsed["outbounds"][1]["connect_timeout"].as_str(), Some("5s"));
        assert_eq!(parsed["outbounds"][2]["type"].as_str(), Some("vless"));
        assert_eq!(parsed["outbounds"][2]["connect_timeout"].as_str(), Some("5s"));
        assert_eq!(parsed["outbounds"][2]["tls"]["reality"]["enabled"].as_bool(), Some(true));
        assert_eq!(parsed["outbounds"][2]["tls"]["utls"]["enabled"].as_bool(), Some(true));
        assert_eq!(parsed["outbounds"][3]["type"].as_str(), Some("hysteria2"));
        let route_rules = parsed["route"]["rules"].as_array().unwrap();
        assert!(route_rules.iter().any(|r| r.get("process_name").is_some()));
        assert!(route_rules.iter().any(|r| r.get("clash_mode").and_then(|v| v.as_str()) == Some("direct")));
    }

    #[test]
    fn singbox_supports_local_mixed_port_and_all_protocols() {
        let yaml = r#"
proxies:
  - { name: n1, type: vmess, server: 1.1.1.1, port: "443", uuid: 11111111-1111-1111-1111-111111111111, tls: true, network: ws, ws-opts: { path: /ws } }
  - { name: n2, type: trojan, server: 2.2.2.2, port: 443, password: pw }
  - { name: n3, type: tuic, server: 3.3.3.3, port: 443, uuid: 11111111-1111-1111-1111-111111111111, password: pw }
  - { name: n4, type: anytls, server: 4.4.4.4, port: 443, password: pw }
  - { name: n5, type: ss, server: 5.5.5.5, port: 8388, cipher: aes-128-gcm, password: pw }
"#;
        let opts = RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19091".into(),
            controller_secret: "sec".into(),
            mode: ProxyMode::Rule,
            tun_enable: true,
            enable_local_proxy: true,
            enable_mux: true,
            enable_tls_fragment: true,
            use_global_rules: true,
            ..Default::default()
        };
        let res = build_singbox_runtime_config(yaml, &opts).unwrap();
        assert_eq!(res.nodes.len(), 5);
        let parsed: JsonValue = serde_json::from_str(&res.json).unwrap();
        assert_eq!(parsed["inbounds"][1]["type"].as_str(), Some("mixed"));
        assert_eq!(parsed["inbounds"][1]["listen_port"].as_u64(), Some(7897));
        assert_eq!(parsed["outbounds"][2]["multiplex"]["enabled"].as_bool(), Some(true));
        assert_eq!(parsed["outbounds"][2]["tls"]["fragment"].as_bool(), Some(true));
        // Trojan and AnyTLS must default to tls.enabled = true
        assert_eq!(parsed["outbounds"][3]["tls"]["enabled"].as_bool(), Some(true));
        assert_eq!(parsed["outbounds"][5]["tls"]["enabled"].as_bool(), Some(true));
        assert_eq!(parsed["route"]["rule_set"].as_array().map(|a| a.len()), Some(3));
        assert_eq!(parsed["dns"]["rules"][0]["query_type"][0].as_str(), Some("AAAA"));
        assert_eq!(parsed["dns"]["rules"][0]["action"].as_str(), Some("predefined"));
    }

    #[test]
    fn override_dns_and_anti_dns_leak_control_dns_servers_and_private_ip_order() {
        let yaml = r#"
proxies:
  - { name: n1, type: trojan, server: 2.2.2.2, port: 443, password: pw }
"#;
        // 1. override_dns=false ignores custom direct_dns/proxy_dns and uses detected local UDP IP (no Windows dhcp stalls)
        let opts_off = RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19092".into(),
            controller_secret: "sec".into(),
            tun_enable: true,
            override_dns: false,
            direct_dns: vec!["223.5.5.5".into()],
            proxy_dns: vec!["https://dns.google/dns-query".into()],
            local_dns_servers: vec!["192.168.1.1".into()],
            proxy_rules: vec!["10.8.0.0/16".into()],
            ..Default::default()
        };
        let res_off = build_singbox_runtime_config(yaml, &opts_off).unwrap();
        let parsed_off: JsonValue = serde_json::from_str(&res_off.json).unwrap();
        assert_eq!(parsed_off["dns"]["servers"][0]["type"].as_str(), Some("udp"));
        assert_eq!(parsed_off["dns"]["servers"][0]["server"].as_str(), Some("192.168.1.1"));
        assert_eq!(parsed_off["dns"]["servers"][1]["type"].as_str(), Some("udp"));
        assert_eq!(parsed_off["dns"]["servers"][1]["server"].as_str(), Some("192.168.1.1"));
        // User proxy_rules must precede ip_is_private so private-IP proxy overrides work.
        let rules_off = parsed_off["route"]["rules"].as_array().unwrap();
        let user_pos = rules_off
            .iter()
            .position(|r| r.get("ip_cidr").and_then(|v| v.as_array()).is_some_and(|a| a.iter().any(|x| x == "10.8.0.0/16")))
            .expect("user proxy rule present");
        let priv_pos = rules_off
            .iter()
            .position(|r| r.get("ip_is_private").and_then(|v| v.as_bool()) == Some(true))
            .expect("ip_is_private rule present");
        assert!(user_pos < priv_pos);

        // 2a. anti_dns_leak=true under Fake-IP keeps fast local UDP (Fake-IP + HTTPS/SVCB NOERROR prevents leaks at 0ms)
        let opts_leak_fakeip = RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19092".into(),
            controller_secret: "sec".into(),
            tun_enable: true,
            dns_strategy: DnsStrategy::FakeIp,
            anti_dns_leak: true,
            anti_webrtc: true,
            local_dns_servers: vec!["192.168.1.1".into()],
            ..Default::default()
        };
        let res_leak_fakeip = build_singbox_runtime_config(yaml, &opts_leak_fakeip).unwrap();
        let parsed_leak_fakeip: JsonValue = serde_json::from_str(&res_leak_fakeip.json).unwrap();
        assert_eq!(parsed_leak_fakeip["dns"]["servers"][0]["type"].as_str(), Some("udp"));
        assert_eq!(parsed_leak_fakeip["dns"]["servers"][0]["server"].as_str(), Some("192.168.1.1"));
        let dns_rules_fakeip = parsed_leak_fakeip["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules_fakeip.iter().any(|r| {
            r.get("action").and_then(|v| v.as_str()) == Some("predefined")
                && r.get("query_type")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| a.iter().any(|q| q == "HTTPS") && a.iter().any(|q| q == "SVCB"))
        }));

        // 2b. anti_dns_leak=true under RedirHost with no custom proxy_dns routes dns-proxy via proxy tunnel
        let opts_leak_redir = RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19092".into(),
            controller_secret: "sec".into(),
            tun_enable: true,
            dns_strategy: DnsStrategy::RedirHost,
            anti_dns_leak: true,
            anti_webrtc: true,
            ..Default::default()
        };
        let res_leak_redir = build_singbox_runtime_config(yaml, &opts_leak_redir).unwrap();
        let parsed_leak_redir: JsonValue = serde_json::from_str(&res_leak_redir.json).unwrap();
        assert_eq!(parsed_leak_redir["dns"]["servers"][0]["type"].as_str(), Some("tcp"));
        assert_eq!(parsed_leak_redir["dns"]["servers"][0]["detour"].as_str(), Some("PROXY"));

        // 3. override_dns=true with domain-based QUIC + DoH + dedicated bootstrap_dns
        let opts_on = RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19092".into(),
            controller_secret: "sec".into(),
            tun_enable: true,
            dns_strategy: DnsStrategy::FakeIp,
            override_dns: true,
            direct_dns: vec!["quic://dns.alidns.com".into()],
            proxy_dns: vec!["https://dns.google/dns-query".into()],
            bootstrap_dns: vec!["https://223.5.5.5/dns-query".into()],
            subscription_domains: vec!["sub.example.com".into()],
            local_dns_servers: vec!["8.8.8.8".into(), "192.168.1.1".into()],
            ..Default::default()
        };
        let res_on = build_singbox_runtime_config(yaml, &opts_on).unwrap();
        let parsed_on: JsonValue = serde_json::from_str(&res_on.json).unwrap();
        assert_eq!(parsed_on["dns"]["servers"][0]["type"].as_str(), Some("https"));
        assert_eq!(parsed_on["dns"]["servers"][0]["server"].as_str(), Some("dns.google"));
        assert_eq!(parsed_on["dns"]["servers"][0]["detour"].as_str(), Some("PROXY"));
        assert_eq!(
            parsed_on["dns"]["servers"][0]["domain_resolver"].as_str(),
            Some("dns-proxy-bootstrap")
        );
        assert_eq!(parsed_on["dns"]["servers"][1]["type"].as_str(), Some("quic"));
        assert_eq!(parsed_on["dns"]["servers"][1]["server"].as_str(), Some("dns.alidns.com"));
        assert_eq!(
            parsed_on["dns"]["servers"][1]["domain_resolver"].as_str(),
            Some("dns-local")
        );
        // Dedicated node/subscription DNS isolated from dns-direct
        assert_eq!(parsed_on["dns"]["servers"][2]["tag"].as_str(), Some("dns-node"));
        assert_eq!(parsed_on["dns"]["servers"][2]["type"].as_str(), Some("https"));
        assert_eq!(parsed_on["dns"]["servers"][2]["server"].as_str(), Some("223.5.5.5"));
        assert_eq!(parsed_on["route"]["default_domain_resolver"].as_str(), Some("dns-node"));
        let dns_rules_on = parsed_on["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules_on.iter().any(|r| {
            r.get("server").and_then(|v| v.as_str()) == Some("dns-node")
                && r.get("domain")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| a.iter().any(|d| d == "sub.example.com"))
        }));
        let servers_on = parsed_on["dns"]["servers"].as_array().unwrap();
        assert!(servers_on.iter().any(|s| {
            s["tag"].as_str() == Some("dns-local")
                && s["type"].as_str() == Some("udp")
                && s["server"].as_str() == Some("192.168.1.1")
        }));
        assert!(servers_on.iter().any(|s| {
            s["tag"].as_str() == Some("dns-proxy-bootstrap")
                && s["type"].as_str() == Some("tcp")
                && s["server"].as_str() == Some("1.1.1.1")
                && s["detour"].as_str() == Some("PROXY")
        }));
        // Custom proxy DNS with override_dns=true must NOT be swallowed by Fake-IP!
        assert!(!servers_on.iter().any(|s| s["type"].as_str() == Some("fakeip")));
        let rules_on = parsed_on["route"]["rules"].as_array().unwrap();
        assert!(rules_on.iter().any(|r| {
            r.get("action").and_then(|v| v.as_str()) == Some("reject")
                && r.get("domain")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| a.iter().any(|d| d == "dns.google") && a.iter().any(|d| d == "dns.alidns.com"))
        }));

        // 4. User direct_rules domains and intranet suffixes ALWAYS resolve via physical-NIC
        //    `dns-local` (even when custom public `direct_dns` is set and before direct/global modes).
        let opts_intranet = RuntimeConfigOptions {
            controller_addr: "127.0.0.1:19092".into(),
            controller_secret: "sec".into(),
            tun_enable: true,
            dns_strategy: DnsStrategy::FakeIp,
            override_dns: true,
            direct_dns: vec!["223.5.5.5".into()],
            direct_rules: vec!["mingseal.com".into(), "atrust.mingseal.com".into()],
            local_dns_servers: vec!["192.168.1.205".into()],
            ..Default::default()
        };
        let res_intranet = build_singbox_runtime_config(yaml, &opts_intranet).unwrap();
        let parsed_intranet: JsonValue = serde_json::from_str(&res_intranet.json).unwrap();
        let servers_intranet = parsed_intranet["dns"]["servers"].as_array().unwrap();
        assert!(servers_intranet.iter().any(|s| {
            s["tag"].as_str() == Some("dns-local")
                && s["type"].as_str() == Some("udp")
                && s["server"].as_str() == Some("192.168.1.205")
        }));
        let dns_rules_intranet = parsed_intranet["dns"]["rules"].as_array().unwrap();
        let direct_rule_pos = dns_rules_intranet
            .iter()
            .position(|r| {
                r.get("server").and_then(|v| v.as_str()) == Some("dns-local")
                    && r.get("domain_suffix")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.iter().any(|d| d == "mingseal.com") && a.iter().any(|d| d == "atrust.mingseal.com"))
            })
            .expect("direct_rules domains must resolve via dns-local");
        let intranet_tld_pos = dns_rules_intranet
            .iter()
            .position(|r| {
                r.get("server").and_then(|v| v.as_str()) == Some("dns-local")
                    && r.get("domain_suffix")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.iter().any(|d| d == "local") && a.iter().any(|d| d == "internal"))
            })
            .expect("intranet suffixes must resolve via dns-local");
        let clash_direct_pos = dns_rules_intranet
            .iter()
            .position(|r| r.get("clash_mode").and_then(|v| v.as_str()) == Some("direct"))
            .expect("clash_mode direct rule present");
        let clash_global_pos = dns_rules_intranet
            .iter()
            .position(|r| r.get("clash_mode").and_then(|v| v.as_str()) == Some("global"))
            .expect("clash_mode global rule present");
        assert!(direct_rule_pos < clash_direct_pos);
        assert!(direct_rule_pos < clash_global_pos);
        assert!(intranet_tld_pos < clash_direct_pos);
        assert!(intranet_tld_pos < clash_global_pos);
    }

    #[test]
    fn effective_dns_labels_reflect_active_runtime_dns() {
        let mut s = crate::config::AppSettings::default();
        let dhcp = vec!["192.168.1.1".to_string()];

        // Default Fake-IP with detected local DHCP DNS
        assert_eq!(
            effective_dns_labels(&s, &dhcp),
            (
                "当前: 本地 UDP (192.168.1.1)".to_string(),
                "当前: Fake-IP + 192.168.1.1".to_string()
            )
        );
        // Without detected DHCP IP
        assert_eq!(
            effective_dns_labels(&s, &[]),
            (
                "当前: 默认 223.5.5.5".to_string(),
                "当前: Fake-IP + 223.5.5.5".to_string()
            )
        );
        // Fake-IP + anti-DNS-leak keeps local UDP (Fake-IP + HTTPS/SVCB NOERROR prevents leaks at 0ms)
        s.anti_dns_leak = true;
        assert_eq!(
            effective_dns_labels(&s, &dhcp),
            (
                "当前: 本地 UDP (192.168.1.1)".to_string(),
                "当前: Fake-IP + 192.168.1.1".to_string()
            )
        );
        // Fake-IP + override_dns + custom proxy DNS activates custom proxy DNS directly
        s.override_dns = true;
        s.direct_dns = vec!["quic://dns.alidns.com".to_string()];
        s.proxy_dns = vec!["https://dns.google/dns-query".to_string()];
        assert_eq!(
            effective_dns_labels(&s, &dhcp),
            (
                "当前: quic://dns.alidns.com".to_string(),
                "当前: https://dns.google/dns-query".to_string()
            )
        );
        // RedirHost without override_dns or anti-DNS-leak
        s.override_dns = false;
        s.anti_dns_leak = false;
        s.dns_strategy = DnsStrategy::RedirHost;
        assert_eq!(
            effective_dns_labels(&s, &dhcp),
            (
                "当前: 本地 UDP (192.168.1.1)".to_string(),
                "当前: 本地 UDP (192.168.1.1)".to_string()
            )
        );
        // RedirHost + anti-DNS-leak with no custom proxy DNS routes via proxy tcp://1.1.1.1
        s.anti_dns_leak = true;
        assert_eq!(
            effective_dns_labels(&s, &dhcp),
            (
                "当前: 本地 UDP (192.168.1.1)".to_string(),
                "当前: tcp://1.1.1.1 (防泄露)".to_string()
            )
        );
        // Custom DNS active when override_dns=true under RedirHost
        s.override_dns = true;
        s.direct_dns = vec!["223.5.5.5".to_string()];
        s.proxy_dns = vec!["tls://8.8.8.8".to_string()];
        assert_eq!(
            effective_dns_labels(&s, &dhcp),
            (
                "当前: 223.5.5.5".to_string(),
                "当前: tls://8.8.8.8".to_string()
            )
        );
    }

    #[test]
    fn real_singbox_binary_validates_generated_runtime_configs() {
        let sb = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("core/sing-box.exe");
        if !sb.is_file() {
            return;
        }
        let yaml = r#"
proxies:
  - { name: JP-VLESS, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, servername: example.com }
  - { name: US-HY2, type: hysteria2, server: 5.6.7.8, port: 443, password: secret, sni: hy.example.com }
"#;
        let tmp_dir = std::env::temp_dir().join(format!("t-singbox-check-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        for (idx, (dns_strategy, use_global, ipv6, tun_stack, override_dns, direct_dns, proxy_dns)) in [
            (
                DnsStrategy::RedirHost,
                true,
                false,
                crate::config::TunStackMode::GVisor,
                false,
                vec![],
                vec![],
            ),
            (
                DnsStrategy::FakeIp,
                true,
                true,
                crate::config::TunStackMode::System,
                true,
                vec!["quic://dns.alidns.com".to_string()],
                vec!["https://dns.google/dns-query".to_string()],
            ),
            (
                DnsStrategy::RedirHost,
                false,
                false,
                crate::config::TunStackMode::Mixed,
                true,
                vec!["h3://dns.alidns.com/dns-query".to_string()],
                vec!["quic://dns.adguard-dns.com".to_string()],
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let opts = RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "tok".into(),
                mode: ProxyMode::Rule,
                tun_enable: true,
                tun_stack,
                tcp_concurrent: true,
                ipv6,
                dns_strategy,
                override_dns,
                direct_dns,
                proxy_dns,
                bootstrap_dns: if override_dns {
                    vec!["https://223.5.5.5/dns-query".to_string()]
                } else {
                    vec![]
                },
                subscription_domains: vec!["sub.example.com".to_string()],
                direct_rules: vec!["corp.example.com".to_string()],
                local_dns_servers: vec!["192.168.1.1".into()],
                host_has_ipv6: idx != 0,
                use_global_rules: use_global,
                global_rules_yaml: use_global
                    .then(|| crate::global_rules::DEFAULT_GLOBAL_RULES_YAML.to_string()),
                anti_webrtc: true,
                anti_dns_leak: true,
                anti_ip_leak: true,
                enable_local_proxy: true,
                enable_mux: true,
                ..Default::default()
            };
            let res = build_singbox_runtime_config(yaml, &opts).unwrap();
            let cfg_path = tmp_dir.join(format!("cfg_{idx}_{dns_strategy:?}_{use_global}_{ipv6}.json"));
            std::fs::write(&cfg_path, res.json.as_bytes()).unwrap();
            let out = std::process::Command::new(&sb)
                .arg("check")
                .arg("-c")
                .arg(&cfg_path)
                .arg("-D")
                .arg(&tmp_dir)
                .output()
                .expect("run sing-box check");
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                out.status.success(),
                "sing-box check failed:\n{combined}\nJSON:\n{}",
                res.json
            );
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
