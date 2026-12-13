use serde_json::{json, Map, Value as JsonValue};
use serde_yaml_ng::Value as YamlValue;

use crate::config::{DnsStrategy, NodeItem, ProxyMode};
use crate::parser::{subscription_mapping, RuntimeConfigOptions};

#[derive(Debug, Clone)]
pub struct SingBoxConfigResult {
    pub json: String,
    pub primary_group: String,
    pub nodes: Vec<NodeItem>,
}

/// Converts any supported subscription (Clash YAML, sing-box JSON, or proxy URI list) into a
/// hardened sing-box JSON configuration with `experimental.clash_api` enabled so the existing
/// controller client can manage nodes, delay tests, traffic streams, and active connections.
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

    if let Some(proxies) = map.get("proxies").and_then(YamlValue::as_sequence) {
        for (idx, item) in proxies.iter().enumerate() {
            let Some(pm) = item.as_mapping() else {
                continue;
            };
            if let Some((ob, node)) = mihomo_proxy_to_singbox(pm, idx + 1, opts) {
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
            "tag": "direct"
        }),
    ];
    full_outbounds.extend(outbounds);

    let tun_mtu = match opts.tun_stack {
        crate::config::TunStackMode::GVisor => 9000,
        _ => 1500,
    };
    let mut inbounds = if opts.tun_enable {
        vec![json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "T",
            "address": if opts.ipv6 {
                json!(["198.18.0.1/30", "fdfe:dcba:9876::1/126"])
            } else {
                json!(["198.18.0.1/30"])
            },
            "mtu": tun_mtu,
            "auto_route": true,
            "strict_route": opts.anti_ip_leak,
            "stack": opts.tun_stack.as_str(),
            "sniff": true,
            "sniff_override_destination": false,
            "route_exclude_address": [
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

    let direct_dns_server = build_singbox_dns_server(
        "dns-direct",
        opts.direct_dns.first().map(String::as_str),
        None,
        None,
        true,
    );
    let proxy_dns_server = build_singbox_dns_server(
        "dns-proxy",
        opts.proxy_dns.first().map(String::as_str),
        Some(&primary_group),
        Some("dns-direct"),
        false,
    );

    let mut dns_servers = vec![proxy_dns_server, direct_dns_server];
    if opts.dns_strategy == DnsStrategy::FakeIp {
        dns_servers.push(json!({
            "tag": "dns-fakeip",
            "type": "fakeip",
            "inet4_range": "198.18.0.0/15"
        }));
    }

    let mut dns_rules: Vec<JsonValue> = Vec::new();
    if !opts.ipv6 {
        dns_rules.push(json!({
            "query_type": ["AAAA"],
            "action": "predefined",
            "rcode": "NOERROR"
        }));
    }
    let use_srs = opts.use_global_rules && opts.tun_enable && opts.mode == ProxyMode::Rule;
    if use_srs {
        dns_rules.push(json!({
            "rule_set": ["geosite-cn"],
            "server": "dns-direct"
        }));
    }
    if opts.dns_strategy == DnsStrategy::FakeIp {
        dns_rules.push(json!({
            "query_type": ["A", "AAAA"],
            "server": "dns-fakeip"
        }));
    }

    let mut route_rules: Vec<JsonValue> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];

    if opts.anti_webrtc {
        route_rules.push(json!({
            "network": "udp",
            "port": [3478, 5349, 19302, 19303, 19304, 19305],
            "action": "reject"
        }));
    }
    if opts.anti_dns_leak {
        route_rules.push(json!({
            "port": [853],
            "action": "reject"
        }));
    }
    if opts.anti_ip_leak && !opts.ipv6 {
        route_rules.push(json!({
            "ip_cidr": ["2000::/3"],
            "action": "reject"
        }));
    }

    append_user_route_rules(&mut route_rules, &opts.direct_rules, "direct");
    append_user_route_rules(&mut route_rules, &opts.proxy_rules, &primary_group);

    let mut rule_sets: Vec<JsonValue> = Vec::new();
    if use_srs {
        rule_sets.push(json!({
            "tag": "geosite-ads",
            "type": "remote",
            "format": "binary",
            "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
            "download_detour": primary_group,
            "update_interval": "7d"
        }));
        rule_sets.push(json!({
            "tag": "geosite-cn",
            "type": "remote",
            "format": "binary",
            "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
            "download_detour": primary_group,
            "update_interval": "7d"
        }));
        rule_sets.push(json!({
            "tag": "geoip-cn",
            "type": "remote",
            "format": "binary",
            "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
            "download_detour": primary_group,
            "update_interval": "7d"
        }));
        route_rules.push(json!({
            "ip_is_private": true,
            "outbound": "direct"
        }));
        route_rules.push(json!({
            "rule_set": ["geosite-ads"],
            "action": "reject"
        }));
        route_rules.push(json!({
            "rule_set": ["geosite-cn", "geoip-cn"],
            "outbound": "direct"
        }));
    }

    let default_final = match opts.mode {
        ProxyMode::Direct => "direct",
        ProxyMode::Global | ProxyMode::Rule => &primary_group,
    };

    let mut dns_obj = Map::new();
    dns_obj.insert("servers".into(), JsonValue::Array(dns_servers));
    dns_obj.insert("rules".into(), JsonValue::Array(dns_rules));
    dns_obj.insert(
        "final".into(),
        JsonValue::String(if opts.dns_strategy == DnsStrategy::FakeIp {
            "dns-fakeip".into()
        } else {
            "dns-proxy".into()
        }),
    );
    dns_obj.insert(
        "strategy".into(),
        JsonValue::String(if opts.ipv6 { "prefer_ipv4" } else { "ipv4_only" }.into()),
    );

    let mut route_obj = Map::new();
    route_obj.insert("auto_detect_interface".into(), JsonValue::Bool(true));
    route_obj.insert(
        "default_domain_resolver".into(),
        JsonValue::String("dns-direct".into()),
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
            "clash_api": {
                "external_controller": opts.controller_addr,
                "secret": opts.controller_secret,
                "default_mode": opts.mode.as_mihomo_str()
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

fn build_singbox_dns_server(
    tag: &str,
    raw: Option<&str>,
    detour: Option<&str>,
    domain_resolver: Option<&str>,
    default_local: bool,
) -> JsonValue {
    let trimmed = raw
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("system"));
    let mut obj = Map::new();
    obj.insert("tag".into(), JsonValue::String(tag.into()));

    match trimmed {
        None if default_local => {
            obj.insert("type".into(), JsonValue::String("local".into()));
        }
        None => {
            obj.insert("type".into(), JsonValue::String("https".into()));
            obj.insert("server".into(), JsonValue::String("dns.google".into()));
        }
        Some(s) if s.starts_with("https://") => {
            obj.insert("type".into(), JsonValue::String("https".into()));
            if let Ok(u) = url::Url::parse(s) {
                if let Some(host) = u.host_str() {
                    obj.insert("server".into(), JsonValue::String(host.to_string()));
                }
                let path = u.path();
                if !path.is_empty() && path != "/dns-query" {
                    obj.insert("path".into(), JsonValue::String(path.to_string()));
                }
            } else {
                obj.insert("server".into(), JsonValue::String("dns.google".into()));
            }
        }
        Some(s) if s.starts_with("tls://") => {
            obj.insert("type".into(), JsonValue::String("tls".into()));
            let host = s.trim_start_matches("tls://").split('/').next().unwrap_or("8.8.8.8");
            obj.insert("server".into(), JsonValue::String(host.to_string()));
        }
        Some(s) if s.starts_with("quic://") => {
            obj.insert("type".into(), JsonValue::String("quic".into()));
            let host = s.trim_start_matches("quic://").split('/').next().unwrap_or("dns.alidns.com");
            obj.insert("server".into(), JsonValue::String(host.to_string()));
        }
        Some(s) => {
            obj.insert("type".into(), JsonValue::String("udp".into()));
            let host = s.split('#').next().unwrap_or(s).trim();
            obj.insert("server".into(), JsonValue::String(host.to_string()));
        }
    }

    if let Some(d) = detour {
        obj.insert("detour".into(), JsonValue::String(d.into()));
    }
    if let Some(dr) = domain_resolver {
        if obj.get("server").and_then(|v| v.as_str()).is_some_and(|s| s.parse::<std::net::IpAddr>().is_err()) {
            obj.insert("domain_resolver".into(), JsonValue::String(dr.into()));
        }
    }
    JsonValue::Object(obj)
}

fn append_user_route_rules(out: &mut Vec<JsonValue>, entries: &[String], target: &str) {
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(proc_name) = trimmed.strip_prefix("PROCESS-NAME:") {
            let name = proc_name.trim();
            if !name.is_empty() {
                out.push(json!({
                    "process_name": [name],
                    "outbound": target
                }));
            }
            continue;
        }
        if trimmed.contains('/') || trimmed.parse::<std::net::IpAddr>().is_ok() {
            let cidr = if trimmed.contains('/') {
                trimmed.to_string()
            } else if trimmed.contains(':') {
                format!("{trimmed}/128")
            } else {
                format!("{trimmed}/32")
            };
            out.push(json!({
                "ip_cidr": [cidr],
                "outbound": target
            }));
        } else {
            let domain = trimmed.trim_start_matches("+.").trim_start_matches('.');
            if !domain.is_empty() {
                out.push(json!({
                    "domain_suffix": [domain],
                    "outbound": target
                }));
            }
        }
    }
}

fn y_str(m: &serde_yaml_ng::Mapping, key: &str) -> Option<String> {
    m.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn y_u64(m: &serde_yaml_ng::Mapping, key: &str) -> Option<u64> {
    m.get(key).and_then(|v| v.as_u64())
}

fn y_bool(m: &serde_yaml_ng::Mapping, key: &str) -> Option<bool> {
    m.get(key).and_then(|v| v.as_bool())
}

fn mihomo_proxy_to_singbox(
    m: &serde_yaml_ng::Mapping,
    idx: usize,
    opts: &RuntimeConfigOptions,
) -> Option<(JsonValue, NodeItem)> {
    let kind = y_str(m, "type")?.to_ascii_lowercase();
    let server = y_str(m, "server")?;
    let port = y_u64(m, "port")? as u16;
    let name = y_str(m, "name").unwrap_or_else(|| format!("Node-{idx}"));

    let mut ob = Map::new();
    ob.insert("tag".into(), JsonValue::String(name.clone()));
    ob.insert("server".into(), JsonValue::String(server.clone()));
    ob.insert("server_port".into(), JsonValue::Number(port.into()));

    let proto_label = match kind.as_str() {
        "vless" => {
            ob.insert("type".into(), "vless".into());
            ob.insert("uuid".into(), y_str(m, "uuid")?.into());
            let flow = y_str(m, "flow");
            let has_vision = flow.as_deref().is_some_and(|f| f.contains("vision"));
            if let Some(f) = flow {
                ob.insert("flow".into(), f.into());
            }
            apply_tls_and_transport(m, &mut ob, opts.enable_tls_fragment);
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
            apply_tls_and_transport(m, &mut ob, opts.enable_tls_fragment);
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
            apply_tls_and_transport(m, &mut ob, opts.enable_tls_fragment);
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
            let mut tls = Map::new();
            tls.insert("enabled".into(), JsonValue::Bool(true));
            if let Some(sni) = y_str(m, "sni").or_else(|| y_str(m, "servername")) {
                tls.insert("server_name".into(), sni.into());
            }
            if y_bool(m, "skip-cert-verify") == Some(true) {
                tls.insert("insecure".into(), JsonValue::Bool(true));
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
            let mut tls = Map::new();
            tls.insert("enabled".into(), JsonValue::Bool(true));
            if let Some(sni) = y_str(m, "sni").or_else(|| y_str(m, "servername")) {
                tls.insert("server_name".into(), sni.into());
            }
            if y_bool(m, "skip-cert-verify") == Some(true) {
                tls.insert("insecure".into(), JsonValue::Bool(true));
            }
            ob.insert("tls".into(), JsonValue::Object(tls));
            "TUIC"
        }
        "anytls" => {
            ob.insert("type".into(), "anytls".into());
            ob.insert("password".into(), y_str(m, "password")?.into());
            apply_tls_and_transport(m, &mut ob, opts.enable_tls_fragment);
            "AnyTLS"
        }
        "ss" | "shadowsocks" => {
            ob.insert("type".into(), "shadowsocks".into());
            ob.insert("method".into(), y_str(m, "cipher")?.into());
            ob.insert("password".into(), y_str(m, "password")?.into());
            if opts.enable_mux {
                ob.insert(
                    "multiplex".into(),
                    json!({ "enabled": true, "protocol": "h2mux", "max_connections": 4, "min_streams": 4 }),
                );
            }
            "SS"
        }
        _ => return None,
    };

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
) {
    let tls_enabled = y_bool(m, "tls") == Some(true) || m.get("reality-opts").is_some();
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
        if let Some(fp) = y_str(m, "client-fingerprint") {
            tls.insert(
                "utls".into(),
                json!({
                    "enabled": true,
                    "fingerprint": fp
                }),
            );
        }
        if let Some(reality) = m.get("reality-opts").and_then(|v| v.as_mapping()) {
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
                let mut tr = Map::new();
                tr.insert("type".into(), "ws".into());
                if let Some(ws_opts) = m.get("ws-opts").and_then(|v| v.as_mapping()) {
                    if let Some(path) = y_str(ws_opts, "path") {
                        tr.insert("path".into(), path.into());
                    }
                    if let Some(headers) = ws_opts.get("headers").and_then(|v| v.as_mapping()) {
                        if let Some(host) = y_str(headers, "Host") {
                            tr.insert("headers".into(), json!({ "Host": host }));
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
    use crate::config::TunStackMode;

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
    client-fingerprint: chrome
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
            direct_rules: vec!["example.cn".into(), "PROCESS-NAME:chrome.exe".into()],
            anti_webrtc: true,
            ..Default::default()
        };
        let res = build_singbox_runtime_config(yaml, &opts).unwrap();
        assert_eq!(res.nodes.len(), 2);
        let parsed: JsonValue = serde_json::from_str(&res.json).unwrap();
        assert_eq!(parsed["inbounds"][0]["stack"].as_str(), Some("gvisor"));
        assert_eq!(parsed["inbounds"][0]["mtu"].as_u64(), Some(9000));
        assert_eq!(parsed["dns"]["servers"][2]["type"].as_str(), Some("fakeip"));
        assert_eq!(
            parsed["experimental"]["clash_api"]["external_controller"].as_str(),
            Some("127.0.0.1:19090")
        );
        assert_eq!(parsed["outbounds"][0]["type"].as_str(), Some("selector"));
        assert_eq!(parsed["outbounds"][2]["type"].as_str(), Some("vless"));
        assert_eq!(parsed["outbounds"][2]["tls"]["reality"]["enabled"].as_bool(), Some(true));
        assert_eq!(parsed["outbounds"][3]["type"].as_str(), Some("hysteria2"));
    }

    #[test]
    fn singbox_supports_local_mixed_port_and_all_protocols() {
        let yaml = r#"
proxies:
  - { name: n1, type: vmess, server: 1.1.1.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, network: ws, ws-opts: { path: /ws } }
  - { name: n2, type: trojan, server: 2.2.2.2, port: 443, password: pw }
  - { name: n3, type: tuic, server: 3.3.3.3, port: 443, uuid: 11111111-1111-1111-1111-111111111111, password: pw }
  - { name: n4, type: anytls, server: 4.4.4.4, port: 443, password: pw, tls: true }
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
        assert_eq!(parsed["route"]["rule_set"].as_array().map(|a| a.len()), Some(3));
        assert_eq!(parsed["dns"]["rules"][0]["query_type"][0].as_str(), Some("AAAA"));
        assert_eq!(parsed["dns"]["rules"][0]["action"].as_str(), Some("predefined"));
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
        for (dns_strategy, use_global) in [
            (DnsStrategy::RedirHost, true),
            (DnsStrategy::FakeIp, true),
            (DnsStrategy::RedirHost, false),
        ] {
            let opts = RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "tok".into(),
                mode: ProxyMode::Rule,
                tun_enable: true,
                dns_strategy,
                use_global_rules: use_global,
                anti_webrtc: true,
                anti_dns_leak: true,
                anti_ip_leak: true,
                enable_local_proxy: true,
                enable_mux: true,
                ..Default::default()
            };
            let res = build_singbox_runtime_config(yaml, &opts).unwrap();
            let cfg_path = tmp_dir.join(format!("cfg_{dns_strategy:?}_{use_global}.json"));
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
