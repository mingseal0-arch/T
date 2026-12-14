use serde_yaml_ng::{Mapping, Value};
use sha2::{Digest, Sha256};

/// SHA-256 digests (LF-normalized) of previous unmodified Orbsi built-in `global-rules.yaml`
/// templates, so `ensure_global_rules_file()` can seamlessly upgrade unmodified default files
/// while strictly preserving any user customization.
const PREVIOUS_DEFAULT_SHA256S: &[&str] = &[
    // v0.1.0 initial template (before broadcast/multicast LAN discovery direct rules)
    "9af0537d00bef3d85137c4683baa7ed3ffe3a4f480d7f2f9e7597869d8ebe797",
    // v0.2.0, before the removal of broad AI keyword matches.
    "c652678d9261ba4d1bad8fdfe00cc4e9c4d22115fd2f4f2dc0a04c4c77acc852",
];

/// Returns `true` if `existing` matches a previous unmodified built-in template (ignoring CRLF).
pub fn is_previous_unmodified_default(existing: &str) -> bool {
    let normalized = existing.replace("\r\n", "\n");
    let digest = Sha256::digest(normalized.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    PREVIOUS_DEFAULT_SHA256S.contains(&hex.as_str())
}

/// Orbsi built-in global routing rules template (materialized to `<data_dir>/global-rules.yaml`).
///
/// Users only need to import a subscription with proxy nodes — Orbsi automatically supplies:
/// - Local / LAN / private IP direct (protects local MCP servers & LAN devices)
/// - UDP/QUIC 443 rejection on Claude / Anthropic & anti-fraud domains (prevents QUIC IP leaks)
/// - Comprehensive Claude / Anthropic / MCP / KYC / Stripe / Statsig / Intercom / Datadog / OpenAI /
///   ChatGPT / Sora rules routed cleanly through the active node (`PROXY` -> primary group)
/// - Ad blocking (`ads` -> `REJECT`) placed AFTER Claude anti-fraud/telemetry domains
/// - Apple CN & iCloud direct
/// - Overseas traffic (`google`, `telegram`, `gfw`, `geolocation_not_cn`) -> `PROXY`
/// - Domestic CN direct & `MATCH,PROXY` fallback
///
/// Power users may freely edit `<data_dir>/global-rules.yaml` in any external text editor;
/// Orbsi reads it on every connection without shipping a bloated in-app rule editor.
pub const DEFAULT_GLOBAL_RULES_YAML: &str = r#"# ==============================================================================
# T 内置全局分流规则（global-rules.yaml）
#
# 说明：
# - 规则目标 `PROXY` 会在连接时自动映射到当前订阅的主节点组，`DIRECT` 为直连，`REJECT` 为拦截。
# - 命中 `PROXY` 的 UDP 流量在节点不支持 UDP 时会被拦截，避免回落到直连。
# - T 客户端支持在设置页直接增删直连/代理规则；如需批量自定义规则，可直接修改本文件，
#   保存后重新连接（断开再点地球连接）即可生效。
# - 若不小心改坏，可在「设置 → 全局分流规则」中点击「恢复默认」。
# ==============================================================================

rule-providers:
  private_domain:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/private.mrs
    interval: 86400
  private_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/private.mrs
    interval: 86400
  anthropic:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/anthropic.mrs
    interval: 86400
  openai:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/openai.mrs
    interval: 86400
  ads:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ads-all.mrs
    interval: 86400
  icloud:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/icloud.mrs
    interval: 86400
  apple_cn:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/apple-cn.mrs
    interval: 86400
  google:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google.mrs
    interval: 86400
  telegram_domain:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/telegram.mrs
    interval: 86400
  telegram_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/telegram.mrs
    interval: 86400
  gfw:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/gfw.mrs
    interval: 86400
  geolocation_not_cn:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/geolocation-!cn.mrs
    interval: 86400
  cn_domain:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs
    interval: 86400
  cn_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.mrs
    interval: 86400

rules:
  # 1. 本机、局域网与广播/组播直连（保护本地 MCP Server、KDE Connect、LocalSend 等局域网设备发现）
  - RULE-SET,private_domain,DIRECT
  - RULE-SET,private_ip,DIRECT,no-resolve
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,224.0.0.0/4,DIRECT,no-resolve
  - IP-CIDR,240.0.0.0/4,DIRECT,no-resolve
  - IP-CIDR,255.255.255.255/32,DIRECT,no-resolve
  - IP-CIDR6,::1/128,DIRECT,no-resolve
  - IP-CIDR6,fc00::/7,DIRECT,no-resolve
  - IP-CIDR6,fe80::/10,DIRECT,no-resolve
  - IP-CIDR6,ff00::/8,DIRECT,no-resolve
  - DOMAIN-SUFFIX,msftconnecttest.com,DIRECT
  - DOMAIN-SUFFIX,msftncsi.com,DIRECT

  # 2. 禁止 Claude 及风控域名走 UDP/QUIC（强制走 TCP，杜绝 QUIC 漏 IP）
  - AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,anthropic)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,anthropic.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,siftscience.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,sift.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,withpersona.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN,challenges.cloudflare.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,statsig.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,statsigapi.net)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,featuregates.org)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,beyondwickedmapping.org)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,assetsconfigcdn.org)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,intercom.io)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,datadoghq.com)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,segment.io)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,sentry.io)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(IP-CIDR,160.79.104.0/21,no-resolve)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(IP-CIDR,153.61.224.0/22,no-resolve)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(IP-CIDR6,2607:6bc0::/48,no-resolve)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,Claude.exe)),REJECT

  # 3. Claude / Anthropic / MCP 主站与生态 -> PROXY
  - DOMAIN-SUFFIX,anthropic.com,PROXY
  - DOMAIN-SUFFIX,anthropic.team,PROXY
  - DOMAIN-SUFFIX,anthropicusercontent.com,PROXY
  - DOMAIN-SUFFIX,anthropic.auth0.com,PROXY
  - DOMAIN-SUFFIX,anthropic.com.cdn.cloudflare.net,PROXY
  - DOMAIN-SUFFIX,anthropic-com.ghost.io,PROXY
  - DOMAIN,servd-anthropic-website.b-cdn.net,PROXY
  - DOMAIN-SUFFIX,ant.dev,PROXY
  - DOMAIN-SUFFIX,antspace.dev,PROXY
  - DOMAIN-SUFFIX,claude.ai,PROXY
  - DOMAIN-SUFFIX,claude.com,PROXY
  - DOMAIN-SUFFIX,claude.app,PROXY
  - DOMAIN-SUFFIX,claude.dev,PROXY
  - DOMAIN-SUFFIX,claude.new,PROXY
  - DOMAIN-SUFFIX,claude.site,PROXY
  - DOMAIN-SUFFIX,clau.de,PROXY
  - DOMAIN-SUFFIX,chatbotclaude.com,PROXY
  - DOMAIN-SUFFIX,claudeacademy.com,PROXY
  - DOMAIN-SUFFIX,claudeusercontent.com,PROXY
  - DOMAIN-SUFFIX,claudemcpclient.com,PROXY
  - DOMAIN-SUFFIX,claudemcpcontent.com,PROXY
  - DOMAIN-SUFFIX,claudepages.dev,PROXY
  - DOMAIN-SUFFIX,claudestudio.com,PROXY
  - DOMAIN-SUFFIX,modelcontextprotocol.io,PROXY
  - DOMAIN-SUFFIX,modelcontextprotocol.com,PROXY
  - DOMAIN-SUFFIX,modelcontextprotocol.org,PROXY

  # 4. Claude 反欺诈 / KYC / 人机验证 / 支付风控 / 埋点（与主站同 IP，防止风控封号）
  - DOMAIN-SUFFIX,siftscience.com,PROXY
  - DOMAIN-SUFFIX,sift.com,PROXY
  - DOMAIN-SUFFIX,withpersona.com,PROXY
  - DOMAIN-SUFFIX,yoti.com,PROXY
  - DOMAIN-SUFFIX,hcaptcha.com,PROXY
  - DOMAIN,challenges.cloudflare.com,PROXY
  - DOMAIN-SUFFIX,stripe.com,PROXY
  - DOMAIN-SUFFIX,stripe.network,PROXY
  - DOMAIN-SUFFIX,assetsconfigcdn.org,PROXY
  - DOMAIN-SUFFIX,beyondwickedmapping.org,PROXY
  - DOMAIN-SUFFIX,prodregistryv2.org,PROXY
  - DOMAIN-SUFFIX,featuregates.org,PROXY
  - DOMAIN-SUFFIX,featureassets.org,PROXY
  - DOMAIN-SUFFIX,statsig.com,PROXY
  - DOMAIN-SUFFIX,statsigapi.net,PROXY
  - DOMAIN-SUFFIX,statsigcdn.com,PROXY
  - DOMAIN-SUFFIX,intercom.io,PROXY
  - DOMAIN-SUFFIX,intercomcdn.com,PROXY
  - DOMAIN-SUFFIX,intercom-chat.com,PROXY
  - DOMAIN-SUFFIX,intercom-sheets.com,PROXY
  - DOMAIN-SUFFIX,datadoghq.com,PROXY
  - DOMAIN-SUFFIX,datadoghq.eu,PROXY
  - DOMAIN-SUFFIX,browser-intake-datadoghq.com,PROXY
  - DOMAIN-SUFFIX,browser-intake-datadoghq.eu,PROXY
  - DOMAIN-SUFFIX,browser-intake-ap1-datadoghq.com,PROXY
  - DOMAIN-SUFFIX,browser-intake-ap2-datadoghq.com,PROXY
  - DOMAIN-SUFFIX,browser-intake-us3-datadoghq.com,PROXY
  - DOMAIN-SUFFIX,browser-intake-us5-datadoghq.com,PROXY
  - DOMAIN-SUFFIX,browser-intake-ddog-gov.com,PROXY
  - DOMAIN-SUFFIX,segment.com,PROXY
  - DOMAIN-SUFFIX,segment.io,PROXY
  - DOMAIN-SUFFIX,sentry.io,PROXY
  - DOMAIN,api.honeycomb.io,PROXY
  - DOMAIN,cdn.growthbook.io,PROXY
  - DOMAIN,cdn.usefathom.com,PROXY

  # 5. ChatGPT / OpenAI / 语音 / 验证 -> PROXY
  - DOMAIN-SUFFIX,openai.com,PROXY
  - DOMAIN-SUFFIX,openai.org,PROXY
  - DOMAIN-SUFFIX,openaimerge.com,PROXY
  - DOMAIN-SUFFIX,openai.auth0.com,PROXY
  - DOMAIN-SUFFIX,chatgpt.com,PROXY
  - DOMAIN-SUFFIX,chat.com,PROXY
  - DOMAIN-SUFFIX,sora.com,PROXY
  - DOMAIN-SUFFIX,oaistatic.com,PROXY
  - DOMAIN-SUFFIX,oaistatsig.com,PROXY
  - DOMAIN-SUFFIX,oaiusercontent.com,PROXY
  - DOMAIN-SUFFIX,chatgpt.livekit.cloud,PROXY
  - DOMAIN-SUFFIX,host.livekit.cloud,PROXY
  - DOMAIN-SUFFIX,turn.livekit.cloud,PROXY
  - DOMAIN-SUFFIX,openai.com.cdn.cloudflare.net,PROXY
  - DOMAIN-SUFFIX,openaiapi-site.azureedge.net,PROXY
  - DOMAIN-SUFFIX,openaiassets.blob.core.windows.net,PROXY
  - DOMAIN-SUFFIX,openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net,PROXY
  - DOMAIN-SUFFIX,openaicom.imgix.net,PROXY
  - DOMAIN-SUFFIX,openaicomproductionae4b.blob.core.windows.net,PROXY
  - DOMAIN-SUFFIX,production-openaicom-storage.azureedge.net,PROXY
  - DOMAIN-SUFFIX,arkoselabs.com,PROXY

  # 6. AI 正则 / 进程 / 官方 IPv4 & IPv6 / 规则集兜底
  - 'DOMAIN-REGEX,^chatgpt-async-webps-prod-.+\.webpubsub\.azure\.com$,PROXY'
  - PROCESS-NAME,ChatGPT,PROXY
  - PROCESS-NAME,ChatGPT.exe,PROXY
  - PROCESS-NAME,Claude,PROXY
  - PROCESS-NAME,Claude.exe,PROXY
  - IP-CIDR,24.199.123.28/32,PROXY,no-resolve
  - IP-CIDR,64.23.132.171/32,PROXY,no-resolve
  - IP-CIDR,199.47.142.0/23,PROXY,no-resolve
  - IP-CIDR,160.79.104.0/21,PROXY,no-resolve
  - IP-CIDR,153.61.224.0/22,PROXY,no-resolve
  - IP-CIDR6,2607:6bc0::/48,PROXY,no-resolve
  - RULE-SET,openai,PROXY
  - RULE-SET,anthropic,PROXY

  # 7. 去广告（放在 Claude 风控域名之后，不误伤）
  - RULE-SET,ads,REJECT

  # 8. 苹果国内服务与 iCloud 直连
  - RULE-SET,icloud,DIRECT
  - RULE-SET,apple_cn,DIRECT

  # 9. 国内域名与 CN IP 优先直连（no-resolve 避免对纯 IP 流量触发额外 DNS 解析阻塞）
  - DOMAIN-SUFFIX,cn,DIRECT
  - RULE-SET,cn_domain,DIRECT
  - RULE-SET,cn_ip,DIRECT,no-resolve

  # 10. 日常海外流量与兜底 -> PROXY
  - RULE-SET,google,PROXY
  - RULE-SET,telegram_domain,PROXY
  - RULE-SET,telegram_ip,PROXY,no-resolve
  - RULE-SET,gfw,PROXY
  - RULE-SET,geolocation_not_cn,PROXY
  - MATCH,PROXY
"#;

/// Applies a global rules YAML document (`rule-providers` + `rules`) onto a Mihomo runtime config
/// mapping, rewriting rule target `PROXY` to `primary_group`.
pub fn apply_global_rules_to_mapping(
    map: &mut Mapping,
    global_rules_yaml: &str,
    primary_group: &str,
) -> Result<(), String> {
    let trimmed = global_rules_yaml.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("全局规则文件 global-rules.yaml 为空，请检查或在设置中恢复默认".to_string());
    }
    let root: Value = serde_yaml_ng::from_str(trimmed)
        .map_err(|e| format!("全局规则文件 global-rules.yaml 语法错误: {e}"))?;
    let Value::Mapping(rules_doc) = root else {
        return Err("全局规则文件 global-rules.yaml 根节点必须是 YAML 映射".to_string());
    };

    let raw_rules = rules_doc
        .get(Value::String("rules".into()))
        .and_then(|v| v.as_sequence())
        .ok_or_else(|| {
            "全局规则文件 global-rules.yaml 缺少有效的 rules 列表，请检查或在设置中恢复默认"
                .to_string()
        })?;
    if raw_rules.is_empty() {
        return Err(
            "全局规则文件 global-rules.yaml 的 rules 列表为空，请检查或在设置中恢复默认"
                .to_string(),
        );
    }

    let rewritten_rules = compile_rules(raw_rules, primary_group)?;

    // Mihomo validates every sub-rule, including ones no longer reachable from rules.
    // Keep only the sub-rules belonging to the replacement document.
    let sub_key = Value::String("sub-rules".into());
    if let Some(sub) = rules_doc.get(&sub_key) {
        let mut compiled = Mapping::new();
        let groups = sub
            .as_mapping()
            .ok_or("全局规则文件 global-rules.yaml 的 sub-rules 必须是 YAML 映射")?;
        for (key, rules) in groups {
            let seq = rules
                .as_sequence()
                .ok_or("全局规则文件 global-rules.yaml 的子规则必须是列表")?;
            compiled.insert(key.clone(), Value::Sequence(compile_rules(seq, primary_group)?));
        }
        map.insert(sub_key, Value::Mapping(compiled));
    } else {
        map.remove(sub_key);
    }

    let rp_key = Value::String("rule-providers".into());
    if let Some(rp_val) = rules_doc.get(&rp_key) {
        if rp_val.is_mapping() {
            map.insert(rp_key, rp_val.clone());
        } else {
            return Err("全局规则文件 global-rules.yaml 的 rule-providers 必须是 YAML 映射".to_string());
        }
    } else {
        map.remove(&rp_key);
    }

    map.insert(Value::String("rules".into()), Value::Sequence(rewritten_rules));
    Ok(())
}

fn compile_rules(rules: &[Value], primary_group: &str) -> Result<Vec<Value>, String> {
    let mut compiled = Vec::with_capacity(rules.len() * 2);
    for (idx, item) in rules.iter().enumerate() {
        let rule = item.as_str().ok_or_else(|| {
            format!("全局规则文件 global-rules.yaml 第 {} 条规则不是有效字符串", idx + 1)
        })?;
        let Some((prefix, flags)) = proxy_action(rule) else {
            compiled.push(Value::String(rule.trim().to_owned()));
            continue;
        };
        compiled.push(Value::String(format!("{prefix},{primary_group}{flags}")));
        // Mihomo skips a matched adapter without UDP support and ultimately defaults to
        // DIRECT. Guard the same predicate before any subsequent CN/IP direct rule.
        // This also works across live node switches, even if the group is named PROXY.
        compiled.push(Value::String(format!("{prefix},REJECT{flags}")));
    }
    Ok(compiled)
}

/// Split from the right so nested logic and regex commas stay intact. A SUB-RULE
/// target names another rule list, not a proxy. Keep no-resolve on both decisions.
fn proxy_action(rule: &str) -> Option<(&str, &str)> {
    let rule = rule.trim();
    let (kind, _) = rule.split_once(',')?;
    if kind.trim().eq_ignore_ascii_case("SUB-RULE") {
        return None;
    }
    let (head, tail) = rule.rsplit_once(',')?;
    let (body, flags) = if tail.trim().eq_ignore_ascii_case("no-resolve") {
        (head, &rule[head.len()..])
    } else {
        (rule, "")
    };
    let (prefix, action) = body.rsplit_once(',')?;
    (action.trim() == "PROXY").then_some((prefix, flags))
}

pub fn rewrite_rule_target(rule: &str, primary_group: &str) -> String {
    match proxy_action(rule) {
        Some((prefix, flags)) => format!("{prefix},{primary_group}{flags}"),
        None => rule.trim().to_owned(),
    }
}

/// Normalizes a user-supplied domain, URL, IP address, or CIDR range for direct routing.
pub fn normalize_direct_entry(raw: &str) -> Result<String, String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err("请输入要直连的域名、IP 或网段".to_string());
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control() || c == ',') {
        return Err("地址不能包含空格、逗号或换行符".to_string());
    }

    if s.contains("://") {
        let parsed = url::Url::parse(s)
            .map_err(|_| "无法识别该 URL，请输入有效的域名、IP 或网段".to_string())?;
        let host = parsed
            .host_str()
            .ok_or_else(|| "URL 中缺少有效主机名".to_string())?;
        return normalize_direct_entry(host);
    }

    // Strip brackets around IPv6 literal if present without port, or extract host from `[ipv6]:port`.
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((inside, _)) = rest.split_once(']') {
            s = inside;
        }
    }

    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string());
    }

    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let ip: std::net::IpAddr = ip_part
            .parse()
            .map_err(|_| "CIDR 网段中的 IP 地址格式无效".to_string())?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| "CIDR 网段掩码格式无效".to_string())?;
        let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            return Err(format!("CIDR 掩码不能大于 {max_prefix}"));
        }
        return Ok(format!("{ip}/{prefix}"));
    }

    // Strip optional `:port` for domain:port inputs.
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
            s = host;
        }
    }

    let domain = s
        .trim_start_matches("*.")
        .trim_start_matches("+.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if domain.is_empty()
        || domain.contains('/')
        || domain.contains(':')
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        || (!domain.contains('.') && domain != "localhost")
    {
        return Err("请输入有效的域名（如 example.com）或 IP/网段（如 10.0.0.0/8）".to_string());
    }
    Ok(domain)
}

/// Normalizes and validates a user-supplied Windows/macOS process name (e.g. `chrome.exe`).
pub fn normalize_process_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err("请输入进程名（例如 chrome.exe 或 qbittorrent.exe）".to_string());
    }
    let name = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    if name.is_empty() || name.chars().any(|c| c.is_control() || c == ',' || c == '\n' || c == '\r') {
        return Err("进程名不能包含逗号、换行或控制字符".to_string());
    }
    Ok(name.to_string())
}

/// Converts a normalized domain, IP, CIDR, or `PROCESS-NAME,<name>` entry into a Mihomo rule with the given target.
pub fn entry_to_mihomo_rule(entry: &str, target: &str) -> Option<String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("PROCESS-NAME,").or_else(|| trimmed.strip_prefix("process-name,")) {
        let proc_name = rest.trim();
        if !proc_name.is_empty() {
            return Some(format!("PROCESS-NAME,{proc_name},{target}"));
        }
        return None;
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Some(match ip {
            std::net::IpAddr::V4(v4) => format!("IP-CIDR,{v4}/32,{target},no-resolve"),
            std::net::IpAddr::V6(v6) => format!("IP-CIDR6,{v6}/128,{target},no-resolve"),
        });
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        if let (Ok(ip), Ok(prefix)) = (ip_part.parse::<std::net::IpAddr>(), prefix_part.parse::<u8>()) {
            return match ip {
                std::net::IpAddr::V4(v4) if prefix <= 32 => {
                    Some(format!("IP-CIDR,{v4}/{prefix},{target},no-resolve"))
                }
                std::net::IpAddr::V6(v6) if prefix <= 128 => {
                    Some(format!("IP-CIDR6,{v6}/{prefix},{target},no-resolve"))
                }
                _ => None,
            };
        }
        return None;
    }
    Some(format!("DOMAIN-SUFFIX,{trimmed},{target}"))
}

/// Converts a normalized direct entry into a Mihomo `DIRECT` rule string.
pub fn direct_entry_to_mihomo_rule(entry: &str) -> Option<String> {
    entry_to_mihomo_rule(entry, "DIRECT")
}

/// Prepends user direct-connect entries to `map["rules"]` so they match before proxy/reject rules.
pub fn prepend_direct_rules_to_mapping(map: &mut Mapping, entries: &[String]) {
    prepend_user_rules_to_mapping(map, entries, &[], "PROXY");
}

/// Prepends leak-prevention rules (WebRTC, DNS, IPv6/QUIC) to `map["rules"]`.
pub fn prepend_security_rules_to_mapping(
    map: &mut Mapping,
    anti_webrtc: bool,
    anti_dns_leak: bool,
    anti_ip_leak: bool,
    ipv6_enabled: bool,
    primary_group: &str,
) {
    if !anti_webrtc && !anti_dns_leak && !anti_ip_leak {
        return;
    }
    let mut sec: Vec<Value> = Vec::new();
    if anti_webrtc {
        for rule in [
            "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT",
            "AND,((NETWORK,UDP),(DST-PORT,5349)),REJECT",
            "AND,((NETWORK,UDP),(DST-PORT,19302-19305)),REJECT",
            "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,stun)),REJECT",
            "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,turn)),REJECT",
        ] {
            sec.push(Value::String(rule.to_string()));
        }
    }
    if anti_dns_leak {
        sec.push(Value::String("DST-PORT,853,REJECT".to_string()));
        for resolver_domain in [
            "dns.google",
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "dns.quad9.net",
        ] {
            sec.push(Value::String(format!(
                "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN,{resolver_domain})),REJECT"
            )));
            sec.push(Value::String(format!(
                "DOMAIN,{resolver_domain},{primary_group}"
            )));
        }
        for resolver_ip in [
            "8.8.8.8/32",
            "8.8.4.4/32",
            "1.1.1.1/32",
            "1.0.0.1/32",
            "9.9.9.9/32",
        ] {
            sec.push(Value::String(format!(
                "IP-CIDR,{resolver_ip},{primary_group},no-resolve"
            )));
        }
    }
    if anti_ip_leak {
        sec.push(Value::String(
            "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".to_string(),
        ));
        if !ipv6_enabled {
            sec.push(Value::String("IP-CIDR6,2000::/3,REJECT,no-resolve".to_string()));
        }
    }
    let rules_key = Value::String("rules".into());
    if let Some(existing) = map.get_mut(&rules_key).and_then(|v| v.as_sequence_mut()) {
        sec.append(existing);
        *existing = sec;
    } else {
        map.insert(rules_key, Value::Sequence(sec));
    }
}

/// Prepends user direct and proxy-forced entries to `map["rules"]`.
pub fn prepend_user_rules_to_mapping(
    map: &mut Mapping,
    direct_entries: &[String],
    proxy_entries: &[String],
    primary_group: &str,
) {
    if direct_entries.is_empty() && proxy_entries.is_empty() {
        return;
    }
    let mut user_values: Vec<Value> = direct_entries
        .iter()
        .filter_map(|e| entry_to_mihomo_rule(e, "DIRECT"))
        .chain(
            proxy_entries
                .iter()
                .filter_map(|e| entry_to_mihomo_rule(e, primary_group)),
        )
        .map(Value::String)
        .collect();
    if user_values.is_empty() {
        return;
    }
    let rules_key = Value::String("rules".into());
    if let Some(existing) = map.get_mut(&rules_key).and_then(|v| v.as_sequence_mut()) {
        user_values.append(existing);
        *existing = user_values;
    } else {
        map.insert(rules_key, Value::Sequence(user_values));
    }
}

/// Normalizes and validates a user-supplied DNS server entry (IP, IP:port, DoH, DoT, DoQ, etc.).
pub fn normalize_dns_entry(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("请输入 DNS 服务器地址".to_string());
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control() || c == ',') {
        return Err("DNS 地址不能包含空格、逗号或换行符".to_string());
    }
    let (addr_part, _tag) = s.split_once('#').unwrap_or((s, ""));
    if addr_part.is_empty() {
        return Err("DNS 地址不能为空".to_string());
    }
    if addr_part.eq_ignore_ascii_case("system") || addr_part.starts_with("dhcp://") {
        return Ok(s.to_string());
    }
    if let Some((scheme, rest)) = addr_part.split_once("://") {
        let allowed = matches!(
            scheme.to_ascii_lowercase().as_str(),
            "https" | "http" | "h3" | "tls" | "quic" | "tcp" | "udp"
        );
        if !allowed || rest.is_empty() {
            return Err("不支持的 DNS 协议（支持 IP、https://、h3://、tls://、quic://、tcp://、udp://）".to_string());
        }
        return Ok(s.to_string());
    }
    if addr_part.parse::<std::net::IpAddr>().is_ok()
        || addr_part.parse::<std::net::SocketAddr>().is_ok()
    {
        return Ok(s.to_string());
    }
    Err("请输入有效的 DNS IP（如 223.5.5.5）或 DoH/DoT 地址（如 https://dns.alidns.com/dns-query）".to_string())
}

fn ip_in_cidr(ip: std::net::IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.trim().split_once('/') else {
        return false;
    };
    let (Ok(net_ip), Ok(prefix)) = (net_str.trim().parse::<std::net::IpAddr>(), prefix_str.trim().parse::<u32>()) else {
        return false;
    };
    match (ip, net_ip) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 { 0 } else { !0u128 << (128 - prefix) };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn match_global_yaml_rules(entry: &str, yaml: &str) -> Option<&'static str> {
    let root: Value = serde_yaml_ng::from_str(yaml.trim().trim_start_matches('\u{feff}')).ok()?;
    let rules = root.get(Value::String("rules".into()))?.as_sequence()?;
    let parsed_ip = entry.parse::<std::net::IpAddr>().ok();
    for item in rules {
        let Some(rule) = item.as_str() else { continue };
        let rule = rule.trim();
        let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let kind = parts[0].to_ascii_uppercase();
        let pred = parts[1];
        let target = parts[2];
        let action: &'static str = if target.eq_ignore_ascii_case("DIRECT") {
            "DIRECT"
        } else if target.eq_ignore_ascii_case("REJECT") {
            "REJECT"
        } else if target.eq_ignore_ascii_case("PROXY") {
            "PROXY"
        } else {
            continue;
        };
        let matched = match kind.as_str() {
            "DOMAIN" => parsed_ip.is_none() && entry.eq_ignore_ascii_case(pred),
            "DOMAIN-SUFFIX" => {
                parsed_ip.is_none()
                    && (entry.eq_ignore_ascii_case(pred)
                        || entry.to_ascii_lowercase().ends_with(&format!(".{}", pred.to_ascii_lowercase())))
            }
            "DOMAIN-KEYWORD" => {
                parsed_ip.is_none() && entry.to_ascii_lowercase().contains(&pred.to_ascii_lowercase())
            }
            "IP-CIDR" | "IP-CIDR6" => parsed_ip.is_some_and(|ip| ip_in_cidr(ip, pred)),
            _ => false,
        };
        if matched {
            return Some(action);
        }
    }
    None
}

/// Previews which routing decision (`DIRECT` / `PROXY` / `REJECT`) a domain, IP, or process name will hit.
pub fn preview_rule_match(raw: &str, settings: &crate::config::AppSettings) -> String {
    match settings.mode {
        crate::config::ProxyMode::Direct => return "当前为直连模式 → DIRECT".to_string(),
        crate::config::ProxyMode::Global => return "当前为全局模式 → PROXY".to_string(),
        crate::config::ProxyMode::Rule => {}
    }
    if let Ok(proc_name) = normalize_process_name(raw) {
        if let Some(hit) = settings
            .process_direct_rules
            .iter()
            .find(|r| r.eq_ignore_ascii_case(&proc_name))
        {
            return format!("命中：用户进程直连规则 ({hit}) → DIRECT");
        }
        if let Some(hit) = settings
            .process_proxy_rules
            .iter()
            .find(|r| r.eq_ignore_ascii_case(&proc_name))
        {
            return format!("命中：用户进程代理规则 ({hit}) → PROXY");
        }
    }
    let entry = match normalize_direct_entry(raw) {
        Ok(e) => e,
        Err(e) => return e,
    };
    let parsed_ip = entry.parse::<std::net::IpAddr>().ok();
    let matches_entry = |rule: &str| -> bool {
        if rule == entry {
            return true;
        }
        if let Some(ip) = parsed_ip {
            if ip_in_cidr(ip, rule) {
                return true;
            }
        }
        if !entry.contains('/') && parsed_ip.is_none() {
            return entry.ends_with(&format!(".{rule}"));
        }
        false
    };
    if let Some(hit) = settings.direct_rules.iter().find(|r| matches_entry(r)) {
        return format!("命中：用户直连规则 ({hit}) → DIRECT");
    }
    if let Some(hit) = settings.proxy_rules.iter().find(|r| matches_entry(r)) {
        return format!("命中：用户代理规则 ({hit}) → PROXY");
    }
    if settings.anti_webrtc
        && entry
            .split('.')
            .any(|label| label == "stun" || label == "turn" || label.starts_with("stun") && label.len() <= 6)
    {
        return "命中：防 WebRTC 泄露规则 (UDP STUN/TURN) → REJECT".to_string();
    }
    if settings.anti_dns_leak
        && matches!(
            entry.as_str(),
            "dns.google"
                | "cloudflare-dns.com"
                | "mozilla.cloudflare-dns.com"
                | "dns.quad9.net"
                | "8.8.8.8"
                | "8.8.4.4"
                | "1.1.1.1"
                | "1.0.0.1"
                | "9.9.9.9"
        )
    {
        return "命中：防 DNS 泄露规则 → PROXY".to_string();
    }
    if settings.anti_ip_leak && !settings.ipv6 {
        if let Some(std::net::IpAddr::V6(v6)) = parsed_ip {
            if !v6.is_loopback() && !v6.is_unspecified() && (v6.segments()[0] & 0xe000) == 0x2000 {
                return "命中：防公网 IPv6 泄露规则 → REJECT".to_string();
            }
        }
    }
    if settings.use_global_rules {
        if let Some(action) = match_global_yaml_rules(&entry, DEFAULT_GLOBAL_RULES_YAML) {
            return format!("命中：内置全局规则 → {action}");
        }
        if entry.ends_with(".cn") || entry == "cn" {
            return "预计命中：国内直连规则 (.cn) → DIRECT".to_string();
        }
        for cn_dom in [
            "baidu.com", "qq.com", "weixin.qq.com", "taobao.com", "tmall.com",
            "jd.com", "bilibili.com", "zhihu.com", "douyin.com", "aliyun.com",
            "163.com", "weibo.com", "alipay.com",
        ] {
            if entry == cn_dom || entry.ends_with(&format!(".{cn_dom}")) {
                return "预计命中：国内规则集 (cn_domain) → DIRECT".to_string();
            }
        }
        for proxy_dom in [
            "google.com", "youtube.com", "github.com", "githubusercontent.com",
            "telegram.org", "t.me", "x.com", "twitter.com", "facebook.com",
            "instagram.com", "netflix.com", "wikipedia.org",
        ] {
            if entry == proxy_dom || entry.ends_with(&format!(".{proxy_dom}")) {
                return "预计命中：海外规则集 → PROXY".to_string();
            }
        }
        "预计命中：默认兜底规则 (MATCH) → PROXY（若属国内 IP/域名规则集则 → DIRECT）".to_string()
    } else {
        "未命中置顶规则，将交由当前订阅自带规则判定".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_proxy_target_across_all_mihomo_rule_forms() {
        assert_eq!(rewrite_rule_target("MATCH,PROXY", "节点选择"), "MATCH,节点选择");
        assert_eq!(
            rewrite_rule_target("DOMAIN-SUFFIX,claude.ai,PROXY", "节点选择"),
            "DOMAIN-SUFFIX,claude.ai,节点选择"
        );
        assert_eq!(
            rewrite_rule_target("IP-CIDR,160.79.104.0/21,PROXY,no-resolve", "节点选择"),
            "IP-CIDR,160.79.104.0/21,节点选择,no-resolve"
        );
        assert_eq!(
            rewrite_rule_target("RULE-SET,telegram_ip,PROXY,no-resolve", "Orbsi"),
            "RULE-SET,telegram_ip,Orbsi,no-resolve"
        );
        assert_eq!(
            rewrite_rule_target(
                "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT",
                "节点选择"
            ),
            "AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),REJECT"
        );
        assert_eq!(
            rewrite_rule_target("RULE-SET,cn_domain,DIRECT", "节点选择"),
            "RULE-SET,cn_domain,DIRECT"
        );
        assert_eq!(
            rewrite_rule_target(
                "DOMAIN-REGEX,^chatgpt-async-webps-prod-.+\\.webpubsub\\.azure\\.com$,PROXY",
                "节点选择"
            ),
            "DOMAIN-REGEX,^chatgpt-async-webps-prod-.+\\.webpubsub\\.azure\\.com$,节点选择"
        );
    }

    #[test]
    fn default_global_rules_yaml_parses_and_rewrites_cleanly() {
        let mut map = Mapping::new();
        apply_global_rules_to_mapping(&mut map, DEFAULT_GLOBAL_RULES_YAML, "节点选择")
            .expect("default global rules should parse cleanly");

        let rules = map
            .get(Value::String("rules".into()))
            .and_then(|v| v.as_sequence())
            .expect("rules sequence");
        assert!(rules.len() > 100);
        assert!(rules.iter().any(|v| v.as_str() == Some("DOMAIN-SUFFIX,claude.ai,节点选择")));
        assert!(rules.iter().any(|v| v.as_str() == Some("IP-CIDR,160.79.104.0/21,节点选择,no-resolve")));
        assert!(rules.iter().any(|v| v.as_str() == Some("MATCH,节点选择")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,ads,REJECT")));
        assert!(rules.iter().any(|v| v.as_str() == Some("RULE-SET,cn_domain,DIRECT")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("IP-CIDR,255.255.255.255/32,DIRECT,no-resolve")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("IP-CIDR,240.0.0.0/4,DIRECT,no-resolve")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("IP-CIDR,224.0.0.0/4,DIRECT,no-resolve")));
        assert!(rules
            .iter()
            .any(|v| v.as_str() == Some("IP-CIDR6,ff00::/8,DIRECT,no-resolve")));
        assert!(!is_previous_unmodified_default(DEFAULT_GLOBAL_RULES_YAML));
        assert!(!is_previous_unmodified_default("rules:\n  - MATCH,PROXY\n"));

        let providers = map
            .get(Value::String("rule-providers".into()))
            .and_then(|v| v.as_mapping())
            .expect("rule-providers mapping");
        assert!(providers.contains_key(Value::String("anthropic".into())));
        assert!(providers.contains_key(Value::String("cn_domain".into())));
    }

    #[test]
    fn protects_each_proxy_route_before_a_later_direct_rule() {
        let mut map = Mapping::new();
        apply_global_rules_to_mapping(&mut map, DEFAULT_GLOBAL_RULES_YAML, "PROXY").unwrap();
        let compiled = map["rules"].as_sequence().unwrap();
        let mut protected = 0;
        for (i, rule) in compiled.iter().enumerate() {
            let rule = rule.as_str().unwrap();
            assert!(!rule.starts_with("DOMAIN-KEYWORD,"));
            if rule.ends_with(",PROXY") || rule.ends_with(",PROXY,no-resolve") {
                assert_eq!(
                    compiled[i + 1].as_str().unwrap(),
                    rule.replace(",PROXY", ",REJECT")
                );
                protected += 1;
            }
        }
        assert!(protected > 80);
        assert_eq!(compiled.last().unwrap().as_str(), Some("MATCH,REJECT"));
    }

    #[test]
    fn replaces_only_the_routing_document_and_preserves_custom_sub_rules() {
        let mut map: Mapping = serde_yaml_ng::from_str(
            "sub-rules: {old: ['RULE-SET,obsolete,DIRECT']}\nrule-providers: {obsolete: {}}",
        )
        .unwrap();
        let yaml = r#"
rules: ['SUB-RULE,(NETWORK,UDP),PROXY', 'MATCH,DIRECT']
sub-rules:
  PROXY: ['AND,((NETWORK,UDP),(DST-PORT,443)),PROXY', 'MATCH,Other']
"#;
        apply_global_rules_to_mapping(&mut map, yaml, "Primary").unwrap();
        assert!(!map.contains_key("rule-providers"));
        assert!(map["sub-rules"].get("old").is_none());
        assert_eq!(map["rules"][0], "SUB-RULE,(NETWORK,UDP),PROXY");
        assert_eq!(map["rules"][1], "MATCH,DIRECT");
        let sub = &map["sub-rules"]["PROXY"];
        assert_eq!(sub[0], "AND,((NETWORK,UDP),(DST-PORT,443)),Primary");
        assert_eq!(sub[1], "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT");
        assert_eq!(sub[2], "MATCH,Other");
    }

    #[test]
    fn invalid_global_rules_yaml_returns_clear_error() {
        let mut map = Mapping::new();
        let err = apply_global_rules_to_mapping(&mut map, "rules: [", "Orbsi")
            .expect_err("broken yaml must error");
        assert!(err.contains("global-rules.yaml"));
    }

    #[test]
    fn normalizes_and_prepends_direct_entries() {
        assert_eq!(normalize_direct_entry("*.Example.COM").unwrap(), "example.com");
        assert_eq!(normalize_direct_entry("https://sub.test.org:8443/path").unwrap(), "sub.test.org");
        assert_eq!(normalize_direct_entry("1.2.3.4").unwrap(), "1.2.3.4");
        assert_eq!(normalize_direct_entry("10.20.0.0/16").unwrap(), "10.20.0.0/16");
        assert_eq!(normalize_direct_entry("2001:db8::/32").unwrap(), "2001:db8::/32");
        assert!(normalize_direct_entry("").is_err());
        assert!(normalize_direct_entry("bad,entry").is_err());

        let mut map = Mapping::new();
        map.insert(
            Value::String("rules".into()),
            Value::Sequence(vec![Value::String("MATCH,Orbsi".into())]),
        );
        prepend_direct_rules_to_mapping(
            &mut map,
            &[
                "example.com".into(),
                "1.2.3.4".into(),
                "10.20.0.0/16".into(),
                "2001:db8::1".into(),
            ],
        );
        let rules = map["rules"].as_sequence().unwrap();
        assert_eq!(rules[0], "DOMAIN-SUFFIX,example.com,DIRECT");
        assert_eq!(rules[1], "IP-CIDR,1.2.3.4/32,DIRECT,no-resolve");
        assert_eq!(rules[2], "IP-CIDR,10.20.0.0/16,DIRECT,no-resolve");
        assert_eq!(rules[3], "IP-CIDR6,2001:db8::1/128,DIRECT,no-resolve");
        assert_eq!(rules[4], "MATCH,Orbsi");
    }

    #[test]
    fn validates_custom_dns_entries() {
        assert_eq!(normalize_dns_entry("223.5.5.5").unwrap(), "223.5.5.5");
        assert_eq!(
            normalize_dns_entry("https://dns.alidns.com/dns-query").unwrap(),
            "https://dns.alidns.com/dns-query"
        );
        assert_eq!(normalize_dns_entry("tls://1.1.1.1").unwrap(), "tls://1.1.1.1");
        assert_eq!(normalize_dns_entry("quic://dns.alidns.com").unwrap(), "quic://dns.alidns.com");
        assert_eq!(
            normalize_dns_entry("h3://dns.alidns.com/dns-query").unwrap(),
            "h3://dns.alidns.com/dns-query"
        );
        assert!(normalize_dns_entry("not a dns").is_err());
        assert!(normalize_dns_entry("ftp://1.1.1.1").is_err());
    }

    #[test]
    fn prepends_security_leak_prevention_rules() {
        let mut map = Mapping::new();
        map.insert(
            Value::String("rules".into()),
            Value::Sequence(vec![Value::String("MATCH,Orbsi".into())]),
        );
        prepend_security_rules_to_mapping(&mut map, true, true, true, false, "Orbsi");
        let rules: Vec<&str> = map["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(rules.contains(&"AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT"));
        assert!(rules.contains(&"DST-PORT,853,REJECT"));
        assert!(rules.contains(&"IP-CIDR,1.1.1.1/32,Orbsi,no-resolve"));
        assert!(rules.contains(&"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"));
        assert!(rules.contains(&"IP-CIDR6,2000::/3,REJECT,no-resolve"));
        assert_eq!(rules.last().copied(), Some("MATCH,Orbsi"));
    }

    #[test]
    fn previews_user_and_security_rule_matches() {
        let mut s = crate::config::AppSettings::default();
        s.direct_rules.push("example.com".into());
        s.proxy_rules.push("blocked.org".into());
        s.anti_dns_leak = true;
        s.anti_ip_leak = true;
        assert!(preview_rule_match("api.example.com", &s).contains("DIRECT"));
        assert!(preview_rule_match("blocked.org", &s).contains("PROXY"));
        assert!(preview_rule_match("dns.google", &s).contains("防 DNS 泄露"));
        assert!(preview_rule_match("2001:4860:4860::8888", &s).contains("IPv6"));
    }
}
