//! Resolve providers into one snapshot shared by the list, delay probes and TUN.
//! Only the private saved document holds source URLs, headers and refresh deadlines.
//! Runtime configs contain ordinary proxies so selectors and /proxies/{name}/delay
//! address the same node, even when several providers return the same display name.
use crate::parser::{self, ParsedProfile};
use fancy_regex::Regex;
use futures_util::{StreamExt, stream};
use serde_yaml_ng::{Mapping, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

const NEXT: &str = "x-orbsi-next-refresh";
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROVIDERS: usize = 64;

#[derive(Default)]
pub enum LocalFiles<'a> {
    #[default]
    None,
    /// Only set from an actual desktop file picker, never from subscription YAML.
    Directory(&'a Path),
    /// Documents granted together by the mobile system picker.
    Picked(&'a [(String, String)]),
}

pub struct Snapshot {
    pub parsed: ParsedProfile,
    pub saved: String,
    pub next_refresh: Option<u64>,
    pub unavailable: usize,
    pub validate_nodes: bool,
}

fn text<'a>(m: &'a Mapping, key: &str) -> &'a str {
    m.get(key).and_then(Value::as_str).unwrap_or("").trim()
}

fn payload(m: &Mapping) -> &[Value] {
    m.get("payload")
        .and_then(Value::as_sequence)
        .map_or(&[], Vec::as_slice)
}

fn providers(map: &Mapping) -> Option<&Mapping> {
    map.get("proxy-providers")?.as_mapping()
}

fn next_refresh(map: &Mapping) -> Option<u64> {
    providers(map)?
        .values()
        .filter_map(|p| p.get(NEXT)?.as_u64())
        .min()
}

/// Reopening a saved profile never waits on a network request.
pub fn restore(raw: &str) -> Result<(ParsedProfile, Option<u64>), String> {
    let map = parser::subscription_mapping(raw)?;
    let next = next_refresh(&map);
    let next = next.or_else(|| {
        providers(&map)?
            .values()
            .any(|v| {
                v.get("type").and_then(Value::as_str) == Some("http")
                    && v.get(NEXT).is_none()
                    && v.get("interval").and_then(Value::as_u64) != Some(0)
            })
            .then_some(0)
    });
    Ok((parser::parse_mapping(map)?, next))
}

fn provider_nodes(body: &str) -> Result<Vec<Value>, String> {
    // A source contributes only its nodes. Never merge its controllers, listeners,
    // rules, or further providers into the enclosing profile.
    let mut map = parser::subscription_mapping(body).map_err(|_| "节点来源内容无法解析")?;
    match map.remove("proxies") {
        Some(Value::Sequence(nodes)) if !nodes.is_empty() => Ok(nodes),
        _ => Err("节点来源为空".into()),
    }
}

fn read_local(path: &str, files: &LocalFiles<'_>) -> Result<Vec<Value>, String> {
    let rel = Path::new(path);
    match files {
        LocalFiles::Directory(dir) => {
            // Reject traversal and network/drive paths before even probing the file.
            if rel.components().any(|c| {
                !matches!(
                    c,
                    std::path::Component::Normal(_) | std::path::Component::CurDir
                )
            }) {
                return Err("请使用配置目录内的相对路径引用节点文件".into());
            }
            let dir = dir.canonicalize().map_err(|_| "找不到配置所在目录")?;
            let full = dir
                .join(rel)
                .canonicalize()
                .map_err(|_| "找不到引用的节点文件")?;
            if !full.starts_with(&dir) || !full.is_file() {
                return Err("节点文件须位于配置所在目录或其子目录内".into());
            }
            use std::io::Read;
            let mut s = String::new();
            std::fs::File::open(full)
                .and_then(|f| f.take(MAX_BYTES as u64 + 1).read_to_string(&mut s))
                .map_err(|_| "节点文件读取失败")?;
            if s.len() > MAX_BYTES {
                return Err("节点文件过大".into());
            }
            provider_nodes(&s)
        }
        LocalFiles::Picked(files) => {
            let name = rel
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("节点文件名无效")?;
            let mut matches = files.iter().filter(|(n, _)| n == name);
            let (_, s) = matches.next().ok_or("请同时选择配置及引用的节点文件")?;
            if matches.next().is_some() {
                return Err("请选择文件名不同的节点文件".into());
            }
            provider_nodes(s)
        }
        LocalFiles::None => Err("请从本地文件导入引用其他文件的配置".into()),
    }
}

async fn download(client: &reqwest::Client, p: &Mapping) -> Result<Vec<Value>, String> {
    // A source that explicitly requires a proxy must never silently download
    // directly while the user is offline or before a tunnel exists.
    if !text(p, "proxy").is_empty() && !text(p, "proxy").eq_ignore_ascii_case("DIRECT") {
        return Err("该节点来源指定了下载代理，无法直接拉取".into());
    }
    let url = url::Url::parse(text(p, "url")).map_err(|_| "节点来源地址无效")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("节点来源仅支持 HTTP 或 HTTPS".into());
    }
    let mut req = client.get(url);
    if let Some(headers) = p.get("header").and_then(Value::as_mapping) {
        for (k, v) in headers {
            let name = k.as_str().ok_or("节点来源的请求头无效")?;
            let values = v
                .as_sequence()
                .map_or_else(|| std::slice::from_ref(v), Vec::as_slice);
            for value in values {
                req = req.header(name, value.as_str().ok_or("节点来源的请求头无效")?);
            }
        }
    }
    let mut res = req
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| "下载节点失败")?;
    let limit = p
        .get("size-limit")
        .and_then(Value::as_u64)
        .filter(|v| *v > 0)
        .map_or(MAX_BYTES, |v| v.min(MAX_BYTES as u64) as usize);
    let mut bytes = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| "节点数据读取失败")? {
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err("节点来源文件过大".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    provider_nodes(std::str::from_utf8(&bytes).map_err(|_| "节点文件编码无效")?)
}

fn same_source(a: &Mapping, b: &Mapping) -> bool {
    ["type", "url", "path", "header", "proxy"]
        .iter()
        .all(|k| a.get(*k) == b.get(*k))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ResolveMode {
    /// Explicit import or manual refresh. Fetch every source.
    Import,
    /// The parent URL has changed or come due. Keep independent child clocks.
    Subscription,
    /// Only a nested source came due. Work from the trusted local snapshot.
    Providers,
}

/// Run on a worker. Keep the original group definitions and each validated source's
/// last good payload together, so the existing staged rename commits them atomically.
pub async fn resolve(
    raw: &str,
    previous: Option<&str>,
    files: LocalFiles<'_>,
    mode: ResolveMode,
    now: u64,
) -> Result<Snapshot, String> {
    let due_only = mode == ResolveMode::Providers;
    let mut map = parser::subscription_mapping(raw)?;
    if !map.contains_key("proxy-providers") {
        let parsed = parser::parse_mapping(map)?;
        return Ok(Snapshot {
            saved: parsed.normalized_yaml.clone(),
            parsed,
            next_refresh: None,
            unavailable: 0,
            validate_nodes: false,
        });
    }
    let started = std::time::Instant::now();
    let previous = previous.and_then(|s| parser::subscription_mapping(s).ok());
    let sources = map
        .get_mut("proxy-providers")
        .and_then(Value::as_mapping_mut)
        .ok_or("proxy-providers 需要按名称列出节点来源")?;
    if sources.len() > MAX_PROVIDERS {
        return Err("单个配置的节点来源过多".into());
    }
    let client = reqwest::Client::builder()
        .user_agent(concat!("mihomo/1.19.34 T/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 6
                || attempt
                    .previous()
                    .iter()
                    .any(|old| old.origin() != attempt.url().origin())
            {
                attempt.error("禁止跨站转发订阅请求头")
            } else {
                attempt.follow()
            }
        }))
        .build()
        .map_err(|_| "无法初始化节点下载")?;
    let mut jobs = Vec::new();
    for (key, source) in sources.iter_mut() {
        let p = source.as_mapping_mut().ok_or("节点来源格式无效")?;
        if due_only
            && p.get(NEXT).and_then(Value::as_u64).map_or_else(
                || {
                    text(p, "type") != "http"
                        || p.get("interval").and_then(Value::as_u64) == Some(0)
                },
                |t| t > now,
            )
        {
            continue;
        }
        p.remove(NEXT);
        // A downloaded document cannot supply our internal refresh deadline.
        // Keep only the trusted payload and clock, applying any new filters below.
        if mode == ResolveMode::Subscription
            && text(p, "type") == "http"
            && let Some(old) = previous
                .as_ref()
                .and_then(providers)
                .and_then(|m| m.get(key))
                .and_then(Value::as_mapping)
            && same_source(old, p)
            && !payload(old).is_empty()
            && old.get("interval") == p.get("interval")
            && old.get("size-limit") == p.get("size-limit")
        {
            let next = old.get(NEXT).and_then(Value::as_u64);
            if next.is_some_and(|t| t > now) || p.get("interval").and_then(Value::as_u64) == Some(0)
            {
                p.insert("payload".into(), Value::Sequence(payload(old).to_vec()));
                if let Some(next) = next {
                    p.insert(NEXT.into(), next.into());
                }
                continue;
            }
        }
        match text(p, "type") {
            "inline" => continue,
            "file" if due_only && matches!(files, LocalFiles::None) => continue,
            "file" | "http" => jobs.push((key.clone(), std::mem::take(p))),
            _ => return Err("节点来源类型须为 http、file 或 inline".into()),
        }
    }
    let mut validate_nodes = !due_only;
    let mut unavailable = 0;
    let mut failure = None;
    let mut results = stream::iter(jobs)
        .map(|(key, p)| {
            let client = &client;
            let files = &files;
            async move {
                let loaded = if text(&p, "type") == "http" {
                    download(client, &p).await
                } else {
                    read_local(text(&p, "path"), files)
                };
                (key, p, loaded)
            }
        })
        .buffer_unordered(4);
    while let Some((key, mut p, loaded)) = results.next().await {
        let is_file = text(&p, "type") == "file";
        let interval = p
            .get("interval")
            .and_then(Value::as_u64)
            .unwrap_or(if is_file { 60 } else { 86400 });
        let interval = if is_file && !matches!(files, LocalFiles::Directory(_)) {
            0
        } else {
            interval
        };
        let filter = Filter::new(&p)?;
        let loaded = loaded.and_then(|nodes| {
            if !nodes
                .iter()
                .any(|v| valid_node(v) && filter.matches(v).unwrap_or(false))
            {
                Err("节点来源没有符合筛选条件的有效节点".to_string())
            } else {
                Ok(nodes)
            }
        });
        let mut next = interval;
        match loaded {
            Ok(nodes) => {
                validate_nodes |= nodes != payload(&p);
                p.insert("payload".into(), Value::Sequence(nodes));
            }
            Err(err) => {
                unavailable += 1;
                failure = Some(err);
                let old = previous
                    .as_ref()
                    .and_then(providers)
                    .and_then(|m| m.get(&key))
                    .and_then(Value::as_mapping)
                    .filter(|old| same_source(old, &p));
                if let Some(old) = old.filter(|m| !payload(m).is_empty()) {
                    p.insert("payload".into(), Value::Sequence(payload(old).to_vec()));
                }
                if next > 0 {
                    next = next.clamp(30, 300);
                }
            }
        }
        if next > 0 {
            p.insert(
                NEXT.into(),
                now.saturating_add(started.elapsed().as_secs())
                    .saturating_add(next.min(365 * 86400))
                    .into(),
            );
        }
        sources.insert(key, Value::Mapping(p));
    }
    let next_refresh = next_refresh(&map);
    let saved = serde_yaml_ng::to_string(&map).map_err(|_| "保存节点集合失败")?;
    let parsed = parser::parse_mapping(map).map_err(|e| failure.unwrap_or(e))?;
    Ok(Snapshot {
        parsed,
        saved,
        next_refresh,
        unavailable,
        validate_nodes,
    })
}

fn valid_node(v: &Value) -> bool {
    let Some(m) = v.as_mapping() else {
        return false;
    };
    let kind = text(m, "type");
    !text(m, "name").is_empty()
        && !matches!(
            kind.to_ascii_lowercase().as_str(),
            "" | "direct" | "reject" | "pass"
        )
        && (!text(m, "server").is_empty()
            || kind.eq_ignore_ascii_case("wireguard") && m.contains_key("peers"))
}

fn regex(s: &str) -> Result<Regex, String> {
    if s.len() > 4096 {
        return Err("节点筛选表达式过长".into());
    }
    fancy_regex::RegexBuilder::new(s)
        .backtrack_limit(100_000)
        .build()
        .map_err(|_| "节点筛选或重命名表达式无效".into())
}

struct Filter {
    include: Option<Regex>,
    exclude: Option<Regex>,
    exclude_types: Vec<String>,
}

impl Filter {
    fn new(spec: &Mapping) -> Result<Self, String> {
        let pattern = |k| {
            let s = text(spec, k);
            (!s.is_empty()).then(|| regex(s)).transpose()
        };
        Ok(Self {
            include: pattern("filter")?,
            exclude: pattern("exclude-filter")?,
            exclude_types: text(spec, "exclude-type")
                .split('|')
                .filter(|s| !s.is_empty())
                .map(|s| s.trim().to_ascii_lowercase())
                .collect(),
        })
    }

    fn matches(&self, node: &Value) -> Result<bool, String> {
        let Some(node) = node.as_mapping() else {
            return Ok(false);
        };
        let name = text(node, "name");
        let matches = |re: &Regex| {
            re.is_match(name)
                .map_err(|_| "节点筛选表达式过于复杂".to_string())
        };
        if let Some(re) = &self.include
            && !matches(re)?
        {
            return Ok(false);
        }
        if let Some(re) = &self.exclude
            && matches(re)?
        {
            return Ok(false);
        }
        let kind = text(node, "type").to_ascii_lowercase();
        Ok(!self.exclude_types.iter().any(|s| {
            s.eq_ignore_ascii_case(&kind)
                || (kind == "ss" && s == "shadowsocks")
                || (kind == "shadowsocks" && s == "ss")
                || (kind == "ssr" && s == "shadowsocksr")
                || (kind == "shadowsocksr" && s == "ssr")
        }))
    }
}

fn overrides(p: &Mapping) -> Result<Vec<(Regex, String)>, String> {
    let Some(map) = p.get("override").and_then(Value::as_mapping) else {
        return Ok(vec![]);
    };
    if map.contains_key("override-expr") {
        return Err("节点来源暂不支持 override-expr 脚本".into());
    }
    let mut pairs = Vec::new();
    if let Some(renames) = map.get("proxy-name").and_then(Value::as_sequence) {
        for rename in renames {
            let item = rename.as_mapping().ok_or("节点重命名格式无效")?;
            pairs.push((
                regex(text(item, "pattern"))?,
                text(item, "target").to_owned(),
            ));
        }
    }
    Ok(pairs)
}

fn apply_overrides(
    node: &mut Value,
    p: &Mapping,
    renames: &[(Regex, String)],
) -> Result<(), String> {
    if let Some(dialer) = p.get("dialer-proxy") {
        node["dialer-proxy"] = dialer.clone();
    }
    let Some(map) = p.get("override").and_then(Value::as_mapping) else {
        return Ok(());
    };
    let mut name = node["name"].as_str().unwrap_or("").trim().to_owned();
    for (re, replacement) in renames {
        name = re
            .try_replacen(&name, 0, replacement.as_str())
            .map_err(|_| "节点重命名表达式过于复杂")?
            .into_owned();
        if name.len() > 4096 {
            return Err("节点名称过长".into());
        }
    }
    let decoration = |k: &str| map.get(k).and_then(Value::as_str).unwrap_or("");
    node["name"] = format!(
        "{}{}{}",
        decoration("additional-prefix"),
        name,
        decoration("additional-suffix")
    )
    .into();
    for (key, value) in map {
        if let Some(k) = key.as_str()
            && !matches!(
                k,
                "additional-prefix" | "additional-suffix" | "proxy-name" | "name" | "type"
            )
        {
            node[k] = value.clone();
        }
    }
    Ok(())
}

/// Convert provider references before the existing selector and routing passes. Do not
/// leave "use" references to removed providers or let a failed group become DIRECT.
pub(crate) fn expand(map: &mut Mapping) -> Result<(), String> {
    let Some(source_doc) = map.remove("proxy-providers") else {
        return Ok(());
    };
    let sources = source_doc.as_mapping().ok_or("节点来源格式无效")?;
    let mut nodes = match map.remove("proxies") {
        Some(Value::Sequence(v)) => v,
        None | Some(Value::Null) => vec![],
        _ => return Err("proxies 必须是节点列表".into()),
    };
    let static_count = nodes.len();
    let mut used: HashSet<String> = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "PASS-RULE",
        "GLOBAL",
        "COMPATIBLE",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut groups = match map.remove("proxy-groups") {
        Some(Value::Sequence(v)) => v,
        None | Some(Value::Null) => vec![],
        _ => return Err("proxy-groups 必须是策略组列表".into()),
    };
    for entry in groups.iter().chain(&nodes) {
        if let Some(name) = entry.get("name").and_then(Value::as_str) {
            used.insert(name.trim().to_owned());
        }
    }
    let mut ranges = HashMap::new();
    for (key, provider) in sources {
        let key = key.as_str().ok_or("节点来源名称无效")?;
        let p = provider.as_mapping().ok_or("节点来源格式无效")?;
        let start = nodes.len();
        let filter = Filter::new(p)?;
        let renames = overrides(p)?;
        for entry in payload(p) {
            if !valid_node(entry) || !filter.matches(entry)? {
                continue;
            }
            let mut node = entry.clone();
            apply_overrides(&mut node, p, &renames)?;
            let name = node["name"].as_str().unwrap_or("").trim();
            if name.is_empty() {
                continue;
            }
            let unique = parser::deduplicate_name(name, &mut used);
            node["name"] = unique.into();
            nodes.push(node);
        }
        ranges.insert(key, start..nodes.len());
    }
    if nodes.is_empty() {
        return Err("节点来源中没有可用节点，请检查来源和筛选条件".into());
    }
    for group in &mut groups {
        let Some(g) = group.as_mapping_mut() else {
            continue;
        };
        let all = g
            .remove("include-all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let from_providers = g
            .remove("include-all-providers")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || all;
        let from_static = g
            .remove("include-all-proxies")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || all;
        let requested = g.remove("use");
        if !from_providers && !from_static && requested.is_none() {
            continue;
        }
        let mut candidates = Vec::new();
        if from_static {
            candidates.extend(0..static_count);
        }
        if from_providers {
            candidates.extend(static_count..nodes.len());
        } else if let Some(requested) = requested {
            for provider in requested
                .as_sequence()
                .ok_or("策略组的 use 必须是节点来源列表")?
            {
                let range = ranges
                    .get(provider.as_str().unwrap_or(""))
                    .ok_or("策略组引用了未定义的节点来源")?;
                candidates.extend(range.clone());
            }
        }
        let filter = Filter::new(g)?;
        for k in ["filter", "exclude-filter", "exclude-type"] {
            g.remove(k);
        }
        let mut names = g
            .remove("proxies")
            .and_then(|v| v.as_sequence().cloned())
            .unwrap_or_default();
        let mut seen: HashSet<String> = names
            .iter()
            .filter_map(|n| n.as_str().map(str::to_owned))
            .collect();
        for i in candidates {
            let node = &nodes[i];
            if filter.matches(node)?
                && let Some(name) = node.get("name").and_then(Value::as_str)
                && seen.insert(name.to_owned())
            {
                names.push(name.into());
            }
        }
        if names.is_empty() {
            names.push("REJECT".into());
        }
        g.insert("proxies".into(), Value::Sequence(names));
    }
    // A subscription may expose only filtered groups. Keep them intact; give Orbsi
    // its own selector covering every node so switching never targets a missing member.
    let selector = parser::deduplicate_name("Orbsi", &mut used);
    let mut group = Mapping::new();
    group.insert("type".into(), "select".into());
    group.insert("name".into(), selector.into());
    let names: Vec<Value> = nodes
        .iter()
        .filter_map(|n| n.get("name").cloned())
        .collect();
    group.insert("proxies".into(), Value::Sequence(names));
    groups.insert(0, Value::Mapping(group));
    map.insert("proxy-groups".into(), Value::Sequence(groups));
    map.insert("proxies".into(), Value::Sequence(nodes));
    Ok(())
}
