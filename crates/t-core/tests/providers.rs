use base64::Engine as _;
use t_core::{
    config::ProxyMode,
    global_rules::DEFAULT_GLOBAL_RULES_YAML,
    parser::{
        RuntimeConfigOptions, build_runtime_config, parse_subscription_content, subscription_nodes,
    },
    providers::{LocalFiles, ResolveMode, resolve, restore},
};
use serde_yaml_ng::Value;
use std::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const INLINE: &str = r#"
defaults: &defaults
  type: inline
  filter: '^(?!.*Expired)(HK|JP)'
  exclude-filter: 'old'
  exclude-type: 'socks5|Shadowsocks'
proxy-providers:
  primary:
    <<: *defaults
    override:
      additional-prefix: "A "
      additional-suffix: " !"
      proxy-name: [{pattern: '^HK-(.*)$',target: 'HK $1'}]
      udp: true
    payload:
      - {name: HK-1, type: http, server: 127.0.0.1, port: 80}
      - {name: HK-old, type: http, server: 127.0.0.1, port: 81}
      - {name: JP-Expired, type: http, server: 127.0.0.1, port: 82}
      - {name: JP-2, type: socks5, server: 127.0.0.1, port: 83}
      - {name: UK-3, type: http, server: 127.0.0.1, port: 84}
  next:
    type: inline
    payload:
      - {name: 'A HK 1 !', type: http, server: 127.0.0.1, port: 85}
      - {name: 'JP', type: http, server: 127.0.0.1, port: 86}
proxy-groups:
  - {name: HK, type: select, use: [primary]}
  - {name: Japan, type: select, include-all-providers: true, filter: '^JP$'}
  - {name: All, type: select, include-all: true}
  - {name: Empty, type: select, use: [primary], filter: '^nothing$'}
rules: ['MATCH,All']
"#;

#[test]
fn inline_base64_merges_filters_overrides_and_group_references() {
    let raw =
        format!("proxies: [{{name: static, type: http, server: 127.0.0.1, port: 101}}]\n{INLINE}");
    for body in [
        raw.clone(),
        base64::engine::general_purpose::STANDARD.encode(&raw),
    ] {
        let p = parse_subscription_content(&body).unwrap();
        assert_eq!(
            p.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            ["static", "A HK 1 !", "A HK 1 ! (2)", "JP"]
        );
        let v: Value = serde_yaml_ng::from_str(&p.normalized_yaml).unwrap();
        assert!(v.get("proxy-providers").is_none());
        assert_eq!(v["proxies"][1]["udp"], true);
        assert_eq!(v["proxies"][2]["port"], 85);
        let groups = v["proxy-groups"].as_sequence().unwrap();
        let group = |name: &str| &groups.iter().find(|g| g["name"] == name).unwrap()["proxies"];
        assert_eq!(group("HK")[0], "A HK 1 !");
        assert_eq!(group("Japan")[0], "JP");
        assert_eq!(group("Empty")[0], "REJECT");
        assert_eq!(group("All").as_sequence().unwrap().len(), 4);
        assert_eq!(group(&p.primary_group).as_sequence().unwrap().len(), 4);
        assert_eq!(subscription_nodes(&p.normalized_yaml).unwrap(), p.nodes);
        assert_eq!(
            parse_subscription_content(&p.normalized_yaml)
                .unwrap()
                .normalized_yaml,
            p.normalized_yaml
        );
    }
}

#[tokio::test]
async fn desktop_file_refresh_and_mobile_grants_stay_inside_the_import() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("folder");
    fs::create_dir_all(dir.join("sub")).unwrap();
    let source = "proxy-providers:\n  local: {type: file, path: ./sub/local.yaml, interval: 15}";
    let raw = "proxies: [{name: first, type: http, server: 127.0.0.1, port: 1}]";
    let path = dir.join("sub/local.yaml");
    fs::write(&path, raw).unwrap();
    let p = resolve(
        source,
        None,
        LocalFiles::Directory(&dir),
        ResolveMode::Import,
        10,
    )
    .await
    .unwrap();
    assert_eq!(p.next_refresh, Some(25));
    let (restored, next) = restore(&p.saved).unwrap();
    assert_eq!(next, Some(25));
    assert_eq!(p.parsed.normalized_yaml, restored.normalized_yaml);
    fs::write(&path, raw.replace("first", "second")).unwrap();
    let not_yet = resolve(
        &p.saved,
        None,
        LocalFiles::Directory(&dir),
        ResolveMode::Providers,
        24,
    )
    .await
    .unwrap();
    assert_eq!(not_yet.parsed.nodes[0].name, "first");
    let refreshed = resolve(
        &not_yet.saved,
        None,
        LocalFiles::Directory(&dir),
        ResolveMode::Providers,
        25,
    )
    .await
    .unwrap();
    assert_eq!(refreshed.parsed.nodes[0].name, "second");
    fs::write(&path, "proxies: []").unwrap();
    let offline = resolve(
        &refreshed.saved,
        None,
        LocalFiles::Directory(&dir),
        ResolveMode::Providers,
        40,
    )
    .await
    .unwrap();
    assert_eq!(offline.parsed.nodes[0].name, "second");
    assert_eq!(offline.unavailable, 1);
    assert_eq!(
        refreshed.parsed.normalized_yaml,
        offline.parsed.normalized_yaml
    );
    let outside = temp.path().join("outside.yaml");
    fs::write(&outside, raw).unwrap();
    assert!(
        resolve(
            &source.replace("./sub/local.yaml", "../outside.yaml"),
            None,
            LocalFiles::Directory(&dir),
            ResolveMode::Import,
            0
        )
        .await
        .is_err()
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside, dir.join("link")).unwrap();
        assert!(
            resolve(
                &source.replace("./sub/local.yaml", "link"),
                None,
                LocalFiles::Directory(&dir),
                ResolveMode::Import,
                0
            )
            .await
            .is_err()
        );
    }
    assert!(
        resolve(source, None, LocalFiles::None, ResolveMode::Import, 0)
            .await
            .is_err()
    );
    let chosen = vec![("local.yaml".to_string(), raw.to_string())];
    let mobile = resolve(
        source,
        None,
        LocalFiles::Picked(&chosen),
        ResolveMode::Import,
        0,
    )
    .await
    .unwrap();
    assert_eq!(mobile.parsed.nodes[0].name, "first");
    assert_eq!(mobile.next_refresh, None);
}

#[tokio::test]
async fn http_cache_due_refresh_recovers_and_never_crosses_sources() {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = format!(
        r#"
proxy-providers:
  remote:
    type: http
    url: http://{}/nodes?token=test-only
    path: ../../do-not-use.yaml
    interval: 20
    header: {{Authorization: ['Bearer fixture']}}
  stable:
    type: inline
    payload: [{{name: stable, type: http, server: 127.0.0.1, port: 3}}]
proxy-groups:
  - {{name: use-both, type: select, use: [stable, remote]}}
"#,
        server.local_addr().unwrap()
    );
    let serve = tokio::spawn(async move {
        for body in [
            "proxies: [{name: initial, type: http, server: 127.0.0.1, port: 1}]\nexternal-controller: 0.0.0.0:6666".to_string(),
            "proxies: []".to_string(),
            base64::engine::general_purpose::STANDARD.encode("trojan://example@127.0.0.1:443#recovered"),
        ] {
            let (mut socket,_)=server.accept().await.unwrap();
            let mut buf=[0;4096];let n=socket.read(&mut buf).await.unwrap();
            let head=String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert!(head.contains("authorization: bearer fixture"));
            socket.write_all(format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).as_bytes()).await.unwrap();
        }
    });
    let first = resolve(&source, None, LocalFiles::None, ResolveMode::Import, 100)
        .await
        .unwrap();
    assert_eq!(first.parsed.nodes[0].name, "initial");
    assert_eq!(first.parsed.nodes.len(), 2);
    assert_eq!(first.next_refresh, Some(120));
    for secret in [
        "test-only",
        "Bearer fixture",
        "do-not-use",
        "external-controller",
        "proxy-providers:",
    ] {
        assert!(!first.parsed.normalized_yaml.contains(secret));
    }
    let early = resolve(
        &first.saved,
        None,
        LocalFiles::None,
        ResolveMode::Providers,
        119,
    )
    .await
    .unwrap();
    assert_eq!(early.saved, first.saved);
    let empty = resolve(
        &early.saved,
        None,
        LocalFiles::None,
        ResolveMode::Providers,
        120,
    )
    .await
    .unwrap();
    assert_eq!(empty.unavailable, 1);
    assert_eq!(empty.parsed.normalized_yaml, first.parsed.normalized_yaml);
    let recovered = resolve(
        &empty.saved,
        None,
        LocalFiles::None,
        ResolveMode::Providers,
        empty.next_refresh.unwrap(),
    )
    .await
    .unwrap();
    serve.await.unwrap();
    assert_eq!(recovered.parsed.nodes[0].name, "recovered");
    let offline = resolve(
        &source,
        Some(&recovered.saved),
        LocalFiles::None,
        ResolveMode::Import,
        200,
    )
    .await
    .unwrap();
    assert_eq!(offline.unavailable, 1);
    assert_eq!(
        offline.parsed.normalized_yaml,
        recovered.parsed.normalized_yaml
    );
    assert_eq!(
        restore(&offline.saved).unwrap().0.nodes,
        recovered.parsed.nodes
    );
    let other = resolve(
        &source.replace("test-only", "different"),
        Some(&recovered.saved),
        LocalFiles::None,
        ResolveMode::Import,
        201,
    )
    .await
    .unwrap();
    assert_eq!(other.parsed.nodes.len(), 1);
    assert_eq!(other.parsed.nodes[0].name, "stable");
}

#[test]
fn runtime_and_delay_probes_use_one_node_list() {
    for enabled in [true, false] {
        let built = build_runtime_config(
            INLINE,
            &RuntimeConfigOptions {
                controller_addr: "127.0.0.1:0".into(),
                controller_secret: "test".into(),
                mode: ProxyMode::Rule,
                tun_enable: enabled,
                ipv6: false,
                override_dns: false,
                selected_node: Some("JP".into()),
                global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.into()),
                ..Default::default()
            },
        )
        .unwrap();
        let doc: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        assert_eq!(doc["proxy-groups"][0]["proxies"][0], "JP");
        assert!(doc.get("proxy-providers").is_none());
        assert_eq!(built.nodes.len(), 3);
        if enabled {
            let rules = doc["rules"].as_sequence().unwrap();
            let i = rules
                .iter()
                .position(|v| v == "DOMAIN-SUFFIX,chatgpt.com,Orbsi")
                .unwrap();
            assert_eq!(rules[i + 1], "DOMAIN-SUFFIX,chatgpt.com,REJECT");
        } else {
            assert_eq!(doc["rules"][0], "MATCH,DIRECT");
        }
    }
}

#[tokio::test]
async fn explicit_transport_and_private_paths_never_fall_back_to_an_unrequested_fetch() {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = format!(
        r#"
proxy-providers:
  remote:
    type: http
    url: http://{}/fixture?token=redacted
    proxy: Special
    interval: 0
    payload: [{{name: backup, type: http, server: 127.0.0.1, port: 1000}}]
"#,
        server.local_addr().unwrap()
    );
    let s = resolve(&source, None, LocalFiles::None, ResolveMode::Import, 10)
        .await
        .unwrap();
    assert_eq!(s.parsed.nodes[0].name, "backup");
    assert_eq!(s.unavailable, 1);
    assert!(s.next_refresh.is_none());
    assert!(restore(&s.saved).unwrap().1.is_none());
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), server.accept())
            .await
            .is_err()
    );
    let no_backup = source.split("    payload:").next().unwrap();
    let err = resolve(no_backup, None, LocalFiles::None, ResolveMode::Import, 10)
        .await
        .err()
        .unwrap();
    assert!(!err.contains("redacted"));
    assert!(
        parse_subscription_content(&INLINE.replace("use: [primary]", "use: [missing]")).is_err()
    );
    assert!(
        parse_subscription_content(&INLINE.replace("exclude-filter: 'old'", "exclude-filter: '['"))
            .is_err()
    );
}

#[tokio::test]
async fn updating_parent_respects_child_clocks_but_reapplies_new_filters() {
    let previous = r#"
proxy-providers:
  regular:
    type: http
    url: http://127.0.0.1:1/scheduled
    interval: 3600
    x-orbsi-next-refresh: 5000
    payload: [{name: cached, type: http, server: 127.0.0.1, port: 80}]
  manual:
    type: http
    url: http://127.0.0.1:1/manual
    interval: 0
    payload: [{name: manual, type: http, server: 127.0.0.1, port: 81}]
"#;
    let parent = previous
        .replace("5000", "999999")
        .replace(
            "    interval: 3600",
            "    interval: 3600\n    override: {additional-prefix: 'New '}",
        )
        .replace("name: cached", "name: fake")
        .replace("name: manual", "name: fake2");
    let updated = resolve(
        &parent,
        Some(previous),
        LocalFiles::None,
        ResolveMode::Subscription,
        2000,
    )
    .await
    .unwrap();
    assert_eq!(updated.unavailable, 0);
    assert_eq!(updated.next_refresh, Some(5000));
    assert_eq!(updated.parsed.nodes[0].name, "New cached");
    assert_eq!(updated.parsed.nodes[1].name, "manual");
    let started = std::time::Instant::now();
    let due = resolve(
        &parent,
        Some(previous),
        LocalFiles::None,
        ResolveMode::Subscription,
        5000,
    )
    .await
    .unwrap();
    assert_eq!(due.unavailable, 1);
    assert_eq!(due.parsed.nodes, updated.parsed.nodes);
    // The retry is relative to completion. A refused connection takes seconds on Windows.
    assert!((5300..=5300 + started.elapsed().as_secs()).contains(&due.next_refresh.unwrap()));
}
