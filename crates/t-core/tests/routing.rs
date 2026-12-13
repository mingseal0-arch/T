//! Real, isolated routing regression. No TUN, system routes, subscription or external DNS.
use t_core::{
    config::ProxyMode,
    global_rules::DEFAULT_GLOBAL_RULES_YAML,
    parser::{RuntimeConfigOptions, build_runtime_config},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

struct Core(Child);
impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

// Resolve every A record to a local UDP sink. Unlike a hosts override, this happens
// after domain matching, so it does not short-circuit on the private-IP rule.
async fn local_dns() -> String {
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = dns.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, peer)) = dns.recv_from(&mut buf).await {
            if n < 17 {
                continue;
            }
            let Some(end) = buf[12..n - 4].iter().position(|&b| b == 0) else {
                continue;
            };
            let end = end + 13;
            let a = buf[end..end + 2] == [0, 1];
            let mut response = buf[..end + 4].to_vec();
            response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, a as u8, 0, 0, 0, 0]);
            if a {
                response.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
            }
            let _ = dns.send_to(&response, peer).await;
        }
    });
    format!("udp://{addr}")
}

fn associate(port: u16) -> (TcpStream, u16) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream.write_all(&[5, 1, 0]).unwrap();
    let mut auth = [0; 2];
    stream.read_exact(&mut auth).unwrap();
    assert_eq!(auth, [5, 0]);
    stream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    (stream, u16::from_be_bytes([reply[8], reply[9]]))
}

// A TCP-only node must still carry ordinary requests. Act as a local HTTP proxy
// and check the CONNECT destination, then return a response over that same tunnel.
async fn check_tcp(mixed: u16, upstream: &tokio::net::TcpListener) {
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", mixed))
        .await
        .unwrap();
    client
        .write_all(b"CONNECT api.openai.com:18443 HTTP/1.1\r\nHost: api.openai.com:18443\r\n\r\n")
        .await
        .unwrap();
    let (server, _) = upstream.accept().await.unwrap();
    let mut server = BufReader::new(server);
    let mut first = String::new();
    server.read_line(&mut first).await.unwrap();
    assert!(
        first.starts_with("CONNECT api.openai.com:18443 "),
        "{first}"
    );
    server
        .get_mut()
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nverified\n")
        .await
        .unwrap();
    let mut lines = BufReader::new(client).lines();
    assert!(lines.next_line().await.unwrap().unwrap().contains(" 200 "));
    while !lines.next_line().await.unwrap().unwrap().is_empty() {}
    assert_eq!(
        lines.next_line().await.unwrap().as_deref(),
        Some("verified")
    );
    eprintln!("TCP CONNECT -> tcp-only, round trip OK");
}

fn probe(relay: u16, log: &Path, host: &str, port: u16, expected: &str) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut packet = vec![0, 0, 0, 3, host.len() as u8];
    packet.extend(host.as_bytes());
    packet.extend(port.to_be_bytes());
    packet.extend(host.as_bytes());
    let start = fs::metadata(log).unwrap().len() as usize;
    socket.send_to(&packet, ("127.0.0.1", relay)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let target = format!("--> {host}:{port} ");
    loop {
        let output = fs::read(log).unwrap();
        let lines = String::from_utf8_lossy(&output[start..]);
        if let Some(line) = lines
            .lines()
            .find(|l| l.contains("[UDP]") && l.contains(&target) && l.contains(" using "))
        {
            assert!(line.contains(&format!(" using {expected}")), "{line}");
            eprintln!("{host}:{port} -> {expected}");
            return socket;
        }
        assert!(
            Instant::now() < deadline,
            "missing decision for {target}: {lines}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_rules_and_udp_across_live_selector_switches() {
    let binary = std::env::var_os("ORBSI_TEST_MIHOMO")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(if cfg!(target_os = "macos") {
                    "target/apps/Orbsi.app/Contents/Resources/core/mihomo"
                } else {
                    "core/mihomo.exe"
                })
        });
    if !binary.is_file() {
        eprintln!("Set ORBSI_TEST_MIHOMO to exercise the routing integration test");
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let dir = home.path();
    let direct = UdpSocket::bind("127.0.0.1:0").unwrap();
    let proxy = UdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    for socket in [&direct, &proxy] {
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
    }
    let dest = direct.local_addr().unwrap().port();
    let control = format!("127.0.0.1:{}", tcp_port());
    let mixed = tcp_port();
    let source = format!(
        r#"
proxies:
  - {{ name: tcp-only, type: http, server: 127.0.0.1, port: {} }}
  - {{ name: Orbsi, type: ss, server: 127.0.0.1, port: {}, cipher: aes-128-gcm, password: fixture, udp: true }}
proxy-groups:
  - {{ name: 'group,one', type: select, proxies: [tcp-only, Orbsi] }}
rule-providers:
  original: {{ type: inline, behavior: domain, payload: ['+.example.org'] }}
sub-rules:
  region: ['RULE-SET,original,DIRECT', 'MATCH,DIRECT']
rules: ['SUB-RULE,(NETWORK,TCP),region', 'MATCH,DIRECT']
"#,
        upstream.local_addr().unwrap().port(),
        proxy.local_addr().unwrap().port()
    );
    let built = build_runtime_config(
        &source,
        &RuntimeConfigOptions {
            controller_addr: control.clone(),
            controller_secret: "test".into(),
            mode: ProxyMode::Rule,
            tun_enable: true,
            ipv6: false,
            override_dns: false,
            selected_node: Some("tcp-only".into()),
            global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(built.primary_group, "Orbsi-2");
    let config = dir.join("config.yaml");
    for text in [&source, &built.yaml] {
        fs::write(&config, text).unwrap();
        let check = Command::new(&binary)
            .arg("-t")
            .arg("-d")
            .arg(dir)
            .arg("-f")
            .arg(&config)
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "{}{}",
            String::from_utf8_lossy(&check.stdout),
            String::from_utf8_lossy(&check.stderr)
        );
    }
    built.prepare_home(dir).unwrap();
    let mut cfg: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
    assert!(cfg.get("sub-rules").is_none());
    cfg["tun"] = json!({"enable":false});
    cfg["mixed-port"] = json!(mixed);
    cfg["log-level"] = json!("info");
    cfg["dns"] = json!({"enable":true,"use-hosts":false,"use-system-hosts":false,"ipv6":false,"nameserver":[local_dns().await]});
    // Force remote failures, with both missing and corrupt caches. No external requests.
    for provider in cfg["rule-providers"].as_object_mut().unwrap().values_mut() {
        provider["url"] = json!("http://127.0.0.1:1/unavailable");
        provider["proxy"] = json!("DIRECT");
    }
    fs::create_dir_all(dir.join("ruleset")).unwrap();
    fs::write(dir.join("ruleset/ads.mrs"), b"truncated").unwrap();
    fs::write(&config, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let log = dir.join("core.log");
    let output = fs::File::create(&log).unwrap();
    let mut core = Core(
        Command::new(binary)
            .arg("-d")
            .arg(dir)
            .arg("-f")
            .arg(&config)
            .stdout(output.try_clone().unwrap())
            .stderr(Stdio::from(output))
            .spawn()
            .unwrap(),
    );
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if let Ok(res) = http
            .get(format!("http://{control}/providers/rules"))
            .bearer_auth("test")
            .send()
            .await
        {
            let body: Value = res.json().await.unwrap();
            let all = body["providers"].as_object().unwrap();
            if all.len() == 14
                && all
                    .values()
                    .all(|p| p["ruleCount"].as_u64().unwrap_or(0) > 0)
            {
                eprintln!("14/14 offline providers ready");
                break;
            }
        }
        assert!(
            core.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
            "{}",
            fs::read_to_string(&log).unwrap()
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let (_association, relay) = associate(mixed);
    tokio::time::timeout(Duration::from_secs(4), check_tcp(mixed, &upstream))
        .await
        .expect("TCP request did not traverse the selected node");
    let mut packet = [0; 2048];
    // Mihomo caches UDP associations by source address. Keep the ephemeral ports
    // allocated so a later probe always triggers its own routing decision.
    let mut senders = Vec::new();
    let mut check_udp = |relay, host: &str, port, expected: &str| {
        senders.push(probe(relay, &log, host, port, expected));
    };
    for node in ["tcp-only", "Orbsi", "tcp-only"] {
        http.put(format!("http://{control}/proxies/{}", built.primary_group))
            .bearer_auth("test")
            .json(&json!({"name":node}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let expected = if node == "Orbsi" {
            "Orbsi-2[Orbsi]"
        } else {
            "REJECT"
        };
        for (host, port) in [
            ("api.openai.com", 443),
            ("chatgpt.com", 443),
            ("google.cn", dest),
            ("api.anthropic.com", dest),
            ("unknown.example.org", dest),
        ] {
            check_udp(relay, host, port, expected);
            if node == "Orbsi" {
                let n = proxy.recv(&mut packet).unwrap();
                assert!(n > host.len());
            }
        }
        check_udp(relay, "claude.ai", 443, "REJECT");
        check_udp(relay, "ad.qq.com", dest, "REJECT");
        assert!(direct.recv(&mut packet).is_err(), "unexpected direct UDP");
        for host in [
            "audit.lan",
            "audit.local",
            "www.baidu.com",
            "www.icloud.com",
            "audit-openai.example.cn",
            "cdnchatgpt.com",
            "chatgptboke.com",
            "openai-hub.com",
            "openai.wf",
            "openailab.com",
        ] {
            check_udp(relay, host, dest, "DIRECT");
            let n = direct.recv(&mut packet).unwrap();
            assert_eq!(&packet[..n], host.as_bytes());
        }
    }
    // A normal URL refresh can land while global mode is active. Do not send
    // any selector PUT after the reload: the very first datagram must use the node.
    let mut ordinary = cfg.clone();
    ordinary["mode"] = json!("global");
    let global_cfg = build_runtime_config(
        &source,
        &RuntimeConfigOptions {
            controller_addr: control.clone(),
            controller_secret: "test".into(),
            mode: ProxyMode::Global,
            tun_enable: true,
            ipv6: false,
            override_dns: false,
            selected_node: Some("Orbsi".into()),
            global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.into()),
            ..Default::default()
        },
    )
    .unwrap();
    let rendered: Value = serde_yaml_ng::from_str(&global_cfg.yaml).unwrap();
    ordinary["proxy-groups"] = rendered["proxy-groups"].clone();
    http.put(format!("http://{control}/configs?force=false"))
        .bearer_auth("test")
        .json(&json!({"payload":ordinary.to_string()}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let global: Value = http
        .get(format!("http://{control}/proxies/GLOBAL"))
        .bearer_auth("test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(global["now"], "Orbsi");
    // The global-mode log omits the nested node. The mock upstream below verifies delivery.
    check_udp(relay, "unknown.example.org", dest, "GLOBAL");
    assert!(proxy.recv(&mut packet).unwrap() > 0);
    assert!(
        direct.recv(&mut packet).is_err(),
        "UDP escaped on global reload"
    );

    // Replace the node list in the running core. Keep the local DNS and mock
    // rule endpoints, with exactly the same disabled TUN and open SOCKS listener.
    use t_core::providers::{self, LocalFiles, ResolveMode};
    let source_server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/source", source_server.local_addr().unwrap());
    let port = upstream.local_addr().unwrap().port();
    let serve = tokio::spawn(async move {
        let (mut socket, _) = source_server.accept().await.unwrap();
        let mut buf = [0; 1024];
        assert!(socket.read(&mut buf).await.unwrap() > 0);
        let body =
            format!("proxies: [{{name: remote, type: http, server: 127.0.0.1, port: {port}}}]");
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    fs::write(
        dir.join("extra.yaml"),
        "proxies: [{name: local, type: http, server: 127.0.0.1, port: 1}]",
    )
    .unwrap();
    let raw = format!(
        r#"
proxy-providers:
  feed: {{type: http, url: "{url}", interval: 60}}
  disk: {{type: file, path: extra.yaml, interval: 5}}
  embedded:
    type: inline
    payload: [{{name: datagrams, type: ss, server: 127.0.0.1, port: {}, cipher: aes-128-gcm, password: fixture, udp: true}}]
proxy-groups:
  - {{name: regions, type: select, use: [feed,disk,embedded]}}
"#,
        proxy.local_addr().unwrap().port()
    );
    let initial = providers::resolve(
        &raw,
        None,
        LocalFiles::Directory(dir),
        ResolveMode::Import,
        100,
    )
    .await
    .unwrap();
    serve.await.unwrap();
    fs::write(
        dir.join("extra.yaml"),
        "proxies: [{name: refreshed, type: http, server: 127.0.0.1, port: 1}]",
    )
    .unwrap();
    let refreshed = providers::resolve(
        &initial.saved,
        None,
        LocalFiles::Directory(dir),
        ResolveMode::Providers,
        105,
    )
    .await
    .unwrap();
    for (profile, disk) in [(initial, "local"), (refreshed, "refreshed")] {
        let built = build_runtime_config(
            &profile.parsed.normalized_yaml,
            &RuntimeConfigOptions {
                controller_addr: control.clone(),
                controller_secret: "test".into(),
                mode: ProxyMode::Rule,
                override_dns: false,
                ipv6: false,
                tun_enable: true,
                selected_node: Some("remote".into()),
                global_rules_yaml: Some(DEFAULT_GLOBAL_RULES_YAML.into()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut fresh: Value = serde_yaml_ng::from_str(&built.yaml).unwrap();
        for k in ["tun", "mixed-port", "dns", "log-level", "rule-providers"] {
            fresh[k] = cfg[k].clone();
        }
        http.put(format!("http://{control}/configs?force=false"))
            .bearer_auth("test")
            .json(&json!({"payload":fresh.to_string()}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let group: Value = http
            .get(format!("http://{control}/proxies/Orbsi"))
            .bearer_auth("test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(group["all"], json!(["remote", disk, "datagrams"]));
        assert_eq!(group["now"], "remote");
        let global: Value = http
            .get(format!("http://{control}/proxies/GLOBAL"))
            .bearer_auth("test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(global["now"], "remote");
        check_udp(relay, "chatgpt.com", 443, "REJECT");
        tokio::time::timeout(Duration::from_secs(4), check_tcp(mixed, &upstream))
            .await
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            check_provider_delay(&http, &control, &upstream),
        )
        .await
        .unwrap();
        for group in ["Orbsi", "GLOBAL"] {
            http.put(format!("http://{control}/proxies/{group}"))
                .bearer_auth("test")
                .json(&json!({"name":"datagrams"}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }
        check_udp(relay, "api.openai.com", dest, "Orbsi[datagrams]");
        assert!(proxy.recv(&mut packet).unwrap() > 0);
        eprintln!("Provider reload: {disk}, TCP, delay, switch and UDP verified");
    }
}

async fn check_provider_delay(
    http: &reqwest::Client,
    control: &str,
    upstream: &tokio::net::TcpListener,
) {
    let req = http
        .get(format!("http://{control}/proxies/remote/delay"))
        .query(&[
            ("url", "http://probe.example.org:18443/ping"),
            ("timeout", "3000"),
        ])
        .bearer_auth("test")
        .send();
    let serve = async {
        let (socket, _) = upstream.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        for prefix in ["CONNECT probe.example.org:18443 ", "HEAD /ping "] {
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert!(line.starts_with(prefix), "{line}");
            while line != "\r\n" {
                line.clear();
                assert!(socket.read_line(&mut line).await.unwrap() > 0);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            let response = if prefix.starts_with("CONNECT") {
                "HTTP/1.1 200 Connection Established\r\n\r\n"
            } else {
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
            };
            socket
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        }
    };
    let (result, _) = tokio::join!(req, serve);
    let result: Value = result
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(result["delay"].as_u64().unwrap() > 0);
}
