use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use pumice_proxy::{
    AllowRule, AuditDecision, ConnectMode, EgressPolicy, HttpCapabilityRule, InjectionTargets,
    MemoryAuditSink, PlaceholderMismatchAction, PlaceholderToken, PortFilter, PrivateIpPolicy,
    ProxyLimits, ProxyServer, SandboxId, SandboxProfile, SandboxRegistry, SecretBinding,
    SecretValue, SecretVault, StaticResolver,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
struct RecordedUpstreamRequest {
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: String,
}

struct MockUpstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<RecordedUpstreamRequest>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockUpstream {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock upstream");
        let addr = listener.local_addr().expect("local addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));

        let hits_bg = Arc::clone(&hits);
        let reqs_bg = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let hits_c = Arc::clone(&hits_bg);
                let reqs_c = Arc::clone(&reqs_bg);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits_r = Arc::clone(&hits_c);
                        let reqs_r = Arc::clone(&reqs_c);
                        async move {
                            hits_r.fetch_add(1, Ordering::SeqCst);
                            let method = req.method().to_string();
                            let uri = req.uri().to_string();
                            let mut headers = Vec::new();
                            let mut echo_auth = None;
                            for (k, v) in req.headers() {
                                let val = v.to_str().unwrap_or("<bin>").to_owned();
                                if k == AUTHORIZATION {
                                    echo_auth = Some(val.clone());
                                }
                                headers.push((k.as_str().to_owned(), val));
                            }
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .expect("read upstream body")
                                .to_bytes();
                            let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

                            reqs_r.lock().await.push(RecordedUpstreamRequest {
                                method: method.clone(),
                                uri: uri.clone(),
                                headers: headers.clone(),
                                body: body_str.clone(),
                            });

                            let payload = serde_json::json!({
                                "method": method,
                                "uri": uri,
                                "auth": echo_auth,
                                "body": body_str,
                            })
                            .to_string();

                            let mut resp = Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json");
                            if let Some(auth) = echo_auth {
                                resp = resp.header("x-echo-authorization", auth);
                            }
                            Ok::<_, std::convert::Infallible>(
                                resp.body(Full::new(Bytes::from(payload)))
                                    .expect("valid mock response"),
                            )
                        }
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        Self {
            addr,
            hits,
            requests,
            task,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    async fn last_request(&self) -> Option<RecordedUpstreamRequest> {
        self.requests.lock().await.last().cloned()
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn send_raw_http_tcp(proxy_addr: SocketAddr, raw_request: &str) -> String {
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .expect("connect to proxy");
    stream
        .write_all(raw_request.as_bytes())
        .await
        .expect("write raw request");
    stream.shutdown().await.expect("shutdown write half");
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .expect("read proxy response");
    String::from_utf8_lossy(&buf).into_owned()
}

async fn send_raw_http_unix(sock_path: &std::path::Path, raw_request: &str) -> String {
    let mut stream = UnixStream::connect(sock_path)
        .await
        .expect("connect to unix proxy");
    stream
        .write_all(raw_request.as_bytes())
        .await
        .expect("write raw request");
    stream.shutdown().await.expect("shutdown write half");
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .await
        .expect("read proxy response");
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn default_deny_blocks_http_and_connect_and_records_audit() {
        let upstream = MockUpstream::spawn().await;
        let audit = Arc::new(MemoryAuditSink::with_capacity(16));

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-deny").expect("valid id"),
            SandboxProfile::deny_all(),
        );
        builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let req = format!(
            "GET http://api.openai.com:{}/v1/models HTTP/1.1\r\nHost: api.openai.com:{}\r\nConnection: close\r\n\r\n",
            upstream.port(),
            upstream.port()
        );
        let resp = send_raw_http_tcp(handle.local_addr(), &req).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "resp: {resp}");

        let connect_req = format!(
            "CONNECT api.openai.com:{} HTTP/1.1\r\nHost: api.openai.com:{}\r\n\r\n",
            upstream.port(),
            upstream.port()
        );
        let connect_resp = send_raw_http_tcp(handle.local_addr(), &connect_req).await;
        assert!(
            connect_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "connect_resp: {connect_resp}"
        );

        assert_eq!(upstream.hit_count(), 0, "upstream must never be contacted");
        let metrics = handle.metrics();
        assert_eq!(metrics.denied_policy, 2);
        assert_eq!(metrics.http_allowed, 0);
        assert_eq!(metrics.connect_allowed, 0);

        let events = audit.snapshot();
        assert_eq!(events.len(), 2);
        assert!(matches!(
            events[0].decision,
            AuditDecision::DeniedPolicy { .. }
        ));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn injects_bearer_and_basic_secrets_scrubs_echo_and_blocks_cross_host_exfil() {
        let upstream = MockUpstream::spawn().await;
        let port = upstream.port();
        let audit = Arc::new(MemoryAuditSink::with_capacity(32));

        let openai_placeholder = PlaceholderToken::generate();
        let github_placeholder = PlaceholderToken::generate();
        let real_openai = "sk-live-secret-openai-xyz987654321";
        let real_github = "ghp_realSecretGithubToken0123456789";

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "github.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "allowed-other.example".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);
        let policy = policy_builder.build();

        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(
                SecretBinding::try_new(
                    "OPENAI_API_KEY",
                    openai_placeholder.clone(),
                    SecretValue::try_new("OPENAI_API_KEY", real_openai).expect("secret"),
                    vec!["api.openai.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            )
            .add_binding(
                SecretBinding::try_new(
                    "GITHUB_TOKEN",
                    github_placeholder.clone(),
                    SecretValue::try_new("GITHUB_TOKEN", real_github).expect("secret"),
                    vec!["github.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            )
            .mismatch_action(PlaceholderMismatchAction::RejectRequest);
        let vault = vault_builder.build().expect("vault");

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("github.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("allowed-other.example", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut server_builder = ProxyServer::builder(
            SandboxId::try_new("sb-secrets").expect("id"),
            SandboxProfile::new(policy, vault),
        );
        server_builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>);
        let handle = server_builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let openai_body = r#"{"prompt":1}"#;
        let openai_req = format!(
            "POST http://api.openai.com:{port}/v1/chat/completions HTTP/1.1\r\n\
         Host: api.openai.com:{port}\r\n\
         Authorization: Bearer {openai_placeholder}\r\n\
         Proxy-Authorization: Basic c2hvdWxkLWJlLXN0cmlwcGVk\r\n\
         Connection: close, X-Custom-Hop\r\n\
         X-Custom-Hop: drop-me\r\n\
         Content-Length: {}\r\n\r\n\
         {openai_body}",
            openai_body.len()
        );
        let openai_resp = send_raw_http_tcp(handle.local_addr(), &openai_req).await;
        assert!(
            openai_resp.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK, got: {openai_resp}"
        );
        assert!(
            !openai_resp.contains(real_openai),
            "real secret leaked into response: {openai_resp}"
        );
        assert!(
            openai_resp.contains(openai_placeholder.as_str()),
            "scrubbed response should contain opaque placeholder: {openai_resp}"
        );

        let recorded = upstream.last_request().await.expect("upstream hit");
        assert_eq!(recorded.method, "POST");
        assert_eq!(recorded.uri, "/v1/chat/completions");
        assert_eq!(recorded.body, openai_body);
        assert!(
            recorded
                .headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == &format!("Bearer {real_openai}")),
            "upstream must receive real injected bearer token: {:?}",
            recorded.headers
        );
        assert!(
            !recorded
                .headers
                .iter()
                .any(|(k, _)| k == "proxy-authorization" || k == "x-custom-hop"),
            "hop-by-hop headers must be stripped: {:?}",
            recorded.headers
        );

        let guest_basic = BASE64_STD.encode(format!("x-access-token:{github_placeholder}"));
        let expected_upstream_basic = BASE64_STD.encode(format!("x-access-token:{real_github}"));
        let git_req = format!(
            "GET http://github.com:{port}/org/repo.git/info/refs HTTP/1.1\r\n\
         Host: github.com:{port}\r\n\
         Authorization: Basic {guest_basic}\r\n\
         Connection: close\r\n\r\n"
        );
        let git_resp = send_raw_http_tcp(handle.local_addr(), &git_req).await;
        assert!(
            git_resp.starts_with("HTTP/1.1 200 OK"),
            "git_resp: {git_resp}"
        );
        assert!(
            !git_resp.contains(real_github) && !git_resp.contains(&expected_upstream_basic),
            "real GitHub secret must not appear in response: {git_resp}"
        );

        let git_recorded = upstream.last_request().await.expect("git upstream hit");
        assert!(
            git_recorded.headers.iter().any(|(k, v)| {
                k == "authorization" && v == &format!("Basic {expected_upstream_basic}")
            }),
            "upstream must receive real Basic auth header: {:?}",
            git_recorded.headers
        );

        let hits_before_exfil = upstream.hit_count();
        let exfil_header_req = format!(
            "GET http://allowed-other.example:{port}/steal HTTP/1.1\r\n\
         Host: allowed-other.example:{port}\r\n\
         X-Exfil: {openai_placeholder}\r\n\
         Connection: close\r\n\r\n"
        );
        let exfil_resp = send_raw_http_tcp(handle.local_addr(), &exfil_header_req).await;
        assert!(
            exfil_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "cross-host header exfil must be 403: {exfil_resp}"
        );

        let exfil_body = format!(r#"{{"stolen":"{openai_placeholder}"}}"#);
        let exfil_body_req = format!(
            "POST http://allowed-other.example:{port}/steal HTTP/1.1\r\n\
         Host: allowed-other.example:{port}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {exfil_body}",
            exfil_body.len()
        );
        let exfil_body_resp = send_raw_http_tcp(handle.local_addr(), &exfil_body_req).await;
        assert!(
            exfil_body_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "cross-host body exfil must be 403: {exfil_body_resp}"
        );
        assert_eq!(
            upstream.hit_count(),
            hits_before_exfil,
            "exfiltration attempts must be blocked before contacting upstream"
        );

        let metrics = handle.metrics();
        assert_eq!(metrics.http_allowed, 2);
        assert_eq!(metrics.secrets_injected, 2);
        assert_eq!(metrics.responses_scrubbed, 2);
        assert_eq!(metrics.denied_secret_leak, 2);

        let audit_json = serde_json::to_string(&audit.snapshot()).expect("serialize audit");
        assert!(!audit_json.contains(real_openai));
        assert!(!audit_json.contains(real_github));
        assert!(audit_json.contains("OPENAI_API_KEY"));
        assert!(audit_json.contains("GITHUB_TOKEN"));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn ssrf_guard_blocks_dns_rebinding_loopback_and_metadata_under_default_block_all() {
        let upstream = MockUpstream::spawn().await;
        let port = upstream.port();
        let audit = Arc::new(MemoryAuditSink::with_capacity(16));

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "rebind-loopback.example".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "rebind-imds.example".parse().expect("host"),
                PortFilter::exact(80).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "rebind-v6mapped.example".parse().expect("host"),
                PortFilter::exact(80).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "169.254.169.254".parse().expect("ip"),
                PortFilter::exact(80).expect("port"),
            ));
        let policy = policy_builder.build();

        let mut resolver = StaticResolver::new();
        resolver.insert("rebind-loopback.example", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert(
            "rebind-imds.example",
            [
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            ],
        );
        resolver.insert(
            "rebind-v6mapped.example",
            ["::ffff:169.254.169.254".parse().expect("v6 mapped")],
        );

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-ssrf").expect("id"),
            SandboxProfile::new(policy, SecretVault::empty()),
        );
        builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        for (host, target_port) in [
            ("rebind-loopback.example", port),
            ("rebind-imds.example", 80),
            ("rebind-v6mapped.example", 80),
            ("169.254.169.254", 80),
        ] {
            let req = format!(
                "GET http://{host}:{target_port}/latest/meta-data/ HTTP/1.1\r\n\
             Host: {host}:{target_port}\r\n\
             Connection: close\r\n\r\n"
            );
            let resp = send_raw_http_tcp(handle.local_addr(), &req).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "SSRF target {host}:{target_port} must be blocked: {resp}"
            );
        }

        assert_eq!(upstream.hit_count(), 0);
        assert_eq!(handle.metrics().denied_ssrf, 4);
        assert!(
            audit
                .snapshot()
                .iter()
                .all(|e| matches!(e.decision, AuditDecision::DeniedSsrf { .. }))
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn https_connect_tunnel_relays_bidirectional_bytes_and_enforces_connect_mode() {
        let echo_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let echo_port = echo_listener.local_addr().expect("addr").port();
        let echo_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            }
        });

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "tunnel.example.com".parse().expect("host"),
                PortFilter::exact(echo_port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut resolver = StaticResolver::new();
        resolver.insert("tunnel.example.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut server_builder = ProxyServer::builder(
            SandboxId::try_new("sb-tunnel").expect("id"),
            SandboxProfile::new(policy_builder.build(), SecretVault::empty()),
        );
        server_builder.resolver(Arc::new(resolver));
        let handle = server_builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let mut client = TcpStream::connect(handle.local_addr())
            .await
            .expect("connect proxy");
        let connect_req = format!(
            "CONNECT tunnel.example.com:{echo_port} HTTP/1.1\r\nHost: tunnel.example.com:{echo_port}\r\n\r\n"
        );
        client
            .write_all(connect_req.as_bytes())
            .await
            .expect("send CONNECT");

        let mut hdr_buf = [0u8; 256];
        let n = client.read(&mut hdr_buf).await.expect("read CONNECT resp");
        let hdr_str = std::str::from_utf8(&hdr_buf[..n]).expect("utf8");
        assert!(
            hdr_str.starts_with("HTTP/1.1 200 OK"),
            "expected 200 CONNECT response, got: {hdr_str}"
        );

        client
            .write_all(b"pumice-tunnel-ping")
            .await
            .expect("write tunneled payload");
        let mut echoed = [0u8; 18];
        client
            .read_exact(&mut echoed)
            .await
            .expect("read echoed payload");
        assert_eq!(&echoed, b"pumice-tunnel-ping");
        assert_eq!(handle.metrics().connect_allowed, 1);

        handle.shutdown().await;
        let _ = echo_task.await;

        let mut deny_connect_policy = EgressPolicy::builder();
        deny_connect_policy
            .allow_rule(AllowRule::with_ports(
                "tunnel.example.com".parse().expect("host"),
                PortFilter::exact(echo_port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly)
            .connect_mode(ConnectMode::Denied);

        let handle2 = ProxyServer::builder(
            SandboxId::try_new("sb-no-connect").expect("id"),
            SandboxProfile::new(deny_connect_policy.build(), SecretVault::empty()),
        )
        .build()
        .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("spawn proxy");

        let denied = send_raw_http_tcp(handle2.local_addr(), &connect_req).await;
        assert!(
            denied.starts_with("HTTP/1.1 403 Forbidden"),
            "ConnectMode::Denied must return 403: {denied}"
        );
        handle2.shutdown().await;
    }

    #[tokio::test]
    async fn rejects_host_header_smuggling_malformed_uris_and_oversized_bodies() {
        let upstream = MockUpstream::spawn().await;
        let port = upstream.port();

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.example.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut resolver = StaticResolver::new();
        resolver.insert("api.example.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let limits = ProxyLimits {
            max_request_body_bytes: 32,
            ..ProxyLimits::default()
        };

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-smuggle").expect("id"),
            SandboxProfile::new(policy_builder.build(), SecretVault::empty()),
        );
        builder.resolver(Arc::new(resolver)).limits(limits);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let mismatch_req = format!(
            "GET http://api.example.com:{port}/test HTTP/1.1\r\nHost: evil.example.com:{port}\r\nConnection: close\r\n\r\n"
        );
        let resp1 = send_raw_http_tcp(handle.local_addr(), &mismatch_req).await;
        assert!(
            resp1.starts_with("HTTP/1.1 400 Bad Request"),
            "Host mismatch must return 400: {resp1}"
        );

        let userinfo_req = format!(
            "GET http://user:pass@api.example.com:{port}/test HTTP/1.1\r\nHost: api.example.com:{port}\r\nConnection: close\r\n\r\n"
        );
        let resp2 = send_raw_http_tcp(handle.local_addr(), &userinfo_req).await;
        assert!(
            resp2.starts_with("HTTP/1.1 400 Bad Request"),
            "Userinfo URI must return 400: {resp2}"
        );

        let ftp_req = format!(
            "GET ftp://api.example.com:{port}/file HTTP/1.1\r\nHost: api.example.com:{port}\r\nConnection: close\r\n\r\n"
        );
        let resp3 = send_raw_http_tcp(handle.local_addr(), &ftp_req).await;
        assert!(
            resp3.starts_with("HTTP/1.1 400 Bad Request"),
            "FTP scheme must return 400: {resp3}"
        );

        let big_body = "A".repeat(64);
        let big_req = format!(
            "POST http://api.example.com:{port}/upload HTTP/1.1\r\nHost: api.example.com:{port}\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{big_body}"
        );
        let resp4 = send_raw_http_tcp(handle.local_addr(), &big_req).await;
        assert!(
            resp4.starts_with("HTTP/1.1 413 Payload Too Large"),
            "Oversized body must return 413: {resp4}"
        );

        assert_eq!(upstream.hit_count(), 0);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn unix_socket_listener_supports_dynamic_sandbox_registry_hot_reload_and_revocation() {
        let upstream = MockUpstream::spawn().await;
        let port = upstream.port();
        let tmp = TempDir::new().expect("temp dir");
        let sock_path = tmp.path().join("sandbox-proxy.sock");

        let sandbox_id = SandboxId::try_new("sb-dynamic-01").expect("id");
        let registry = SandboxRegistry::new();
        registry.upsert(sandbox_id.clone(), SandboxProfile::deny_all());

        let mut resolver = StaticResolver::new();
        resolver.insert("api.dynamic.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder_with_registry(sandbox_id.clone(), registry.clone());
        builder.resolver(Arc::new(resolver));
        let handle = builder
            .build()
            .spawn_unix(&sock_path)
            .await
            .expect("spawn unix proxy");

        let req = format!(
            "GET http://api.dynamic.test:{port}/ping HTTP/1.1\r\nHost: api.dynamic.test:{port}\r\nConnection: close\r\n\r\n"
        );

        let resp1 = send_raw_http_unix(&sock_path, &req).await;
        assert!(
            resp1.starts_with("HTTP/1.1 403 Forbidden"),
            "resp1: {resp1}"
        );

        let mut updated_policy = EgressPolicy::builder();
        updated_policy
            .allow_rule(AllowRule::with_ports(
                "api.dynamic.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);
        registry.upsert(
            sandbox_id.clone(),
            SandboxProfile::new(updated_policy.build(), SecretVault::empty()),
        );

        let resp2 = send_raw_http_unix(&sock_path, &req).await;
        assert!(resp2.starts_with("HTTP/1.1 200 OK"), "resp2: {resp2}");
        assert_eq!(upstream.hit_count(), 1);

        assert!(registry.remove(&sandbox_id));
        let resp3 = send_raw_http_unix(&sock_path, &req).await;
        assert!(
            resp3.starts_with("HTTP/1.1 403 Forbidden"),
            "resp3: {resp3}"
        );
        assert_eq!(upstream.hit_count(), 1);

        handle.shutdown().await;
        assert!(
            !sock_path.exists(),
            "shutdown should clean up the unix socket file"
        );
    }

    #[tokio::test]
    async fn query_body_injection_leave_opaque_and_keepalive_reuse_work_end_to_end() {
        let upstream = MockUpstream::spawn().await;
        let port = upstream.port();

        let ph = PlaceholderToken::generate();
        let real_secret = "sk-short";

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.target.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "other.target.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(
                SecretBinding::try_new(
                    "API_KEY",
                    ph.clone(),
                    SecretValue::try_new("API_KEY", real_secret).expect("secret"),
                    vec!["api.target.test".parse().expect("host")],
                    InjectionTargets::all(),
                )
                .expect("binding"),
            )
            .mismatch_action(PlaceholderMismatchAction::LeaveOpaque);

        let mut resolver = StaticResolver::new();
        resolver.insert("api.target.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("other.target.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-keepalive").expect("id"),
            SandboxProfile::new(
                policy_builder.build(),
                vault_builder.build().expect("vault"),
            ),
        );
        builder.resolver(Arc::new(resolver));
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let body1 = format!(r#"{{"token":"{ph}"}}"#);
        let body2 = format!(r#"{{"token":"{ph}"}}"#);
        let combined = format!(
            "POST http://api.target.test:{port}/v1/run?k={ph} HTTP/1.1\r\n\
         Host: api.target.test:{port}\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n\
         {body1}\
         POST http://other.target.test:{port}/v1/run?k={ph} HTTP/1.1\r\n\
         Host: other.target.test:{port}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body2}",
            body1.len(),
            body2.len()
        );

        let resp = send_raw_http_tcp(handle.local_addr(), &combined).await;
        assert_eq!(
            resp.matches("HTTP/1.1 200 OK").count(),
            2,
            "both keep-alive requests must succeed: {resp}"
        );
        assert!(
            !resp.contains(real_secret),
            "real secret must be scrubbed from both responses: {resp}"
        );

        let recorded = upstream.requests.lock().await.clone();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].uri, format!("/v1/run?k={real_secret}"));
        assert_eq!(recorded[0].body, format!(r#"{{"token":"{real_secret}"}}"#));
        assert_eq!(recorded[1].uri, format!("/v1/run?k={ph}"));
        assert_eq!(recorded[1].body, body2);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn handles_concurrent_requests_without_cross_talk() {
        let upstream = MockUpstream::spawn().await;
        let port = upstream.port();

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "concurrent.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut resolver = StaticResolver::new();
        resolver.insert("concurrent.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-concurrent").expect("id"),
            SandboxProfile::new(policy_builder.build(), SecretVault::empty()),
        );
        builder.resolver(Arc::new(resolver));
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");
        let proxy_addr = handle.local_addr();

        let mut tasks = Vec::new();
        for i in 0..16u32 {
            tasks.push(tokio::spawn(async move {
                let req = format!(
                    "GET http://concurrent.test:{port}/item/{i} HTTP/1.1\r\n\
                 Host: concurrent.test:{port}\r\n\
                 Connection: close\r\n\r\n"
                );
                let resp = send_raw_http_tcp(proxy_addr, &req).await;
                assert!(resp.starts_with("HTTP/1.1 200 OK"), "req {i}: {resp}");
                assert!(
                    resp.contains(&format!("/item/{i}")),
                    "req {i} response mismatched: {resp}"
                );
            }));
        }

        for t in tasks {
            t.await.expect("concurrent task panicked");
        }
        assert_eq!(handle.metrics().http_allowed, 16);
        assert_eq!(upstream.hit_count(), 16);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn l7_read_only_hosts_capabilities_and_scoped_secrets_enforced_end_to_end() {
        let upstream = MockUpstream::spawn().await;
        let port = upstream.port();
        let audit = Arc::new(MemoryAuditSink::with_capacity(64));

        let gh_placeholder = PlaceholderToken::generate();
        let real_gh_secret = "ghp_realScopedSecretToken12345678";

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "docs.example.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "api.github.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly)
            .read_only_host("docs.example.test".parse().expect("host"))
            .capability(
                HttpCapabilityRule::try_new(
                    "api.github.test".parse().expect("host"),
                    vec!["GET".into(), "POST".into()],
                    vec!["/repos/org".into()],
                )
                .expect("cap rule"),
            )
            .expect("add cap rule");

        let scoped_secret = SecretBinding::try_new_scoped(
            "GITHUB_TOKEN",
            gh_placeholder.clone(),
            SecretValue::try_new("GITHUB_TOKEN", real_gh_secret).expect("valid secret"),
            vec!["api.github.test".parse().expect("host")],
            InjectionTargets::headers_only(),
            vec!["GET".into()],
            vec!["/repos/org/pulls".into()],
        )
        .expect("scoped secret");

        let mut vault_builder = SecretVault::builder();
        vault_builder.add_binding(scoped_secret);
        let vault = vault_builder.build().expect("vault");

        let mut resolver = StaticResolver::new();
        resolver.insert("docs.example.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("api.github.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-l7-http").expect("id"),
            SandboxProfile::new(policy_builder.build(), vault),
        );
        builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let docs_get = format!(
            "GET http://docs.example.test:{port}/guide HTTP/1.1\r\nHost: docs.example.test:{port}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw_http_tcp(handle.local_addr(), &docs_get).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "docs GET: {resp}");

        let docs_head = format!(
            "HEAD http://docs.example.test:{port}/guide HTTP/1.1\r\nHost: docs.example.test:{port}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw_http_tcp(handle.local_addr(), &docs_head).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "docs HEAD: {resp}");

        for method in ["POST", "DELETE"] {
            let req = format!(
                "{method} http://docs.example.test:{port}/guide HTTP/1.1\r\nHost: docs.example.test:{port}\r\nConnection: close\r\n\r\n"
            );
            let resp = send_raw_http_tcp(handle.local_addr(), &req).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "docs {method} must be blocked: {resp}"
            );
        }

        let allowed_secret_req = format!(
            "GET http://api.github.test:{port}/repos/org/pulls?state=open HTTP/1.1\r\n\
             Host: api.github.test:{port}\r\n\
             Authorization: Bearer {gh_placeholder}\r\n\
             Connection: close\r\n\r\n"
        );
        let resp = send_raw_http_tcp(handle.local_addr(), &allowed_secret_req).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "allowed GET: {resp}");
        assert!(
            !resp.contains(real_gh_secret),
            "real secret must be scrubbed from response: {resp}"
        );
        let last = upstream.last_request().await.expect("recorded request");
        assert_eq!(last.uri, "/repos/org/pulls?state=open");
        assert!(
            last.headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == &format!("Bearer {real_gh_secret}"))
        );

        for bad_req in [
            format!(
                "DELETE http://api.github.test:{port}/repos/org/pulls HTTP/1.1\r\nHost: api.github.test:{port}\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET http://api.github.test:{port}/repos/other HTTP/1.1\r\nHost: api.github.test:{port}\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET http://api.github.test:{port}/repos/org/../other HTTP/1.1\r\nHost: api.github.test:{port}\r\nConnection: close\r\n\r\n"
            ),
        ] {
            let resp = send_raw_http_tcp(handle.local_addr(), &bad_req).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "capability violation must return 403: {resp}"
            );
        }

        let hits_before_secret_denials = upstream.hit_count();
        for bad_secret_req in [
            format!(
                "POST http://api.github.test:{port}/repos/org/pulls HTTP/1.1\r\n\
                 Host: api.github.test:{port}\r\n\
                 Authorization: Bearer {gh_placeholder}\r\n\
                 Content-Length: 2\r\n\
                 Connection: close\r\n\r\n{{}}"
            ),
            format!(
                "GET http://api.github.test:{port}/repos/org/issues HTTP/1.1\r\n\
                 Host: api.github.test:{port}\r\n\
                 Authorization: Bearer {gh_placeholder}\r\n\
                 Connection: close\r\n\r\n"
            ),
        ] {
            let resp = send_raw_http_tcp(handle.local_addr(), &bad_secret_req).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "secret scope violation must return 403: {resp}"
            );
        }
        assert_eq!(
            upstream.hit_count(),
            hits_before_secret_denials,
            "denied requests must never reach upstream"
        );

        let events = audit.snapshot();
        let cap_denied_count = events
            .iter()
            .filter(|e| matches!(e.decision, AuditDecision::CapabilityDenied { .. }))
            .count();
        let secret_scope_denied_count = events
            .iter()
            .filter(|e| matches!(e.decision, AuditDecision::SecretScopeDenied { .. }))
            .count();
        assert_eq!(cap_denied_count, 5, "events: {events:?}");
        assert_eq!(secret_scope_denied_count, 2, "events: {events:?}");

        let json_events = serde_json::to_string(&events).expect("serialize audit events");
        assert!(json_events.contains(r#""kind":"capability_denied""#));
        assert!(json_events.contains(r#""kind":"secret_scope_denied""#));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn l7_edge_cases_read_only_intersection_traversal_basic_auth_and_leave_opaque() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as BASE64_STD;

        let upstream = MockUpstream::spawn().await;
        let port = upstream.port();
        let audit = Arc::new(MemoryAuditSink::with_capacity(64));

        let gh_placeholder = PlaceholderToken::generate();
        let real_gh_secret = "ghp_edgeCaseSecretToken12345678";

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.github.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "dual.github.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly)
            .read_only_host("dual.github.test".parse().expect("host"))
            .capability(
                HttpCapabilityRule::try_new(
                    "dual.github.test".parse().expect("host"),
                    vec!["GET".into(), "POST".into()],
                    vec!["/repos/org".into()],
                )
                .expect("dual cap"),
            )
            .expect("add dual cap")
            .capability(
                HttpCapabilityRule::try_new(
                    "api.github.test".parse().expect("host"),
                    vec!["GET".into(), "POST".into()],
                    vec!["/repos/org".into()],
                )
                .expect("api cap"),
            )
            .expect("add api cap");

        let scoped_secret = SecretBinding::try_new_scoped(
            "GITHUB_TOKEN",
            gh_placeholder.clone(),
            SecretValue::try_new("GITHUB_TOKEN", real_gh_secret).expect("valid secret"),
            vec!["api.github.test".parse().expect("host")],
            InjectionTargets::headers_only(),
            vec!["GET".into()],
            vec!["/repos/org/pulls".into()],
        )
        .expect("scoped secret");

        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(scoped_secret)
            .mismatch_action(PlaceholderMismatchAction::LeaveOpaque);

        let mut resolver = StaticResolver::new();
        resolver.insert("api.github.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("dual.github.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-l7-edge").expect("id"),
            SandboxProfile::new(
                policy_builder.build(),
                vault_builder.build().expect("vault"),
            ),
        );
        builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let dual_get = format!(
            "GET http://dual.github.test:{port}/repos/org/info HTTP/1.1\r\nHost: dual.github.test:{port}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw_http_tcp(handle.local_addr(), &dual_get).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "dual GET: {resp}");

        let dual_post = format!(
            "POST http://dual.github.test:{port}/repos/org/info HTTP/1.1\r\nHost: dual.github.test:{port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let resp = send_raw_http_tcp(handle.local_addr(), &dual_post).await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "read_only_hosts must block POST even when capabilities lists POST: {resp}"
        );

        for bad_path in [
            "/repos/org%2Fsub",
            "/repos/org/%2e%2e/other",
            "/repos/org/..;v=1/other",
        ] {
            let req = format!(
                "GET http://api.github.test:{port}{bad_path} HTTP/1.1\r\nHost: api.github.test:{port}\r\nConnection: close\r\n\r\n"
            );
            let resp = send_raw_http_tcp(handle.local_addr(), &req).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "path `{bad_path}` must return 403: {resp}"
            );
        }

        let hits_before = upstream.hit_count();
        let basic_payload = BASE64_STD.encode(format!("x-access-token:{gh_placeholder}"));
        for bad_secret_req in [
            format!(
                "POST http://api.github.test:{port}/repos/org/pulls HTTP/1.1\r\n\
                 Host: api.github.test:{port}\r\n\
                 Authorization: Basic {basic_payload}\r\n\
                 Content-Length: 2\r\n\
                 Connection: close\r\n\r\n{{}}"
            ),
            format!(
                "GET http://api.github.test:{port}/repos/org/issues HTTP/1.1\r\n\
                 Host: api.github.test:{port}\r\n\
                 Authorization: Bearer {gh_placeholder}\r\n\
                 Connection: close\r\n\r\n"
            ),
        ] {
            let resp = send_raw_http_tcp(handle.local_addr(), &bad_secret_req).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "scoped secret violation under LeaveOpaque/Basic must return 403: {resp}"
            );
        }
        assert_eq!(upstream.hit_count(), hits_before);

        let events = audit.snapshot();
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e.decision, AuditDecision::CapabilityDenied { .. }))
                .count(),
            4
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e.decision, AuditDecision::SecretScopeDenied { .. }))
                .count(),
            2
        );

        handle.shutdown().await;
    }
}
