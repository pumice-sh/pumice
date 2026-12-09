use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, LOCATION};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use pumice_proxy::{
    AllowRule, EgressPolicy, InjectionTargets, PlaceholderToken, PortFilter, PrivateIpPolicy,
    ProxyLimits, ProxyServer, SandboxId, SandboxProfile, SandboxRegistry, SecretBinding,
    SecretValue, SecretVault, StaticResolver, resolve_and_validate,
};
use tempfile::{NamedTempFile, TempDir};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};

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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn allow_explicit_cidrs_blocks_domain_dns_rebinding_and_embedded_ipv6_metadata() {
        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_spec("10.10.0.0/16:8080")
            .expect("valid private CIDR")
            .allow_spec("attacker.example.com:8080")
            .expect("valid domain")
            .allow_spec("64:ff9b::/96")
            .expect("valid NAT64 CIDR")
            .allow_spec("2002::/16")
            .expect("valid 6to4 CIDR")
            .private_ip_policy(PrivateIpPolicy::AllowExplicitCidrs);
        let policy = policy_builder.build();

        let mut resolver = StaticResolver::new();
        resolver.insert(
            "attacker.example.com",
            [IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5))],
        );

        let rebind_err = resolve_and_validate(&resolver, &policy, "attacker.example.com", 8080)
            .await
            .expect_err("domain-resolved private IP must be blocked under AllowExplicitCidrs");
        assert!(
            matches!(
                rebind_err,
                pumice_proxy::ValidationError::SsrfBlocked { .. }
            ),
            "expected SsrfBlocked, got {rebind_err:?}"
        );

        let direct = resolve_and_validate(&resolver, &policy, "10.10.1.5", 8080)
            .await
            .expect("direct IP in explicit CIDR should be allowed");
        assert_eq!(direct.len(), 1);

        assert!(
            matches!(
                policy.evaluate_host("[64:ff9b::169.254.169.254]", 80),
                pumice_proxy::PolicyDecision::DenySsrf { .. }
            ),
            "NAT64-wrapped cloud metadata must be blocked unless exact /128"
        );
        assert!(
            matches!(
                policy.evaluate_host("[2002:a9fe:a9fe::1]", 80),
                pumice_proxy::PolicyDecision::DenySsrf { .. }
            ),
            "6to4-wrapped cloud metadata must be blocked unless exact /128"
        );
    }

    #[tokio::test]
    async fn connect_tunnel_holds_concurrency_permit_until_closed() {
        let echo_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let echo_port = echo_listener.local_addr().expect("addr").port();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "tunnel.test".parse().expect("host"),
                PortFilter::exact(echo_port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut resolver = StaticResolver::new();
        resolver.insert("tunnel.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let limits = ProxyLimits {
            max_concurrent_connections: 1,
            tunnel_idle_timeout: Duration::from_secs(10),
            ..ProxyLimits::default()
        };

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-conn-limit").expect("id"),
            SandboxProfile::new(policy_builder.build(), SecretVault::empty()),
        );
        builder.resolver(Arc::new(resolver)).limits(limits);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let mut c1 = TcpStream::connect(handle.local_addr())
            .await
            .expect("connect 1");
        let req = format!(
            "CONNECT tunnel.test:{echo_port} HTTP/1.1\r\nHost: tunnel.test:{echo_port}\r\n\r\n"
        );
        c1.write_all(req.as_bytes()).await.expect("write 1");
        let mut hdr = [0u8; 128];
        let n = c1.read(&mut hdr).await.expect("read 1");
        assert!(
            std::str::from_utf8(&hdr[..n])
                .expect("utf8")
                .starts_with("HTTP/1.1 200 OK")
        );

        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut c2 = TcpStream::connect(handle.local_addr())
            .await
            .expect("connect 2");
        let _ = c2.write_all(req.as_bytes()).await;
        let mut buf2 = Vec::new();
        let read2 = tokio::time::timeout(Duration::from_millis(500), c2.read_to_end(&mut buf2))
            .await
            .expect("second connection should be dropped promptly");
        assert!(
            read2.is_err() || buf2.is_empty(),
            "second CONNECT must be rejected when max_concurrent_connections=1, got: {:?}",
            String::from_utf8_lossy(&buf2)
        );

        drop(c1);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut c3 = TcpStream::connect(handle.local_addr())
            .await
            .expect("connect 3");
        c3.write_all(req.as_bytes()).await.expect("write 3");
        let n3 = c3.read(&mut hdr).await.expect("read 3");
        assert!(
            std::str::from_utf8(&hdr[..n3])
                .expect("utf8")
                .starts_with("HTTP/1.1 200 OK"),
            "third CONNECT should succeed after tunnel #1 closed"
        );

        drop(c3);
        handle.shutdown().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn connect_tunnel_idle_timeout_allows_active_stream_and_closes_when_idle() {
        let echo_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo server");
        let echo_port = echo_listener.local_addr().expect("addr").port();
        let echo_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        });

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "idle.test".parse().expect("host"),
                PortFilter::exact(echo_port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut resolver = StaticResolver::new();
        resolver.insert("idle.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let limits = ProxyLimits {
            tunnel_idle_timeout: Duration::from_millis(250),
            ..ProxyLimits::default()
        };

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-idle").expect("id"),
            SandboxProfile::new(policy_builder.build(), SecretVault::empty()),
        );
        builder.resolver(Arc::new(resolver)).limits(limits);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let mut client = TcpStream::connect(handle.local_addr())
            .await
            .expect("connect");
        let req = format!(
            "CONNECT idle.test:{echo_port} HTTP/1.1\r\nHost: idle.test:{echo_port}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.expect("write");
        let mut hdr = [0u8; 128];
        let n = client.read(&mut hdr).await.expect("read hdr");
        assert!(
            std::str::from_utf8(&hdr[..n])
                .expect("utf8")
                .starts_with("HTTP/1.1 200 OK")
        );

        for i in 0..4u8 {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let msg = [b'p', b'i', b'n', b'g', b'0' + i];
            client
                .write_all(&msg)
                .await
                .expect("active write should succeed");
            let mut reply = [0u8; 5];
            client
                .read_exact(&mut reply)
                .await
                .expect("active tunnel must stay open past 1x idle timeout");
            assert_eq!(reply, msg);
        }

        let mut eof_buf = [0u8; 16];
        let closed = tokio::time::timeout(Duration::from_secs(2), client.read(&mut eof_buf))
            .await
            .expect("idle tunnel should close within timeout");
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "expected EOF/close after idle timeout, got {closed:?}"
        );

        handle.shutdown().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn preserves_head_204_semantics_and_scrubs_302_redirect_location() {
        let special_secret = "sk/live+key=123&end";
        let placeholder = PlaceholderToken::generate();

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock upstream");
        let port = listener.local_addr().expect("addr").port();
        let secret_copy = special_secret.to_owned();
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let sec = secret_copy.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let sec_r = sec.clone();
                        async move {
                            let resp = match (req.method(), req.uri().path()) {
                                (&Method::HEAD, "/artifact") => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_LENGTH, "1048576")
                                    .header(CONTENT_TYPE, "application/octet-stream")
                                    .body(Full::new(Bytes::new()))
                                    .expect("HEAD resp"),
                                (_, "/empty") => Response::builder()
                                    .status(StatusCode::NO_CONTENT)
                                    .body(Full::new(Bytes::new()))
                                    .expect("204 resp"),
                                (_, "/redirect") => Response::builder()
                                    .status(StatusCode::FOUND)
                                    .header(
                                        LOCATION,
                                        format!(
                                            "https://other.example/cb?raw={sec_r}&enc=sk%2Flive%2Bkey%3D123%26end"
                                        ),
                                    )
                                    .header(
                                        "x-echo-basic",
                                        format!(
                                            "Basic {}",
                                            BASE64_STD.encode(format!("user:{sec_r}"))
                                        ),
                                    )
                                    .body(Full::new(Bytes::from_static(b"redirecting")))
                                    .expect("302 resp"),
                                _ => Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .expect("404 resp"),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "proto.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut vault_builder = SecretVault::builder();
        vault_builder.add_binding(
            SecretBinding::try_new(
                "SPECIAL_KEY",
                placeholder.clone(),
                SecretValue::try_new("SPECIAL_KEY", special_secret).expect("secret"),
                vec!["proto.test".parse().expect("host")],
                InjectionTargets::headers_only(),
            )
            .expect("binding"),
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("proto.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-proto").expect("id"),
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

        let head_req = format!(
            "HEAD http://proto.test:{port}/artifact HTTP/1.1\r\nHost: proto.test:{port}\r\nConnection: close\r\n\r\n"
        );
        let head_resp = send_raw_http_tcp(handle.local_addr(), &head_req).await;
        assert!(
            head_resp.starts_with("HTTP/1.1 200 OK"),
            "head: {head_resp}"
        );
        assert!(
            head_resp
                .to_ascii_lowercase()
                .contains("content-length: 1048576"),
            "HEAD response must preserve upstream Content-Length: {head_resp}"
        );

        let empty_req = format!(
            "DELETE http://proto.test:{port}/empty HTTP/1.1\r\nHost: proto.test:{port}\r\nConnection: close\r\n\r\n"
        );
        let empty_resp = send_raw_http_tcp(handle.local_addr(), &empty_req).await;
        assert!(
            empty_resp.starts_with("HTTP/1.1 204 No Content"),
            "204: {empty_resp}"
        );
        assert!(
            !empty_resp.to_ascii_lowercase().contains("content-length:"),
            "204 response must not include Content-Length: {empty_resp}"
        );

        let redir_req = format!(
            "GET http://proto.test:{port}/redirect HTTP/1.1\r\nHost: proto.test:{port}\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n"
        );
        let redir_resp = send_raw_http_tcp(handle.local_addr(), &redir_req).await;
        assert!(
            redir_resp.starts_with("HTTP/1.1 302 Found"),
            "302: {redir_resp}"
        );
        assert!(
            !redir_resp.contains(special_secret),
            "raw secret leaked in 302 Location: {redir_resp}"
        );
        assert!(
            !redir_resp.contains("sk%2Flive%2Bkey%3D123%26end"),
            "percent-encoded secret leaked in 302 Location: {redir_resp}"
        );
        let leaked_basic = BASE64_STD.encode(format!("user:{special_secret}"));
        assert!(
            !redir_resp.contains(&leaked_basic),
            "Basic-encoded secret leaked in non-Authorization header: {redir_resp}"
        );

        handle.shutdown().await;
        upstream_task.abort();
    }

    #[tokio::test]
    async fn slowloris_incomplete_request_body_times_out_with_408() {
        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_spec("slow.test:80")
            .expect("valid spec")
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut resolver = StaticResolver::new();
        resolver.insert("slow.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let limits = ProxyLimits {
            request_timeout: Duration::from_millis(200),
            ..ProxyLimits::default()
        };

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-slowloris").expect("id"),
            SandboxProfile::new(policy_builder.build(), SecretVault::empty()),
        );
        builder.resolver(Arc::new(resolver)).limits(limits);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let mut client = TcpStream::connect(handle.local_addr())
            .await
            .expect("connect");
        client
            .write_all(
                b"POST http://slow.test:80/upload HTTP/1.1\r\nHost: slow.test:80\r\nContent-Length: 100\r\n\r\nhello",
            )
            .await
            .expect("write partial body");

        let mut resp = Vec::new();
        let res = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .expect("proxy must time out slowloris body rather than hanging");
        res.expect("read 408 response from proxy");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 408 Request Timeout"),
            "expected 408 Request Timeout, got: {resp_str}"
        );

        handle.shutdown().await;
    }

    #[test]
    fn inject_request_is_atomic_when_uri_rewrite_fails() {
        let ph = PlaceholderToken::generate();
        let real_with_space = "secret with space";
        let mut vault_builder = SecretVault::builder();
        vault_builder.add_binding(
            SecretBinding::try_new(
                "SPACE_KEY",
                ph.clone(),
                SecretValue::try_new("SPACE_KEY", real_with_space).expect("valid secret"),
                vec!["api.example.com".parse().expect("valid host")],
                InjectionTargets::all(),
            )
            .expect("binding"),
        );
        let vault = vault_builder.build().expect("vault");

        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {ph}")).expect("hdr"),
        );
        let mut uri: Uri = format!("/v1/search?q={ph}").parse().expect("uri");
        let mut body = Bytes::from(format!("body={ph}"));

        let err = vault
            .inject_request("api.example.com", &mut headers, &mut uri, &mut body)
            .expect_err("space in URI must fail with InvalidRewrittenHttp");
        assert!(matches!(
            err,
            pumice_proxy::SecretInjectionError::InvalidRewrittenHttp { .. }
        ));
        assert_eq!(
            headers.get(AUTHORIZATION).expect("auth"),
            &format!("Bearer {ph}"),
            "failed inject_request leaked real secret into caller headers"
        );
    }

    #[tokio::test]
    async fn ssrf_blocked_request_does_not_increment_secrets_injected_metric() {
        let ph = PlaceholderToken::generate();
        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_spec("rebind.secret.test:80")
            .expect("valid spec");

        let mut vault_builder = SecretVault::builder();
        vault_builder.add_binding(
            SecretBinding::try_new(
                "API_KEY",
                ph.clone(),
                SecretValue::try_new("API_KEY", "sk-never-injected-on-ssrf").expect("secret"),
                vec!["rebind.secret.test".parse().expect("host")],
                InjectionTargets::headers_only(),
            )
            .expect("binding"),
        );

        let mut resolver = StaticResolver::new();
        resolver.insert(
            "rebind.secret.test",
            [IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        );

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-ssrf-metric").expect("id"),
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

        let req = format!(
            "GET http://rebind.secret.test:80/latest/meta-data HTTP/1.1\r\nHost: rebind.secret.test:80\r\nAuthorization: Bearer {ph}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw_http_tcp(handle.local_addr(), &req).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "resp: {resp}");

        let metrics = handle.metrics();
        assert_eq!(metrics.denied_ssrf, 1);
        assert_eq!(
            metrics.secrets_injected, 0,
            "SSRF-blocked request must NOT increment secrets_injected"
        );

        handle.shutdown().await;
    }

    #[test]
    fn ipv6_cidr_with_port_and_bracket_validation() {
        let rule = AllowRule::parse_spec("[2606:4700::/32]:443")
            .expect("bracketed IPv6 CIDR with port should parse");
        assert!(rule.matches_host_and_port("2606:4700:4700::1111", 443));
        assert!(!rule.matches_host_and_port("2606:4700:4700::1111", 80));

        assert!(
            AllowRule::parse_spec("[127.0.0.1]:8080").is_err(),
            "bracketed IPv4 is invalid RFC 3986 syntax"
        );
    }

    #[tokio::test]
    async fn chunked_body_split_placeholder_and_oversized_chunked_body() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let port = listener.local_addr().expect("addr").port();
        let received = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let rec_bg = Arc::clone(&received);
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let rec_c = Arc::clone(&rec_bg);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let rec_r = Arc::clone(&rec_c);
                        async move {
                            let bytes =
                                req.into_body().collect().await.expect("collect").to_bytes();
                            let s = String::from_utf8_lossy(&bytes).into_owned();
                            rec_r.lock().await.push(s.clone());
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(s)))
                                    .expect("resp"),
                            )
                        }
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let ph = PlaceholderToken::generate();
        let real = "sk-chunked-real-secret-99999";

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "chunk.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut vault_builder = SecretVault::builder();
        vault_builder.add_binding(
            SecretBinding::try_new(
                "CHUNK_KEY",
                ph.clone(),
                SecretValue::try_new("CHUNK_KEY", real).expect("secret"),
                vec!["chunk.test".parse().expect("host")],
                InjectionTargets::headers_and_body(),
            )
            .expect("binding"),
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("chunk.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let limits = ProxyLimits {
            max_request_body_bytes: 128,
            ..ProxyLimits::default()
        };

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-chunk").expect("id"),
            SandboxProfile::new(
                policy_builder.build(),
                vault_builder.build().expect("vault"),
            ),
        );
        builder.resolver(Arc::new(resolver)).limits(limits);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let ph_str = ph.as_str();
        let (part1, part2) = ph_str.split_at(ph_str.len() / 2);
        let chunk1 = format!("tok={part1}");
        let chunk2 = format!("{part2}&ok=1");
        let chunked_req = format!(
            "POST http://chunk.test:{port}/ingest HTTP/1.1\r\n\
             Host: chunk.test:{port}\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n\
             {:x}\r\n{chunk1}\r\n\
             {:x}\r\n{chunk2}\r\n\
             0\r\n\r\n",
            chunk1.len(),
            chunk2.len()
        );

        let resp = send_raw_http_tcp(handle.local_addr(), &chunked_req).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "chunked resp: {resp}");
        assert!(
            !resp.contains(real),
            "echoed chunked secret must be scrubbed"
        );
        assert!(
            resp.contains(ph_str),
            "scrubbed response should restore placeholder"
        );

        let upstream_bodies = received.lock().await.clone();
        assert_eq!(upstream_bodies, vec![format!("tok={real}&ok=1")]);

        let big = "Z".repeat(200);
        let big_chunked_req = format!(
            "POST http://chunk.test:{port}/ingest HTTP/1.1\r\n\
             Host: chunk.test:{port}\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n\
             {:x}\r\n{big}\r\n\
             0\r\n\r\n",
            big.len()
        );
        let big_resp = send_raw_http_tcp(handle.local_addr(), &big_chunked_req).await;
        assert!(
            big_resp.starts_with("HTTP/1.1 413 Payload Too Large"),
            "oversized chunked body must return 413: {big_resp}"
        );

        handle.shutdown().await;
        upstream_task.abort();
    }

    #[tokio::test]
    async fn ipv6_literal_http_and_connect_work_end_to_end() {
        let Ok(v6_http) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let v6_http_port = v6_http.local_addr().expect("v6 addr").port();
        let http_task = tokio::spawn(async move {
            if let Ok((stream, _)) = v6_http.accept().await {
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"ipv6-ok")))
                            .expect("resp"),
                    )
                });
                let _ = server_http1::Builder::new().serve_connection(io, svc).await;
            }
        });

        let v6_echo = TcpListener::bind("[::1]:0").await.expect("bind v6 echo");
        let v6_echo_port = v6_echo.local_addr().expect("v6 echo addr").port();
        let echo_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = v6_echo.accept().await {
                let mut buf = [0u8; 32];
                if let Ok(n) = sock.read(&mut buf).await {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            }
        });

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "[::1]".parse().expect("v6 host"),
                PortFilter::from_ports([v6_http_port, v6_echo_port]).expect("ports"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let handle = ProxyServer::builder(
            SandboxId::try_new("sb-v6").expect("id"),
            SandboxProfile::new(policy_builder.build(), SecretVault::empty()),
        )
        .build()
        .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("spawn proxy");

        let http_req = format!(
            "GET http://[::1]:{v6_http_port}/v6 HTTP/1.1\r\nHost: [::1]:{v6_http_port}\r\nConnection: close\r\n\r\n"
        );
        let http_resp = send_raw_http_tcp(handle.local_addr(), &http_req).await;
        assert!(
            http_resp.starts_with("HTTP/1.1 200 OK"),
            "v6 http: {http_resp}"
        );
        assert!(http_resp.contains("ipv6-ok"));

        let mut client = TcpStream::connect(handle.local_addr())
            .await
            .expect("connect");
        let connect_req =
            format!("CONNECT [::1]:{v6_echo_port} HTTP/1.1\r\nHost: [::1]:{v6_echo_port}\r\n\r\n");
        client
            .write_all(connect_req.as_bytes())
            .await
            .expect("write");
        let mut hdr = [0u8; 128];
        let n = client.read(&mut hdr).await.expect("read");
        assert!(
            std::str::from_utf8(&hdr[..n])
                .expect("utf8")
                .starts_with("HTTP/1.1 200 OK")
        );
        client.write_all(b"v6-ping").await.expect("ping");
        let mut pong = [0u8; 7];
        client.read_exact(&mut pong).await.expect("pong");
        assert_eq!(&pong, b"v6-ping");

        let _ = Ipv6Addr::LOCALHOST;

        handle.shutdown().await;
        http_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn standalone_binary_print_guest_env_uds_permissions_and_sigterm_shutdown() {
        let secret_file = NamedTempFile::new().expect("secret file");
        std::fs::write(secret_file.path(), "sk-binary-secret-98765\n").expect("write secret");

        let config_json = serde_json::json!({
            "sandbox_id": "sb-cli-test",
            "allowed_hosts": [],
            "private_ip_policy": "block_all",
            "secrets": [
                {
                    "name": "CLI_API_KEY",
                    "source": {
                        "kind": "file",
                        "path": secret_file.path()
                    },
                    "allowed_hosts": ["api.example.com"]
                }
            ]
        });
        let config_file = NamedTempFile::new().expect("config file");
        std::fs::write(config_file.path(), config_json.to_string()).expect("write config");

        let tmp = TempDir::new().expect("temp dir");
        let sock_path = tmp.path().join("cli-proxy.sock");

        let bin_path = env!("CARGO_BIN_EXE_pumice-proxy");
        struct ChildGuard(Option<std::process::Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }
        let mut child_guard = ChildGuard(Some(
            std::process::Command::new(bin_path)
                .arg("--unix-socket")
                .arg(&sock_path)
                .arg("--config")
                .arg(config_file.path())
                .arg("--print-guest-env")
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn pumice-proxy binary"),
        ));

        let stdout = child_guard
            .0
            .as_mut()
            .expect("child active")
            .stdout
            .take()
            .expect("piped stdout");

        let read_task = tokio::task::spawn_blocking(move || {
            use std::io::{BufRead as _, BufReader};
            let mut reader = BufReader::new(stdout);
            let mut json_buf = String::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).expect("read stdout line");
                if n == 0 {
                    break;
                }
                json_buf.push_str(&line);
                if json_buf.trim_end().ends_with('}') {
                    break;
                }
            }
            json_buf
        });
        let json_buf = tokio::time::timeout(Duration::from_secs(3), read_task)
            .await
            .expect("--print-guest-env must flush stdout immediately while proxy is running")
            .expect("stdout reader join");

        let env_map: serde_json::Value =
            serde_json::from_str(&json_buf).expect("valid guest env JSON");
        let placeholder = env_map
            .get("CLI_API_KEY")
            .and_then(|v| v.as_str())
            .expect("CLI_API_KEY placeholder present");
        assert!(placeholder.starts_with("pumice_secret_"));
        assert!(!placeholder.contains("sk-binary-secret"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let meta = std::fs::metadata(&sock_path).expect("socket metadata");
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "UDS proxy socket should have 0600 permissions");
        }

        let mut stream = UnixStream::connect(&sock_path)
            .await
            .expect("connect to cli UDS");
        stream
            .write_all(
                b"GET http://api.example.com/v1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write");
        stream.shutdown().await.expect("shutdown");
        let mut resp_bytes = Vec::new();
        stream.read_to_end(&mut resp_bytes).await.expect("read");
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(
            resp_str.starts_with("HTTP/1.1 403 Forbidden"),
            "default-deny CLI proxy should return 403: {resp_str}"
        );

        let mut child = child_guard.0.take().expect("child present");
        let pid = child.id();
        let status = std::process::Command::new("kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status()
            .expect("send SIGTERM");
        assert!(status.success(), "kill -TERM failed");

        let wait_task = tokio::task::spawn_blocking(move || child.wait());
        let exit_status = tokio::time::timeout(Duration::from_secs(3), wait_task)
            .await
            .expect("pumice-proxy should exit promptly on SIGTERM")
            .expect("wait join")
            .expect("wait child");
        assert!(
            exit_status.success(),
            "pumice-proxy should exit 0 on SIGTERM, got {exit_status}"
        );
        assert!(
            !sock_path.exists(),
            "pumice-proxy should clean up Unix socket on SIGTERM"
        );
    }

    #[test]
    fn config_rejects_unknown_fields_and_accepts_partial_targets() {
        let typo_json = r#"{"allowed_host": ["api.openai.com"]}"#;
        assert!(
            serde_json::from_str::<pumice_proxy::ProxyFileConfig>(typo_json).is_err(),
            "typo field `allowed_host` should be rejected"
        );

        let partial_targets = r#"{"body": true}"#;
        let targets: InjectionTargets =
            serde_json::from_str(partial_targets).expect("partial targets should deserialize");
        assert!(!targets.allows_headers());
        assert!(!targets.allows_query());
        assert!(targets.allows_body());
    }

    #[tokio::test]
    async fn concurrent_sandbox_registry_mutations_under_traffic() {
        let sandbox_id = SandboxId::try_new("sb-churn").expect("id");
        let registry = SandboxRegistry::new();
        registry.upsert(sandbox_id.clone(), SandboxProfile::deny_all());

        let handle = ProxyServer::builder_with_registry(sandbox_id.clone(), registry.clone())
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");
        let proxy_addr = handle.local_addr();

        let reg_writer = registry.clone();
        let id_writer = sandbox_id.clone();
        let mutator = tokio::spawn(async move {
            for i in 0..40u32 {
                if i % 2 == 0 {
                    reg_writer.upsert(id_writer.clone(), SandboxProfile::deny_all());
                } else {
                    reg_writer.remove(&id_writer);
                }
                tokio::task::yield_now().await;
            }
        });

        let mut clients = Vec::new();
        for _ in 0..16 {
            clients.push(tokio::spawn(async move {
                let req = "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
                let resp = send_raw_http_tcp(proxy_addr, req).await;
                assert!(
                    resp.starts_with("HTTP/1.1 403 Forbidden"),
                    "churning default-deny/revoked profile must always fail closed 403: {resp}"
                );
            }));
        }

        mutator.await.expect("mutator panicked");
        for c in clients {
            c.await.expect("client panicked");
        }
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn slowloris_incomplete_request_headers_times_out_and_releases_permit() {
        let limits = ProxyLimits {
            max_concurrent_connections: 1,
            request_timeout: Duration::from_millis(200),
            ..ProxyLimits::default()
        };

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-hdr-timeout").expect("id"),
            SandboxProfile::deny_all(),
        );
        builder.limits(limits);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let mut slow = TcpStream::connect(handle.local_addr())
            .await
            .expect("connect slow");
        slow.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n")
            .await
            .expect("write partial headers");

        let mut buf = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut buf))
            .await
            .expect("proxy must close stalled header connection within header_read_timeout");
        closed.expect("read EOF/response after header_read_timeout");

        let resp = send_raw_http_tcp(
            handle.local_addr(),
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "subsequent request should succeed after slowloris permit released: {resp}"
        );

        handle.shutdown().await;
    }

    #[test]
    fn scrubs_json_escaped_and_multi_secret_basic_auth_completely() {
        let ph_user = PlaceholderToken::generate();
        let ph_pass = PlaceholderToken::generate();
        let real_user = r#"svc\user"#;
        let real_pass = r#"p@ss"word\123"#;

        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(
                SecretBinding::try_new(
                    "BASIC_USER",
                    ph_user.clone(),
                    SecretValue::try_new("BASIC_USER", real_user).expect("user secret"),
                    vec!["git.example.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            )
            .add_binding(
                SecretBinding::try_new(
                    "BASIC_PASS",
                    ph_pass.clone(),
                    SecretValue::try_new("BASIC_PASS", real_pass).expect("pass secret"),
                    vec!["git.example.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            );
        let vault = vault_builder.build().expect("vault");

        let mut req_headers = HeaderMap::new();
        req_headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!(
                "Basic {}",
                BASE64_STD.encode(format!("{ph_user}:{ph_pass}"))
            ))
            .expect("hdr"),
        );
        let mut uri: Uri = "/repo.git".parse().expect("uri");
        let mut req_body = Bytes::new();
        let inj = vault
            .inject_request("git.example.com", &mut req_headers, &mut uri, &mut req_body)
            .expect("inject");
        assert_eq!(inj.injected_secret_names, vec!["BASIC_PASS", "BASIC_USER"]);

        let real_basic = BASE64_STD.encode(format!("{real_user}:{real_pass}"));
        let json_body = serde_json::json!({
            "user": real_user,
            "pass": real_pass,
            "basic": real_basic,
        })
        .to_string();

        let mut resp_headers = HeaderMap::new();
        let mut resp_body = Bytes::from(json_body);
        let scrub = vault.scrub_response_with_report(&inj, &mut resp_headers, &mut resp_body);
        let scrubbed_str = std::str::from_utf8(&resp_body).expect("utf8");

        assert!(
            !scrubbed_str.contains(real_user)
                && !scrubbed_str.contains(r#"svc\\user"#)
                && !scrubbed_str.contains(r#"p@ss\"word\\123"#)
                && !scrubbed_str.contains(&real_basic),
            "JSON-escaped and Basic secrets must all be scrubbed: {scrubbed_str}"
        );
        assert_eq!(
            scrub.scrubbed_secret_names,
            vec!["BASIC_PASS", "BASIC_USER"]
        );
    }

    #[tokio::test]
    async fn oversized_upstream_response_returns_502() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let port = listener.local_addr().expect("addr").port();
        let upstream_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(vec![b'X'; 4096])))
                            .expect("resp"),
                    )
                });
                let _ = server_http1::Builder::new().serve_connection(io, svc).await;
            }
        });

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "bigresp.test".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut resolver = StaticResolver::new();
        resolver.insert("bigresp.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let limits = ProxyLimits {
            max_response_body_bytes: 256,
            ..ProxyLimits::default()
        };

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-bigresp").expect("id"),
            SandboxProfile::new(policy_builder.build(), SecretVault::empty()),
        );
        builder.resolver(Arc::new(resolver)).limits(limits);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let req = format!(
            "GET http://bigresp.test:{port}/huge HTTP/1.1\r\nHost: bigresp.test:{port}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw_http_tcp(handle.local_addr(), &req).await;
        assert!(
            resp.starts_with("HTTP/1.1 502 Bad Gateway"),
            "oversized upstream response must return 502: {resp}"
        );
        assert_eq!(handle.metrics().upstream_errors, 1);

        handle.shutdown().await;
        upstream_task.abort();
    }
}
