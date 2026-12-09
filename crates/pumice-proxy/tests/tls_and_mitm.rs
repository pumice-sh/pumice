use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use pumice_proxy::{
    AllowRule, AuditDecision, EgressPolicy, EphemeralMitmCa, HttpCapabilityRule, InjectionTargets,
    MemoryAuditSink, MitmPolicy, PlaceholderMismatchAction, PlaceholderToken, PortFilter,
    PrivateIpPolicy, ProxyLimits, ProxyServer, RootTrustPolicy, SandboxId, SandboxProfile,
    SandboxRegistry, SandboxTlsPolicy, SecretBinding, SecretValue, SecretVault, StaticResolver,
    UpstreamTlsConfig, UpstreamTlsPolicy, UpstreamTlsRule,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::crypto::aws_lc_rs::default_provider as aws_lc_default_provider;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroize as _;

struct TestPki {
    ca_pem: String,
    ca_der: CertificateDer<'static>,
    ca_params: CertificateParams,
    ca_key: KeyPair,
}

impl Drop for TestPki {
    fn drop(&mut self) {
        self.ca_key.zeroize();
    }
}

impl TestPki {
    fn new(cn: &str) -> Self {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("test CA key");
        let mut ca_params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign test CA");
        let ca_pem = ca_cert.pem();
        let ca_der = CertificateDer::from(ca_cert);
        Self {
            ca_pem,
            ca_der,
            ca_params,
            ca_key,
        }
    }

    fn server_config_for_hosts(&self, hosts: &[&str]) -> Arc<ServerConfig> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        for &h in hosts {
            let san = match h.parse::<IpAddr>() {
                Ok(ip) => SanType::IpAddress(ip),
                Err(_) => SanType::DnsName(h.to_owned().try_into().expect("dns san")),
            };
            params.subject_alt_names.push(san);
        }

        let mut leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("leaf key");
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let leaf_cert = params.signed_by(&leaf_key, &issuer).expect("sign leaf");
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        leaf_key.zeroize();

        let provider = Arc::new(aws_lc_default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(leaf_cert)], key_der)
            .expect("server config");
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }

    fn upstream_tls_custom_only(&self) -> UpstreamTlsConfig {
        let mut builder = UpstreamTlsConfig::builder();
        builder.root_policy(RootTrustPolicy::CustomOnly);
        builder
            .add_custom_ca_pem(self.ca_pem.as_bytes())
            .expect("add test CA PEM");
        builder.build().expect("build UpstreamTlsConfig")
    }
}

#[derive(Debug, Clone)]
struct RecordedHttpsRequest {
    sni: Option<String>,
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: String,
}

struct MockHttpsUpstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<RecordedHttpsRequest>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockHttpsUpstream {
    async fn spawn(server_config: Arc<ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock HTTPS upstream");
        let addr = listener.local_addr().expect("local addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let acceptor = TlsAcceptor::from(server_config);

        let hits_bg = Arc::clone(&hits);
        let reqs_bg = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor_c = acceptor.clone();
                let hits_c = Arc::clone(&hits_bg);
                let reqs_c = Arc::clone(&reqs_bg);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor_c.accept(tcp).await else {
                        return;
                    };
                    let sni = tls.get_ref().1.server_name().map(ToOwned::to_owned);
                    let io = TokioIo::new(tls);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits_r = Arc::clone(&hits_c);
                        let reqs_r = Arc::clone(&reqs_c);
                        let sni_r = sni.clone();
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

                            reqs_r.lock().await.push(RecordedHttpsRequest {
                                sni: sni_r,
                                method: method.clone(),
                                uri: uri.clone(),
                                headers,
                                body: body_str.clone(),
                            });

                            let resp_json = serde_json::json!({
                                "method": method,
                                "uri": uri,
                                "echo_auth": echo_auth,
                                "echo_body": body_str,
                            })
                            .to_string();

                            let mut builder = Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json");
                            if let Some(auth) = echo_auth {
                                builder = builder.header("x-echo-secret", auth);
                            }
                            Ok::<_, std::convert::Infallible>(
                                builder
                                    .body(Full::new(Bytes::from(resp_json)))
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

    async fn recorded(&self) -> Vec<RecordedHttpsRequest> {
        self.requests.lock().await.clone()
    }
}

impl Drop for MockHttpsUpstream {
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

async fn open_connect_tunnel(proxy_addr: SocketAddr, target: &str) -> (String, TcpStream) {
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .expect("connect to proxy");
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write CONNECT");

    let mut reader = BufReader::new(stream);
    let mut headers_buf = String::new();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .expect("read CONNECT line");
        assert!(n > 0, "unexpected EOF reading CONNECT response");
        headers_buf.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    assert!(
        reader.buffer().is_empty(),
        "unexpected buffered bytes after CONNECT response"
    );
    (headers_buf, reader.into_inner())
}

fn client_tls_connector_for_der(ca_der: &[u8]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("add root CA DER");
    let provider = Arc::new(aws_lc_default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mode1_http_to_https_upgrade_injects_secrets_scrubs_response_and_pins_sni() {
        let pki = TestPki::new("Mode1 Test Root CA");
        let upstream =
            MockHttpsUpstream::spawn(pki.server_config_for_hosts(&["api.openai.com"])).await;
        let port = upstream.port();
        let audit = Arc::new(MemoryAuditSink::with_capacity(16));

        let placeholder = PlaceholderToken::generate();
        let real_secret = "sk-mode1-real-secret-987654321";

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);
        let policy = policy_builder.build();

        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(
                SecretBinding::try_new(
                    "OPENAI_API_KEY",
                    placeholder.clone(),
                    SecretValue::try_new("OPENAI_API_KEY", real_secret).expect("secret"),
                    vec!["api.openai.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            )
            .mismatch_action(PlaceholderMismatchAction::RejectRequest);
        let vault = vault_builder.build().expect("vault");

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::MatchedHosts {
                rules: vec![
                    UpstreamTlsRule::with_port("api.openai.com".parse().expect("host"), port)
                        .expect("port"),
                ],
            },
            MitmPolicy::Disabled,
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode1").expect("id"),
            SandboxProfile::with_tls(policy, vault, tls_policy),
        );
        builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>)
            .upstream_tls(pki.upstream_tls_custom_only());
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        assert_eq!(
            handle.tls_inspector().upstream_root_policy(),
            RootTrustPolicy::CustomOnly
        );
        assert_eq!(handle.tls_inspector().upstream_custom_root_count(), 1);
        assert!(!handle.tls_inspector().is_mitm_enabled());

        let req = format!(
            "POST http://api.openai.com/v1/chat/completions HTTP/1.1\r\nHost: \
             api.openai.com\r\nAuthorization: Bearer {placeholder}\r\nContent-Length: \
             14\r\nConnection: close\r\n\r\n{{\"prompt\":123}}"
        );
        let resp = send_raw_http_tcp(handle.local_addr(), &req).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp: {resp}");
        assert!(
            !resp.contains(real_secret),
            "real secret leaked back to guest: {resp}"
        );
        assert!(
            resp.contains(placeholder.as_str()),
            "scrubbed response should contain opaque placeholder: {resp}"
        );

        let recorded = upstream.recorded().await;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].sni.as_deref(), Some("api.openai.com"));
        assert_eq!(recorded[0].method, "POST");
        assert_eq!(recorded[0].uri, "/v1/chat/completions");
        assert_eq!(recorded[0].body, r#"{"prompt":123}"#);
        assert!(
            recorded[0]
                .headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == &format!("Bearer {real_secret}")),
            "upstream must receive injected real secret: {:?}",
            recorded[0].headers
        );

        let metrics = handle.metrics();
        assert_eq!(metrics.http_allowed, 1);
        assert_eq!(metrics.tls_upgrades, 1);
        assert_eq!(metrics.secrets_injected, 1);
        assert_eq!(metrics.responses_scrubbed, 1);
        assert_eq!(metrics.tls_errors, 0);

        let events = audit.snapshot();
        assert!(matches!(
            events.last().map(|e| &e.decision),
            Some(AuditDecision::AllowedHttp {
                status_code: 200,
                ..
            })
        ));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn mode1_untrusted_upstream_ca_and_wrong_san_fail_closed_before_secret_injection() {
        let trusted_pki = TestPki::new("Trusted Root CA");
        let untrusted_pki = TestPki::new("Untrusted Attacker CA");

        let untrusted_upstream =
            MockHttpsUpstream::spawn(untrusted_pki.server_config_for_hosts(&["api.openai.com"]))
                .await;
        let wrong_san_upstream =
            MockHttpsUpstream::spawn(trusted_pki.server_config_for_hosts(&["wrong.example.com"]))
                .await;

        let placeholder = PlaceholderToken::generate();
        let real_secret = "sk-never-sent-to-untrusted-tls";

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::from_ports([untrusted_upstream.port(), wrong_san_upstream.port()])
                    .expect("ports"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut vault_builder = SecretVault::builder();
        vault_builder.add_binding(
            SecretBinding::try_new(
                "OPENAI_API_KEY",
                placeholder.clone(),
                SecretValue::try_new("OPENAI_API_KEY", real_secret).expect("secret"),
                vec!["api.openai.com".parse().expect("host")],
                InjectionTargets::headers_only(),
            )
            .expect("binding"),
        );

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::AllAllowlisted {
                overrides: Vec::new(),
            },
            MitmPolicy::Disabled,
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode1-fail").expect("id"),
            SandboxProfile::with_tls(
                policy_builder.build(),
                vault_builder.build().expect("vault"),
                tls_policy,
            ),
        );
        builder
            .resolver(Arc::new(resolver))
            .upstream_tls(trusted_pki.upstream_tls_custom_only());
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let req1 = format!(
            "GET http://api.openai.com:{}/v1 HTTP/1.1\r\nHost: \
             api.openai.com:{}\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n",
            untrusted_upstream.port(),
            untrusted_upstream.port()
        );
        let resp1 = send_raw_http_tcp(handle.local_addr(), &req1).await;
        assert!(resp1.starts_with("HTTP/1.1 502 Bad Gateway"), "{resp1}");
        assert_eq!(untrusted_upstream.hit_count(), 0);

        let req2 = format!(
            "GET http://api.openai.com:{}/v1 HTTP/1.1\r\nHost: \
             api.openai.com:{}\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n",
            wrong_san_upstream.port(),
            wrong_san_upstream.port()
        );
        let resp2 = send_raw_http_tcp(handle.local_addr(), &req2).await;
        assert!(resp2.starts_with("HTTP/1.1 502 Bad Gateway"), "{resp2}");
        assert_eq!(wrong_san_upstream.hit_count(), 0);

        let metrics = handle.metrics();
        assert_eq!(metrics.tls_errors, 2);
        assert_eq!(metrics.upstream_errors, 2);
        assert_eq!(metrics.secrets_injected, 0);
        assert_eq!(metrics.tls_upgrades, 0);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn mode1_ssrf_and_cross_host_exfil_blocked_before_tls_handshake() {
        let pki = TestPki::new("Mode1 SSRF CA");
        let upstream =
            MockHttpsUpstream::spawn(pki.server_config_for_hosts(&["allowed-other.example"])).await;
        let port = upstream.port();

        let placeholder = PlaceholderToken::generate();
        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "rebind.example.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "allowed-other.example".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::BlockAll);

        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(
                SecretBinding::try_new(
                    "OPENAI_API_KEY",
                    placeholder.clone(),
                    SecretValue::try_new("OPENAI_API_KEY", "sk-secret-abc").expect("secret"),
                    vec!["api.openai.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            )
            .mismatch_action(PlaceholderMismatchAction::RejectRequest);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::MatchedHosts {
                rules: vec![
                    UpstreamTlsRule::with_port("rebind.example.com".parse().expect("host"), port)
                        .expect("port"),
                    UpstreamTlsRule::with_port(
                        "allowed-other.example".parse().expect("host"),
                        port,
                    )
                    .expect("port"),
                ],
            },
            MitmPolicy::Disabled,
        );

        let mut resolver = StaticResolver::new();
        resolver.insert(
            "rebind.example.com",
            [IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        );
        resolver.insert(
            "allowed-other.example",
            [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        );

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode1-ssrf").expect("id"),
            SandboxProfile::with_tls(
                policy_builder.build(),
                vault_builder.build().expect("vault"),
                tls_policy,
            ),
        );
        builder
            .resolver(Arc::new(resolver))
            .upstream_tls(pki.upstream_tls_custom_only());
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let ssrf_req = "GET http://rebind.example.com/latest/meta-data HTTP/1.1\r\nHost: \
                        rebind.example.com\r\nConnection: close\r\n\r\n";
        let ssrf_resp = send_raw_http_tcp(handle.local_addr(), ssrf_req).await;
        assert!(
            ssrf_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "{ssrf_resp}"
        );

        let exfil_req = format!(
            "GET http://allowed-other.example/steal HTTP/1.1\r\nHost: \
             allowed-other.example\r\nAuthorization: Bearer {placeholder}\r\nConnection: \
             close\r\n\r\n"
        );
        let exfil_resp = send_raw_http_tcp(handle.local_addr(), &exfil_req).await;
        assert!(
            exfil_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "{exfil_resp}"
        );
        assert_eq!(upstream.hit_count(), 0);

        let metrics = handle.metrics();
        assert_eq!(metrics.denied_ssrf, 1);
        assert_eq!(metrics.denied_secret_leak, 1);
        assert_eq!(metrics.secrets_injected, 0);
        assert_eq!(metrics.tls_upgrades, 0);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn mode2_opt_in_mitm_injects_and_scrubs_while_non_mitm_host_uses_opaque_passthrough() {
        let upstream_pki = TestPki::new("Upstream Root CA");
        let mitm_upstream =
            MockHttpsUpstream::spawn(upstream_pki.server_config_for_hosts(&["api.openai.com"]))
                .await;
        let passthrough_upstream = MockHttpsUpstream::spawn(
            upstream_pki.server_config_for_hosts(&["passthrough.example"]),
        )
        .await;

        let mitm_ca = EphemeralMitmCa::generate_default().expect("ephemeral mitm ca");
        let audit = Arc::new(MemoryAuditSink::with_capacity(32));

        let placeholder = PlaceholderToken::generate();
        let real_secret = "sk-mode2-mitm-secret-xyz123456";

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(mitm_upstream.port()).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "passthrough.example".parse().expect("host"),
                PortFilter::exact(passthrough_upstream.port()).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(
                SecretBinding::try_new(
                    "OPENAI_API_KEY",
                    placeholder.clone(),
                    SecretValue::try_new("OPENAI_API_KEY", real_secret).expect("secret"),
                    vec!["api.openai.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            )
            .mismatch_action(PlaceholderMismatchAction::RejectRequest);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::Disabled,
            MitmPolicy::AllowlistedHosts {
                rules: vec![AllowRule::with_ports(
                    "api.openai.com".parse().expect("host"),
                    PortFilter::exact(mitm_upstream.port()).expect("port"),
                )],
            },
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("passthrough.example", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode2").expect("id"),
            SandboxProfile::with_tls(
                policy_builder.build(),
                vault_builder.build().expect("vault"),
                tls_policy,
            ),
        );
        builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>)
            .upstream_tls(upstream_pki.upstream_tls_custom_only())
            .mitm_ca(mitm_ca);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let inspector = handle.tls_inspector();
        assert!(inspector.is_mitm_enabled());
        let exported_pem = inspector.mitm_root_cert_pem().expect("exported CA PEM");
        assert!(exported_pem.contains("BEGIN CERTIFICATE"));
        assert!(!exported_pem.contains("PRIVATE KEY"));
        let mitm_der = inspector.mitm_root_cert_der().expect("exported CA DER");

        let mitm_target = format!("api.openai.com:{}", mitm_upstream.port());
        let (connect_hdr, tcp) = open_connect_tunnel(handle.local_addr(), &mitm_target).await;
        assert!(
            connect_hdr.starts_with("HTTP/1.1 200 OK"),
            "mitm connect: {connect_hdr}"
        );

        let guest_mitm_connector = client_tls_connector_for_der(mitm_der);
        let mut tls = guest_mitm_connector
            .connect(ServerName::try_from("api.openai.com").expect("sni"), tcp)
            .await
            .expect("guest MITM TLS handshake");

        let req_1 = format!(
            "GET /v1/models HTTP/1.1\r\nHost: api.openai.com:{}\r\nAuthorization: Bearer \
             {placeholder}\r\n\r\n",
            mitm_upstream.port()
        );
        tls.write_all(req_1.as_bytes()).await.expect("write req1");

        let req_2 = format!(
            "POST /v1/chat HTTP/1.1\r\nHost: api.openai.com:{}\r\nAuthorization: Bearer \
             {placeholder}\r\nContent-Length: 7\r\nConnection: close\r\n\r\nhello=1",
            mitm_upstream.port()
        );
        tls.write_all(req_2.as_bytes()).await.expect("write req2");
        tls.flush().await.expect("flush");

        let mut all_resp = Vec::new();
        tls.read_to_end(&mut all_resp)
            .await
            .expect("read responses");
        let resp_str = String::from_utf8_lossy(&all_resp);
        assert!(
            !resp_str.contains(real_secret),
            "MITM response leaked real secret: {resp_str}"
        );
        assert_eq!(
            resp_str.matches(placeholder.as_str()).count(),
            4,
            "both responses should scrub header + JSON body back to placeholder: {resp_str}"
        );

        let mitm_recorded = mitm_upstream.recorded().await;
        assert_eq!(mitm_recorded.len(), 2);
        assert_eq!(mitm_recorded[0].method, "GET");
        assert_eq!(mitm_recorded[1].method, "POST");
        assert_eq!(mitm_recorded[1].body, "hello=1");
        assert!(
            mitm_recorded
                .iter()
                .all(|r| r.sni.as_deref() == Some("api.openai.com"))
        );
        assert!(mitm_recorded.iter().all(|r| {
            r.headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == &format!("Bearer {real_secret}"))
        }));

        let ca_info = inspector.mitm_ca_info().expect("ca info");
        assert_eq!(ca_info.cached_leaf_count, 1);
        assert_eq!(ca_info.leaf_minted_total, 1);

        let pass_target = format!("passthrough.example:{}", passthrough_upstream.port());
        let (pass_hdr, pass_tcp) = open_connect_tunnel(handle.local_addr(), &pass_target).await;
        assert!(pass_hdr.starts_with("HTTP/1.1 200 OK"), "{pass_hdr}");

        let direct_upstream_connector = client_tls_connector_for_der(upstream_pki.ca_der.as_ref());
        let mut pass_tls = direct_upstream_connector
            .connect(
                ServerName::try_from("passthrough.example").expect("sni"),
                pass_tcp,
            )
            .await
            .expect("direct upstream TLS through opaque CONNECT passthrough");

        let pass_req = format!(
            "GET /opaque HTTP/1.1\r\nHost: passthrough.example:{}\r\nAuthorization: Bearer \
             guest_opaque_tok\r\nConnection: close\r\n\r\n",
            passthrough_upstream.port()
        );
        pass_tls
            .write_all(pass_req.as_bytes())
            .await
            .expect("write pass req");
        pass_tls.flush().await.expect("flush pass");
        let mut pass_resp = Vec::new();
        pass_tls
            .read_to_end(&mut pass_resp)
            .await
            .expect("read pass resp");
        let pass_resp_str = String::from_utf8_lossy(&pass_resp);
        assert!(pass_resp_str.contains("guest_opaque_tok"));
        assert_eq!(passthrough_upstream.hit_count(), 1);

        let metrics = handle.metrics();
        assert_eq!(metrics.connect_allowed, 2);
        assert_eq!(metrics.mitm_connects, 1);
        assert_eq!(metrics.mitm_requests, 2);
        assert_eq!(metrics.secrets_injected, 2);
        assert_eq!(metrics.responses_scrubbed, 2);

        let events = audit.snapshot();
        assert!(
            events
                .iter()
                .any(|e| matches!(e.decision, AuditDecision::AllowedMitmConnect { .. }))
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e.decision, AuditDecision::AllowedConnect { .. }))
        );
        assert!(events.iter().any(|e| matches!(
            e.decision,
            AuditDecision::AllowedMitmHttp {
                status_code: 200,
                ..
            }
        )));

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn mode2_rejects_sni_mismatch_inner_host_smuggling_exfil_and_missing_ca() {
        let upstream_pki = TestPki::new("Upstream Root CA");
        let upstream =
            MockHttpsUpstream::spawn(upstream_pki.server_config_for_hosts(&["api.openai.com"]))
                .await;
        let port = upstream.port();

        let placeholder_other = PlaceholderToken::generate();
        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);
        let policy = policy_builder.build();

        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(
                SecretBinding::try_new(
                    "OTHER_TOKEN",
                    placeholder_other.clone(),
                    SecretValue::try_new("OTHER_TOKEN", "ghp_secret_for_github_only")
                        .expect("secret"),
                    vec!["github.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            )
            .mismatch_action(PlaceholderMismatchAction::RejectRequest);
        let vault = vault_builder.build().expect("vault");

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::Disabled,
            MitmPolicy::AllowlistedHosts {
                rules: vec![AllowRule::with_ports(
                    "api.openai.com".parse().expect("host"),
                    PortFilter::exact(port).expect("port"),
                )],
            },
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut no_ca_builder = ProxyServer::builder(
            SandboxId::try_new("sb-no-ca").expect("id"),
            SandboxProfile::with_tls(policy.clone(), vault.clone(), tls_policy.clone()),
        );
        no_ca_builder.resolver(Arc::new(resolver.clone()));
        let no_ca_handle = no_ca_builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn no-ca proxy");

        let no_ca_req = format!(
            "CONNECT api.openai.com:{port} HTTP/1.1\r\nHost: api.openai.com:{port}\r\n\r\n"
        );
        let no_ca_resp = send_raw_http_tcp(no_ca_handle.local_addr(), &no_ca_req).await;
        assert!(
            no_ca_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "{no_ca_resp}"
        );
        assert_eq!(upstream.hit_count(), 0);
        no_ca_handle.shutdown().await;

        let mitm_ca = EphemeralMitmCa::generate_default().expect("ca");
        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mitm-sec").expect("id"),
            SandboxProfile::with_tls(policy, vault, tls_policy),
        );
        builder
            .resolver(Arc::new(resolver))
            .upstream_tls(upstream_pki.upstream_tls_custom_only())
            .mitm_ca(mitm_ca);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");
        let mitm_der = handle
            .tls_inspector()
            .mitm_root_cert_der()
            .expect("mitm der")
            .to_vec();
        let connector = client_tls_connector_for_der(&mitm_der);

        let (hdr_sni, tcp_sni) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr_sni.starts_with("HTTP/1.1 200 OK"));
        connector
            .connect(ServerName::try_from("evil.internal").expect("sni"), tcp_sni)
            .await
            .expect_err("mismatched SNI must abort MITM handshake");

        let (hdr_smug, tcp_smug) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr_smug.starts_with("HTTP/1.1 200 OK"));
        let mut tls_smug = connector
            .connect(
                ServerName::try_from("api.openai.com").expect("sni"),
                tcp_smug,
            )
            .await
            .expect("tls");
        tls_smug
            .write_all(b"GET /v1 HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        tls_smug.flush().await.expect("flush");
        let mut resp_smug = Vec::new();
        tls_smug.read_to_end(&mut resp_smug).await.expect("read");
        assert!(
            String::from_utf8_lossy(&resp_smug).starts_with("HTTP/1.1 400 Bad Request"),
            "{}",
            String::from_utf8_lossy(&resp_smug)
        );

        let (hdr_exfil, tcp_exfil) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr_exfil.starts_with("HTTP/1.1 200 OK"));
        let mut tls_exfil = connector
            .connect(
                ServerName::try_from("api.openai.com").expect("sni"),
                tcp_exfil,
            )
            .await
            .expect("tls");
        let exfil_req = format!(
            "GET /v1 HTTP/1.1\r\nHost: api.openai.com:{port}\r\nAuthorization: Bearer \
             {placeholder_other}\r\nConnection: close\r\n\r\n"
        );
        tls_exfil
            .write_all(exfil_req.as_bytes())
            .await
            .expect("write");
        tls_exfil.flush().await.expect("flush");
        let mut resp_exfil = Vec::new();
        tls_exfil.read_to_end(&mut resp_exfil).await.expect("read");
        assert!(
            String::from_utf8_lossy(&resp_exfil).starts_with("HTTP/1.1 403 Forbidden"),
            "{}",
            String::from_utf8_lossy(&resp_exfil)
        );

        assert_eq!(upstream.hit_count(), 0);
        let metrics = handle.metrics();
        assert_eq!(metrics.rejected_malformed, 1);
        assert_eq!(metrics.denied_secret_leak, 1);
        assert!(metrics.tls_errors >= 1);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn mode2_preserves_concurrency_limits_idle_timeout_slowloris_and_registry_revocation() {
        let upstream_pki = TestPki::new("Limits Root CA");
        let upstream =
            MockHttpsUpstream::spawn(upstream_pki.server_config_for_hosts(&["api.openai.com"]))
                .await;
        let port = upstream.port();

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::Disabled,
            MitmPolicy::AllowlistedHosts {
                rules: vec![AllowRule::with_ports(
                    "api.openai.com".parse().expect("host"),
                    PortFilter::exact(port).expect("port"),
                )],
            },
        );

        let sandbox_id = SandboxId::try_new("sb-mitm-limits").expect("id");
        let registry = SandboxRegistry::new();
        registry.upsert(
            sandbox_id.clone(),
            SandboxProfile::with_tls(policy_builder.build(), SecretVault::empty(), tls_policy),
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mitm_ca = EphemeralMitmCa::generate_default().expect("ca");
        let mut builder = ProxyServer::builder_with_registry(sandbox_id.clone(), registry.clone());
        builder
            .resolver(Arc::new(resolver))
            .upstream_tls(upstream_pki.upstream_tls_custom_only())
            .mitm_ca(mitm_ca)
            .limits(ProxyLimits {
                max_concurrent_connections: 1,
                request_timeout: Duration::from_millis(120),
                tunnel_idle_timeout: Duration::from_millis(150),
                max_request_body_bytes: 32,
                ..ProxyLimits::default()
            });
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");
        let mitm_der = handle
            .tls_inspector()
            .mitm_root_cert_der()
            .expect("mitm der")
            .to_vec();
        let connector = client_tls_connector_for_der(&mitm_der);

        let (hdr, tcp_idle) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr.starts_with("HTTP/1.1 200 OK"));
        let mut tls_idle = connector
            .connect(
                ServerName::try_from("api.openai.com").expect("sni"),
                tcp_idle,
            )
            .await
            .expect("tls");

        let second = TcpStream::connect(handle.local_addr())
            .await
            .expect("tcp connect");
        let (mut r2, mut w2) = second.into_split();
        let _ = w2
            .write_all(b"GET http://api.openai.com/ HTTP/1.1\r\nHost: api.openai.com\r\n\r\n")
            .await;
        let mut buf2 = [0u8; 32];
        let r2_res = r2.read(&mut buf2).await;
        assert!(
            matches!(r2_res, Ok(0) | Err(_)),
            "2nd connection must be dropped while limit=1 held, got {r2_res:?}"
        );

        let mut idle_buf = [0u8; 32];
        let idle_res = tokio::time::timeout(Duration::from_secs(1), tls_idle.read(&mut idle_buf))
            .await
            .expect("idle timeout should close MITM tunnel");
        assert!(matches!(idle_res, Ok(0) | Err(_)));
        drop(tls_idle);

        let (hdr_slow, tcp_slow) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr_slow.starts_with("HTTP/1.1 200 OK"));
        let mut tls_slow = connector
            .connect(
                ServerName::try_from("api.openai.com").expect("sni"),
                tcp_slow,
            )
            .await
            .expect("tls");
        let slow_req = format!(
            "POST /slow HTTP/1.1\r\nHost: api.openai.com:{port}\r\nContent-Length: 10\r\n\r\nab"
        );
        tls_slow
            .write_all(slow_req.as_bytes())
            .await
            .expect("write slow");
        tls_slow.flush().await.expect("flush slow");
        let mut slow_resp = Vec::new();
        tls_slow
            .read_to_end(&mut slow_resp)
            .await
            .expect("read 408");
        assert!(
            String::from_utf8_lossy(&slow_resp).starts_with("HTTP/1.1 408 Request Timeout"),
            "{}",
            String::from_utf8_lossy(&slow_resp)
        );
        drop(tls_slow);

        let (hdr_rev, tcp_rev) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr_rev.starts_with("HTTP/1.1 200 OK"));
        let mut tls_rev = connector
            .connect(
                ServerName::try_from("api.openai.com").expect("sni"),
                tcp_rev,
            )
            .await
            .expect("tls");

        let big_body = "x".repeat(64);
        let big_req = format!(
            "POST /big HTTP/1.1\r\nHost: api.openai.com:{port}\r\nContent-Length: \
             64\r\n\r\n{big_body}"
        );
        tls_rev
            .write_all(big_req.as_bytes())
            .await
            .expect("write big");
        tls_rev.flush().await.expect("flush big");

        let mut resp_line = Vec::new();
        let mut one_byte = [0u8; 1];
        loop {
            let n = tls_rev.read(&mut one_byte).await.expect("read 413");
            assert!(n > 0, "unexpected EOF before 413 headers");
            resp_line.push(one_byte[0]);
            if resp_line.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let hdr_str = String::from_utf8_lossy(&resp_line);
        assert!(
            hdr_str.starts_with("HTTP/1.1 413 Payload Too Large"),
            "{hdr_str}"
        );
        let cl_len: usize = hdr_str
            .lines()
            .find_map(|l| {
                l.strip_prefix("content-length:")
                    .or_else(|| l.strip_prefix("Content-Length:"))
            })
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        if cl_len > 0 {
            let mut drain = vec![0u8; cl_len];
            tls_rev
                .read_exact(&mut drain)
                .await
                .expect("drain 413 body");
        }

        registry.remove(&sandbox_id);

        let post_revoke = format!(
            "GET /after-revoke HTTP/1.1\r\nHost: api.openai.com:{port}\r\nConnection: \
             close\r\n\r\n"
        );
        tls_rev
            .write_all(post_revoke.as_bytes())
            .await
            .expect("write post revoke");
        tls_rev.flush().await.expect("flush");
        let mut rev_resp = Vec::new();
        tls_rev.read_to_end(&mut rev_resp).await.expect("read 403");
        assert!(
            String::from_utf8_lossy(&rev_resp).starts_with("HTTP/1.1 403 Forbidden"),
            "{}",
            String::from_utf8_lossy(&rev_resp)
        );
        assert_eq!(upstream.hit_count(), 0);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn mode2_supports_ip_literal_mitm_and_standalone_export_mitm_ca() {
        let upstream_pki = TestPki::new("IP Literal Root CA");
        let upstream =
            MockHttpsUpstream::spawn(upstream_pki.server_config_for_hosts(&["127.0.0.1"])).await;
        let port = upstream.port();

        let mitm_ca = EphemeralMitmCa::generate_default().expect("ca");
        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "127.0.0.1".parse().expect("ip"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::Disabled,
            MitmPolicy::AllowlistedHosts {
                rules: vec![AllowRule::with_ports(
                    "127.0.0.1".parse().expect("ip"),
                    PortFilter::exact(port).expect("port"),
                )],
            },
        );

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-ip-mitm").expect("id"),
            SandboxProfile::with_tls(policy_builder.build(), SecretVault::empty(), tls_policy),
        );
        builder
            .upstream_tls(upstream_pki.upstream_tls_custom_only())
            .mitm_ca(mitm_ca);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");
        let mitm_der = handle
            .tls_inspector()
            .mitm_root_cert_der()
            .expect("mitm der")
            .to_vec();

        let (hdr, tcp) =
            open_connect_tunnel(handle.local_addr(), &format!("127.0.0.1:{port}")).await;
        assert!(hdr.starts_with("HTTP/1.1 200 OK"), "{hdr}");

        let connector = client_tls_connector_for_der(&mitm_der);
        let mut tls = connector
            .connect(ServerName::try_from("127.0.0.1").expect("ip sni"), tcp)
            .await
            .expect("IP literal MITM handshake");

        let req =
            format!("GET /ip-mitm HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).await.expect("write");
        tls.flush().await.expect("flush");
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.expect("read");
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"),
            "{}",
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(upstream.hit_count(), 1);
        handle.shutdown().await;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let sock_path = tmp.path().join("mitm.sock");
        let exported_ca_path = tmp.path().join("mitm-ca.pem");
        let cfg_path = tmp.path().join("cfg.json");
        let cfg_json = serde_json::json!({
            "sandbox_id": "sb-cli-mitm",
            "allowed_hosts": ["api.openai.com:443"],
            "tls": {
                "mitm_enabled": true,
                "mitm_hosts": ["api.openai.com:443"]
            }
        });
        std::fs::write(&cfg_path, cfg_json.to_string()).expect("write cfg");

        struct ChildGuard(Option<std::process::Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        let bin_path = env!("CARGO_BIN_EXE_pumice-proxy");
        let mut guard = ChildGuard(Some(
            std::process::Command::new(bin_path)
                .arg("--unix-socket")
                .arg(&sock_path)
                .arg("--config")
                .arg(&cfg_path)
                .arg("--export-mitm-ca")
                .arg(&exported_ca_path)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn pumice-proxy"),
        ));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !exported_ca_path.exists() || !sock_path.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for exported CA and UDS socket"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let pem = std::fs::read_to_string(&exported_ca_path).expect("read exported ca pem");
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(!pem.contains("PRIVATE KEY"));

        let mut child = guard.0.take().expect("child");
        let pid = child.id();
        let kill_status = std::process::Command::new("kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status()
            .expect("SIGTERM");
        assert!(kill_status.success());
        let exit = tokio::task::spawn_blocking(move || child.wait())
            .await
            .expect("join")
            .expect("wait");
        assert!(exit.success());
    }

    #[tokio::test]
    async fn mode1_matched_hosts_preserves_plain_http_and_all_allowlisted_works_over_unix_socket() {
        let pki = TestPki::new("Mode1 Mixed CA");
        let https_upstream =
            MockHttpsUpstream::spawn(pki.server_config_for_hosts(&["tls.example"])).await;

        let plain_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind plain");
        let plain_port = plain_listener.local_addr().expect("addr").port();
        let plain_hits = Arc::new(AtomicUsize::new(0));
        let plain_hits_bg = Arc::clone(&plain_hits);
        let plain_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = plain_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&plain_hits_bg);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        let hits_r = Arc::clone(&hits);
                        async move {
                            hits_r.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"plain-ok")))
                                    .expect("resp"),
                            )
                        }
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "tls.example".parse().expect("host"),
                PortFilter::exact(https_upstream.port()).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "plain.example".parse().expect("host"),
                PortFilter::exact(plain_port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::MatchedHosts {
                rules: vec![
                    UpstreamTlsRule::with_port(
                        "tls.example".parse().expect("host"),
                        https_upstream.port(),
                    )
                    .expect("port"),
                ],
            },
            MitmPolicy::Disabled,
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("tls.example", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("plain.example", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode1-mixed").expect("id"),
            SandboxProfile::with_tls(policy_builder.build(), SecretVault::empty(), tls_policy),
        );
        builder
            .resolver(Arc::new(resolver.clone()))
            .upstream_tls(pki.upstream_tls_custom_only());
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn");

        let tls_req = "GET http://tls.example/hello HTTP/1.1\r\nHost: tls.example\r\nConnection: \
                       close\r\n\r\n";
        let tls_resp = send_raw_http_tcp(handle.local_addr(), tls_req).await;
        assert!(tls_resp.starts_with("HTTP/1.1 200 OK"), "{tls_resp}");
        assert_eq!(https_upstream.hit_count(), 1);

        let plain_req = format!(
            "GET http://plain.example:{plain_port}/plain HTTP/1.1\r\nHost: \
             plain.example:{plain_port}\r\nConnection: close\r\n\r\n"
        );
        let plain_resp = send_raw_http_tcp(handle.local_addr(), &plain_req).await;
        assert!(plain_resp.starts_with("HTTP/1.1 200 OK"), "{plain_resp}");
        assert!(plain_resp.ends_with("plain-ok"), "{plain_resp}");
        assert_eq!(plain_hits.load(Ordering::SeqCst), 1);
        assert_eq!(handle.metrics().tls_upgrades, 1);
        handle.shutdown().await;
        plain_task.abort();

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let uds_path = tmp.path().join("mode1.sock");
        let all_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::AllAllowlisted {
                overrides: Vec::new(),
            },
            MitmPolicy::Disabled,
        );
        let mut policy2 = EgressPolicy::builder();
        policy2
            .allow_rule(AllowRule::with_ports(
                "tls.example".parse().expect("host"),
                PortFilter::exact(https_upstream.port()).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut custom_der_tls = UpstreamTlsConfig::builder();
        custom_der_tls.root_policy(RootTrustPolicy::CustomOnly);
        custom_der_tls.add_custom_ca_der(pki.ca_der.as_ref());

        let mut uds_builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode1-uds").expect("id"),
            SandboxProfile::with_tls(policy2.build(), SecretVault::empty(), all_policy),
        );
        uds_builder
            .resolver(Arc::new(resolver))
            .upstream_tls(custom_der_tls.build().expect("tls cfg"));
        let uds_handle = uds_builder
            .build()
            .spawn_unix(&uds_path)
            .await
            .expect("spawn unix");

        let mut uds = tokio::net::UnixStream::connect(&uds_path)
            .await
            .expect("connect uds");
        let uds_req = format!(
            "GET http://tls.example:{}/via-uds HTTP/1.1\r\nHost: tls.example:{}\r\nConnection: \
             close\r\n\r\n",
            https_upstream.port(),
            https_upstream.port()
        );
        uds.write_all(uds_req.as_bytes()).await.expect("write uds");
        uds.shutdown().await.expect("shutdown uds");
        let mut uds_resp = Vec::new();
        uds.read_to_end(&mut uds_resp).await.expect("read uds");
        let uds_resp_str = String::from_utf8_lossy(&uds_resp);
        assert!(
            uds_resp_str.starts_with("HTTP/1.1 200 OK"),
            "{uds_resp_str}"
        );
        assert_eq!(https_upstream.hit_count(), 2);
        assert_eq!(uds_handle.metrics().tls_upgrades, 1);

        uds_handle.shutdown().await;
    }

    #[tokio::test]
    async fn mode2_ssrf_and_non_allowlisted_mitm_host_fail_closed_without_minting_leaf() {
        let upstream_pki = TestPki::new("Mode2 SSRF CA");
        let mitm_ca = EphemeralMitmCa::generate_default().expect("ca");
        let audit = Arc::new(MemoryAuditSink::with_capacity(16));

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "rebind-mitm.example".parse().expect("host"),
                PortFilter::exact(443).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::BlockAll);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::Disabled,
            MitmPolicy::AllowlistedHosts {
                rules: vec![
                    AllowRule::with_ports(
                        "rebind-mitm.example".parse().expect("host"),
                        PortFilter::exact(443).expect("port"),
                    ),
                    AllowRule::with_ports(
                        "not-allowlisted.example".parse().expect("host"),
                        PortFilter::exact(443).expect("port"),
                    ),
                ],
            },
        );

        let mut resolver = StaticResolver::new();
        resolver.insert(
            "rebind-mitm.example",
            [IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        );
        resolver.insert(
            "not-allowlisted.example",
            [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        );

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode2-ssrf").expect("id"),
            SandboxProfile::with_tls(policy_builder.build(), SecretVault::empty(), tls_policy),
        );
        builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>)
            .upstream_tls(upstream_pki.upstream_tls_custom_only())
            .mitm_ca(mitm_ca);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn");

        let denied_resp = send_raw_http_tcp(
            handle.local_addr(),
            "CONNECT not-allowlisted.example:443 HTTP/1.1\r\nHost: \
             not-allowlisted.example:443\r\n\r\n",
        )
        .await;
        assert!(
            denied_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "{denied_resp}"
        );

        let ssrf_resp = send_raw_http_tcp(
            handle.local_addr(),
            "CONNECT rebind-mitm.example:443 HTTP/1.1\r\nHost: rebind-mitm.example:443\r\n\r\n",
        )
        .await;
        assert!(
            ssrf_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "{ssrf_resp}"
        );

        let ca_info = handle.tls_inspector().mitm_ca_info().expect("mitm ca info");
        assert_eq!(ca_info.leaf_minted_total, 0);
        assert_eq!(handle.metrics().denied_policy, 1);
        assert_eq!(handle.metrics().denied_ssrf, 1);
        assert_eq!(handle.metrics().mitm_connects, 0);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn mode2_slowloris_header_timeout_and_stale_preconnected_socket_recovery() {
        let upstream_pki = TestPki::new("Recovery CA");
        let server_cfg = upstream_pki.server_config_for_hosts(&["api.openai.com"]);
        let acceptor = TlsAcceptor::from(server_cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let conn_seq = Arc::new(AtomicUsize::new(0));
        let conn_seq_bg = Arc::clone(&conn_seq);
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let seq = conn_seq_bg.fetch_add(1, Ordering::SeqCst);
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    if seq == 0 {
                        drop(tls);
                        return;
                    }
                    let io = TokioIo::new(tls);
                    let svc = service_fn(move |req: Request<Incoming>| async move {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(format!("ok:{}", req.uri()))))
                                .expect("resp"),
                        )
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::Disabled,
            MitmPolicy::AllowlistedHosts {
                rules: vec![AllowRule::with_ports(
                    "api.openai.com".parse().expect("host"),
                    PortFilter::exact(port).expect("port"),
                )],
            },
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let sandbox_id = SandboxId::try_new("sb-recovery").expect("id");
        let registry = SandboxRegistry::new();
        registry.upsert(
            sandbox_id.clone(),
            SandboxProfile::with_tls(policy_builder.build(), SecretVault::empty(), tls_policy),
        );

        let mitm_ca = EphemeralMitmCa::generate_default().expect("ca");
        let mut builder = ProxyServer::builder_with_registry(sandbox_id.clone(), registry.clone());
        builder
            .resolver(Arc::new(resolver))
            .upstream_tls(upstream_pki.upstream_tls_custom_only())
            .mitm_ca(mitm_ca)
            .limits(ProxyLimits {
                request_timeout: Duration::from_millis(150),
                tunnel_idle_timeout: Duration::from_secs(2),
                ..ProxyLimits::default()
            });
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn");
        let mitm_der = handle
            .tls_inspector()
            .mitm_root_cert_der()
            .expect("der")
            .to_vec();
        let connector = client_tls_connector_for_der(&mitm_der);

        let (hdr1, tcp1) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr1.starts_with("HTTP/1.1 200 OK"));
        let mut tls1 = connector
            .connect(ServerName::try_from("api.openai.com").expect("sni"), tcp1)
            .await
            .expect("tls1");
        tokio::time::sleep(Duration::from_millis(40)).await;
        let req1 = format!(
            "GET /recovered HTTP/1.1\r\nHost: api.openai.com:{port}\r\nConnection: close\r\n\r\n"
        );
        tls1.write_all(req1.as_bytes()).await.expect("write");
        tls1.flush().await.expect("flush");
        let mut resp1 = Vec::new();
        tls1.read_to_end(&mut resp1).await.expect("read");
        let resp1_str = String::from_utf8_lossy(&resp1);
        assert!(resp1_str.starts_with("HTTP/1.1 200 OK"), "{resp1_str}");
        assert!(resp1_str.ends_with("ok:/recovered"), "{resp1_str}");

        let (hdr2, tcp2) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr2.starts_with("HTTP/1.1 200 OK"));
        let mut tls2 = connector
            .connect(ServerName::try_from("api.openai.com").expect("sni"), tcp2)
            .await
            .expect("tls2");
        tls2.write_all(b"GET /bad HTTP/1.1\r\nHost: evil.example\r\n\r\n")
            .await
            .expect("write bad");
        tls2.flush().await.expect("flush bad");
        let mut hdr_buf = Vec::new();
        let mut b = [0u8; 1];
        loop {
            let n = tls2.read(&mut b).await.expect("read 400");
            assert!(n > 0);
            hdr_buf.push(b[0]);
            if hdr_buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let hdr_400 = String::from_utf8_lossy(&hdr_buf);
        assert!(hdr_400.starts_with("HTTP/1.1 400 Bad Request"), "{hdr_400}");
        let cl: usize = hdr_400
            .lines()
            .find_map(|l| {
                l.strip_prefix("content-length:")
                    .or_else(|| l.strip_prefix("Content-Length:"))
            })
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        if cl > 0 {
            let mut drain = vec![0u8; cl];
            tls2.read_exact(&mut drain).await.expect("drain 400");
        }

        registry.remove(&sandbox_id);
        let req_after =
            format!("GET /ok HTTP/1.1\r\nHost: api.openai.com:{port}\r\nConnection: close\r\n\r\n");
        tls2.write_all(req_after.as_bytes()).await.expect("write");
        tls2.flush().await.expect("flush");
        let mut resp2 = Vec::new();
        tls2.read_to_end(&mut resp2).await.expect("read 403");
        assert!(
            String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 403 Forbidden"),
            "{}",
            String::from_utf8_lossy(&resp2)
        );

        registry.upsert(
            sandbox_id,
            SandboxProfile::with_tls(
                {
                    let mut pb = EgressPolicy::builder();
                    pb.allow_rule(AllowRule::with_ports(
                        "api.openai.com".parse().expect("host"),
                        PortFilter::exact(port).expect("port"),
                    ))
                    .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);
                    pb.build()
                },
                SecretVault::empty(),
                SandboxTlsPolicy::new(
                    UpstreamTlsPolicy::Disabled,
                    MitmPolicy::AllowlistedHosts {
                        rules: vec![AllowRule::with_ports(
                            "api.openai.com".parse().expect("host"),
                            PortFilter::exact(port).expect("port"),
                        )],
                    },
                ),
            ),
        );

        let (hdr3, tcp3) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr3.starts_with("HTTP/1.1 200 OK"));
        let mut tls3 = connector
            .connect(ServerName::try_from("api.openai.com").expect("sni"), tcp3)
            .await
            .expect("tls3");
        tls3.write_all(b"GET /stall HTTP/1.1\r\nX-Partial: ")
            .await
            .expect("write partial hdr");
        tls3.flush().await.expect("flush partial hdr");
        let mut slow_buf = [0u8; 64];
        let slow_res = tokio::time::timeout(Duration::from_secs(1), tls3.read(&mut slow_buf))
            .await
            .expect("header_read_timeout must close slowloris MITM header");
        assert!(matches!(slow_res, Ok(0) | Err(_)));

        handle.shutdown().await;
        upstream_task.abort();
    }

    #[tokio::test]
    async fn mode1_accept_encoding_hardening_for_secret_vs_passthrough() {
        let pki = TestPki::new("Mode1 Accept-Encoding Test CA");
        let upstream = MockHttpsUpstream::spawn(
            pki.server_config_for_hosts(&["api.openai.com", "cdn.example.com"]),
        )
        .await;
        let port = upstream.port();

        let placeholder = PlaceholderToken::try_new("pumice_secret_mode1_ae_01").expect("ph");
        let real_secret = "sk-live-mode1-ae-secret-value-123456";
        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(
                SecretBinding::try_new(
                    "OPENAI_API_KEY",
                    placeholder.clone(),
                    SecretValue::try_new("OPENAI_API_KEY", real_secret).expect("secret"),
                    vec!["api.openai.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            )
            .mismatch_action(PlaceholderMismatchAction::RejectRequest);
        let vault = vault_builder.build().expect("vault");

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "cdn.example.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::MatchedHosts {
                rules: vec![
                    UpstreamTlsRule::with_port("api.openai.com".parse().expect("host"), port)
                        .expect("port"),
                    UpstreamTlsRule::with_port("cdn.example.com".parse().expect("host"), port)
                        .expect("port"),
                ],
            },
            MitmPolicy::Disabled,
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("cdn.example.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode1-ae").expect("id"),
            SandboxProfile::with_tls(policy_builder.build(), vault, tls_policy),
        );
        builder
            .resolver(Arc::new(resolver))
            .upstream_tls(pki.upstream_tls_custom_only());
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let secret_req = format!(
            "POST http://api.openai.com/v1/chat/completions HTTP/1.1\r\nHost: \
             api.openai.com\r\nAuthorization: Bearer {placeholder}\r\nAccept-Encoding: \
             gzip\r\nAccept-Encoding: br, zstd\r\nContent-Length: 14\r\nConnection: \
             close\r\n\r\n{{\"prompt\":123}}"
        );
        let secret_resp = send_raw_http_tcp(handle.local_addr(), &secret_req).await;
        assert!(secret_resp.starts_with("HTTP/1.1 200 OK"), "{secret_resp}");
        assert!(!secret_resp.contains(real_secret), "{secret_resp}");
        assert!(secret_resp.contains(placeholder.as_str()), "{secret_resp}");

        let host_only_req = "GET http://api.openai.com/v1/models HTTP/1.1\r\nHost: \
                             api.openai.com\r\nConnection: close\r\n\r\n";
        let host_only_resp = send_raw_http_tcp(handle.local_addr(), host_only_req).await;
        assert!(
            host_only_resp.starts_with("HTTP/1.1 200 OK"),
            "{host_only_resp}"
        );

        let passthrough_req = "GET http://cdn.example.com/archive.tar.gz HTTP/1.1\r\nHost: \
                               cdn.example.com\r\nAccept-Encoding: gzip\r\nConnection: \
                               close\r\n\r\n";
        let passthrough_resp = send_raw_http_tcp(handle.local_addr(), passthrough_req).await;
        assert!(
            passthrough_resp.starts_with("HTTP/1.1 200 OK"),
            "{passthrough_resp}"
        );

        let recorded = upstream.recorded().await;
        assert_eq!(recorded.len(), 3);

        for idx in [0usize, 1usize] {
            let ae_vals: Vec<&str> = recorded[idx]
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
                .map(|(_, v)| v.as_str())
                .collect();
            assert_eq!(
                ae_vals,
                vec!["identity"],
                "secret-scrubbing upstream request {idx} must override Accept-Encoding: {:?}",
                recorded[idx].headers
            );
        }

        let passthrough_ae: Vec<&str> = recorded[2]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(
            passthrough_ae,
            vec!["gzip"],
            "non-secret host must preserve Accept-Encoding: gzip: {:?}",
            recorded[2].headers
        );

        handle.shutdown().await;

        let mut empty_policy = EgressPolicy::builder();
        empty_policy
            .allow_rule(AllowRule::with_ports(
                "cdn.example.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);
        let empty_tls = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::MatchedHosts {
                rules: vec![
                    UpstreamTlsRule::with_port("cdn.example.com".parse().expect("host"), port)
                        .expect("port"),
                ],
            },
            MitmPolicy::Disabled,
        );
        let mut empty_resolver = StaticResolver::new();
        empty_resolver.insert("cdn.example.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let mut empty_builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode1-empty-ae").expect("id"),
            SandboxProfile::with_tls(empty_policy.build(), SecretVault::empty(), empty_tls),
        );
        empty_builder
            .resolver(Arc::new(empty_resolver))
            .upstream_tls(pki.upstream_tls_custom_only());
        let empty_handle = empty_builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn empty proxy");

        let empty_resp = send_raw_http_tcp(empty_handle.local_addr(), passthrough_req).await;
        assert!(empty_resp.starts_with("HTTP/1.1 200 OK"), "{empty_resp}");
        let recorded = upstream.recorded().await;
        assert_eq!(recorded.len(), 4);
        let empty_ae: Vec<&str> = recorded[3]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(empty_ae, vec!["gzip"]);

        empty_handle.shutdown().await;
        upstream.task.abort();
    }

    #[tokio::test]
    async fn mode2_mitm_accept_encoding_hardening_for_secret_vs_passthrough() {
        let pki = TestPki::new("Mode2 MITM Accept-Encoding Test CA");
        let upstream = MockHttpsUpstream::spawn(
            pki.server_config_for_hosts(&["api.openai.com", "cdn.example.com"]),
        )
        .await;
        let port = upstream.port();

        let placeholder = PlaceholderToken::try_new("pumice_secret_mode2_ae_01").expect("ph");
        let real_secret = "sk-live-mode2-ae-secret-value-654321";
        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(
                SecretBinding::try_new(
                    "OPENAI_API_KEY",
                    placeholder.clone(),
                    SecretValue::try_new("OPENAI_API_KEY", real_secret).expect("secret"),
                    vec!["api.openai.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            )
            .mismatch_action(PlaceholderMismatchAction::RejectRequest);
        let vault = vault_builder.build().expect("vault");

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "cdn.example.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::Disabled,
            MitmPolicy::AllowlistedHosts {
                rules: vec![
                    AllowRule::with_ports(
                        "api.openai.com".parse().expect("host"),
                        PortFilter::exact(port).expect("port"),
                    ),
                    AllowRule::with_ports(
                        "cdn.example.com".parse().expect("host"),
                        PortFilter::exact(port).expect("port"),
                    ),
                ],
            },
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("cdn.example.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mitm_ca = EphemeralMitmCa::generate_default().expect("mitm ca");
        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode2-ae").expect("id"),
            SandboxProfile::with_tls(policy_builder.build(), vault, tls_policy),
        );
        builder
            .resolver(Arc::new(resolver))
            .upstream_tls(pki.upstream_tls_custom_only())
            .mitm_ca(mitm_ca);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");
        let mitm_der = handle
            .tls_inspector()
            .mitm_root_cert_der()
            .expect("mitm root")
            .to_vec();
        let connector = client_tls_connector_for_der(&mitm_der);

        let (hdr1, tcp1) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr1.starts_with("HTTP/1.1 200 OK"), "{hdr1}");
        let mut tls1 = connector
            .connect(ServerName::try_from("api.openai.com").expect("sni"), tcp1)
            .await
            .expect("tls1");
        let secret_req = format!(
            "POST /v1/responses HTTP/1.1\r\nHost: api.openai.com:{port}\r\nAuthorization: Bearer \
             {placeholder}\r\nAccept-Encoding: gzip, br\r\nContent-Length: 10\r\nConnection: \
             close\r\n\r\n{{\"x\":true}}"
        );
        tls1.write_all(secret_req.as_bytes())
            .await
            .expect("write secret req");
        tls1.flush().await.expect("flush secret req");
        let mut resp1 = Vec::new();
        tls1.read_to_end(&mut resp1).await.expect("read resp1");
        let resp1_str = String::from_utf8_lossy(&resp1);
        assert!(resp1_str.starts_with("HTTP/1.1 200 OK"), "{resp1_str}");
        assert!(!resp1_str.contains(real_secret), "{resp1_str}");
        assert!(resp1_str.contains(placeholder.as_str()), "{resp1_str}");

        let (hdr2, tcp2) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr2.starts_with("HTTP/1.1 200 OK"), "{hdr2}");
        let mut tls2 = connector
            .connect(ServerName::try_from("api.openai.com").expect("sni"), tcp2)
            .await
            .expect("tls2");
        let host_only_req = format!(
            "GET /v1/models HTTP/1.1\r\nHost: api.openai.com:{port}\r\nAccept-Encoding: gzip, \
             br\r\nConnection: close\r\n\r\n"
        );
        tls2.write_all(host_only_req.as_bytes())
            .await
            .expect("write host_only");
        tls2.flush().await.expect("flush host_only");
        let mut resp2 = Vec::new();
        tls2.read_to_end(&mut resp2).await.expect("read resp2");
        assert!(
            String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"),
            "{}",
            String::from_utf8_lossy(&resp2)
        );

        let (hdr3, tcp3) =
            open_connect_tunnel(handle.local_addr(), &format!("cdn.example.com:{port}")).await;
        assert!(hdr3.starts_with("HTTP/1.1 200 OK"), "{hdr3}");
        let mut tls3 = connector
            .connect(ServerName::try_from("cdn.example.com").expect("sni"), tcp3)
            .await
            .expect("tls3");
        let passthrough_req = format!(
            "GET /archive.tar.gz HTTP/1.1\r\nHost: cdn.example.com:{port}\r\nAccept-Encoding: \
             gzip\r\nConnection: close\r\n\r\n"
        );
        tls3.write_all(passthrough_req.as_bytes())
            .await
            .expect("write passthrough");
        tls3.flush().await.expect("flush passthrough");
        let mut resp3 = Vec::new();
        tls3.read_to_end(&mut resp3).await.expect("read resp3");
        assert!(
            String::from_utf8_lossy(&resp3).starts_with("HTTP/1.1 200 OK"),
            "{}",
            String::from_utf8_lossy(&resp3)
        );

        let recorded = upstream.recorded().await;
        assert_eq!(recorded.len(), 3);
        for idx in [0usize, 1usize] {
            let ae_vals: Vec<&str> = recorded[idx]
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
                .map(|(_, v)| v.as_str())
                .collect();
            assert_eq!(
                ae_vals,
                vec!["identity"],
                "MITM secret-scrubbing upstream request {idx} must override Accept-Encoding: {:?}",
                recorded[idx].headers
            );
        }

        let passthrough_ae: Vec<&str> = recorded[2]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(
            passthrough_ae,
            vec!["gzip"],
            "MITM non-secret host must preserve Accept-Encoding: gzip: {:?}",
            recorded[2].headers
        );

        handle.shutdown().await;

        let mut empty_policy = EgressPolicy::builder();
        empty_policy
            .allow_rule(AllowRule::with_ports(
                "cdn.example.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);
        let empty_tls = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::Disabled,
            MitmPolicy::AllowlistedHosts {
                rules: vec![AllowRule::with_ports(
                    "cdn.example.com".parse().expect("host"),
                    PortFilter::exact(port).expect("port"),
                )],
            },
        );
        let mut empty_resolver = StaticResolver::new();
        empty_resolver.insert("cdn.example.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let empty_ca = EphemeralMitmCa::generate_default().expect("empty ca");
        let mut empty_builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode2-empty-ae").expect("id"),
            SandboxProfile::with_tls(empty_policy.build(), SecretVault::empty(), empty_tls),
        );
        empty_builder
            .resolver(Arc::new(empty_resolver))
            .upstream_tls(pki.upstream_tls_custom_only())
            .mitm_ca(empty_ca);
        let empty_handle = empty_builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn empty proxy");
        let empty_der = empty_handle
            .tls_inspector()
            .mitm_root_cert_der()
            .expect("empty root")
            .to_vec();
        let empty_connector = client_tls_connector_for_der(&empty_der);
        let (hdr4, tcp4) = open_connect_tunnel(
            empty_handle.local_addr(),
            &format!("cdn.example.com:{port}"),
        )
        .await;
        assert!(hdr4.starts_with("HTTP/1.1 200 OK"), "{hdr4}");
        let mut tls4 = empty_connector
            .connect(ServerName::try_from("cdn.example.com").expect("sni"), tcp4)
            .await
            .expect("tls4");
        tls4.write_all(passthrough_req.as_bytes())
            .await
            .expect("write empty passthrough");
        tls4.flush().await.expect("flush empty passthrough");
        let mut resp4 = Vec::new();
        tls4.read_to_end(&mut resp4).await.expect("read resp4");
        assert!(
            String::from_utf8_lossy(&resp4).starts_with("HTTP/1.1 200 OK"),
            "{}",
            String::from_utf8_lossy(&resp4)
        );
        let recorded = upstream.recorded().await;
        assert_eq!(recorded.len(), 4);
        let empty_ae: Vec<&str> = recorded[3]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(empty_ae, vec!["gzip"]);

        empty_handle.shutdown().await;
        upstream.task.abort();
    }

    #[tokio::test]
    async fn plain_http_accept_encoding_hardening_for_secret_vs_passthrough() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind plain http upstream");
        let port = listener.local_addr().expect("local addr").port();
        let recorded: Arc<Mutex<Vec<RecordedHttpsRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let rec = Arc::clone(&recorded_bg);
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let rec_r = Arc::clone(&rec);
                        async move {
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
                                .expect("read plain body")
                                .to_bytes();
                            let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
                            rec_r.lock().await.push(RecordedHttpsRequest {
                                sni: None,
                                method,
                                uri,
                                headers,
                                body: body_str.clone(),
                            });
                            let resp_json = serde_json::json!({
                                "echo_auth": echo_auth,
                                "echo_body": body_str,
                            })
                            .to_string();
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(resp_json)))
                                    .expect("plain response"),
                            )
                        }
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let placeholder = PlaceholderToken::try_new("pumice_secret_plain_ae_01").expect("ph");
        let real_secret = "sk-live-plain-http-ae-secret-999999";
        let mut vault_builder = SecretVault::builder();
        vault_builder
            .add_binding(
                SecretBinding::try_new(
                    "OPENAI_API_KEY",
                    placeholder.clone(),
                    SecretValue::try_new("OPENAI_API_KEY", real_secret).expect("secret"),
                    vec!["api.openai.com".parse().expect("host")],
                    InjectionTargets::headers_only(),
                )
                .expect("binding"),
            )
            .mismatch_action(PlaceholderMismatchAction::RejectRequest);
        let vault = vault_builder.build().expect("vault");

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "cdn.example.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("cdn.example.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-plain-ae").expect("id"),
            SandboxProfile::new(policy_builder.build(), vault),
        );
        builder.resolver(Arc::new(resolver));
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn plain proxy");

        let secret_req = format!(
            "POST http://api.openai.com:{port}/v1/chat HTTP/1.1\r\nHost: \
             api.openai.com:{port}\r\nAuthorization: Bearer {placeholder}\r\nAccept-Encoding: \
             gzip, br\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{{\"a\":123}}"
        );
        let secret_resp = send_raw_http_tcp(handle.local_addr(), &secret_req).await;
        assert!(secret_resp.starts_with("HTTP/1.1 200 OK"), "{secret_resp}");
        assert!(!secret_resp.contains(real_secret), "{secret_resp}");
        assert!(secret_resp.contains(placeholder.as_str()), "{secret_resp}");

        let passthrough_req = format!(
            "GET http://cdn.example.com:{port}/bundle.tgz HTTP/1.1\r\nHost: \
             cdn.example.com:{port}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
        );
        let passthrough_resp = send_raw_http_tcp(handle.local_addr(), &passthrough_req).await;
        assert!(
            passthrough_resp.starts_with("HTTP/1.1 200 OK"),
            "{passthrough_resp}"
        );

        let rec = recorded.lock().await;
        assert_eq!(rec.len(), 2);
        let secret_ae: Vec<&str> = rec[0]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(secret_ae, vec!["identity"]);
        let pass_ae: Vec<&str> = rec[1]
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(pass_ae, vec!["gzip"]);

        drop(rec);
        handle.shutdown().await;
        upstream_task.abort();
    }

    async fn spawn_encoding_mock_https_upstream(
        server_config: Arc<ServerConfig>,
        real_secret: String,
    ) -> MockHttpsUpstream {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind encoding mock HTTPS upstream");
        let addr = listener.local_addr().expect("local addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let acceptor = TlsAcceptor::from(server_config);

        let hits_bg = Arc::clone(&hits);
        let reqs_bg = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor_c = acceptor.clone();
                let hits_c = Arc::clone(&hits_bg);
                let reqs_c = Arc::clone(&reqs_bg);
                let secret_c = real_secret.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor_c.accept(tcp).await else {
                        return;
                    };
                    let sni = tls.get_ref().1.server_name().map(ToOwned::to_owned);
                    let io = TokioIo::new(tls);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits_r = Arc::clone(&hits_c);
                        let reqs_r = Arc::clone(&reqs_c);
                        let sni_r = sni.clone();
                        let secret_r = secret_c.clone();
                        async move {
                            hits_r.fetch_add(1, Ordering::SeqCst);
                            let method = req.method().to_string();
                            let uri = req.uri().to_string();
                            let mut headers = Vec::new();
                            for (k, v) in req.headers() {
                                headers.push((
                                    k.as_str().to_owned(),
                                    v.to_str().unwrap_or("<bin>").to_owned(),
                                ));
                            }
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .expect("read body")
                                .to_bytes();
                            let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
                            reqs_r.lock().await.push(RecordedHttpsRequest {
                                sni: sni_r,
                                method,
                                uri: uri.clone(),
                                headers,
                                body: body_str,
                            });

                            let mut builder = Response::builder().status(StatusCode::OK);
                            let resp_body = match uri.as_str() {
                                "/gzip" => {
                                    builder = builder.header("content-encoding", "gzip");
                                    Bytes::from(format!("compressed-payload:{secret_r}"))
                                }
                                "/deflate" => {
                                    builder = builder.header("content-encoding", "deflate");
                                    Bytes::from(format!("compressed-payload:{secret_r}"))
                                }
                                "/br" => {
                                    builder = builder.header("content-encoding", "br");
                                    Bytes::from(format!("compressed-payload:{secret_r}"))
                                }
                                "/zstd" => {
                                    builder = builder.header("content-encoding", "zstd");
                                    Bytes::from(format!("compressed-payload:{secret_r}"))
                                }
                                "/multi-ce" => {
                                    builder = builder
                                        .header("content-encoding", "identity")
                                        .header("content-encoding", "gzip, br");
                                    Bytes::from(format!("compressed-payload:{secret_r}"))
                                }
                                "/ce-secret-leak" => {
                                    builder = builder
                                        .header("content-encoding", format!("gzip, {secret_r}"));
                                    Bytes::from_static(b"compressed-secret-header")
                                }
                                "/identity" => {
                                    builder = builder.header("content-encoding", "identity");
                                    Bytes::from(format!("echo:{secret_r}"))
                                }
                                _ => Bytes::from(format!("plain:{secret_r}")),
                            };
                            Ok::<_, std::convert::Infallible>(
                                builder.body(Full::new(resp_body)).expect("valid resp"),
                            )
                        }
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        MockHttpsUpstream {
            addr,
            hits,
            requests,
            task,
        }
    }

    #[tokio::test]
    async fn plain_http_compressed_response_fails_closed_on_secret_request_and_allows_identity_and_non_secret()
     {
        let real_secret = "SK-Plain-Compressed-Secret-987654".to_owned();
        let placeholder = PlaceholderToken::try_new("pumice_secret_plain_ce_01").expect("ph");

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind plain http upstream");
        let port = listener.local_addr().expect("addr").port();
        let secret_bg = real_secret.clone();
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let sec = secret_bg.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let sec_r = sec.clone();
                        let path = req.uri().path().to_owned();
                        async move {
                            let mut builder = Response::builder().status(StatusCode::OK);
                            let body = match path.as_str() {
                                "/gzip" => {
                                    builder = builder.header("content-encoding", "gzip");
                                    Bytes::from(format!("gzip-secret:{sec_r}"))
                                }
                                "/deflate" => {
                                    builder = builder.header("content-encoding", "deflate");
                                    Bytes::from(format!("deflate-secret:{sec_r}"))
                                }
                                "/br" => {
                                    builder = builder.header("content-encoding", "br");
                                    Bytes::from(format!("br-secret:{sec_r}"))
                                }
                                "/zstd" => {
                                    builder = builder.header("content-encoding", "zstd");
                                    Bytes::from(format!("zstd-secret:{sec_r}"))
                                }
                                "/multi-ce" => {
                                    builder = builder
                                        .header("content-encoding", "identity")
                                        .header("content-encoding", "gzip");
                                    Bytes::from(format!("multi-secret:{sec_r}"))
                                }
                                "/ce-secret-leak" => {
                                    builder = builder
                                        .header("content-encoding", format!("gzip, {sec_r}"));
                                    Bytes::from_static(b"header-secret")
                                }
                                "/identity" => {
                                    builder = builder.header("content-encoding", "identity");
                                    Bytes::from(format!("echo:{sec_r}"))
                                }
                                _ => {
                                    builder = builder.header("content-encoding", "gzip");
                                    Bytes::from_static(b"cdn-gzip-ok")
                                }
                            };
                            Ok::<_, std::convert::Infallible>(
                                builder.body(Full::new(body)).expect("resp"),
                            )
                        }
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let mut vault_builder = SecretVault::builder();
        vault_builder.add_binding(
            SecretBinding::try_new(
                "OPENAI_API_KEY",
                placeholder.clone(),
                SecretValue::try_new("OPENAI_API_KEY", &real_secret).expect("secret"),
                vec!["api.openai.com".parse().expect("host")],
                InjectionTargets::headers_only(),
            )
            .expect("binding"),
        );

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "cdn.example.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("cdn.example.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let audit = Arc::new(MemoryAuditSink::with_capacity(32));
        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-plain-ce").expect("id"),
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

        for path in [
            "/gzip",
            "/deflate",
            "/br",
            "/zstd",
            "/multi-ce",
            "/ce-secret-leak",
        ] {
            let req = format!(
                "GET http://api.openai.com:{port}{path} HTTP/1.1\r\nHost: \
                 api.openai.com:{port}\r\nAuthorization: Bearer {placeholder}\r\nConnection: \
                 close\r\n\r\n"
            );
            let resp = send_raw_http_tcp(handle.local_addr(), &req).await;
            assert!(
                resp.starts_with("HTTP/1.1 502 Bad Gateway"),
                "{path}: {resp}"
            );
            assert!(
                !resp.contains(&real_secret),
                "real secret leaked on {path}: {resp}"
            );
        }

        let host_only_req = format!(
            "GET http://api.openai.com:{port}/gzip HTTP/1.1\r\nHost: \
             api.openai.com:{port}\r\nConnection: close\r\n\r\n"
        );
        let host_only_resp = send_raw_http_tcp(handle.local_addr(), &host_only_req).await;
        assert!(
            host_only_resp.starts_with("HTTP/1.1 502 Bad Gateway"),
            "{host_only_resp}"
        );
        assert!(!host_only_resp.contains(&real_secret));

        let id_req = format!(
            "GET http://api.openai.com:{port}/identity HTTP/1.1\r\nHost: \
             api.openai.com:{port}\r\nAuthorization: Bearer {placeholder}\r\nConnection: \
             close\r\n\r\n"
        );
        let id_resp = send_raw_http_tcp(handle.local_addr(), &id_req).await;
        assert!(id_resp.starts_with("HTTP/1.1 200 OK"), "{id_resp}");
        assert!(!id_resp.contains(&real_secret), "{id_resp}");
        assert!(id_resp.contains(placeholder.as_str()), "{id_resp}");

        let cdn_req = format!(
            "GET http://cdn.example.com:{port}/archive.tgz HTTP/1.1\r\nHost: \
             cdn.example.com:{port}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
        );
        let cdn_resp = send_raw_http_tcp(handle.local_addr(), &cdn_req).await;
        assert!(cdn_resp.starts_with("HTTP/1.1 200 OK"), "{cdn_resp}");
        assert!(cdn_resp.contains("cdn-gzip-ok"), "{cdn_resp}");

        let metrics = handle.metrics();
        assert_eq!(metrics.upstream_errors, 7);
        assert_eq!(metrics.http_allowed, 2);

        let events = audit.snapshot();
        let upstream_err_reasons: Vec<&str> = events
            .iter()
            .filter_map(|e| match &e.decision {
                AuditDecision::UpstreamError { reason } => Some(reason.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(upstream_err_reasons.len(), 7);
        for reason in upstream_err_reasons {
            assert!(reason.contains("Content-Encoding"), "reason: {reason}");
            assert!(
                !reason.contains(&real_secret),
                "audit reason leaked secret: {reason}"
            );
            assert!(
                !reason.contains(&real_secret.to_ascii_lowercase()),
                "audit reason leaked lowercased secret: {reason}"
            );
        }

        handle.shutdown().await;
        upstream_task.abort();
    }

    #[tokio::test]
    async fn mode1_compressed_response_fails_closed_on_secret_request_and_allows_identity_and_non_secret()
     {
        let pki = TestPki::new("Mode1 Compressed Fail-Closed CA");
        let real_secret = "sk-mode1-compressed-secret-123456".to_owned();
        let placeholder = PlaceholderToken::try_new("pumice_secret_mode1_ce_01").expect("ph");

        let upstream = spawn_encoding_mock_https_upstream(
            pki.server_config_for_hosts(&["api.openai.com", "cdn.example.com"]),
            real_secret.clone(),
        )
        .await;
        let port = upstream.port();

        let mut vault_builder = SecretVault::builder();
        vault_builder.add_binding(
            SecretBinding::try_new(
                "OPENAI_API_KEY",
                placeholder.clone(),
                SecretValue::try_new("OPENAI_API_KEY", &real_secret).expect("secret"),
                vec!["api.openai.com".parse().expect("host")],
                InjectionTargets::headers_only(),
            )
            .expect("binding"),
        );

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "cdn.example.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::MatchedHosts {
                rules: vec![
                    UpstreamTlsRule::with_port("api.openai.com".parse().expect("host"), port)
                        .expect("port"),
                    UpstreamTlsRule::with_port("cdn.example.com".parse().expect("host"), port)
                        .expect("port"),
                ],
            },
            MitmPolicy::Disabled,
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("cdn.example.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let audit = Arc::new(MemoryAuditSink::with_capacity(32));
        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode1-ce").expect("id"),
            SandboxProfile::with_tls(
                policy_builder.build(),
                vault_builder.build().expect("vault"),
                tls_policy,
            ),
        );
        builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>)
            .upstream_tls(pki.upstream_tls_custom_only());
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        for path in ["/gzip", "/deflate", "/br", "/zstd", "/multi-ce"] {
            let req = format!(
                "GET http://api.openai.com{path} HTTP/1.1\r\nHost: \
                 api.openai.com\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n"
            );
            let resp = send_raw_http_tcp(handle.local_addr(), &req).await;
            assert!(
                resp.starts_with("HTTP/1.1 502 Bad Gateway"),
                "{path}: {resp}"
            );
            assert!(!resp.contains(&real_secret), "{path}: {resp}");
        }

        let host_only = "GET http://api.openai.com/gzip HTTP/1.1\r\nHost: \
                         api.openai.com\r\nConnection: close\r\n\r\n";
        let host_only_resp = send_raw_http_tcp(handle.local_addr(), host_only).await;
        assert!(
            host_only_resp.starts_with("HTTP/1.1 502 Bad Gateway"),
            "{host_only_resp}"
        );

        let id_req = format!(
            "GET http://api.openai.com/identity HTTP/1.1\r\nHost: \
             api.openai.com\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n"
        );
        let id_resp = send_raw_http_tcp(handle.local_addr(), &id_req).await;
        assert!(id_resp.starts_with("HTTP/1.1 200 OK"), "{id_resp}");
        assert!(!id_resp.contains(&real_secret), "{id_resp}");
        assert!(id_resp.contains(placeholder.as_str()), "{id_resp}");

        let cdn_req = "GET http://cdn.example.com/gzip HTTP/1.1\r\nHost: \
                       cdn.example.com\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n";
        let cdn_resp = send_raw_http_tcp(handle.local_addr(), cdn_req).await;
        assert!(cdn_resp.starts_with("HTTP/1.1 200 OK"), "{cdn_resp}");
        assert!(cdn_resp.contains("compressed-payload:"), "{cdn_resp}");

        let metrics = handle.metrics();
        assert_eq!(metrics.upstream_errors, 6);
        assert_eq!(metrics.http_allowed, 2);
        assert_eq!(metrics.tls_upgrades, 2);

        let events = audit.snapshot();
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e.decision, AuditDecision::UpstreamError { .. }))
                .count(),
            6
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn mode2_mitm_compressed_response_fails_closed_on_secret_request_and_allows_identity_and_non_secret()
     {
        let pki = TestPki::new("Mode2 MITM Compressed Fail-Closed CA");
        let real_secret = "sk-mode2-compressed-secret-654321".to_owned();
        let placeholder = PlaceholderToken::try_new("pumice_secret_mode2_ce_01").expect("ph");

        let upstream = spawn_encoding_mock_https_upstream(
            pki.server_config_for_hosts(&["api.openai.com", "cdn.example.com"]),
            real_secret.clone(),
        )
        .await;
        let port = upstream.port();

        let mut vault_builder = SecretVault::builder();
        vault_builder.add_binding(
            SecretBinding::try_new(
                "OPENAI_API_KEY",
                placeholder.clone(),
                SecretValue::try_new("OPENAI_API_KEY", &real_secret).expect("secret"),
                vec!["api.openai.com".parse().expect("host")],
                InjectionTargets::headers_only(),
            )
            .expect("binding"),
        );

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.openai.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .allow_rule(AllowRule::with_ports(
                "cdn.example.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::Disabled,
            MitmPolicy::AllowlistedHosts {
                rules: vec![
                    AllowRule::with_ports(
                        "api.openai.com".parse().expect("host"),
                        PortFilter::exact(port).expect("port"),
                    ),
                    AllowRule::with_ports(
                        "cdn.example.com".parse().expect("host"),
                        PortFilter::exact(port).expect("port"),
                    ),
                ],
            },
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.openai.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        resolver.insert("cdn.example.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let audit = Arc::new(MemoryAuditSink::with_capacity(32));
        let mitm_ca = EphemeralMitmCa::generate_default().expect("mitm ca");
        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mode2-ce").expect("id"),
            SandboxProfile::with_tls(
                policy_builder.build(),
                vault_builder.build().expect("vault"),
                tls_policy,
            ),
        );
        builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>)
            .upstream_tls(pki.upstream_tls_custom_only())
            .mitm_ca(mitm_ca);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let mitm_der = handle
            .tls_inspector()
            .mitm_root_cert_der()
            .expect("mitm root")
            .to_vec();
        let connector = client_tls_connector_for_der(&mitm_der);

        let (hdr1, tcp1) =
            open_connect_tunnel(handle.local_addr(), &format!("api.openai.com:{port}")).await;
        assert!(hdr1.starts_with("HTTP/1.1 200 OK"), "{hdr1}");
        let mut tls1 = connector
            .connect(ServerName::try_from("api.openai.com").expect("sni"), tcp1)
            .await
            .expect("tls1");
        let reqs = format!(
            "GET /gzip HTTP/1.1\r\nHost: api.openai.com:{port}\r\nAuthorization: Bearer \
             {placeholder}\r\n\r\n\
             GET /zstd HTTP/1.1\r\nHost: api.openai.com:{port}\r\n\r\n\
             GET /identity HTTP/1.1\r\nHost: api.openai.com:{port}\r\nAuthorization: Bearer \
             {placeholder}\r\nConnection: close\r\n\r\n"
        );
        tls1.write_all(reqs.as_bytes()).await.expect("write reqs");
        tls1.flush().await.expect("flush reqs");
        let mut resp_bytes = Vec::new();
        tls1.read_to_end(&mut resp_bytes).await.expect("read resps");
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert_eq!(
            resp_str.matches("HTTP/1.1 502 Bad Gateway").count(),
            2,
            "expected two 502 responses in keep-alive MITM stream: {resp_str}"
        );
        assert!(resp_str.contains("HTTP/1.1 200 OK"), "{resp_str}");
        assert!(!resp_str.contains(&real_secret), "{resp_str}");
        assert!(resp_str.contains(placeholder.as_str()), "{resp_str}");

        let (hdr2, tcp2) =
            open_connect_tunnel(handle.local_addr(), &format!("cdn.example.com:{port}")).await;
        assert!(hdr2.starts_with("HTTP/1.1 200 OK"), "{hdr2}");
        let mut tls2 = connector
            .connect(ServerName::try_from("cdn.example.com").expect("sni"), tcp2)
            .await
            .expect("tls2");
        let cdn_req = format!(
            "GET /br HTTP/1.1\r\nHost: cdn.example.com:{port}\r\nAccept-Encoding: \
             br\r\nConnection: close\r\n\r\n"
        );
        tls2.write_all(cdn_req.as_bytes()).await.expect("write cdn");
        tls2.flush().await.expect("flush cdn");
        let mut cdn_resp = Vec::new();
        tls2.read_to_end(&mut cdn_resp).await.expect("read cdn");
        let cdn_str = String::from_utf8_lossy(&cdn_resp);
        assert!(cdn_str.starts_with("HTTP/1.1 200 OK"), "{cdn_str}");
        assert!(cdn_str.contains("compressed-payload:"), "{cdn_str}");

        let metrics = handle.metrics();
        assert_eq!(metrics.upstream_errors, 2);
        assert_eq!(metrics.mitm_requests, 2);
        assert_eq!(metrics.http_allowed, 2);

        let events = audit.snapshot();
        let err_events: Vec<_> = events
            .iter()
            .filter(|e| matches!(e.decision, AuditDecision::UpstreamError { .. }))
            .collect();
        assert_eq!(err_events.len(), 2);

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn mode2_mitm_enforces_l7_capabilities_read_only_hosts_and_scoped_secrets() {
        let pki = TestPki::new("Upstream Test Root");
        let server_cfg = pki.server_config_for_hosts(&["api.github.com"]);
        let upstream = MockHttpsUpstream::spawn(server_cfg).await;
        let port = upstream.port();

        let mitm_ca = EphemeralMitmCa::generate_default().expect("ephemeral ca");
        let audit = Arc::new(MemoryAuditSink::with_capacity(32));

        let gh_placeholder = PlaceholderToken::generate();
        let real_gh = "ghp_mitmScopedToken0123456789";

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_rule(AllowRule::with_ports(
                "api.github.com".parse().expect("host"),
                PortFilter::exact(port).expect("port"),
            ))
            .private_ip_policy(PrivateIpPolicy::AllowLoopbackOnly)
            .read_only_host("api.github.com".parse().expect("host"))
            .capability(
                HttpCapabilityRule::try_new(
                    "api.github.com".parse().expect("host"),
                    vec!["GET".into(), "HEAD".into()],
                    vec!["/repos/org".into()],
                )
                .expect("cap rule"),
            )
            .expect("add cap rule");

        let scoped = SecretBinding::try_new_scoped(
            "GITHUB_TOKEN",
            gh_placeholder.clone(),
            SecretValue::try_new("GITHUB_TOKEN", real_gh).expect("secret"),
            vec!["api.github.com".parse().expect("host")],
            InjectionTargets::headers_only(),
            vec!["GET".into()],
            vec!["/repos/org/pulls".into()],
        )
        .expect("scoped binding");
        let mut vault_builder = SecretVault::builder();
        vault_builder.add_binding(scoped);

        let tls_policy = SandboxTlsPolicy::new(
            UpstreamTlsPolicy::Disabled,
            MitmPolicy::AllowlistedHosts {
                rules: vec![AllowRule::with_ports(
                    "api.github.com".parse().expect("host"),
                    PortFilter::exact(port).expect("port"),
                )],
            },
        );

        let mut resolver = StaticResolver::new();
        resolver.insert("api.github.com", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let mut builder = ProxyServer::builder(
            SandboxId::try_new("sb-mitm-l7").expect("id"),
            SandboxProfile::with_tls(
                policy_builder.build(),
                vault_builder.build().expect("vault"),
                tls_policy,
            ),
        );
        builder
            .resolver(Arc::new(resolver))
            .audit_sink(Arc::clone(&audit) as Arc<_>)
            .upstream_tls(pki.upstream_tls_custom_only())
            .mitm_ca(mitm_ca);
        let handle = builder
            .build()
            .spawn_tcp("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn proxy");

        let mitm_der = handle
            .tls_inspector()
            .mitm_root_cert_der()
            .expect("mitm root")
            .to_vec();
        let connector = client_tls_connector_for_der(&mitm_der);

        let (hdr, tcp) =
            open_connect_tunnel(handle.local_addr(), &format!("api.github.com:{port}")).await;
        assert!(hdr.starts_with("HTTP/1.1 200 OK"), "{hdr}");
        let mut tls = connector
            .connect(ServerName::try_from("api.github.com").expect("sni"), tcp)
            .await
            .expect("tls");

        let reqs = format!(
            "POST /repos/org/pulls HTTP/1.1\r\nHost: api.github.com:{port}\r\nContent-Length: 2\r\n\r\n{{}}\
             OPTIONS * HTTP/1.1\r\nHost: api.github.com:{port}\r\n\r\n\
             GET /repos/other HTTP/1.1\r\nHost: api.github.com:{port}\r\n\r\n\
             GET /repos/org/issues HTTP/1.1\r\nHost: api.github.com:{port}\r\nAuthorization: Bearer {gh_placeholder}\r\n\r\n\
             GET /repos/org/pulls?page=1 HTTP/1.1\r\nHost: api.github.com:{port}\r\nAuthorization: Bearer {gh_placeholder}\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(reqs.as_bytes()).await.expect("write reqs");
        tls.flush().await.expect("flush");
        let mut resp_bytes = Vec::new();
        tls.read_to_end(&mut resp_bytes).await.expect("read");
        let resp_str = String::from_utf8_lossy(&resp_bytes);

        assert_eq!(
            resp_str.matches("HTTP/1.1 403 Forbidden").count(),
            4,
            "expected four 403 responses in MITM stream: {resp_str}"
        );
        assert_eq!(
            resp_str.matches("HTTP/1.1 200 OK").count(),
            1,
            "expected one 200 response in MITM stream: {resp_str}"
        );
        assert!(!resp_str.contains(real_gh), "real secret must be scrubbed");
        assert!(resp_str.contains(gh_placeholder.as_str()));

        assert_eq!(upstream.hit_count(), 1);
        let recorded = upstream.requests.lock().await.clone();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, "GET");
        assert_eq!(recorded[0].uri, "/repos/org/pulls?page=1");
        assert!(
            recorded[0]
                .headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == &format!("Bearer {real_gh}"))
        );

        let events = audit.snapshot();
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e.decision, AuditDecision::CapabilityDenied { .. }))
                .count(),
            3,
            "events: {events:?}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e.decision, AuditDecision::SecretScopeDenied { .. }))
                .count(),
            1,
            "events: {events:?}"
        );

        handle.shutdown().await;
    }
}
