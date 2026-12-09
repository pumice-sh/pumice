#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use common::MockServer;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::console_client::ConsoleClient;
use pumice_daemon::http_gateway::HttpGatewayServer;
use pumice_daemon::server::DaemonServer;
use pumice_proto::wire::{
    ExecExit, ExecExitStatus, ExecStart, FLAG_EOF, FLAG_NONE, Frame, MsgType,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider as aws_lc_default_provider;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

fn pumice_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pumice")
}

fn make_daemon_config(tmp: &TempDir) -> DaemonConfig {
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state = tmp.path().join("state");
    let assets = tmp.path().join("assets");
    let cli = CliArgs::parse_from([
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
        "--assets-dir",
        assets.to_str().unwrap(),
        "--spare-pool-size",
        "0",
        "--disable-prewarm",
    ]);
    DaemonConfig::from_cli(cli)
}

async fn spawn_gateway(
    tmp: &TempDir,
    operator_token: &str,
) -> (
    SocketAddr,
    Arc<pumice_daemon::sandbox::SandboxManager>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let bound = DaemonServer::bind(make_daemon_config(tmp)).unwrap();
    let mgr = Arc::clone(bound.manager());
    let server = HttpGatewayServer::bind_with_options(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&mgr),
        Some(operator_token.to_owned()),
        false,
        None,
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        drop(bound);
        server
            .serve_with_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (addr, mgr, tx, join)
}

fn generate_test_ca_and_server_tls(ca_pem_path: &Path) -> Arc<ServerConfig> {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("test CA key");
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Pumice Ergonomics Test CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign test CA");
    fs::write(ca_pem_path, ca_cert.pem()).expect("write CA PEM");

    let mut leaf_params = CertificateParams::default();
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf");
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let provider = Arc::new(aws_lc_default_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(leaf_cert)], key_der)
        .expect("server config");
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(server_cfg)
}

async fn spawn_tls_gateway(
    tmp: &TempDir,
    operator_token: &str,
) -> (
    SocketAddr,
    PathBuf,
    Arc<pumice_daemon::sandbox::SandboxManager>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let (backend_addr, mgr, gw_shutdown_tx, gw_join) = spawn_gateway(tmp, operator_token).await;
    let ca_pem_path = tmp.path().join("test-ca.pem");
    let server_cfg = generate_test_ca_and_server_tls(&ca_pem_path);
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();

    let (tls_shutdown_tx, mut tls_shutdown_rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut tls_shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp_stream, _)) = accepted else {
                        break;
                    };
                    let acceptor_clone = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls_stream) = acceptor_clone.accept(tcp_stream).await else {
                            return;
                        };
                        let Ok(mut backend_stream) = TcpStream::connect(backend_addr).await else {
                            return;
                        };
                        let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut backend_stream).await;
                    });
                }
            }
        }
        let _ = gw_shutdown_tx.send(());
        let _ = gw_join.await;
    });

    (tls_addr, ca_pem_path, mgr, tls_shutdown_tx, join)
}

async fn read_wire_frame(conn: &mut UnixStream, buf: &mut Vec<u8>) -> Option<Frame> {
    let mut tmp = [0_u8; 4096];
    loop {
        if let Some((frame, used)) = Frame::decode_stream(buf).unwrap() {
            buf.drain(..used);
            return Some(frame);
        }
        let n = conn.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn write_wire_frame(conn: &mut UnixStream, frame: Frame) {
    conn.write_all(&frame.encode().unwrap()).await.unwrap();
}

async fn spawn_mock_guest_console(sock_path: &Path) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(sock_path).unwrap();
    tokio::spawn(async move {
        let Ok((mut conn, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            if frame.header.msg_type == MsgType::ExecStart {
                let req = ExecStart::decode(&frame.payload).unwrap();
                let out = format!("exec:{}", req.argv.join(" "));
                write_wire_frame(
                    &mut conn,
                    Frame::new(MsgType::ExecStdout, FLAG_NONE, ep, req_id, out.into_bytes())
                        .unwrap(),
                )
                .await;
                write_wire_frame(
                    &mut conn,
                    Frame::new(MsgType::ExecStdout, FLAG_EOF, ep, req_id, vec![]).unwrap(),
                )
                .await;
                write_wire_frame(
                    &mut conn,
                    Frame::new(MsgType::ExecStderr, FLAG_EOF, ep, req_id, vec![]).unwrap(),
                )
                .await;
                let exit = ExecExit {
                    exit_code: 0,
                    signal: 0,
                    status: ExecExitStatus::Exited,
                    duration_ms: 1,
                    error_message: String::new(),
                };
                write_wire_frame(
                    &mut conn,
                    Frame::new(
                        MsgType::ExecExit,
                        FLAG_NONE,
                        ep,
                        req_id,
                        exit.encode().unwrap(),
                    )
                    .unwrap(),
                )
                .await;
            }
        }
    })
}

async fn run_pumice_with_env(args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(pumice_bin());
    cmd.args(args)
        .env_remove("PUMICE_CONFIG")
        .env_remove("PUMICE_PROFILE")
        .env_remove("PUMICE_REMOTE_URL")
        .env_remove("PUMICE_REMOTE_TOKEN")
        .env_remove("PUMICE_AGENT_TOKEN")
        .env_remove("PUMICE_CA_CERT");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().await.expect("execute pumice CLI")
}

struct McpProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_lines: tokio::io::Lines<BufReader<ChildStdout>>,
    stderr: tokio::process::ChildStderr,
}

impl McpProcess {
    fn spawn_with_env(args: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(pumice_bin());
        cmd.args(args)
            .env_remove("PUMICE_CONFIG")
            .env_remove("PUMICE_PROFILE")
            .env_remove("PUMICE_REMOTE_URL")
            .env_remove("PUMICE_REMOTE_TOKEN")
            .env_remove("PUMICE_AGENT_TOKEN")
            .env_remove("PUMICE_CA_CERT");
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn pumice mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        Self {
            child,
            stdin: Some(stdin),
            stdout_lines: BufReader::new(stdout).lines(),
            stderr,
        }
    }

    async fn send(&mut self, msg: &Value) {
        let line = serde_json::to_string(msg).unwrap();
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.write_all(b"\n").await.unwrap();
        stdin.flush().await.unwrap();
    }

    async fn recv(&mut self) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(10), self.stdout_lines.next_line())
            .await
            .expect("timed out waiting for MCP stdout frame")
            .expect("stdout read failed")
            .expect("unexpected stdout EOF");
        serde_json::from_str(&line)
            .unwrap_or_else(|err| panic!("stdout emitted non-JSON line ({err}): {line}"))
    }

    async fn finish(mut self) -> (i32, String) {
        drop(self.stdin.take());
        let rem = self.stdout_lines.next_line().await.unwrap();
        assert!(rem.is_none(), "unexpected trailing stdout frame: {rem:?}");
        let mut stderr_buf = String::new();
        self.stderr.read_to_string(&mut stderr_buf).await.unwrap();
        let status = tokio::time::timeout(Duration::from_secs(10), self.child.wait())
            .await
            .expect("pumice mcp did not exit after stdin EOF")
            .unwrap();
        (status.code().unwrap_or(-1), stderr_buf)
    }
}

#[tokio::test]
async fn remote_profile_crud_permissions_xdg_precedence_and_redaction() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("custom").join("config.json");
    let cfg_str = cfg_path.to_str().unwrap();
    let xdg_dir = tmp.path().join("xdg");
    let xdg_str = xdg_dir.to_str().unwrap();
    let home_dir = tmp.path().join("home");
    let home_str = home_dir.to_str().unwrap();
    let secret_tok = "super-secret-operator-token-xyz";

    let empty_ls = run_pumice_with_env(&["remote", "ls"], &[("PUMICE_CONFIG", cfg_str)]).await;
    assert!(empty_ls.status.success());
    let empty_stdout = String::from_utf8_lossy(&empty_ls.stdout);
    assert!(empty_stdout.contains("pumice remote add home"));

    for bad in ["..", ".", "bad/name", "a..b", "bad space"] {
        let out = run_pumice_with_env(
            &["remote", "add", bad, "--url", "https://kvm-host:8443"],
            &[("PUMICE_CONFIG", cfg_str)],
        )
        .await;
        assert!(!out.status.success(), "expected failure for name {bad:?}");
    }

    let add_home = run_pumice_with_env(
        &[
            "remote",
            "add",
            "home",
            "--url",
            "https://kvm-host:8443",
            "--token",
            secret_tok,
            "--ca-cert",
            "/etc/pumice/ca.pem",
            "--use",
        ],
        &[
            ("PUMICE_CONFIG", cfg_str),
            ("XDG_CONFIG_HOME", xdg_str),
            ("HOME", home_str),
        ],
    )
    .await;
    assert!(
        add_home.status.success(),
        "remote add failed: {}",
        String::from_utf8_lossy(&add_home.stderr)
    );
    assert!(!String::from_utf8_lossy(&add_home.stdout).contains(secret_tok));
    assert!(cfg_path.exists());
    assert!(!xdg_dir.join("pumice/config.json").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let add_staging = run_pumice_with_env(
        &["remote", "add", "staging", "--url", "http://127.0.0.1:8080"],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(add_staging.status.success());

    let ls_human = run_pumice_with_env(&["remote", "ls"], &[("PUMICE_CONFIG", cfg_str)]).await;
    assert!(ls_human.status.success());
    let ls_human_out = String::from_utf8_lossy(&ls_human.stdout);
    assert!(!ls_human_out.contains(secret_tok), "token leaked in ls");
    assert!(ls_human_out.contains("[REDACTED]"));
    assert!(ls_human_out.contains("home"));
    assert!(ls_human_out.contains("staging"));

    let ls_json =
        run_pumice_with_env(&["--json", "remote", "ls"], &[("PUMICE_CONFIG", cfg_str)]).await;
    assert!(ls_json.status.success());
    let ls_json_raw = String::from_utf8_lossy(&ls_json.stdout);
    assert!(
        !ls_json_raw.contains(secret_tok),
        "token leaked in ls --json"
    );
    let ls_val: Value = serde_json::from_str(&ls_json_raw).unwrap();
    assert_eq!(ls_val["active_profile"], "home");
    assert_eq!(ls_val["profiles"][0]["name"], "home");
    assert_eq!(ls_val["profiles"][0]["active"], true);
    assert_eq!(ls_val["profiles"][0]["has_token"], true);
    assert_eq!(ls_val["profiles"][0]["token"], "[REDACTED]");
    assert_eq!(ls_val["profiles"][1]["name"], "staging");
    assert_eq!(ls_val["profiles"][1]["has_token"], false);

    let use_bad =
        run_pumice_with_env(&["remote", "use", "missing"], &[("PUMICE_CONFIG", cfg_str)]).await;
    assert!(!use_bad.status.success());

    let use_staging =
        run_pumice_with_env(&["remote", "use", "staging"], &[("PUMICE_CONFIG", cfg_str)]).await;
    assert!(use_staging.status.success());

    let rm_staging = run_pumice_with_env(
        &["--json", "remote", "rm", "staging"],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(rm_staging.status.success());
    let rm_val: Value = serde_json::from_slice(&rm_staging.stdout).unwrap();
    assert_eq!(rm_val["removed"], true);
    assert_eq!(rm_val["was_active"], true);

    let xdg_add = run_pumice_with_env(
        &["remote", "add", "xdgbox", "--url", "http://127.0.0.1:9090"],
        &[("XDG_CONFIG_HOME", xdg_str), ("HOME", home_str)],
    )
    .await;
    assert!(xdg_add.status.success());
    let xdg_cfg = xdg_dir.join("pumice").join("config.json");
    assert!(xdg_cfg.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(xdg_cfg.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::metadata(&xdg_cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    let home_add = run_pumice_with_env(
        &["remote", "add", "homebox", "--url", "http://127.0.0.1:9091"],
        &[("XDG_CONFIG_HOME", ""), ("HOME", home_str)],
    )
    .await;
    assert!(home_add.status.success());
    assert!(home_dir.join(".config/pumice/config.json").exists());
}

#[tokio::test]
async fn token_mint_ls_revoke_and_unconfigured_hint() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.json");
    let cfg_str = cfg_path.to_str().unwrap();

    let unconf_ls = run_pumice_with_env(&["token", "ls"], &[("PUMICE_CONFIG", cfg_str)]).await;
    assert!(!unconf_ls.status.success());
    let err_msg = String::from_utf8_lossy(&unconf_ls.stderr);
    assert!(
        err_msg.contains("pumice remote add home --url https://... --token ... --use"),
        "expected setup hint, got: {err_msg}"
    );

    let op_token = "operator-token-32-chars-minimum!!";
    let (addr, _mgr, shutdown_tx, gw_join) = spawn_gateway(&tmp, op_token).await;
    let url = format!("http://{addr}");

    let add_out = run_pumice_with_env(
        &[
            "remote", "add", "home", "--url", &url, "--token", op_token, "--use",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(add_out.status.success());

    let mint_out = run_pumice_with_env(
        &[
            "--json",
            "token",
            "mint",
            "--sandbox",
            "sb-1",
            "--branch",
            "agent/work",
            "--ttl",
            "1h",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(
        mint_out.status.success(),
        "token mint failed: {}",
        String::from_utf8_lossy(&mint_out.stderr)
    );
    let minted: Value = serde_json::from_slice(&mint_out.stdout).unwrap();
    let token_id = minted["token_id"].as_str().unwrap().to_owned();
    let raw_agent_tok = minted["token"].as_str().unwrap().to_owned();
    assert!(token_id.starts_with("agtok-"));
    assert!(raw_agent_tok.starts_with("pm_ag_"));
    assert_eq!(minted["sandbox_id"], "sb-1");
    assert_eq!(minted["workspace_branch"], "agent/work");
    let created = minted["created_at_unix_ms"].as_u64().unwrap();
    let expires = minted["expires_at_unix_ms"].as_u64().unwrap();
    assert_eq!(expires - created, 3_600_000);

    let mint_2d = run_pumice_with_env(
        &["token", "mint", "--ttl", "2d"],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(mint_2d.status.success());
    let mint_2d_stdout = String::from_utf8_lossy(&mint_2d.stdout);
    assert!(mint_2d_stdout.contains("PUMICE_AGENT_TOKEN="));

    let mint_unscoped =
        run_pumice_with_env(&["--json", "token", "mint"], &[("PUMICE_CONFIG", cfg_str)]).await;
    assert!(mint_unscoped.status.success());
    let unscoped_val: Value = serde_json::from_slice(&mint_unscoped.stdout).unwrap();
    assert!(unscoped_val["sandbox_id"].is_null());
    assert!(unscoped_val["workspace_branch"].is_null());
    assert!(unscoped_val["expires_at_unix_ms"].is_null());

    let bad_ttl = run_pumice_with_env(
        &["token", "mint", "--ttl", "0s"],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(!bad_ttl.status.success());

    let ls_json =
        run_pumice_with_env(&["--json", "token", "ls"], &[("PUMICE_CONFIG", cfg_str)]).await;
    assert!(ls_json.status.success());
    let ls_raw = String::from_utf8_lossy(&ls_json.stdout);
    assert!(
        !ls_raw.contains(&raw_agent_tok),
        "token ls leaked raw token"
    );
    let ls_val: Value = serde_json::from_str(&ls_raw).unwrap();
    let tokens = ls_val["tokens"].as_array().unwrap();
    assert_eq!(tokens.len(), 3);
    assert!(tokens.iter().any(|t| t["token_id"] == token_id));

    let ls_table = run_pumice_with_env(&["token", "ls"], &[("PUMICE_CONFIG", cfg_str)]).await;
    assert!(ls_table.status.success());
    let table_str = String::from_utf8_lossy(&ls_table.stdout);
    assert!(table_str.contains(&token_id));
    assert!(!table_str.contains(&raw_agent_tok));

    let revoke_out = run_pumice_with_env(
        &["--json", "token", "revoke", &token_id],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(revoke_out.status.success());
    let revoke_val: Value = serde_json::from_slice(&revoke_out.stdout).unwrap();
    assert_eq!(revoke_val["token_id"], token_id);
    assert_eq!(revoke_val["deleted"], true);

    let revoke_again = run_pumice_with_env(
        &["token", "revoke", &token_id],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(!revoke_again.status.success());

    let bad_override = run_pumice_with_env(
        &["token", "ls", "--token", "wrong-operator-token"],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(!bad_override.status.success());

    let _ = shutdown_tx.send(());
    let _ = gw_join.await;
}

#[tokio::test]
async fn mcp_config_generator_clients_redaction_and_inline_token() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.json");
    let cfg_str = cfg_path.to_str().unwrap();
    let secret_tok = "profile-secret-token-should-not-leak";

    let unconf = run_pumice_with_env(&["mcp", "config"], &[("PUMICE_CONFIG", cfg_str)]).await;
    assert!(!unconf.status.success());
    assert!(
        String::from_utf8_lossy(&unconf.stderr)
            .contains("pumice remote add home --url https://... --token ... --use")
    );

    let add_out = run_pumice_with_env(
        &[
            "remote",
            "add",
            "home",
            "--url",
            "https://kvm-host:8443",
            "--token",
            secret_tok,
            "--ca-cert",
            "/etc/pumice/ca.pem",
            "--use",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(add_out.status.success());

    let add_lab = run_pumice_with_env(
        &["remote", "add", "lab", "--url", "http://127.0.0.1:8080"],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(add_lab.status.success());

    let lab_cfg = run_pumice_with_env(
        &["mcp", "config", "--remote-profile", "lab"],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(lab_cfg.status.success());
    let lab_val: Value = serde_json::from_slice(&lab_cfg.stdout).unwrap();
    assert_eq!(
        lab_val["mcpServers"]["pumice"]["args"],
        json!(["mcp", "--remote-url", "http://127.0.0.1:8080"])
    );

    for client_args in [
        vec!["mcp", "config"],
        vec!["mcp", "config", "--client", "claude-code"],
        vec!["mcp", "config", "--client", "cursor"],
        vec!["mcp", "config", "--client", "generic"],
    ] {
        let out = run_pumice_with_env(&client_args, &[("PUMICE_CONFIG", cfg_str)]).await;
        assert!(out.status.success());
        let raw = String::from_utf8_lossy(&out.stdout);
        assert!(
            !raw.contains(secret_tok),
            "plaintext token leaked in {client_args:?}"
        );
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["mcpServers"]["pumice"]["command"], "pumice");
        assert_eq!(
            parsed["mcpServers"]["pumice"]["args"],
            json!([
                "mcp",
                "--remote-url",
                "https://kvm-host:8443",
                "--ca-cert",
                "/etc/pumice/ca.pem"
            ])
        );
        assert_eq!(
            parsed["mcpServers"]["pumice"]["env"]["PUMICE_AGENT_TOKEN"],
            "${PUMICE_AGENT_TOKEN}"
        );
    }

    let codex_out = run_pumice_with_env(
        &["mcp", "config", "--client", "codex"],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(codex_out.status.success());
    let toml_raw = String::from_utf8_lossy(&codex_out.stdout);
    assert!(!toml_raw.contains(secret_tok));
    assert!(toml_raw.contains("[mcp_servers.pumice]"));
    assert!(toml_raw.contains("command = \"pumice\""));
    assert!(toml_raw.contains("\"--remote-url\", \"https://kvm-host:8443\""));
    assert!(toml_raw.contains("\"--ca-cert\", \"/etc/pumice/ca.pem\""));
    assert!(toml_raw.contains("[mcp_servers.pumice.env]"));
    assert!(toml_raw.contains("PUMICE_AGENT_TOKEN = \"${PUMICE_AGENT_TOKEN}\""));

    let codex_json = run_pumice_with_env(
        &["--json", "mcp", "config", "--client", "codex"],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(codex_json.status.success());
    let codex_val: Value = serde_json::from_slice(&codex_json.stdout).unwrap();
    assert_eq!(codex_val["client"], "codex");
    assert_eq!(codex_val["format"], "toml");
    assert!(
        codex_val["toml"]
            .as_str()
            .unwrap()
            .contains("[mcp_servers.pumice]")
    );

    let inline_out = run_pumice_with_env(
        &["mcp", "config", "--client", "claude-code", "--inline-token"],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(inline_out.status.success());
    let inline_val: Value = serde_json::from_slice(&inline_out.stdout).unwrap();
    assert_eq!(
        inline_val["mcpServers"]["pumice"]["env"]["PUMICE_AGENT_TOKEN"],
        secret_tok
    );
    assert!(String::from_utf8_lossy(&inline_out.stderr).contains("warning: --inline-token"));

    let inline_missing = run_pumice_with_env(
        &[
            "mcp",
            "config",
            "--remote-url",
            "https://other.example:8443",
            "--inline-token",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(!inline_missing.status.success());
}

#[tokio::test]
async fn workspace_and_mcp_use_named_profile_over_https_and_keep_uds_unchanged() {
    let tmp = TempDir::new().unwrap();
    let op_token = "operator-token-32-chars-minimum!!";
    let (tls_addr, ca_pem_path, mgr, shutdown_tx, tls_join) =
        spawn_tls_gateway(&tmp, op_token).await;
    let tls_url = format!("https://{tls_addr}");

    let ctrl_sock = tmp.path().join("ctrl-erg.sock");
    let _guest = spawn_mock_guest_console(&ctrl_sock).await;
    let console = Arc::new(
        ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    mgr.register_managed_sandbox("sb-prof".into(), String::new(), None, Some(console))
        .unwrap();

    let cfg_path = tmp.path().join("pumice-cfg.json");
    let cfg_str = cfg_path.to_str().unwrap();

    let add_out = run_pumice_with_env(
        &[
            "remote",
            "add",
            "home",
            "--url",
            &tls_url,
            "--token",
            op_token,
            "--ca-cert",
            ca_pem_path.to_str().unwrap(),
            "--use",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(add_out.status.success());

    let mint_out = run_pumice_with_env(
        &[
            "--json",
            "token",
            "mint",
            "--profile",
            "home",
            "--sandbox",
            "sb-prof",
            "--branch",
            "prof/work",
            "--ttl",
            "30m",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(mint_out.status.success());
    let minted: Value = serde_json::from_slice(&mint_out.stdout).unwrap();
    let agent_tok = minted["token"].as_str().unwrap().to_owned();

    let local_dir = tmp.path().join("ws_src");
    fs::create_dir_all(local_dir.join("src")).unwrap();
    fs::write(local_dir.join("src/main.rs"), "fn main() {}\n").unwrap();

    let push_out = run_pumice_with_env(
        &[
            "--json",
            "workspace",
            "push",
            local_dir.to_str().unwrap(),
            "--profile",
            "home",
            "--branch",
            "prof/work",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(
        push_out.status.success(),
        "workspace push --profile failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );
    let push_val: Value = serde_json::from_slice(&push_out.stdout).unwrap();
    assert_eq!(push_val["branch"], "prof/work");

    let push_env_out = run_pumice_with_env(
        &[
            "--json",
            "workspace",
            "push",
            local_dir.to_str().unwrap(),
            "--branch",
            "prof/work-env",
        ],
        &[("PUMICE_CONFIG", cfg_str), ("PUMICE_PROFILE", "home")],
    )
    .await;
    assert!(
        push_env_out.status.success(),
        "workspace push via PUMICE_PROFILE failed: {}",
        String::from_utf8_lossy(&push_env_out.stderr)
    );

    let push_bad_tok = run_pumice_with_env(
        &[
            "workspace",
            "push",
            local_dir.to_str().unwrap(),
            "--profile",
            "home",
            "--token",
            "wrong-token",
            "--branch",
            "prof/work",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(!push_bad_tok.status.success());

    let pull_dir = tmp.path().join("ws_pull");
    fs::create_dir_all(&pull_dir).unwrap();
    let push_base_out = run_pumice_with_env(
        &[
            "--json",
            "workspace",
            "push",
            pull_dir.to_str().unwrap(),
            "--profile",
            "home",
            "--branch",
            "prof/base",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(push_base_out.status.success());

    let pull_out = run_pumice_with_env(
        &[
            "--json",
            "workspace",
            "pull",
            pull_dir.to_str().unwrap(),
            "--profile",
            "home",
            "--base",
            "prof/base",
            "--branch",
            "prof/work",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(
        pull_out.status.success(),
        "workspace pull --profile failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(pull_dir.join("src/main.rs")).unwrap(),
        "fn main() {}\n"
    );

    let merge_out = run_pumice_with_env(
        &[
            "--json",
            "workspace",
            "merge-back",
            "--profile",
            "home",
            "--base",
            "prof/base",
            "--target",
            "prof/work",
            "--host-dir",
            pull_dir.to_str().unwrap(),
            "--dry-run",
        ],
        &[("PUMICE_CONFIG", cfg_str)],
    )
    .await;
    assert!(
        merge_out.status.success(),
        "workspace merge-back --profile failed: {}",
        String::from_utf8_lossy(&merge_out.stderr)
    );

    let mut remote_mcp = McpProcess::spawn_with_env(
        &["mcp", "--remote-profile", "home", "--token", &agent_tok],
        &[("PUMICE_CONFIG", cfg_str)],
    );
    remote_mcp
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }))
        .await;
    let init = remote_mcp.recv().await;
    assert_eq!(init["id"], 1);

    remote_mcp
        .send(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .await;
    let listed = remote_mcp.recv().await;
    let names: BTreeSet<String> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names.len(), 7);
    assert!(names.contains("sandbox_exec"));
    assert!(!names.contains("sandbox_create"));

    remote_mcp
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "sandbox_exec",
                "arguments": {
                    "sandbox_id": "sb-prof",
                    "argv": ["echo", "profile-ok"]
                }
            }
        }))
        .await;
    let exec_resp = remote_mcp.recv().await;
    assert_eq!(exec_resp["result"]["isError"], false);
    assert!(!exec_resp.to_string().contains(&agent_tok));
    let (code, stderr) = remote_mcp.finish().await;
    assert_eq!(code, 0);
    assert!(!stderr.contains(&agent_tok));

    let mock = MockServer::start().await;
    let sock = mock.socket_path.to_str().unwrap().to_owned();
    let mut local_mcp = McpProcess::spawn_with_env(
        &["--socket", &sock, "mcp", "--profile", "agent"],
        &[
            ("PUMICE_CONFIG", cfg_str),
            ("PUMICE_PROFILE", ""),
            ("PUMICE_REMOTE_URL", ""),
            ("PUMICE_CA_CERT", ""),
            ("PUMICE_AGENT_TOKEN", ""),
        ],
    );
    local_mcp
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }))
        .await;
    let local_init = local_mcp.recv().await;
    assert_eq!(local_init["id"], 1);
    let (local_code, _local_stderr) = local_mcp.finish().await;
    assert_eq!(local_code, 0);

    let tok_ls_empty_env = run_pumice_with_env(
        &["--json", "token", "ls"],
        &[
            ("PUMICE_CONFIG", cfg_str),
            ("PUMICE_REMOTE_URL", ""),
            ("PUMICE_REMOTE_TOKEN", ""),
            ("PUMICE_CA_CERT", ""),
            ("PUMICE_PROFILE", ""),
        ],
    )
    .await;
    assert!(
        tok_ls_empty_env.status.success(),
        "token ls failed with empty env vars: {}",
        String::from_utf8_lossy(&tok_ls_empty_env.stderr)
    );

    let mcp_cfg_empty_env = run_pumice_with_env(
        &["mcp", "config", "--client", "claude-code"],
        &[
            ("PUMICE_CONFIG", cfg_str),
            ("PUMICE_REMOTE_URL", ""),
            ("PUMICE_AGENT_TOKEN", ""),
            ("PUMICE_CA_CERT", ""),
            ("PUMICE_PROFILE", ""),
        ],
    )
    .await;
    assert!(
        mcp_cfg_empty_env.status.success(),
        "mcp config failed with empty env vars: {}",
        String::from_utf8_lossy(&mcp_cfg_empty_env.stderr)
    );
    let mcp_cfg_json: Value = serde_json::from_slice(&mcp_cfg_empty_env.stdout).unwrap();
    let cfg_args = mcp_cfg_json["mcpServers"]["pumice"]["args"]
        .as_array()
        .unwrap();
    assert_eq!(
        cfg_args,
        &vec![
            json!("mcp"),
            json!("--remote-url"),
            json!(tls_url),
            json!("--ca-cert"),
            json!(ca_pem_path.to_str().unwrap()),
        ]
    );

    let cli_over_env = run_pumice_with_env(
        &[
            "mcp",
            "--remote-url",
            "https://cli-override.example:8443",
            "config",
        ],
        &[
            ("PUMICE_CONFIG", cfg_str),
            ("PUMICE_REMOTE_URL", "https://stale-env.example:8443"),
        ],
    )
    .await;
    assert!(
        cli_over_env.status.success(),
        "mcp --remote-url ... config failed: {}",
        String::from_utf8_lossy(&cli_over_env.stderr)
    );
    let cli_over_env_json: Value = serde_json::from_slice(&cli_over_env.stdout).unwrap();
    assert_eq!(
        cli_over_env_json["mcpServers"]["pumice"]["args"][2],
        "https://cli-override.example:8443"
    );

    for bad_args in [
        vec![
            "workspace",
            "push",
            local_dir.to_str().unwrap(),
            "--branch",
            "b",
            "--profile",
            "",
        ],
        vec![
            "workspace",
            "push",
            local_dir.to_str().unwrap(),
            "--branch",
            "b",
            "--remote",
            "",
        ],
        vec!["token", "ls", "--token", ""],
        vec!["token", "ls", "--ca-cert", ""],
        vec![
            "remote",
            "add",
            "badca",
            "--url",
            "https://kvm-host:8443",
            "--ca-cert",
            "",
        ],
    ] {
        let out = run_pumice_with_env(&bad_args, &[("PUMICE_CONFIG", cfg_str)]).await;
        assert!(
            !out.status.success(),
            "expected failure for empty CLI arg in {bad_args:?}"
        );
    }

    let corrupt_cfg = tmp.path().join("corrupt.json");
    fs::write(&corrupt_cfg, "{not valid json").unwrap();
    let corrupt_out = run_pumice_with_env(
        &["remote", "ls"],
        &[("PUMICE_CONFIG", corrupt_cfg.to_str().unwrap())],
    )
    .await;
    assert!(!corrupt_out.status.success());
    assert!(String::from_utf8_lossy(&corrupt_out.stderr).contains("failed to parse pumice config"));

    let _ = shutdown_tx.send(());
    let _ = tls_join.await;
}
