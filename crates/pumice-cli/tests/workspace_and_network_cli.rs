#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

mod common;

use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use common::MockServer;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::console_client::ConsoleClient;
use pumice_daemon::server::DaemonServer;
use pumice_proto::wire::{
    CopyAck, CopyDirection, CopyDone, CopyStart, ExecExit, ExecExitStatus, ExecStart, FLAG_EOF,
    FLAG_NONE, Frame, MsgType,
};
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;

fn pumice_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pumice")
}

async fn run_pumice(socket: &Path, args: &[&str]) -> std::process::Output {
    Command::new(pumice_bin())
        .arg("--socket")
        .arg(socket)
        .args(args)
        .output()
        .await
        .expect("spawn pumice binary")
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = StdCommand::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git must be installed");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[tokio::test]
async fn cli_sandbox_create_and_fork_network_secret_and_workspace_flags() {
    let server = MockServer::start().await;

    let bad_secret = run_pumice(
        &server.socket_path,
        &[
            "sandbox",
            "create",
            "--secret",
            "OPENAI_API_KEY=sk-raw-secret-literal@api.openai.com",
        ],
    )
    .await;
    assert!(!bad_secret.status.success());
    let stderr = String::from_utf8_lossy(&bad_secret.stderr);
    assert!(
        stderr.contains("env:") && stderr.contains("file:"),
        "unexpected stderr: {stderr}"
    );

    let out = run_pumice(
        &server.socket_path,
        &[
            "--json",
            "sandbox",
            "create",
            "--name",
            "agent-net",
            "--allow-host",
            "api.openai.com:443",
            "--secret",
            "OPENAI_API_KEY=file:/run/secrets/openai.key@api.openai.com",
            "--workspace-branch",
            "main",
            "--workspace-mount",
            "/workspace",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let created: Value = serde_json::from_slice(&out.stdout).unwrap();
    let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["sandbox"]["network"]["enabled"], true);
    assert_eq!(
        created["sandbox"]["network"]["allowed_hosts"],
        serde_json::json!(["api.openai.com:443"])
    );
    assert_eq!(
        created["sandbox"]["network"]["secret_names"],
        serde_json::json!(["OPENAI_API_KEY"])
    );
    assert!(
        created["sandbox"]["network"]["secret_placeholders"]["OPENAI_API_KEY"]
            .as_str()
            .unwrap()
            .starts_with("pumice_secret_")
    );
    assert_eq!(created["sandbox"]["workspace"]["branch"], "main");
    assert_eq!(created["sandbox"]["workspace"]["mount_path"], "/workspace");

    let get_out = run_pumice(&server.socket_path, &["sandbox", "get", &sb_id]).await;
    assert!(get_out.status.success());
    let get_text = String::from_utf8_lossy(&get_out.stdout);
    assert!(get_text.contains("Proxy URL:"), "get_text: {get_text}");
    assert!(
        get_text.contains("api.openai.com:443"),
        "get_text: {get_text}"
    );
    assert!(get_text.contains("OPENAI_API_KEY"), "get_text: {get_text}");
    assert!(get_text.contains("Workspace:"), "get_text: {get_text}");

    let cp_out = run_pumice(
        &server.socket_path,
        &["--json", "checkpoint", "create", &sb_id, "--name", "base"],
    )
    .await;
    assert!(cp_out.status.success());
    let cp_json: Value = serde_json::from_slice(&cp_out.stdout).unwrap();
    let cp_id = cp_json["checkpoint"]["id"].as_str().unwrap();

    let fork_out = run_pumice(
        &server.socket_path,
        &[
            "--json",
            "sandbox",
            "fork",
            cp_id,
            "--name",
            "forked-net",
            "--network",
            "--deny-connect",
            "--secret",
            "GITHUB_TOKEN=env:HOST_GH_TOKEN@api.github.com;body",
        ],
    )
    .await;
    assert!(
        fork_out.status.success(),
        "fork failed: {}",
        String::from_utf8_lossy(&fork_out.stderr)
    );
    let forked: Value = serde_json::from_slice(&fork_out.stdout).unwrap();
    assert_eq!(forked["sandbox"]["network"]["enabled"], true);
    assert_eq!(forked["sandbox"]["network"]["deny_connect"], true);
    assert_eq!(
        forked["sandbox"]["network"]["secret_names"],
        serde_json::json!(["GITHUB_TOKEN"])
    );
}

#[tokio::test]
async fn cli_workspace_subcommands_end_to_end_against_real_pumiced() {
    let tmp = TempDir::new().unwrap();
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
    let spawned = DaemonServer::spawn_with_shutdown(DaemonConfig::from_cli(cli)).unwrap();

    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    run_git(&repo_dir, &["init", "-b", "main"]);
    run_git(&repo_dir, &["config", "user.name", "CLI Tester"]);
    run_git(&repo_dir, &["config", "user.email", "cli@example.com"]);
    fs::write(
        repo_dir.join("main.rs"),
        "fn main() { println!(\"v1\"); }\n",
    )
    .unwrap();
    run_git(&repo_dir, &["add", "."]);
    run_git(&repo_dir, &["commit", "-m", "init"]);

    let snap_out = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "snapshot",
            repo_dir.to_str().unwrap(),
            "--branch",
            "main",
            "--message",
            "base",
            "--git",
        ],
    )
    .await;
    assert!(
        snap_out.status.success(),
        "snapshot failed: {}",
        String::from_utf8_lossy(&snap_out.stderr)
    );
    let snap: Value = serde_json::from_slice(&snap_out.stdout).unwrap();
    assert_eq!(snap["branch"], "main");
    assert_eq!(snap["file_count"], 1);
    assert_eq!(snap["git_branch"], "main");
    assert_eq!(snap["git_is_clean"], true);

    let fork_out = run_pumice(
        &sock,
        &["--json", "workspace", "fork", "main", "agent-branch"],
    )
    .await;
    assert!(
        fork_out.status.success(),
        "fork failed: {}",
        String::from_utf8_lossy(&fork_out.stderr)
    );
    let forked: Value = serde_json::from_slice(&fork_out.stdout).unwrap();
    assert_eq!(forked["name"], "agent-branch");

    let ls_out = run_pumice(&sock, &["--json", "workspace", "ls"]).await;
    assert!(ls_out.status.success());
    let branches: Value = serde_json::from_slice(&ls_out.stdout).unwrap();
    assert_eq!(branches.as_array().unwrap().len(), 2);

    let edited_dir = tmp.path().join("edited");
    fs::create_dir_all(&edited_dir).unwrap();
    fs::write(
        edited_dir.join("main.rs"),
        "fn main() { println!(\"v2\"); }\n",
    )
    .unwrap();
    fs::write(edited_dir.join("lib.rs"), "pub fn helper() -> u32 { 7 }\n").unwrap();

    let snap2 = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "snapshot",
            edited_dir.to_str().unwrap(),
            "--branch",
            "agent-branch",
            "--message",
            "add helper",
        ],
    )
    .await;
    assert!(snap2.status.success());

    let diff_out = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "diff",
            "main",
            "agent-branch",
            "--patch",
        ],
    )
    .await;
    assert!(diff_out.status.success());
    let diff: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff["stats"]["added"], 1);
    assert_eq!(diff["stats"]["modified"], 1);
    let patch = diff["unified_patch"].as_str().unwrap();
    assert!(patch.contains("v2"), "patch: {patch}");
    assert!(patch.contains("lib.rs"), "patch: {patch}");

    let dry_out = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "merge-back",
            "--base",
            "main",
            "--target",
            "agent-branch",
            "--host-dir",
            repo_dir.to_str().unwrap(),
            "--dry-run",
        ],
    )
    .await;
    assert!(dry_out.status.success());
    let dry: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["applied"], false);

    let mb_out = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "merge-back",
            "--base",
            "main",
            "--target",
            "agent-branch",
            "--host-dir",
            repo_dir.to_str().unwrap(),
            "--git-mode",
            "new-branch",
            "--git-branch",
            "pumice/cli-review",
            "--message",
            "agent changes via cli",
        ],
    )
    .await;
    assert!(
        mb_out.status.success(),
        "merge-back failed: {}",
        String::from_utf8_lossy(&mb_out.stderr)
    );
    let mb: Value = serde_json::from_slice(&mb_out.stdout).unwrap();
    assert_eq!(mb["applied"], true);
    assert_eq!(mb["git_branch"], "pumice/cli-review");
    assert_eq!(mb["git_commit_oid"].as_str().unwrap().len(), 40);
    assert_eq!(
        run_git(&repo_dir, &["show", "pumice/cli-review:lib.rs"]),
        "pub fn helper() -> u32 { 7 }\n"
    );

    let human_ls = run_pumice(&sock, &["workspace", "branches"]).await;
    assert!(human_ls.status.success());
    let human_ls_text = String::from_utf8_lossy(&human_ls.stdout);
    assert!(human_ls_text.contains("main") && human_ls_text.contains("agent-branch"));

    let human_diff = run_pumice(&sock, &["workspace", "diff", "main", "agent-branch"]).await;
    assert!(human_diff.status.success());
    let human_diff_text = String::from_utf8_lossy(&human_diff.stdout);
    assert!(
        human_diff_text.contains("A lib.rs"),
        "diff: {human_diff_text}"
    );
    assert!(
        human_diff_text.contains("M main.rs"),
        "diff: {human_diff_text}"
    );

    let bad_mb = run_pumice(
        &sock,
        &[
            "workspace",
            "merge-back",
            "--base",
            "main",
            "--target",
            "agent-branch",
            "--host-dir",
            repo_dir.to_str().unwrap(),
            "--git-mode",
            "new-branch",
        ],
    )
    .await;
    assert!(!bad_mb.status.success());

    let rm_out = run_pumice(&sock, &["--json", "workspace", "rm", "agent-branch"]).await;
    assert!(rm_out.status.success());
    let rm_json: Value = serde_json::from_slice(&rm_out.stdout).unwrap();
    assert_eq!(rm_json["branch"], "agent-branch");
    assert_eq!(rm_json["deleted"], true);

    let rel_snap = Command::new(pumice_bin())
        .current_dir(&repo_dir)
        .arg("--socket")
        .arg(&sock)
        .args([
            "--json",
            "workspace",
            "snapshot",
            ".",
            "--branch",
            "rel-main",
        ])
        .output()
        .await
        .expect("spawn pumice with relative path");
    assert!(
        rel_snap.status.success(),
        "relative snapshot failed: {}",
        String::from_utf8_lossy(&rel_snap.stderr)
    );
    let rel_json: Value = serde_json::from_slice(&rel_snap.stdout).unwrap();
    assert_eq!(rel_json["branch"], "rel-main");
    assert_eq!(rel_json["file_count"], 1);

    let orphan_ws = run_pumice(&sock, &["sandbox", "create", "--workspace-mount", "/repo"]).await;
    assert!(!orphan_ws.status.success());
    let orphan_stderr = String::from_utf8_lossy(&orphan_ws.stderr);
    assert!(
        orphan_stderr.contains("--workspace-mount"),
        "unexpected stderr: {orphan_stderr}"
    );

    let _ = spawned.shutdown_tx.send(());
    spawned.task.await.unwrap().unwrap();
}

async fn read_wire_frame(conn: &mut UnixStream, buf: &mut Vec<u8>) -> Option<Frame> {
    let mut tmp = [0u8; 8192];
    loop {
        if let Some((frame, consumed)) = Frame::decode_stream(buf).unwrap() {
            buf.drain(..consumed);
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

fn pack_dir_tar_gz(dir: &Path) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut enc);
        tar.append_dir_all(".", dir).unwrap();
        tar.finish().unwrap();
    }
    enc.finish().unwrap()
}

#[tokio::test]
async fn cli_workspace_push_and_pull_against_real_pumiced_and_mock_guest() {
    let tmp = TempDir::new().unwrap();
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
    let spawned = DaemonServer::spawn_with_shutdown(DaemonConfig::from_cli(cli)).unwrap();
    let mgr = Arc::clone(&spawned.manager);

    let v1_dir = tmp.path().join("v1");
    fs::create_dir_all(&v1_dir).unwrap();
    fs::write(v1_dir.join("keep.txt"), "keep\n").unwrap();
    fs::write(v1_dir.join("old.txt"), "delete-me\n").unwrap();

    let v2_dir = tmp.path().join("v2");
    fs::create_dir_all(&v2_dir).unwrap();
    fs::write(v2_dir.join("keep.txt"), "keep\n").unwrap();
    fs::write(v2_dir.join("new.txt"), "added-v2\n").unwrap();

    assert!(
        run_pumice(
            &sock,
            &[
                "workspace",
                "snapshot",
                v1_dir.to_str().unwrap(),
                "--branch",
                "v1"
            ],
        )
        .await
        .status
        .success()
    );
    assert!(
        run_pumice(
            &sock,
            &[
                "workspace",
                "snapshot",
                v2_dir.to_str().unwrap(),
                "--branch",
                "v2"
            ],
        )
        .await
        .status
        .success()
    );

    let ctrl_sock = tmp.path().join("cli-guest.sock");
    let listener = UnixListener::bind(&ctrl_sock).unwrap();
    let guest_root = tmp.path().join("guest-workspace");
    fs::create_dir_all(&guest_root).unwrap();
    let guest_root_task = guest_root.clone();
    let mock_guest = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut copy_buf = Vec::new();
        while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            match frame.header.msg_type {
                MsgType::CopyStart => {
                    let start = CopyStart::decode(&frame.payload).unwrap();
                    match start.direction {
                        CopyDirection::HostToGuest => {
                            copy_buf.clear();
                            let ack = CopyAck {
                                initial_credit: 1024 * 1024,
                                accepted_size: 0,
                                mode: 0o755,
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode())
                                    .unwrap(),
                            )
                            .await;
                        }
                        CopyDirection::GuestToHost => {
                            let payload = pack_dir_tar_gz(&guest_root_task);
                            let ack = CopyAck {
                                initial_credit: 1024 * 1024,
                                accepted_size: payload.len() as u64,
                                mode: 0o755,
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode())
                                    .unwrap(),
                            )
                            .await;
                            write_wire_frame(
                                &mut conn,
                                Frame::new(
                                    MsgType::CopyChunk,
                                    FLAG_EOF,
                                    ep,
                                    req_id,
                                    payload.clone(),
                                )
                                .unwrap(),
                            )
                            .await;
                            let done = CopyDone {
                                bytes_transferred: payload.len() as u64,
                                files_transferred: 1,
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyDone, FLAG_NONE, ep, req_id, done.encode())
                                    .unwrap(),
                            )
                            .await;
                        }
                    }
                }
                MsgType::CopyChunk => {
                    copy_buf.extend_from_slice(&frame.payload);
                    if frame.header.is_eof() {
                        let dec = GzDecoder::new(copy_buf.as_slice());
                        let mut archive = tar::Archive::new(dec);
                        archive.unpack(&guest_root_task).unwrap();
                        let done = CopyDone {
                            bytes_transferred: copy_buf.len() as u64,
                            files_transferred: 1,
                        };
                        write_wire_frame(
                            &mut conn,
                            Frame::new(MsgType::CopyDone, FLAG_NONE, ep, req_id, done.encode())
                                .unwrap(),
                        )
                        .await;
                    }
                }
                MsgType::ExecStart => {
                    let start = ExecStart::decode(&frame.payload).unwrap();
                    if start.argv.first().is_some_and(|a| a == "/bin/rm") {
                        for arg in start.argv.iter().skip(3) {
                            if let Some(rel) = arg.strip_prefix("/workspace/") {
                                let target = guest_root_task.join(rel);
                                if target.is_dir() {
                                    let _ = fs::remove_dir_all(&target);
                                } else {
                                    let _ = fs::remove_file(&target);
                                }
                            }
                        }
                    }
                    write_wire_frame(
                        &mut conn,
                        Frame::new(MsgType::ExecStdout, FLAG_EOF, ep, req_id, Vec::new()).unwrap(),
                    )
                    .await;
                    write_wire_frame(
                        &mut conn,
                        Frame::new(MsgType::ExecStderr, FLAG_EOF, ep, req_id, Vec::new()).unwrap(),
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
                _ => {}
            }
        }
    });

    let console = Arc::new(
        ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    mgr.register_managed_sandbox("sb-cli-ws".into(), String::new(), None, Some(console))
        .unwrap();

    let push1_out = run_pumice(
        &sock,
        &["--json", "workspace", "push", "sb-cli-ws", "--branch", "v1"],
    )
    .await;
    assert!(
        push1_out.status.success(),
        "push1 failed: {}",
        String::from_utf8_lossy(&push1_out.stderr)
    );
    let push1: Value = serde_json::from_slice(&push1_out.stdout).unwrap();
    assert_eq!(push1["incremental"], false);
    assert_eq!(push1["written_entries"], 2);
    assert_eq!(
        fs::read_to_string(guest_root.join("old.txt")).unwrap(),
        "delete-me\n"
    );

    let push2_out = run_pumice(&sock, &["workspace", "push", "sb-cli-ws", "--branch", "v2"]).await;
    assert!(
        push2_out.status.success(),
        "push2 failed: {}",
        String::from_utf8_lossy(&push2_out.stderr)
    );
    let push2_text = String::from_utf8_lossy(&push2_out.stdout);
    assert!(push2_text.contains("incremental"), "push2: {push2_text}");
    assert!(!guest_root.join("old.txt").exists());
    assert_eq!(
        fs::read_to_string(guest_root.join("new.txt")).unwrap(),
        "added-v2\n"
    );

    fs::write(guest_root.join("new.txt"), "edited-in-guest\n").unwrap();
    fs::write(guest_root.join("agent.rs"), "pub const OK: bool = true;\n").unwrap();

    let pull_out = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "pull",
            "sb-cli-ws",
            "--branch",
            "agent-out",
            "--message",
            "guest edits",
        ],
    )
    .await;
    assert!(
        pull_out.status.success(),
        "pull failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    let pull: Value = serde_json::from_slice(&pull_out.stdout).unwrap();
    assert_eq!(pull["branch"], "agent-out");
    assert_eq!(pull["file_count"], 3);

    let diff_out = run_pumice(
        &sock,
        &["--json", "workspace", "diff", "v2", "agent-out", "--patch"],
    )
    .await;
    assert!(diff_out.status.success());
    let diff: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff["stats"]["added"], 1);
    assert_eq!(diff["stats"]["modified"], 1);
    assert!(
        diff["unified_patch"]
            .as_str()
            .unwrap()
            .contains("+edited-in-guest")
    );

    mock_guest.abort();
    let _ = spawned.shutdown_tx.send(());
    spawned.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn cli_sandbox_update_network_and_reload_secrets_against_mock() {
    use std::sync::atomic::Ordering;

    let server = MockServer::start().await;

    let create_out = run_pumice(
        &server.socket_path,
        &["--json", "sandbox", "create", "--name", "hot-reload-cli"],
    )
    .await;
    assert!(
        create_out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let created: Value = serde_json::from_slice(&create_out.stdout).unwrap();
    let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();
    assert!(created["sandbox"].get("network").is_none());

    let rpcs_before_bad = server.state.total_rpcs.load(Ordering::Relaxed);
    for bad_args in [
        vec!["sandbox", "update-network", &sb_id],
        vec![
            "sandbox",
            "update-network",
            &sb_id,
            "--disable",
            "--network",
        ],
        vec![
            "sandbox",
            "update-network",
            &sb_id,
            "--disable",
            "--allow-host",
            "api.openai.com:443",
        ],
        vec![
            "sandbox",
            "update-network",
            &sb_id,
            "--disable",
            "--deny-connect",
        ],
        vec![
            "sandbox",
            "update-network",
            &sb_id,
            "--disable",
            "--secret",
            "K=env:HOST_K@api.openai.com",
        ],
        vec![
            "sandbox",
            "update-network",
            &sb_id,
            "--disable",
            "--upstream-tls",
            "all",
        ],
        vec![
            "sandbox",
            "update-network",
            &sb_id,
            "--disable",
            "--enable-mitm",
        ],
        vec![
            "sandbox",
            "update-network",
            &sb_id,
            "--disable",
            "--upstream-tls-host",
            "api.openai.com",
        ],
        vec![
            "sandbox",
            "update-network",
            &sb_id,
            "--disable",
            "--mitm-host",
            "api.openai.com:443",
        ],
        vec![
            "sandbox",
            "update-network",
            &sb_id,
            "--disable",
            "--mitm-ca-guest-path",
            "/etc/ssl/mitm.pem",
        ],
        vec![
            "sandbox",
            "update-network",
            &sb_id,
            "--upstream-tls",
            "matched",
        ],
        vec![
            "sandbox",
            "reload-secrets",
            &sb_id,
            "--secret",
            "DUP=env:A@api.openai.com",
            "--secret",
            "DUP=env:B@api.openai.com",
        ],
        vec![
            "sandbox",
            "reload-secrets",
            &sb_id,
            "--secret",
            "HTTP_PROXY=env:A@api.openai.com",
        ],
    ] {
        let bad_out = run_pumice(&server.socket_path, &bad_args).await;
        assert!(
            !bad_out.status.success(),
            "expected failure for args {bad_args:?}"
        );
    }
    assert_eq!(
        server.state.total_rpcs.load(Ordering::Relaxed),
        rpcs_before_bad,
        "client-side validation failures must not issue RPCs"
    );

    let pre_reload = run_pumice(&server.socket_path, &["sandbox", "reload-secrets", &sb_id]).await;
    assert!(!pre_reload.status.success());

    let enable_out = run_pumice(
        &server.socket_path,
        &[
            "--json",
            "sandbox",
            "update-network",
            &sb_id,
            "--allow-host",
            "api.openai.com:443",
            "--secret",
            "OPENAI_API_KEY=env:HOST_OPENAI@api.openai.com",
            "--upstream-tls",
            "matched",
            "--upstream-tls-host",
            "api.openai.com",
            "--enable-mitm",
            "--mitm-host",
            "api.openai.com:443",
            "--mitm-ca-guest-path",
            "/etc/ssl/pumice-mitm.crt",
        ],
    )
    .await;
    assert!(
        enable_out.status.success(),
        "enable update-network failed: {}",
        String::from_utf8_lossy(&enable_out.stderr)
    );
    let enabled: Value = serde_json::from_slice(&enable_out.stdout).unwrap();
    assert_eq!(enabled["network"]["enabled"], true);
    assert_eq!(
        enabled["network"]["allowed_hosts"],
        serde_json::json!(["api.openai.com:443"])
    );
    assert_eq!(
        enabled["network"]["secret_names"],
        serde_json::json!(["OPENAI_API_KEY"])
    );
    assert_eq!(enabled["network"]["upstream_tls_mode"], "MATCHED_HOSTS");
    assert_eq!(enabled["network"]["mitm_enabled"], true);
    assert_eq!(
        enabled["network"]["mitm_hosts"],
        serde_json::json!(["api.openai.com:443"])
    );
    assert_eq!(
        enabled["network"]["mitm_ca_guest_path"],
        "/etc/ssl/pumice-mitm.crt"
    );
    assert_eq!(enabled["sandbox"]["network"]["enabled"], true);

    let inplace_out = run_pumice(
        &server.socket_path,
        &["--json", "sandbox", "reload-secrets", &sb_id],
    )
    .await;
    assert!(
        inplace_out.status.success(),
        "in-place reload-secrets failed: {}",
        String::from_utf8_lossy(&inplace_out.stderr)
    );
    let inplace: Value = serde_json::from_slice(&inplace_out.stdout).unwrap();
    assert_eq!(
        inplace["reloaded_secret_names"],
        serde_json::json!(["OPENAI_API_KEY"])
    );
    assert_eq!(
        inplace["network"]["secret_names"],
        serde_json::json!(["OPENAI_API_KEY"])
    );

    let replace_out = run_pumice(
        &server.socket_path,
        &[
            "--json",
            "sandbox",
            "reload-secrets",
            &sb_id,
            "--secret",
            "ANTHROPIC_API_KEY=file:/run/secrets/anthropic.key@api.anthropic.com;body",
        ],
    )
    .await;
    assert!(
        replace_out.status.success(),
        "replacement reload-secrets failed: {}",
        String::from_utf8_lossy(&replace_out.stderr)
    );
    let replaced: Value = serde_json::from_slice(&replace_out.stdout).unwrap();
    assert_eq!(
        replaced["reloaded_secret_names"],
        serde_json::json!(["ANTHROPIC_API_KEY"])
    );
    assert_eq!(
        replaced["network"]["secret_names"],
        serde_json::json!(["ANTHROPIC_API_KEY"])
    );
    assert!(
        replaced["network"]["secret_placeholders"]["ANTHROPIC_API_KEY"]
            .as_str()
            .unwrap()
            .starts_with("pumice_secret_")
    );

    let reload_human =
        run_pumice(&server.socket_path, &["sandbox", "reload-secrets", &sb_id]).await;
    assert!(reload_human.status.success());
    let reload_text = String::from_utf8_lossy(&reload_human.stdout);
    assert!(
        reload_text.contains("ANTHROPIC_API_KEY"),
        "reload_text: {reload_text}"
    );

    let update_human = run_pumice(
        &server.socket_path,
        &[
            "sandbox",
            "update-network",
            &sb_id,
            "--allow-host",
            "api.anthropic.com:443",
            "--deny-connect",
            "--upstream-tls-mode",
            "all",
        ],
    )
    .await;
    assert!(update_human.status.success());
    let update_text = String::from_utf8_lossy(&update_human.stdout);
    assert!(
        update_text.contains("Updated network")
            && update_text.contains("api.anthropic.com:443")
            && update_text.contains("ALL_ALLOWLISTED")
            && update_text.contains("Deny CONNECT:  enabled"),
        "update_text: {update_text}"
    );

    let disable_out = run_pumice(
        &server.socket_path,
        &["--json", "sandbox", "update-network", &sb_id, "--disable"],
    )
    .await;
    assert!(
        disable_out.status.success(),
        "disable update-network failed: {}",
        String::from_utf8_lossy(&disable_out.stderr)
    );
    let disabled: Value = serde_json::from_slice(&disable_out.stdout).unwrap();
    assert!(disabled["network"].is_null());
    assert!(disabled["sandbox"].get("network").is_none());

    let disable_human = run_pumice(
        &server.socket_path,
        &["sandbox", "update-network", &sb_id, "--disable"],
    )
    .await;
    assert!(disable_human.status.success());
    let disable_text = String::from_utf8_lossy(&disable_human.stdout);
    assert!(
        disable_text.contains("disabled"),
        "disable_text: {disable_text}"
    );

    let post_disable_reload =
        run_pumice(&server.socket_path, &["sandbox", "reload-secrets", &sb_id]).await;
    assert!(!post_disable_reload.status.success());
}
