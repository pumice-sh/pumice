#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

mod common;

use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::Ordering;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use common::MockServer;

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

#[tokio::test]
async fn cli_sandbox_checkpoint_fork_rollback_json_and_human() {
    let server = MockServer::start().await;

    let status_out = run_pumice(&server.socket_path, &["daemon", "status", "--json"]).await;
    assert!(
        status_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["running"], true);
    assert_eq!(status_json["capabilities"]["daemon_version"], "0.1.0-mock");

    let missing_sock = server.socket_path.with_file_name("missing.sock");
    let stopped_out = run_pumice(&missing_sock, &["daemon", "status", "--json"]).await;
    assert!(!stopped_out.status.success());
    let stopped_json: Value = serde_json::from_slice(&stopped_out.stdout).unwrap();
    assert_eq!(stopped_json["running"], false);

    let create_out = run_pumice(
        &server.socket_path,
        &[
            "sandbox",
            "create",
            "--name",
            "base-vm",
            "--vcpus",
            "2",
            "--mem-mib",
            "512",
            "--cold",
            "--json",
        ],
    )
    .await;
    assert!(create_out.status.success());
    let created: Value = serde_json::from_slice(&create_out.stdout).unwrap();
    let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["sandbox"]["name"], "base-vm");
    assert_eq!(created["sandbox"]["vcpu_count"], 2);
    assert_eq!(created["sandbox"]["mem_size_mib"], 512);
    assert_eq!(created["boot_us"], 12_500);

    let ls_human = run_pumice(&server.socket_path, &["sandbox", "ls"]).await;
    assert!(ls_human.status.success());
    let ls_text = String::from_utf8_lossy(&ls_human.stdout);
    assert!(ls_text.contains(&sb_id));
    assert!(ls_text.contains("base-vm"));

    let get_json_out = run_pumice(&server.socket_path, &["sandbox", "get", &sb_id, "--json"]).await;
    assert!(get_json_out.status.success());
    let get_json: Value = serde_json::from_slice(&get_json_out.stdout).unwrap();
    assert_eq!(get_json["id"], sb_id);
    assert_eq!(get_json["state"], "READY");

    let ckpt_out = run_pumice(
        &server.socket_path,
        &["checkpoint", "create", &sb_id, "--name", "c0", "--json"],
    )
    .await;
    assert!(ckpt_out.status.success());
    let ckpt_json: Value = serde_json::from_slice(&ckpt_out.stdout).unwrap();
    let ckpt_id = ckpt_json["checkpoint"]["id"].as_str().unwrap().to_string();
    assert_eq!(ckpt_json["checkpoint"]["name"], "c0");

    let ckpt_ls = run_pumice(
        &server.socket_path,
        &["checkpoint", "ls", "--sandbox", &sb_id, "--json"],
    )
    .await;
    assert!(ckpt_ls.status.success());
    let ckpt_ls_json: Value = serde_json::from_slice(&ckpt_ls.stdout).unwrap();
    assert_eq!(ckpt_ls_json["checkpoints"].as_array().unwrap().len(), 1);

    let fork_out = run_pumice(
        &server.socket_path,
        &["sandbox", "fork", &ckpt_id, "--name", "worker-1", "--json"],
    )
    .await;
    assert!(fork_out.status.success());
    let fork_json: Value = serde_json::from_slice(&fork_out.stdout).unwrap();
    let fork_id = fork_json["sandbox"]["id"].as_str().unwrap().to_string();
    assert_eq!(fork_json["sandbox"]["parent_checkpoint_id"], ckpt_id);
    assert_eq!(fork_json["sandbox"]["epoch_id"], 1);

    let rb_out = run_pumice(
        &server.socket_path,
        &["sandbox", "rollback", &fork_id, "--json"],
    )
    .await;
    assert!(rb_out.status.success());
    let rb_json: Value = serde_json::from_slice(&rb_out.stdout).unwrap();
    assert_eq!(rb_json["epoch_id"], 2);
    assert_eq!(rb_json["dirty_pages_discarded"], 128);

    let rm_fork = run_pumice(&server.socket_path, &["sandbox", "rm", &fork_id, "--json"]).await;
    assert!(rm_fork.status.success());
    let rm_ckpt = run_pumice(
        &server.socket_path,
        &["checkpoint", "rm", &ckpt_id, "--json"],
    )
    .await;
    assert!(rm_ckpt.status.success());
    let rm_base = run_pumice(&server.socket_path, &["sandbox", "rm", &sb_id, "--force"]).await;
    assert!(rm_base.status.success());
    assert!(String::from_utf8_lossy(&rm_base.stdout).contains(&sb_id));
}

#[tokio::test]
async fn cli_sandbox_run_streaming_ndjson_and_exit_code() {
    let server = MockServer::start().await;

    let created: Value = serde_json::from_slice(
        &run_pumice(&server.socket_path, &["sandbox", "create", "--json"])
            .await
            .stdout,
    )
    .unwrap();
    let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();

    let out = run_pumice(
        &server.socket_path,
        &[
            "sandbox",
            "run",
            &sb_id,
            "--cwd",
            "/workspace",
            "--env",
            "FOO=bar",
            "--timeout-ms",
            "5000",
            "--",
            "stderr-and-fail",
            "42",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(42));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "stdout line 1\n");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "stderr failure detail\n"
    );
    assert_eq!(
        server.state.last_run_cwd.lock().unwrap().as_str(),
        "/workspace"
    );
    assert_eq!(
        server
            .state
            .last_run_env
            .lock()
            .unwrap()
            .get("FOO")
            .map(String::as_str),
        Some("bar")
    );

    let ndjson_out = run_pumice(
        &server.socket_path,
        &[
            "sandbox",
            "run",
            &sb_id,
            "--json",
            "--",
            "stderr-and-fail",
            "42",
        ],
    )
    .await;
    assert_eq!(ndjson_out.status.code(), Some(42));
    let lines: Vec<Value> = String::from_utf8_lossy(&ndjson_out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid NDJSON line"))
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["event"], "stdout");
    assert_eq!(lines[0]["data"], "stdout line 1\n");
    assert_eq!(lines[1]["event"], "stderr");
    assert_eq!(lines[1]["data"], "stderr failure detail\n");
    assert_eq!(lines[2]["event"], "exit");
    assert_eq!(lines[2]["exit_code"], 42);
    assert_eq!(lines[2]["status"], "EXITED");
}

#[tokio::test]
async fn cli_sandbox_run_forwards_sigint_and_cancels_stream() {
    let server = MockServer::start().await;

    let created: Value = serde_json::from_slice(
        &run_pumice(&server.socket_path, &["sandbox", "create", "--json"])
            .await
            .stdout,
    )
    .unwrap();
    let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();

    let mut child = Command::new(pumice_bin())
        .arg("--socket")
        .arg(&server.socket_path)
        .args(["sandbox", "run", &sb_id, "--json", "--", "sleep", "15000"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pumice sandbox run");

    let mut stdout_reader = BufReader::new(child.stdout.take().unwrap()).lines();
    let first_line = stdout_reader
        .next_line()
        .await
        .expect("read stdout line")
        .expect("expected first NDJSON event");
    let first_ev: Value = serde_json::from_str(&first_line).unwrap();
    assert_eq!(first_ev["event"], "stdout");
    assert_eq!(first_ev["data"], "sleeping\n");

    let pid = i32::try_from(child.id().expect("child pid")).unwrap();
    // SAFETY: `pid` is the valid PID of the child process we just spawned.
    let rc = unsafe { libc::kill(pid, libc::SIGINT) };
    assert_eq!(rc, 0, "failed to send SIGINT to pumice child");

    let second_line = stdout_reader
        .next_line()
        .await
        .expect("read cancel line")
        .expect("expected cancel NDJSON event");
    let cancel_ev: Value = serde_json::from_str(&second_line).unwrap();
    assert_eq!(cancel_ev["event"], "exit");
    assert_eq!(cancel_ev["status"], "CANCELLED");
    assert_eq!(cancel_ev["exit_code"], 130);

    let status = child.wait().await.expect("wait child");
    assert_eq!(status.code(), Some(130));

    server.state.wait_for_cancelled().await;
    assert!(server.state.cancelled_runs.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn cli_sandbox_cp_single_file_and_directory_roundtrip() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();

    let created: Value = serde_json::from_slice(
        &run_pumice(&server.socket_path, &["sandbox", "create", "--json"])
            .await
            .stdout,
    )
    .unwrap();
    let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();

    let src_file = tmp.path().join("script.sh");
    fs::write(&src_file, b"#!/bin/sh\necho ok\n").unwrap();
    let dst_spec = format!("{sb_id}:/workspace/script.sh");
    let up_file = run_pumice(
        &server.socket_path,
        &[
            "sandbox",
            "cp",
            src_file.to_str().unwrap(),
            &dst_spec,
            "--json",
        ],
    )
    .await;
    assert!(
        up_file.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&up_file.stderr)
    );
    let up_json: Value = serde_json::from_slice(&up_file.stdout).unwrap();
    assert_eq!(up_json["direction"], "to_sandbox");
    assert_eq!(up_json["bytes_transferred"], 18);

    let dl_file_path = tmp.path().join("downloaded.sh");
    let dl_file = run_pumice(
        &server.socket_path,
        &[
            "sandbox",
            "cp",
            &dst_spec,
            dl_file_path.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        dl_file.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dl_file.stderr)
    );
    assert_eq!(fs::read(&dl_file_path).unwrap(), b"#!/bin/sh\necho ok\n");

    let src_dir = tmp.path().join("proj");
    fs::create_dir_all(src_dir.join("sub")).unwrap();
    fs::write(src_dir.join("README.md"), b"# Pumice\n").unwrap();
    fs::write(src_dir.join("sub/data.bin"), b"\x01\x02\x03\x04").unwrap();

    let dst_dir_spec = format!("{sb_id}:/workspace/proj");
    let up_dir = run_pumice(
        &server.socket_path,
        &["sandbox", "cp", src_dir.to_str().unwrap(), &dst_dir_spec],
    )
    .await;
    assert!(
        up_dir.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&up_dir.stderr)
    );

    let dl_dir = tmp.path().join("proj_out");
    let dl_dir_res = run_pumice(
        &server.socket_path,
        &[
            "sandbox",
            "cp",
            &dst_dir_spec,
            dl_dir.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        dl_dir_res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dl_dir_res.stderr)
    );
    let dl_dir_json: Value = serde_json::from_slice(&dl_dir_res.stdout).unwrap();
    assert_eq!(dl_dir_json["direction"], "from_sandbox");
    assert_eq!(dl_dir_json["format"], "TAR_GZ");
    assert_eq!(fs::read(dl_dir.join("README.md")).unwrap(), b"# Pumice\n");
    assert_eq!(
        fs::read(dl_dir.join("sub/data.bin")).unwrap(),
        b"\x01\x02\x03\x04"
    );
}

#[tokio::test]
async fn cli_checkpoint_tree_ls_and_recursive_rm() {
    let server = MockServer::start().await;

    let sb0: Value = serde_json::from_slice(
        &run_pumice(&server.socket_path, &["sandbox", "create", "--json"])
            .await
            .stdout,
    )
    .unwrap();
    let sb0_id = sb0["sandbox"]["id"].as_str().unwrap().to_string();

    let c0: Value = serde_json::from_slice(
        &run_pumice(
            &server.socket_path,
            &["checkpoint", "create", &sb0_id, "--name", "c0", "--json"],
        )
        .await
        .stdout,
    )
    .unwrap();
    let c0_id = c0["checkpoint"]["id"].as_str().unwrap().to_string();
    assert_eq!(c0["checkpoint"]["depth"], 0);
    assert_eq!(c0["checkpoint"]["parent_checkpoint_id"], "");

    let sb1: Value = serde_json::from_slice(
        &run_pumice(&server.socket_path, &["sandbox", "fork", &c0_id, "--json"])
            .await
            .stdout,
    )
    .unwrap();
    let sb1_id = sb1["sandbox"]["id"].as_str().unwrap().to_string();
    let c1: Value = serde_json::from_slice(
        &run_pumice(
            &server.socket_path,
            &["checkpoint", "create", &sb1_id, "--name", "c1", "--json"],
        )
        .await
        .stdout,
    )
    .unwrap();
    let c1_id = c1["checkpoint"]["id"].as_str().unwrap().to_string();
    assert_eq!(c1["checkpoint"]["depth"], 1);
    assert_eq!(c1["checkpoint"]["parent_checkpoint_id"], c0_id);

    let sb2: Value = serde_json::from_slice(
        &run_pumice(&server.socket_path, &["sandbox", "fork", &c1_id, "--json"])
            .await
            .stdout,
    )
    .unwrap();
    let sb2_id = sb2["sandbox"]["id"].as_str().unwrap().to_string();
    let c2: Value = serde_json::from_slice(
        &run_pumice(
            &server.socket_path,
            &["checkpoint", "create", &sb2_id, "--name", "c2", "--json"],
        )
        .await
        .stdout,
    )
    .unwrap();
    let c2_id = c2["checkpoint"]["id"].as_str().unwrap().to_string();
    assert_eq!(c2["checkpoint"]["depth"], 2);
    assert_eq!(c2["checkpoint"]["parent_checkpoint_id"], c1_id);

    let tree_out = run_pumice(&server.socket_path, &["checkpoint", "ls", "--tree"]).await;
    assert!(tree_out.status.success());
    let tree_str = String::from_utf8_lossy(&tree_out.stdout);
    assert!(tree_str.contains(&c0_id), "tree:\n{tree_str}");
    assert!(
        tree_str.contains(&format!("└── {c1_id} (c1)")),
        "tree:\n{tree_str}"
    );
    assert!(
        tree_str.contains(&format!("└── {c2_id} (c2)")),
        "tree:\n{tree_str}"
    );
    assert!(tree_str.contains("desc_refs=1"), "tree:\n{tree_str}");

    let parent_ls: Value = serde_json::from_slice(
        &run_pumice(
            &server.socket_path,
            &["checkpoint", "ls", "--parent", &c0_id, "--json"],
        )
        .await
        .stdout,
    )
    .unwrap();
    let parent_ids: Vec<&str> = parent_ls["checkpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap())
        .collect();
    assert_eq!(parent_ids, vec![c1_id.as_str()]);

    let anc_ls: Value = serde_json::from_slice(
        &run_pumice(
            &server.socket_path,
            &["checkpoint", "ls", "--ancestor", &c1_id, "--json"],
        )
        .await
        .stdout,
    )
    .unwrap();
    let anc_ids: Vec<&str> = anc_ls["checkpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap())
        .collect();
    assert_eq!(anc_ids, vec![c1_id.as_str(), c2_id.as_str()]);

    assert!(
        run_pumice(&server.socket_path, &["sandbox", "rm", &sb2_id])
            .await
            .status
            .success()
    );
    assert!(
        run_pumice(&server.socket_path, &["sandbox", "rm", &sb1_id])
            .await
            .status
            .success()
    );

    let non_rec = run_pumice(&server.socket_path, &["checkpoint", "rm", &c0_id]).await;
    assert!(!non_rec.status.success());

    let rec = run_pumice(
        &server.socket_path,
        &["checkpoint", "rm", &c0_id, "--recursive", "--json"],
    )
    .await;
    assert!(
        rec.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let rec_json: Value = serde_json::from_slice(&rec.stdout).unwrap();
    assert_eq!(
        rec_json["removed_checkpoint_ids"],
        serde_json::json!([c2_id, c1_id, c0_id])
    );
}
