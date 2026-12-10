use std::collections::HashMap;
use std::path::Path;

use pumice_proto::v1::{
    CheckpointInfo, ProxyUpstreamTlsMode, WorkspaceDiffEntry, WorkspaceDriftEntry,
};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use super::capture::{bound_diff_entries, bound_drift_entries};
use super::parse::{
    parse_disk_config, parse_network_config, parse_pty_session_close_request,
    parse_pty_session_list_request, parse_reload_secrets_request,
    parse_update_sandbox_network_request, parse_workspace_config,
};
use super::*;

#[test]
fn bounded_capture_preserves_small_output() {
    let mut cap = BoundedCapture::new(64);
    cap.push(b"hello ");
    cap.push(b"world");
    assert!(!cap.is_truncated());
    assert_eq!(cap.total_bytes(), 11);
    assert_eq!(cap.into_string_lossy(), "hello world");
}

#[test]
fn bounded_capture_truncates_head_and_tail() {
    let mut cap = BoundedCapture::new(20);
    cap.push(b"0123456789");
    cap.push(b"ABCDEFGHIJ");
    cap.push(b"abcdefghij");
    assert!(cap.is_truncated());
    assert_eq!(cap.total_bytes(), 30);
    let text = cap.into_string_lossy();
    assert!(text.starts_with("0123456789"), "text={text}");
    assert!(text.ends_with("abcdefghij"), "text={text}");
    assert!(text.contains("truncated 10 bytes"), "text={text}");
}

#[test]
fn bound_diff_entries_caps_large_lists() {
    let entries: Vec<WorkspaceDiffEntry> = (0..20)
        .map(|i| WorkspaceDiffEntry {
            path: format!("dir/file_{i:02}.rs"),
            kind: pumice_proto::v1::WorkspaceDiffKind::Added as i32,
            old_kind: String::new(),
            new_kind: "file".to_string(),
            old_size: 0,
            new_size: 100,
        })
        .collect();
    let (bounded, truncated) = bound_diff_entries(&entries, 300);
    assert!(truncated);
    assert!(!bounded.is_empty() && bounded.len() < 20);

    let (empty, empty_trunc) = bound_diff_entries(&entries, 0);
    assert!(empty.is_empty());
    assert!(empty_trunc);

    let (too_small, small_trunc) = bound_diff_entries(&entries, 10);
    assert!(too_small.is_empty());
    assert!(small_trunc);
}

#[test]
fn bound_drift_entries_enforces_byte_budget() {
    let entries: Vec<WorkspaceDriftEntry> = (0..10)
        .map(|i| WorkspaceDriftEntry {
            path: format!("src/mod_{i}.rs"),
            reason: "modified on host since base".to_string(),
        })
        .collect();
    let (bounded, truncated) = bound_drift_entries(&entries, 180);
    assert!(truncated);
    assert!(!bounded.is_empty() && bounded.len() < 10);

    let (too_small, small_trunc) = bound_drift_entries(&entries, 5);
    assert!(too_small.is_empty());
    assert!(small_trunc);
}

#[test]
fn parse_network_and_workspace_validation_edge_cases() {
    let parsed = parse_network_config(
        &json!({ "network": { "enabled": true, "allowed_hosts": null, "secrets": null } }),
        None,
    )
    .unwrap()
    .unwrap();
    assert!(parsed.enabled);
    assert!(parsed.allowed_hosts.is_empty());
    assert!(parsed.secrets.is_empty());

    let dup_err = parse_network_config(
        &json!({
            "network": {
                "enabled": true,
                "secrets": [
                    { "name": "K", "allowed_hosts": ["api.example.com"], "host_env_var": "A" },
                    { "name": "K", "allowed_hosts": ["api.example.com"], "host_env_var": "B" }
                ]
            }
        }),
        None,
    )
    .unwrap_err();
    assert!(dup_err.to_string().contains("duplicate secret"));

    let ws_secret_err = parse_network_config(
        &json!({
            "network": {
                "enabled": true,
                "secrets": [
                    { "name": "K", "allowed_hosts": ["api.example.com"], "host_env_var": "  " }
                ]
            }
        }),
        None,
    )
    .unwrap_err();
    assert!(ws_secret_err.to_string().contains("whitespace"));

    let ws_branch_err =
        parse_workspace_config(&json!({ "workspace": { "branch": "   " } })).unwrap_err();
    assert!(ws_branch_err.to_string().contains("whitespace"));
}

#[test]
fn checkpoint_tree_json_orders_roots_children_and_cycles() {
    let mk = |id: &str, parent: &str, ts: u64| CheckpointInfo {
        id: id.to_string(),
        name: id.to_string(),
        source_sandbox_id: "sb-1".to_string(),
        vcpu_count: 1,
        mem_size_mib: 256,
        memory_file_bytes: 1,
        created_at_unix_ms: ts,
        ref_count: 0,
        labels: HashMap::new(),
        asset_version: String::new(),
        parent_checkpoint_id: parent.to_string(),
        depth: 0,
        child_count: 0,
        descendant_ref_count: 0,
    };
    let forest = build_checkpoint_tree_json(&[
        mk("c1", "c0", 20),
        mk("c0", "", 10),
        mk("cyc-a", "cyc-b", 30),
        mk("cyc-b", "cyc-a", 40),
    ]);
    assert_eq!(forest.len(), 2);
    assert_eq!(forest[0].checkpoint.id, "c0");
    assert_eq!(forest[0].children.len(), 1);
    assert_eq!(forest[0].children[0].checkpoint.id, "c1");
    assert_eq!(forest[1].checkpoint.id, "cyc-a");
    assert_eq!(forest[1].children[0].checkpoint.id, "cyc-b");
}

#[test]
fn parse_network_and_workspace_config_validates_zero_trust() {
    let mut env = HashMap::new();
    env.insert("OPENAI_API_KEY".to_string(), "sk-leak".to_string());
    let bad = json!({
        "network": {
            "enabled": true,
            "secrets": [{
                "name": "OPENAI_API_KEY",
                "allowed_hosts": ["api.openai.com"],
                "host_env_var": "HOST_OPENAI"
            }]
        }
    });
    let _ = parse_network_config(&bad, Some(&env)).unwrap_err();

    let missing_src = json!({
        "network": {
            "secrets": [{
                "name": "TOKEN",
                "allowed_hosts": ["example.com"]
            }]
        }
    });
    let _ = parse_network_config(&missing_src, None).unwrap_err();

    let empty_ws = json!({ "workspace": {} });
    let _ = parse_workspace_config(&empty_ws).unwrap_err();
}

#[test]
fn parse_network_tls_mitm_and_disk_config_validation() {
    let valid = json!({
        "network": {
            "enabled": true,
            "allowed_hosts": ["api.openai.com:443"],
            "upstream_tls_mode": "matched",
            "upstream_tls_hosts": ["api.openai.com"],
            "enable_mitm": true,
            "mitm_hosts": ["api.openai.com:443"],
            "mitm_ca_guest_path": "/etc/ssl/pumice-mitm.crt"
        },
        "disk": {
            "disk_id": "work-disk",
            "mount_path": "/mnt/work",
            "read_only": true
        }
    });
    let net = parse_network_config(&valid, None).unwrap().unwrap();
    assert_eq!(
        net.upstream_tls_mode,
        ProxyUpstreamTlsMode::MatchedHosts as i32
    );
    assert_eq!(net.upstream_tls_hosts, vec!["api.openai.com"]);
    assert!(net.enable_mitm);
    assert_eq!(net.mitm_hosts, vec!["api.openai.com:443"]);
    assert_eq!(net.mitm_ca_guest_path, "/etc/ssl/pumice-mitm.crt");

    let disk = parse_disk_config(&valid).unwrap().unwrap();
    assert_eq!(disk.disk_id, "work-disk");
    assert_eq!(disk.mount_path, "/mnt/work");
    assert!(disk.read_only);

    let _ = parse_network_config(
        &json!({ "network": { "enabled": true, "upstream_tls_mode": "all", "upstream_tls_hosts": ["a.com"] } }),
        None,
    )
    .unwrap_err();
    let _ = parse_network_config(
        &json!({ "network": { "enabled": true, "mitm_hosts": ["a.com:443"] } }),
        None,
    )
    .unwrap_err();
    let _ = parse_network_config(
        &json!({ "network": { "enabled": true, "mitm_ca_guest_path": "/tmp/ca.pem" } }),
        None,
    )
    .unwrap_err();
    let _ = parse_network_config(
        &json!({ "network": { "enabled": false, "enable_mitm": true } }),
        None,
    )
    .unwrap_err();
    let _ = parse_disk_config(&json!({ "disk": { "disk_id": "d1", "mount_path": "relative" } }))
        .unwrap_err();
    let _ = parse_disk_config(&json!({ "disk": { "disk_id": "../escape" } })).unwrap_err();
}

#[test]
fn tool_definitions_include_v03_image_and_pty_tools() {
    let defs = tool_definitions();
    let tools = defs.as_array().unwrap();
    let by_name: HashMap<&str, &Value> = tools
        .iter()
        .map(|t| (t["name"].as_str().unwrap(), t))
        .collect();

    for (name, required) in [
        ("pumice_image_list", vec![]),
        ("pumice_image_inspect", vec!["name"]),
        ("pumice_image_rm", vec!["name"]),
        ("pumice_image_gc", vec![]),
        ("pumice_pty_session_list", vec!["sandbox_id"]),
        ("pumice_pty_session_close", vec!["sandbox_id", "session_id"]),
    ] {
        let tool = by_name
            .get(name)
            .unwrap_or_else(|| panic!("missing tool definition `{name}`"));
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        if required.is_empty() {
            assert!(tool["inputSchema"].get("required").is_none());
        } else {
            let req: Vec<&str> = tool["inputSchema"]["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(req, required);
        }
    }
}

#[test]
fn pty_session_mcp_request_validation_rejects_bad_inputs() {
    let _ = parse_pty_session_list_request(&json!({})).unwrap_err();
    let _ = parse_pty_session_list_request(&json!({ "sandbox_id": "  " })).unwrap_err();
    let _ =
        parse_pty_session_list_request(&json!({ "sandbox_id": "sb-1", "extra": 1 })).unwrap_err();
    let _ = parse_pty_session_list_request(&json!("not-an-object")).unwrap_err();
    let list_req = parse_pty_session_list_request(&json!({ "sandbox_id": "sb-1" })).unwrap();
    assert_eq!(list_req.sandbox_id, "sb-1");

    let _ = parse_pty_session_close_request(&json!({ "sandbox_id": "sb-1" })).unwrap_err();
    let _ = parse_pty_session_close_request(&json!({
        "sandbox_id": "sb-1",
        "session_id": "  "
    }))
    .unwrap_err();
    for bad_sid in [".", "..", "../etc", "a/b", &"a".repeat(65)] {
        let _ = parse_pty_session_close_request(&json!({
            "sandbox_id": "sb-1",
            "session_id": bad_sid
        }))
        .unwrap_err();
    }
    let _ = parse_pty_session_close_request(&json!({
        "sandbox_id": "sb-1",
        "session_id": "dev",
        "extra": true
    }))
    .unwrap_err();
    let _ = parse_pty_session_close_request(&json!({
        "sandbox_id": "sb-1",
        "session_id": "dev",
        "signal": -1
    }))
    .unwrap_err();
    let _ = parse_pty_session_close_request(&json!({
        "sandbox_id": "sb-1",
        "session_id": "dev",
        "signal": "SIGTERM"
    }))
    .unwrap_err();
    let _ = parse_pty_session_close_request(&json!({
        "sandbox_id": "sb-1",
        "session_id": "dev",
        "signal": (i64::from(i32::MAX)) + 1
    }))
    .unwrap_err();

    let close_default = parse_pty_session_close_request(&json!({
        "sandbox_id": "sb-1",
        "session_id": "dev",
        "signal": null
    }))
    .unwrap();
    assert_eq!(close_default.signal, 0);

    let close_sigterm = parse_pty_session_close_request(&json!({
        "sandbox_id": "sb-1",
        "session_id": "dev",
        "signal": 15
    }))
    .unwrap();
    assert_eq!(close_sigterm.sandbox_id, "sb-1");
    assert_eq!(close_sigterm.session_id, "dev");
    assert_eq!(close_sigterm.signal, 15);
}

#[tokio::test]
async fn image_mcp_tools_lifecycle_works_without_daemon_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let images_dir = tmp.path().join("images");
    std::fs::create_dir_all(&images_dir).unwrap();
    let unused_socket = tmp.path().join("missing.sock");

    let (_tx, rx) = oneshot::channel();
    let _ = dispatch_tool_call(
        &unused_socket,
        "pumice_image_list",
        json!({ "images_dir": "   " }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap_err();
    let (_tx, rx) = oneshot::channel();
    let _ = dispatch_tool_call(
        &unused_socket,
        "pumice_image_list",
        json!({ "images_dir": 42 }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap_err();
    let (_tx, rx) = oneshot::channel();
    let _ = dispatch_tool_call(
        &unused_socket,
        "pumice_image_list",
        json!("not-an-object"),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap_err();
    let (_tx, rx) = oneshot::channel();
    let _ = dispatch_tool_call(
        &unused_socket,
        "pumice_image_gc",
        json!({ "image_dir": images_dir }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap_err();
    let (_tx, rx) = oneshot::channel();
    let _ = dispatch_tool_call(
        &unused_socket,
        "pumice_image_inspect",
        json!({ "name": "../escape", "images_dir": images_dir }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap_err();

    let (_tx, rx) = oneshot::channel();
    let empty_ls = dispatch_tool_call(
        &unused_socket,
        "pumice_image_list",
        json!({ "images_dir": images_dir }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap();
    assert_eq!(empty_ls["images"].as_array().unwrap().len(), 0);

    let (_tx, rx) = oneshot::channel();
    let empty_gc = dispatch_tool_call(
        &unused_socket,
        "pumice_image_gc",
        json!({ "images_dir": images_dir }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap();
    assert_eq!(empty_gc["removed_blobs"], 0);
    assert_eq!(empty_gc["remaining_images"], 0);

    let cas_dir = crate::image_build::resolve_image_cas_dir(&images_dir);
    let store = pumice_cas::ImageCasStore::open(&cas_dir).unwrap();
    let shared = vec![0xAAu8; 4096];
    let only_a = vec![0xBBu8; 4096];
    let only_b = vec![0xCCu8; 4096];

    for (name, extra) in [("img-a", &only_a), ("img-b", &only_b)] {
        let dir = images_dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let rootfs_file = dir.join("rootfs.erofs");
        std::fs::write(&rootfs_file, [shared.as_slice(), extra.as_slice()].concat()).unwrap();
        let manifest = json!({
            "asset_version": "oci-v1",
            "assets": {
                "vmlinux": { "filename": "vmlinux", "sha256": "deadbeef" },
                "rootfs": { "filename": "rootfs.erofs", "fs_type": "erofs", "size_bytes": 8192, "sha256": "cafebabe" }
            },
            "image_config": {
                "name": name,
                "source_ref": format!("demo/{name}:latest"),
                "working_dir": "/work",
                "env": { "FOO": "bar" }
            }
        });
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let rootfs_tree = tmp.path().join(format!("tree-{name}"));
        std::fs::create_dir_all(&rootfs_tree).unwrap();
        std::fs::write(rootfs_tree.join("shared.bin"), &shared).unwrap();
        std::fs::write(rootfs_tree.join("unique.bin"), extra).unwrap();

        store
            .import_rootfs_dir(name, "erofs", Some(&dir), &rootfs_tree)
            .unwrap();
    }

    let (_tx, rx) = oneshot::channel();
    let listed = dispatch_tool_call(
        &unused_socket,
        "pumice_image_list",
        json!({ "images_dir": images_dir }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap();
    let imgs = listed["images"].as_array().unwrap();
    assert_eq!(imgs.len(), 2);
    assert_eq!(imgs[0]["name"], "img-a");
    assert_eq!(imgs[1]["name"], "img-b");
    assert_eq!(imgs[1]["cas"]["dedup_bytes_saved"], 4096);

    let (_tx, rx) = oneshot::channel();
    let inspected = dispatch_tool_call(
        &unused_socket,
        "pumice_image_inspect",
        json!({ "name": "img-b", "images_dir": images_dir }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap();
    assert_eq!(inspected["name"], "img-b");
    assert_eq!(inspected["rootfs_fs"], "erofs");
    assert_eq!(inspected["image_config"]["working_dir"], "/work");
    assert_eq!(inspected["cas"]["shared_blob_count"], 1);
    assert_eq!(inspected["cas"]["unique_blob_count"], 1);

    let (_tx, rx) = oneshot::channel();
    let removed = dispatch_tool_call(
        &unused_socket,
        "pumice_image_rm",
        json!({ "name": "img-a", "images_dir": images_dir }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap();
    assert_eq!(removed["removed"], true);
    assert_eq!(removed["name"], "img-a");

    let (_tx, rx) = oneshot::channel();
    let gc = dispatch_tool_call(
        &unused_socket,
        "pumice_image_gc",
        json!({ "images_dir": images_dir }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap();
    assert_eq!(gc["removed_blobs"], 1);
    assert_eq!(gc["reclaimed_bytes"], 4096);
    assert_eq!(gc["remaining_images"], 1);
    assert_eq!(gc["remaining_blobs"], 2);
}

#[test]
fn hot_reload_mcp_schemas_and_validation() {
    let defs = tool_definitions();
    let tools = defs.as_array().unwrap();
    let by_name: HashMap<&str, &Value> = tools
        .iter()
        .map(|t| (t["name"].as_str().unwrap(), t))
        .collect();

    for (name, required) in [
        ("sandbox_update_network", vec!["sandbox_id", "network"]),
        ("sandbox_reload_secrets", vec!["sandbox_id"]),
    ] {
        let tool = by_name
            .get(name)
            .unwrap_or_else(|| panic!("missing tool `{name}`"));
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        let req: Vec<&str> = tool["inputSchema"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(req, required);
    }

    let enable_req = parse_update_sandbox_network_request(&json!({
        "sandbox_id": "sb-1",
        "network": {
            "enabled": true,
            "allowed_hosts": ["api.openai.com:443"],
            "upstream_tls_mode": "matched",
            "upstream_tls_hosts": ["api.openai.com"],
            "secrets": [{
                "name": "OPENAI_API_KEY",
                "allowed_hosts": ["api.openai.com"],
                "host_env_var": "HOST_OPENAI_KEY"
            }]
        }
    }))
    .unwrap();
    assert_eq!(enable_req.sandbox_id, "sb-1");
    assert!(enable_req.network.as_ref().unwrap().enabled);

    let disable_req = parse_update_sandbox_network_request(&json!({
        "sandbox_id": "sb-1",
        "network": { "enabled": false }
    }))
    .unwrap();
    assert!(!disable_req.network.as_ref().unwrap().enabled);

    for bad in [
        json!({ "sandbox_id": "sb-1" }),
        json!({ "sandbox_id": "sb-1", "network": null }),
        json!({ "sandbox_id": "   ", "network": { "enabled": false } }),
        json!({ "sandbox_id": "sb-1", "network": { "enabled": false }, "extra": 1 }),
        json!({ "sandbox_id": "sb-1", "network": { "enabled": true, "bogus": 1 } }),
        json!({
            "sandbox_id": "sb-1",
            "network": {
                "enabled": true,
                "secrets": [{
                    "name": "K",
                    "allowed_hosts": ["api.example.com"],
                    "host_env_var": "V",
                    "extra_secret_key": true
                }]
            }
        }),
        json!({ "sandbox_id": "sb-1", "network": { "enabled": false, "allowed_hosts": ["a.com"] } }),
        json!({ "sandbox_id": "sb-1", "network": { "enabled": "yes" } }),
        json!({ "sandbox_id": "sb-1", "network": { "enabled": true, "upstream_tls_mode": "matched" } }),
        json!({ "sandbox_id": "sb-1", "network": { "enabled": true, "upstream_tls_mode": "matched", "upstream_tls_hosts": [] } }),
    ] {
        let _ = parse_update_sandbox_network_request(&bad).unwrap_err();
    }

    let in_place = parse_reload_secrets_request(&json!({ "sandbox_id": "sb-1" })).unwrap();
    assert!(in_place.secrets.is_empty());

    let replace = parse_reload_secrets_request(&json!({
        "sandbox_id": "sb-1",
        "secrets": [{
            "name": "NEW_KEY",
            "allowed_hosts": ["api.anthropic.com"],
            "host_file_path": "relative/anthropic.key",
            "inject_body": true
        }]
    }))
    .unwrap();
    assert_eq!(replace.secrets.len(), 1);
    assert_eq!(replace.secrets[0].name, "NEW_KEY");
    assert!(replace.secrets[0].inject_body);
    assert!(Path::new(&replace.secrets[0].host_file_path).is_absolute());

    for bad in [
        json!({}),
        json!({ "sandbox_id": "   " }),
        json!({ "sandbox_id": "sb-1", "unknown": true }),
        json!({ "sandbox_id": "sb-1", "secrets": "not-an-array" }),
        json!({
            "sandbox_id": "sb-1",
            "secrets": [{
                "name": "K",
                "allowed_hosts": ["api.example.com"],
                "host_env_var": "V",
                "extra": 1
            }]
        }),
        json!({
            "sandbox_id": "sb-1",
            "secrets": [{
                "name": "HTTP_PROXY",
                "allowed_hosts": ["api.example.com"],
                "host_env_var": "V"
            }]
        }),
        json!({
            "sandbox_id": "sb-1",
            "secrets": [
                { "name": "DUP", "allowed_hosts": ["a.com"], "host_env_var": "V1" },
                { "name": "DUP", "allowed_hosts": ["b.com"], "host_env_var": "V2" }
            ]
        }),
    ] {
        let _ = parse_reload_secrets_request(&bad).unwrap_err();
    }
}

#[test]
fn agent_profile_schemas_expose_exact_7_tools_with_zero_host_path_fields() {
    let defs = agent_tool_definitions();
    let tools = defs.as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, AGENT_TOOL_NAMES);

    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        let props = tool["inputSchema"]["properties"].as_object().unwrap();
        for forbidden in ["host_path", "host_dir", "host_file_path", "host_env_var"] {
            assert!(
                !props.contains_key(forbidden),
                "agent tool `{}` must not expose `{forbidden}`",
                tool["name"]
            );
        }
    }
}

#[tokio::test]
async fn agent_profile_dispatch_enforces_allowlist_guest_paths_and_bounds() {
    let unused_socket = Path::new("/tmp/pumice-nonexistent-agent-validation.sock");

    for disallowed in [
        "sandbox_create",
        "sandbox_copy_to",
        "sandbox_copy_from",
        "workspace_import",
        "pumice_image_list",
    ] {
        let (_tx, rx) = oneshot::channel();
        let err = dispatch_agent_tool_call(
            unused_socket,
            disallowed,
            json!({}),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("disallowed tool for agent profile"),
            "unexpected error for {disallowed}: {err}"
        );
    }

    // Reject host_path injection on agent file and exec tools before touching UDS.
    for (tool, args) in [
        (
            "sandbox_read_file",
            json!({ "sandbox_id": "sb-1", "path": "/work/a", "host_path": "/etc/passwd" }),
        ),
        (
            "sandbox_write_file",
            json!({ "sandbox_id": "sb-1", "path": "/work/a", "content": "x", "host_path": "/tmp/x" }),
        ),
        (
            "sandbox_exec",
            json!({ "sandbox_id": "sb-1", "argv": ["true"], "host_path": "/etc" }),
        ),
    ] {
        let (_tx, rx) = oneshot::channel();
        let err = dispatch_agent_tool_call(unused_socket, tool, args, DEFAULT_MAX_OUTPUT_BYTES, rx)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("host_path"),
            "expected unknown key error for {tool}: {err}"
        );
    }

    // Reject invalid guest paths (relative, NUL, parent traversal) on read/write.
    for bad_path in ["", "relative/path", "/work/../etc/passwd", "/work/\0bad"] {
        for (tool, args) in [
            (
                "sandbox_read_file",
                json!({ "sandbox_id": "sb-1", "path": bad_path }),
            ),
            (
                "sandbox_write_file",
                json!({ "sandbox_id": "sb-1", "path": bad_path, "content": "hi" }),
            ),
        ] {
            let (_tx, rx) = oneshot::channel();
            let err =
                dispatch_agent_tool_call(unused_socket, tool, args, DEFAULT_MAX_OUTPUT_BYTES, rx)
                    .await
                    .unwrap_err();
            assert!(
                !err.to_string().contains("connect"),
                "expected validation failure before UDS connect for {tool} path={bad_path:?}: {err}"
            );
        }
    }

    // Reject zero output/read bounds before touching UDS.
    let (_tx, rx) = oneshot::channel();
    let err = dispatch_agent_tool_call(
        unused_socket,
        "sandbox_exec",
        json!({ "sandbox_id": "sb-1", "argv": ["true"], "max_output_bytes": 0 }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("max_output_bytes"));

    let (_tx, rx) = oneshot::channel();
    let err = dispatch_agent_tool_call(
        unused_socket,
        "sandbox_read_file",
        json!({ "sandbox_id": "sb-1", "path": "/work/a", "max_bytes": 0 }),
        DEFAULT_MAX_OUTPUT_BYTES,
        rx,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("max_bytes"));
}
