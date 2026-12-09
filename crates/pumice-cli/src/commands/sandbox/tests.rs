use std::collections::HashMap;
use std::path::{Path, PathBuf};

use pumice_proto::v1::ProxyUpstreamTlsMode;

use super::args::{
    CreateArgs, ForkArgs, ProjectConfigFlagArgs, SandboxExtensionArgs, UpdateNetworkArgs,
    UpstreamTlsModeArg, resolve_and_validate_secrets,
};
use super::specs::{
    CopyEndpoint, merge_create_args_with_project, merge_fork_args_with_project, parse_cache_spec,
    parse_copy_endpoint, parse_disk_spec, parse_mount_spec, parse_secret_placeholder_spec,
};
use crate::project_config::load_project_config;

#[test]
fn copy_endpoint_parsing() {
    assert_eq!(
        parse_copy_endpoint("sb-1:/workspace/app.py"),
        CopyEndpoint::Remote {
            sandbox_id: "sb-1".to_string(),
            guest_path: "/workspace/app.py".to_string()
        }
    );
    assert_eq!(
        parse_copy_endpoint("/tmp/local.txt"),
        CopyEndpoint::Local(PathBuf::from("/tmp/local.txt"))
    );
    assert_eq!(
        parse_copy_endpoint("./dir/file.txt"),
        CopyEndpoint::Local(PathBuf::from("./dir/file.txt"))
    );
}

#[test]
fn secret_placeholder_spec_parsing() {
    let env_spec =
        parse_secret_placeholder_spec("OPENAI_API_KEY=env:HOST_OPENAI@api.openai.com").unwrap();
    assert_eq!(env_spec.name, "OPENAI_API_KEY");
    assert_eq!(env_spec.host_env_var, "HOST_OPENAI");
    assert!(env_spec.host_file_path.is_empty());
    assert_eq!(env_spec.allowed_hosts, vec!["api.openai.com"]);
    assert!(!env_spec.inject_query);
    assert!(!env_spec.inject_body);

    let file_spec = parse_secret_placeholder_spec(
        "GITHUB_TOKEN=file:/run/secrets/gh.tok@api.github.com,uploads.github.com;body;\
         placeholder=pumice_tok_12345",
    )
    .unwrap();
    assert_eq!(file_spec.name, "GITHUB_TOKEN");
    assert!(file_spec.host_env_var.is_empty());
    assert_eq!(file_spec.host_file_path, "/run/secrets/gh.tok");
    assert_eq!(
        file_spec.allowed_hosts,
        vec!["api.github.com", "uploads.github.com"]
    );
    assert!(file_spec.inject_body);
    assert!(!file_spec.inject_query);
    assert_eq!(file_spec.placeholder, "pumice_tok_12345");

    let _ = parse_secret_placeholder_spec("KEY=sk-live-secret@api.example.com").unwrap_err();
    let _ = parse_secret_placeholder_spec("KEY=env:HOST_KEY").unwrap_err();
    let _ = parse_secret_placeholder_spec("KEY=env:HOST_KEY@").unwrap_err();
}

#[test]
fn disk_spec_parsing() {
    let bare = parse_disk_spec("work-disk").unwrap();
    assert_eq!(bare.disk_id, "work-disk");
    assert!(bare.mount_path.is_empty());
    assert!(!bare.read_only);

    let custom = parse_disk_spec("work-disk:/mnt/work").unwrap();
    assert_eq!(custom.disk_id, "work-disk");
    assert_eq!(custom.mount_path, "/mnt/work");
    assert!(!custom.read_only);

    let custom_ro = parse_disk_spec("work-disk:/mnt/work:ro").unwrap();
    assert_eq!(custom_ro.disk_id, "work-disk");
    assert_eq!(custom_ro.mount_path, "/mnt/work");
    assert!(custom_ro.read_only);

    let default_mount_ro = parse_disk_spec("work-disk::ro").unwrap();
    assert_eq!(default_mount_ro.disk_id, "work-disk");
    assert!(default_mount_ro.mount_path.is_empty());
    assert!(default_mount_ro.read_only);

    let short_ro = parse_disk_spec("work-disk:ro").unwrap();
    assert_eq!(short_ro.disk_id, "work-disk");
    assert!(short_ro.mount_path.is_empty());
    assert!(short_ro.read_only);

    let _ = parse_disk_spec("").unwrap_err();
    let _ = parse_disk_spec(":/mnt/work").unwrap_err();
    let _ = parse_disk_spec("work-disk:").unwrap_err();
    let _ = parse_disk_spec("work-disk:relative").unwrap_err();
    let _ = parse_disk_spec("work-disk:/mnt/work:bad").unwrap_err();
    let _ = parse_disk_spec("work-disk:/mnt/work:ro:extra").unwrap_err();
}

#[test]
fn cache_spec_parsing_and_disk_conflict() {
    use clap::Parser;

    let bare = parse_cache_spec("rust-deps").unwrap();
    assert!(bare.disk_id.is_empty());
    assert_eq!(bare.cache_key, "rust-deps");
    assert!(bare.mount_path.is_empty());
    assert!(!bare.read_only);

    let mounted_ro = parse_cache_spec("node-deps:/deps:ro").unwrap();
    assert!(mounted_ro.disk_id.is_empty());
    assert_eq!(mounted_ro.cache_key, "node-deps");
    assert_eq!(mounted_ro.mount_path, "/deps");
    assert!(mounted_ro.read_only);

    let _ = parse_cache_spec("").unwrap_err();
    let _ = parse_cache_spec("bad/key").unwrap_err();
    let _ = parse_cache_spec("rust-deps:relative").unwrap_err();

    let _ = crate::commands::Cli::try_parse_from([
        "pumice", "sandbox", "create", "--disk", "d1", "--cache", "c1",
    ])
    .unwrap_err();
}

#[test]
fn tls_and_mitm_extension_validation() {
    let matched = SandboxExtensionArgs {
        allow_hosts: vec!["api.openai.com".to_string()],
        upstream_tls_mode: Some(UpstreamTlsModeArg::Matched),
        upstream_tls_hosts: vec!["api.openai.com".to_string()],
        enable_mitm: true,
        mitm_hosts: vec!["api.openai.com:443".to_string()],
        mitm_ca_guest_path: Some("/etc/ssl/pumice-mitm.crt".to_string()),
        ..Default::default()
    };
    let cfg = matched.to_network_config().unwrap().unwrap();
    assert!(cfg.enabled);
    assert_eq!(
        cfg.upstream_tls_mode,
        ProxyUpstreamTlsMode::MatchedHosts as i32
    );
    assert_eq!(cfg.upstream_tls_hosts, vec!["api.openai.com"]);
    assert!(cfg.enable_mitm);
    assert_eq!(cfg.mitm_hosts, vec!["api.openai.com:443"]);
    assert_eq!(cfg.mitm_ca_guest_path, "/etc/ssl/pumice-mitm.crt");

    let bad_tls_host_no_mode = SandboxExtensionArgs {
        network: true,
        upstream_tls_hosts: vec!["api.openai.com".to_string()],
        ..Default::default()
    };
    let _ = bad_tls_host_no_mode.to_network_config().unwrap_err();

    let bad_tls_host_all = SandboxExtensionArgs {
        network: true,
        upstream_tls_mode: Some(UpstreamTlsModeArg::All),
        upstream_tls_hosts: vec!["api.openai.com".to_string()],
        ..Default::default()
    };
    let _ = bad_tls_host_all.to_network_config().unwrap_err();

    let bad_mitm_host = SandboxExtensionArgs {
        network: true,
        mitm_hosts: vec!["api.openai.com:443".to_string()],
        ..Default::default()
    };
    let _ = bad_mitm_host.to_network_config().unwrap_err();

    let bad_mitm_ca = SandboxExtensionArgs {
        network: true,
        mitm_ca_guest_path: Some("/etc/ssl/mitm.pem".to_string()),
        ..Default::default()
    };
    let _ = bad_mitm_ca.to_network_config().unwrap_err();
}

#[test]
fn update_network_args_disable_and_validation() {
    let disabled = UpdateNetworkArgs {
        sandbox_id: "sb-1".to_string(),
        disable: true,
        ..Default::default()
    }
    .to_network_config()
    .unwrap();
    assert!(!disabled.enabled);

    let enabled = UpdateNetworkArgs {
        sandbox_id: "sb-1".to_string(),
        allow_hosts: vec!["api.openai.com:443".to_string()],
        upstream_tls_mode: Some(UpstreamTlsModeArg::Matched),
        upstream_tls_hosts: vec!["api.openai.com".to_string()],
        ..Default::default()
    }
    .to_network_config()
    .unwrap();
    assert!(enabled.enabled);
    assert_eq!(enabled.allowed_hosts, vec!["api.openai.com:443"]);
    assert_eq!(
        enabled.upstream_tls_mode,
        ProxyUpstreamTlsMode::MatchedHosts as i32
    );

    let _ = UpdateNetworkArgs {
        sandbox_id: "sb-1".to_string(),
        ..Default::default()
    }
    .to_network_config()
    .unwrap_err();

    let _ = UpdateNetworkArgs {
        sandbox_id: "   ".to_string(),
        disable: true,
        ..Default::default()
    }
    .to_network_config()
    .unwrap_err();

    let conflict_cases = [
        UpdateNetworkArgs {
            sandbox_id: "sb-1".to_string(),
            disable: true,
            network: true,
            ..Default::default()
        },
        UpdateNetworkArgs {
            sandbox_id: "sb-1".to_string(),
            disable: true,
            allow_hosts: vec!["api.openai.com".to_string()],
            ..Default::default()
        },
        UpdateNetworkArgs {
            sandbox_id: "sb-1".to_string(),
            disable: true,
            deny_connect: true,
            ..Default::default()
        },
        UpdateNetworkArgs {
            sandbox_id: "sb-1".to_string(),
            disable: true,
            secrets: vec![parse_secret_placeholder_spec("K=env:HOST_K@api.openai.com").unwrap()],
            ..Default::default()
        },
        UpdateNetworkArgs {
            sandbox_id: "sb-1".to_string(),
            disable: true,
            upstream_tls_mode: Some(UpstreamTlsModeArg::All),
            ..Default::default()
        },
        UpdateNetworkArgs {
            sandbox_id: "sb-1".to_string(),
            disable: true,
            upstream_tls_hosts: vec!["api.openai.com".to_string()],
            ..Default::default()
        },
        UpdateNetworkArgs {
            sandbox_id: "sb-1".to_string(),
            disable: true,
            enable_mitm: true,
            ..Default::default()
        },
        UpdateNetworkArgs {
            sandbox_id: "sb-1".to_string(),
            disable: true,
            mitm_hosts: vec!["api.openai.com:443".to_string()],
            ..Default::default()
        },
        UpdateNetworkArgs {
            sandbox_id: "sb-1".to_string(),
            disable: true,
            mitm_ca_guest_path: Some("/etc/ssl/mitm.pem".to_string()),
            ..Default::default()
        },
    ];
    for case in conflict_cases {
        let _ = case.to_network_config().unwrap_err();
    }

    let missing_matched_hosts = UpdateNetworkArgs {
        sandbox_id: "sb-1".to_string(),
        upstream_tls_mode: Some(UpstreamTlsModeArg::Matched),
        ..Default::default()
    }
    .to_network_config()
    .unwrap_err();
    assert!(
        missing_matched_hosts
            .to_string()
            .contains("--upstream-tls-host")
    );

    let dup_err = resolve_and_validate_secrets(&[
        parse_secret_placeholder_spec("K=env:A@api.openai.com").unwrap(),
        parse_secret_placeholder_spec("K=env:B@api.openai.com").unwrap(),
    ])
    .unwrap_err();
    assert!(dup_err.to_string().contains("duplicate"));

    for reserved in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "NO_PROXY"] {
        let spec =
            parse_secret_placeholder_spec(&format!("{reserved}=env:V@api.openai.com")).unwrap();
        let err = resolve_and_validate_secrets(&[spec]).unwrap_err();
        assert!(err.to_string().contains("reserved proxy env var"));
    }

    let resolved = resolve_and_validate_secrets(&[parse_secret_placeholder_spec(
        "F=file:relative/secret.txt@api.openai.com",
    )
    .unwrap()])
    .unwrap();
    assert!(Path::new(&resolved[0].host_file_path).is_absolute());
}

#[test]
fn mount_shorthand_parsing_and_workspace_mapping() {
    assert_eq!(
        parse_mount_spec("./repo").unwrap(),
        (PathBuf::from("./repo"), None)
    );
    assert_eq!(
        parse_mount_spec("./repo:/src").unwrap(),
        (PathBuf::from("./repo"), Some("/src".to_string()))
    );
    assert_eq!(
        parse_mount_spec("/abs/repo:/src:rw").unwrap(),
        (PathBuf::from("/abs/repo"), Some("/src".to_string()))
    );

    let ro_err = parse_mount_spec("./repo:/src:ro").unwrap_err().to_string();
    assert!(ro_err.contains("--disk <ID>:<PATH>:ro"), "err={ro_err}");
    let ro_short_err = parse_mount_spec("./repo:ro").unwrap_err().to_string();
    assert!(ro_short_err.contains("--disk <ID>:<PATH>:ro"));
    let _ = parse_mount_spec(":/src").unwrap_err();
    let _ = parse_mount_spec("./repo:relative").unwrap_err();
    let _ = parse_mount_spec("./repo:/src/../host").unwrap_err();
    let _ = parse_mount_spec("./repo:/src:rw:extra").unwrap_err();

    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join(".git")).unwrap();
    let ext = SandboxExtensionArgs {
        mount: Some(format!("{}:/src:rw", tmp.path().display())),
        ..Default::default()
    };
    let ws = ext.to_workspace_config().unwrap().unwrap();
    assert_eq!(ws.host_repo_path, tmp.path().display().to_string());
    assert_eq!(ws.mount_path, "/src");
    assert!(ws.git_repo);

    let tmp_nogit = tempfile::tempdir().unwrap();
    let ext_nogit = SandboxExtensionArgs {
        mount: Some(tmp_nogit.path().display().to_string()),
        ..Default::default()
    };
    let ws_nogit = ext_nogit.to_workspace_config().unwrap().unwrap();
    assert_eq!(ws_nogit.mount_path, "");
    assert!(!ws_nogit.git_repo);

    let conflict = SandboxExtensionArgs {
        mount: Some("./repo:/src".to_string()),
        workspace_dir: Some(PathBuf::from("./other")),
        ..Default::default()
    };
    let _ = conflict.to_workspace_config().unwrap_err();
}

#[test]
fn prop_mount_spec_soundness_and_traversal_rejection() {
    const HOSTS: &[&str] = &["", ".", "./repo", "/tmp/work", "/abs/nested/dir", "rel/dir"];
    const GUESTS: &[&str] = &[
        "",
        "/",
        "/workspace",
        "/workspace/sub",
        "relative/path",
        "/workspace/../etc",
        "../escape",
        "/a/b/./c",
        "/bad\0path",
    ];
    const MODES: &[&str] = &["", ":rw", ":ro", ":RW", ":extra", ":rw:extra"];

    let mut seed: u64 = 0x7F4A_7C15_9E37_79B9;
    let mut next_u64 = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for _ in 0..300 {
        let host = HOSTS[usize::try_from(next_u64() % (HOSTS.len() as u64)).unwrap_or(0)];
        let guest = GUESTS[usize::try_from(next_u64() % (GUESTS.len() as u64)).unwrap_or(0)];
        let mode = MODES[usize::try_from(next_u64() % (MODES.len() as u64)).unwrap_or(0)];
        let spec = if guest.is_empty() {
            format!("{host}{mode}")
        } else {
            format!("{host}:{guest}{mode}")
        };

        let res = parse_mount_spec(&spec);
        if mode.eq_ignore_ascii_case(":ro") {
            let err = res
                .expect_err(&format!("spec {spec:?} with :ro must fail"))
                .to_string();
            if !host.is_empty()
                && (guest.is_empty()
                    || (guest.starts_with('/')
                        && !guest.split('/').any(|s| s == "..")
                        && !guest.contains('\0')))
            {
                assert!(
                    err.contains("--disk <ID>:<PATH>:ro"),
                    "spec={spec:?} err={err}"
                );
            }
            continue;
        }
        if let Ok((parsed_host, parsed_guest)) = res {
            assert!(
                !parsed_host.as_os_str().is_empty(),
                "empty host parsed from {spec:?}"
            );
            if let Some(gp) = parsed_guest {
                assert!(gp.starts_with('/'), "non-absolute guest path {gp:?}");
                assert!(
                    !gp.split('/').any(|seg| seg == ".."),
                    "traversal segment in normalized guest path {gp:?}"
                );
                assert!(!gp.contains('\0'), "NUL byte in guest path {gp:?}");
            }
        }
    }
}

#[test]
fn merges_project_config_with_cli_precedence_for_create_and_fork() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("pumice.toml");
    std::fs::write(
        &cfg_path,
        r#"
version = 1

[runtime]
image = "rust:1.85"
checkpoint = "cp-from-toml"
vcpus = 4
mem_mib = 4096
env = { A = "from-toml", B = "from-toml" }
labels = { team = "platform", mode = "default" }

[workspace]
dir = "."
mount_path = "/workspace"
git = true

[disk]
id = "toml-disk"
mount_path = "/cache"
read_only = true

[network]
enabled = true
allow_hosts = ["crates.io:443", "api.openai.com:443"]

[[secrets]]
name = "OPENAI_API_KEY"
host_env_var = "HOST_OPENAI_KEY"
allowed_hosts = ["api.openai.com"]
"#,
    )
    .unwrap();
    let loaded = crate::project_config::load_project_config_from_path(&cfg_path).unwrap();

    let mut create = CreateArgs {
        name: None,
        vcpus: Some(8),
        mem_mib: None,
        cold: false,
        image: None,
        images_dir: None,
        assets_dir: None,
        env: vec![("B".to_string(), "from-cli".to_string())],
        labels: vec![("mode".to_string(), "cli".to_string())],
        boot_timeout_ms: None,
        extensions: SandboxExtensionArgs {
            allow_hosts: vec!["api.openai.com:443".to_string(), "docs.rs:443".to_string()],
            ..Default::default()
        },
        project_config: ProjectConfigFlagArgs::default(),
    };
    merge_create_args_with_project(&mut create, &loaded);
    assert_eq!(create.vcpus, Some(8));
    assert_eq!(create.mem_mib, Some(4096));
    assert_eq!(create.image.as_deref(), Some("rust:1.85"));
    let env_map: HashMap<_, _> = create.env.into_iter().collect();
    assert_eq!(env_map.get("A").map(String::as_str), Some("from-toml"));
    assert_eq!(env_map.get("B").map(String::as_str), Some("from-cli"));
    assert_eq!(
        create.extensions.allow_hosts,
        vec!["api.openai.com:443", "docs.rs:443", "crates.io:443"]
    );
    assert_eq!(create.extensions.workspace_dir, Some(tmp.path().join(".")));
    assert_eq!(
        create.extensions.workspace_mount.as_deref(),
        Some("/workspace")
    );
    assert!(create.extensions.workspace_git);
    assert_eq!(
        create.extensions.disk.as_ref().map(|d| d.disk_id.as_str()),
        Some("toml-disk")
    );
    assert_eq!(create.extensions.secrets.len(), 1);

    let mut fork_default = ForkArgs {
        checkpoint_id: None,
        name: None,
        labels: vec![],
        prewarm_hot_pages: false,
        extensions: SandboxExtensionArgs::default(),
        project_config: ProjectConfigFlagArgs::default(),
    };
    let cp = merge_fork_args_with_project(&mut fork_default, Some(&loaded)).unwrap();
    assert_eq!(cp, "cp-from-toml");

    let mut fork_override = ForkArgs {
        checkpoint_id: Some("cp-cli".to_string()),
        name: None,
        labels: vec![],
        prewarm_hot_pages: false,
        extensions: SandboxExtensionArgs::default(),
        project_config: ProjectConfigFlagArgs {
            config: None,
            no_project_config: true,
        },
    };
    assert_eq!(
        merge_fork_args_with_project(&mut fork_override, None).unwrap(),
        "cp-cli"
    );
    assert!(
        load_project_config(
            fork_override.project_config.config.as_deref(),
            fork_override.project_config.no_project_config,
        )
        .unwrap()
        .is_none()
    );
}
