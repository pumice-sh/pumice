//! Unit tests for `pumice daemon` systemd rendering, escaping, and validation.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use tempfile::TempDir;

use super::RootfsFsMode;
use super::systemd::{
    ENV_STRICT_DISK_CHECKPOINT, SystemdUnitConfig, escape_systemd_env_assignment,
    escape_systemd_env_file_path, escape_systemd_exec_arg, escape_systemd_exec_path,
    render_systemd_unit, validate_http_auth_token_file,
};

fn base_config() -> SystemdUnitConfig {
    SystemdUnitConfig {
        pumiced_bin: PathBuf::from("/usr/local/bin/pumiced"),
        socket_path: PathBuf::from("/run/user/1000/pumice/pumiced.sock"),
        assets_dir: None,
        state_dir: None,
        vmm_bin: None,
        metrics_addr: None,
        http_addr: None,
        http_auth_token_file: None,
        rootfs_fs: None,
        warm_create: false,
        strict_disk_checkpoint: false,
        hub_tunnel_url: None,
        hub_host_id: None,
        hub_ca_cert: None,
        hub_env_file: None,
    }
}

#[test]
fn render_systemd_unit_defaults_and_hardening() {
    let unit = render_systemd_unit(&base_config()).expect("render default unit");
    assert!(unit.contains("[Unit]\n"));
    assert!(unit.contains("[Service]\n"));
    assert!(unit.contains("[Install]\nWantedBy=default.target\n"));
    assert!(unit.contains(
        "ExecStart=/usr/local/bin/pumiced --socket /run/user/1000/pumice/pumiced.sock\n"
    ));
    assert!(unit.contains("Delegate=yes\n"));
    assert!(unit.contains("Restart=on-failure\n"));
    assert!(unit.contains("RestartSec=2\n"));
    assert!(unit.contains("NoNewPrivileges=yes\n"));
    assert!(!unit.contains(ENV_STRICT_DISK_CHECKPOINT));
    assert!(!unit.contains("--strict-disk-checkpoint"));
    assert!(!unit.contains("--http-addr"));
    assert!(!unit.contains("EnvironmentFile="));
}

#[test]
fn render_systemd_unit_all_options_http_and_strict_disk_checkpoint_env() {
    let cfg = SystemdUnitConfig {
        pumiced_bin: PathBuf::from("/opt/pumice/bin/pumiced"),
        socket_path: PathBuf::from("/run/user/1000/pumice/pumiced.sock"),
        assets_dir: Some(PathBuf::from("/var/lib/pumice/assets")),
        state_dir: Some(PathBuf::from("/var/lib/pumice/state")),
        vmm_bin: Some(PathBuf::from("/usr/bin/pumice-vmm")),
        metrics_addr: Some("127.0.0.1:9090".parse().expect("valid SocketAddr")),
        http_addr: Some("127.0.0.1:8080".parse().expect("valid SocketAddr")),
        http_auth_token_file: Some(PathBuf::from("/etc/pumice/http-token.env")),
        rootfs_fs: Some(RootfsFsMode::Erofs),
        warm_create: true,
        strict_disk_checkpoint: true,
        hub_tunnel_url: None,
        hub_host_id: None,
        hub_ca_cert: None,
        hub_env_file: None,
    };
    let unit = render_systemd_unit(&cfg).expect("render full unit");
    let exec_line = unit
        .lines()
        .find(|line| line.starts_with("ExecStart="))
        .expect("ExecStart line present");
    assert_eq!(
        exec_line,
        "ExecStart=/opt/pumice/bin/pumiced --socket /run/user/1000/pumice/pumiced.sock \
         --assets-dir /var/lib/pumice/assets --state-dir /var/lib/pumice/state \
         --vmm-bin /usr/bin/pumice-vmm --metrics-addr 127.0.0.1:9090 \
         --http-addr 127.0.0.1:8080 --rootfs-fs erofs --warm-create"
    );
    assert!(!exec_line.contains("--http-auth-token"));
    assert!(!exec_line.contains("http-token.env"));
    assert!(unit.contains("EnvironmentFile=/etc/pumice/http-token.env\n"));
    assert!(unit.contains("Environment=PUMICE_STRICT_DISK_CHECKPOINT=1\n"));
    assert!(!unit.contains("--strict-disk-checkpoint"));
}

#[test]
fn render_systemd_unit_rejects_non_loopback_metrics_and_http_addr() {
    for raw in ["0.0.0.0:9090", "192.168.1.10:9090", "[::]:9090"] {
        let mut metrics_cfg = base_config();
        metrics_cfg.metrics_addr = Some(raw.parse().expect("valid SocketAddr"));
        let err =
            render_systemd_unit(&metrics_cfg).expect_err("non-loopback metrics_addr must fail");
        assert!(
            err.to_string().contains("loopback"),
            "unexpected error for metrics {raw}: {err}"
        );

        let mut http_cfg = base_config();
        http_cfg.http_addr = Some(raw.parse().expect("valid SocketAddr"));
        let err = render_systemd_unit(&http_cfg).expect_err("non-loopback http_addr must fail");
        assert!(
            err.to_string().contains("loopback"),
            "unexpected error for http {raw}: {err}"
        );
    }

    for raw in ["127.0.0.1:9090", "[::1]:9090"] {
        let mut metrics_cfg = base_config();
        metrics_cfg.metrics_addr = Some(raw.parse().expect("valid SocketAddr"));
        let unit = render_systemd_unit(&metrics_cfg).expect("loopback metrics_addr must succeed");
        assert!(unit.contains("--metrics-addr"));

        let mut http_cfg = base_config();
        http_cfg.http_addr = Some(raw.parse().expect("valid SocketAddr"));
        let unit = render_systemd_unit(&http_cfg).expect("loopback http_addr must succeed");
        assert!(unit.contains("--http-addr"));
    }
}

#[test]
fn escape_systemd_exec_path_keeps_literal_dollar_and_rejects_bad_chars() {
    assert_eq!(
        escape_systemd_exec_path("/usr/bin/pumiced", "--pumiced-bin").expect("bare path"),
        "/usr/bin/pumiced"
    );
    assert_eq!(
        escape_systemd_exec_path("/opt/my dir 100%/$VAR/pumiced", "--pumiced-bin")
            .expect("space/percent/dollar path"),
        "\"/opt/my dir 100%%/$VAR/pumiced\""
    );
    for bad in [
        "relative/pumiced",
        "-/usr/bin/pumiced",
        "/opt/a'b/pumiced",
        "/opt/a\"b/pumiced",
        "/opt/a\\b/pumiced",
    ] {
        escape_systemd_exec_path(bad, "--pumiced-bin")
            .expect_err("invalid ExecStart executable path must fail");
    }
}

#[test]
fn escape_systemd_exec_arg_quotes_spaces_and_special_chars() {
    assert_eq!(
        escape_systemd_exec_arg("/usr/bin/pumiced", "bin").expect("bare arg"),
        "/usr/bin/pumiced"
    );
    assert_eq!(
        escape_systemd_exec_arg("/opt/my dir/pumiced", "bin").expect("space arg"),
        "\"/opt/my dir/pumiced\""
    );
    assert_eq!(
        escape_systemd_exec_arg("/opt/100%dir/$VAR/a\"b\\c", "bin").expect("special arg"),
        "\"/opt/100%%dir/$$VAR/a\\\"b\\\\c\""
    );
    assert_eq!(
        escape_systemd_exec_arg("[::1]:9090", "metrics").expect("ipv6 arg"),
        "\"[::1]:9090\""
    );
}

#[test]
fn escape_systemd_env_assignment_quotes_and_escapes_specifiers() {
    assert_eq!(
        escape_systemd_env_assignment(ENV_STRICT_DISK_CHECKPOINT, "1").expect("simple env"),
        "PUMICE_STRICT_DISK_CHECKPOINT=1"
    );
    assert_eq!(
        escape_systemd_env_assignment("MY_VAR", "val with space \"q\" \\s 50% $ok")
            .expect("quoted env"),
        "\"MY_VAR=val with space \\\"q\\\" \\\\s 50%% $ok\""
    );
    let bad_key =
        escape_systemd_env_assignment("BAD=KEY", "1").expect_err("invalid env key must fail");
    assert!(bad_key.to_string().contains("invalid"));
}

#[test]
fn escape_systemd_env_file_path_escapes_percent_and_rejects_unsafe_paths() {
    assert_eq!(
        escape_systemd_env_file_path("/etc/pumice/my 100% $VAR.env", "--http-auth-token-file")
            .expect("spaces/percent/dollar env file path"),
        "/etc/pumice/my 100%% $VAR.env"
    );
    for bad in [
        "relative/token.env",
        "/tmp/token.env\\",
        "/tmp/token.env ",
        "/tmp/token.env\nExecStart=/bin/sh",
    ] {
        escape_systemd_env_file_path(bad, "--http-auth-token-file")
            .expect_err("invalid EnvironmentFile path must fail");
    }
}

#[test]
fn validate_http_auth_token_file_checks_existence_regular_file_and_unix_mode() {
    let tmp = TempDir::new().expect("create tempdir");
    let missing = tmp.path().join("missing.env");
    let err = validate_http_auth_token_file(&missing).expect_err("missing token file must fail");
    assert!(err.to_string().contains("does not exist"));

    let dir = tmp.path().join("token_dir");
    fs::create_dir(&dir).expect("create dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 700 dir");
    let err = validate_http_auth_token_file(&dir).expect_err("directory token path must fail");
    assert!(err.to_string().contains("regular file"));

    let token_file = tmp.path().join("http-token.env");
    fs::write(&token_file, "PUMICE_HTTP_AUTH_TOKEN=super-secret\n").expect("write token file");

    for bad_mode in [0o644, 0o640, 0o604, 0o601, 0o440] {
        fs::set_permissions(&token_file, fs::Permissions::from_mode(bad_mode))
            .expect("chmod bad mode");
        let err =
            validate_http_auth_token_file(&token_file).expect_err("permissive mode must fail");
        assert!(
            err.to_string().contains("chmod 600"),
            "expected chmod 600 hint for {bad_mode:04o}: {err}"
        );
    }

    for good_mode in [0o600, 0o400] {
        fs::set_permissions(&token_file, fs::Permissions::from_mode(good_mode))
            .expect("chmod good mode");
        validate_http_auth_token_file(&token_file).expect("private mode must succeed");
    }
}

#[test]
fn injection_rejects_control_characters_and_newlines() {
    for bad in [
        "/tmp/pumice\nExecStart=/bin/evil",
        "/tmp/pumice\rExecStart=/bin/evil",
        "/tmp/pumice\0null",
        "/tmp/pumice\ttab",
        "/tmp/pumice\x1besc",
    ] {
        let mut cfg = base_config();
        cfg.state_dir = Some(PathBuf::from(bad));
        let err = render_systemd_unit(&cfg).expect_err("control char in path must fail");
        assert!(
            err.to_string().contains("control character"),
            "unexpected error for {bad:?}: {err}"
        );

        let mut token_cfg = base_config();
        token_cfg.http_auth_token_file = Some(PathBuf::from(bad));
        let token_err =
            render_systemd_unit(&token_cfg).expect_err("control char in token file must fail");
        assert!(token_err.to_string().contains("control character"));

        let env_err =
            escape_systemd_env_assignment("TEST_VAR", bad).expect_err("control char must fail");
        assert!(env_err.to_string().contains("control character"));
    }
}

#[test]
fn render_systemd_unit_with_hub_tunnel_and_env_file() {
    let mut cfg = base_config();
    cfg.hub_tunnel_url = Some("https://hub.example.internal:8444".to_owned());
    cfg.hub_host_id = Some("kvm-node-1".to_owned());
    cfg.hub_ca_cert = Some(PathBuf::from("/etc/pumice/hub-ca.pem"));
    cfg.hub_env_file = Some(PathBuf::from("/etc/pumice/hub-tunnel.env"));

    let unit = render_systemd_unit(&cfg).expect("render unit with hub tunnel flags");
    assert!(unit.contains("--hub-tunnel-url https://hub.example.internal:8444"));
    assert!(unit.contains("--hub-host-id kvm-node-1"));
    assert!(unit.contains("--hub-ca-cert /etc/pumice/hub-ca.pem"));
    assert!(unit.contains("EnvironmentFile=/etc/pumice/hub-tunnel.env\n"));
}

#[test]
fn hub_tunnel_flag_validation_and_private_env_file_checks() {
    let mut missing_url = base_config();
    missing_url.hub_host_id = Some("kvm-node-1".to_owned());
    let err = render_systemd_unit(&missing_url).expect_err("--hub-host-id without URL must fail");
    assert!(err.to_string().contains("--hub-tunnel-url"));

    let mut bad_scheme = base_config();
    bad_scheme.hub_tunnel_url = Some("ftp://hub.example.internal".to_owned());
    let err = render_systemd_unit(&bad_scheme).expect_err("non-http/ws URL must fail");
    assert!(err.to_string().contains("http(s):// or ws(s)://"));

    let tmp = TempDir::new().expect("create tempdir");
    let env_file = tmp.path().join("hub-tunnel.env");
    fs::write(&env_file, "PUMICE_HUB_TUNNEL_TOKEN=secret-token\n").expect("write env file");
    fs::set_permissions(&env_file, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    let err = validate_http_auth_token_file(&env_file).expect_err("0644 --hub-env-file must fail");
    assert!(err.to_string().contains("chmod 600"));
}
