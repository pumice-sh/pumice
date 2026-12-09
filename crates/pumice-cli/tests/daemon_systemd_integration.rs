#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use serde_json::Value;
    use tempfile::TempDir;
    use tokio::process::Command;

    fn pumice_bin() -> &'static str {
        env!("CARGO_BIN_EXE_pumice")
    }

    fn create_dummy_executable(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir for dummy executable");
        }
        fs::write(path, "#!/bin/sh\nexit 0\n").expect("write dummy executable");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .expect("chmod dummy executable");
    }

    async fn run_pumice_with_env(
        socket: &Path,
        args: &[&str],
        envs: &[(&str, &str)],
    ) -> std::process::Output {
        let mut cmd = Command::new(pumice_bin());
        cmd.arg("--socket").arg(socket).args(args);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.output().await.expect("spawn pumice binary")
    }

    #[tokio::test]
    async fn dry_run_renders_hardened_unit_with_json_and_human_output() {
        let tmp = TempDir::new().expect("create tempdir");
        let unit_dir = tmp.path().join("systemd/user");
        let socket = tmp.path().join("run/pumiced.sock");
        let assets_dir = tmp.path().join("assets");
        let state_dir = tmp.path().join("state");
        let vmm_bin = tmp.path().join("bin/pumice-vmm");
        let pumiced_bin = tmp.path().join("bin/pumiced");

        let socket_s = socket.to_string_lossy().into_owned();
        let unit_dir_s = unit_dir.to_string_lossy().into_owned();
        let assets_s = assets_dir.to_string_lossy().into_owned();
        let state_s = state_dir.to_string_lossy().into_owned();
        let fc_s = vmm_bin.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();

        let json_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--dry-run",
                "--json",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--assets-dir",
                &assets_s,
                "--state-dir",
                &state_s,
                "--vmm-bin",
                &fc_s,
                "--metrics-addr",
                "127.0.0.1:9090",
                "--rootfs-fs",
                "erofs",
                "--warm-create",
                "--strict-disk-checkpoint",
            ],
            &[],
        )
        .await;
        assert!(
            json_out.status.success(),
            "dry-run --json failed: {}",
            String::from_utf8_lossy(&json_out.stderr)
        );

        let parsed: Value =
            serde_json::from_slice(&json_out.stdout).expect("parse dry-run json stdout");
        assert_eq!(parsed["status"], "dry_run");
        assert_eq!(parsed["unit_name"], "pumiced.service");
        assert_eq!(
            parsed["unit_path"],
            unit_dir.join("pumiced.service").to_string_lossy().as_ref()
        );
        assert_eq!(parsed["dry_run"], true);
        assert_eq!(parsed["installed"], false);
        assert_eq!(parsed["enabled"], false);
        assert_eq!(parsed["reloaded"], false);
        assert_eq!(parsed["overwrote"], false);
        assert_eq!(parsed["strict_disk_checkpoint"], true);

        let unit = parsed["unit_content"]
            .as_str()
            .expect("unit_content must be a string");
        assert!(unit.contains("[Unit]\n"));
        assert!(unit.contains("Delegate=yes\n"));
        assert!(unit.contains("Restart=on-failure\n"));
        assert!(unit.contains("RestartSec=2\n"));
        assert!(unit.contains("NoNewPrivileges=yes\n"));
        assert!(unit.contains("Environment=PUMICE_STRICT_DISK_CHECKPOINT=1\n"));
        assert!(unit.contains("--metrics-addr 127.0.0.1:9090"));
        assert!(unit.contains("--rootfs-fs erofs"));
        assert!(unit.contains("--warm-create"));
        assert!(!unit.contains("--strict-disk-checkpoint"));
        assert!(unit.contains("[Install]\nWantedBy=default.target\n"));

        assert!(!unit_dir.join("pumiced.service").exists());

        let human_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--dry-run",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--strict-disk-checkpoint",
            ],
            &[],
        )
        .await;
        assert!(
            human_out.status.success(),
            "dry-run human failed: {}",
            String::from_utf8_lossy(&human_out.stderr)
        );
        let human_stdout = String::from_utf8_lossy(&human_out.stdout);
        assert!(human_stdout.contains("Delegate=yes"));
        assert!(human_stdout.contains("Environment=PUMICE_STRICT_DISK_CHECKPOINT=1"));
        assert!(human_stdout.contains(&socket_s));
    }

    #[tokio::test]
    async fn escaping_spaces_and_special_chars_in_paths() {
        let tmp = TempDir::new().expect("create tempdir");
        let unit_dir = tmp.path().join("unit dir");
        let special_dir = tmp.path().join("my dir 100%$VAR");
        let pumiced_bin = special_dir.join("pumiced");
        let assets_dir = tmp.path().join("assets \"quoted\" \\slash");
        let state_dir = tmp.path().join("state dir");
        let socket = tmp.path().join("sock dir/pumiced.sock");

        create_dummy_executable(&pumiced_bin);

        let unit_dir_s = unit_dir.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();
        let assets_s = assets_dir.to_string_lossy().into_owned();
        let state_s = state_dir.to_string_lossy().into_owned();

        let out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--json",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--assets-dir",
                &assets_s,
                "--state-dir",
                &state_s,
                "--metrics-addr",
                "[::1]:9090",
            ],
            &[],
        )
        .await;
        assert!(
            out.status.success(),
            "install failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let unit_text =
            fs::read_to_string(unit_dir.join("pumiced.service")).expect("read installed unit");
        // Executable path (first token of ExecStart=) must double `%` but NOT `$`
        // (systemd does not expand env vars in the executable path itself).
        let expected_bin = format!("\"{}\"", pumiced_s.replace('%', "%%"));
        assert!(
            unit_text.contains(&format!("ExecStart={expected_bin} ")),
            "expected escaped pumiced path {expected_bin} in:\n{unit_text}"
        );
        assert!(
            unit_text.contains("assets \\\"quoted\\\" \\\\slash\""),
            "expected escaped quotes/backslash in:\n{unit_text}"
        );
        assert!(unit_text.contains("--metrics-addr \"[::1]:9090\""));

        if let Ok(verify) = Command::new("systemd-analyze")
            .args(["--user", "verify"])
            .arg(unit_dir.join("pumiced.service"))
            .output()
            .await
        {
            assert!(
                verify.status.success(),
                "systemd-analyze --user verify failed: stdout={} stderr={}\nunit:\n{}",
                String::from_utf8_lossy(&verify.stdout),
                String::from_utf8_lossy(&verify.stderr),
                unit_text
            );
        }
    }

    #[tokio::test]
    async fn rejects_control_char_injection_and_non_loopback_metrics() {
        let tmp = TempDir::new().expect("create tempdir");
        let unit_dir = tmp.path().join("units");
        let socket = tmp.path().join("pumiced.sock");
        let pumiced_bin = tmp.path().join("pumiced");
        create_dummy_executable(&pumiced_bin);

        let unit_dir_s = unit_dir.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();

        for bad_val in [
            "/tmp/assets\nExecStart=/bin/sh",
            "/tmp/assets\rExecStart=/bin/sh",
            "/tmp/assets\ttab",
        ] {
            let out = run_pumice_with_env(
                &socket,
                &[
                    "daemon",
                    "install",
                    "--dry-run",
                    "--unit-dir",
                    &unit_dir_s,
                    "--pumiced-bin",
                    &pumiced_s,
                    "--assets-dir",
                    bad_val,
                ],
                &[],
            )
            .await;
            assert!(
                !out.status.success(),
                "expected injection rejection for {bad_val:?}"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("control character"),
                "unexpected stderr for {bad_val:?}: {stderr}"
            );
        }

        let bad_bin = "/tmp/pumiced\nEnvironment=LD_PRELOAD=/tmp/evil.so";
        let bin_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--dry-run",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                bad_bin,
            ],
            &[],
        )
        .await;
        assert!(!bin_out.status.success());
        assert!(
            String::from_utf8_lossy(&bin_out.stderr).contains("control character"),
            "stderr: {}",
            String::from_utf8_lossy(&bin_out.stderr)
        );

        let non_exec = tmp.path().join("non_exec_pumiced");
        fs::write(&non_exec, "#!/bin/sh\nexit 0\n").expect("write non-exec file");
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644))
            .expect("chmod 0644 non-exec");
        let non_exec_s = non_exec.to_string_lossy().into_owned();
        let non_exec_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &non_exec_s,
            ],
            &[],
        )
        .await;
        assert!(
            !non_exec_out.status.success(),
            "non-executable --pumiced-bin must fail"
        );
        assert!(
            String::from_utf8_lossy(&non_exec_out.stderr).contains("not executable"),
            "stderr: {}",
            String::from_utf8_lossy(&non_exec_out.stderr)
        );

        for bad_exec_bin in ["/tmp/a'b/pumiced", "/tmp/a\"b/pumiced", "/tmp/a\\b/pumiced"] {
            let out = run_pumice_with_env(
                &socket,
                &[
                    "daemon",
                    "install",
                    "--dry-run",
                    "--unit-dir",
                    &unit_dir_s,
                    "--pumiced-bin",
                    bad_exec_bin,
                ],
                &[],
            )
            .await;
            assert!(
                !out.status.success(),
                "expected rejection for bad exec bin {bad_exec_bin:?}"
            );
        }

        for bad_addr in ["0.0.0.0:9090", "192.168.1.50:9090", "[::]:9090"] {
            let out = run_pumice_with_env(
                &socket,
                &[
                    "daemon",
                    "install",
                    "--dry-run",
                    "--unit-dir",
                    &unit_dir_s,
                    "--pumiced-bin",
                    &pumiced_s,
                    "--metrics-addr",
                    bad_addr,
                ],
                &[],
            )
            .await;
            assert!(
                !out.status.success(),
                "expected non-loopback rejection for {bad_addr}"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("loopback"),
                "unexpected stderr for {bad_addr}: {stderr}"
            );
        }
    }

    #[tokio::test]
    async fn install_no_enable_force_overwrite_and_uninstall_roundtrip() {
        let tmp = TempDir::new().expect("create tempdir");
        let unit_dir = tmp.path().join("systemd-user");
        let unit_file = unit_dir.join("pumiced.service");
        let socket = tmp.path().join("pumiced.sock");
        let pumiced_bin = tmp.path().join("pumiced");
        create_dummy_executable(&pumiced_bin);

        let unit_dir_s = unit_dir.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();

        let first = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--json",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
            ],
            &[],
        )
        .await;
        assert!(
            first.status.success(),
            "first install failed: {}",
            String::from_utf8_lossy(&first.stderr)
        );
        let first_json: Value = serde_json::from_slice(&first.stdout).expect("parse first json");
        assert_eq!(first_json["status"], "installed");
        assert_eq!(first_json["installed"], true);
        assert_eq!(first_json["enabled"], false);
        assert_eq!(first_json["reloaded"], false);
        assert_eq!(first_json["overwrote"], false);
        assert_eq!(first_json["strict_disk_checkpoint"], false);
        assert!(unit_file.is_file());

        let original_content = fs::read_to_string(&unit_file).expect("read original unit");
        assert!(!original_content.contains("PUMICE_STRICT_DISK_CHECKPOINT"));

        let dup = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--strict-disk-checkpoint",
            ],
            &[],
        )
        .await;
        assert!(
            !dup.status.success(),
            "duplicate install without --force must fail"
        );
        let dup_stderr = String::from_utf8_lossy(&dup.stderr);
        assert!(
            dup_stderr.contains("--force"),
            "expected --force hint in stderr: {dup_stderr}"
        );
        assert_eq!(
            fs::read_to_string(&unit_file).expect("re-read unit"),
            original_content
        );

        let forced = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--force",
                "--json",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--strict-disk-checkpoint",
                "--warm-create",
            ],
            &[],
        )
        .await;
        assert!(
            forced.status.success(),
            "forced install failed: {}",
            String::from_utf8_lossy(&forced.stderr)
        );
        let forced_json: Value = serde_json::from_slice(&forced.stdout).expect("parse forced json");
        assert_eq!(forced_json["overwrote"], true);
        assert_eq!(forced_json["strict_disk_checkpoint"], true);
        let updated_content = fs::read_to_string(&unit_file).expect("read updated unit");
        assert!(updated_content.contains("Environment=PUMICE_STRICT_DISK_CHECKPOINT=1"));
        assert!(updated_content.contains("--warm-create"));

        let uninstall = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "uninstall",
                "--no-reload",
                "--json",
                "--unit-dir",
                &unit_dir_s,
            ],
            &[],
        )
        .await;
        assert!(
            uninstall.status.success(),
            "uninstall failed: {}",
            String::from_utf8_lossy(&uninstall.stderr)
        );
        let uninstall_json: Value =
            serde_json::from_slice(&uninstall.stdout).expect("parse uninstall json");
        assert_eq!(uninstall_json["status"], "uninstalled");
        assert_eq!(uninstall_json["unit_name"], "pumiced.service");
        assert_eq!(uninstall_json["removed"], true);
        assert_eq!(uninstall_json["disabled"], false);
        assert_eq!(uninstall_json["reloaded"], false);
        assert!(!unit_file.exists());

        let uninstall_again = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "uninstall",
                "--no-reload",
                "--json",
                "--unit-dir",
                &unit_dir_s,
            ],
            &[],
        )
        .await;
        assert!(uninstall_again.status.success());
        let again_json: Value =
            serde_json::from_slice(&uninstall_again.stdout).expect("parse second uninstall json");
        assert_eq!(again_json["status"], "not_installed");
        assert_eq!(again_json["removed"], false);
    }

    #[tokio::test]
    async fn default_unit_dir_uses_xdg_config_home_and_reports_bus_error_when_unavailable() {
        let tmp = TempDir::new().expect("create tempdir");
        let xdg_config = tmp.path().join("xdg-config");
        let socket = tmp.path().join("pumiced.sock");
        let pumiced_bin = tmp.path().join("pumiced");
        create_dummy_executable(&pumiced_bin);

        let xdg_s = xdg_config.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();

        let no_enable = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--json",
                "--pumiced-bin",
                &pumiced_s,
            ],
            &[("XDG_CONFIG_HOME", &xdg_s)],
        )
        .await;
        assert!(
            no_enable.status.success(),
            "xdg install failed: {}",
            String::from_utf8_lossy(&no_enable.stderr)
        );
        let expected_unit: PathBuf = xdg_config.join("systemd/user/pumiced.service");
        assert!(expected_unit.is_file());

        let home_dir = tmp.path().join("home-dir");
        let home_s = home_dir.to_string_lossy().into_owned();
        let home_install = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--pumiced-bin",
                &pumiced_s,
            ],
            &[("XDG_CONFIG_HOME", ""), ("HOME", &home_s)],
        )
        .await;
        assert!(
            home_install.status.success(),
            "HOME fallback install failed: {}",
            String::from_utf8_lossy(&home_install.stderr)
        );
        assert!(
            home_dir
                .join(".config/systemd/user/pumiced.service")
                .is_file()
        );

        let bus_fail = run_pumice_with_env(
            &socket,
            &["daemon", "install", "--force", "--pumiced-bin", &pumiced_s],
            &[
                ("XDG_CONFIG_HOME", &xdg_s),
                ("XDG_RUNTIME_DIR", "/nonexistent/pumice-test-runtime"),
                (
                    "DBUS_SESSION_BUS_ADDRESS",
                    "unix:path=/nonexistent/pumice-test-dbus",
                ),
            ],
        )
        .await;
        assert!(!bus_fail.status.success());
        let stderr = String::from_utf8_lossy(&bus_fail.stderr);
        assert!(
            stderr.contains("--no-enable") || stderr.contains("systemctl"),
            "expected clear systemctl/user-bus diagnostic, got: {stderr}"
        );

        let uninstall_bus_fail = run_pumice_with_env(
            &socket,
            &["daemon", "uninstall"],
            &[
                ("XDG_CONFIG_HOME", &xdg_s),
                ("XDG_RUNTIME_DIR", "/nonexistent/pumice-test-runtime"),
                (
                    "DBUS_SESSION_BUS_ADDRESS",
                    "unix:path=/nonexistent/pumice-test-dbus",
                ),
            ],
        )
        .await;
        assert!(!uninstall_bus_fail.status.success());
        let uninstall_stderr = String::from_utf8_lossy(&uninstall_bus_fail.stderr);
        assert!(
            uninstall_stderr.contains("--no-reload") || uninstall_stderr.contains("systemctl"),
            "expected clear systemctl/user-bus diagnostic on uninstall, got: {uninstall_stderr}"
        );
    }

    #[tokio::test]
    async fn http_gateway_flags_dry_run_install_and_systemd_analyze_verify() {
        let tmp = TempDir::new().expect("create tempdir");
        let unit_dir = tmp.path().join("systemd/user");
        let socket = tmp.path().join("run/pumiced.sock");
        let pumiced_bin = tmp.path().join("bin/pumiced");
        create_dummy_executable(&pumiced_bin);

        let socket_s = socket.to_string_lossy().into_owned();
        let unit_dir_s = unit_dir.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();

        let future_token = tmp.path().join("future-http-token.env");
        let future_token_s = future_token.to_string_lossy().into_owned();
        let dry_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--dry-run",
                "--json",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--http-addr",
                "127.0.0.1:8080",
                "--http-auth-token-file",
                &future_token_s,
            ],
            &[],
        )
        .await;
        assert!(
            dry_out.status.success(),
            "dry-run with HTTP flags failed: {}",
            String::from_utf8_lossy(&dry_out.stderr)
        );
        let dry_json: Value = serde_json::from_slice(&dry_out.stdout).expect("parse dry-run json");
        assert_eq!(dry_json["http_addr"], "127.0.0.1:8080");
        assert_eq!(dry_json["http_auth_token_file"], future_token_s);
        let dry_unit = dry_json["unit_content"]
            .as_str()
            .expect("unit_content string");
        let dry_exec = dry_unit
            .lines()
            .find(|l| l.starts_with("ExecStart="))
            .expect("ExecStart line");
        assert!(dry_exec.contains("--http-addr 127.0.0.1:8080"));
        assert!(!dry_exec.contains("--http-auth-token"));
        assert!(dry_unit.contains(&format!("EnvironmentFile={future_token_s}\n")));

        let special_token_dir = tmp.path().join("token dir 100%$VAR");
        fs::create_dir_all(&special_token_dir).expect("create special token dir");
        let token_file = special_token_dir.join("http-token.env");
        let secret_value = "pumice-secret-token-should-never-appear-in-unit";
        fs::write(
            &token_file,
            format!("PUMICE_HTTP_AUTH_TOKEN={secret_value}\n"),
        )
        .expect("write token file");
        fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 token file");
        let token_file_s = token_file.to_string_lossy().into_owned();

        let install_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--json",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--http-addr",
                "[::1]:8443",
                "--http-auth-token-file",
                &token_file_s,
            ],
            &[],
        )
        .await;
        assert!(
            install_out.status.success(),
            "install with HTTP flags failed: {}",
            String::from_utf8_lossy(&install_out.stderr)
        );

        let unit_path = unit_dir.join("pumiced.service");
        let unit_text = fs::read_to_string(&unit_path).expect("read installed unit");
        assert!(unit_text.contains("--http-addr \"[::1]:8443\""));
        assert!(!unit_text.contains(secret_value));
        assert!(!unit_text.contains("--http-auth-token"));
        let expected_env_file = format!("EnvironmentFile={}\n", token_file_s.replace('%', "%%"));
        assert!(
            unit_text.contains(&expected_env_file),
            "expected {expected_env_file:?} in:\n{unit_text}"
        );

        if let Ok(verify) = Command::new("systemd-analyze")
            .args(["--user", "verify"])
            .arg(&unit_path)
            .output()
            .await
        {
            let verify_stderr = String::from_utf8_lossy(&verify.stderr);
            assert!(
                verify.status.success(),
                "systemd-analyze --user verify failed: stdout={} stderr={verify_stderr}\nunit:\n{unit_text}",
                String::from_utf8_lossy(&verify.stdout),
            );
            assert!(
                !verify_stderr.contains("ignoring:"),
                "systemd-analyze emitted ignoring warning: {verify_stderr}\nunit:\n{unit_text}"
            );
        }

        let rel_token = tmp.path().join("rel-token.env");
        fs::write(&rel_token, "PUMICE_HTTP_AUTH_TOKEN=rel\n").expect("write rel token");
        fs::set_permissions(&rel_token, fs::Permissions::from_mode(0o400))
            .expect("chmod 0400 rel token");
        let rel_out = Command::new(pumice_bin())
            .current_dir(tmp.path())
            .arg("--socket")
            .arg(&socket_s)
            .args([
                "daemon",
                "install",
                "--no-enable",
                "--force",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--http-addr",
                "127.0.0.1:8081",
                "--http-auth-token-file",
                "rel-token.env",
            ])
            .output()
            .await
            .expect("spawn pumice with relative token path");
        assert!(
            rel_out.status.success(),
            "relative token install failed: {}",
            String::from_utf8_lossy(&rel_out.stderr)
        );
        let rel_unit = fs::read_to_string(&unit_path).expect("read rel unit");
        assert!(rel_unit.contains(&format!("EnvironmentFile={}\n", rel_token.display())));
    }

    #[tokio::test]
    async fn http_gateway_flags_validation_and_token_file_permissions() {
        let tmp = TempDir::new().expect("create tempdir");
        let unit_dir = tmp.path().join("units");
        let unit_file = unit_dir.join("pumiced.service");
        let socket = tmp.path().join("pumiced.sock");
        let pumiced_bin = tmp.path().join("pumiced");
        create_dummy_executable(&pumiced_bin);

        let unit_dir_s = unit_dir.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();

        for bad_addr in ["0.0.0.0:8080", "192.168.1.50:8080", "[::]:8080"] {
            let out = run_pumice_with_env(
                &socket,
                &[
                    "daemon",
                    "install",
                    "--dry-run",
                    "--unit-dir",
                    &unit_dir_s,
                    "--pumiced-bin",
                    &pumiced_s,
                    "--http-addr",
                    bad_addr,
                ],
                &[],
            )
            .await;
            assert!(
                !out.status.success(),
                "expected non-loopback rejection for {bad_addr}"
            );
            assert!(String::from_utf8_lossy(&out.stderr).contains("loopback"));
        }

        for bad_path in [
            "/tmp/token.env\nExecStart=/bin/sh",
            "/tmp/token.env\rExecStart=/bin/sh",
            "/tmp/token.env\ttab",
        ] {
            let out = run_pumice_with_env(
                &socket,
                &[
                    "daemon",
                    "install",
                    "--dry-run",
                    "--unit-dir",
                    &unit_dir_s,
                    "--pumiced-bin",
                    &pumiced_s,
                    "--http-auth-token-file",
                    bad_path,
                ],
                &[],
            )
            .await;
            assert!(
                !out.status.success(),
                "expected control-char rejection for {bad_path:?}"
            );
            assert!(String::from_utf8_lossy(&out.stderr).contains("control character"));
        }

        let missing = tmp.path().join("missing-token.env");
        let missing_s = missing.to_string_lossy().into_owned();
        let missing_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--http-auth-token-file",
                &missing_s,
            ],
            &[],
        )
        .await;
        assert!(!missing_out.status.success());
        assert!(String::from_utf8_lossy(&missing_out.stderr).contains("does not exist"));
        assert!(!unit_file.exists());

        let token_dir = tmp.path().join("token_dir");
        fs::create_dir(&token_dir).expect("create token dir");
        fs::set_permissions(&token_dir, fs::Permissions::from_mode(0o700)).expect("chmod dir");
        let token_dir_s = token_dir.to_string_lossy().into_owned();
        let dir_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--http-auth-token-file",
                &token_dir_s,
            ],
            &[],
        )
        .await;
        assert!(!dir_out.status.success());
        assert!(String::from_utf8_lossy(&dir_out.stderr).contains("regular file"));
        assert!(!unit_file.exists());

        let token_file = tmp.path().join("http-token.env");
        fs::write(&token_file, "PUMICE_HTTP_AUTH_TOKEN=dev\n").expect("write token");
        let token_file_s = token_file.to_string_lossy().into_owned();
        for bad_mode in [0o644, 0o640, 0o604, 0o601] {
            fs::set_permissions(&token_file, fs::Permissions::from_mode(bad_mode))
                .expect("chmod bad mode");
            let perm_out = run_pumice_with_env(
                &socket,
                &[
                    "daemon",
                    "install",
                    "--no-enable",
                    "--unit-dir",
                    &unit_dir_s,
                    "--pumiced-bin",
                    &pumiced_s,
                    "--http-auth-token-file",
                    &token_file_s,
                ],
                &[],
            )
            .await;
            assert!(
                !perm_out.status.success(),
                "expected permission rejection for mode {bad_mode:04o}"
            );
            let stderr = String::from_utf8_lossy(&perm_out.stderr);
            assert!(
                stderr.contains("chmod 600"),
                "expected chmod 600 hint for {bad_mode:04o}: {stderr}"
            );
            assert!(!unit_file.exists());
        }
    }
}
