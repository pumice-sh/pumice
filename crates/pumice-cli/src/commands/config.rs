//! Project configuration scaffolding (`pumice init`) and inspection (`pumice config ...`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::json;

use crate::commands::CommandContext;
use crate::output::print_json;
use crate::project_config::{
    LoadedProjectConfig, PROJECT_CONFIG_FILENAME, ProjectConfig, load_project_config,
};

/// Preset template for `pumice init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProjectTemplate {
    Minimal,
    Rust,
    Python,
    Node,
}

impl ProjectTemplate {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Node => "node",
        }
    }
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Preset template (`minimal`, `rust`, `python`, `node`; auto-detected when omitted).
    #[arg(long, value_enum)]
    pub template: Option<ProjectTemplate>,

    /// Target output path (defaults to `./pumice.toml`).
    #[arg(long, short = 'o')]
    pub output: Option<PathBuf>,

    /// Overwrite an existing `pumice.toml`.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub action: ConfigAction,
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Display the resolved `pumice.toml` configuration.
    Show {
        /// Explicit path to `pumice.toml` (defaults to upward discovery from CWD).
        #[arg(long, short = 'f')]
        file: Option<PathBuf>,
    },
    /// Validate `pumice.toml` syntax, paths, and zero-trust constraints.
    Validate {
        /// Explicit path to `pumice.toml` (defaults to upward discovery from CWD).
        #[arg(long, short = 'f')]
        file: Option<PathBuf>,
    },
}

/// Infer the best preset template from common project manifest files in `dir`.
#[must_use]
pub fn detect_template(dir: &Path) -> ProjectTemplate {
    if dir.join("Cargo.toml").is_file() {
        return ProjectTemplate::Rust;
    }
    if dir.join("pyproject.toml").is_file() || dir.join("requirements.txt").is_file() {
        return ProjectTemplate::Python;
    }
    if dir.join("package.json").is_file() {
        return ProjectTemplate::Node;
    }
    ProjectTemplate::Minimal
}

/// Render a valid `pumice.toml` v1 starter template.
#[must_use]
pub const fn render_template(template: ProjectTemplate) -> &'static str {
    match template {
        ProjectTemplate::Minimal => {
            r#"# Project-level Pumice sandbox defaults (`CLI flags > env > pumice.toml > daemon`).
version = 1

# [runtime]
# checkpoint = "cp-default"
# vcpus = 2
# mem_mib = 2048
#
# [remote]
# profile = "prod"
#
# [workspace]
# dir = "."
# mount_path = "/workspace"
# git = true
#
# [network]
# enabled = true
# allow_hosts = ["api.openai.com:443"]
#
# [[secrets]]
# name = "OPENAI_API_KEY"
# host_env_var = "HOST_OPENAI_KEY"
# allowed_hosts = ["api.openai.com"]
"#
        }
        ProjectTemplate::Rust => {
            r#"# Rust project defaults (`pumice sandbox create` / `pumice sandbox fork`).
version = 1

[runtime]
vcpus = 4
mem_mib = 4096

[workspace]
dir = "."
mount_path = "/workspace"
git = true

[network]
enabled = true
allow_hosts = [
  "crates.io:443",
  "static.crates.io:443",
  "index.crates.io:443",
]
"#
        }
        ProjectTemplate::Python => {
            r#"# Python project defaults (`pumice sandbox create` / `pumice sandbox fork`).
version = 1

[runtime]
vcpus = 2
mem_mib = 2048

[workspace]
dir = "."
mount_path = "/workspace"
git = true

[network]
enabled = true
allow_hosts = [
  "pypi.org:443",
  "files.pythonhosted.org:443",
]
"#
        }
        ProjectTemplate::Node => {
            r#"# Node.js / TypeScript project defaults (`pumice sandbox create` / `pumice sandbox fork`).
version = 1

[runtime]
vcpus = 2
mem_mib = 2048

[workspace]
dir = "."
mount_path = "/workspace"
git = true

[network]
enabled = true
allow_hosts = ["registry.npmjs.org:443"]
"#
        }
    }
}

pub fn execute_init(ctx: &CommandContext, args: InitArgs) -> Result<ExitCode> {
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    let output_path = match args.output {
        Some(path) if path.is_absolute() => path,
        Some(path) => cwd.join(path),
        None => cwd.join(PROJECT_CONFIG_FILENAME),
    };
    let detect_dir = output_path.parent().unwrap_or(cwd.as_path());
    let template = args.template.unwrap_or_else(|| detect_template(detect_dir));
    let rendered = render_template(template);

    let _ = ProjectConfig::parse_str(rendered)?;

    if fs::symlink_metadata(&output_path).is_ok() && !args.force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            output_path.display()
        );
    }
    if let Some(parent) = output_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory `{}`", parent.display()))?;
    }
    fs::write(&output_path, rendered)
        .with_context(|| format!("failed to write `{}`", output_path.display()))?;

    if ctx.json {
        print_json(&json!({
            "path": output_path,
            "template": template.as_str(),
        }))?;
    } else {
        println!(
            "Created {} (template: {})",
            output_path.display(),
            template.as_str()
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub fn execute_config(ctx: &CommandContext, args: ConfigArgs) -> Result<ExitCode> {
    match args.action {
        ConfigAction::Show { file } => {
            let loaded = require_project_config(file.as_deref())?;
            if ctx.json {
                print_json(&json!({
                    "path": loaded.path,
                    "root_dir": loaded.root_dir,
                    "config": loaded.config,
                }))?;
            } else {
                print_project_config_summary(&loaded);
            }
            Ok(ExitCode::SUCCESS)
        }
        ConfigAction::Validate { file } => {
            let loaded = require_project_config(file.as_deref())?;
            if ctx.json {
                print_json(&json!({
                    "valid": true,
                    "path": loaded.path,
                    "version": loaded.config.version,
                }))?;
            } else {
                println!(
                    "Valid pumice.toml (v{}): {}",
                    loaded.config.version,
                    loaded.path.display()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn require_project_config(explicit_path: Option<&Path>) -> Result<LoadedProjectConfig> {
    match load_project_config(explicit_path, false)? {
        Some(loaded) => Ok(loaded),
        None => bail!(
            "no {PROJECT_CONFIG_FILENAME} found in current directory or parents; run `pumice init` to create one"
        ),
    }
}

fn print_project_config_summary(loaded: &LoadedProjectConfig) {
    let cfg = &loaded.config;
    println!("Config: {} (v{})", loaded.path.display(), cfg.version);
    if let Some(ref img) = cfg.runtime.image {
        println!("Runtime image: {img}");
    }
    if let Some(ref cp) = cfg.runtime.checkpoint {
        println!("Runtime checkpoint: {cp}");
    }
    if cfg.runtime.vcpus.is_some() || cfg.runtime.mem_mib.is_some() {
        println!(
            "Resources: vcpus={}, mem_mib={}",
            cfg.runtime
                .vcpus
                .map_or_else(|| "-".to_string(), |v| v.to_string()),
            cfg.runtime
                .mem_mib
                .map_or_else(|| "-".to_string(), |m| m.to_string()),
        );
    }
    if let Some(ref profile) = cfg.remote.profile {
        println!("Remote profile: {profile}");
    }
    if let Some(dir) = loaded.resolve_workspace_dir() {
        println!(
            "Workspace dir: {} -> {}",
            dir.display(),
            cfg.workspace.mount_path.as_deref().unwrap_or("/workspace")
        );
    } else if let Some(ref branch) = cfg.workspace.branch {
        println!(
            "Workspace branch: {branch} -> {}",
            cfg.workspace.mount_path.as_deref().unwrap_or("/workspace")
        );
    }
    if let Some(ref disk) = cfg.disk {
        println!(
            "Disk: {} ({}, {})",
            disk.id,
            disk.mount_path.as_deref().unwrap_or("/data"),
            if disk.read_only { "ro" } else { "rw" }
        );
    }
    if let Some(ref cache) = cfg.cache {
        println!(
            "Cache: {} ({}, {})",
            cache.key,
            cache.mount_path.as_deref().unwrap_or("/data"),
            if cache.read_only { "ro" } else { "rw" }
        );
    }
    if cfg.network.enabled || !cfg.network.allow_hosts.is_empty() || !cfg.secrets.is_empty() {
        println!(
            "Network: enabled={}, allow_hosts={:?}, secrets={}",
            cfg.network.enabled || !cfg.network.allow_hosts.is_empty() || !cfg.secrets.is_empty(),
            cfg.network.allow_hosts,
            cfg.secrets
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_templates_parse_and_validate() {
        for template in [
            ProjectTemplate::Minimal,
            ProjectTemplate::Rust,
            ProjectTemplate::Python,
            ProjectTemplate::Node,
        ] {
            let parsed = ProjectConfig::parse_str(render_template(template))
                .unwrap_or_else(|err| panic!("template {} failed: {err:#}", template.as_str()));
            assert_eq!(parsed.version, 1);
        }
    }

    #[test]
    fn detects_project_templates_from_manifests() {
        let rust_dir = tempfile::tempdir().unwrap();
        fs::write(rust_dir.path().join("Cargo.toml"), "[package]\n").unwrap();
        assert_eq!(detect_template(rust_dir.path()), ProjectTemplate::Rust);

        let py_dir = tempfile::tempdir().unwrap();
        fs::write(py_dir.path().join("pyproject.toml"), "[project]\n").unwrap();
        assert_eq!(detect_template(py_dir.path()), ProjectTemplate::Python);

        let node_dir = tempfile::tempdir().unwrap();
        fs::write(node_dir.path().join("package.json"), "{}").unwrap();
        assert_eq!(detect_template(node_dir.path()), ProjectTemplate::Node);

        let empty_dir = tempfile::tempdir().unwrap();
        assert_eq!(detect_template(empty_dir.path()), ProjectTemplate::Minimal);
    }

    #[test]
    fn init_respects_force_and_validates_output() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("Cargo.toml"), "[package]\n").unwrap();
        let output = tmp.path().join("pumice.toml");
        let ctx = CommandContext {
            socket_path: tmp.path().join("unused.sock"),
            json: false,
        };

        let code = execute_init(
            &ctx,
            InitArgs {
                template: None,
                output: Some(output.clone()),
                force: false,
            },
        )
        .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);

        let _ = execute_init(
            &ctx,
            InitArgs {
                template: Some(ProjectTemplate::Minimal),
                output: Some(output.clone()),
                force: false,
            },
        )
        .unwrap_err();

        let overwrite_code = execute_init(
            &ctx,
            InitArgs {
                template: Some(ProjectTemplate::Node),
                output: Some(output.clone()),
                force: true,
            },
        )
        .unwrap();
        assert_eq!(overwrite_code, ExitCode::SUCCESS);

        let validate_code = execute_config(
            &ctx,
            ConfigArgs {
                action: ConfigAction::Validate {
                    file: Some(output.clone()),
                },
            },
        )
        .unwrap();
        assert_eq!(validate_code, ExitCode::SUCCESS);

        let loaded = load_project_config_from_output(&output);
        assert_eq!(
            loaded.config.network.allow_hosts,
            vec!["registry.npmjs.org:443"]
        );
    }

    fn load_project_config_from_output(path: &Path) -> LoadedProjectConfig {
        load_project_config(Some(path), false).unwrap().unwrap()
    }
}
