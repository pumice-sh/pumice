//! Guest runtime injection (`pumice-agent`, `/etc/pumice/*`), kernel and host-tool resolution.

use std::env;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

use super::ImageConfigManifest;
use crate::oci::{OciImageConfig, remove_path_if_exists, resolve_in_rootfs};

pub(super) fn inject_pumice_runtime(
    rootfs: &Path,
    agent_bin: &Path,
    config: &OciImageConfig,
    image_name: &str,
) -> Result<()> {
    for rel in [
        "dev",
        "dev/pts",
        "proc",
        "sys",
        "tmp",
        "run",
        "mnt/rw",
        "mnt/merged",
        "workspace",
        "root",
        "etc",
        "etc/pumice",
        "sbin",
    ] {
        let dir = resolve_in_rootfs(rootfs, Path::new(rel), true)?;
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
        }
    }

    let tmp_dir = resolve_in_rootfs(rootfs, Path::new("tmp"), true)?;
    let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o1777));

    if let Some(ref wd) = config.working_dir {
        let wd_rel = wd.trim_start_matches('/');
        if !wd_rel.is_empty() {
            let wd_path = resolve_in_rootfs(rootfs, Path::new(wd_rel), true)?;
            if !wd_path.is_dir() {
                fs::create_dir_all(&wd_path)?;
            }
        }
    }

    let etc_dir = resolve_in_rootfs(rootfs, Path::new("etc"), true)?;
    let hostname_path = etc_dir.join("hostname");
    if fs::symlink_metadata(&hostname_path).is_err() {
        fs::write(&hostname_path, b"pumice\n")?;
    }
    let hosts_path = etc_dir.join("hosts");
    if fs::symlink_metadata(&hosts_path).is_err() {
        fs::write(
            &hosts_path,
            b"127.0.0.1 localhost pumice\n::1 localhost pumice\n",
        )?;
    }

    let sbin_dir = resolve_in_rootfs(rootfs, Path::new("sbin"), true)?;
    let agent_dst = sbin_dir.join("pumice-agent");
    remove_path_if_exists(&agent_dst)?;
    fs::copy(agent_bin, &agent_dst).with_context(|| {
        format!(
            "failed to install pumice-agent from {} to {}",
            agent_bin.display(),
            agent_dst.display()
        )
    })?;
    fs::set_permissions(&agent_dst, fs::Permissions::from_mode(0o755))?;

    let init_link = sbin_dir.join("init");
    if fs::symlink_metadata(&init_link).is_err() {
        symlink("/sbin/pumice-agent", &init_link)?;
    }

    let pumice_etc = resolve_in_rootfs(rootfs, Path::new("etc/pumice"), true)?;
    let mut env_bytes = Vec::new();
    for (k, v) in &config.env {
        env_bytes.extend_from_slice(k.as_bytes());
        env_bytes.push(b'=');
        env_bytes.extend_from_slice(v.as_bytes());
        env_bytes.push(0);
    }
    let env_path = pumice_etc.join("env");
    remove_path_if_exists(&env_path)?;
    fs::write(&env_path, &env_bytes)?;

    if let Some(ref wd) = config.working_dir {
        let wd_file = pumice_etc.join("workdir");
        remove_path_if_exists(&wd_file)?;
        fs::write(&wd_file, format!("{wd}\n"))?;
    }

    let cfg_manifest = ImageConfigManifest {
        name: Some(image_name.to_string()),
        source_ref: Some(config.source_ref.clone()),
        oci_digest: Some(config.oci_digest.clone()),
        env: config.env.clone(),
        working_dir: config.working_dir.clone(),
        entrypoint: config.entrypoint.clone(),
        cmd: config.cmd.clone(),
    };
    let cfg_path = pumice_etc.join("image-config.json");
    remove_path_if_exists(&cfg_path)?;
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_manifest)?)?;

    Ok(())
}

/// Resolve the static `pumice-agent` binary path.
pub fn resolve_agent_bin(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if is_executable_file(p) {
            return Ok(p.to_path_buf());
        }
        bail!("--agent-bin {} is not an executable file", p.display());
    }
    if let Ok(from_env) = env::var("PUMICE_AGENT_BIN")
        && !from_env.is_empty()
    {
        let p = PathBuf::from(from_env);
        if is_executable_file(&p) {
            return Ok(p);
        }
    }

    let musl_triple = format!("{}-unknown-linux-musl", env::consts::ARCH);
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        if let Some(target_root) = exe_dir.parent() {
            candidates.push(
                target_root
                    .join(&musl_triple)
                    .join("release")
                    .join("pumice-agent"),
            );
            candidates.push(
                target_root
                    .join(&musl_triple)
                    .join("debug")
                    .join("pumice-agent"),
            );
        }
        candidates.push(exe_dir.join("pumice-agent"));
    }
    candidates.push(
        PathBuf::from("build/cargo_target")
            .join(&musl_triple)
            .join("release/pumice-agent"),
    );
    candidates.push(
        PathBuf::from("target")
            .join(&musl_triple)
            .join("release/pumice-agent"),
    );

    for cand in candidates {
        if is_executable_file(&cand) && is_static_elf(&cand) {
            return Ok(cand);
        }
    }
    bail!(
        "could not locate static musl `pumice-agent` binary (dynamically linked host binaries are \
         rejected); pass --agent-bin or build it via `cargo build -p pumice-agent --release \
         --target {musl_triple}`"
    );
}

pub(super) fn is_static_elf(path: &Path) -> bool {
    const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const PT_INTERP: u32 = 3;

    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 64];
    if file.read_exact(&mut hdr).is_err() {
        return false;
    }
    if hdr[0..4] != ELF_MAGIC || hdr[4] != ELFCLASS64 || hdr[5] != ELFDATA2LSB {
        return false;
    }
    let e_phoff = u64::from_le_bytes(hdr[32..40].try_into().unwrap_or([0; 8]));
    let e_phentsize = u16::from_le_bytes(hdr[54..56].try_into().unwrap_or([0; 2]));
    let e_phnum = u16::from_le_bytes(hdr[56..58].try_into().unwrap_or([0; 2]));
    if e_phoff == 0 || e_phentsize < 4 || e_phnum == 0 || e_phnum > 1024 {
        return false;
    }
    for i in 0..u64::from(e_phnum) {
        let off = e_phoff.saturating_add(i.saturating_mul(u64::from(e_phentsize)));
        if file.seek(SeekFrom::Start(off)).is_err() {
            return false;
        }
        let mut p_type_bytes = [0u8; 4];
        if file.read_exact(&mut p_type_bytes).is_err() {
            return false;
        }
        if u32::from_le_bytes(p_type_bytes) == PT_INTERP {
            return false;
        }
    }
    true
}

pub(super) fn resolve_kernel_path(
    explicit: Option<&Path>,
    default_assets_dir: &Path,
) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        bail!("--kernel {} does not exist or is not a file", p.display());
    }
    let from_default = default_assets_dir.join("vmlinux");
    if from_default.is_file() {
        return Ok(from_default);
    }
    bail!(
        "could not locate `vmlinux` kernel in default assets dir {}; pass --kernel <path>",
        default_assets_dir.display()
    );
}

pub(super) fn find_host_tool(name: &str) -> Option<PathBuf> {
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    for fallback in ["/usr/sbin", "/sbin", "/usr/bin", "/usr/local/bin"] {
        let cand = Path::new(fallback).join(name);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

pub(super) fn now_unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
