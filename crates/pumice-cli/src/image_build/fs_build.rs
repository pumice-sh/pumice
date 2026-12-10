//! 2 MiB-aligned DAX `ext4` and `erofs` rootfs image builders and superblock validation.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};

use super::runtime::find_host_tool;
use super::{
    DEFAULT_EROFS_DOCKER_IMAGE, EROFS_BLOCK_SIZE, EROFS_CHUNK_SIZE, EXT4_BLOCK_SIZE,
    MIN_ROOTFS_BYTES, PMEM_ALIGNMENT_BYTES,
};

pub(super) fn build_aligned_ext4(
    rootfs_dir: &Path,
    out_img: &Path,
    explicit_size_mib: Option<u64>,
    mke2fs_bin: &Path,
    e2fsck_bin: &Path,
) -> Result<u64> {
    let (content_bytes, entry_count) = compute_dir_stats(rootfs_dir)?;
    let required_inodes = entry_count
        .saturating_add(entry_count / 4)
        .saturating_add(1024);
    let inode_table_bytes = required_inodes.saturating_mul(512);
    let auto_bytes = content_bytes
        .saturating_add(content_bytes / 3)
        .saturating_add(inode_table_bytes)
        .saturating_add(32 * 1024 * 1024)
        .max(MIN_ROOTFS_BYTES);

    let requested_bytes = if let Some(mib) = explicit_size_mib {
        let bytes = mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow!("--size-mib overflow"))?;
        if bytes < auto_bytes {
            bail!(
                "--size-mib ({mib} MiB) is smaller than estimated ext4 image requirement ({} MiB)",
                auto_bytes.div_ceil(1024 * 1024)
            );
        }
        bytes
    } else {
        auto_bytes
    };

    let aligned_bytes = align_up(requested_bytes, PMEM_ALIGNMENT_BYTES);
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(out_img)
        .with_context(|| format!("failed to create {}", out_img.display()))?;
    file.set_len(aligned_bytes)?;
    drop(file);

    let mut cmd = Command::new(mke2fs_bin);
    if mke2fs_bin
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n == "mke2fs")
    {
        cmd.args(["-t", "ext4"]);
    }
    cmd.args([
        "-q",
        "-F",
        "-b",
        &EXT4_BLOCK_SIZE.to_string(),
        "-L",
        "pumice-rootfs",
        "-O",
        "^has_journal",
    ]);
    // Default `mke2fs` allocates ~1 inode per 16 KiB, which exhausts inodes on small-file-dense
    // Python/Node/SWE-bench images unless `-N` is explicitly raised.
    let default_inodes = aligned_bytes / 16_384;
    if required_inodes > default_inodes {
        cmd.args(["-N", &required_inodes.to_string()]);
    }
    let output = cmd
        .arg("-d")
        .arg(rootfs_dir)
        .arg(out_img)
        .output()
        .with_context(|| format!("failed to execute {}", mke2fs_bin.display()))?;
    if !output.status.success() {
        bail!(
            "`{}` failed ({}): {}",
            mke2fs_bin.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let fsck = Command::new(e2fsck_bin)
        .args(["-fn"])
        .arg(out_img)
        .output()
        .with_context(|| format!("failed to execute {}", e2fsck_bin.display()))?;
    if !fsck.status.success() {
        bail!(
            "`e2fsck -fn` failed on generated rootfs ({}): {}",
            fsck.status,
            String::from_utf8_lossy(&fsck.stderr).trim()
        );
    }

    let actual_len = fs::metadata(out_img)?.len();
    if actual_len == 0 || !actual_len.is_multiple_of(PMEM_ALIGNMENT_BYTES) {
        bail!(
            "generated rootfs.ext4 size ({actual_len} bytes) is not a positive multiple of 2 MiB"
        );
    }
    Ok(actual_len)
}

pub(super) enum ErofsTooling {
    Host {
        mkfs_erofs: PathBuf,
        fsck_erofs: Option<PathBuf>,
    },
    Docker {
        docker_bin: PathBuf,
        image: String,
    },
}

pub(super) fn resolve_erofs_tooling() -> Result<ErofsTooling> {
    if let Some(mkfs_erofs) = find_host_tool("mkfs.erofs") {
        return Ok(ErofsTooling::Host {
            mkfs_erofs,
            fsck_erofs: find_host_tool("fsck.erofs"),
        });
    }
    if let Some(docker_bin) = find_host_tool("docker") {
        let image = env::var("PUMICE_EROFS_DOCKER_IMAGE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_EROFS_DOCKER_IMAGE.to_string());
        return Ok(ErofsTooling::Docker { docker_bin, image });
    }
    bail!(
        "missing `mkfs.erofs` (install erofs-utils) and `docker` fallback is unavailable for \
         `--fs erofs`"
    );
}

pub(super) fn build_aligned_erofs(
    rootfs_dir: &Path,
    out_img: &Path,
    explicit_size_mib: Option<u64>,
    tooling: &ErofsTooling,
) -> Result<u64> {
    match tooling {
        ErofsTooling::Host {
            mkfs_erofs,
            fsck_erofs,
        } => {
            let align_blks = PMEM_ALIGNMENT_BYTES / u64::from(EROFS_BLOCK_SIZE);
            let supports_fsalignblks = Command::new(mkfs_erofs)
                .arg("--help")
                .output()
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout).contains("--fsalignblks")
                        || String::from_utf8_lossy(&o.stderr).contains("--fsalignblks")
                })
                .unwrap_or(false);

            let mut cmd = Command::new(mkfs_erofs);
            cmd.args([
                "-d",
                "1",
                "-b",
                &EROFS_BLOCK_SIZE.to_string(),
                "-L",
                "pumice-rootfs",
                &format!("--chunksize={EROFS_CHUNK_SIZE}"),
                "-E",
                "noinline_data",
            ]);
            if supports_fsalignblks {
                cmd.arg(format!("--fsalignblks={align_blks}"));
            }
            cmd.arg(out_img).arg(rootfs_dir);

            let output = cmd
                .output()
                .with_context(|| format!("failed to execute {}", mkfs_erofs.display()))?;
            if !output.status.success() {
                bail!(
                    "{} failed ({}): {}",
                    mkfs_erofs.display(),
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }

            if let Some(fsck_bin) = fsck_erofs {
                let fsck = Command::new(fsck_bin)
                    .arg(out_img)
                    .output()
                    .with_context(|| format!("failed to execute {}", fsck_bin.display()))?;
                if !fsck.status.success() {
                    bail!(
                        "`fsck.erofs` failed on generated rootfs ({}): {}",
                        fsck.status,
                        String::from_utf8_lossy(&fsck.stderr).trim()
                    );
                }
            }
        }
        ErofsTooling::Docker { docker_bin, image } => {
            let out_dir = out_img
                .parent()
                .ok_or_else(|| anyhow!("invalid EROFS output path {}", out_img.display()))?;
            let abs_rootfs_dir = fs::canonicalize(rootfs_dir).with_context(|| {
                format!(
                    "failed to canonicalize staging rootfs {}",
                    rootfs_dir.display()
                )
            })?;
            let abs_out_dir = fs::canonicalize(out_dir).with_context(|| {
                format!(
                    "failed to canonicalize EROFS output dir {}",
                    out_dir.display()
                )
            })?;
            let out_name = out_img
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| anyhow!("non-UTF8 EROFS filename {}", out_img.display()))?;
            let align_blks = PMEM_ALIGNMENT_BYTES / u64::from(EROFS_BLOCK_SIZE);

            // SAFETY: `getuid`/`getgid` are always-safe POSIX getters returning the caller's IDs.
            let uid = unsafe { libc::getuid() };
            // SAFETY: `getgid` has no preconditions.
            let gid = unsafe { libc::getgid() };

            let script = format!(
                "if ! command -v mkfs.erofs >/dev/null 2>&1; then apk add --no-cache erofs-utils \
                 >/dev/null; fi; EXTRA_OPTS=''; if mkfs.erofs --help 2>&1 | grep -q -- \
                 '--fsalignblks'; then EXTRA_OPTS='--fsalignblks={align_blks}'; fi; mkfs.erofs -d \
                 1 -b {EROFS_BLOCK_SIZE} -L pumice-rootfs --chunksize={EROFS_CHUNK_SIZE} -E \
                 noinline_data $EXTRA_OPTS \"/out/{out_name}\" /in; if command -v fsck.erofs \
                 >/dev/null 2>&1; then fsck.erofs \"/out/{out_name}\" >/dev/null; fi; chown \
                 \"{uid}:{gid}\" \"/out/{out_name}\""
            );

            let mut child = Command::new(docker_bin)
                .args(["run", "--rm", "-i", "-v"])
                .arg(format!("{}:/in:ro", abs_rootfs_dir.display()))
                .arg("-v")
                .arg(format!("{}:/out", abs_out_dir.display()))
                .args([image.as_str(), "/bin/sh", "-eu"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| {
                    format!(
                        "failed to launch Docker fallback ({}) with image {image}",
                        docker_bin.display()
                    )
                })?;

            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(script.as_bytes())
                    .context("failed to write EROFS build script to docker stdin")?;
            }
            let output = child
                .wait_with_output()
                .context("failed waiting for docker EROFS build container")?;
            if !output.status.success() {
                bail!(
                    "docker EROFS fallback failed ({}): {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
        }
    }

    let actual_bytes = fs::metadata(out_img)
        .with_context(|| format!("EROFS image was not created at {}", out_img.display()))?
        .len();
    let target_bytes = if let Some(mib) = explicit_size_mib {
        let req = mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow!("--size-mib overflow"))?;
        if req < actual_bytes {
            bail!(
                "--size-mib ({mib} MiB) is smaller than built EROFS image ({} MiB)",
                actual_bytes.div_ceil(1024 * 1024)
            );
        }
        req
    } else {
        actual_bytes
    };

    let aligned_bytes = align_up(target_bytes, PMEM_ALIGNMENT_BYTES);
    if actual_bytes != aligned_bytes {
        let file = OpenOptions::new().write(true).open(out_img)?;
        file.set_len(aligned_bytes).with_context(|| {
            format!(
                "failed to pad {} to {aligned_bytes} bytes",
                out_img.display()
            )
        })?;
    }

    validate_erofs_dax_superblock(out_img)
}

/// Validate 2 MiB alignment, EROFS superblock magic, 4 KiB DAX block size (`blkszbits == 12`),
/// `EROFS_FEATURE_INCOMPAT_CHUNKED_FILE`, and absence of compression incompat flags.
pub fn validate_erofs_dax_superblock(path: &Path) -> Result<u64> {
    pumice_cas::validate_erofs_dax_superblock(path).map_err(Into::into)
}

fn compute_dir_stats(root: &Path) -> Result<(u64, u64)> {
    let mut total_bytes = 0u64;
    let mut entry_count = 1u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        total_bytes = total_bytes.saturating_add(4096);
        for entry_res in fs::read_dir(&dir)? {
            let entry = entry_res?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            entry_count = entry_count.saturating_add(1);
            if meta.is_dir() {
                stack.push(path);
            } else {
                total_bytes = total_bytes.saturating_add(align_up(meta.len().max(1), 4096) + 512);
            }
        }
    }
    Ok((total_bytes, entry_count))
}

pub(super) const fn align_up(value: u64, alignment: u64) -> u64 {
    value.div_ceil(alignment).saturating_mul(alignment)
}
