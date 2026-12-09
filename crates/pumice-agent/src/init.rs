//! PID 1 early userspace initialization for Pumice microVMs.
//!
//! Boot sequence when running as PID 1 on a read-only DAX `/dev/pmem0` ext4 rootfs:
//! 1. Mount `devtmpfs` on `/dev`, `devpts` on `/dev/pts`, `proc` on `/proc`, `sysfs` on `/sys`.
//! 2. Mount `tmpfs` (`size=75%`) on `/mnt/rw` (falling back to `/mnt` if `/mnt/rw` is absent on RO
//!    root).
//! 3. Create `{rw}/upper`, `{rw}/work`, and ensure the overlay merge target exists.
//! 4. Mount `overlay` (`lowerdir=/,upperdir=...,workdir=...`) on the merge target.
//! 5. Move `/dev`, `/proc`, `/sys` into the merged root and `pivot_root` cleanly.
//! 6. Lazy-unmount `/.oldroot`, ensure `/tmp` (`01777`), set sane defaults, and bring up `lo`.

use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::{fs, io, ptr};

const TMPFS_OPTS: &str = "size=75%,mode=0755";
const TMPFS_HUGE_OPTS: &str = "size=75%,mode=0755,huge=always";
const DEVPTS_OPTS: &str = "mode=0620";
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Perform full PID 1 rootfs and pseudo-filesystem bootstrap.
pub fn bootstrap_rootfs() -> io::Result<()> {
    // Ensure mount propagation is private so pivot_root is always permitted.
    let _ = mount_raw(None, "/", None, libc::MS_REC | libc::MS_PRIVATE, None);

    mount_ignore_ebusy(
        Some("devtmpfs"),
        "/dev",
        Some("devtmpfs"),
        libc::MS_NOSUID,
        None,
    )?;
    ensure_dir("/dev/pts", 0o755)?;
    mount_ignore_ebusy(
        Some("devpts"),
        "/dev/pts",
        Some("devpts"),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some(DEVPTS_OPTS),
    )?;
    mount_ignore_ebusy(
        Some("proc"),
        "/proc",
        Some("proc"),
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    )?;
    mount_ignore_ebusy(
        Some("sysfs"),
        "/sys",
        Some("sysfs"),
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    )?;

    let layout = prepare_overlay_dirs()?;

    let overlay_opts = format_overlay_opts(&layout.upper, &layout.work);
    mount_raw(
        Some("overlay"),
        layout.merged.to_str().unwrap_or("/mnt/merged"),
        Some("overlay"),
        0,
        Some(&overlay_opts),
    )?;

    for sub in ["dev", "proc", "sys"] {
        let src = format!("/{sub}");
        let dst = layout.merged.join(sub);
        ensure_dir_path(&dst, 0o755)?;
        mount_raw(
            Some(&src),
            dst.to_str().unwrap_or("/"),
            None,
            libc::MS_MOVE,
            None,
        )?;
    }

    let old_root = layout.merged.join(".oldroot");
    ensure_dir_path(&old_root, 0o700)?;

    chdir_str(layout.merged.to_str().unwrap_or("/mnt/merged"))?;
    pivot_root(".", ".oldroot")?;
    chdir_str("/")?;

    umount_detach("/.oldroot")?;
    let _ = fs::remove_dir("/.oldroot");

    ensure_dir("/tmp", 0o1777)?;
    let _ = fs::set_permissions("/tmp", fs::Permissions::from_mode(0o1777));
    load_image_env(Path::new("/etc/pumice/env"));
    ensure_default_env();
    apply_image_workdir(Path::new("/etc/pumice/workdir"));
    let _ = set_hostname("pumice");
    if let Err(e) = bring_up_loopback() {
        eprintln!("pumice-agent: loopback setup failed: {e}");
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OverlayLayout {
    upper: PathBuf,
    work: PathBuf,
    merged: PathBuf,
}

fn mount_rw_tmpfs(target: &str) -> io::Result<()> {
    // Prefer 2 MiB THP-backed tmpfs folios so overlayfs upperdir writes land in order-9 (2 MiB)
    // physical blocks backed by Firecracker's 2 MiB `anon_thp` huge-EPT subslots (enabling
    // sub-millisecond rollback across tens of MiB of dirty filesystem writes), falling back
    // cleanly if the guest kernel was built without `CONFIG_TRANSPARENT_HUGEPAGE`.
    if mount_raw(
        Some("tmpfs"),
        target,
        Some("tmpfs"),
        0,
        Some(TMPFS_HUGE_OPTS),
    )
    .is_ok()
    {
        return Ok(());
    }
    mount_raw(Some("tmpfs"), target, Some("tmpfs"), 0, Some(TMPFS_OPTS))
}

fn prepare_overlay_dirs() -> io::Result<OverlayLayout> {
    if Path::new("/mnt/rw").is_dir() {
        mount_rw_tmpfs("/mnt/rw")?;
        let upper = PathBuf::from("/mnt/rw/upper");
        let work = PathBuf::from("/mnt/rw/work");
        ensure_dir_path(&upper, 0o755)?;
        ensure_dir_path(&work, 0o755)?;

        let merged =
            if Path::new("/mnt/merged").is_dir() || ensure_dir("/mnt/merged", 0o755).is_ok() {
                PathBuf::from("/mnt/merged")
            } else {
                let fallback = PathBuf::from("/mnt/rw/merged");
                ensure_dir_path(&fallback, 0o755)?;
                fallback
            };
        Ok(OverlayLayout {
            upper,
            work,
            merged,
        })
    } else {
        mount_rw_tmpfs("/mnt")?;
        let upper = PathBuf::from("/mnt/rw/upper");
        let work = PathBuf::from("/mnt/rw/work");
        let merged = PathBuf::from("/mnt/merged");
        ensure_dir("/mnt/rw", 0o755)?;
        ensure_dir_path(&upper, 0o755)?;
        ensure_dir_path(&work, 0o755)?;
        ensure_dir_path(&merged, 0o755)?;
        Ok(OverlayLayout {
            upper,
            work,
            merged,
        })
    }
}

fn format_overlay_opts(upper: &Path, work: &Path) -> String {
    format!(
        "lowerdir=/,upperdir={},workdir={}",
        upper.display(),
        work.display()
    )
}

fn parse_nul_env_bytes(bytes: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in bytes.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Ok(text) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some((key, val)) = text.split_once('=') else {
            continue;
        };
        if key.is_empty() || key.contains('=') {
            continue;
        }
        out.push((key.to_string(), val.to_string()));
    }
    out
}

fn load_image_env(path: &Path) {
    let Ok(bytes) = fs::read(path) else {
        return;
    };
    for (key, val) in parse_nul_env_bytes(&bytes) {
        // SAFETY: called single-threaded during early PID 1 init before any threads exist.
        unsafe {
            std::env::set_var(&key, &val);
        }
    }
}

fn apply_image_workdir(path: &Path) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let dir = raw.trim_matches(['\r', '\n']);
    if !dir.is_empty() && dir.starts_with('/') && Path::new(dir).is_dir() {
        let _ = chdir_str(dir);
    }
}

fn ensure_default_env() {
    // SAFETY: called single-threaded during early PID 1 init before any threads exist.
    unsafe {
        if std::env::var_os("PATH").is_none() {
            std::env::set_var("PATH", DEFAULT_PATH);
        }
        if std::env::var_os("HOME").is_none() {
            std::env::set_var("HOME", "/root");
        }
        if std::env::var_os("TERM").is_none() {
            std::env::set_var("TERM", "xterm-256color");
        }
    }
}

fn ensure_dir(path: &str, mode: u32) -> io::Result<()> {
    ensure_dir_path(Path::new(path), mode)
}

fn ensure_dir_path(path: &Path, mode: u32) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    match fs::create_dir(path) {
        Ok(()) => {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL byte"))
}

fn mount_ignore_ebusy(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    match mount_raw(source, target, fstype, flags, data) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EBUSY) => Ok(()),
        Err(e) => Err(e),
    }
}

fn mount_raw(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let c_source = source.map(cstr).transpose()?;
    let c_target = cstr(target)?;
    let c_fstype = fstype.map(cstr).transpose()?;
    let c_data = data.map(cstr).transpose()?;

    // SAFETY: all pointers are either null or valid NUL-terminated CStrings living across the call.
    let rc = unsafe {
        libc::mount(
            c_source.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            c_target.as_ptr(),
            c_fstype.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            flags,
            c_data
                .as_ref()
                .map_or(ptr::null(), |s| s.as_ptr().cast::<libc::c_void>()),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn chdir_str(path: &str) -> io::Result<()> {
    let c_path = cstr(path)?;
    // SAFETY: c_path is a valid NUL-terminated string.
    if unsafe { libc::chdir(c_path.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn pivot_root(new_root: &str, put_old: &str) -> io::Result<()> {
    let c_new = cstr(new_root)?;
    let c_old = cstr(put_old)?;
    // SAFETY: Linux SYS_pivot_root takes two NUL-terminated paths.
    let rc = unsafe { libc::syscall(libc::SYS_pivot_root, c_new.as_ptr(), c_old.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn umount_detach(target: &str) -> io::Result<()> {
    let c_target = cstr(target)?;
    // SAFETY: c_target is a valid NUL-terminated string.
    if unsafe { libc::umount2(c_target.as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_hostname(name: &str) -> io::Result<()> {
    // SAFETY: pointer and length match `name`'s byte slice.
    let rc = unsafe { libc::sethostname(name.as_ptr().cast::<libc::c_char>(), name.len()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn bring_up_loopback() -> io::Result<()> {
    // SAFETY: standard AF_INET SOCK_DGRAM socket for SIOC* ioctls.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(io::Error::last_os_error());
    }

    let result = (|| -> io::Result<()> {
        // SAFETY: zero-initialized ifreq.
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        // SAFETY: "lo\0" (3 bytes) fits inside ifr_name ([c_char; 16]) and never overlaps `ifr`.
        unsafe {
            ptr::copy_nonoverlapping(c"lo".as_ptr(), ifr.ifr_name.as_mut_ptr(), 3);
        }

        let addr = libc::sockaddr_in {
            sin_family: u16::try_from(libc::AF_INET).unwrap_or(2),
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: copying sockaddr_in into ifr_ifru.ifru_addr (same size on Linux).
        unsafe {
            ptr::copy_nonoverlapping(
                (&raw const addr).cast::<u8>(),
                (&raw mut ifr.ifr_ifru.ifru_addr).cast::<u8>(),
                std::mem::size_of::<libc::sockaddr_in>(),
            );
            if libc::ioctl(
                sock,
                libc::Ioctl::try_from(libc::SIOCSIFADDR).unwrap_or(0),
                &raw mut ifr,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }

        let mask = libc::sockaddr_in {
            sin_family: u16::try_from(libc::AF_INET).unwrap_or(2),
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_be_bytes([255, 0, 0, 0]).to_be(),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: copying netmask sockaddr_in into ifr_ifru.ifru_netmask.
        unsafe {
            ptr::copy_nonoverlapping(
                (&raw const mask).cast::<u8>(),
                (&raw mut ifr.ifr_ifru.ifru_netmask).cast::<u8>(),
                std::mem::size_of::<libc::sockaddr_in>(),
            );
            if libc::ioctl(
                sock,
                libc::Ioctl::try_from(libc::SIOCSIFNETMASK).unwrap_or(0),
                &raw mut ifr,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }

        // SAFETY: SIOCGIFFLAGS / SIOCSIFFLAGS on valid ifreq for "lo".
        unsafe {
            if libc::ioctl(
                sock,
                libc::Ioctl::try_from(libc::SIOCGIFFLAGS).unwrap_or(0),
                &raw mut ifr,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            let flags = ifr.ifr_ifru.ifru_flags
                | libc::c_short::try_from(libc::IFF_UP).unwrap_or(1)
                | libc::c_short::try_from(libc::IFF_RUNNING).unwrap_or(0x40);
            ifr.ifr_ifru.ifru_flags = flags;
            if libc::ioctl(
                sock,
                libc::Ioctl::try_from(libc::SIOCSIFFLAGS).unwrap_or(0),
                &raw mut ifr,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    })();

    // SAFETY: sock is a valid open file descriptor.
    unsafe {
        libc::close(sock);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_overlay_mount_options() {
        let opts = format_overlay_opts(Path::new("/mnt/rw/upper"), Path::new("/mnt/rw/work"));
        assert_eq!(
            opts,
            "lowerdir=/,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work"
        );
    }

    #[test]
    fn cstr_rejects_interior_nul() {
        cstr("abc\0def").unwrap_err();
        cstr("/mnt/merged").unwrap();
    }

    #[test]
    fn parses_nul_delimited_image_env() {
        let raw = b"PATH=/opt/venv/bin:/usr/bin\0MULTI=line1\nline2\0EQ=a=b=c\0=bad\0NOEQ\0\0";
        let parsed = parse_nul_env_bytes(raw);
        assert_eq!(
            parsed,
            vec![
                ("PATH".to_string(), "/opt/venv/bin:/usr/bin".to_string()),
                ("MULTI".to_string(), "line1\nline2".to_string()),
                ("EQ".to_string(), "a=b=c".to_string()),
            ]
        );
    }
}
