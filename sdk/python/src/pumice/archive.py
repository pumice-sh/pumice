"""Safe file/tar.gz streaming helpers for `CopyToSandbox` and `CopyFromSandbox`."""

from __future__ import annotations

import io
import os
import stat
import tarfile
from collections.abc import Iterator
from pathlib import Path
from typing import Literal, cast

from pumice._proto.pumice.v1 import sandbox_pb2 as pb

COPY_CHUNK_SIZE = 64 * 1024
DEFAULT_MAX_COPY_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_COPY_FILES = 50_000


def pack_local_path(local_path: str | os.PathLike[str]) -> tuple[int, int, bytes]:
    """Pack a local file or directory for `CopyToSandbox`.

    Returns `(copy_format, mode, payload_bytes)`.
    """
    src = Path(local_path)
    st = src.stat()
    if stat.S_ISREG(st.st_mode):
        return (
            pb.COPY_FORMAT_SINGLE_FILE,
            stat.S_IMODE(st.st_mode) or 0o644,
            src.read_bytes(),
        )
    if stat.S_ISDIR(st.st_mode):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=1) as tf:
            for root, dirs, files in os.walk(src, followlinks=False):
                rel_root = Path(root).relative_to(src)
                dirs.sort()
                files.sort()
                if str(rel_root) != ".":
                    tf.add(root, arcname=rel_root.as_posix(), recursive=False)
                real_dirs: list[str] = []
                for name in dirs:
                    full = Path(root) / name
                    if full.is_symlink():
                        rel = (rel_root / name).as_posix()
                        tf.add(full, arcname=rel, recursive=False)
                    else:
                        real_dirs.append(name)
                dirs[:] = real_dirs
                for name in files:
                    full = Path(root) / name
                    entry_st = full.lstat()
                    if not (stat.S_ISREG(entry_st.st_mode) or stat.S_ISLNK(entry_st.st_mode)):
                        raise ValueError(
                            "unsupported entry in local directory "
                            f"(only regular files, dirs, and symlinks allowed): {full}"
                        )
                    rel = (rel_root / name).as_posix()
                    tf.add(full, arcname=rel, recursive=False)
        return (pb.COPY_FORMAT_TAR_GZ, 0o755, buf.getvalue())
    raise ValueError(f"unsupported local source type (must be file or directory): {src}")


def iter_copy_to_requests(
    sandbox_id: str,
    guest_path: str,
    copy_format: int,
    mode: int,
    payload: bytes,
) -> Iterator[pb.CopyToSandboxRequest]:
    """Yield a `CopyToSandboxRequest` header followed by bounded byte chunks."""
    yield pb.CopyToSandboxRequest(
        header=pb.CopyToSandboxHeader(
            sandbox_id=sandbox_id,
            guest_path=guest_path,
            format=cast(pb.CopyFormat, copy_format),
            mode=mode,
            total_bytes=len(payload),
        )
    )
    for offset in range(0, len(payload), COPY_CHUNK_SIZE):
        yield pb.CopyToSandboxRequest(chunk=payload[offset : offset + COPY_CHUNK_SIZE])


def write_downloaded_payload(
    local_dest: str | os.PathLike[str],
    copy_format: int,
    mode: int,
    payload: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_COPY_BYTES,
    max_files: int = DEFAULT_MAX_COPY_FILES,
) -> None:
    """Write a `CopyFromSandbox` payload to `local_dest` with path-traversal protection."""
    dest = Path(local_dest)
    if copy_format == pb.COPY_FORMAT_SINGLE_FILE:
        if dest.parent and not dest.parent.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(payload)
        if mode:
            os.chmod(dest, mode & 0o777)
        return

    if copy_format in (pb.COPY_FORMAT_TAR, pb.COPY_FORMAT_TAR_GZ):
        tar_mode: Literal["r:gz", "r:"] = (
            "r:gz" if copy_format == pb.COPY_FORMAT_TAR_GZ else "r:"
        )
        extract_tar_safely(
            payload,
            dest,
            tar_mode=tar_mode,
            max_bytes=max_bytes or DEFAULT_MAX_COPY_BYTES,
            max_files=max_files or DEFAULT_MAX_COPY_FILES,
        )
        return

    raise ValueError(f"unexpected CopyFromSandbox format: {copy_format}")


def extract_tar_safely(
    payload: bytes,
    dest_dir: Path,
    *,
    tar_mode: Literal["r:gz", "r:"],
    max_bytes: int,
    max_files: int,
) -> None:
    """Extract a tar(.gz) buffer into `dest_dir`, rejecting traversal, symlinks escaping root,
    device nodes, and size/file bombs."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_real = dest_dir.resolve()
    total_bytes = 0
    file_count = 0

    with tarfile.open(fileobj=io.BytesIO(payload), mode=tar_mode) as tf:
        for member in tf.getmembers():
            rel = _sanitize_member_path(member.name)
            if rel is None:
                continue
            file_count += 1
            if file_count > max_files:
                raise ValueError(f"archive exceeds max_files limit ({max_files})")
            if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise ValueError(f"archive contains forbidden device/fifo entry: {member.name!r}")

            out_path = dest_dir / rel
            _ensure_within(dest_real, out_path.parent)

            if member.isdir():
                out_path.mkdir(parents=True, exist_ok=True)
                continue

            if member.issym():
                link_target = Path(member.linkname)
                if link_target.is_absolute():
                    raise ValueError(
                        f"archive symlink {member.name!r} uses absolute target {member.linkname!r}"
                    )
                resolved_target = (out_path.parent / link_target).resolve()
                _ensure_within(dest_real, resolved_target)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                if out_path.is_dir() and not out_path.is_symlink():
                    raise ValueError(f"refusing to replace directory with symlink: {out_path}")
                if out_path.exists() or out_path.is_symlink():
                    out_path.unlink()
                os.symlink(member.linkname, out_path)
                continue

            if member.islnk():
                # Tar hardlink targets are relative to the archive root, not `out_path.parent`.
                target_rel = _sanitize_member_path(member.linkname)
                if target_rel is None:
                    raise ValueError(
                        f"archive hardlink {member.name!r} has empty target {member.linkname!r}"
                    )
                resolved_target = (dest_dir / target_rel).resolve()
                _ensure_within(dest_real, resolved_target)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                if out_path.resolve() == resolved_target:
                    continue
                if out_path.is_dir() and not out_path.is_symlink():
                    raise ValueError(f"refusing to replace directory with hardlink: {out_path}")
                if out_path.exists() or out_path.is_symlink():
                    out_path.unlink()
                os.link(resolved_target, out_path)
                continue

            if member.isfile():
                total_bytes += member.size
                if total_bytes > max_bytes:
                    raise ValueError(f"archive exceeds max_bytes limit ({max_bytes})")
                out_path.parent.mkdir(parents=True, exist_ok=True)
                if out_path.is_symlink():
                    raise ValueError(f"refusing to write through symlink: {out_path}")
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                with open(out_path, "wb") as out_f:
                    while True:
                        chunk = extracted.read(COPY_CHUNK_SIZE)
                        if not chunk:
                            break
                        out_f.write(chunk)
                if member.mode:
                    os.chmod(out_path, member.mode & 0o777)


def _sanitize_member_path(raw: str) -> Path | None:
    if raw.startswith("/") or raw.startswith("\\"):
        raise ValueError(f"archive contains absolute entry path: {raw!r}")
    parts: list[str] = []
    for part in Path(raw).parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError(f"archive contains path traversal entry: {raw!r}")
        parts.append(part)
    if not parts:
        return None
    return Path(*parts)


def _ensure_within(root_real: Path, path: Path) -> None:
    resolved = path.resolve()
    try:
        resolved.relative_to(root_real)
    except ValueError as err:
        raise ValueError(f"path {path} escapes extraction root {root_real}") from err
