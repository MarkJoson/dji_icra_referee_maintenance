#!/usr/bin/env python3
"""RMD1 rootfs receiver.

Connects to the device dump service (192.168.1.50:60010, AUTH/TOKEN), receives
a rootfs dump, rebuilds it
under ``rootfs_dump/<timestamp>/``, records an MD5 manifest, packs the dump
into a ``.tar.gz`` archive, verifies every file's MD5 against the manifest,
and exits with status 0 only if the rebuild verified.

Wire format (unsigned integers, big-endian)::

    "RMD1"                                  magic
    repeat:
        uint16 pathlen                      path length in bytes
        uint16 mode                         POSIX st_mode
        uint32 size                         data length in bytes
        path                                pathlen bytes, UTF-8, relative
        data                                size bytes
    "END"                                   end marker

A zero record (``pathlen=mode=size=0``) is also accepted as an end marker.
``mode`` follows POSIX ``st_mode``: ``S_IFDIR`` creates a directory,
``S_IFLNK`` creates a symlink whose data is the target, and ``S_IFREG`` (or
no type bits at all) creates a regular file.  Only those three entry types
are supported; device nodes, FIFOs, etc. are rejected.

Safety rules:
  * record paths must be relative, may not contain ``..`` components, and
    are resolved without ever following a symlink created by an earlier
    record;
  * symlink targets are stored literally and are never followed by the
    receiver, so they cannot redirect writes outside the dump;
  * ``.rmd_manifest.json`` at the dump root is reserved for the manifest.

Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import stat
import struct
import sys
import tarfile
import tempfile
import threading
import time
import traceback
from datetime import datetime, timezone
from typing import BinaryIO, Dict, Iterable, Iterator, List, Optional, Tuple

MAGIC = b"RMD1"
END_MARKER = b"END"
MANIFEST_NAME = ".rmd_manifest.json"
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 60010
DEFAULT_TIMEOUT = 300.0
MAX_SYMLINK_BYTES = 0xFFFF
READ_CHUNK = 1024 * 1024


class ReceiveError(Exception):
    """Protocol, validation, or filesystem failure."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _new_md5():
    try:
        return hashlib.md5(usedforsecurity=False)
    except TypeError:  # pragma: no cover - Python < 3.9
        return hashlib.md5()


def _read_exact(reader: BinaryIO, size: int, what: str) -> bytes:
    """Read exactly *size* bytes or raise ReceiveError."""
    buf = bytearray()
    while len(buf) < size:
        try:
            chunk = reader.read(size - len(buf))
        except (TimeoutError, socket.timeout) as exc:
            raise ReceiveError(f"timed out while reading {what}") from exc
        except OSError as exc:
            raise ReceiveError(f"I/O error while reading {what}: {exc}") from exc
        if not chunk:
            raise ReceiveError(
                f"connection closed while reading {what} "
                f"(got {len(buf)} of {size} bytes)"
            )
        buf.extend(chunk)
    return bytes(buf)


def _normalize_relpath(raw: bytes) -> Tuple[str, List[str]]:
    """Validate a wire path and return (normalized posix path, components).

    Rejects empty paths, absolute paths, NUL bytes, traversal components and
    the reserved manifest name at the dump root.  Empty and '.' components are
    collapsed.
    """
    if not raw:
        raise ReceiveError("record path is empty")
    if b"\x00" in raw:
        raise ReceiveError("record path contains a NUL byte")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReceiveError(f"record path is not valid UTF-8: {exc}") from exc
    if text.startswith("/"):
        raise ReceiveError(f"absolute record path is forbidden: {text!r}")

    parts: List[str] = []
    for component in text.split("/"):
        if component in ("", "."):
            continue
        if component == "..":
            raise ReceiveError(f"'..' path component is forbidden: {text!r}")
        if not parts and component == MANIFEST_NAME:
            raise ReceiveError(
                f"path {MANIFEST_NAME!r} is reserved for the manifest"
            )
        parts.append(component)
    if not parts:
        raise ReceiveError(f"record path resolves to the dump root: {text!r}")
    return "/".join(parts), parts


def _dest_path(root: str, parts: Iterable[str]) -> str:
    """Join validated components and enforce containment under *root*."""
    components = list(parts)
    if not components:
        raise ReceiveError("empty destination path")
    root_abs = os.path.abspath(root)
    path = os.path.abspath(os.path.join(root_abs, *components))
    try:
        contained = os.path.commonpath((root_abs, path)) == root_abs
    except ValueError:
        contained = False
    if not contained or path == root_abs:
        raise ReceiveError(
            "destination escapes the dump root: " + repr("/".join(components))
        )
    return path


def _mode_kind(mode: int) -> str:
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISREG(mode):
        return "regular file"
    return "special file"


def _safe_unlink(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _unlink_for_replace(path: str, rel: str) -> None:
    try:
        os.unlink(path)
    except OSError as exc:
        raise ReceiveError(f"cannot replace {rel!r}: {exc}") from exc


def _ensure_dir(root: str, parts: List[str]) -> str:
    """Create (or validate) a directory path without following symlinks."""
    current = os.path.abspath(root)
    for index in range(len(parts)):
        rel = "/".join(parts[: index + 1])
        current = _dest_path(root, parts[: index + 1])
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            try:
                os.mkdir(current, 0o755)
            except FileExistsError:
                try:
                    st = os.lstat(current)
                except OSError as exc:
                    raise ReceiveError(f"cannot stat {rel!r}: {exc}") from exc
            except OSError as exc:
                raise ReceiveError(
                    f"cannot create directory {rel!r}: {exc}"
                ) from exc
            else:
                try:
                    os.chmod(current, 0o755)
                    st = os.lstat(current)
                except OSError as exc:
                    raise ReceiveError(
                        f"cannot initialise directory {rel!r}: {exc}"
                    ) from exc
        except OSError as exc:
            raise ReceiveError(f"cannot stat {rel!r}: {exc}") from exc

        if stat.S_ISLNK(st.st_mode):
            raise ReceiveError(
                f"refusing to traverse symlink component {rel!r}"
            )
        if not stat.S_ISDIR(st.st_mode):
            raise ReceiveError(
                f"path component {rel!r} exists and is not a directory"
            )
    return current


def _prepare_final(root: str, parts: List[str], kind: str) -> str:
    """Remove/replaceable-check the final path without following symlinks."""
    rel = "/".join(parts)
    path = _dest_path(root, parts)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return path
    except OSError as exc:
        raise ReceiveError(f"cannot stat {rel!r}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        # Removing the link itself is safe (never follows it).
        _unlink_for_replace(path, rel)
        return path
    if kind == "dir" and stat.S_ISDIR(st.st_mode):
        return path
    if kind == "file" and stat.S_ISREG(st.st_mode):
        return path
    if kind == "symlink" and stat.S_ISREG(st.st_mode):
        _unlink_for_replace(path, rel)
        return path
    raise ReceiveError(
        f"type conflict at {rel!r}: existing {_mode_kind(st.st_mode)}"
    )


def _write_regular_file(
    path: str, size: int, reader: BinaryIO, rel: str
) -> str:
    """Stream *size* bytes to *path*, return the MD5 hex digest."""
    digest = _new_md5()
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise ReceiveError(f"cannot create file {rel!r}: {exc}") from exc

    try:
        with os.fdopen(fd, "wb") as out:
            remaining = size
            while remaining:
                chunk = _read_exact(
                    reader, min(READ_CHUNK, remaining), f"data for {rel!r}"
                )
                out.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            out.flush()
    except BaseException as exc:
        _safe_unlink(path)
        if isinstance(exc, OSError):
            raise ReceiveError(f"cannot write file {rel!r}: {exc}") from exc
        raise
    return digest.hexdigest()


def _create_symlink(path: str, target: str, rel: str) -> None:
    try:
        os.symlink(target, path)
    except OSError as exc:
        raise ReceiveError(f"cannot create symlink {rel!r}: {exc}") from exc


def _chmod(path: str, perm: int, rel: str) -> None:
    try:
        os.chmod(path, perm)
    except OSError as exc:
        raise ReceiveError(f"cannot chmod {rel!r}: {exc}") from exc


def _md5_file(path: str) -> str:
    digest = _new_md5()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ReceiveError(f"cannot open {path!r} for verification: {exc}") from exc
    try:
        with os.fdopen(fd, "rb") as handle:
            while True:
                chunk = handle.read(READ_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        raise ReceiveError(f"cannot read {path!r} for verification: {exc}") from exc
    return digest.hexdigest()


def _walk_lstat(root: str) -> Iterator[Tuple[str, os.stat_result]]:
    """Yield (posix-relative path, lstat result) without following symlinks."""
    stack = [os.path.abspath(root)]
    while stack:
        current = stack.pop()
        try:
            iterator = os.scandir(current)
        except OSError as exc:
            rel = os.path.relpath(current, root).replace(os.sep, "/")
            raise ReceiveError(f"cannot scan directory {rel!r}: {exc}") from exc
        with iterator:
            for entry in iterator:
                rel = os.path.relpath(entry.path, root).replace(os.sep, "/")
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    raise ReceiveError(f"cannot stat {rel!r}: {exc}") from exc
                yield rel, st
                if stat.S_ISDIR(st.st_mode):
                    stack.append(entry.path)


# ---------------------------------------------------------------------------
# Receive / rebuild
# ---------------------------------------------------------------------------


def _create_dump_dir(out_base: str) -> Tuple[str, str]:
    out_base = os.path.abspath(out_base)
    try:
        os.makedirs(out_base, mode=0o755, exist_ok=True)
    except OSError as exc:
        raise ReceiveError(
            f"cannot create output base {out_base!r}: {exc}"
        ) from exc

    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
    suffix = 0
    while True:
        name = stamp if suffix == 0 else f"{stamp}-{suffix}"
        path = os.path.join(out_base, name)
        try:
            os.mkdir(path, 0o755)
        except FileExistsError:
            suffix += 1
            continue
        except OSError as exc:
            raise ReceiveError(
                f"cannot create dump directory {path!r}: {exc}"
            ) from exc
        try:
            os.chmod(path, 0o755)
        except OSError as exc:
            raise ReceiveError(
                f"cannot initialise dump directory {path!r}: {exc}"
            ) from exc
        return name, path


def _write_manifest(dump_dir: str, entries: Dict[str, dict]) -> str:
    manifest_path = os.path.join(dump_dir, MANIFEST_NAME)
    manifest = {
        "format": "RMD1",
        "version": 1,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "entries": entries,
    }
    try:
        with open(manifest_path, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(
                manifest, handle, indent=2, sort_keys=True, ensure_ascii=False
            )
            handle.write("\n")
        os.chmod(manifest_path, 0o644)
    except OSError as exc:
        raise ReceiveError(
            f"cannot write manifest {manifest_path!r}: {exc}"
        ) from exc
    return manifest_path


def _verify_dump(dump_dir: str, entries: Dict[str, dict]) -> int:
    """Re-hash the rebuilt tree and compare against the manifest entries."""
    problems: List[str] = []
    seen = set()

    for rel, st in _walk_lstat(dump_dir):
        if rel == MANIFEST_NAME:
            continue  # the manifest describes received entries, not itself
        entry = entries.get(rel)

        if stat.S_ISDIR(st.st_mode):
            if entry is not None:
                seen.add(rel)
                if entry["type"] != "dir":
                    problems.append(
                        f"{rel!r}: expected {entry['type']}, found directory"
                    )
            # Implicit parent directories are allowed to be unlisted.
            continue

        if entry is None:
            problems.append(
                f"{rel!r}: unexpected {_mode_kind(st.st_mode)} in dump"
            )
            continue

        seen.add(rel)
        if entry["type"] == "symlink":
            if not stat.S_ISLNK(st.st_mode):
                problems.append(
                    f"{rel!r}: expected symlink, found {_mode_kind(st.st_mode)}"
                )
                continue
            full = _dest_path(dump_dir, rel.split("/"))
            try:
                actual_target = os.readlink(full)
            except OSError as exc:
                problems.append(f"{rel!r}: cannot read symlink: {exc}")
                continue
            if actual_target != entry["target"]:
                problems.append(
                    f"{rel!r}: symlink target {actual_target!r} != "
                    f"{entry['target']!r}"
                )
        elif entry["type"] == "file":
            if not stat.S_ISREG(st.st_mode):
                problems.append(
                    f"{rel!r}: expected regular file, found "
                    f"{_mode_kind(st.st_mode)}"
                )
                continue
            full = _dest_path(dump_dir, rel.split("/"))
            try:
                actual_digest = _md5_file(full)
            except ReceiveError as exc:
                problems.append(str(exc))
                continue
            if actual_digest != entry["md5"]:
                problems.append(
                    f"{rel!r}: md5 {actual_digest} != {entry['md5']}"
                )
            if st.st_size != entry.get("size"):
                problems.append(
                    f"{rel!r}: size {st.st_size} != {entry.get('size')}"
                )
        elif entry["type"] in ("fifo", "char", "block"):
            full = _dest_path(dump_dir, rel.split("/"))
            want = {
                "fifo": stat.S_ISFIFO,
                "char": stat.S_ISCHR,
                "block": stat.S_ISBLK,
            }[entry["type"]]
            if entry.get("node_fallback"):
                if not stat.S_ISREG(st.st_mode):
                    problems.append(
                        f"{rel!r}: node fallback is not a regular file"
                    )
                continue
            if not want(st.st_mode):
                problems.append(
                    f"{rel!r}: expected {entry['type']} node, found "
                    f"{_mode_kind(st.st_mode)}"
                )
                continue
            if entry["type"] != "fifo" and st.st_rdev != entry.get("rdev"):
                problems.append(
                    f"{rel!r}: rdev {st.st_rdev} != {entry.get('rdev')}"
                )
        else:  # pragma: no cover - entries are constructed internally
            problems.append(f"{rel!r}: unknown manifest entry type")
    missing = [rel for rel in entries if rel not in seen]
    for rel in sorted(missing):
        problems.append(f"{rel!r}: listed in manifest but missing from dump")

    if problems:
        detail = "\n  ".join(problems[:25])
        if len(problems) > 25:
            detail += f"\n  ... ({len(problems) - 25} more)"
        raise ReceiveError(f"dump verification failed:\n  {detail}")

    return sum(1 for entry in entries.values() if entry["type"] == "file")


def _write_archive(
    dump_dir: str,
    out_base: str,
    timestamp: str,
    file_modes: Dict[str, int],
    dir_modes: Dict[str, int],
) -> str:
    archive_path = os.path.join(out_base, timestamp + ".tar.gz")

    def _filter(info: tarfile.TarInfo) -> tarfile.TarInfo:
        name = info.name.rstrip("/")
        if name == timestamp:
            info.mode = 0o755
        else:
            prefix = timestamp + "/"
            rel = name[len(prefix):] if name.startswith(prefix) else None
            if rel == MANIFEST_NAME:
                info.mode = 0o644
            elif rel is not None and rel in file_modes:
                info.mode = file_modes[rel]
            elif rel is not None and rel in dir_modes:
                info.mode = dir_modes[rel]
        return info

    try:
        with tarfile.open(
            archive_path, "w:gz", format=tarfile.PAX_FORMAT
        ) as archive:
            archive.add(
                dump_dir,
                arcname=timestamp,
                recursive=True,
                filter=_filter,
            )
    except (OSError, tarfile.TarError) as exc:
        raise ReceiveError(
            f"cannot create archive {archive_path!r}: {exc}"
        ) from exc
    return archive_path


def _apply_modes(
    dump_dir: str, file_modes: Dict[str, int], dir_modes: Dict[str, int]
) -> None:
    for rel, perm in sorted(file_modes.items()):
        _chmod(_dest_path(dump_dir, rel.split("/")), perm, rel)
    # Deepest directories first so a restrictive parent cannot block us.
    for rel in sorted(dir_modes, key=lambda item: item.count("/"), reverse=True):
        _chmod(_dest_path(dump_dir, rel.split("/")), dir_modes[rel], rel)


def receive_stream(reader: BinaryIO, out_base: str) -> dict:
    """Receive one RMD1 stream from *reader* and rebuild it under *out_base*."""
    magic = _read_exact(reader, len(MAGIC), "magic")
    if magic != MAGIC:
        raise ReceiveError(
            f"bad magic {magic!r}; expected {MAGIC!r}"
        )
    print("[recv] magic RMD1 accepted", flush=True)

    timestamp, dump_dir = _create_dump_dir(out_base)
    out_base = os.path.dirname(dump_dir)
    archive_path = os.path.join(out_base, timestamp + ".tar.gz")
    print(f"[recv] writing dump to {dump_dir}", flush=True)

    entries: Dict[str, dict] = {}
    file_modes: Dict[str, int] = {}
    dir_modes: Dict[str, int] = {}
    received_bytes = 0
    record_count = 0
    manifest_path: Optional[str] = None

    try:
        while True:
            first = _read_exact(reader, 3, "record header or END marker")
            if first == END_MARKER:
                print("[recv] END marker received", flush=True)
                break
            rest = _read_exact(reader, 5, "record header")
            pathlen, mode, size = struct.unpack(">HHI", first + rest)

            if pathlen == 0:
                if mode == 0 and size == 0:
                    print("[recv] END marker (zero record) received", flush=True)
                    break
                raise ReceiveError(
                    "invalid record: zero-length path with non-zero fields"
                )

            raw_path = _read_exact(reader, pathlen, "record path")
            rel, parts = _normalize_relpath(raw_path)

            format_bits = stat.S_IFMT(mode)
            if format_bits in (0, stat.S_IFREG):
                kind = "file"
            elif format_bits == stat.S_IFDIR:
                kind = "dir"
            elif format_bits == stat.S_IFLNK:
                kind = "symlink"
            elif format_bits == stat.S_IFCHR:
                kind = "char"
            elif format_bits == stat.S_IFBLK:
                kind = "block"
            elif format_bits == stat.S_IFIFO:
                kind = "fifo"
            else:
                raise ReceiveError(
                    f"unsupported mode type 0o{format_bits:o} for {rel!r}"
                )
            perm = stat.S_IMODE(mode)

            if kind == "dir":
                if size != 0:
                    raise ReceiveError(
                        f"directory record {rel!r} has non-zero data size "
                        f"({size})"
                    )
                _ensure_dir(dump_dir, parts)
                entries[rel] = {"type": "dir", "mode": perm}
                dir_modes[rel] = perm
                file_modes.pop(rel, None)
                print(
                    f"[recv] dir      {rel!r} mode=0o{perm:04o}", flush=True
                )

            elif kind == "file":
                _ensure_dir(dump_dir, parts[:-1])
                path = _prepare_final(dump_dir, parts, "file")
                digest = _write_regular_file(path, size, reader, rel)
                entries[rel] = {
                    "type": "file",
                    "mode": perm,
                    "size": size,
                    "md5": digest,
                }
                file_modes[rel] = perm
                dir_modes.pop(rel, None)
                received_bytes += size
                print(
                    f"[recv] file     {rel!r} {size} bytes "
                    f"mode=0o{perm:04o} md5={digest}",
                    flush=True,
                )

            elif kind == "symlink":
                if size > MAX_SYMLINK_BYTES:
                    raise ReceiveError(
                        f"symlink target for {rel!r} is too long ({size} bytes)"
                    )
                raw_target = _read_exact(reader, size, "symlink target")
                try:
                    target = raw_target.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise ReceiveError(
                        f"symlink target for {rel!r} is not valid UTF-8: {exc}"
                    ) from exc
                if not target:
                    raise ReceiveError(
                        f"symlink target for {rel!r} is empty"
                    )
                if "\x00" in target:
                    raise ReceiveError(
                        f"symlink target for {rel!r} contains a NUL byte"
                    )
                _ensure_dir(dump_dir, parts[:-1])
                path = _prepare_final(dump_dir, parts, "symlink")
                _create_symlink(path, target, rel)
                entries[rel] = {"type": "symlink", "target": target}
                file_modes.pop(rel, None)
                dir_modes.pop(rel, None)
                print(
                    f"[recv] symlink  {rel!r} -> {target!r} mode=0o{perm:04o}",
                    flush=True,
                )

            else:  # char / block / fifo node
                _ensure_dir(dump_dir, parts[:-1])
                path = _prepare_final(dump_dir, parts, kind)
                if kind == "fifo":
                    if size != 0:
                        raise ReceiveError(
                            f"fifo record {rel!r} has data size {size}"
                        )
                    fallback = False
                    try:
                        os.mkfifo(path, perm)
                    except PermissionError:
                        open(path, "wb").close()
                        fallback = True
                        print(
                            f"[recv] note     {rel!r}: mkfifo denied, empty-file fallback",
                            flush=True,
                        )
                    entries[rel] = {"type": "fifo", "mode": perm}
                    if fallback:
                        entries[rel]["node_fallback"] = True
                    print(f"[recv] fifo     {rel!r} mode=0o{perm:04o}", flush=True)
                else:
                    if size != 4:
                        raise ReceiveError(
                            f"{kind} node {rel!r} needs 4-byte rdev, got {size}"
                        )
                    rdev = struct.unpack(">I", _read_exact(reader, 4, "rdev"))[0]
                    node_mode = (stat.S_IFCHR if kind == "char" else stat.S_IFBLK) | perm
                    fallback = False
                    try:
                        os.mknod(path, node_mode, rdev)
                    except PermissionError:
                        open(path, "wb").close()
                        fallback = True
                        print(
                            f"[recv] note     {rel!r}: mknod denied, empty-file fallback",
                            flush=True,
                        )
                    entries[rel] = {"type": kind, "mode": perm, "rdev": rdev}
                    if fallback:
                        entries[rel]["node_fallback"] = True
                    print(
                        f"[recv] {kind:7s} {rel!r} rdev={rdev} mode=0o{perm:04o}",
                        flush=True,
                    )
                file_modes.pop(rel, None)
                dir_modes.pop(rel, None)

            record_count += 1

        manifest_path = _write_manifest(dump_dir, entries)
        print(f"[recv] manifest written: {manifest_path}", flush=True)

        verified_files = _verify_dump(dump_dir, entries)
        print(
            f"[recv] md5 verification OK ({verified_files} file(s))",
            flush=True,
        )

        archive_path = _write_archive(
            dump_dir, out_base, timestamp, file_modes, dir_modes
        )
        print(f"[recv] archive created: {archive_path}", flush=True)

        _apply_modes(dump_dir, file_modes, dir_modes)

        file_count = sum(
            1 for entry in entries.values() if entry["type"] == "file"
        )
        dir_count = sum(
            1 for entry in entries.values() if entry["type"] == "dir"
        )
        link_count = sum(
            1 for entry in entries.values() if entry["type"] == "symlink"
        )
        total_bytes = sum(
            entry.get("size", 0)
            for entry in entries.values()
            if entry["type"] == "file"
        )
        print(
            f"[recv] completed: {file_count} file(s), {dir_count} dir(s), "
            f"{link_count} symlink(s), {total_bytes} byte(s), "
            f"{record_count} record(s)",
            flush=True,
        )
        return {
            "timestamp": timestamp,
            "dump_dir": dump_dir,
            "archive_path": archive_path,
            "manifest_path": manifest_path,
            "files": file_count,
            "dirs": dir_count,
            "symlinks": link_count,
            "bytes": total_bytes,
            "received_bytes": received_bytes,
            "records": record_count,
            "verified_files": verified_files,
        }

    except BaseException:
        shutil.rmtree(dump_dir, ignore_errors=True)
        if archive_path is not None and os.path.lexists(archive_path):
            try:
                os.unlink(archive_path)
            except OSError:
                pass
        raise


# ---------------------------------------------------------------------------
# TCP server
# ---------------------------------------------------------------------------


def fetch_from_device(host: str, port: int, token: str, out_base: str,
                      timeout: float) -> dict:
    """Client mode: connect to the device dump service and rebuild locally."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout or 30.0)
    except OSError as exc:
        raise ReceiveError(f"cannot connect {host}:{port}: {exc}") from exc
    with sock:
        sock.settimeout(timeout or None)
        reader = sock.makefile("rb")
        banner = reader.readline().decode(errors="replace").strip()
        if banner != "AUTH":
            raise ReceiveError(f"unexpected banner {banner!r}")
        sock.sendall(f"TOKEN {token}\n".encode())
        reply = reader.readline().decode(errors="replace").strip()
        if reply != "OK":
            raise ReceiveError(f"dump service refused: {reply!r}")
        print(f"[recv] connected {host}:{port}, token accepted", flush=True)
        with reader:
            return receive_stream(reader, out_base)


# ---------------------------------------------------------------------------
# Self test
# ---------------------------------------------------------------------------


def _snapshot_tree(root: str) -> Dict[str, Tuple[str, Optional[str], Optional[int]]]:
    """Snapshot type, md5/target, and permission bits for a tree."""
    snapshot: Dict[str, Tuple[str, Optional[str], Optional[int]]] = {}
    for rel, st in _walk_lstat(root):
        full = _dest_path(root, rel.split("/"))
        if stat.S_ISLNK(st.st_mode):
            snapshot[rel] = ("symlink", os.readlink(full), None)
        elif stat.S_ISDIR(st.st_mode):
            snapshot[rel] = ("dir", None, stat.S_IMODE(st.st_mode))
        elif stat.S_ISREG(st.st_mode):
            snapshot[rel] = ("file", _md5_file(full), stat.S_IMODE(st.st_mode))
        elif stat.S_ISFIFO(st.st_mode):
            snapshot[rel] = ("fifo", None, stat.S_IMODE(st.st_mode))
        else:  # pragma: no cover - selftest never creates other special files
            snapshot[rel] = ("other", None, None)
    return snapshot


def _describe_snapshot_diff(
    expected: Dict[str, Tuple[str, Optional[str], Optional[int]]],
    actual: Dict[str, Tuple[str, Optional[str], Optional[int]]],
) -> str:
    lines = []
    for rel in sorted(set(expected) - set(actual)):
        lines.append(f"missing: {rel!r}")
    for rel in sorted(set(actual) - set(expected)):
        lines.append(f"extra: {rel!r}")
    for rel in sorted(set(expected) & set(actual)):
        if expected[rel] != actual[rel]:
            lines.append(
                f"changed: {rel!r}: expected {expected[rel]!r}, "
                f"got {actual[rel]!r}"
            )
    return "\n  ".join(lines) if lines else "(no differences)"


def run_selftest() -> None:
    """Send two files plus one symlink through a real loopback TCP transfer."""
    print("[selftest] starting RMD1 receiver self-test", flush=True)

    with tempfile.TemporaryDirectory(prefix="rmd1-selftest-") as temp_root:
        source_dir = os.path.join(temp_root, "source")
        sub_dir = os.path.join(source_dir, "sub")
        os.makedirs(sub_dir)
        os.chmod(source_dir, 0o755)
        os.chmod(sub_dir, 0o750)

        file_a = os.path.join(source_dir, "hello.txt")
        data_a = b"hello RMD1 rootfs\n" * 7
        with open(file_a, "wb") as handle:
            handle.write(data_a)
        os.chmod(file_a, 0o640)

        file_b = os.path.join(sub_dir, "blob.bin")
        data_b = bytes(range(256)) * 256  # 64 KiB
        with open(file_b, "wb") as handle:
            handle.write(data_b)
        os.chmod(file_b, 0o600)

        link_path = os.path.join(source_dir, "hello.link")
        link_target = "hello.txt"
        os.symlink(link_target, link_path)
        fifo_path = os.path.join(source_dir, "hello.fifo")
        os.mkfifo(fifo_path, 0o620)

        expected = _snapshot_tree(source_dir)
        expected_payloads = {
            "hello.txt": data_a,
            "sub/blob.bin": data_b,
        }
        print(
            f"[selftest] source tree: {len(expected_payloads)} file(s), "
            f"1 symlink, 1 directory under {source_dir}",
            flush=True,
        )

        records = [
            ("sub", os.lstat(sub_dir).st_mode, b""),
            ("hello.txt", os.lstat(file_a).st_mode, data_a),
            ("sub/blob.bin", os.lstat(file_b).st_mode, data_b),
            (
                "hello.link",
                os.lstat(link_path).st_mode,
                link_target.encode("utf-8"),
            ),
            ("hello.fifo", os.lstat(fifo_path).st_mode, b""),
        ]

        out_base = os.path.join(temp_root, "rootfs_dump")
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(30.0)
        port = server.getsockname()[1]

        outcome: Dict[str, object] = {}

        def _server_thread() -> None:
            try:
                connection, peer = server.accept()
                print(
                    f"[selftest] server accepted {peer[0]}:{peer[1]}",
                    flush=True,
                )
                with connection:
                    connection.settimeout(30.0)
                    with connection.makefile("rb") as reader:
                        outcome["result"] = receive_stream(reader, out_base)
            except BaseException as exc:  # noqa: BLE001 - reported to main thread
                outcome["error"] = exc
                traceback.print_exc()
            finally:
                server.close()

        thread = threading.Thread(
            target=_server_thread, name="rmd1-selftest-server", daemon=True
        )
        thread.start()
        print(
            f"[selftest] client connecting to 127.0.0.1:{port}",
            flush=True,
        )

        try:
            with socket.create_connection(
                ("127.0.0.1", port), timeout=10.0
            ) as client:
                client.sendall(MAGIC)
                for rel, mode, payload in records:
                    encoded_path = rel.encode("utf-8")
                    client.sendall(
                        struct.pack(">HHI", len(encoded_path), mode, len(payload))
                    )
                    client.sendall(encoded_path)
                    if payload:
                        client.sendall(payload)
                client.sendall(END_MARKER)
        except OSError:
            server.close()
            raise

        thread.join(timeout=60.0)
        if thread.is_alive():
            raise AssertionError("selftest server thread did not finish")
        if "error" in outcome:
            raise outcome["error"]  # type: ignore[misc]
        result = outcome.get("result")
        if not isinstance(result, dict):
            raise AssertionError("selftest receiver returned no result")
        print("[selftest] protocol transfer completed", flush=True)

        timestamp = result["timestamp"]
        dump_dir = result["dump_dir"]
        archive_path = result["archive_path"]
        manifest_path = result["manifest_path"]
        if os.path.dirname(dump_dir) != out_base:
            raise AssertionError(
                f"dump dir {dump_dir!r} is not directly under {out_base!r}"
            )
        if os.path.basename(dump_dir) != timestamp:
            raise AssertionError("dump directory is not named by timestamp")
        if archive_path != os.path.join(out_base, timestamp + ".tar.gz"):
            raise AssertionError("unexpected archive path")
        if manifest_path != os.path.join(dump_dir, MANIFEST_NAME):
            raise AssertionError("unexpected manifest path")
        if result["verified_files"] != len(expected_payloads):
            raise AssertionError("receiver did not verify both files")

        actual = _snapshot_tree(dump_dir)
        actual.pop(MANIFEST_NAME, None)
        if actual != expected:
            raise AssertionError(
                "rebuilt tree differs from source:\n  "
                + _describe_snapshot_diff(expected, actual)
            )
        print(
            "[selftest] rebuilt tree matches source "
            "(type, mode, content md5, symlink target)",
            flush=True,
        )

        try:
            with open(manifest_path, "r", encoding="utf-8") as handle:
                manifest = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise AssertionError(f"cannot read manifest: {exc}") from exc
        if manifest.get("format") != "RMD1":
            raise AssertionError("manifest has wrong format marker")
        entries = manifest.get("entries")
        if not isinstance(entries, dict):
            raise AssertionError("manifest has no entries object")
        if set(entries) != set(expected):
            raise AssertionError(
                "manifest entry set differs: "
                f"{sorted(set(entries) ^ set(expected))!r}"
            )
        for rel, (kind, value, perm) in expected.items():
            entry = entries[rel]
            if entry.get("type") != kind:
                raise AssertionError(f"manifest type mismatch for {rel!r}")
            if kind == "file":
                if entry.get("md5") != value:
                    raise AssertionError(f"manifest md5 mismatch for {rel!r}")
                if entry.get("mode") != perm:
                    raise AssertionError(f"manifest mode mismatch for {rel!r}")
                if entry.get("size") != len(expected_payloads[rel]):
                    raise AssertionError(f"manifest size mismatch for {rel!r}")
            elif kind == "dir":
                if entry.get("mode") != perm:
                    raise AssertionError(f"manifest mode mismatch for {rel!r}")
            elif kind == "symlink":
                if entry.get("target") != value:
                    raise AssertionError(
                        f"manifest target mismatch for {rel!r}"
                    )
        if stat.S_IMODE(os.lstat(manifest_path).st_mode) != 0o644:
            raise AssertionError("manifest file mode is not 0o644")
        print("[selftest] manifest md5 entries match source", flush=True)

        if not os.path.isfile(archive_path):
            raise AssertionError("archive was not created")
        with tarfile.open(archive_path, "r:gz") as archive:
            members = {
                member.name.rstrip("/"): member
                for member in archive.getmembers()
            }
            prefix = timestamp + "/"
            wanted = {timestamp, prefix + MANIFEST_NAME}
            wanted.update(prefix + rel for rel in expected)
            if set(members) != wanted:
                raise AssertionError(
                    "archive member set differs: "
                    f"{sorted(set(members) ^ wanted)!r}"
                )
            for rel, (kind, value, perm) in expected.items():
                member = members[prefix + rel]
                if kind == "file":
                    if not member.isfile():
                        raise AssertionError(
                            f"archive member {rel!r} is not a file"
                        )
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        raise AssertionError(
                            f"cannot extract archive member {rel!r}"
                        )
                    digest = _new_md5()
                    with extracted:
                        while True:
                            chunk = extracted.read(READ_CHUNK)
                            if not chunk:
                                break
                            digest.update(chunk)
                    if digest.hexdigest() != value:
                        raise AssertionError(
                            f"archive md5 mismatch for {rel!r}"
                        )
                    if stat.S_IMODE(member.mode) != perm:
                        raise AssertionError(
                            f"archive mode mismatch for {rel!r}"
                        )
                elif kind == "dir":
                    if not member.isdir():
                        raise AssertionError(
                            f"archive member {rel!r} is not a directory"
                        )
                    if stat.S_IMODE(member.mode) != perm:
                        raise AssertionError(
                            f"archive mode mismatch for {rel!r}"
                        )
                elif kind == "symlink":
                    if not member.issym():
                        raise AssertionError(
                            f"archive member {rel!r} is not a symlink"
                        )
                    if member.linkname != value:
                        raise AssertionError(
                            f"archive symlink target mismatch for {rel!r}"
                        )
                elif kind == "fifo":
                    if not member.isfifo():
                        raise AssertionError(
                            f"archive member {rel!r} is not a fifo"
                        )
                    if stat.S_IMODE(member.mode) != perm:
                        raise AssertionError(
                            f"archive mode mismatch for {rel!r}"
                        )
            if stat.S_IMODE(members[prefix + MANIFEST_NAME].mode) != 0o644:
                raise AssertionError("archive manifest mode is not 0o644")
        print(
            "[selftest] archive matches source and contains the manifest",
            flush=True,
        )

        bad_paths = (
            b"",
            b"/etc/passwd",
            b"../etc/passwd",
            b"a/../../b",
            b"a\x00b",
            b"//etc/passwd",
        )
        for bad_path in bad_paths:
            try:
                _normalize_relpath(bad_path)
            except ReceiveError:
                continue
            raise AssertionError(
                f"path validator accepted forbidden path {bad_path!r}"
            )
        normalized, parts = _normalize_relpath(b"./a//b/")
        if (normalized, parts) != ("a/b", ["a", "b"]):
            raise AssertionError("path normalisation of './a//b/' failed")
        print(
            "[selftest] path validation rejects '..' and absolute paths",
            flush=True,
        )

    print("[selftest] PASS", flush=True)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Receive an RMD1 rootfs stream and rebuild it under "
            "rootfs_dump/<timestamp>/ with md5 verification."
        )
    )
    parser.add_argument(
        "--connect", default="192.168.1.50", help="device address"
    )
    parser.add_argument(
        "--token", default="rmdump-shell", help="dump service token"
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"device port (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--out",
        default="rootfs_dump",
        help="output base directory (default: rootfs_dump)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=(
            "socket timeout in seconds; 0 disables it "
            f"(default: {DEFAULT_TIMEOUT:g})"
        ),
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run the loopback protocol/reconstruction self-test and exit",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.selftest:
        try:
            run_selftest()
        except KeyboardInterrupt:
            print("[selftest] interrupted", file=sys.stderr, flush=True)
            return 130
        except Exception:  # noqa: BLE001 - CLI boundary
            traceback.print_exc()
            print("[selftest] FAIL", file=sys.stderr, flush=True)
            return 1
        print("[selftest] exit code 0", flush=True)
        return 0

    try:
        result = fetch_from_device(args.connect, args.port, args.token,
                                   args.out, args.timeout)
    except KeyboardInterrupt:
        print("[recv] interrupted", file=sys.stderr, flush=True)
        return 130
    except ReceiveError as exc:
        print(f"[recv] ERROR: {exc}", file=sys.stderr, flush=True)
        return 1
    except Exception:  # noqa: BLE001 - CLI boundary
        traceback.print_exc()
        print("[recv] FAILED", file=sys.stderr, flush=True)
        return 1

    print(f"[recv] success: {result['dump_dir']}", flush=True)
    print(f"[recv] archive: {result['archive_path']}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
