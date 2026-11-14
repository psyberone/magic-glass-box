from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import stat
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from .path_safety import (
    UnsafePathError,
    UnsafeSymlinkError,
    portable_path_identity,
    validate_repo_path,
    validate_symlink_graph,
    validate_symlink_target,
)

ARCHIVE_CHUNK_BYTES = 1024 * 1024


class WorkerStorageTransportError(RuntimeError):
    """A workspace could not cross the quota-backed worker boundary safely."""


@dataclass(frozen=True)
class _Entry:
    path: Path
    relative: str
    kind: str
    mode: int
    size: int
    target: str | None
    identity: tuple[int, int, int, int]


def _limit(value: object, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise WorkerStorageTransportError(f"worker storage {label} limit is invalid")
    return value


def _root(path: Path, *, empty: bool) -> Path:
    candidate = Path(path).expanduser().absolute()
    try:
        info = candidate.lstat()
    except OSError as exc:
        raise WorkerStorageTransportError(
            "worker storage workspace is unavailable"
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise WorkerStorageTransportError(
            "worker storage workspace must be a directory"
        )
    if empty:
        try:
            if next(candidate.iterdir(), None) is not None:
                raise WorkerStorageTransportError(
                    "worker storage destination must be empty"
                )
        except OSError as exc:
            raise WorkerStorageTransportError(
                "worker storage workspace is unavailable"
            ) from exc
    return candidate


def _safe_path(value: str) -> str:
    try:
        return validate_repo_path(value)
    except UnsafePathError as exc:
        raise WorkerStorageTransportError(
            "worker storage archive path is unsafe"
        ) from exc


def _safe_target(path: str, target: str) -> str:
    try:
        return validate_symlink_target(path, target)
    except UnsafeSymlinkError as exc:
        raise WorkerStorageTransportError(
            "worker storage contains an unsafe symlink"
        ) from exc


def _identity(info: os.stat_result) -> tuple[int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def _scan_workspace(
    root: Path, *, max_bytes: int, max_inodes: int
) -> tuple[list[_Entry], int]:
    pending = [PurePosixPath(".")]
    entries: list[_Entry] = []
    total_bytes = 0
    aliases: dict[tuple[str, ...], str] = {}
    links: dict[PurePosixPath, str] = {}
    try:
        while pending:
            relative_directory = pending.pop()
            directory = (
                root
                if relative_directory.as_posix() == "."
                else root.joinpath(*relative_directory.parts)
            )
            with os.scandir(directory) as iterator:
                children = sorted(iterator, key=lambda item: item.name)
            for child in children:
                relative_path = (
                    PurePosixPath(child.name)
                    if relative_directory.as_posix() == "."
                    else relative_directory / child.name
                )
                relative = _safe_path(relative_path.as_posix())
                alias = portable_path_identity(relative_path)
                previous = aliases.setdefault(alias, relative)
                if previous != relative:
                    raise WorkerStorageTransportError(
                        "worker storage paths contain portable aliases"
                    )
                info = child.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    kind = "directory"
                    mode = 0o755
                    size = 0
                    target = None
                    pending.append(relative_path)
                elif stat.S_ISREG(info.st_mode):
                    kind = "file"
                    mode = 0o755 if info.st_mode & 0o111 else 0o644
                    size = info.st_size
                    target = None
                    total_bytes += size
                    if total_bytes > max_bytes:
                        raise WorkerStorageTransportError(
                            "worker storage content exceeds its byte limit"
                        )
                elif stat.S_ISLNK(info.st_mode):
                    kind = "symlink"
                    mode = 0o777
                    size = 0
                    target = _safe_target(relative, os.readlink(child.path))
                    links[relative_path] = target
                else:
                    raise WorkerStorageTransportError(
                        "worker storage contains an unsupported file type"
                    )
                entries.append(
                    _Entry(
                        path=Path(child.path),
                        relative=relative,
                        kind=kind,
                        mode=mode,
                        size=size,
                        target=target,
                        identity=_identity(info),
                    )
                )
                if len(entries) > max_inodes:
                    raise WorkerStorageTransportError(
                        "worker storage content exceeds its inode limit"
                    )
    except WorkerStorageTransportError:
        raise
    except (OSError, UnicodeError) as exc:
        raise WorkerStorageTransportError(
            "worker storage workspace cannot be enumerated"
        ) from exc
    try:
        validate_symlink_graph(links)
    except UnsafeSymlinkError as exc:
        raise WorkerStorageTransportError(
            "worker storage contains an unsafe symlink"
        ) from exc
    return sorted(entries, key=lambda item: item.relative), total_bytes


def _digest_entry(
    digest: hashlib._Hash,
    *,
    relative: str,
    kind: str,
    mode: int,
    size: int,
    target: str | None,
    content_sha256: str | None,
) -> None:
    fields = (
        relative,
        kind,
        f"{mode:o}",
        str(size),
        "" if target is None else target,
        "" if content_sha256 is None else content_sha256,
    )
    digest.update("\0".join(fields).encode("utf-8") + b"\n")


class _HashingReader:
    def __init__(self, source: BinaryIO, size: int):
        self.source = source
        self.remaining = size
        self.size = size
        self.digest = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        if self.remaining == 0:
            return b""
        requested = self.remaining if size < 0 else min(size, self.remaining)
        if requested == 0:
            return b""
        value = self.source.read(requested)
        if not value:
            raise WorkerStorageTransportError(
                "worker storage file changed while being archived"
            )
        self.remaining -= len(value)
        self.digest.update(value)
        return value


def write_workspace_archive(
    workspace: Path,
    output: BinaryIO,
    *,
    max_bytes: int,
    max_inodes: int,
) -> dict[str, int | str]:
    """Write one deterministic, bounded archive from a stopped workspace."""

    max_bytes = _limit(max_bytes, label="byte")
    max_inodes = _limit(max_inodes, label="inode")
    root = _root(workspace, empty=False)
    entries, total_bytes = _scan_workspace(
        root, max_bytes=max_bytes, max_inodes=max_inodes
    )
    digest = hashlib.sha256()
    try:
        with tarfile.open(
            fileobj=output, mode="w|", format=tarfile.PAX_FORMAT
        ) as archive:
            for entry in entries:
                member = tarfile.TarInfo(entry.relative)
                member.mode = entry.mode
                member.uid = 0
                member.gid = 0
                member.uname = ""
                member.gname = ""
                member.mtime = 0
                if entry.kind == "directory":
                    member.type = tarfile.DIRTYPE
                    archive.addfile(member)
                    content_digest = None
                elif entry.kind == "symlink":
                    member.type = tarfile.SYMTYPE
                    assert entry.target is not None
                    member.linkname = entry.target
                    archive.addfile(member)
                    content_digest = None
                else:
                    member.type = tarfile.REGTYPE
                    member.size = entry.size
                    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                    descriptor = os.open(entry.path, flags)
                    with os.fdopen(descriptor, "rb") as source:
                        opened = os.fstat(source.fileno())
                        if (
                            not stat.S_ISREG(opened.st_mode)
                            or _identity(opened) != entry.identity
                        ):
                            raise WorkerStorageTransportError(
                                "worker storage file changed while being archived"
                            )
                        reader = _HashingReader(source, entry.size)
                        archive.addfile(member, reader)
                        finished = os.fstat(source.fileno())
                        if (
                            reader.remaining != 0
                            or _identity(finished) != entry.identity
                        ):
                            raise WorkerStorageTransportError(
                                "worker storage file changed while being archived"
                            )
                        content_digest = reader.digest.hexdigest()
                _digest_entry(
                    digest,
                    relative=entry.relative,
                    kind=entry.kind,
                    mode=entry.mode,
                    size=entry.size,
                    target=entry.target,
                    content_sha256=content_digest,
                )
    except WorkerStorageTransportError:
        raise
    except (OSError, tarfile.TarError) as exc:
        raise WorkerStorageTransportError(
            "worker storage archive could not be written"
        ) from exc
    return {
        "bytes": total_bytes,
        "inodes": len(entries),
        "sha256": digest.hexdigest(),
    }


def _clear_directory(directory: Path) -> None:
    for child in directory.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()


def extract_workspace_archive(
    source: BinaryIO,
    destination: Path,
    *,
    max_bytes: int,
    max_inodes: int,
) -> dict[str, int | str]:
    """Validate and materialize one archive into an empty private directory."""

    max_bytes = _limit(max_bytes, label="byte")
    max_inodes = _limit(max_inodes, label="inode")
    root = _root(destination, empty=True)
    total_bytes = 0
    path_count = 0
    previous_path: str | None = None
    aliases: dict[tuple[str, ...], str] = {}
    directories: set[PurePosixPath] = set()
    links: dict[PurePosixPath, str] = {}
    pending_links: list[tuple[Path, str]] = []
    digest = hashlib.sha256()
    try:
        with tarfile.open(fileobj=source, mode="r|*") as archive:
            for member in archive:
                relative = _safe_path(member.name)
                if previous_path is not None and relative <= previous_path:
                    raise WorkerStorageTransportError(
                        "worker storage archive paths are duplicated or unsorted"
                    )
                previous_path = relative
                relative_path = PurePosixPath(relative)
                parent = relative_path.parent
                if parent.as_posix() != "." and parent not in directories:
                    raise WorkerStorageTransportError(
                        "worker storage archive has an undeclared parent"
                    )
                alias = portable_path_identity(relative_path)
                previous = aliases.setdefault(alias, relative)
                if previous != relative:
                    raise WorkerStorageTransportError(
                        "worker storage archive paths contain portable aliases"
                    )
                path_count += 1
                if path_count > max_inodes:
                    raise WorkerStorageTransportError(
                        "worker storage archive exceeds its inode limit"
                    )
                target = root.joinpath(*relative_path.parts)
                if member.isdir():
                    target.mkdir(mode=0o700)
                    target.chmod(0o755)
                    directories.add(relative_path)
                    kind = "directory"
                    mode = 0o755
                    size = 0
                    link_target = None
                    content_digest = None
                elif member.isfile():
                    size = member.size
                    if size < 0:
                        raise WorkerStorageTransportError(
                            "worker storage archive file size is invalid"
                        )
                    total_bytes += size
                    if total_bytes > max_bytes:
                        raise WorkerStorageTransportError(
                            "worker storage archive exceeds its byte limit"
                        )
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        raise WorkerStorageTransportError(
                            "worker storage archive file is unavailable"
                        )
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    flags |= getattr(os, "O_NOFOLLOW", 0)
                    descriptor = os.open(target, flags, 0o600)
                    file_digest = hashlib.sha256()
                    remaining = size
                    with os.fdopen(descriptor, "wb") as output:
                        while remaining:
                            chunk = extracted.read(min(ARCHIVE_CHUNK_BYTES, remaining))
                            if not chunk:
                                raise WorkerStorageTransportError(
                                    "worker storage archive file is truncated"
                                )
                            if output.write(chunk) != len(chunk):
                                raise WorkerStorageTransportError(
                                    "worker storage archive write made no progress"
                                )
                            file_digest.update(chunk)
                            remaining -= len(chunk)
                        mode = 0o755 if member.mode & 0o111 else 0o644
                        os.fchmod(output.fileno(), mode)
                    kind = "file"
                    link_target = None
                    content_digest = file_digest.hexdigest()
                elif member.issym():
                    link_target = _safe_target(relative, member.linkname)
                    links[relative_path] = link_target
                    pending_links.append((target, link_target))
                    kind = "symlink"
                    mode = 0o777
                    size = 0
                    content_digest = None
                else:
                    raise WorkerStorageTransportError(
                        "worker storage archive contains an unsupported file type"
                    )
                _digest_entry(
                    digest,
                    relative=relative,
                    kind=kind,
                    mode=mode,
                    size=size,
                    target=link_target,
                    content_sha256=content_digest,
                )
        try:
            validate_symlink_graph(links)
        except UnsafeSymlinkError as exc:
            raise WorkerStorageTransportError(
                "worker storage archive contains an unsafe symlink"
            ) from exc
        for path, target in pending_links:
            path.symlink_to(target)
    except WorkerStorageTransportError:
        _clear_directory(root)
        raise
    except (OSError, tarfile.TarError, EOFError) as exc:
        _clear_directory(root)
        raise WorkerStorageTransportError("worker storage archive is invalid") from exc
    return {
        "bytes": total_bytes,
        "inodes": path_count,
        "sha256": digest.hexdigest(),
    }


def replace_workspace_from_archive(
    source: BinaryIO,
    workspace: Path,
    *,
    max_bytes: int,
    max_inodes: int,
) -> dict[str, int | str]:
    """Validate an export completely, then replace the host workspace once."""

    target = _root(workspace, empty=False)
    parent = target.parent
    staging = Path(tempfile.mkdtemp(prefix=".mgb-storage-stage-", dir=parent))
    os.chmod(staging, 0o700)
    backup = parent / f".mgb-storage-backup-{secrets.token_hex(16)}"
    published = False
    try:
        measurement = extract_workspace_archive(
            source,
            staging,
            max_bytes=max_bytes,
            max_inodes=max_inodes,
        )
        os.replace(target, backup)
        try:
            os.replace(staging, target)
            published = True
        except BaseException:
            os.replace(backup, target)
            raise
        shutil.rmtree(backup)
        return measurement
    except WorkerStorageTransportError:
        raise
    except OSError as exc:
        raise WorkerStorageTransportError(
            "worker storage export could not replace the workspace"
        ) from exc
    finally:
        if not published and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
