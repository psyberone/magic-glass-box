from __future__ import annotations

import argparse
import base64
import binascii
import fcntl
import hashlib
import json
import math
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, BinaryIO, Protocol
from urllib.parse import urlsplit

from .domain import canonical_json
from .gateway import (
    CONTAINER_GATEWAY_RESPONSE_ROOT,
    CONTAINER_GATEWAY_ROOT,
    GATEWAY_FILE_NAMES,
    GATEWAY_PROTOCOL_VERSION,
    GATEWAY_REQUEST_NAME,
    GATEWAY_REQUEST_READY_NAME,
    GATEWAY_RESPONSE_NAME,
    GATEWAY_RESPONSE_READY_NAME,
    MAX_GATEWAY_DELIVERY_BYTES,
    MAX_GATEWAY_MARKER_BYTES,
    MAX_GATEWAY_REQUEST_BYTES,
    MAX_GATEWAY_RESPONSE_BYTES,
    MAX_GATEWAY_SEQUENCE,
    GatewayError,
    decode_gateway_delivery,
    encode_gateway_request_delivery,
)
from .inference import MAX_PROVIDER_RETRY_AFTER_SECONDS
from .worker_storage_transport import (
    WorkerStorageTransportError,
    extract_workspace_archive,
    write_workspace_archive,
)

TRANSPORT_HOST = "127.0.0.1"
TRANSPORT_PORT = 8766
MAX_VENDOR_REQUEST_BYTES = 2 * 1024 * 1024
PROVIDER_GATEWAY_TIMEOUT_SECONDS = 30.0
MAX_PROVIDER_TRANSPORT_CONCURRENCY = 16
PROVIDER_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
OPERATION_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_DEFAULT_GATEWAY_TIMEOUT = object()
WORKER_STORAGE_CONTROL_ROOT = Path("/run/magic-glass-box-storage")
WORKER_STORAGE_WORKSPACE = Path("/workspace")
WORKER_STORAGE_SEED_NAME = "seed.json"
WORKER_STORAGE_STATUS_NAME = "status.json"
WORKER_STORAGE_FINISH_NAME = "finish"
WORKER_STORAGE_POLL_SECONDS = 0.025
MAX_WORKER_STORAGE_MOUNTINFO_BYTES = 1024 * 1024
MAX_WORKER_PROCESS_STATUS_BYTES = 64 * 1024
WORKER_PROCESS_CLEANUP_ROUNDS = 40


class WorkerTransportError(RuntimeError):
    """The worker transport could not safely use its run-scoped gateway."""


class GatewayRequestCommittedError(WorkerTransportError):
    """A gateway request was committed but its authoritative reply was lost."""


class ProviderAmbiguousTransportError(WorkerTransportError):
    """A provider call may have occurred and this bridge must never replay it."""


class ProviderRetryableTransportError(WorkerTransportError):
    """The provider explicitly rejected work until a bounded later time."""

    def __init__(self, *, category: str, retry_after_seconds: int):
        super().__init__("provider invocation is temporarily ineligible")
        self.category = category
        self.retry_after_seconds = retry_after_seconds


class ProviderBudgetTransportError(WorkerTransportError):
    """The run's durable provider budget cannot fund this invocation."""


def _storage_directory(path: Path, *, label: str) -> Path:
    directory = Path(path)
    try:
        info = directory.lstat()
    except OSError as exc:
        raise WorkerTransportError(f"{label} is unavailable") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise WorkerTransportError(f"{label} is unsafe")
    return directory


def _storage_marker(path: Path, value: bytes) -> None:
    lock_path = path.parent / ".control.lock"
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    lock_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    descriptor = -1
    lock_descriptor = -1
    try:
        lock_descriptor = os.open(lock_path, lock_flags, 0o600)
        lock_info = os.fstat(lock_descriptor)
        if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_nlink != 1:
            raise WorkerTransportError("worker storage control lock is unsafe")
        fcntl.flock(lock_descriptor, fcntl.LOCK_EX)
        try:
            path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise WorkerTransportError(
                f"worker storage {path.name.removesuffix('.json')} already exists"
            )
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(temporary, flags, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            output.write(value)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    except WorkerTransportError:
        raise
    except OSError as exc:
        raise WorkerTransportError(
            "worker storage control marker is unavailable"
        ) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass
        if lock_descriptor >= 0:
            fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
            os.close(lock_descriptor)


def _seed_worker_storage(
    source: BinaryIO,
    *,
    workspace: Path = WORKER_STORAGE_WORKSPACE,
    control_root: Path = WORKER_STORAGE_CONTROL_ROOT,
    gateway_root: Path | None = Path(CONTAINER_GATEWAY_ROOT),
    max_bytes: int,
    max_inodes: int,
    uid: int,
    gid: int,
    workspace_writable: bool,
) -> dict[str, int | str]:
    control = _storage_directory(control_root, label="worker storage control root")
    gateway = (
        None
        if gateway_root is None
        else _storage_directory(gateway_root, label="worker gateway mailbox")
    )
    if (control / WORKER_STORAGE_SEED_NAME).exists():
        raise WorkerTransportError("worker storage is already seeded")
    try:
        measurement = extract_workspace_archive(
            source,
            workspace,
            max_bytes=max_bytes,
            max_inodes=max_inodes,
        )
        if gateway is not None:
            if next(gateway.iterdir(), None) is not None:
                raise WorkerTransportError("worker gateway mailbox is not empty")
            for name in sorted(GATEWAY_FILE_NAMES):
                descriptor = os.open(
                    gateway / name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                try:
                    os.fchmod(descriptor, 0o600)
                    os.fchown(descriptor, uid, gid)
                finally:
                    os.close(descriptor)
        workspace_root = Path(workspace)
        paths = [workspace_root, *workspace_root.rglob("*")]
        for path in sorted(paths, key=lambda item: len(item.parts), reverse=True):
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                os.chown(
                    path,
                    uid if workspace_writable else 0,
                    gid if workspace_writable else 0,
                    follow_symlinks=False,
                )
                continue
            os.chown(
                path,
                uid if workspace_writable else 0,
                gid if workspace_writable else 0,
            )
            if workspace_writable:
                continue
            if stat.S_ISDIR(info.st_mode):
                path.chmod(0o555)
            elif stat.S_ISREG(info.st_mode):
                path.chmod(0o555 if info.st_mode & 0o111 else 0o444)
    except WorkerStorageTransportError:
        raise
    except (OSError, TypeError) as exc:
        raise WorkerTransportError("worker storage seed failed") from exc
    _storage_marker(
        control / WORKER_STORAGE_SEED_NAME,
        (canonical_json(measurement) + "\n").encode("ascii"),
    )
    return measurement


def _read_storage_status(control_root: Path) -> int:
    control = _storage_directory(control_root, label="worker storage control root")
    path = control / WORKER_STORAGE_STATUS_NAME
    try:
        raw = _read_file(path, 1024)
    except FileNotFoundError:
        raise
    value = _strict_json(raw, subject="worker storage status", limit=1024)
    if not isinstance(value, dict) or set(value) != {"exit_code"}:
        raise WorkerTransportError("worker storage status is invalid")
    exit_code = value["exit_code"]
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise WorkerTransportError("worker storage status is invalid")
    if not 0 <= exit_code <= 255:
        raise WorkerTransportError("worker storage status is invalid")
    return exit_code


def _await_worker_storage(*, control_root: Path = WORKER_STORAGE_CONTROL_ROOT) -> int:
    while True:
        try:
            return _read_storage_status(control_root)
        except FileNotFoundError:
            time.sleep(WORKER_STORAGE_POLL_SECONDS)


def _export_worker_storage(
    output: BinaryIO,
    *,
    workspace: Path = WORKER_STORAGE_WORKSPACE,
    control_root: Path = WORKER_STORAGE_CONTROL_ROOT,
    max_bytes: int,
    max_inodes: int,
) -> dict[str, int | str]:
    _read_storage_status(control_root)
    if (Path(control_root) / WORKER_STORAGE_FINISH_NAME).exists():
        raise WorkerTransportError("worker storage is already finished")
    try:
        return write_workspace_archive(
            workspace,
            output,
            max_bytes=max_bytes,
            max_inodes=max_inodes,
        )
    except WorkerStorageTransportError as exc:
        raise WorkerTransportError("worker storage export failed") from exc


def _finish_worker_storage(*, control_root: Path = WORKER_STORAGE_CONTROL_ROOT) -> None:
    control = _storage_directory(control_root, label="worker storage control root")
    _read_storage_status(control)
    if (control / WORKER_STORAGE_FINISH_NAME).exists():
        raise WorkerTransportError("worker storage is already finished")
    _storage_marker(control / WORKER_STORAGE_FINISH_NAME, b"finished\n")


def _drop_worker_identity(uid: int, gid: int) -> None:
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)


def _bounded_binary_read(path: Path, limit: int, *, label: str) -> bytes:
    try:
        with Path(path).open("rb") as source:
            value = source.read(limit + 1)
    except OSError as exc:
        raise WorkerTransportError(f"{label} is unavailable") from exc
    if len(value) > limit:
        raise WorkerTransportError(f"{label} exceeds its size limit")
    return value


def _mountinfo_path(value: str) -> str:
    return (
        value.replace(r"\040", " ")
        .replace(r"\011", "\t")
        .replace(r"\012", "\n")
        .replace(r"\134", "\\")
    )


def _storage_mount_evidence(
    path: Path,
    *,
    max_bytes: int,
    max_inodes: int,
    mountinfo: bytes,
) -> dict[str, int | str]:
    filesystem: str | None = None
    mounted_path = str(Path(path))
    try:
        text = mountinfo.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WorkerTransportError("worker storage mount evidence is invalid") from exc
    for line in text.splitlines():
        before, separator, after = line.partition(" - ")
        fields = before.split()
        details = after.split()
        if (
            separator
            and len(fields) >= 5
            and details
            and _mountinfo_path(fields[4]) == mounted_path
        ):
            filesystem = details[0]
            break
    if filesystem != "tmpfs":
        raise WorkerTransportError("worker storage is not backed by an exact tmpfs")
    try:
        info = os.statvfs(path)
    except OSError as exc:
        raise WorkerTransportError(
            "worker storage kernel limits are unavailable"
        ) from exc
    mounted_bytes = info.f_frsize * info.f_blocks
    if mounted_bytes != max_bytes:
        raise WorkerTransportError("worker storage tmpfs byte limit does not match")
    if info.f_files != max_inodes:
        raise WorkerTransportError("worker storage tmpfs inode limit does not match")
    return {
        "filesystem": filesystem,
        "max_bytes": mounted_bytes,
        "max_inodes": info.f_files,
    }


def _worker_storage_enforcement_evidence(
    *,
    workspace: Path = WORKER_STORAGE_WORKSPACE,
    gateway_root: Path | None = None,
    workspace_bytes: int,
    workspace_inodes: int,
    gateway_bytes: int,
    gateway_inodes: int,
    mountinfo_path: Path = Path("/proc/self/mountinfo"),
) -> dict[str, object]:
    for value, label in (
        (workspace_bytes, "workspace byte"),
        (workspace_inodes, "workspace inode"),
        (gateway_bytes, "gateway byte"),
        (gateway_inodes, "gateway inode"),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise WorkerTransportError(f"worker storage {label} limit is invalid")
    if workspace_bytes == 0 or workspace_inodes == 0:
        raise WorkerTransportError("worker storage workspace limit is unavailable")
    if (gateway_root is None) != (gateway_bytes == 0 and gateway_inodes == 0):
        raise WorkerTransportError("worker storage gateway limits are inconsistent")
    if gateway_root is not None and (gateway_bytes == 0 or gateway_inodes == 0):
        raise WorkerTransportError("worker storage gateway limit is unavailable")
    mountinfo = _bounded_binary_read(
        mountinfo_path,
        MAX_WORKER_STORAGE_MOUNTINFO_BYTES,
        label="worker storage mount evidence",
    )
    workspace_evidence = _storage_mount_evidence(
        workspace,
        max_bytes=workspace_bytes,
        max_inodes=workspace_inodes,
        mountinfo=mountinfo,
    )
    gateway_evidence = (
        None
        if gateway_root is None
        else _storage_mount_evidence(
            gateway_root,
            max_bytes=gateway_bytes,
            max_inodes=gateway_inodes,
            mountinfo=mountinfo,
        )
    )
    return {
        "workspace": workspace_evidence,
        "gateway_request": gateway_evidence,
    }


def _worker_process_ids(
    uid: int, *, proc_root: Path = Path("/proc")
) -> tuple[int, ...]:
    if isinstance(uid, bool) or not isinstance(uid, int) or uid <= 0:
        raise WorkerTransportError("worker storage identity is invalid")
    try:
        entries = tuple(Path(proc_root).iterdir())
    except OSError as exc:
        raise WorkerTransportError("worker process inventory is unavailable") from exc
    processes: list[int] = []
    for entry in entries:
        if not entry.name.isascii() or not entry.name.isdecimal():
            continue
        pid = int(entry.name)
        if pid == os.getpid():
            continue
        try:
            raw = _bounded_binary_read(
                entry / "status",
                MAX_WORKER_PROCESS_STATUS_BYTES,
                label="worker process status",
            )
        except WorkerTransportError as exc:
            if not entry.exists():
                continue
            raise exc
        try:
            lines = raw.decode("utf-8").splitlines()
            state = next(line for line in lines if line.startswith("State:"))
            uid_line = next(line for line in lines if line.startswith("Uid:"))
            process_uids = tuple(int(value) for value in uid_line.split()[1:])
        except (StopIteration, UnicodeDecodeError, ValueError) as exc:
            raise WorkerTransportError("worker process status is invalid") from exc
        if len(process_uids) != 4:
            raise WorkerTransportError("worker process status is invalid")
        if "Z" not in state.split()[1:2] and uid in process_uids:
            processes.append(pid)
    return tuple(sorted(processes))


def _stop_worker_processes(uid: int) -> None:
    for round_number in range(WORKER_PROCESS_CLEANUP_ROUNDS):
        processes = _worker_process_ids(uid)
        if not processes:
            return
        for pid in processes:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                continue
            except OSError as exc:
                raise WorkerTransportError(
                    "worker descendant could not be stopped"
                ) from exc
        if round_number + 1 < WORKER_PROCESS_CLEANUP_ROUNDS:
            time.sleep(WORKER_STORAGE_POLL_SECONDS)
    raise WorkerTransportError("worker descendants did not stop")


def _supervise_worker_storage(
    command: list[str],
    *,
    uid: int,
    gid: int,
    control_root: Path = WORKER_STORAGE_CONTROL_ROOT,
    workspace: Path = WORKER_STORAGE_WORKSPACE,
) -> int:
    if not command:
        raise WorkerTransportError("worker storage command is missing")
    if (
        isinstance(uid, bool)
        or not isinstance(uid, int)
        or uid <= 0
        or isinstance(gid, bool)
        or not isinstance(gid, int)
        or gid <= 0
    ):
        raise WorkerTransportError("worker storage identity is invalid")
    control = _storage_directory(control_root, label="worker storage control root")
    while not (control / WORKER_STORAGE_SEED_NAME).exists():
        time.sleep(WORKER_STORAGE_POLL_SECONDS)
    try:
        completed = subprocess.run(  # noqa: S603 - operator-pinned runtime command
            command,
            cwd=workspace,
            stdin=subprocess.DEVNULL,
            check=False,
            start_new_session=True,
            preexec_fn=lambda: _drop_worker_identity(uid, gid),
        )
    except OSError as exc:
        raise WorkerTransportError("worker storage command could not start") from exc
    _stop_worker_processes(uid)
    exit_code = completed.returncode
    if exit_code < 0:
        exit_code = min(255, 128 + abs(exit_code))
    if not 0 <= exit_code <= 255:
        raise WorkerTransportError("worker storage command exit code is invalid")
    status = {"exit_code": exit_code}
    _storage_marker(
        control / WORKER_STORAGE_STATUS_NAME,
        (canonical_json(status) + "\n").encode("ascii"),
    )
    while not (control / WORKER_STORAGE_FINISH_NAME).exists():
        time.sleep(WORKER_STORAGE_POLL_SECONDS)
    return exit_code


def _read_worker_gateway_commit(
    *, gateway_root: Path = Path(CONTAINER_GATEWAY_ROOT)
) -> bytes | None:
    gateway = _storage_directory(gateway_root, label="worker gateway mailbox")
    marker = _read_file(gateway / GATEWAY_REQUEST_READY_NAME, MAX_GATEWAY_MARKER_BYTES)
    if not marker:
        return None
    request = _read_file(gateway / GATEWAY_REQUEST_NAME, MAX_GATEWAY_REQUEST_BYTES)
    try:
        return encode_gateway_request_delivery(request, marker)
    except GatewayError as exc:
        raise WorkerTransportError("worker gateway request frame is invalid") from exc


def _relay_worker_gateway_requests(
    output: BinaryIO,
    *,
    gateway_root: Path = Path(CONTAINER_GATEWAY_ROOT),
    control_root: Path = WORKER_STORAGE_CONTROL_ROOT,
) -> None:
    control = _storage_directory(control_root, label="worker storage control root")
    last_frame: bytes | None = None
    while not (control / WORKER_STORAGE_STATUS_NAME).exists():
        frame = _read_worker_gateway_commit(gateway_root=gateway_root)
        if frame is not None and frame != last_frame:
            try:
                output.write(base64.b64encode(frame) + b"\n")
                output.flush()
            except (AttributeError, OSError) as exc:
                raise WorkerTransportError(
                    "worker gateway request relay is unavailable"
                ) from exc
            last_frame = frame
        time.sleep(WORKER_STORAGE_POLL_SECONDS)


class GatewayClient(Protocol):
    def exchange(
        self,
        operation: str,
        payload: dict[str, Any],
        *,
        timeout: float = PROVIDER_GATEWAY_TIMEOUT_SECONDS,
    ) -> dict[str, Any]: ...


def _has_field_provenance(
    response: Mapping[str, Any],
    *,
    path: str,
    source: str,
    trust_class: str,
) -> bool:
    labels = response.get("field_provenance")
    if not isinstance(labels, list) or not 1 <= len(labels) <= 64:
        return False
    expected = {"path": path, "source": source, "trust_class": trust_class}
    for item in labels:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "source", "trust_class"}
            or any(not isinstance(value, str) for value in item.values())
            or any(len(value.encode("utf-8")) > 128 for value in item.values())
        ):
            return False
    return expected in labels


def _strict_json(raw: bytes, *, subject: str, limit: int) -> Any:
    if not raw or len(raw) > limit:
        raise WorkerTransportError(f"{subject} exceeds its size limit")
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise WorkerTransportError(f"{subject} is invalid JSON") from exc

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise WorkerTransportError(f"{subject} is invalid JSON")
            value[key] = item
        return value

    def reject_constant(_value: str) -> None:
        raise WorkerTransportError(f"{subject} is invalid JSON")

    def finite_float(value: str) -> float:
        parsed = float(value)
        if not math.isfinite(parsed):
            raise WorkerTransportError(f"{subject} is invalid JSON")
        return parsed

    try:
        return json.loads(
            text,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
            parse_float=finite_float,
        )
    except WorkerTransportError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise WorkerTransportError(f"{subject} is invalid JSON") from exc


def _safe_file(path: Path, flags: int) -> int:
    try:
        descriptor = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise WorkerTransportError("gateway mailbox is unavailable or unsafe") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise WorkerTransportError("gateway mailbox contains an unsafe file")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _read_file(path: Path, limit: int) -> bytes:
    descriptor = _safe_file(path, os.O_RDONLY)
    try:
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            value = stream.read(limit + 1)
    finally:
        os.close(descriptor)
    if len(value) > limit:
        raise WorkerTransportError("gateway mailbox response exceeds its size limit")
    return value


def _read_delivery_file(path: Path, limit: int, *, owner_uid: int) -> bytes:
    try:
        directory_info = path.parent.lstat()
    except OSError as exc:
        if isinstance(exc, FileNotFoundError):
            raise
        raise WorkerTransportError("gateway response mailbox is unavailable") from exc
    if (
        stat.S_ISLNK(directory_info.st_mode)
        or not stat.S_ISDIR(directory_info.st_mode)
        or directory_info.st_uid != owner_uid
        or directory_info.st_mode & 0o777 != 0o755
    ):
        raise WorkerTransportError("gateway response mailbox is unsafe")
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise WorkerTransportError("gateway response mailbox is unavailable") from exc
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != owner_uid
            or info.st_mode & 0o777 != 0o644
        ):
            raise WorkerTransportError(
                "gateway response mailbox contains an unsafe file"
            )
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            value = stream.read(limit + 1)
    finally:
        os.close(descriptor)
    if len(value) > limit:
        raise WorkerTransportError("gateway mailbox response exceeds its size limit")
    return value


def _write_descriptor(descriptor: int, value: bytes) -> None:
    os.ftruncate(descriptor, 0)
    os.lseek(descriptor, 0, os.SEEK_SET)
    offset = 0
    while offset < len(value):
        written = os.write(descriptor, value[offset:])
        if written <= 0:
            raise WorkerTransportError("gateway mailbox write failed")
        offset += written
    os.fsync(descriptor)


def _write_file(path: Path, value: bytes) -> None:
    descriptor = _safe_file(path, os.O_WRONLY)
    try:
        _write_descriptor(descriptor, value)
    finally:
        os.close(descriptor)


def _acquire_file_lock(descriptor: int, *, deadline: float) -> None:
    while True:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WorkerTransportError("gateway mailbox lock timed out") from None
            time.sleep(min(0.01, remaining))
        except OSError as exc:
            raise WorkerTransportError("gateway mailbox lock is unavailable") from exc


@dataclass(frozen=True)
class _Marker:
    sequence: int
    size: int
    sha256: str

    @classmethod
    def decode(cls, raw: bytes, *, allow_empty: bool = False) -> _Marker | None:
        if allow_empty and not raw:
            return None
        value = _strict_json(
            raw,
            subject="gateway mailbox marker",
            limit=MAX_GATEWAY_MARKER_BYTES,
        )
        if not isinstance(value, dict) or set(value) != {
            "sequence",
            "sha256",
            "size",
        }:
            raise WorkerTransportError("gateway mailbox marker is invalid")
        sequence = value["sequence"]
        size = value["size"]
        digest = value["sha256"]
        if (
            isinstance(sequence, bool)
            or not isinstance(sequence, int)
            or not 1 <= sequence <= MAX_GATEWAY_SEQUENCE
            or isinstance(size, bool)
            or not isinstance(size, int)
            or not 1 <= size <= MAX_GATEWAY_RESPONSE_BYTES
            or not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        ):
            raise WorkerTransportError("gateway mailbox marker is invalid")
        return cls(sequence, size, digest)

    def encode(self) -> bytes:
        return (
            canonical_json(
                {
                    "sequence": self.sequence,
                    "sha256": self.sha256,
                    "size": self.size,
                }
            )
            + "\n"
        ).encode("ascii")


def _delivery_file(path: Path, value: bytes, *, owner_uid: int) -> None:
    existed = path.exists()
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o644,
        )
    except OSError as exc:
        raise WorkerTransportError("gateway delivery mailbox is unavailable") from exc
    try:
        if not existed:
            os.fchmod(descriptor, 0o644)
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != owner_uid
            or info.st_mode & 0o777 != 0o644
        ):
            raise WorkerTransportError("gateway delivery mailbox is unsafe")
        _write_descriptor(descriptor, value)
    finally:
        os.close(descriptor)


def _install_gateway_delivery(
    frame: bytes,
    *,
    directory: Path = Path(CONTAINER_GATEWAY_RESPONSE_ROOT),
    owner_uid: int = 0,
) -> None:
    """Install one verified host response in a container-local mailbox."""
    if isinstance(owner_uid, bool) or not isinstance(owner_uid, int) or owner_uid < 0:
        raise WorkerTransportError("gateway delivery owner is invalid")
    try:
        response, marker_raw = decode_gateway_delivery(frame)
        marker = _Marker.decode(marker_raw)
    except (GatewayError, WorkerTransportError) as exc:
        raise WorkerTransportError("gateway delivery frame is invalid") from exc
    assert marker is not None
    if (
        len(response) != marker.size
        or hashlib.sha256(response).hexdigest() != marker.sha256
    ):
        raise WorkerTransportError("gateway delivery frame is invalid")
    directory = Path(directory)
    try:
        directory.mkdir(mode=0o755)
        os.chmod(directory, 0o755)  # noqa: S103 - root-owned, worker-readable mailbox
    except FileExistsError:
        pass
    except OSError as exc:
        raise WorkerTransportError("gateway delivery mailbox is unavailable") from exc
    try:
        info = directory.lstat()
    except OSError as exc:
        raise WorkerTransportError("gateway delivery mailbox is unavailable") from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != owner_uid
        or info.st_mode & 0o777 != 0o755
    ):
        raise WorkerTransportError("gateway delivery mailbox is unsafe")
    _delivery_file(directory / GATEWAY_RESPONSE_NAME, response, owner_uid=owner_uid)
    _delivery_file(
        directory / GATEWAY_RESPONSE_READY_NAME,
        marker_raw,
        owner_uid=owner_uid,
    )


class FileGatewayClient:
    """Serialize committed-file exchanges across worker processes."""

    def __init__(
        self,
        directory: Path,
        *,
        timeout: float = PROVIDER_GATEWAY_TIMEOUT_SECONDS,
        response_directory: Path | None = None,
        response_owner_uid: int = 0,
    ):
        self.directory = Path(directory)
        self.response_directory = (
            self.directory if response_directory is None else Path(response_directory)
        )
        self._split_response_mailbox = response_directory is not None
        if (
            isinstance(response_owner_uid, bool)
            or not isinstance(response_owner_uid, int)
            or response_owner_uid < 0
        ):
            raise WorkerTransportError("gateway response mailbox owner is invalid")
        self.response_owner_uid = response_owner_uid
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0.1 <= timeout <= 300
        ):
            raise WorkerTransportError("gateway timeout is invalid")
        self.timeout = float(timeout)
        try:
            info = self.directory.lstat()
            names = {path.name for path in self.directory.iterdir()}
        except OSError as exc:
            raise WorkerTransportError("gateway mailbox is unavailable") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise WorkerTransportError("gateway mailbox is unsafe")
        if names != GATEWAY_FILE_NAMES:
            raise WorkerTransportError("gateway mailbox has an invalid shape")
        for name in GATEWAY_FILE_NAMES:
            descriptor = _safe_file(self.directory / name, os.O_RDONLY)
            os.close(descriptor)

    def _read_response_file(self, name: str, limit: int) -> bytes:
        path = self.response_directory / name
        if not self._split_response_mailbox:
            return _read_file(path, limit)
        return _read_delivery_file(path, limit, owner_uid=self.response_owner_uid)

    def _next_sequence(self) -> int:
        markers = []
        for name in (GATEWAY_REQUEST_READY_NAME, GATEWAY_RESPONSE_READY_NAME):
            try:
                raw = (
                    _read_file(self.directory / name, MAX_GATEWAY_MARKER_BYTES)
                    if name == GATEWAY_REQUEST_READY_NAME
                    else self._read_response_file(name, MAX_GATEWAY_MARKER_BYTES)
                )
            except FileNotFoundError:
                raw = b""
            marker = _Marker.decode(raw, allow_empty=True)
            if marker is not None:
                markers.append(marker.sequence)
        sequence = max(markers, default=0) + 1
        if sequence > MAX_GATEWAY_SEQUENCE:
            raise WorkerTransportError("gateway mailbox sequence is exhausted")
        return sequence

    def exchange(
        self,
        operation: str,
        payload: dict[str, Any],
        *,
        timeout: float | object = _DEFAULT_GATEWAY_TIMEOUT,
    ) -> dict[str, Any]:
        if not isinstance(operation, str) or OPERATION_RE.fullmatch(operation) is None:
            raise WorkerTransportError("gateway operation is invalid")
        if not isinstance(payload, dict):
            raise WorkerTransportError("gateway payload must be an object")
        effective_timeout = (
            self.timeout if timeout is _DEFAULT_GATEWAY_TIMEOUT else timeout
        )
        if (
            isinstance(effective_timeout, bool)
            or not isinstance(effective_timeout, (int, float))
            or not 0.1 <= effective_timeout <= 300
        ):
            raise WorkerTransportError("gateway timeout is invalid")
        request_path = self.directory / GATEWAY_REQUEST_NAME
        deadline = time.monotonic() + float(effective_timeout)
        descriptor = _safe_file(request_path, os.O_RDWR)
        locked = False
        try:
            _acquire_file_lock(descriptor, deadline=deadline)
            locked = True
            sequence = self._next_sequence()
            request_id = "worker-" + uuid.uuid4().hex
            raw = (
                canonical_json(
                    {
                        "version": GATEWAY_PROTOCOL_VERSION,
                        "request_id": request_id,
                        "operation": operation,
                        "payload": payload,
                    }
                )
                + "\n"
            ).encode("utf-8")
            if len(raw) > MAX_GATEWAY_REQUEST_BYTES:
                raise WorkerTransportError("gateway request exceeds its size limit")
            _write_descriptor(descriptor, raw)
            marker = _Marker(
                sequence,
                len(raw),
                hashlib.sha256(raw).hexdigest(),
            )
            _write_file(
                self.directory / GATEWAY_REQUEST_READY_NAME,
                marker.encode(),
            )
            try:
                response = self._wait_response(
                    sequence,
                    request_id,
                    float(effective_timeout),
                    allow_progress=operation == "provider.invoke",
                    initial_deadline=deadline,
                )
            except WorkerTransportError as exc:
                raise GatewayRequestCommittedError(
                    "gateway request outcome is ambiguous"
                ) from exc
        finally:
            try:
                if locked:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)
        return response

    def _wait_response(
        self,
        sequence: int,
        request_id: str,
        timeout: float,
        *,
        allow_progress: bool,
        initial_deadline: float | None = None,
    ) -> dict[str, Any]:
        deadline = (
            time.monotonic() + timeout if initial_deadline is None else initial_deadline
        )
        last_heartbeat = 0
        while time.monotonic() < deadline:
            try:
                ready_raw = self._read_response_file(
                    GATEWAY_RESPONSE_READY_NAME,
                    MAX_GATEWAY_MARKER_BYTES,
                )
            except FileNotFoundError:
                time.sleep(0.01)
                continue
            try:
                marker = _Marker.decode(ready_raw, allow_empty=True)
            except WorkerTransportError:
                marker = None
            if marker is None or marker.sequence != sequence:
                time.sleep(0.01)
                continue
            try:
                raw = self._read_response_file(
                    GATEWAY_RESPONSE_NAME,
                    MAX_GATEWAY_RESPONSE_BYTES,
                )
            except FileNotFoundError:
                time.sleep(0.01)
                continue
            if (
                len(raw) != marker.size
                or hashlib.sha256(raw).hexdigest() != marker.sha256
            ):
                time.sleep(0.01)
                continue
            value = _strict_json(
                raw,
                subject="gateway response",
                limit=MAX_GATEWAY_RESPONSE_BYTES,
            )
            if isinstance(value, dict) and value.get("pending") is True:
                heartbeat = value.get("heartbeat")
                if (
                    not allow_progress
                    or set(value) != {"heartbeat", "pending", "request_id", "version"}
                    or value.get("version") != GATEWAY_PROTOCOL_VERSION
                    or value.get("request_id") != request_id
                    or isinstance(heartbeat, bool)
                    or not isinstance(heartbeat, int)
                    or not 1 <= heartbeat <= MAX_GATEWAY_SEQUENCE
                    or heartbeat < last_heartbeat
                ):
                    raise WorkerTransportError("gateway returned an invalid response")
                if heartbeat > last_heartbeat:
                    last_heartbeat = heartbeat
                    deadline = time.monotonic() + timeout
                time.sleep(0.01)
                continue
            if (
                not isinstance(value, dict)
                or value.get("version") != GATEWAY_PROTOCOL_VERSION
                or value.get("request_id") != request_id
                or not isinstance(value.get("ok"), bool)
            ):
                raise WorkerTransportError("gateway returned an invalid response")
            return value
        raise WorkerTransportError("gateway response timed out")


@dataclass(frozen=True)
class ProviderHTTPResponse:
    status_code: int
    content_type: str
    body: bytes


class ProviderHTTPTransport:
    ROUTES = {
        "openai-responses": "/v1/responses",
        "anthropic-messages": "/v1/messages",
    }
    HEADERS = {
        "openai-responses": ("openai-beta", "x-codex-beta-features"),
        "anthropic-messages": ("anthropic-beta", "anthropic-version"),
    }

    def __init__(self, gateway: GatewayClient, *, dialect: str, grant: str):
        if dialect not in self.ROUTES:
            raise WorkerTransportError("provider dialect is unavailable")
        if not isinstance(grant, str) or PROVIDER_NAME_RE.fullmatch(grant) is None:
            raise WorkerTransportError("provider grant is invalid")
        if grant == "krab":
            raise WorkerTransportError("provider grant is invalid")
        self.gateway = gateway
        self.dialect = dialect
        self.grant = grant
        self._invoke_lock = threading.Lock()
        self._ambiguous = False

    def invoke(
        self,
        target: str,
        raw: bytes,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> ProviderHTTPResponse:
        with self._invoke_lock:
            if self._ambiguous:
                raise ProviderAmbiguousTransportError(
                    "provider invocation outcome is ambiguous"
                )
            try:
                return self._invoke_once(target, raw, headers=headers)
            except GatewayRequestCommittedError as exc:
                self._ambiguous = True
                raise ProviderAmbiguousTransportError(
                    "provider invocation outcome is ambiguous"
                ) from exc
            except ProviderAmbiguousTransportError:
                self._ambiguous = True
                raise

    def _invoke_once(
        self,
        target: str,
        raw: bytes,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> ProviderHTTPResponse:
        parsed = urlsplit(target)
        if (
            parsed.scheme
            or parsed.netloc
            or parsed.path != self.ROUTES[self.dialect]
            or parsed.fragment
            or (self.dialect == "openai-responses" and parsed.query)
            or (
                self.dialect == "anthropic-messages"
                and parsed.query not in {"", "beta=true"}
            )
        ):
            raise WorkerTransportError("provider route is not allowed")
        value = _strict_json(
            raw,
            subject="provider request JSON",
            limit=MAX_VENDOR_REQUEST_BYTES,
        )
        if not isinstance(value, dict):
            raise WorkerTransportError("provider request must be an object")
        model = value.pop("model", None)
        if not isinstance(model, str) or not model or len(model.encode()) > 256:
            raise WorkerTransportError("provider request model is invalid")
        if value.get("stream") is not True:
            raise WorkerTransportError("provider request must use streaming")
        forwarded_headers: dict[str, str] = {}
        if headers is not None:
            allowed_headers = self.HEADERS[self.dialect]
            for raw_name, header in headers.items():
                if not isinstance(raw_name, str):
                    continue
                name = raw_name.lower()
                if name not in allowed_headers:
                    continue
                if (
                    name in forwarded_headers
                    or not isinstance(header, str)
                    or not header
                    or len(header) > 8192
                    or any(not 0x20 <= ord(character) <= 0x7E for character in header)
                ):
                    raise WorkerTransportError("provider protocol header is invalid")
                forwarded_headers[name] = header
        response = self.gateway.exchange(
            "provider.invoke",
            {
                "grant": self.grant,
                "request": {
                    "protocol": self.dialect,
                    "body": value,
                    "headers": forwarded_headers,
                },
            },
            timeout=PROVIDER_GATEWAY_TIMEOUT_SECONDS,
        )
        if not isinstance(response, dict) or not isinstance(response.get("ok"), bool):
            raise ProviderAmbiguousTransportError(
                "provider gateway returned an invalid response"
            )
        if response["ok"] is False:
            error = response.get("error")
            if isinstance(error, dict) and error.get("code") == "ambiguous":
                raise ProviderAmbiguousTransportError(
                    "provider invocation outcome is ambiguous"
                )
            if not isinstance(error, dict) or not isinstance(error.get("code"), str):
                raise ProviderAmbiguousTransportError(
                    "provider gateway returned an invalid response"
                )
            if error["code"] == "budget_exhausted":
                raise ProviderBudgetTransportError("provider budget is exhausted")
            if error["code"] in {"quota_exhausted", "rate_limited"}:
                retry_after_seconds = error.get("retry_after_seconds")
                if (
                    isinstance(retry_after_seconds, bool)
                    or not isinstance(retry_after_seconds, int)
                    or not 1 <= retry_after_seconds <= MAX_PROVIDER_RETRY_AFTER_SECONDS
                ):
                    raise ProviderAmbiguousTransportError(
                        "provider gateway returned an invalid response"
                    )
                raise ProviderRetryableTransportError(
                    category=error["code"],
                    retry_after_seconds=retry_after_seconds,
                )
            raise WorkerTransportError("provider gateway denied the request")
        if not _has_field_provenance(
            response,
            path="/result/untrusted_response",
            source="provider_response",
            trust_class="untrusted_content",
        ):
            raise ProviderAmbiguousTransportError(
                "provider gateway returned an invalid response"
            )
        result = response.get("result")
        if not isinstance(result, dict):
            raise ProviderAmbiguousTransportError(
                "provider gateway returned an invalid response"
            )
        accepted = {
            "grant_name",
            "invocation_id",
            "model",
            "provider",
            "request_bytes",
            "response_bytes",
            "status_code",
            "untrusted_response",
        }
        status_code = result.get("status_code")
        upstream = result.get("untrusted_response")
        if (
            set(result) != accepted
            or result.get("grant_name") != self.grant
            or isinstance(status_code, bool)
            or not isinstance(status_code, int)
            or not 200 <= status_code < 300
            or not isinstance(upstream, dict)
            or set(upstream) != {"body", "content_type", "protocol"}
            or upstream.get("protocol") != self.dialect
        ):
            raise ProviderAmbiguousTransportError(
                "provider gateway returned an invalid response"
            )
        content_type = upstream.get("content_type")
        body = upstream.get("body")
        if (
            not isinstance(content_type, str)
            or content_type.split(";", 1)[0].strip().lower() != "text/event-stream"
            or not isinstance(body, str)
            or not body
        ):
            raise ProviderAmbiguousTransportError(
                "provider gateway returned an invalid response"
            )
        return ProviderHTTPResponse(status_code, content_type, body.encode("utf-8"))


class _TransportServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        transport: ProviderHTTPTransport,
        *,
        max_concurrency: int = MAX_PROVIDER_TRANSPORT_CONCURRENCY,
    ):
        if (
            isinstance(max_concurrency, bool)
            or not isinstance(max_concurrency, int)
            or not 1 <= max_concurrency <= MAX_PROVIDER_TRANSPORT_CONCURRENCY
        ):
            raise WorkerTransportError("provider transport concurrency is invalid")
        self.transport = transport
        self._client_slots = threading.BoundedSemaphore(max_concurrency)
        super().__init__(address, _TransportHandler)

    def process_request(  # type: ignore[override]
        self,
        request: socket.socket,
        client_address: tuple[str, int],
    ) -> None:
        if not self._client_slots.acquire(blocking=False):
            with suppress(OSError):
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\n"
                    b"Cache-Control: no-store\r\n"
                    b"Connection: close\r\n"
                    b"Retry-After: 1\r\n\r\n"
                )
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._client_slots.release()
            raise

    def process_request_thread(  # type: ignore[override]
        self,
        request: socket.socket,
        client_address: tuple[str, int],
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._client_slots.release()


class _TransportHandler(BaseHTTPRequestHandler):
    server: _TransportServer
    timeout = 5.0

    def do_POST(self) -> None:  # noqa: N802
        declared = self.headers.get("Content-Length")
        content_type = self.headers.get("Content-Type", "")
        media_type = content_type.split(";", 1)[0].strip().lower()
        if (
            self.headers.get("Transfer-Encoding") is not None
            or not declared
            or not declared.isascii()
            or not declared.isdecimal()
            or media_type != "application/json"
        ):
            self._failure(400)
            return
        size = int(declared)
        if not 1 <= size <= MAX_VENDOR_REQUEST_BYTES:
            self._failure(413)
            return
        raw = self.rfile.read(size)
        if len(raw) != size:
            self._failure(400)
            return
        try:
            response = self.server.transport.invoke(
                self.path,
                raw,
                headers=self.headers,
            )
        except ProviderAmbiguousTransportError:
            self._failure(409)
            return
        except ProviderRetryableTransportError as exc:
            self._failure(429, retry_after_seconds=exc.retry_after_seconds)
            return
        except ProviderBudgetTransportError:
            self._failure(402)
            return
        except WorkerTransportError:
            self._failure(502)
            return
        self.send_response(response.status_code)
        self.send_header("Content-Type", response.content_type)
        self.send_header("Content-Length", str(len(response.body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response.body)

    def _failure(
        self, status_code: int, *, retry_after_seconds: int | None = None
    ) -> None:
        message = "Magic Glass Box provider transport rejected the request"
        if self.server.transport.dialect == "anthropic-messages":
            error_type = "rate_limit_error" if status_code == 429 else "api_error"
            value = {
                "type": "error",
                "error": {"type": error_type, "message": message},
            }
        else:
            error_type = (
                "rate_limit_error" if status_code == 429 else "invalid_request_error"
            )
            value = {"error": {"type": error_type, "message": message}}
        raw = canonical_json(value).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        if retry_after_seconds is not None:
            self.send_header("Retry-After", str(retry_after_seconds))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, _format: str, *args: object) -> None:
        return


def _gateway_from_environment() -> FileGatewayClient:
    value = os.environ.get("MAGIC_GLASS_BOX_GATEWAY_DIR")
    if not value:
        raise WorkerTransportError("gateway mailbox environment is unavailable")
    response_value = os.environ.get("MAGIC_GLASS_BOX_GATEWAY_RESPONSE_DIR")
    return FileGatewayClient(
        Path(value),
        response_directory=None if not response_value else Path(response_value),
    )


def _mailbox_deliver() -> int:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise WorkerTransportError("gateway delivery requires container root")
    encoded_limit = 4 * ((MAX_GATEWAY_DELIVERY_BYTES + 2) // 3)
    encoded = sys.stdin.buffer.read(encoded_limit + 1)
    if not encoded or len(encoded) > encoded_limit:
        raise WorkerTransportError("gateway delivery frame is invalid")
    try:
        frame = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise WorkerTransportError("gateway delivery frame is invalid") from exc
    _install_gateway_delivery(frame)
    return 0


def _serve(dialect: str, grant: str, command: list[str]) -> int:
    if not command:
        raise WorkerTransportError("worker command is missing")
    transport = ProviderHTTPTransport(
        _gateway_from_environment(),
        dialect=dialect,
        grant=grant,
    )
    try:
        server = _TransportServer((TRANSPORT_HOST, TRANSPORT_PORT), transport)
    except OSError as exc:
        raise WorkerTransportError(
            "provider loopback transport is unavailable"
        ) from exc
    thread = threading.Thread(
        target=server.serve_forever,
        name="magic-glass-box-provider-transport",
        daemon=True,
    )
    thread.start()
    try:
        completed = subprocess.run(command, check=False)  # noqa: S603
        return completed.returncode
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def _call(operation: str, payload_text: str) -> int:
    raw = (
        sys.stdin.buffer.read(MAX_GATEWAY_REQUEST_BYTES + 1)
        if payload_text == "-"
        else payload_text.encode("utf-8")
    )
    payload = _strict_json(
        raw,
        subject="gateway payload JSON",
        limit=MAX_GATEWAY_REQUEST_BYTES,
    )
    if not isinstance(payload, dict):
        raise WorkerTransportError("gateway payload must be an object")
    response = _gateway_from_environment().exchange(operation, payload)
    sys.stdout.write(canonical_json(response) + "\n")
    return 0 if response.get("ok") is True else 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="magic-glass-box-worker",
        description="Use a run-scoped Magic Glass Box worker gateway.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument(
        "--dialect", choices=tuple(ProviderHTTPTransport.ROUTES), required=True
    )
    serve.add_argument("--grant", required=True)
    serve.add_argument("worker_command", nargs=argparse.REMAINDER)
    call = commands.add_parser("call")
    call.add_argument("operation")
    call.add_argument("payload", nargs="?", default="{}")
    commands.add_parser("mailbox-deliver", help=argparse.SUPPRESS)
    commands.add_parser("mailbox-request-relay", help=argparse.SUPPRESS)
    seed = commands.add_parser("storage-seed", help=argparse.SUPPRESS)
    seed.add_argument("--max-bytes", type=int, required=True)
    seed.add_argument("--max-inodes", type=int, required=True)
    seed.add_argument("--uid", type=int, required=True)
    seed.add_argument("--gid", type=int, required=True)
    seed.add_argument("--writable-workspace", action="store_true")
    seed.add_argument("--gateway-mailbox", action="store_true")
    seed.add_argument("--gateway-max-bytes", type=int, default=0)
    seed.add_argument("--gateway-max-inodes", type=int, default=0)
    export = commands.add_parser("storage-export", help=argparse.SUPPRESS)
    export.add_argument("--max-bytes", type=int, required=True)
    export.add_argument("--max-inodes", type=int, required=True)
    commands.add_parser("storage-await", help=argparse.SUPPRESS)
    commands.add_parser("storage-finish", help=argparse.SUPPRESS)
    supervise = commands.add_parser("storage-supervise", help=argparse.SUPPRESS)
    supervise.add_argument("--uid", type=int, required=True)
    supervise.add_argument("--gid", type=int, required=True)
    supervise.add_argument("worker_command", nargs=argparse.REMAINDER)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "serve":
            command = list(args.worker_command)
            if command[:1] == ["--"]:
                command.pop(0)
            return _serve(args.dialect, args.grant, command)
        if args.command == "mailbox-deliver":
            return _mailbox_deliver()
        if args.command == "mailbox-request-relay":
            _relay_worker_gateway_requests(sys.stdout.buffer)
            return 0
        if args.command == "storage-seed":
            gateway_root = (
                Path(CONTAINER_GATEWAY_ROOT) if args.gateway_mailbox else None
            )
            measurement = _seed_worker_storage(
                sys.stdin.buffer,
                max_bytes=args.max_bytes,
                max_inodes=args.max_inodes,
                uid=args.uid,
                gid=args.gid,
                workspace_writable=args.writable_workspace,
                gateway_root=gateway_root,
            )
            enforcement = _worker_storage_enforcement_evidence(
                gateway_root=gateway_root,
                workspace_bytes=args.max_bytes,
                workspace_inodes=args.max_inodes,
                gateway_bytes=args.gateway_max_bytes,
                gateway_inodes=args.gateway_max_inodes,
            )
            sys.stdout.write(
                canonical_json(
                    {
                        "measurement": measurement,
                        "enforcement": enforcement,
                    }
                )
                + "\n"
            )
            return 0
        if args.command == "storage-export":
            _export_worker_storage(
                sys.stdout.buffer,
                max_bytes=args.max_bytes,
                max_inodes=args.max_inodes,
            )
            return 0
        if args.command == "storage-await":
            sys.stdout.write(
                canonical_json({"exit_code": _await_worker_storage()}) + "\n"
            )
            return 0
        if args.command == "storage-finish":
            _finish_worker_storage()
            return 0
        if args.command == "storage-supervise":
            command = list(args.worker_command)
            if command[:1] == ["--"]:
                command.pop(0)
            return _supervise_worker_storage(
                command,
                uid=args.uid,
                gid=args.gid,
            )
        return _call(args.operation, args.payload)
    except (WorkerStorageTransportError, WorkerTransportError) as exc:
        print(f"magic-glass-box-worker: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
