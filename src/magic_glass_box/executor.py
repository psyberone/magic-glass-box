from __future__ import annotations

import base64
import binascii
import json
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Protocol

from .domain import (
    MAX_WORKER_STORAGE_BYTES,
    MAX_WORKER_STORAGE_INODES,
    MIN_WORKER_STORAGE_BYTES,
    MIN_WORKER_STORAGE_INODES,
    AgentProfileSpec,
    NetworkMode,
    WorkspaceMode,
)
from .gateway import (
    CONTAINER_GATEWAY_RESPONSE_ROOT,
    CONTAINER_GATEWAY_ROOT,
    GATEWAY_FILE_NAMES,
    GATEWAY_REQUEST_NAME,
    GATEWAY_REQUEST_READY_NAME,
    GATEWAY_WRITABLE_NAMES,
    MAX_GATEWAY_MARKER_BYTES,
    MAX_GATEWAY_REQUEST_BYTES,
    MAX_GATEWAY_REQUEST_DELIVERY_BYTES,
    GatewayError,
    decode_gateway_request_delivery,
    encode_gateway_delivery,
)
from .runtime import RuntimeLaunch
from .worker_storage_transport import (
    WorkerStorageTransportError,
    replace_workspace_from_archive,
    write_workspace_archive,
)

RUN_ID_RE = re.compile(r"^run_[0-9a-f]{32}$")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
CONTAINER_WORKER_TRANSPORT_EXECUTABLE = "/usr/local/bin/magic-glass-box-worker"
CONTAINER_WORKER_STORAGE_ROOT = "/run/magic-glass-box-storage"
MAX_DOCKER_OUTPUT_BYTES = 1024 * 1024
MAX_DOCKER_LOG_BYTES = 24 * 1024 * 1024
DEFAULT_RUN_TIMEOUT_SECONDS = 6 * 60 * 60
MIN_MEMORY_BYTES = 64 * 1024 * 1024
MAX_MEMORY_BYTES = 64 * 1024 * 1024 * 1024
MIN_TMPFS_BYTES = 16 * 1024 * 1024
MAX_TMPFS_BYTES = 4 * 1024 * 1024 * 1024
VALIDATION_TMPFS_ROOT = "/run/magic-glass-box-validation-tmp"
WORKER_STORAGE_RESERVATION_RE = re.compile(r"^wsr_[0-9a-f]{32}$")
GATEWAY_REQUEST_STORAGE_BYTES = 4 * 1024 * 1024
GATEWAY_REQUEST_STORAGE_INODES = 8
WORKER_STORAGE_CONTROL_BYTES = 1024 * 1024
WORKER_STORAGE_CONTROL_INODES = 32
MANAGED_LABEL = "io.magicglassbox.managed"
RUN_ID_LABEL = "io.magicglassbox.run-id"
LEGACY_MANAGED_LABEL = "io.hexadecapus.managed"
LEGACY_RUN_ID_LABEL = "io.hexadecapus.run-id"
RESERVED_RUNTIME_ENVIRONMENT = {
    "CI",
    "HOME",
    "KRAB_TOKEN_FILE",
    "MAGIC_GLASS_BOX_CREDENTIAL_DIR",
    "MAGIC_GLASS_BOX_GATEWAY_DIR",
    "MAGIC_GLASS_BOX_GATEWAY_RESPONSE_DIR",
    "MAGIC_GLASS_BOX_RUN_ID",
    "TMPDIR",
}


class ExecutionError(RuntimeError):
    """A sandbox could not be created or managed without weakening policy."""


def _bounded_integer(value: object, *, minimum: int, maximum: int, label: str) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise ExecutionError(f"{label} must be between {minimum} and {maximum}")
    return value


@dataclass(frozen=True)
class DockerLimits:
    memory_bytes: int = 2 * 1024 * 1024 * 1024
    cpus: float = 2.0
    pids_limit: int = 256
    tmpfs_bytes: int = 256 * 1024 * 1024
    stop_timeout: int = 10

    def __post_init__(self) -> None:
        _bounded_integer(
            self.memory_bytes,
            minimum=MIN_MEMORY_BYTES,
            maximum=MAX_MEMORY_BYTES,
            label="memory limit",
        )
        if (
            isinstance(self.cpus, bool)
            or not isinstance(self.cpus, (int, float))
            or not 0.1 <= self.cpus <= 64
        ):
            raise ExecutionError("CPU limit must be between 0.1 and 64")
        _bounded_integer(
            self.pids_limit,
            minimum=16,
            maximum=4096,
            label="PID limit",
        )
        _bounded_integer(
            self.tmpfs_bytes,
            minimum=MIN_TMPFS_BYTES,
            maximum=MAX_TMPFS_BYTES,
            label="tmpfs limit",
        )
        _bounded_integer(
            self.stop_timeout,
            minimum=1,
            maximum=300,
            label="stop timeout",
        )


@dataclass(frozen=True)
class SandboxRequest:
    run_id: str
    profile: AgentProfileSpec
    workspace: Path
    launch: RuntimeLaunch
    credential_files: Mapping[str, Path] = field(default_factory=dict)
    gateway_directory: Path | None = None
    validation_tmpfs: bool = False


@dataclass(frozen=True)
class DockerImage:
    image_id: str
    declared_volumes: tuple[str, ...]


@dataclass(frozen=True)
class WorkerStorageAuthority:
    """One exact durable reservation admitted for Docker enforcement."""

    reservation_id: str
    backend: str
    max_bytes: int
    max_inodes: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.reservation_id, str)
            or WORKER_STORAGE_RESERVATION_RE.fullmatch(self.reservation_id) is None
        ):
            raise ExecutionError("worker storage reservation identifier is invalid")
        if self.backend != "docker_tmpfs_v1":
            raise ExecutionError("worker storage backend is unsupported")
        _bounded_integer(
            self.max_bytes,
            minimum=MIN_WORKER_STORAGE_BYTES,
            maximum=MAX_WORKER_STORAGE_BYTES,
            label="worker storage byte limit",
        )
        _bounded_integer(
            self.max_inodes,
            minimum=MIN_WORKER_STORAGE_INODES,
            maximum=MAX_WORKER_STORAGE_INODES,
            label="worker storage inode limit",
        )


@dataclass(frozen=True)
class WorkerStoragePlan:
    """Concrete tmpfs partitions derived from one portable authority."""

    authority: WorkerStorageAuthority
    workspace_bytes: int
    workspace_inodes: int
    gateway_request_bytes: int
    gateway_request_inodes: int
    workspace_writable: bool
    uid: int
    gid: int


@dataclass(frozen=True)
class SandboxPlan:
    run_id: str
    container_name: str
    image_id: str
    create_args: tuple[str, ...]
    worker_storage: WorkerStoragePlan | None = None


@dataclass(frozen=True)
class SandboxResult:
    container_id: str
    container_name: str
    image_id: str
    exit_code: int
    stdout: str = ""
    worker_storage_evidence: dict[str, object] | None = None


def _workspace_path(path: Path, *, writable: bool, uid: int) -> Path:
    candidate = Path(path).expanduser().absolute()
    try:
        info = candidate.lstat()
    except OSError as exc:
        raise ExecutionError(f"workspace is unavailable: {candidate}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ExecutionError("workspace must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ExecutionError("workspace must be a directory")
    resolved = candidate.resolve(strict=True)
    if resolved == Path(resolved.anchor):
        raise ExecutionError("workspace must not be a filesystem root")
    if "," in str(resolved):
        raise ExecutionError("workspace path must not contain a comma")
    if writable and (info.st_uid != uid or not os.access(resolved, os.W_OK)):
        raise ExecutionError("copy-on-write workspace is not writable by the run user")
    return resolved


def _gateway_directory(path: Path, *, uid: int, workspace: Path) -> Path:
    candidate = Path(path).expanduser().absolute()
    try:
        info = candidate.lstat()
    except OSError as exc:
        raise ExecutionError(f"gateway endpoint is unavailable: {candidate}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ExecutionError("gateway endpoint must be a private directory")
    if info.st_uid != uid:
        raise ExecutionError("gateway endpoint must be owned by the run user")
    if info.st_mode & 0o777 != 0o700:
        raise ExecutionError("gateway endpoint must use mode 0700")
    resolved = candidate.resolve(strict=True)
    if "," in str(resolved):
        raise ExecutionError("gateway path must not contain a comma")
    if resolved.is_relative_to(workspace):
        raise ExecutionError("gateway endpoint must remain outside the workspace")
    entries = {entry.name: entry for entry in resolved.iterdir()}
    if set(entries) != GATEWAY_FILE_NAMES:
        raise ExecutionError("gateway endpoint has an invalid mailbox shape")
    for entry in entries.values():
        entry_info = entry.lstat()
        if stat.S_ISLNK(entry_info.st_mode) or not stat.S_ISREG(entry_info.st_mode):
            raise ExecutionError("gateway mailbox entries must be regular files")
        if entry_info.st_uid != uid:
            raise ExecutionError("gateway mailbox must be owned by the run user")
        if entry_info.st_nlink != 1:
            raise ExecutionError("gateway mailbox files must not be hard-linked")
        if entry_info.st_mode & 0o777 != 0o600:
            raise ExecutionError("gateway mailbox files must use mode 0600")
    return resolved


def _worker_storage_plan(
    request: SandboxRequest,
    authority: WorkerStorageAuthority | None,
    *,
    uid: int,
    gid: int,
) -> WorkerStoragePlan | None:
    if authority is None:
        return None
    demand = request.profile.worker_storage
    if demand is None:
        raise ExecutionError("worker storage authority requires profile demand")
    if (authority.max_bytes, authority.max_inodes) != (
        demand.max_bytes,
        demand.max_inodes,
    ):
        raise ExecutionError("worker storage authority does not match profile demand")
    gateway_bytes = (
        GATEWAY_REQUEST_STORAGE_BYTES
        if request.profile.network_mode is NetworkMode.GATEWAY_ONLY
        else 0
    )
    gateway_inodes = (
        GATEWAY_REQUEST_STORAGE_INODES
        if request.profile.network_mode is NetworkMode.GATEWAY_ONLY
        else 0
    )
    workspace_bytes = authority.max_bytes - gateway_bytes
    workspace_inodes = authority.max_inodes - gateway_inodes
    if (
        workspace_bytes < 0
        or workspace_inodes < 0
        or gateway_bytes > authority.max_bytes
        or gateway_inodes > authority.max_inodes
    ):
        raise ExecutionError(
            "worker storage authority cannot cover required partitions"
        )
    return WorkerStoragePlan(
        authority=authority,
        workspace_bytes=workspace_bytes,
        workspace_inodes=workspace_inodes,
        gateway_request_bytes=gateway_bytes,
        gateway_request_inodes=gateway_inodes,
        workspace_writable=(
            request.profile.workspace_mode is WorkspaceMode.COPY_ON_WRITE
        ),
        uid=uid,
        gid=gid,
    )


def build_sandbox_plan(
    request: SandboxRequest,
    image: DockerImage,
    *,
    uid: int,
    gid: int,
    limits: DockerLimits | None = None,
    worker_storage: WorkerStorageAuthority | None = None,
) -> SandboxPlan:
    if (
        not isinstance(request.run_id, str)
        or RUN_ID_RE.fullmatch(request.run_id) is None
    ):
        raise ExecutionError("invalid run identifier")
    if isinstance(uid, bool) or not isinstance(uid, int) or uid <= 0:
        raise ExecutionError("sandbox user must not be root")
    if isinstance(gid, bool) or not isinstance(gid, int) or gid <= 0:
        raise ExecutionError("sandbox group must not be root")
    if request.profile.network_mode is NetworkMode.KRAB_ONLY:
        raise ExecutionError(
            "krab_only networking is retired; use the run-scoped gateway"
        )
    if not isinstance(request.validation_tmpfs, bool):
        raise ExecutionError("validation tmpfs flag must be boolean")
    if request.validation_tmpfs:
        if request.profile.workspace_mode is not WorkspaceMode.READ_ONLY:
            raise ExecutionError("validation tmpfs requires a read-only workspace")
        if request.profile.network_mode is not NetworkMode.NONE:
            raise ExecutionError("validation tmpfs requires a networkless sandbox")
        if (
            request.credential_files
            or request.profile.credential_names
            or request.gateway_directory is not None
        ):
            raise ExecutionError(
                "validation tmpfs cannot accompany credentials or gateway authority"
            )
    if (
        not isinstance(image.image_id, str)
        or IMAGE_ID_RE.fullmatch(image.image_id) is None
    ):
        raise ExecutionError("Docker returned an invalid immutable image ID")
    if image.declared_volumes:
        raise ExecutionError("agent image declares writable volumes")
    if request.credential_files:
        raise ExecutionError("workers must not receive reusable credential files")
    gateway_enabled = request.profile.network_mode is NetworkMode.GATEWAY_ONLY
    if gateway_enabled:
        if request.gateway_directory is None:
            raise ExecutionError("gateway endpoint is required for gateway_only")
    else:
        if request.gateway_directory is not None:
            raise ExecutionError("gateway endpoint requires gateway_only networking")
        if request.profile.credential_names:
            raise ExecutionError("named authorities require the run-scoped gateway")
    runtime_environment = dict(request.launch.environment)
    reserved_environment = set(runtime_environment).intersection(
        RESERVED_RUNTIME_ENVIRONMENT
    )
    if reserved_environment:
        raise ExecutionError(
            "runtime adapter cannot override reserved environment: "
            + ", ".join(sorted(reserved_environment))
        )

    policy = limits or DockerLimits()
    storage = _worker_storage_plan(request, worker_storage, uid=uid, gid=gid)
    workspace = _workspace_path(
        request.workspace,
        writable=request.profile.workspace_mode is WorkspaceMode.COPY_ON_WRITE,
        uid=uid,
    )
    gateway = (
        _gateway_directory(request.gateway_directory, uid=uid, workspace=workspace)
        if request.gateway_directory is not None
        else None
    )
    container_name = "magic-glass-box-" + request.run_id.removeprefix("run_")
    workspace_mount = f"type=bind,src={workspace},dst=/workspace"
    if request.profile.workspace_mode is WorkspaceMode.READ_ONLY:
        workspace_mount += ",readonly"

    tmpfs_args = [
        "--tmpfs",
        f"/tmp:rw,nosuid,nodev,noexec,size={policy.tmpfs_bytes}",  # noqa: S108
    ]
    if gateway is not None:
        if storage is not None:
            tmpfs_args.extend(
                (
                    "--tmpfs",
                    (
                        f"{CONTAINER_GATEWAY_ROOT}:rw,nosuid,nodev,noexec,"
                        f"size={storage.gateway_request_bytes},"
                        f"nr_inodes={storage.gateway_request_inodes},mode=0700,"
                        f"uid={uid},gid={gid}"
                    ),
                )
            )
        tmpfs_args.extend(
            (
                "--tmpfs",
                (
                    f"{CONTAINER_GATEWAY_RESPONSE_ROOT}:rw,nosuid,nodev,noexec,"
                    "size=32m,mode=0755,uid=0,gid=0"
                ),
            )
        )
    if storage is not None:
        tmpfs_args.extend(
            (
                "--tmpfs",
                (
                    f"{CONTAINER_WORKER_STORAGE_ROOT}:rw,nosuid,nodev,noexec,"
                    f"size={WORKER_STORAGE_CONTROL_BYTES},"
                    f"nr_inodes={WORKER_STORAGE_CONTROL_INODES},"
                    "mode=0700,uid=0,gid=0"
                ),
            )
        )
        workspace_mode = "0700" if storage.workspace_writable else "0555"
        workspace_uid = uid if storage.workspace_writable else 0
        workspace_gid = gid if storage.workspace_writable else 0
        tmpfs_args.extend(
            (
                "--tmpfs",
                (
                    "/workspace:rw,nosuid,nodev,"
                    f"size={storage.workspace_bytes},"
                    f"nr_inodes={storage.workspace_inodes},mode={workspace_mode},"
                    f"uid={workspace_uid},gid={workspace_gid}"
                ),
            )
        )
    if request.validation_tmpfs:
        tmpfs_args.extend(
            (
                "--tmpfs",
                (
                    f"{VALIDATION_TMPFS_ROOT}:rw,nosuid,nodev,exec,"
                    f"size={policy.tmpfs_bytes},mode=0700,uid={uid},gid={gid}"
                ),
            )
        )

    args = [
        "container",
        "create",
        "--name",
        container_name,
        "--label",
        f"{MANAGED_LABEL}=true",
        "--label",
        f"{RUN_ID_LABEL}={request.run_id}",
        "--pull",
        "never",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges=true",
        "--network",
        "none",
        "--ipc",
        "none",
        "--pids-limit",
        str(policy.pids_limit),
        "--memory",
        str(policy.memory_bytes),
        "--cpus",
        f"{policy.cpus:g}",
        "--ulimit",
        "nofile=1024:1024",
        "--stop-timeout",
        str(policy.stop_timeout),
        "--init",
        "--user",
        "0:0" if storage is not None else f"{uid}:{gid}",
        "--hostname",
        "magic-glass-box-agent",
        "--workdir",
        "/workspace",
        *tmpfs_args,
        "--log-driver",
        "local",
        "--log-opt",
        "max-size=10m",
        "--log-opt",
        "max-file=2",
        "--no-healthcheck",
        "--env",
        "CI=1",
        "--env",
        "HOME=/tmp",
        "--env",
        f"MAGIC_GLASS_BOX_RUN_ID={request.run_id}",
    ]
    if storage is not None:
        capability_position = args.index("--security-opt")
        args[capability_position:capability_position] = [
            "--cap-add",
            "CHOWN",
            "--cap-add",
            "DAC_OVERRIDE",
            "--cap-add",
            "KILL",
            "--cap-add",
            "SETGID",
            "--cap-add",
            "SETUID",
        ]
    if request.validation_tmpfs:
        args.extend(("--env", f"TMPDIR={VALIDATION_TMPFS_ROOT}"))
    for name in sorted(runtime_environment):
        args.extend(("--env", f"{name}={runtime_environment[name]}"))
    if gateway is not None:
        args.extend(("--env", f"MAGIC_GLASS_BOX_GATEWAY_DIR={CONTAINER_GATEWAY_ROOT}"))
        args.extend(
            (
                "--env",
                (
                    "MAGIC_GLASS_BOX_GATEWAY_RESPONSE_DIR="
                    f"{CONTAINER_GATEWAY_RESPONSE_ROOT}"
                ),
            )
        )
    if storage is None:
        args.extend(("--mount", workspace_mount))
    if gateway is not None and storage is None:
        args.extend(
            (
                "--mount",
                f"type=bind,src={gateway},dst={CONTAINER_GATEWAY_ROOT},readonly",
            )
        )
        for name in GATEWAY_WRITABLE_NAMES:
            args.extend(
                (
                    "--mount",
                    (
                        f"type=bind,src={gateway / name},"
                        f"dst={CONTAINER_GATEWAY_ROOT}/{name}"
                    ),
                )
            )
    if storage is None:
        args.extend(("--entrypoint", request.launch.command[0], image.image_id))
        args.extend(request.launch.command[1:])
    else:
        args.extend(
            (
                "--entrypoint",
                CONTAINER_WORKER_TRANSPORT_EXECUTABLE,
                image.image_id,
                "storage-supervise",
                "--uid",
                str(uid),
                "--gid",
                str(gid),
                "--",
                *request.launch.command,
            )
        )
    return SandboxPlan(
        run_id=request.run_id,
        container_name=container_name,
        image_id=image.image_id,
        create_args=tuple(args),
        worker_storage=storage,
    )


class DockerEngine(Protocol):
    def inspect_image(self, reference: str) -> DockerImage: ...

    def create(self, plan: SandboxPlan) -> str: ...

    def start(self, container_id: str) -> None: ...

    def wait(self, container_id: str) -> int: ...

    def logs(self, container_id: str) -> str: ...

    def stop(self, container_id: str) -> None: ...

    def remove(self, container_id: str) -> None: ...

    def publish_gateway_response(
        self, container_id: str, response: bytes, marker: bytes
    ) -> None: ...

    def seed_worker_storage(
        self, container_id: str, workspace: Path, plan: WorkerStoragePlan
    ) -> dict[str, object]: ...

    def wait_worker_storage(self, container_id: str) -> int: ...

    def export_worker_storage(
        self, container_id: str, workspace: Path, plan: WorkerStoragePlan
    ) -> dict[str, object]: ...

    def finish_worker_storage(self, container_id: str) -> None: ...

    def relay_gateway_requests(
        self,
        container_id: str,
        gateway_directory: Path,
        stop_event: threading.Event,
    ) -> None: ...

    def managed_containers(self, run_id: str) -> tuple[str, ...]: ...


class DockerExecutor:
    def __init__(
        self,
        engine: DockerEngine,
        *,
        uid: int | None = None,
        gid: int | None = None,
        limits: DockerLimits | None = None,
        storage_admission: (
            Callable[[SandboxRequest], WorkerStorageAuthority] | None
        ) = None,
        allow_unenforced_worker_storage: bool = False,
    ):
        if not isinstance(allow_unenforced_worker_storage, bool):
            raise ExecutionError("allow_unenforced_worker_storage must be boolean")
        self.engine = engine
        self.uid = os.getuid() if uid is None else uid
        self.gid = os.getgid() if gid is None else gid
        self.limits = limits or DockerLimits()
        self.storage_admission = storage_admission
        self.allow_unenforced_worker_storage = allow_unenforced_worker_storage

    def _admit_worker_storage(
        self,
        request: SandboxRequest,
        authority: WorkerStorageAuthority | None = None,
    ) -> WorkerStorageAuthority | None:
        if authority is not None:
            _worker_storage_plan(request, authority, uid=self.uid, gid=self.gid)
            return authority
        host_writable = (
            request.profile.workspace_mode is WorkspaceMode.COPY_ON_WRITE
            or request.gateway_directory is not None
        )
        if not host_writable:
            return None
        admitted: WorkerStorageAuthority | None = None
        if self.storage_admission is not None:
            try:
                candidate = self.storage_admission(request)
            except Exception as exc:
                raise ExecutionError("worker storage quota admission failed") from exc
            if not isinstance(candidate, WorkerStorageAuthority):
                raise ExecutionError(
                    "worker storage quota admission returned invalid authority"
                )
            admitted = candidate
        if admitted is not None:
            _worker_storage_plan(request, admitted, uid=self.uid, gid=self.gid)
            return admitted
        if self.allow_unenforced_worker_storage:
            return None
        raise ExecutionError(
            "writable worker storage requires a hard byte and inode quota; "
            "configure quota admission or explicitly allow unenforced storage"
        )

    def execute(
        self,
        request: SandboxRequest,
        *,
        before_start: Callable[[SandboxPlan, str], None] | None = None,
        worker_storage: WorkerStorageAuthority | None = None,
    ) -> SandboxResult:
        storage_authority = self._admit_worker_storage(request, worker_storage)
        image = self.engine.inspect_image(request.profile.image)
        if image.declared_volumes:
            raise ExecutionError(
                "agent image declares writable volumes: "
                + ", ".join(image.declared_volumes)
            )
        plan = build_sandbox_plan(
            request,
            image,
            uid=self.uid,
            gid=self.gid,
            limits=self.limits,
            worker_storage=storage_authority,
        )
        container_id = self.engine.create(plan)
        try:
            if before_start is not None:
                before_start(plan, container_id)
            self.engine.start(container_id)
            storage_evidence: dict[str, object] | None = None
            if plan.worker_storage is None:
                exit_code = self.engine.wait(container_id)
            else:
                seed = self.engine.seed_worker_storage(
                    container_id, request.workspace, plan.worker_storage
                )
                if (
                    not isinstance(seed, dict)
                    or set(seed) != {"measurement", "enforcement"}
                    or not isinstance(seed["measurement"], dict)
                    or not isinstance(seed["enforcement"], dict)
                ):
                    raise ExecutionError(
                        "worker storage transport returned invalid seed evidence"
                    )
                seed_measurement = seed["measurement"]
                relay_stop: threading.Event | None = None
                relay_thread: threading.Thread | None = None
                relay_failures: list[BaseException] = []
                if request.gateway_directory is not None:
                    relay_stop = threading.Event()

                    def relay() -> None:
                        assert relay_stop is not None
                        try:
                            self.engine.relay_gateway_requests(
                                container_id,
                                request.gateway_directory,
                                relay_stop,
                            )
                        except BaseException as relay_error:
                            relay_failures.append(relay_error)
                            try:
                                self.engine.stop(container_id)
                            except BaseException as stop_error:
                                relay_error.add_note(
                                    "container stop after relay failure also failed: "
                                    f"{stop_error}"
                                )

                    relay_thread = threading.Thread(
                        target=relay,
                        name="magic-glass-box-gateway-request-relay",
                        daemon=True,
                    )
                    relay_thread.start()
                try:
                    exit_code = self.engine.wait_worker_storage(container_id)
                finally:
                    if relay_stop is not None:
                        relay_stop.set()
                    if relay_thread is not None:
                        relay_thread.join(timeout=5)
                        if relay_thread.is_alive():
                            raise ExecutionError("gateway request relay did not stop")
                if relay_failures:
                    raise relay_failures[0]
                measured = (
                    self.engine.export_worker_storage(
                        container_id, request.workspace, plan.worker_storage
                    )
                    if plan.worker_storage.workspace_writable
                    else seed_measurement
                )
                self.engine.finish_worker_storage(container_id)
                container_exit_code = self.engine.wait(container_id)
                if container_exit_code != exit_code:
                    raise ExecutionError(
                        "worker storage supervisor exit code does not match the agent"
                    )
                storage_evidence = {
                    "backend": plan.worker_storage.authority.backend,
                    "reservation_id": plan.worker_storage.authority.reservation_id,
                    "max_bytes": plan.worker_storage.authority.max_bytes,
                    "max_inodes": plan.worker_storage.authority.max_inodes,
                    "workspace_bytes": plan.worker_storage.workspace_bytes,
                    "workspace_inodes": plan.worker_storage.workspace_inodes,
                    "gateway_request_bytes": (
                        plan.worker_storage.gateway_request_bytes
                    ),
                    "gateway_request_inodes": (
                        plan.worker_storage.gateway_request_inodes
                    ),
                    "enforcement": seed["enforcement"],
                    "seed": seed_measurement,
                    "measurement": measured,
                }
            stdout = self.engine.logs(container_id)
        except BaseException as exc:
            try:
                self.engine.remove(container_id)
            except BaseException as cleanup_error:
                exc.add_note(f"container cleanup also failed: {cleanup_error}")
            raise
        self.engine.remove(container_id)
        return SandboxResult(
            container_id=container_id,
            container_name=plan.container_name,
            image_id=image.image_id,
            exit_code=exit_code,
            stdout=stdout,
            worker_storage_evidence=storage_evidence,
        )

    def cleanup_run(self, run_id: str) -> int:
        return self._operate_managed(run_id, self.engine.remove)

    def stop_run(self, run_id: str) -> int:
        return self._operate_managed(run_id, self.engine.stop)

    def publish_gateway_response(
        self, container_id: str, response: bytes, marker: bytes
    ) -> None:
        self.engine.publish_gateway_response(container_id, response, marker)

    def _operate_managed(self, run_id: str, operation: Callable[[str], None]) -> int:
        if not isinstance(run_id, str) or RUN_ID_RE.fullmatch(run_id) is None:
            raise ExecutionError("invalid run identifier")
        container_ids = self.engine.managed_containers(run_id)
        failures: list[BaseException] = []
        for container_id in container_ids:
            try:
                operation(container_id)
            except BaseException as exc:
                failures.append(exc)
        if failures:
            primary = failures[0]
            for failure in failures[1:]:
                primary.add_note(f"additional container cleanup failed: {failure}")
            raise primary
        return len(container_ids)


Runner = Callable[..., subprocess.CompletedProcess[str]]


class DockerCLI:
    def __init__(
        self,
        *,
        binary: Path | None = None,
        runner: Runner | None = None,
        command_timeout: float = 30.0,
        run_timeout: float | None = DEFAULT_RUN_TIMEOUT_SECONDS,
    ):
        if binary is None:
            discovered = shutil.which("docker")
            if discovered is None:
                raise ExecutionError("Docker CLI was not found")
            binary = Path(discovered)
        if not Path(binary).is_absolute():
            raise ExecutionError("Docker CLI path must be absolute")
        for value, label in (
            (command_timeout, "Docker command timeout"),
            (run_timeout, "agent run timeout"),
        ):
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or value <= 0
            ):
                raise ExecutionError(f"{label} must be positive")
        self.binary = Path(binary)
        self.runner = runner
        self.command_timeout = float(command_timeout)
        self.run_timeout = float(
            DEFAULT_RUN_TIMEOUT_SECONDS if run_timeout is None else run_timeout
        )

    def _run(
        self,
        args: tuple[str, ...],
        *,
        timeout: float | None = None,
        use_command_timeout: bool = True,
        max_output_bytes: int = MAX_DOCKER_OUTPUT_BYTES,
        input_text: str | None = None,
        input_file: BinaryIO | None = None,
    ) -> str:
        if input_text is not None and input_file is not None:
            raise ExecutionError("Docker command input is ambiguous")
        effective_timeout = self.command_timeout if use_command_timeout else timeout
        try:
            command = [str(self.binary), *args]
            if self.runner is None:
                if input_text is None:
                    completed = self._bounded_process(
                        command,
                        timeout=effective_timeout,
                        max_output_bytes=max_output_bytes,
                        stdin=(
                            subprocess.DEVNULL if input_file is None else input_file
                        ),
                    )
                else:
                    with tempfile.TemporaryFile() as source:
                        source.write(input_text.encode("ascii"))
                        source.seek(0)
                        completed = self._bounded_process(
                            command,
                            timeout=effective_timeout,
                            max_output_bytes=max_output_bytes,
                            stdin=source,
                        )
            else:
                runner_arguments: dict[str, object] = {
                    "capture_output": True,
                    "text": True,
                    "encoding": "utf-8",
                    "errors": "replace",
                    "timeout": effective_timeout,
                    "check": False,
                }
                if input_text is None:
                    runner_arguments["stdin"] = (
                        subprocess.DEVNULL if input_file is None else input_file
                    )
                else:
                    runner_arguments["input"] = input_text
                completed = self.runner(command, **runner_arguments)
        except subprocess.TimeoutExpired:
            raise ExecutionError("Docker command timed out") from None
        except OSError:
            raise ExecutionError("cannot execute Docker CLI") from None
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        if len(stdout.encode("utf-8")) + len(stderr.encode("utf-8")) > max_output_bytes:
            raise ExecutionError("Docker command output exceeds the size limit")
        if completed.returncode != 0:
            detail = (stderr or stdout).strip()
            if not detail:
                detail = "unknown daemon error"
            raise ExecutionError(f"Docker command failed: {detail[:4096]}")
        return stdout

    @staticmethod
    def _stop_process(process: subprocess.Popen[bytes]) -> None:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        with suppress(subprocess.TimeoutExpired):
            process.wait(timeout=1)

    def _bounded_process(
        self,
        command: list[str],
        *,
        timeout: float | None,
        max_output_bytes: int,
        stdin: object = subprocess.DEVNULL,
    ) -> subprocess.CompletedProcess[str]:
        if timeout is None:
            raise ExecutionError("Docker command timeout is unavailable")
        process = subprocess.Popen(  # noqa: S603 - configured absolute Docker binary
            command,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        assert process.stdout is not None and process.stderr is not None
        buffers = {"stdout": bytearray(), "stderr": bytearray()}
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            try:
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, timeout)
                    events = selector.select(remaining)
                    if not events:
                        raise subprocess.TimeoutExpired(command, timeout)
                    for key, _ in events:
                        chunk = os.read(key.fd, 64 * 1024)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            key.fileobj.close()
                            continue
                        if (
                            len(buffers["stdout"]) + len(buffers["stderr"]) + len(chunk)
                            > max_output_bytes
                        ):
                            raise ExecutionError(
                                "Docker command output exceeds the size limit"
                            )
                        buffers[key.data].extend(chunk)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                returncode = process.wait(timeout=remaining)
            except BaseException:
                self._stop_process(process)
                raise
            finally:
                for stream in (process.stdout, process.stderr):
                    if not stream.closed:
                        stream.close()
        return subprocess.CompletedProcess(
            command,
            returncode,
            stdout=bytes(buffers["stdout"]).decode("utf-8", "replace"),
            stderr=bytes(buffers["stderr"]).decode("utf-8", "replace"),
        )

    def _run_to_file(
        self,
        args: tuple[str, ...],
        output: BinaryIO,
        *,
        max_output_bytes: int,
        timeout: float | None = None,
    ) -> None:
        effective_timeout = self.command_timeout if timeout is None else timeout
        command = [str(self.binary), *args]
        try:
            if self.runner is not None:
                completed = self.runner(
                    command,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=False,
                    timeout=effective_timeout,
                    check=False,
                )
                stdout = completed.stdout or b""
                stderr = completed.stderr or b""
                if not isinstance(stdout, bytes) or not isinstance(stderr, bytes):
                    raise ExecutionError("Docker binary output is invalid")
                if len(stdout) > max_output_bytes:
                    raise ExecutionError("Docker command output exceeds the size limit")
                if len(stderr) > MAX_DOCKER_OUTPUT_BYTES:
                    raise ExecutionError("Docker command output exceeds the size limit")
                if completed.returncode != 0:
                    detail = stderr.decode("utf-8", "replace").strip()
                    raise ExecutionError(
                        "Docker command failed: "
                        + (detail[:4096] if detail else "unknown daemon error")
                    )
                output.write(stdout)
                return
            process = subprocess.Popen(  # noqa: S603 - configured Docker binary
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except subprocess.TimeoutExpired:
            raise ExecutionError("Docker command timed out") from None
        except OSError:
            raise ExecutionError("cannot execute Docker CLI") from None
        assert process.stdout is not None and process.stderr is not None
        deadline = time.monotonic() + effective_timeout
        output_bytes = 0
        error = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            try:
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, effective_timeout)
                    events = selector.select(remaining)
                    if not events:
                        raise subprocess.TimeoutExpired(command, effective_timeout)
                    for key, _ in events:
                        chunk = os.read(key.fd, 64 * 1024)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            key.fileobj.close()
                            continue
                        if key.data == "stdout":
                            output_bytes += len(chunk)
                            if output_bytes > max_output_bytes:
                                raise ExecutionError(
                                    "Docker command output exceeds the size limit"
                                )
                            output.write(chunk)
                        else:
                            error.extend(chunk)
                            if len(error) > MAX_DOCKER_OUTPUT_BYTES:
                                raise ExecutionError(
                                    "Docker command output exceeds the size limit"
                                )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, effective_timeout)
                returncode = process.wait(timeout=remaining)
            except BaseException:
                self._stop_process(process)
                raise
            finally:
                for stream in (process.stdout, process.stderr):
                    if not stream.closed:
                        stream.close()
        if returncode != 0:
            detail = bytes(error).decode("utf-8", "replace").strip()
            raise ExecutionError(
                "Docker command failed: "
                + (detail[:4096] if detail else "unknown daemon error")
            )

    def inspect_image(self, reference: str) -> DockerImage:
        raw = self._run(("image", "inspect", reference))
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ExecutionError("invalid Docker image inspection response") from exc
        if not isinstance(payload, list) or len(payload) != 1:
            raise ExecutionError("invalid Docker image inspection response")
        item = payload[0]
        if not isinstance(item, dict):
            raise ExecutionError("invalid Docker image inspection response")
        image_id = item.get("Id")
        config = item.get("Config")
        if (
            not isinstance(image_id, str)
            or IMAGE_ID_RE.fullmatch(image_id) is None
            or not isinstance(config, dict)
        ):
            raise ExecutionError("invalid Docker image inspection response")
        raw_volumes = config.get("Volumes")
        if raw_volumes is None:
            volumes: tuple[str, ...] = ()
        elif isinstance(raw_volumes, dict) and all(
            isinstance(value, dict) for value in raw_volumes.values()
        ):
            volumes = tuple(sorted(raw_volumes))
        else:
            raise ExecutionError("invalid Docker image volume declaration")
        return DockerImage(image_id=image_id, declared_volumes=volumes)

    def create(self, plan: SandboxPlan) -> str:
        container_id = self._run(plan.create_args).strip()
        if CONTAINER_ID_RE.fullmatch(container_id) is None:
            raise ExecutionError("Docker returned an invalid container ID")
        return container_id

    def start(self, container_id: str) -> None:
        self._run(("container", "start", container_id))

    def wait(self, container_id: str) -> int:
        raw = self._run(
            ("container", "wait", container_id),
            timeout=self.run_timeout,
            use_command_timeout=False,
        ).strip()
        try:
            exit_code = int(raw)
        except ValueError as exc:
            raise ExecutionError(
                "Docker returned an invalid container exit code"
            ) from exc
        if not 0 <= exit_code <= 255:
            raise ExecutionError("Docker returned an invalid container exit code")
        return exit_code

    def logs(self, container_id: str) -> str:
        # The local Docker logging policy retains at most two 10 MiB files. Keep
        # a small rotation margin while preserving a tighter cap for every
        # control-plane command whose output is expected to be tiny.
        return self._run(
            ("container", "logs", container_id),
            max_output_bytes=MAX_DOCKER_LOG_BYTES,
        )

    def stop(self, container_id: str) -> None:
        self._run(("container", "stop", container_id))

    def remove(self, container_id: str) -> None:
        self._run(("container", "rm", "--force", "--volumes", container_id))

    def publish_gateway_response(
        self, container_id: str, response: bytes, marker: bytes
    ) -> None:
        if (
            not isinstance(container_id, str)
            or CONTAINER_ID_RE.fullmatch(container_id) is None
        ):
            raise ExecutionError("invalid container identifier")
        frame = encode_gateway_delivery(response, marker)
        encoded = base64.b64encode(frame).decode("ascii")
        self._run(
            (
                "container",
                "exec",
                "--env",
                "PYTHONHOME=",
                "--env",
                "PYTHONPATH=",
                "--workdir",
                "/",
                "--user",
                "0:0",
                "--interactive",
                container_id,
                CONTAINER_WORKER_TRANSPORT_EXECUTABLE,
                "mailbox-deliver",
            ),
            input_text=encoded,
        )

    @staticmethod
    def _storage_measurement(
        raw: str,
        *,
        max_bytes: int,
        max_inodes: int,
    ) -> dict[str, object]:
        try:
            value = json.loads(raw)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ExecutionError(
                "Docker returned invalid worker storage evidence"
            ) from exc
        if not isinstance(value, dict) or set(value) != {
            "bytes",
            "inodes",
            "sha256",
        }:
            raise ExecutionError("Docker returned invalid worker storage evidence")
        measured_bytes = value["bytes"]
        measured_inodes = value["inodes"]
        digest = value["sha256"]
        if (
            isinstance(measured_bytes, bool)
            or not isinstance(measured_bytes, int)
            or not 0 <= measured_bytes <= max_bytes
            or isinstance(measured_inodes, bool)
            or not isinstance(measured_inodes, int)
            or not 0 <= measured_inodes <= max_inodes
            or not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        ):
            raise ExecutionError("Docker returned invalid worker storage evidence")
        return value

    @classmethod
    def _storage_seed_evidence(
        cls,
        raw: str,
        *,
        plan: WorkerStoragePlan,
    ) -> dict[str, object]:
        try:
            value = json.loads(raw)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ExecutionError(
                "Docker returned invalid worker storage evidence"
            ) from exc
        if (
            not isinstance(value, dict)
            or set(value) != {"measurement", "enforcement"}
            or not isinstance(value["measurement"], dict)
            or not isinstance(value["enforcement"], dict)
        ):
            raise ExecutionError("Docker returned invalid worker storage evidence")
        measurement = cls._storage_measurement(
            json.dumps(value["measurement"], separators=(",", ":")),
            max_bytes=plan.workspace_bytes,
            max_inodes=plan.workspace_inodes,
        )
        expected_enforcement: dict[str, object] = {
            "workspace": {
                "filesystem": "tmpfs",
                "max_bytes": plan.workspace_bytes,
                "max_inodes": plan.workspace_inodes,
            },
            "gateway_request": (
                None
                if plan.gateway_request_inodes == 0
                else {
                    "filesystem": "tmpfs",
                    "max_bytes": plan.gateway_request_bytes,
                    "max_inodes": plan.gateway_request_inodes,
                }
            ),
        }
        if value["enforcement"] != expected_enforcement:
            raise ExecutionError(
                "Docker worker storage enforcement does not match its authority"
            )
        return {
            "measurement": measurement,
            "enforcement": expected_enforcement,
        }

    @staticmethod
    def _storage_exec_prefix(
        container_id: str, *, interactive: bool = False
    ) -> tuple[str, ...]:
        if (
            not isinstance(container_id, str)
            or CONTAINER_ID_RE.fullmatch(container_id) is None
        ):
            raise ExecutionError("invalid container identifier")
        prefix = (
            "container",
            "exec",
            "--env",
            "PYTHONHOME=",
            "--env",
            "PYTHONPATH=",
            "--workdir",
            "/",
            "--user",
            "0:0",
        )
        if interactive:
            prefix += ("--interactive",)
        return prefix + (container_id, CONTAINER_WORKER_TRANSPORT_EXECUTABLE)

    def seed_worker_storage(
        self, container_id: str, workspace: Path, plan: WorkerStoragePlan
    ) -> dict[str, object]:
        if plan.workspace_bytes <= 0 or plan.workspace_inodes <= 0:
            raise ExecutionError("worker storage workspace partition is unavailable")
        with tempfile.TemporaryFile() as archive:
            try:
                local = write_workspace_archive(
                    workspace,
                    archive,
                    max_bytes=plan.workspace_bytes,
                    max_inodes=plan.workspace_inodes,
                )
            except WorkerStorageTransportError as exc:
                raise ExecutionError(
                    "worker storage seed could not be captured"
                ) from exc
            archive.seek(0)
            raw = self._run(
                (
                    *self._storage_exec_prefix(container_id, interactive=True),
                    "storage-seed",
                    "--max-bytes",
                    str(plan.workspace_bytes),
                    "--max-inodes",
                    str(plan.workspace_inodes),
                    "--uid",
                    str(plan.uid),
                    "--gid",
                    str(plan.gid),
                    "--gateway-max-bytes",
                    str(plan.gateway_request_bytes),
                    "--gateway-max-inodes",
                    str(plan.gateway_request_inodes),
                    *(("--writable-workspace",) if plan.workspace_writable else ()),
                    *(
                        ("--gateway-mailbox",)
                        if plan.gateway_request_inodes > 0
                        else ()
                    ),
                ),
                timeout=self.run_timeout,
                use_command_timeout=False,
                input_file=archive,
            )
        remote = self._storage_seed_evidence(raw, plan=plan)
        if remote["measurement"] != local:
            raise ExecutionError("worker storage seed evidence changed in transit")
        return remote

    def wait_worker_storage(self, container_id: str) -> int:
        raw = self._run(
            (*self._storage_exec_prefix(container_id), "storage-await"),
            timeout=self.run_timeout,
            use_command_timeout=False,
        )
        try:
            value = json.loads(raw)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ExecutionError(
                "Docker returned invalid worker storage status"
            ) from exc
        if not isinstance(value, dict) or set(value) != {"exit_code"}:
            raise ExecutionError("Docker returned invalid worker storage status")
        exit_code = value["exit_code"]
        if (
            isinstance(exit_code, bool)
            or not isinstance(exit_code, int)
            or not 0 <= exit_code <= 255
        ):
            raise ExecutionError("Docker returned invalid worker storage status")
        return exit_code

    def export_worker_storage(
        self, container_id: str, workspace: Path, plan: WorkerStoragePlan
    ) -> dict[str, object]:
        maximum_archive_bytes = (
            plan.workspace_bytes + plan.workspace_inodes * 4096 + 20 * 512
        )
        with tempfile.TemporaryFile() as archive:
            self._run_to_file(
                (
                    *self._storage_exec_prefix(container_id),
                    "storage-export",
                    "--max-bytes",
                    str(plan.workspace_bytes),
                    "--max-inodes",
                    str(plan.workspace_inodes),
                ),
                archive,
                max_output_bytes=maximum_archive_bytes,
                timeout=self.run_timeout,
            )
            archive.seek(0)
            try:
                return replace_workspace_from_archive(
                    archive,
                    workspace,
                    max_bytes=plan.workspace_bytes,
                    max_inodes=plan.workspace_inodes,
                )
            except WorkerStorageTransportError as exc:
                raise ExecutionError("worker storage export is invalid") from exc

    def finish_worker_storage(self, container_id: str) -> None:
        self._run((*self._storage_exec_prefix(container_id), "storage-finish"))

    @staticmethod
    def _publish_gateway_request(
        gateway_directory: Path, request: bytes, marker: bytes
    ) -> None:
        if (
            len(request) > MAX_GATEWAY_REQUEST_BYTES
            or not 1 <= len(marker) <= MAX_GATEWAY_MARKER_BYTES
        ):
            raise ExecutionError("relayed gateway request is outside its size bounds")
        directory = Path(gateway_directory)
        for name, value in (
            (GATEWAY_REQUEST_READY_NAME, b""),
            (GATEWAY_REQUEST_NAME, request),
            (GATEWAY_REQUEST_READY_NAME, marker),
        ):
            path = directory / name
            try:
                descriptor = os.open(path, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))
                with os.fdopen(descriptor, "wb") as output:
                    info = os.fstat(output.fileno())
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_nlink != 1
                        or info.st_uid != os.getuid()
                        or info.st_mode & 0o777 != 0o600
                    ):
                        raise ExecutionError("host gateway mailbox is unsafe")
                    output.truncate(0)
                    output.write(value)
                    output.flush()
                    os.fsync(output.fileno())
            except ExecutionError:
                raise
            except OSError as exc:
                raise ExecutionError("host gateway mailbox is unavailable") from exc

    def relay_gateway_requests(
        self,
        container_id: str,
        gateway_directory: Path,
        stop_event: threading.Event,
    ) -> None:
        if self.runner is not None:
            raise ExecutionError(
                "gateway request relay is unavailable with an injected Docker runner"
            )
        command = [
            str(self.binary),
            *self._storage_exec_prefix(container_id),
            "mailbox-request-relay",
        ]
        try:
            process = subprocess.Popen(  # noqa: S603 - configured Docker binary
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except OSError:
            raise ExecutionError("cannot execute Docker CLI") from None
        assert process.stdout is not None and process.stderr is not None
        encoded_limit = ((MAX_GATEWAY_REQUEST_DELIVERY_BYTES + 2) // 3) * 4 + 1
        line = bytearray()
        error = bytearray()

        def publish(raw_line: bytes) -> None:
            try:
                frame = base64.b64decode(raw_line, validate=True)
                request, marker = decode_gateway_request_delivery(frame)
            except (binascii.Error, ValueError, GatewayError) as exc:
                raise ExecutionError("gateway request relay frame is invalid") from exc
            self._publish_gateway_request(gateway_directory, request, marker)

        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            try:
                while selector.get_map():
                    if stop_event.is_set():
                        self._stop_process(process)
                        return
                    events = selector.select(0.25)
                    for key, _ in events:
                        chunk = os.read(key.fd, 64 * 1024)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            key.fileobj.close()
                            continue
                        if key.data == "stderr":
                            error.extend(chunk)
                            if len(error) > MAX_DOCKER_OUTPUT_BYTES:
                                raise ExecutionError(
                                    "Docker command output exceeds the size limit"
                                )
                            continue
                        line.extend(chunk)
                        while b"\n" in line:
                            raw_line, _, remainder = line.partition(b"\n")
                            line[:] = remainder
                            if not raw_line or len(raw_line) + 1 > encoded_limit:
                                raise ExecutionError(
                                    "gateway request relay frame is invalid"
                                )
                            publish(bytes(raw_line))
                        if len(line) >= encoded_limit:
                            raise ExecutionError(
                                "gateway request relay frame exceeds its size limit"
                            )
                if line:
                    raise ExecutionError("gateway request relay frame is truncated")
                returncode = process.wait(timeout=1)
            except BaseException:
                self._stop_process(process)
                raise
            finally:
                for stream in (process.stdout, process.stderr):
                    if not stream.closed:
                        stream.close()
        if returncode != 0:
            detail = bytes(error).decode("utf-8", "replace").strip()
            raise ExecutionError(
                "Docker gateway request relay failed: "
                + (detail[:4096] if detail else "unknown daemon error")
            )

    def managed_containers(self, run_id: str) -> tuple[str, ...]:
        if not isinstance(run_id, str) or RUN_ID_RE.fullmatch(run_id) is None:
            raise ExecutionError("invalid run identifier")
        discovered: list[str] = []
        for managed_label, run_id_label in (
            (MANAGED_LABEL, RUN_ID_LABEL),
            (LEGACY_MANAGED_LABEL, LEGACY_RUN_ID_LABEL),
        ):
            raw = self._run(
                (
                    "container",
                    "ls",
                    "--all",
                    "--no-trunc",
                    "--quiet",
                    "--filter",
                    f"label={managed_label}=true",
                    "--filter",
                    f"label={run_id_label}={run_id}",
                )
            )
            listed = tuple(line.strip() for line in raw.splitlines() if line.strip())
            if len(set(listed)) != len(listed) or any(
                CONTAINER_ID_RE.fullmatch(container_id) is None
                for container_id in listed
            ):
                raise ExecutionError("Docker returned an invalid container listing")
            discovered.extend(listed)
        return tuple(dict.fromkeys(discovered))
