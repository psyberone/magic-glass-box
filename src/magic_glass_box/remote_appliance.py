from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from .domain import canonical_json

IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
ROOTLESS_SOCKET_RE = re.compile(r"^/run/user/[1-9][0-9]*/docker[.]sock$")
MIN_MEMORY_BYTES = 64 * 1024 * 1024
MAX_MEMORY_BYTES = 64 * 1024 * 1024 * 1024
CONTROLLER_ENTRYPOINT = "/usr/local/bin/magic-glass-box-remote-runner"
CONTROLLER_CONFIG = "/etc/magic-glass-box/remote-runner.json"
CONTROLLER_STATE_DIRECTORY = "/var/lib/magic-glass-box"
CONTROLLER_ARGS = ["controller", "--config", CONTROLLER_CONFIG]
MAX_CANDIDATE_ARCHIVE_BYTES = 64 * 1024 * 1024


class RemoteApplianceError(ValueError):
    """An appliance deployment identity is malformed or self-contradictory."""


def _exact(value: object, *, fields: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise RemoteApplianceError("remote runner deployment fields are invalid")
    return value


def _integer(value: object, *, field: str, minimum: int, maximum: int) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise RemoteApplianceError(f"{field} is invalid")
    return value


@dataclass(frozen=True)
class RemoteRunnerDeployment:
    controller_image_id: str
    controller_cpu_millis: int
    controller_memory_bytes: int
    controller_pids_limit: int
    engine_mode: str
    host_authority_accepted: bool
    protocol_version: int
    state_identity: str

    @classmethod
    def from_mapping(cls, value: object) -> RemoteRunnerDeployment:
        item = _exact(
            value,
            fields={
                "accept_host_authority",
                "controller_cpu_millis",
                "controller_image_id",
                "controller_memory_bytes",
                "controller_pids_limit",
                "engine_mode",
                "protocol_version",
                "state_identity",
            },
        )
        image_id = item["controller_image_id"]
        state_identity = item["state_identity"]
        engine_mode = item["engine_mode"]
        accepted = item["accept_host_authority"]
        if (
            not isinstance(image_id, str)
            or IMAGE_ID_RE.fullmatch(image_id) is None
            or not isinstance(state_identity, str)
            or SHA256_RE.fullmatch(state_identity) is None
            or not isinstance(engine_mode, str)
            or engine_mode not in {"rootless", "host_authority"}
            or not isinstance(accepted, bool)
            or (engine_mode == "host_authority") is not accepted
        ):
            message = (
                "remote runner host authority requires explicit acceptance"
                if isinstance(engine_mode, str)
                and engine_mode in {"rootless", "host_authority"}
                and isinstance(accepted, bool)
                and (engine_mode == "host_authority") is not accepted
                else "remote runner deployment is invalid"
            )
            raise RemoteApplianceError(message)
        protocol_version = item["protocol_version"]
        if (
            isinstance(protocol_version, bool)
            or not isinstance(protocol_version, int)
            or protocol_version != 1
        ):
            raise RemoteApplianceError("remote runner deployment is invalid")
        return cls(
            controller_image_id=image_id,
            controller_cpu_millis=_integer(
                item["controller_cpu_millis"],
                field="remote runner controller CPU limit",
                minimum=100,
                maximum=64_000,
            ),
            controller_memory_bytes=_integer(
                item["controller_memory_bytes"],
                field="remote runner controller memory limit",
                minimum=MIN_MEMORY_BYTES,
                maximum=MAX_MEMORY_BYTES,
            ),
            controller_pids_limit=_integer(
                item["controller_pids_limit"],
                field="remote runner controller PID limit",
                minimum=16,
                maximum=4096,
            ),
            engine_mode=engine_mode,
            host_authority_accepted=accepted,
            protocol_version=protocol_version,
            state_identity=state_identity,
        )

    def identity(
        self,
        *,
        configuration_sha256: str,
        max_candidate_archive_bytes: int,
        supported_object_formats: list[str],
    ) -> dict[str, object]:
        value: dict[str, object] = {
            "configuration_sha256": configuration_sha256,
            "controller_cpu_millis": self.controller_cpu_millis,
            "controller_image_id": self.controller_image_id,
            "controller_memory_bytes": self.controller_memory_bytes,
            "controller_pids_limit": self.controller_pids_limit,
            "engine_mode": self.engine_mode,
            "host_authority_accepted": self.host_authority_accepted,
            "max_candidate_archive_bytes": max_candidate_archive_bytes,
            "protocol_version": self.protocol_version,
            "state_identity": self.state_identity,
            "supported_object_formats": supported_object_formats,
        }
        return {
            **value,
            "deployment_sha256": hashlib.sha256(
                canonical_json(value).encode("utf-8")
            ).hexdigest(),
        }


def ssh_forced_command(
    controller_id: object, *, engine_mode: str = "host_authority"
) -> str:
    if (
        not isinstance(controller_id, str)
        or CONTAINER_ID_RE.fullmatch(controller_id) is None
        or engine_mode not in {"rootless", "host_authority"}
    ):
        raise RemoteApplianceError("controller identity is invalid")
    docker_context = "rootless" if engine_mode == "rootless" else "default"
    docker = f"/usr/bin/docker --context {docker_context}"
    return (
        f"{docker} exec -i --user 65532:65532 "
        f"{controller_id} {CONTROLLER_ENTRYPOINT} invoke "
        f"--config {CONTROLLER_CONFIG}"
    )


def _mapping(value: object, *, subject: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RemoteApplianceError(f"{subject} is invalid")
    return value


def _runner_deployment(value: object) -> dict[str, Any]:
    response = _mapping(value, subject="runner inspection")
    if set(response) != {"runner", "status"} or response["status"] != "configured":
        raise RemoteApplianceError("runner inspection is invalid")
    runner = _mapping(response["runner"], subject="runner inspection")
    if set(runner) != {"deployment", "recipes", "repositories", "schema_version"}:
        raise RemoteApplianceError("runner inspection is invalid")
    if (
        isinstance(runner["schema_version"], bool)
        or not isinstance(runner["schema_version"], int)
        or runner["schema_version"] != 2
        or not isinstance(runner["recipes"], list)
        or not runner["recipes"]
        or not isinstance(runner["repositories"], list)
        or not runner["repositories"]
        or any(
            not isinstance(repository, str) or not repository
            for repository in runner["repositories"]
        )
    ):
        raise RemoteApplianceError("runner inspection is invalid")
    deployment = _mapping(runner["deployment"], subject="runner deployment identity")
    fields = {
        "configuration_sha256",
        "controller_cpu_millis",
        "controller_image_id",
        "controller_memory_bytes",
        "controller_pids_limit",
        "deployment_sha256",
        "engine_mode",
        "host_authority_accepted",
        "max_candidate_archive_bytes",
        "protocol_version",
        "state_identity",
        "supported_object_formats",
    }
    if set(deployment) != fields:
        raise RemoteApplianceError("runner deployment identity is invalid")
    for field in (
        "configuration_sha256",
        "deployment_sha256",
        "state_identity",
    ):
        item = deployment[field]
        if not isinstance(item, str) or SHA256_RE.fullmatch(item) is None:
            raise RemoteApplianceError("runner deployment identity is invalid")
    try:
        RemoteRunnerDeployment.from_mapping(
            {
                "accept_host_authority": deployment["host_authority_accepted"],
                "controller_cpu_millis": deployment["controller_cpu_millis"],
                "controller_image_id": deployment["controller_image_id"],
                "controller_memory_bytes": deployment["controller_memory_bytes"],
                "controller_pids_limit": deployment["controller_pids_limit"],
                "engine_mode": deployment["engine_mode"],
                "protocol_version": deployment["protocol_version"],
                "state_identity": deployment["state_identity"],
            }
        )
    except RemoteApplianceError as exc:
        raise RemoteApplianceError("runner deployment identity is invalid") from exc
    if deployment[
        "max_candidate_archive_bytes"
    ] != MAX_CANDIDATE_ARCHIVE_BYTES or deployment["supported_object_formats"] != [
        "sha1",
        "sha256",
    ]:
        raise RemoteApplianceError("runner deployment identity is invalid")
    unsigned = dict(deployment)
    expected_digest = unsigned.pop("deployment_sha256")
    actual_digest = hashlib.sha256(canonical_json(unsigned).encode("utf-8")).hexdigest()
    if expected_digest != actual_digest:
        raise RemoteApplianceError("runner deployment digest does not match")
    return deployment


def _engine_identity(value: object, *, expected_mode: object) -> tuple[str, str]:
    engine = _mapping(value, subject="Docker engine inspection")
    fields = ("Architecture", "ID", "OSType")
    if (
        not all(
            isinstance(engine.get(field), str) and engine[field] for field in fields
        )
        or not isinstance(engine.get("ServerVersion"), str)
        or not engine["ServerVersion"]
    ):
        raise RemoteApplianceError("Docker engine inspection is invalid")
    options = engine.get("SecurityOptions")
    if not isinstance(options, list) or any(
        not isinstance(item, str) or not item for item in options
    ):
        raise RemoteApplianceError("Docker engine inspection is invalid")
    rootless = "name=rootless" in options
    if (
        expected_mode not in {"rootless", "host_authority"}
        or (expected_mode == "rootless") is not rootless
    ):
        raise RemoteApplianceError("Docker engine mode does not match")
    normalized = {
        "architecture": engine["Architecture"],
        "engine_id": engine["ID"],
        "os_type": engine["OSType"],
        "security_options": sorted(options),
        "server_version": engine["ServerVersion"],
    }
    return (
        "rootless" if rootless else "host_authority",
        hashlib.sha256(canonical_json(normalized).encode("utf-8")).hexdigest(),
    )


def _assert_controller_runtime(
    container: dict[str, Any], deployment: dict[str, Any]
) -> None:
    state = _mapping(container.get("State"), subject="controller state")
    if state.get("Running") is not True:
        raise RemoteApplianceError("controller is not running")
    config = _mapping(container.get("Config"), subject="controller image policy")
    labels = _mapping(config.get("Labels"), subject="controller image labels")
    if (
        container.get("Path") != CONTROLLER_ENTRYPOINT
        or container.get("Args") != CONTROLLER_ARGS
        or config.get("User") != "65532:65532"
        or config.get("Entrypoint") != [CONTROLLER_ENTRYPOINT]
        or config.get("Cmd") != CONTROLLER_ARGS
        or labels.get("io.magicglassbox.component") != "remote-runner-controller"
        or labels.get("io.magicglassbox.protocol-version") != "1"
        or labels.get("io.magicglassbox.runner-config-version") != "2"
    ):
        raise RemoteApplianceError("controller image policy is invalid")
    host = _mapping(container.get("HostConfig"), subject="controller runtime")
    restart = _mapping(host.get("RestartPolicy"), subject="controller runtime")
    logging = _mapping(host.get("LogConfig"), subject="controller runtime")
    security = host.get("SecurityOpt")
    extra_groups = host.get("GroupAdd") or []
    engine_mode = deployment["engine_mode"]
    groups_valid = (
        engine_mode == "rootless"
        and extra_groups == ["0"]
        or (
            engine_mode == "host_authority"
            and isinstance(extra_groups, list)
            and len(extra_groups) == 1
            and isinstance(extra_groups[0], str)
            and extra_groups[0].isdigit()
        )
    )
    if (
        host.get("ReadonlyRootfs") is not True
        or host.get("NetworkMode") != "none"
        or host.get("Privileged") is not False
        or host.get("CapAdd") not in (None, [])
        or host.get("CapDrop") != ["ALL"]
        or not isinstance(security, list)
        or "no-new-privileges" not in security
        or host.get("PidsLimit") != deployment["controller_pids_limit"]
        or host.get("Memory") != deployment["controller_memory_bytes"]
        or host.get("NanoCpus") != deployment["controller_cpu_millis"] * 1_000_000
        or restart != {"MaximumRetryCount": 0, "Name": "unless-stopped"}
        or logging != {"Config": {}, "Type": "none"}
        or not groups_valid
    ):
        raise RemoteApplianceError("controller runtime policy is invalid")


def _assert_controller_mounts(
    value: object, *, engine_mode: object, state_directory: object
) -> None:
    if not isinstance(value, list) or len(value) != 3:
        raise RemoteApplianceError("controller mount policy is invalid")
    if (
        not isinstance(state_directory, str)
        or not state_directory.startswith("/")
        or state_directory == "/"
        or PurePosixPath(state_directory).as_posix() != state_directory
        or ".." in PurePosixPath(state_directory).parts
    ):
        raise RemoteApplianceError("controller mount policy is invalid")
    mounts: dict[str, dict[str, Any]] = {}
    for raw in value:
        mount = _mapping(raw, subject="controller mount policy")
        destination = mount.get("Destination")
        if not isinstance(destination, str) or destination in mounts:
            raise RemoteApplianceError("controller mount policy is invalid")
        mounts[destination] = mount
    expected = {
        "/etc/magic-glass-box": ("volume", False),
        state_directory: ("bind", True),
        "/var/run/docker.sock": ("bind", True),
    }
    if set(mounts) != set(expected) or any(
        mounts[path].get("Type") != kind or mounts[path].get("RW") is not writable
        for path, (kind, writable) in expected.items()
    ):
        raise RemoteApplianceError("controller mount policy is invalid")
    config_name = mounts["/etc/magic-glass-box"].get("Name")
    state_source = mounts[state_directory].get("Source")
    if (
        not isinstance(config_name, str)
        or not config_name
        or state_source != state_directory
    ):
        raise RemoteApplianceError("controller mount policy is invalid")
    engine_source = mounts["/var/run/docker.sock"].get("Source")
    source_valid = isinstance(engine_source, str) and (
        engine_mode == "rootless"
        and ROOTLESS_SOCKET_RE.fullmatch(engine_source) is not None
        or engine_mode == "host_authority"
        and engine_source == "/var/run/docker.sock"
    )
    if not source_valid:
        raise RemoteApplianceError("controller mount policy is invalid")


def inspect_controller_deployment(
    container_value: object,
    runner_value: object,
    engine_value: object,
    *,
    state_directory: object = CONTROLLER_STATE_DIRECTORY,
) -> dict[str, object]:
    container = _mapping(container_value, subject="controller inspection")
    controller_id = container.get("Id")
    if (
        not isinstance(controller_id, str)
        or CONTAINER_ID_RE.fullmatch(controller_id) is None
    ):
        raise RemoteApplianceError("controller identity is invalid")
    deployment = _runner_deployment(runner_value)
    image_id = container.get("Image")
    if image_id != deployment["controller_image_id"]:
        raise RemoteApplianceError("controller image does not match")
    _assert_controller_runtime(container, deployment)
    _assert_controller_mounts(
        container.get("Mounts"),
        engine_mode=deployment["engine_mode"],
        state_directory=state_directory,
    )
    engine_mode, engine_sha256 = _engine_identity(
        engine_value, expected_mode=deployment["engine_mode"]
    )
    value: dict[str, object] = {
        "configuration_sha256": deployment["configuration_sha256"],
        "controller_id": controller_id,
        "controller_image_id": image_id,
        "deployment_sha256": deployment["deployment_sha256"],
        "engine_identity_sha256": engine_sha256,
        "engine_mode": engine_mode,
        "forced_command": ssh_forced_command(controller_id, engine_mode=engine_mode),
        "protocol_version": deployment["protocol_version"],
        "schema_version": 1,
        "state_identity": deployment["state_identity"],
    }
    return {
        **value,
        "inspection_sha256": hashlib.sha256(
            canonical_json(value).encode("utf-8")
        ).hexdigest(),
    }
