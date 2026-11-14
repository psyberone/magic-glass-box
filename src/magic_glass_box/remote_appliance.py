from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from .domain import canonical_json

IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MIN_MEMORY_BYTES = 64 * 1024 * 1024
MAX_MEMORY_BYTES = 64 * 1024 * 1024 * 1024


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
        if isinstance(protocol_version, bool) or protocol_version != 1:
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
